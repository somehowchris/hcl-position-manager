//! Stage 3 — Discontinuous Fixed-Gas Active-Set Pruning (`SPEC-06 §5.3`).
//!
//! Models execution gas strictly as a **discontinuous fixed step cost**:
//! `G(S) = g_tx_base + sum_{i in S} (g_i * 1[Delta_i > 0] + g_tick * k_ticks(i)) + G_L1_DA(S)`
//! (NEVER smooth zero-intercept gas!). Greedily prunes unprofitable dust splits whose marginal
//! output gain fails to cover fixed per-pool + per-tick gas cost in output token units, using
//! exact Stage-4 `U256` sequential replay for every candidate active set.
//!
//! How much optional work a solve may do is decided by a [`BudgetGate`] built from the request's
//! [`SolveBudget`] (design §5.5).

use alloy_primitives::{Address, U256, U512, address};
use hashbrown::HashMap;
use hpm_domain::{AssetId, AssetKind, Chain, SwapWireAbi};
use hpm_kernel::{Rounding, mul_div_ceil_u128, mul_div_floor_u128};
use hpm_pool_state::{
    BalancerFlavor, ClmmFlavor, CurveStableFlavor, CustodyKind, HookPolicy, PmmFlavor, PoolFlags,
    PoolId, PoolKindTag, PoolSnapshot, PoolVenueMeta, ShiftedFlavor, SingletonVariant,
    SolidlyCurveKind, TokenId, UniV2Flavor, VaultPauseState, WrapperMode,
};
use hpm_protocols::amm_registry::{
    gas_profile_for_wire_abi, router_for_protocol_wire_indexed, router_for_venue_wire_indexed,
    swap_calldata_bytes,
};
use hpm_protocols::math::balancer::BALANCER_SWAP_GAS;
use hpm_protocols::math::clmm::{
    AMBIENT_BASE_SWAP_GAS, CLMM_BASE_SWAP_GAS, EKUBO_BASE_SWAP_GAS, MAX_SQRT_RATIO, MIN_SQRT_RATIO,
    SwapDirection,
};
use hpm_protocols::math::curve_crypto::CURVE_CRYPTO_SWAP_GAS;
use hpm_protocols::math::curve_ng::{
    CURVE_NG_SWAP_GAS, FEE_DENOM as CURVE_FEE_DENOM, compute_d_with_precision, ramped_a,
};
use hpm_protocols::math::discrete_bin::DISCRETE_BIN_BASE_GAS;
use hpm_protocols::math::erc4626::ERC4626_EDGE_GAS;
use hpm_protocols::math::fixed::{
    BPS_DENOM, PPM_DENOM, WAD as WAD_U256, div_ceil_u512, mul_div_down, mul_div_u512, mul_shr_u512,
    u256_to_u512, u512_to_u256,
};
use hpm_protocols::math::gyro::GYRO_SWAP_GAS;
use hpm_protocols::math::pendle::PENDLE_SWAP_GAS;
use hpm_protocols::math::pmm::{DODO_PMM_SWAP_GAS, WOOFI_SPMM_SWAP_GAS};
use hpm_protocols::math::shifted_cp::gas_for_shifted_flavor;
use hpm_protocols::math::solidly::{SOLIDLY_STABLE_SWAP_GAS, SOLIDLY_VOLATILE_SWAP_GAS};
use hpm_protocols::math::univ2::{UNIV2_SWAP_GAS, apply_twamm_virtual_offset};
use hpm_protocols::math::univ4::PANCAKE_INFINITY_CL_BASE_GAS;
use smallvec::SmallVec;

use crate::convex::{ContinuousSplitCandidate, SPLIT_WEIGHT_SCALE, Stage3PathModelCache};
use crate::error::RoutingError;
use crate::math::WAD;
use crate::num::{pow10_u128, pow10_u256, u256_mul_div_ceil};
use crate::replay::{
    PreparedHopQuoteCache, SnapshotView, SplitReplayOutcome, SplitShape, pool_address_in_snapshot,
    replay_weighted_split_at_guaranteed_inputs,
    replay_weighted_split_at_guaranteed_inputs_with_cache, widen,
};
use crate::subgraph::{
    CandidatePath, CandidateSubgraph, GraphRoutingIndex, MAX_CANDIDATE_PATHS, PathHop,
    fast_pool_depth_score,
};
use crate::types::{
    ConvexBackendUsed, FinalistLimit, MonotonicClock, SolveBudget, SolveClock, SwapLeg,
    resolved_protocol_id,
};

/// Intrinsic gas per actual transaction, excluding calldata.
pub const BASE_TX_GAS_UNITS: u64 = 21_000;

const APPROVAL_GAS: u64 = 25_000;
const PERMIT2_APPROVAL_GAS: u64 = 30_000;
const TRANSFER_GAS: u64 = 35_000;
const APPROVAL_BYTES: u64 = 68;
const PERMIT2_APPROVAL_BYTES: u64 = 132;
const TRANSFER_FROM_BYTES: u64 = 100;
const PERMIT2: Address = address!("000000000022D473030F116dDEE9F6B43aC78BA3");
const MAINNET_USDT: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");

/// Approximate calldata bytes for transaction envelope overhead.
const BASE_CALLDATA_BYTES: u64 = 68;
/// `ArbGasInfo`'s assumed simple transaction size for estimates without a wire envelope.
const NITRO_ASSUMED_ENVELOPE_BYTES: u64 = 140;

/// Approximate calldata bytes per encoded swap leg (pool address, tokens, amounts, routing flags).
const PER_LEG_CALLDATA_BYTES: u64 = 160;

/// Calldata gas weight per non-zero byte (EIP-2028 / Base L1 DA conservative upper bound).
const L1_DA_GAS_PER_BYTE: u64 = 16;

/// Leg gas of the representative one-leg fee that gas pricing is checked with before any search.
const PREFLIGHT_LEGS_GAS_UNITS: u64 = 100_000;

/// Budget gate of one solve, fixed from a [`SolveBudget`] when the solve starts.
///
/// It decides whether optional work may still start: the conic and dual-decomposition Stage-2
/// seeds, and every Stage-3 evaluation beyond the single-path incumbents. Under
/// [`SolveBudget::Iterations`] it counts and never reads the clock; under
/// [`SolveBudget::WallClock`] it compares the clock with the deadline. The clock is read for
/// telemetry in both modes.
#[derive(Debug)]
pub struct BudgetGate<'c> {
    clock: &'c SolveClock,
    budget: SolveBudget,
    /// Consulted only under [`SolveBudget::WallClock`].
    deadline_us: u64,
}

impl<'c> BudgetGate<'c> {
    /// Fixes the gate of a solve starting now on `clock`.
    #[must_use]
    pub fn new(budget: SolveBudget, clock: &'c SolveClock) -> Self {
        let deadline_us = match budget {
            SolveBudget::Iterations { .. } => u64::MAX,
            SolveBudget::WallClock { ms } => {
                let budget_us = ms.max(SolveBudget::MIN_WALL_CLOCK_MS).saturating_mul(1_000);
                clock.now_us().saturating_add(budget_us)
            }
        };
        Self {
            clock,
            budget,
            deadline_us,
        }
    }

    /// The budget this gate enforces.
    #[must_use]
    pub const fn budget(&self) -> SolveBudget {
        self.budget
    }

    /// Whether the Stage-2 conic seed may run.
    #[must_use]
    pub fn admits_conic_seed(&self) -> bool {
        match self.budget {
            SolveBudget::Iterations { conic, .. } => conic > 0,
            SolveBudget::WallClock { .. } => self.before_deadline(),
        }
    }

    /// Whether the Stage-2 dual-decomposition seed may run.
    #[must_use]
    pub fn admits_dual_seed(&self) -> bool {
        match self.budget {
            SolveBudget::Iterations { dual, .. } => dual > 0,
            SolveBudget::WallClock { .. } => self.before_deadline(),
        }
    }

    /// Whether another optional Stage-3 evaluation may start after `spent` evaluations.
    #[must_use]
    pub fn admits_evaluation(&self, spent: u32) -> bool {
        match self.budget {
            SolveBudget::Iterations { active_sets, .. } => spent < active_sets,
            SolveBudget::WallClock { .. } => self.before_deadline(),
        }
    }

    /// Current clock reading in microseconds (telemetry only).
    #[must_use]
    pub fn now_us(&self) -> u64 {
        self.clock.now_us()
    }

    /// Microseconds elapsed since the reading `since_us` (telemetry only).
    #[must_use]
    pub fn elapsed_us(&self, since_us: u64) -> u64 {
        self.clock.now_us().saturating_sub(since_us)
    }

    /// Returns `(budget, deadline_us, monotonic_clock)` when this gate uses real wall-clock
    /// telemetry so worker threads can construct local `Sync`-safe [`BudgetGate`]s without sharing `Cell`.
    #[must_use]
    pub(crate) const fn monotonic_parts(&self) -> Option<(SolveBudget, u64, MonotonicClock)> {
        match *self.clock {
            SolveClock::Monotonic(clock) => Some((self.budget, self.deadline_us, clock)),
            SolveClock::Stepped(_) => None,
        }
    }

    /// Constructs a gate with an explicit budget, deadline, and thread-local clock.
    #[must_use]
    pub(crate) const fn from_parts(
        budget: SolveBudget,
        deadline_us: u64,
        clock: &'c SolveClock,
    ) -> Self {
        Self {
            clock,
            budget,
            deadline_us,
        }
    }

    fn before_deadline(&self) -> bool {
        self.clock.now_us() < self.deadline_us
    }
}

/// Offline data-availability fee inputs bound to the routing snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoutingDaModel {
    /// No separate data-availability fee.
    #[default]
    None,
    /// Base or Optimism Ecotone/Fjord data and operator fee inputs.
    OpStack {
        /// L1 execution base fee.
        l1_base_fee_wei: u128,
        /// L1 blob base fee.
        blob_base_fee_wei: u128,
        /// L1 execution fee scalar, in millionths.
        base_fee_scalar: u32,
        /// Blob fee scalar, in millionths.
        blob_fee_scalar: u32,
        /// Whether Fjord compression pricing is active.
        is_fjord: bool,
        /// Operator fee scalar at the pinned block.
        operator_fee_scalar: u32,
        /// Flat operator fee charged per transaction.
        operator_fee_constant: u64,
    },
    /// Arbitrum Nitro posting price.
    ArbitrumNitro {
        /// `ArbOS` L1 base fee estimate.
        l1_base_fee_estimate_wei: u128,
        /// Posting price per compressed calldata byte.
        per_l1_calldata_byte_wei: u128,
        /// L2 base fee in wei.
        l2_base_fee_wei: u128,
    },
}

/// Whether execution pricing is supplied, explicitly zero, or unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GasPricingMode {
    /// Caller explicitly requested a zero-fee comparison.
    ExplicitZero,
    /// Pricing was unavailable, so routing must fail closed.
    Unpriced,
    /// Execution price and rollup model are pinned to the snapshot.
    Priced,
}

/// Execution and funding topology selected before routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecutionBackendKind {
    /// Holder sends one transaction per funding or swap call.
    DirectHolderSequence,
    /// Private executor pulls funds and executes the calls atomically.
    PrivateExecutorMulticall,
    /// The Weiroll VM executes commands with runtime output registers.
    WeirollVm,
    /// A Makina machine executes a verified instruction in its own custody.
    MakinaMachine,
}

/// Initial token custody for an atomic execution backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HolderFunding {
    /// The executor pulls input from a distinct holder using a holder-side allowance.
    PullFromHolder,
    /// The executor already has custody of its input.
    ExecutorInventory,
}

impl ExecutionBackendKind {
    pub(crate) const fn pipes_outputs(self) -> bool {
        matches!(self, Self::WeirollVm | Self::MakinaMachine)
    }

    const fn dispatch_gas(self) -> u64 {
        match self {
            Self::DirectHolderSequence => 0,
            Self::PrivateExecutorMulticall => 24_000,
            Self::WeirollVm => 38_000,
            Self::MakinaMachine => 60_000,
        }
    }
}

/// Gas pricing parameters for Stage-3 discontinuous active-set selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasContext {
    /// Execution gas price in wei per L2/L1 gas unit.
    pub gas_price_wei: u128,
    /// Optional L1 data-availability base fee in wei (Base Fjord/Jovian L1 DA fee).
    pub l1_base_fee_wei: Option<u128>,
    /// Base valuation currency asset ID.
    pub base_currency: AssetId,
    /// Primary output token ID.
    pub output_token_id: TokenId,
    /// Whether the route's legs execute in one transaction and share warmed singleton state.
    pub atomic_tx_batching: bool,
    /// Concrete lowered execution topology.
    pub backend: ExecutionBackendKind,
    /// Whether the gas inputs may be used to rank this request.
    pub pricing_mode: GasPricingMode,
    /// Chain-specific pinned DA parameters.
    pub da_model: RoutingDaModel,
    /// Initial atomic custody policy, if the caller overrides the backend default.
    pub fund_from_holder: Option<HolderFunding>,
}

#[derive(Clone, Copy)]
pub(crate) enum TransactionBatching {
    Atomic,
    Separate,
}

impl From<bool> for TransactionBatching {
    fn from(atomic_tx_batching: bool) -> Self {
        if atomic_tx_batching {
            Self::Atomic
        } else {
            Self::Separate
        }
    }
}

impl GasContext {
    /// Creates a gas context for an atomic transaction batch.
    #[must_use]
    pub const fn new(
        gas_price_wei: u128,
        l1_base_fee_wei: Option<u128>,
        base_currency: AssetId,
        output_token_id: TokenId,
    ) -> Self {
        Self {
            gas_price_wei,
            l1_base_fee_wei,
            base_currency,
            output_token_id,
            atomic_tx_batching: true,
            backend: ExecutionBackendKind::PrivateExecutorMulticall,
            pricing_mode: if gas_price_wei == 0
                && match l1_base_fee_wei {
                    Some(fee) => fee == 0,
                    None => true,
                } {
                GasPricingMode::ExplicitZero
            } else {
                GasPricingMode::Priced
            },
            da_model: RoutingDaModel::None,
            fund_from_holder: None,
        }
    }
    /// Configures pinned rollup pricing or explicitly records that pricing is unavailable.
    #[must_use]
    pub const fn with_pricing(mut self, mode: GasPricingMode, da_model: RoutingDaModel) -> Self {
        self.pricing_mode = mode;
        self.da_model = da_model;
        self.l1_base_fee_wei = None;
        self
    }

    /// Selects the backend whose funding and transaction layout is estimated.
    #[must_use]
    pub const fn with_backend(mut self, backend: ExecutionBackendKind) -> Self {
        self.backend = backend;
        self.atomic_tx_batching = !matches!(backend, ExecutionBackendKind::DirectHolderSequence);
        self
    }

    /// Sets whether an atomic executor needs to pull inputs from a separate holder.
    #[must_use]
    pub const fn with_holder_funding(mut self, funding: HolderFunding) -> Self {
        self.fund_from_holder = Some(funding);
        self
    }

    const fn pulls_holder_input(self) -> bool {
        let backend = self.execution_backend();
        if matches!(backend, ExecutionBackendKind::DirectHolderSequence) {
            return false;
        }
        match self.fund_from_holder {
            Some(HolderFunding::PullFromHolder) => true,
            Some(HolderFunding::ExecutorInventory) => false,
            None => matches!(
                backend,
                ExecutionBackendKind::PrivateExecutorMulticall | ExecutionBackendKind::WeirollVm
            ),
        }
    }

    pub(crate) const fn execution_backend(self) -> ExecutionBackendKind {
        if self.atomic_tx_batching {
            self.backend
        } else {
            ExecutionBackendKind::DirectHolderSequence
        }
    }
}

/// Complete exact-`U256` evaluation of one concrete discrete active set `S` after Stage-4 replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedActiveSet {
    /// The evaluated split route, replayable at another size (the exact-output search).
    pub shape: SplitShape,
    /// Concrete sequential replay legs and gross totals.
    pub replay: SplitReplayOutcome,
    /// Total execution gas including transaction, approval, funding and dispatch costs.
    pub total_gas_units: u64,
    /// Gas + L1 DA cost expressed in `base_currency` smallest units (rounded UP).
    pub gas_cost_base: U256,
    /// Gas + L1 DA cost expressed in output token smallest units (rounded UP).
    pub gas_cost_out_token: U256,
    /// Total native execution, posting and operator fee.
    pub total_fee_wei: U256,
    /// Net-of-gas output (`replay.total_amount_out.saturating_sub(gas_cost_out_token)`).
    pub net_output_after_gas: U256,
    /// Stage-2 backend provenance for telemetry.
    pub backend: ConvexBackendUsed,
}

/// Output of Stage-3 active-set pruning and search.
#[derive(Clone, Debug)]
pub struct ActiveSetSearchOutput {
    /// Top-$M$ distinct exact-`U256` candidates ranked strictly by net-of-gas output.
    pub ranked_candidates: SmallVec<[EvaluatedActiveSet; 8]>,
    /// Number of distinct discrete active sets replayed.
    pub evaluations: u32,
    /// Number of unprofitable dust splits eliminated by fixed-gas pruning.
    pub pruned_dust_splits: u32,
    /// Cumulative Stage-4 sequential replay time inside Stage 3 (microseconds).
    pub replay_us: u64,
}

/// Converts REVM-observed total execution + L1 DA + operator fee in native wei into
/// `output_token_id` smallest units (conservative ceiling) using the pinned [`PoolSnapshot`].
///
/// Reuses the exact fail-closed dimensional gas conversion rules of Stage 3 (never falling back to
/// `$1/ETH`, `1 ETH == 1 token`, or raw wei for a non-native token). Intended for `hpm-sim` when
/// sealing a verified external quote REVM receipt from local REVM 43 execution fees.
///
/// # Errors
///
/// Returns [`RoutingError::GasUnpriced`] if the target token has no price hint and no active
/// direct native-to-target pool, [`RoutingError::InvalidSnapshot`] if the native token itself is
/// unpriced, or [`RoutingError::MathOverflow`] on arithmetic overflow.
pub fn convert_wei_fee_to_token_units_ceil(
    snapshot: &PoolSnapshot,
    total_fee_wei: U256,
    output_token_id: TokenId,
) -> Result<U256, RoutingError> {
    if total_fee_wei.is_zero() {
        return Ok(U256::ZERO);
    }
    let native_info = resolve_native_token_and_hint(snapshot);
    wei_to_token_units_ceil(snapshot, total_fee_wei, native_info, output_token_id)
}

/// Applies singleton flash-accounting warm-gas discounts and computes wire-ABI L1 DA bytes.
///
/// Updates each leg's `estimated_gas` in place. When `k >= 2` legs share a
/// non-zero `singleton_group`, only the first leg pays cold `base_gas_units`; legs `2..=k` pay
/// `warm_singleton_gas_units` plus per-step gas. Falls back gracefully to each leg's replay
/// `estimated_gas` and `PER_LEG_CALLDATA_BYTES` when `snapshot.venue_meta(pool_id)` is absent.
pub fn apply_singleton_warm_gas_and_da_bytes(
    snapshot: &PoolSnapshot,
    legs: &mut [SwapLeg],
) -> (u64, u64) {
    apply_leg_gas_and_da_bytes(snapshot, legs, TransactionBatching::Atomic)
}

pub(crate) fn apply_leg_gas_and_da_bytes(
    snapshot: &PoolSnapshot,
    legs: &mut [SwapLeg],
    batching: TransactionBatching,
) -> (u64, u64) {
    let mut seen_singletons: SmallVec<[(u16, Address); 8]> = SmallVec::new();
    let mut total_legs_gas: u64 = 0;
    let mut total_da_bytes: u64 = 0;

    for leg in legs.iter_mut() {
        let seen = matches!(batching, TransactionBatching::Atomic).then_some(&mut seen_singletons);
        let (effective_gas, da_bytes) = resolve_leg_gas_and_da_bytes(snapshot, leg, seen);
        leg.estimated_gas = effective_gas;
        total_legs_gas = total_legs_gas.saturating_add(effective_gas);
        total_da_bytes = total_da_bytes.saturating_add(da_bytes);
    }

    (total_legs_gas, total_da_bytes)
}

/// Read-only computation of effective discontinuous execution gas units (including singleton
/// flash-accounting warm-gas discounts) and wire-ABI-parameterized L1 DA calldata bytes.
#[must_use]
pub fn compute_legs_gas_and_da_bytes(snapshot: &PoolSnapshot, legs: &[SwapLeg]) -> (u64, u64) {
    compute_legs_gas_and_da_bytes_for_mode(snapshot, legs, TransactionBatching::Atomic)
}

fn compute_legs_gas_and_da_bytes_for_mode(
    snapshot: &PoolSnapshot,
    legs: &[SwapLeg],
    batching: TransactionBatching,
) -> (u64, u64) {
    let mut seen_singletons: SmallVec<[(u16, Address); 8]> = SmallVec::new();
    let mut total_legs_gas: u64 = 0;
    let mut total_da_bytes: u64 = 0;

    for leg in legs {
        let seen = matches!(batching, TransactionBatching::Atomic).then_some(&mut seen_singletons);
        let (effective_gas, da_bytes) = resolve_leg_gas_and_da_bytes(snapshot, leg, seen);
        total_legs_gas = total_legs_gas.saturating_add(effective_gas);
        total_da_bytes = total_da_bytes.saturating_add(da_bytes);
    }

    (total_legs_gas, total_da_bytes)
}

#[must_use]
fn leg_l1_calldata_bytes_with_meta(
    snapshot: &PoolSnapshot,
    leg: &SwapLeg,
    venue: Option<PoolVenueMeta>,
) -> u64 {
    let Some(meta) = venue else {
        return PER_LEG_CALLDATA_BYTES;
    };
    let asset_to_share = match meta.wire_abi {
        SwapWireAbi::PendleV4 => snapshot
            .csr
            .tokens_for_pool(leg.pool_id)
            .and_then(|tokens| tokens.get(1))
            .and_then(|&sy| snapshot.token_meta(sy))
            .is_some_and(|sy| AssetKind::Erc20(sy.address.to_address()) == leg.token_in.kind),
        SwapWireAbi::Erc4626Vault | SwapWireAbi::ConvexBooster => snapshot
            .csr
            .locator(leg.pool_id)
            .and_then(|loc| usize::try_from(loc.row_index).ok())
            .and_then(|row| snapshot.erc4626.asset_token.get(row))
            .and_then(|&id| snapshot.token_meta(id))
            .is_some_and(|asset| {
                let addr = asset.address.to_address();
                let kind = if addr.is_zero() {
                    AssetKind::Native
                } else {
                    AssetKind::Erc20(addr)
                };
                kind == leg.token_in.kind
            }),
        _ => false,
    };
    u64::from(swap_calldata_bytes(
        meta.wire_abi,
        meta.protocol_id,
        asset_to_share,
    ))
}

fn resolve_leg_gas_and_da_bytes(
    snapshot: &PoolSnapshot,
    leg: &SwapLeg,
    seen_singletons: Option<&mut SmallVec<[(u16, Address); 8]>>,
) -> (u64, u64) {
    resolve_leg_gas_and_da_bytes_with_meta(
        snapshot,
        leg,
        snapshot.venue_meta(leg.pool_id),
        seen_singletons,
    )
}

fn resolve_leg_gas_and_da_bytes_with_meta(
    snapshot: &PoolSnapshot,
    leg: &SwapLeg,
    venue: Option<PoolVenueMeta>,
    seen_singletons: Option<&mut SmallVec<[(u16, Address); 8]>>,
) -> (u64, u64) {
    let Some(meta) = venue else {
        return (leg.estimated_gas, PER_LEG_CALLDATA_BYTES);
    };
    let profile = gas_profile_for_wire_abi(meta.wire_abi);
    let cold_base = if meta.base_gas_units > 0 {
        u64::from(meta.base_gas_units)
    } else {
        u64::from(profile.base_gas_units)
    };
    let per_step = if meta.per_step_gas_units > 0 {
        u64::from(meta.per_step_gas_units)
    } else {
        u64::from(profile.per_step_gas_units)
    };
    let anchor = meta.venue_anchor.to_address();
    let key = (meta.singleton_group, anchor);
    let base_for_leg = if meta.singleton_group != 0
        && !anchor.is_zero()
        && let Some(seen_singletons) = seen_singletons
    {
        if seen_singletons.contains(&key) {
            u64::from(profile.warm_singleton_gas_units).min(cold_base)
        } else {
            seen_singletons.push(key);
            cold_base
        }
    } else {
        cold_base
    };
    let step_gas = u64::from(leg.crossed_ticks).saturating_mul(per_step);
    let effective_gas = base_for_leg.saturating_add(step_gas);
    let da_bytes = leg_l1_calldata_bytes_with_meta(snapshot, leg, Some(meta));
    (effective_gas, da_bytes)
}

#[inline]
fn insert_unique<T: PartialEq, const N: usize>(set: &mut SmallVec<[T; N]>, item: T) -> bool {
    if set.contains(&item) {
        false
    } else {
        set.push(item);
        true
    }
}

/// Computes exact discontinuous gas + L1 DA cost for a slice of concrete [`SwapLeg`]s.
///
/// Applies singleton warm-gas discounts for atomic batches and `SwapWireAbi`-parameterized L1 DA
/// calldata bytes when `snapshot.venue_meta(pool_id)` is populated.
///
/// # Errors
///
/// As [`compute_discontinuous_gas_cost`].
pub fn compute_discontinuous_gas_cost_for_legs(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
    legs: &[SwapLeg],
) -> Result<(u64, U256, U256), RoutingError> {
    if legs.is_empty() {
        return Ok((0, U256::ZERO, U256::ZERO));
    }
    let (gas, fee) = price_execution_layout(snapshot, gas_ctx, legs)?;
    let (base, out) = price_fee(snapshot, gas_ctx, fee)?;
    Ok((gas, base, out))
}

#[derive(Default)]
struct ExecutionLayout {
    gas: u64,
    calldata: SmallVec<[u64; 16]>,
    atomic_calldata: Option<u64>,
}

impl ExecutionLayout {
    fn add_call(&mut self, backend: ExecutionBackendKind, gas: u64, bytes: u64) {
        self.gas = self.gas.saturating_add(gas);
        if matches!(backend, ExecutionBackendKind::DirectHolderSequence) {
            self.calldata.push(bytes);
        } else {
            let total = self.atomic_calldata.get_or_insert(0);
            *total = total.saturating_add(bytes).saturating_add(96);
        }
    }
    fn approve(&mut self, backend: ExecutionBackendKind, chain: Chain, token: Address) {
        if chain == Chain::EthereumMainnet && token == MAINNET_USDT {
            self.add_call(backend, APPROVAL_GAS, APPROVAL_BYTES);
        }
        self.add_call(backend, APPROVAL_GAS, APPROVAL_BYTES);
    }
}

pub(crate) fn price_execution_layout(
    snapshot: &PoolSnapshot,
    ctx: GasContext,
    legs: &[SwapLeg],
) -> Result<(u64, U256), RoutingError> {
    let (gas, fee, _) = price_execution_layout_core(snapshot, ctx, legs)?;
    Ok((gas, fee))
}

/// Single-pass layout pricing + in-place leg gas application (zero redundant `venue_meta` lookups).
pub(crate) fn price_and_apply_execution_layout(
    snapshot: &PoolSnapshot,
    ctx: GasContext,
    legs: &mut [SwapLeg],
) -> Result<(u64, U256, u64), RoutingError> {
    let (total_gas, fee, leg_gases) = price_execution_layout_core(snapshot, ctx, legs)?;
    let mut effective_legs_gas = 0u64;
    for (leg, gas) in legs.iter_mut().zip(leg_gases) {
        leg.estimated_gas = gas;
        effective_legs_gas = effective_legs_gas.saturating_add(gas);
    }
    Ok((total_gas, fee, effective_legs_gas))
}

struct Erc20AllowanceState {
    approvals: SmallVec<[(Address, Address); 8]>,
    permit_allowances: SmallVec<[(Address, Address); 8]>,
    holder_funding: SmallVec<[Address; 8]>,
}

/// Precomputed sorted `(AssetId, in_count, out_count)` frequency table for O(log L) dynamic
/// allowance checks in `price_execution_layout_core` (replaces O(L²) scans over `legs`).
struct LegTokenCounts {
    entries: SmallVec<[(AssetId, u32, u32); 16]>,
}

impl LegTokenCounts {
    fn from_legs(legs: &[SwapLeg]) -> Self {
        let mut raw: SmallVec<[(AssetId, bool); 32]> =
            SmallVec::with_capacity(legs.len().saturating_mul(2));
        for leg in legs {
            raw.push((leg.token_in, true));
            raw.push((leg.token_out, false));
        }
        raw.sort_unstable_by_key(|&(asset, _)| asset);
        let mut entries: SmallVec<[(AssetId, u32, u32); 16]> = SmallVec::new();
        for (asset, is_in) in raw {
            if let Some(last) = entries.last_mut()
                && last.0 == asset
            {
                if is_in {
                    last.1 = last.1.saturating_add(1);
                } else {
                    last.2 = last.2.saturating_add(1);
                }
            } else {
                entries.push((asset, u32::from(is_in), u32::from(!is_in)));
            }
        }
        Self { entries }
    }

    #[inline]
    fn is_unique_hop_token(&self, token: AssetId) -> bool {
        self.entries
            .binary_search_by_key(&token, |&(asset, _, _)| asset)
            .ok()
            .and_then(|idx| self.entries.get(idx))
            .is_some_and(|&(_, in_count, out_count)| in_count == 1 && out_count == 1)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper factoring ERC-20 approval/permit/funding layout steps out of price_execution_layout_core"
)]
fn price_erc20_input_allowance(
    snapshot: &PoolSnapshot,
    chain: Chain,
    backend: ExecutionBackendKind,
    ctx: GasContext,
    legs: &[SwapLeg],
    token_counts: Option<&LegTokenCounts>,
    leg: &SwapLeg,
    token: Address,
    venue: Option<PoolVenueMeta>,
    root_leg_mode: SplitLegPosition,
    last_token_out: Option<AssetId>,
    layout: &mut ExecutionLayout,
    state: &mut Erc20AllowanceState,
) {
    let root_leg = root_leg_mode == SplitLegPosition::Root;
    if root_leg && ctx.pulls_holder_input() && insert_unique(&mut state.holder_funding, token) {
        // The holder allowance is a distinct transaction from the executor call.
        layout.approve(ExecutionBackendKind::DirectHolderSequence, chain, token);
    }
    let wire = venue.map(|meta| meta.wire_abi);
    let target = venue
        .and_then(|meta| {
            router_for_venue_wire_indexed(
                chain,
                meta.protocol_id,
                meta.venue_anchor.to_address(),
                meta.wire_abi,
            )
            .or_else(|| router_for_protocol_wire_indexed(chain, meta.protocol_id, meta.wire_abi))
        })
        .unwrap_or(leg.pool_address);
    match wire {
        Some(SwapWireAbi::UniV4Singleton) => {
            layout.add_call(backend, TRANSFER_GAS, APPROVAL_BYTES);
        }
        Some(SwapWireAbi::Erc4626Vault | SwapWireAbi::ConvexBooster)
            if is_vault_share(snapshot, token) => {}
        _ => {
            let permit = matches!(
                wire,
                Some(
                    SwapWireAbi::BalancerV3Router
                        | SwapWireAbi::PancakeInfinity
                        | SwapWireAbi::PancakeInfinityBin
                )
            );
            let spender = if permit { PERMIT2 } else { target };
            let dynamic_allowance = backend.pipes_outputs()
                && !root_leg
                && !permit
                && last_token_out == Some(leg.token_in)
                && token_counts.map_or_else(
                    || {
                        legs.iter()
                            .filter(|hop| hop.token_out == leg.token_in)
                            .count()
                            == 1
                            && legs
                                .iter()
                                .filter(|hop| hop.token_in == leg.token_in)
                                .count()
                                == 1
                    },
                    |counts| counts.is_unique_hop_token(leg.token_in),
                );
            if dynamic_allowance || insert_unique(&mut state.approvals, (token, spender)) {
                layout.approve(backend, chain, token);
                if dynamic_allowance {
                    // An input sourced from a runtime return uses a temporary allowance.
                    layout.add_call(backend, APPROVAL_GAS, APPROVAL_BYTES);
                }
            }
            if permit && insert_unique(&mut state.permit_allowances, (token, target)) {
                layout.add_call(backend, PERMIT2_APPROVAL_GAS, PERMIT2_APPROVAL_BYTES);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SplitLegPosition {
    Root,
    Continuation,
}

fn price_execution_layout_core(
    snapshot: &PoolSnapshot,
    ctx: GasContext,
    legs: &[SwapLeg],
) -> Result<(u64, U256, SmallVec<[u64; 16]>), RoutingError> {
    let backend = ctx.execution_backend();
    let chain = Chain::from_chain_id(snapshot.header.chain_id)
        .map_err(|_| RoutingError::InvalidSnapshot("unsupported snapshot chain_id"))?;
    let mut layout = ExecutionLayout::default();
    let mut allowance = Erc20AllowanceState {
        approvals: SmallVec::new(),
        permit_allowances: SmallVec::new(),
        holder_funding: SmallVec::new(),
    };
    let mut seen: SmallVec<[(u16, Address); 8]> = SmallVec::new();
    let mut leg_gases: SmallVec<[u64; 16]> = SmallVec::with_capacity(legs.len());
    let mut prior_split = None;
    let pulls_holder_input = ctx.pulls_holder_input();
    let atomic = !matches!(backend, ExecutionBackendKind::DirectHolderSequence);
    let token_counts =
        (backend.pipes_outputs() && legs.len() > 8).then(|| LegTokenCounts::from_legs(legs));
    let mut last_token_out = None;

    for (index, leg) in legs.iter().enumerate() {
        let venue = snapshot.venue_meta(leg.pool_id);
        let wire = venue.map(|meta| meta.wire_abi);
        let (swap_gas, swap_bytes) = resolve_leg_gas_and_da_bytes_with_meta(
            snapshot,
            leg,
            venue,
            atomic.then_some(&mut seen),
        );
        leg_gases.push(swap_gas);
        let leg_pos = if prior_split == Some(leg.split_index) {
            SplitLegPosition::Continuation
        } else {
            SplitLegPosition::Root
        };
        prior_split = Some(leg.split_index);
        if let AssetKind::Erc20(token) = leg.token_in.kind {
            price_erc20_input_allowance(
                snapshot,
                chain,
                backend,
                ctx,
                legs,
                token_counts.as_ref(),
                leg,
                token,
                venue,
                leg_pos,
                last_token_out,
                &mut layout,
                &mut allowance,
            );
        }
        layout.add_call(backend, swap_gas, swap_bytes);
        let terminal = legs
            .get(index.saturating_add(1))
            .is_none_or(|next| next.split_index != leg.split_index);
        if terminal && pulls_holder_input && needs_terminal_transfer(wire) {
            layout.add_call(backend, TRANSFER_GAS, APPROVAL_BYTES);
        }
        last_token_out = Some(leg.token_out);
    }
    // Isolate the private executor's one batch from the holder-side approvals.
    for _ in 0..allowance.holder_funding.len() {
        layout.add_call(backend, TRANSFER_GAS, TRANSFER_FROM_BYTES);
    }
    if let Some(atomic) = layout.atomic_calldata {
        layout.calldata.push(atomic);
    }
    layout.gas = layout.gas.saturating_add(backend.dispatch_gas());
    let (total_gas, fee) = price_transactions(snapshot, ctx, layout.gas, &layout.calldata)?;
    Ok((total_gas, fee, leg_gases))
}

const fn needs_terminal_transfer(wire: Option<SwapWireAbi>) -> bool {
    matches!(
        wire,
        Some(
            SwapWireAbi::BalancerV3Router
                | SwapWireAbi::CurveV1Int128
                | SwapWireAbi::CurveV2Uint256
                | SwapWireAbi::CurveUnderlying
                | SwapWireAbi::AmbientCroc
                | SwapWireAbi::DodoProxy
                | SwapWireAbi::ConvexBooster
                | SwapWireAbi::CowAmmPool
        )
    )
}

fn is_vault_share(snapshot: &PoolSnapshot, token: Address) -> bool {
    snapshot
        .token_id(token)
        .and_then(|id| snapshot.token_meta(id))
        .is_some_and(|meta| meta.custody_kind == CustodyKind::VaultShare)
}

/// Computes exact discontinuous gas + optional L1 DA cost in native wei, output token units,
/// and `base_currency` units (conservative `Rounding::Up` so gas is NEVER underestimated!).
///
/// The base currency is valued first: an unpriced base condemns the whole request, so it is
/// reported as such even when the output token is the same unpriced token.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if gas cannot be valued in the base currency,
/// [`RoutingError::GasUnpriced`] if it cannot be valued in the output token (a fault of that
/// trade only), [`RoutingError::InvalidSnapshot`] if the native token is unpriced, or
/// [`RoutingError::MathOverflow`] on `U256` arithmetic overflow.
pub fn compute_discontinuous_gas_cost(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
    legs_count: usize,
    legs_gas_units: u64,
) -> Result<(u64, U256, U256), RoutingError> {
    let legs_u64 = u64::try_from(legs_count).unwrap_or(u64::MAX);
    let legs_da_bytes = PER_LEG_CALLDATA_BYTES.saturating_mul(legs_u64);
    compute_discontinuous_gas_cost_with_da_bytes(
        snapshot,
        gas_ctx,
        legs_count,
        legs_gas_units,
        legs_da_bytes,
    )
}

pub(crate) fn compute_discontinuous_gas_cost_with_da_bytes(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
    legs_count: usize,
    legs_gas_units: u64,
    legs_da_bytes: u64,
) -> Result<(u64, U256, U256), RoutingError> {
    if legs_count == 0 {
        return Ok((0, U256::ZERO, U256::ZERO));
    }
    let backend = gas_ctx.execution_backend();
    let legs_count = u64::try_from(legs_count).map_err(|_| RoutingError::MathOverflow)?;
    let bytes = if matches!(backend, ExecutionBackendKind::DirectHolderSequence) {
        let each = legs_da_bytes.div_ceil(legs_count);
        let count = usize::try_from(legs_count).map_err(|_| RoutingError::MathOverflow)?;
        SmallVec::<[u64; 16]>::from_vec(vec![each; count])
    } else {
        smallvec::smallvec![legs_da_bytes]
    };
    let (gas, fee) = price_transactions(
        snapshot,
        gas_ctx,
        legs_gas_units.saturating_add(backend.dispatch_gas()),
        &bytes,
    )?;
    let (base, out) = price_fee(snapshot, gas_ctx, fee)?;
    Ok((gas, base, out))
}

fn price_fee(
    snapshot: &PoolSnapshot,
    ctx: GasContext,
    fee: U256,
) -> Result<(U256, U256), RoutingError> {
    if fee.is_zero() {
        return Ok((U256::ZERO, U256::ZERO));
    }
    let native_info = resolve_native_token_and_hint(snapshot);
    let base = wei_to_base_units(snapshot, fee, native_info, ctx.base_currency)?;
    let out = wei_to_token_units_ceil(snapshot, fee, native_info, ctx.output_token_id)?;
    Ok((base, out))
}

pub(crate) fn validate_request_gas_pricing(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
) -> Result<(), RoutingError> {
    let (_, fee) = price_transactions(
        snapshot,
        gas_ctx,
        PREFLIGHT_LEGS_GAS_UNITS,
        &[PER_LEG_CALLDATA_BYTES],
    )?;
    wei_to_base_units(
        snapshot,
        fee,
        resolve_native_token_and_hint(snapshot),
        gas_ctx.base_currency,
    )
    .map(|_| ())
}

pub(crate) fn estimate_screen_fee(
    snapshot: &PoolSnapshot,
    ctx: GasContext,
    gas: u64,
    bytes: u64,
) -> Result<U256, RoutingError> {
    price_transactions(snapshot, ctx, gas, &[bytes]).map(|(_, fee)| fee)
}

fn price_transactions(
    snapshot: &PoolSnapshot,
    ctx: GasContext,
    calls_gas: u64,
    calldata: &[u64],
) -> Result<(u64, U256), RoutingError> {
    let tx_count = u64::try_from(calldata.len()).map_err(|_| RoutingError::MathOverflow)?;
    let gas = calls_gas.saturating_add(BASE_TX_GAS_UNITS.saturating_mul(tx_count));
    match ctx.pricing_mode {
        GasPricingMode::Unpriced => {
            return Err(RoutingError::InvalidRequest(
                "pinned gas pricing is unavailable",
            ));
        }
        GasPricingMode::ExplicitZero => return Ok((gas, U256::ZERO)),
        GasPricingMode::Priced => {}
    }
    let mut fee = U256::from(gas).saturating_mul(U256::from(ctx.gas_price_wei));
    for &bytes in calldata {
        let da_fee = if matches!(ctx.da_model, RoutingDaModel::None) {
            let bytes = bytes.saturating_add(BASE_CALLDATA_BYTES);
            U256::from(bytes.saturating_mul(L1_DA_GAS_PER_BYTE))
                .saturating_mul(U256::from(ctx.l1_base_fee_wei.unwrap_or_default()))
        } else {
            ctx.da_model.estimate_l1_fee_for_calldata(bytes)
        };
        fee = fee.checked_add(da_fee).ok_or(RoutingError::MathOverflow)?;
    }
    fee = fee
        .checked_add(
            ctx.da_model
                .operator_fee(gas, tx_count, snapshot.header.timestamp),
        )
        .ok_or(RoutingError::MathOverflow)?;
    Ok((gas, fee))
}

impl RoutingDaModel {
    /// Estimates L1 DA from an uncompressed calldata size when the envelope is unavailable.
    #[must_use]
    pub fn estimate_l1_fee_for_calldata(self, calldata_bytes: u64) -> U256 {
        let envelope_bytes = if matches!(self, Self::ArbitrumNitro { .. }) {
            NITRO_ASSUMED_ENVELOPE_BYTES
        } else {
            BASE_CALLDATA_BYTES
        };
        self.l1_fee(calldata_bytes.saturating_add(envelope_bytes))
    }

    /// Estimates a transaction's L1 DA fee from its total encoded byte count.
    ///
    /// Pass the compressed envelope size for Fjord or Nitro, or a size estimate when
    /// the signed envelope is unavailable.
    #[must_use]
    pub fn l1_fee(self, bytes: u64) -> U256 {
        match self {
            Self::None => U256::ZERO,
            Self::ArbitrumNitro {
                per_l1_calldata_byte_wei,
                ..
            } => U256::from(bytes).saturating_mul(U256::from(per_l1_calldata_byte_wei)),
            Self::OpStack {
                l1_base_fee_wei,
                blob_base_fee_wei,
                base_fee_scalar,
                blob_fee_scalar,
                is_fjord,
                ..
            } => {
                let rate = U256::from(l1_base_fee_wei)
                    .saturating_mul(U256::from(16u64.saturating_mul(u64::from(base_fee_scalar))))
                    .saturating_add(
                        U256::from(blob_base_fee_wei).saturating_mul(U256::from(blob_fee_scalar)),
                    );
                let (size, divisor) = if is_fjord {
                    (
                        u128::from(bytes)
                            .saturating_mul(836_500)
                            .saturating_sub(42_585_600)
                            .max(100_000_000),
                        1_000_000_000_000u64,
                    )
                } else {
                    (u128::from(bytes).saturating_mul(16), 16_000_000)
                };
                rate.saturating_mul(U256::from(size))
                    .checked_div(U256::from(divisor))
                    .unwrap_or_default()
            }
        }
    }

    fn operator_fee(self, gas: u64, tx_count: u64, timestamp: u64) -> U256 {
        if timestamp < 1_746_806_401 {
            return U256::ZERO;
        }
        let Self::OpStack {
            operator_fee_scalar,
            operator_fee_constant,
            ..
        } = self
        else {
            return U256::ZERO;
        };
        let scalar = U256::from(gas).saturating_mul(U256::from(operator_fee_scalar));
        let variable = if timestamp >= 1_764_691_201 {
            scalar.saturating_mul(U256::from(100))
        } else {
            scalar
                .checked_div(U256::from(1_000_000))
                .unwrap_or_default()
        };
        variable
            .saturating_add(U256::from(operator_fee_constant).saturating_mul(U256::from(tx_count)))
    }
}

/// `total_wei` of gas valued in `base_currency` (rounded up).
fn wei_to_base_units(
    snapshot: &PoolSnapshot,
    total_wei: U256,
    native_info: (Option<TokenId>, Option<u128>),
    base_currency: AssetId,
) -> Result<U256, RoutingError> {
    match base_currency.kind {
        AssetKind::Native => Ok(total_wei),
        AssetKind::Erc20(addr) => {
            let base_tid = snapshot.token_id(addr).ok_or(RoutingError::InvalidRequest(
                "base_currency ERC-20 token is absent from pinned PoolSnapshot",
            ))?;
            // An unpriced base currency condemns every trade of the request, not one.
            wei_to_token_units_ceil(snapshot, total_wei, native_info, base_tid).map_err(|err| {
                match err {
                    RoutingError::GasUnpriced { .. } => RoutingError::InvalidRequest(
                        "base_currency has no price hint and no active native pool",
                    ),
                    other => other,
                }
            })
        }
    }
}

/// Evaluates a concrete `(paths, weights)` split via Stage-4 sequential replay and exact
/// discontinuous gas deduction.
///
/// # Errors
///
/// Returns [`RoutingError`] if quantization, sequential replay, or gas calculation fails.
#[expect(
    clippy::too_many_arguments,
    reason = "hot active-set evaluator taking borrowed snapshot slices without temporary allocation"
)]
pub fn evaluate_active_set<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
) -> Result<EvaluatedActiveSet, RoutingError> {
    evaluate_active_set_using(
        snapshot,
        snapshot,
        chain,
        paths,
        weights,
        amount_in,
        max_slippage_bps,
        gas_ctx,
        backend,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "replay state and pinned gas valuation are distinct"
)]
pub(crate) fn evaluate_active_set_using<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    pricing_snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let mut pricer = ResolvedGasPricer::new(pricing_snapshot);
    evaluate_active_set_with_pricer(
        snapshot,
        &mut pricer,
        chain,
        paths,
        weights,
        amount_in,
        max_slippage_bps,
        gas_ctx,
        backend,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "hot active-set evaluator taking borrowed snapshot, pricer cache, and split arrays"
)]
pub(crate) fn evaluate_active_set_with_pricer<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    pricer: &mut ResolvedGasPricer<'_>,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let replay = replay_weighted_split_at_guaranteed_inputs(
        snapshot,
        chain,
        paths,
        weights,
        amount_in,
        max_slippage_bps,
    )?;
    finalize_active_set_eval(snapshot, pricer, paths, weights, replay, gas_ctx, backend)
}

#[expect(
    clippy::too_many_arguments,
    reason = "hot active-set evaluator sharing per-trade pricer and prepared hop quote cache"
)]
pub(crate) fn evaluate_active_set_with_pricer_and_cache<'s, W: Copy + Into<u128>>(
    view: SnapshotView<'s>,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let replay = replay_weighted_split_at_guaranteed_inputs_with_cache(
        view,
        chain,
        paths,
        weights,
        amount_in,
        max_slippage_bps,
        hop_cache,
    )?;
    finalize_active_set_eval(
        view.snapshot(),
        pricer,
        paths,
        weights,
        replay,
        gas_ctx,
        backend,
    )
}

fn finalize_active_set_eval<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    pricer: &mut ResolvedGasPricer<'_>,
    paths: &[&CandidatePath],
    weights: &[W],
    mut replay: SplitReplayOutcome,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let (total_gas_units, total_fee_wei, effective_legs_gas) =
        price_and_apply_execution_layout(snapshot, gas_ctx, &mut replay.legs)?;
    let (gas_cost_base, gas_cost_out_token) = pricer.price_fee(gas_ctx, total_fee_wei)?;
    replay.total_legs_gas = effective_legs_gas;
    let net_output_after_gas = replay.total_amount_out.saturating_sub(gas_cost_out_token);

    Ok(EvaluatedActiveSet {
        shape: SplitShape {
            paths: paths.iter().map(|&path| path.clone()).collect(),
            weights: weights.iter().map(|&w| w.into()).collect(),
        },
        replay,
        total_gas_units,
        gas_cost_base,
        gas_cost_out_token,
        total_fee_wei,
        net_output_after_gas,
        backend,
    })
}

/// Type alias for a bounded slice of borrowed `(&CandidatePath, weight)` split assignments.
type WeightedSplitRefList<'a> = SmallVec<[(&'a CandidatePath, u64); 8]>;
type SeedSignature = SmallVec<[(u32, u64); 8]>;

/// Runs Stage-3 discontinuous fixed-gas active-set selection & dust-split pruning (`SPEC-06 §5.3`).
///
/// 1. Establishes immediate `k = 1` single-path incumbents via exact Stage-4 replay.
/// 2. Evaluates every Stage-2 continuous relaxation candidate (`clarabel`, KKT, Frank-Wolfe,
///    Dual Decomposition) capped to `max_splits`, and runs backward greedy dust-split elimination
///    dropping any leg whose marginal output gain fails to cover its discontinuous gas step!
/// 3. Runs bounded forward greedy expansion (`k = 2..=max_splits`) from the best
///    incumbent to guarantee multi-pool synergy is discovered even if a single solver stalled.
/// 4. Returns Top-`M` distinct verified candidates sorted strictly by `net_output_after_gas`.
///
/// Steps 2 and 3 are optional work: each evaluation starts only while `gate` admits it.
///
/// # Errors
///
/// Returns [`RoutingError::Infeasible`] if zero feasible executable routes exist.
#[expect(
    clippy::too_many_arguments,
    reason = "Stage-3 active-set orchestrator combining subgraph, continuous seeds, gas, and budget parameters"
)]
pub fn select_active_sets_with_fixed_gas(
    snapshot: &PoolSnapshot,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    continuous_seeds: &[ContinuousSplitCandidate],
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    top_m: u8,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let finalist_limit = FinalistLimit::new(top_m)?;
    let search = search_active_sets(
        snapshot,
        snapshot,
        chain,
        subgraph,
        continuous_seeds,
        amount_in,
        max_splits,
        max_slippage_bps,
        finalist_limit.get(),
        gas_ctx,
        gate,
    )?;
    if search.ranked_candidates.is_empty() {
        return Err(RoutingError::Infeasible(STAGE3_INFEASIBLE.to_owned()));
    }
    Ok(search)
}

/// Reason [`select_active_sets_with_fixed_gas`] gives when every candidate active set fails.
pub(crate) const STAGE3_INFEASIBLE: &str =
    "all candidate active sets failed exact U256 sequential replay";

/// [`select_active_sets_with_fixed_gas`] that keeps its counters when every candidate fails:
/// the result then has no ranked candidates (design §5.5 telemetry).
///
/// # Errors
///
/// A gas pricing fault from the pre-flight check.
#[expect(
    clippy::too_many_arguments,
    reason = "Stage-3 active-set orchestrator combining subgraph, continuous seeds, gas, and budget parameters"
)]
pub(crate) fn search_active_sets(
    snapshot: &PoolSnapshot,
    pricing_snapshot: &PoolSnapshot,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    continuous_seeds: &[ContinuousSplitCandidate],
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    top_m: u8,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let view = SnapshotView::base(snapshot);
    let mut pricer = ResolvedGasPricer::new(pricing_snapshot);
    let mut model_cache = Stage3PathModelCache::with_slippage(amount_in, max_slippage_bps);
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    search_active_sets_with_caches(
        view,
        &mut pricer,
        &mut model_cache,
        &mut hop_cache,
        chain,
        subgraph,
        continuous_seeds,
        amount_in,
        max_splits,
        max_slippage_bps,
        top_m,
        gas_ctx,
        gate,
    )
}

/// Pre-evaluated `k = 1` single-path incumbents shared between the concavity optimality
/// certificate and Stage-3 multi-split search (zero duplicate replays).
pub(crate) struct SinglePathIncumbentEval {
    pub(crate) evaluated: Vec<EvaluatedActiveSet>,
    pub(crate) single_path_scores: SmallVec<[(usize, U256, usize); MAX_CANDIDATE_PATHS]>,
    pub(crate) evaluations: u32,
    pub(crate) replay_us: u64,
}

/// Evaluates all `k = 1` single-path incumbents after running pre-flight dimensional gas validation.
#[expect(
    clippy::too_many_arguments,
    reason = "Stage-3 k=1 incumbent evaluator sharing per-trade pricer and prepared hop cache"
)]
pub(crate) fn evaluate_single_path_incumbents<'s>(
    view: SnapshotView<'s>,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
) -> Result<SinglePathIncumbentEval, RoutingError> {
    // Pre-flight dimensional gas validation so missing native/base/output price hints fail closed
    // immediately (`InvalidSnapshot` / `InvalidRequest` / `GasUnpriced`) instead of collapsing
    // into `Infeasible`. Also primes `pricer` for `base_currency` and `output_token_id`.
    pricer.preflight(gas_ctx)?;

    let mut evaluated: Vec<EvaluatedActiveSet> = Vec::with_capacity(subgraph.paths.len().max(32));
    let mut evaluations: u32 = 0;
    let mut replay_us: u64 = 0;
    let mut single_path_scores: SmallVec<[(usize, U256, usize); MAX_CANDIDATE_PATHS]> =
        SmallVec::new();

    for (idx, path) in subgraph.paths.iter().enumerate() {
        let t0 = gate.now_us();
        let res = evaluate_active_set_with_pricer_and_cache(
            view,
            pricer,
            hop_cache,
            chain,
            &[path],
            &[SPLIT_WEIGHT_SCALE],
            amount_in,
            max_slippage_bps,
            gas_ctx,
            ConvexBackendUsed::SinglePathIncumbent,
        );
        replay_us = replay_us.saturating_add(gate.elapsed_us(t0));
        evaluations = evaluations.saturating_add(1);
        if let Ok(eval) = res {
            let eval_idx = evaluated.len();
            single_path_scores.push((idx, eval.net_output_after_gas, eval_idx));
            evaluated.push(eval);
        }
    }

    Ok(SinglePathIncumbentEval {
        evaluated,
        single_path_scores,
        evaluations,
        replay_us,
    })
}

/// Finalizes pre-evaluated `k = 1` single-path incumbents into canonical ranked output when
/// certified globally optimal (skipping Stage 2 and multi-split Stage 3).
pub(crate) fn finalize_single_path_incumbents(
    singles: SinglePathIncumbentEval,
    top_m: u8,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let top_m_us = if top_m == u8::MAX {
        usize::MAX
    } else {
        usize::from(FinalistLimit::new(top_m)?.get())
    };
    let SinglePathIncumbentEval {
        mut evaluated,
        evaluations,
        replay_us,
        ..
    } = singles;

    evaluated.sort_by(cmp_candidates);
    let mut ranked: SmallVec<[EvaluatedActiveSet; 8]> = SmallVec::new();
    for cand in evaluated {
        if ranked.len() >= top_m_us {
            break;
        }
        if top_m == u8::MAX
            || !ranked
                .iter()
                .any(|existing| same_leg_signature(existing, &cand))
        {
            ranked.push(cand);
        }
    }

    Ok(ActiveSetSearchOutput {
        ranked_candidates: ranked,
        evaluations,
        pruned_dust_splits: 0,
        replay_us,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Stage-3 active-set orchestrator sharing per-trade pricer, concave relaxation cache, and prepared hop cache"
)]
pub(crate) fn search_active_sets_with_caches<'s>(
    view: SnapshotView<'s>,
    pricer: &mut ResolvedGasPricer<'_>,
    model_cache: &mut Stage3PathModelCache,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    continuous_seeds: &[ContinuousSplitCandidate],
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    top_m: u8,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let singles = evaluate_single_path_incumbents(
        view,
        pricer,
        hop_cache,
        chain,
        subgraph,
        amount_in,
        max_slippage_bps,
        gas_ctx,
        gate,
    )?;
    search_active_sets_with_precomputed_singles(
        view,
        pricer,
        model_cache,
        hop_cache,
        chain,
        subgraph,
        continuous_seeds,
        amount_in,
        max_splits,
        max_slippage_bps,
        top_m,
        gas_ctx,
        gate,
        singles,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Stage-3 active-set orchestrator consuming pre-evaluated k=1 incumbents without duplicate replays"
)]
pub(crate) fn search_active_sets_with_precomputed_singles<'s>(
    view: SnapshotView<'s>,
    pricer: &mut ResolvedGasPricer<'_>,
    model_cache: &mut Stage3PathModelCache,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    continuous_seeds: &[ContinuousSplitCandidate],
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    top_m: u8,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
    singles: SinglePathIncumbentEval,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let max_splits_us = usize::from(max_splits.clamp(1, 6));
    let top_m_us = if top_m == u8::MAX {
        usize::MAX
    } else {
        usize::from(FinalistLimit::new(top_m)?.get())
    };

    let SinglePathIncumbentEval {
        mut evaluated,
        mut single_path_scores,
        mut evaluations,
        mut replay_us,
    } = singles;
    let mut pruned_dust_splits: u32 = 0;

    // 2. Evaluate and backward-prune each Stage-2 continuous split candidate.
    if max_splits_us >= 2 {
        // Deduplicate identical re-optimized path subsets across backward-prune and forward-greedy!
        let mut seen_subsets: HashMap<SmallVec<[u32; 8]>, Option<usize>> =
            HashMap::with_capacity(32);
        let mut seen_seed_sigs: SmallVec<[SeedSignature; 8]> = SmallVec::new();

        for &(sub_idx, _, eval_idx) in &single_path_scores {
            if let Some(p) = subgraph.paths.get(sub_idx) {
                let mut key: SmallVec<[u32; 8]> = SmallVec::new();
                let id = if let Some(ev) = evaluated.get(eval_idx) {
                    model_cache.seed_full_out(p, ev.replay.total_amount_out)
                } else {
                    model_cache.intern_path_id(p)
                };
                key.push(id);
                seen_subsets.insert(key, Some(eval_idx));
            }
        }

        for seed in continuous_seeds {
            if !gate.admits_evaluation(evaluations) {
                break;
            }
            if seed.paths.is_empty() {
                continue;
            }

            // Trim seed to at most max_splits highest-weight paths (borrowed, zero path clones!).
            let mut active: WeightedSplitRefList<'_> = seed
                .paths
                .iter()
                .zip(seed.weights.iter())
                .filter(|(_, w)| **w > 0)
                .map(|(p, &w)| (p, w))
                .collect();
            active.sort_by_key(|entry| core::cmp::Reverse(entry.1));
            active.truncate(max_splits_us);
            if active.is_empty() {
                continue;
            }

            // Skip re-evaluating an identical (path_ids, weights) seed in the same execution order
            // produced by two Stage-2 engines. Execution order MUST be preserved because Stage-4
            // sequential replay mutates shared pools in split order (and breaks remainder ties
            // toward earlier legs).
            let mut seed_sig: SmallVec<[(u32, u64); 8]> = SmallVec::with_capacity(active.len());
            for &(p, w) in &active {
                seed_sig.push((model_cache.intern_path_id(p), w));
            }
            if seen_seed_sigs.contains(&seed_sig) {
                continue;
            }
            seen_seed_sigs.push(seed_sig);

            let eval_cur = evaluate_ref_pairs(
                view,
                pricer,
                hop_cache,
                chain,
                &active,
                amount_in,
                max_slippage_bps,
                gas_ctx,
                seed.backend,
                gate,
                &mut evaluations,
                &mut replay_us,
            );
            let Ok(cur_eval) = eval_cur else {
                continue;
            };
            let mut current_best_idx = evaluated.len();
            evaluated.push(cur_eval);

            // Backward greedy discontinuous-gas dust-split elimination:
            // Drop any split whose removal strictly increases net-of-gas output (or ties with less gas)!
            while active.len() > 1 {
                if !gate.admits_evaluation(evaluations) {
                    break;
                }
                let mut best_drop: Option<(usize, usize, WeightedSplitRefList<'_>)> = None;

                for drop_idx in 0..active.len() {
                    if !gate.admits_evaluation(evaluations) {
                        break;
                    }
                    let reduced_paths: SmallVec<[&CandidatePath; 8]> = active
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != drop_idx)
                        .map(|(_, &(p, _))| p)
                        .collect();
                    if reduced_paths.is_empty() {
                        continue;
                    }

                    let subset_key = canonical_subset_key(model_cache, &reduced_paths);
                    let cand_opt = if let Some(&cached) = seen_subsets.get(&subset_key) {
                        cached.map(|cand_idx| {
                            let pairs = rebuild_pairs_from_evaluated(
                                evaluated.get(cand_idx),
                                &reduced_paths,
                            );
                            (cand_idx, pairs)
                        })
                    } else {
                        // Re-optimize weights over the reduced active set using cached relaxation models!
                        let reduced_pairs: WeightedSplitRefList<'_> = if reduced_paths.len() == 1 {
                            let mut single = SmallVec::new();
                            if let Some(&p0) = reduced_paths.first() {
                                single.push((p0, SPLIT_WEIGHT_SCALE));
                            }
                            single
                        } else if let Some((indexed, _, _)) =
                            model_cache.solve_split_weights(view, &reduced_paths, hop_cache)
                        {
                            indexed
                                .into_iter()
                                .filter_map(|(i, w)| reduced_paths.get(i).map(|&p| (p, w)))
                                .collect()
                        } else {
                            // Proportional redistribution fallback.
                            active
                                .iter()
                                .enumerate()
                                .filter(|(i, _)| *i != drop_idx)
                                .map(|(_, &(p, w))| (p, w))
                                .collect()
                        };

                        let reduced_backend = if reduced_pairs.len() == 1 {
                            ConvexBackendUsed::SinglePathIncumbent
                        } else {
                            seed.backend
                        };

                        let res = evaluate_ref_pairs(
                            view,
                            pricer,
                            hop_cache,
                            chain,
                            &reduced_pairs,
                            amount_in,
                            max_slippage_bps,
                            gas_ctx,
                            reduced_backend,
                            gate,
                            &mut evaluations,
                            &mut replay_us,
                        );
                        if let Ok(cand) = res {
                            let cand_idx = evaluated.len();
                            evaluated.push(cand);
                            seen_subsets.insert(subset_key, Some(cand_idx));
                            Some((cand_idx, reduced_pairs))
                        } else {
                            seen_subsets.insert(subset_key, None);
                            None
                        }
                    };

                    if let Some((cand_idx, reduced_pairs)) = cand_opt
                        && let (Some(cand), Some(current_best)) =
                            (evaluated.get(cand_idx), evaluated.get(current_best_idx))
                        && is_strictly_better(cand, current_best)
                        && best_drop.as_ref().is_none_or(|&(_, prev_idx, _)| {
                            evaluated
                                .get(prev_idx)
                                .is_none_or(|prev| is_strictly_better(cand, prev))
                        })
                    {
                        best_drop = Some((drop_idx, cand_idx, reduced_pairs));
                    }
                }

                if let Some((_, improved_idx, new_active)) = best_drop {
                    pruned_dust_splits = pruned_dust_splits.saturating_add(1);
                    current_best_idx = improved_idx;
                    active = new_active;
                } else {
                    break;
                }
            }
        }

        // 3. Bounded forward greedy active-set expansion from best single-path incumbent (k = 2..=max_splits).
        single_path_scores.sort_by_key(|entry| core::cmp::Reverse(entry.1));
        if let Some(&(best_single_idx, _, _)) = single_path_scores.first()
            && let Some(first_path) = subgraph.paths.get(best_single_idx)
        {
            let mut greedy_set: SmallVec<[usize; 6]> = SmallVec::new();
            greedy_set.push(best_single_idx);
            let mut greedy_best_idx = evaluated
                .iter()
                .enumerate()
                .filter(|(_, e)| e.replay.legs.len() == first_path.hops.len())
                .max_by(|(_, a), (_, b)| cmp_candidates(b, a))
                .map(|(i, _)| i);

            let top_pool_indices: SmallVec<[usize; 8]> = single_path_scores
                .iter()
                .take(8)
                .map(|&(idx, _, _)| idx)
                .collect();

            while greedy_set.len() < max_splits_us {
                if !gate.admits_evaluation(evaluations) {
                    break;
                }
                let mut best_addition: Option<(usize, usize)> = None;
                for &cand_idx in &top_pool_indices {
                    if !gate.admits_evaluation(evaluations) {
                        break;
                    }
                    if greedy_set.contains(&cand_idx) {
                        continue;
                    }
                    let mut trial_refs: SmallVec<[&CandidatePath; 6]> = SmallVec::new();
                    for &idx in &greedy_set {
                        if let Some(p) = subgraph.paths.get(idx) {
                            trial_refs.push(p);
                        }
                    }
                    if let Some(p) = subgraph.paths.get(cand_idx) {
                        trial_refs.push(p);
                    }
                    let subset_key = canonical_subset_key(model_cache, &trial_refs);
                    let eval_idx_opt = if let Some(&cached) = seen_subsets.get(&subset_key) {
                        cached
                    } else if let Some((indexed, backend, _)) =
                        model_cache.solve_split_weights(view, &trial_refs, hop_cache)
                    {
                        let pairs: WeightedSplitRefList<'_> = indexed
                            .into_iter()
                            .filter_map(|(i, w)| trial_refs.get(i).map(|&p| (p, w)))
                            .collect();
                        let res = evaluate_ref_pairs(
                            view,
                            pricer,
                            hop_cache,
                            chain,
                            &pairs,
                            amount_in,
                            max_slippage_bps,
                            gas_ctx,
                            backend,
                            gate,
                            &mut evaluations,
                            &mut replay_us,
                        );
                        if let Ok(eval) = res {
                            let idx = evaluated.len();
                            evaluated.push(eval);
                            seen_subsets.insert(subset_key, Some(idx));
                            Some(idx)
                        } else {
                            seen_subsets.insert(subset_key, None);
                            None
                        }
                    } else {
                        seen_subsets.insert(subset_key, None);
                        None
                    };

                    if let Some(eval_idx) = eval_idx_opt
                        && let Some(eval) = evaluated.get(eval_idx)
                    {
                        let beats_current = greedy_best_idx
                            .and_then(|i| evaluated.get(i))
                            .is_none_or(|cur| is_strictly_better(eval, cur));
                        if beats_current
                            && best_addition.is_none_or(|(_, prev_idx)| {
                                evaluated
                                    .get(prev_idx)
                                    .is_none_or(|prev| is_strictly_better(eval, prev))
                            })
                        {
                            best_addition = Some((cand_idx, eval_idx));
                        }
                    }
                }
                if let Some((added_idx, improved_idx)) = best_addition {
                    greedy_set.push(added_idx);
                    greedy_best_idx = Some(improved_idx);
                } else {
                    break;
                }
            }
        }
    }

    // 4. Deterministic canonical ranking & deduplication into Top-M finalists.
    evaluated.sort_by(cmp_candidates);
    let mut ranked: SmallVec<[EvaluatedActiveSet; 8]> = SmallVec::new();
    for cand in evaluated {
        if ranked.len() >= top_m_us {
            break;
        }
        if top_m == u8::MAX
            || !ranked
                .iter()
                .any(|existing| same_leg_signature(existing, &cand))
        {
            ranked.push(cand);
        }
    }

    Ok(ActiveSetSearchOutput {
        ranked_candidates: ranked,
        evaluations,
        pruned_dust_splits,
        replay_us,
    })
}

fn canonical_subset_key(
    cache: &mut Stage3PathModelCache,
    paths: &[&CandidatePath],
) -> SmallVec<[u32; 8]> {
    let mut key: SmallVec<[u32; 8]> = SmallVec::with_capacity(paths.len());
    for &p in paths {
        key.push(cache.intern_path_id(p));
    }
    key.sort_unstable();
    key
}

fn rebuild_pairs_from_evaluated<'a>(
    eval: Option<&EvaluatedActiveSet>,
    reduced_paths: &[&'a CandidatePath],
) -> WeightedSplitRefList<'a> {
    let mut pairs: WeightedSplitRefList<'a> = SmallVec::new();
    if let Some(ev) = eval {
        for (sp, &w) in ev.shape.paths.iter().zip(ev.shape.weights.iter()) {
            if let Some(&orig) = reduced_paths.iter().find(|&&p| p.hops == sp.hops)
                && let Ok(w_u64) = u64::try_from(w)
                && w_u64 > 0
            {
                pairs.push((orig, w_u64));
            }
        }
    }
    if pairs.is_empty() {
        for &p in reduced_paths {
            pairs.push((p, SPLIT_WEIGHT_SCALE));
        }
    }
    pairs
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal wrapper bridging borrowed (path, weight) pairs into evaluate_active_set_with_pricer_and_cache"
)]
fn evaluate_ref_pairs<'s>(
    view: SnapshotView<'s>,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
    chain: Chain,
    pairs: &[(&CandidatePath, u64)],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
    gate: &BudgetGate<'_>,
    evaluations: &mut u32,
    replay_us: &mut u64,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let path_refs: SmallVec<[&CandidatePath; 8]> = pairs.iter().map(|&(p, _)| p).collect();
    let weights: SmallVec<[u64; 8]> = pairs.iter().map(|&(_, w)| w).collect();
    let t0 = gate.now_us();
    let res = evaluate_active_set_with_pricer_and_cache(
        view,
        pricer,
        hop_cache,
        chain,
        &path_refs,
        &weights,
        amount_in,
        max_slippage_bps,
        gas_ctx,
        backend,
    );
    *replay_us = replay_us.saturating_add(gate.elapsed_us(t0));
    *evaluations = evaluations.saturating_add(1);
    res
}

fn is_strictly_better(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> bool {
    cmp_candidates(a, b) == core::cmp::Ordering::Less
}

/// Canonical total order: highest `net_output_after_gas`, then highest gross output, then lowest
/// `total_gas_units`, then deterministic lexicographical leg ordering.
fn cmp_candidates(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> core::cmp::Ordering {
    widen(b.replay.total_amount_out)
        .saturating_add(widen(a.gas_cost_out_token))
        .cmp(&widen(a.replay.total_amount_out).saturating_add(widen(b.gas_cost_out_token)))
        .then_with(|| b.replay.total_amount_out.cmp(&a.replay.total_amount_out))
        .then_with(|| a.total_gas_units.cmp(&b.total_gas_units))
        .then_with(|| a.replay.legs.len().cmp(&b.replay.legs.len()))
        .then_with(|| cmp_leg_order(a, b))
}

/// Lexicographic order of the candidates' legs by `(pool_id, amount_in)`.
pub(crate) fn cmp_leg_order(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> core::cmp::Ordering {
    let iter_a = a.replay.legs.iter().map(|l| (l.pool_id.0, l.amount_in));
    let iter_b = b.replay.legs.iter().map(|l| (l.pool_id.0, l.amount_in));
    iter_a.cmp(iter_b)
}

/// Whether `a` and `b` execute the same directed pool sequence and split boundaries.
pub(crate) fn same_leg_signature(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> bool {
    same_topology(&a.replay.legs, &b.replay.legs)
}

fn token_id_to_asset(snapshot: &PoolSnapshot, chain: Chain, token_id: TokenId) -> Option<AssetId> {
    let meta = snapshot.token_meta(token_id)?;
    let addr = meta.address.to_address();
    let kind = if addr == Address::ZERO {
        AssetKind::Native
    } else {
        AssetKind::Erc20(addr)
    };
    Some(AssetId { chain, kind })
}

/// Exact zero-tick base execution gas units for one hop on `pool_id` (always `<=` replayed
/// `SwapQuote::estimated_gas`, since crossed ticks/bins only add non-negative step gas).
fn min_hop_gas_units(snapshot: &PoolSnapshot, pool_id: PoolId) -> Option<u64> {
    if let Some(meta) = snapshot.venue_meta(pool_id) {
        return Some(if meta.base_gas_units > 0 {
            u64::from(meta.base_gas_units)
        } else {
            u64::from(gas_profile_for_wire_abi(meta.wire_abi).base_gas_units)
        });
    }
    let loc = snapshot.csr.locator(pool_id)?;
    let row = usize::try_from(loc.row_index).ok()?;
    let gas = match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let row_gas = u64::from(snapshot.uni_v2.gas_overhead.get(row).copied().unwrap_or(0));
            if row_gas > 0 { row_gas } else { UNIV2_SWAP_GAS }
        }
        PoolKindTag::AeroV2 => match snapshot.aero_v2.curve_kind.get(row).copied()? {
            SolidlyCurveKind::Volatile => SOLIDLY_VOLATILE_SWAP_GAS,
            SolidlyCurveKind::Stable => SOLIDLY_STABLE_SWAP_GAS,
        },
        PoolKindTag::UniV3 => match snapshot.uni_v3.flavor_at(row)? {
            ClmmFlavor::EkuboQ128 => EKUBO_BASE_SWAP_GAS,
            ClmmFlavor::AmbientL => AMBIENT_BASE_SWAP_GAS,
            ClmmFlavor::UniV3Q96 | ClmmFlavor::AlgebraDynFee => CLMM_BASE_SWAP_GAS,
        },
        PoolKindTag::AeroCl => match snapshot.aero_cl.flavor_at(row)? {
            ClmmFlavor::EkuboQ128 => EKUBO_BASE_SWAP_GAS,
            ClmmFlavor::AmbientL => AMBIENT_BASE_SWAP_GAS,
            ClmmFlavor::UniV3Q96 | ClmmFlavor::AlgebraDynFee => CLMM_BASE_SWAP_GAS,
        },
        PoolKindTag::UniV4 => match snapshot.uni_v4.singleton_variant_at(row)? {
            SingletonVariant::PancakeInfinityCl => PANCAKE_INFINITY_CL_BASE_GAS,
            SingletonVariant::UniV4 => CLMM_BASE_SWAP_GAS,
        },
        PoolKindTag::CurveNg => CURVE_NG_SWAP_GAS,
        PoolKindTag::Balancer => BALANCER_SWAP_GAS,
        PoolKindTag::Pendle => PENDLE_SWAP_GAS,
        PoolKindTag::Erc4626 => ERC4626_EDGE_GAS,
        PoolKindTag::CurveCrypto => CURVE_CRYPTO_SWAP_GAS,
        PoolKindTag::GyroElliptic => GYRO_SWAP_GAS,
        PoolKindTag::DiscreteBin => DISCRETE_BIN_BASE_GAS,
        PoolKindTag::ProactivePmm => match snapshot.proactive_pmm.flavor.get(row).copied()? {
            PmmFlavor::Dodo => DODO_PMM_SWAP_GAS,
            PmmFlavor::WooFiSpmm => WOOFI_SPMM_SWAP_GAS,
        },
        PoolKindTag::ShiftedCp => {
            gas_for_shifted_flavor(snapshot.shifted_cp.flavor.get(row).copied()?)
        }
    };
    Some(gas)
}

/// Minimum warm-singleton-aware base gas and calldata bytes for one hop.
fn min_warm_hop_gas_and_bytes(
    snapshot: &PoolSnapshot,
    hop: PathHop,
    batching: TransactionBatching,
) -> Option<(u64, u64, bool)> {
    let cold_gas = min_hop_gas_units(snapshot, hop.pool_id)?;
    let Some(meta) = snapshot.venue_meta(hop.pool_id) else {
        return Some((cold_gas, PER_LEG_CALLDATA_BYTES, false));
    };
    let profile = gas_profile_for_wire_abi(meta.wire_abi);
    let has_singleton = meta.singleton_group != 0 && !meta.venue_anchor.to_address().is_zero();
    let warm_gas = if matches!(batching, TransactionBatching::Atomic) && has_singleton {
        u64::from(profile.warm_singleton_gas_units).min(cold_gas)
    } else {
        cold_gas
    };
    let asset_to_share = match meta.wire_abi {
        SwapWireAbi::PendleV4 => snapshot
            .csr
            .tokens_for_pool(hop.pool_id)
            .and_then(|tokens| tokens.get(1))
            .is_some_and(|&sy| sy == hop.token_in),
        SwapWireAbi::Erc4626Vault | SwapWireAbi::ConvexBooster => snapshot
            .csr
            .locator(hop.pool_id)
            .and_then(|loc| usize::try_from(loc.row_index).ok())
            .and_then(|row| snapshot.erc4626.asset_token.get(row))
            .is_some_and(|&asset| asset == hop.token_in),
        _ => false,
    };
    let da_bytes = u64::from(swap_calldata_bytes(
        meta.wire_abi,
        meta.protocol_id,
        asset_to_share,
    ));
    Some((warm_gas, da_bytes, has_singleton))
}

fn append_zero_tick_path_legs<const N: usize>(
    snapshot: &PoolSnapshot,
    chain: Chain,
    path: &CandidatePath,
    split_index: u8,
    out: &mut SmallVec<[SwapLeg; N]>,
) -> Option<()> {
    for &hop in &path.hops {
        let loc = snapshot.csr.locator(hop.pool_id)?;
        let pool_address = pool_address_in_snapshot(snapshot, hop.pool_id).ok()?;
        let token_in = token_id_to_asset(snapshot, chain, hop.token_in)?;
        let token_out = token_id_to_asset(snapshot, chain, hop.token_out)?;
        let estimated_gas = min_hop_gas_units(snapshot, hop.pool_id)?;
        out.push(SwapLeg {
            pool_id: hop.pool_id,
            pool_address,
            protocol_tag: loc.protocol_tag,
            protocol_id: resolved_protocol_id(snapshot, hop.pool_id, loc.protocol_tag),
            token_in,
            token_out,
            amount_in: U256::ONE,
            expected_amount_out: U256::ONE,
            min_amount_out: U256::ONE,
            estimated_gas,
            crossed_ticks: 0,
            split_index,
        });
    }
    Some(())
}

/// Computes the exact zero-tick execution fee in native wei for executing `path` alone.
///
/// Always satisfies `min_single_path_fee_wei <= actual_fee_wei` for every feasible swap size on
/// `path`, because crossed ticks only add non-negative step gas and every other term in
/// [`price_execution_layout`] depends only on path topology and pinned `GasContext`.
pub(crate) fn min_single_path_fee_wei(
    snapshot: &PoolSnapshot,
    chain: Chain,
    gas_ctx: GasContext,
    path: &CandidatePath,
) -> Option<U256> {
    if path.hops.is_empty() {
        return None;
    }
    let mut legs: SmallVec<[SwapLeg; 4]> = SmallVec::new();
    append_zero_tick_path_legs(snapshot, chain, path, 0, &mut legs)?;
    price_execution_layout(snapshot, gas_ctx, &legs)
        .ok()
        .map(|(_, fee)| fee)
}

#[derive(Clone, Copy)]
struct PathGasFloorMeta {
    index: usize,
    warm_gas: u64,
    atomic_bytes: u64,
    hop_count: u64,
    has_singleton: bool,
}

#[derive(Clone, Copy, Default)]
struct SuffixFloorBounds {
    min_atomic_bytes: u64,
    pair_min_atomic_bytes: u64,
    min_hop_count: u64,
    pair_min_hop_count: u64,
}

fn compute_suffix_floor_bounds(
    meta: &[PathGasFloorMeta],
) -> SmallVec<[SuffixFloorBounds; MAX_CANDIDATE_PATHS]> {
    let mut bounds: SmallVec<[SuffixFloorBounds; MAX_CANDIDATE_PATHS]> =
        core::iter::repeat_n(SuffixFloorBounds::default(), meta.len()).collect();
    let mut min1_bytes = u64::MAX;
    let mut min2_bytes = u64::MAX;
    let mut min1_hops = u64::MAX;
    let mut min2_hops = u64::MAX;

    for idx in (0..meta.len()).rev() {
        let Some(&m) = meta.get(idx) else {
            continue;
        };
        if m.atomic_bytes <= min1_bytes {
            min2_bytes = min1_bytes;
            min1_bytes = m.atomic_bytes;
        } else if m.atomic_bytes < min2_bytes {
            min2_bytes = m.atomic_bytes;
        }
        if m.hop_count <= min1_hops {
            min2_hops = min1_hops;
            min1_hops = m.hop_count;
        } else if m.hop_count < min2_hops {
            min2_hops = m.hop_count;
        }
        if let Some(slot) = bounds.get_mut(idx) {
            *slot = SuffixFloorBounds {
                min_atomic_bytes: min1_bytes,
                pair_min_atomic_bytes: min1_bytes.saturating_add(min2_bytes),
                min_hop_count: min1_hops,
                pair_min_hop_count: min1_hops.saturating_add(min2_hops),
            };
        }
    }
    bounds
}

fn optimistic_pair_fee_wei(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
    batching: TransactionBatching,
    calls_gas: u64,
    atomic_bytes: u64,
    hop_count: u64,
) -> Option<U256> {
    if matches!(batching, TransactionBatching::Atomic) {
        price_transactions(snapshot, gas_ctx, calls_gas, &[atomic_bytes])
            .ok()
            .map(|(_, f)| f)
    } else {
        let total_hops = usize::try_from(hop_count).unwrap_or(usize::MAX);
        if total_hops <= 8 {
            let zeros: SmallVec<[u64; 8]> = core::iter::repeat_n(0u64, total_hops).collect();
            price_transactions(snapshot, gas_ctx, calls_gas, &zeros)
                .ok()
                .map(|(_, f)| f)
        } else {
            None
        }
    }
}

fn evaluate_pair_zero_tick_fee(
    snapshot: &PoolSnapshot,
    chain: Chain,
    gas_ctx: GasContext,
    pi: &CandidatePath,
    pj: &CandidatePath,
    check_reverse: Option<TransactionBatching>,
    pair_legs: &mut SmallVec<[SwapLeg; 8]>,
) -> Option<U256> {
    pair_legs.clear();
    append_zero_tick_path_legs(snapshot, chain, pi, 0, pair_legs)?;
    append_zero_tick_path_legs(snapshot, chain, pj, 1, pair_legs)?;
    let (_, mut fee) = price_execution_layout(snapshot, gas_ctx, pair_legs).ok()?;
    if matches!(check_reverse, Some(TransactionBatching::Atomic)) {
        pair_legs.clear();
        append_zero_tick_path_legs(snapshot, chain, pj, 0, pair_legs)?;
        append_zero_tick_path_legs(snapshot, chain, pi, 1, pair_legs)?;
        let (_, fee_ji) = price_execution_layout(snapshot, gas_ctx, pair_legs).ok()?;
        fee = fee.min(fee_ji);
    }
    Some(fee)
}

fn build_path_gas_floor_meta(
    snapshot: &PoolSnapshot,
    batching: TransactionBatching,
    paths: &[CandidatePath],
) -> Option<SmallVec<[PathGasFloorMeta; MAX_CANDIDATE_PATHS]>> {
    let mut meta: SmallVec<[PathGasFloorMeta; MAX_CANDIDATE_PATHS]> = SmallVec::new();
    for (index, path) in paths.iter().enumerate() {
        if path.hops.is_empty() {
            return None;
        }
        let mut warm_gas = 0u64;
        let mut da_bytes = 0u64;
        let mut has_singleton = false;
        for &hop in &path.hops {
            let (hg, hb, hs) = min_warm_hop_gas_and_bytes(snapshot, hop, batching)?;
            warm_gas = warm_gas.saturating_add(hg);
            da_bytes = da_bytes.saturating_add(hb);
            has_singleton |= hs;
        }
        let hop_count = u64::try_from(path.hops.len()).ok()?;
        let atomic_bytes = da_bytes.saturating_add(hop_count.saturating_mul(96));
        meta.push(PathGasFloorMeta {
            index,
            warm_gas,
            atomic_bytes,
            hop_count,
            has_singleton,
        });
    }
    meta.sort_unstable_by_key(|m| (m.warm_gas, m.atomic_bytes, m.hop_count, m.index));
    Some(meta)
}

/// Computes an exact, mathematically sound lower bound `G_min_2` (in `gas_ctx.output_token_id`
/// units) on the discontinuous gas + L1 DA cost of ANY multi-leg split (`|S| >= 2` distinct
/// candidate paths from `paths`, zero crossed ticks).
///
/// Fails closed (`None`) when gas is not actively priced, when `paths.len() < 2`, when the
/// execution backend uses non-monotone `pipes_outputs` dynamic allowance stripping (`WeirollVm` /
/// `MakinaMachine`), or when any hop lacks exact zero-tick gas metadata.
pub(crate) fn compute_min_two_leg_gas_out_token(
    snapshot: &PoolSnapshot,
    pricer: &mut ResolvedGasPricer<'_>,
    chain: Chain,
    gas_ctx: GasContext,
    paths: &[CandidatePath],
) -> Option<U256> {
    if paths.len() < 2 || gas_ctx.pricing_mode != GasPricingMode::Priced {
        return None;
    }
    let backend = gas_ctx.execution_backend();
    if backend.pipes_outputs() {
        return None;
    }
    let atomic = !matches!(backend, ExecutionBackendKind::DirectHolderSequence);
    let batching = TransactionBatching::from(atomic);
    let meta = build_path_gas_floor_meta(snapshot, batching, paths)?;
    let suffix_bounds = compute_suffix_floor_bounds(&meta);

    let dispatch_gas = backend.dispatch_gas();
    let mut best_fee: Option<U256> = None;
    let mut pair_legs: SmallVec<[SwapLeg; 8]> = SmallVec::new();

    for i in 0..meta.len().saturating_sub(1) {
        let Some(&mi) = meta.get(i) else {
            break;
        };
        // Sound outer suffix lower bound over ALL remaining pairs `(a, b)` with `i <= a < b`:
        // `warm_gas` is monotone nondecreasing, and `suffix_bounds[i].pair_min_*` holds the exact
        // minimum sum of any two distinct remaining entries' calldata bytes / hop counts.
        if let Some(best) = best_fee
            && let Some(&next_m) = meta.get(i.saturating_add(1))
            && let Some(&outer_sb) = suffix_bounds.get(i)
        {
            let outer_calls_gas = dispatch_gas
                .saturating_add(mi.warm_gas)
                .saturating_add(next_m.warm_gas);
            let outer_lb = optimistic_pair_fee_wei(
                snapshot,
                gas_ctx,
                batching,
                outer_calls_gas,
                outer_sb.pair_min_atomic_bytes,
                outer_sb.pair_min_hop_count,
            );
            if outer_lb.is_some_and(|lb| lb >= best) {
                break;
            }
        }
        let Some(pi) = paths.get(mi.index) else {
            continue;
        };
        for j in i.saturating_add(1)..meta.len() {
            let Some(&mj) = meta.get(j) else {
                break;
            };
            if let Some(best) = best_fee
                && let Some(&sb) = suffix_bounds.get(j)
            {
                let opt_calls_gas = dispatch_gas
                    .saturating_add(mi.warm_gas)
                    .saturating_add(mj.warm_gas);
                // 1. Valid suffix lower bound over all `k >= j` (uses `suffix_bounds[j]` so a
                //    later path with higher `warm_gas` but smaller `atomic_bytes` / `hop_count`
                //    can NEVER be skipped). Safe to `break` when `>= best`.
                let suffix_lb = optimistic_pair_fee_wei(
                    snapshot,
                    gas_ctx,
                    batching,
                    opt_calls_gas,
                    mi.atomic_bytes.saturating_add(sb.min_atomic_bytes),
                    mi.hop_count.saturating_add(sb.min_hop_count),
                );
                if suffix_lb.is_some_and(|lb| lb >= best) {
                    break;
                }
                // 2. Pair-specific lower bound for `(i, j)` only: safe to `continue` when `>= best`.
                let stricter_pair = (atomic && mj.atomic_bytes > sb.min_atomic_bytes)
                    || (!atomic && mj.hop_count > sb.min_hop_count);
                if stricter_pair {
                    let pair_lb = optimistic_pair_fee_wei(
                        snapshot,
                        gas_ctx,
                        batching,
                        opt_calls_gas,
                        mi.atomic_bytes.saturating_add(mj.atomic_bytes),
                        mi.hop_count.saturating_add(mj.hop_count),
                    );
                    if pair_lb.is_some_and(|lb| lb >= best) {
                        continue;
                    }
                }
            }

            let Some(pj) = paths.get(mj.index) else {
                continue;
            };
            // If both paths touch a singleton group, check reverse order in case cold/warm
            // `base_gas_units` differ across the two legs.
            let check_reverse = (mi.has_singleton && mj.has_singleton).then_some(batching);
            let pair_fee = evaluate_pair_zero_tick_fee(
                snapshot,
                chain,
                gas_ctx,
                pi,
                pj,
                check_reverse,
                &mut pair_legs,
            )?;
            best_fee = Some(best_fee.map_or(pair_fee, |prev| prev.min(pair_fee)));
        }
    }

    let min_fee_wei = best_fee?;
    if min_fee_wei.is_zero() {
        return Some(U256::ZERO);
    }
    pricer
        .convert_wei_to_token_units_ceil(min_fee_wei, gas_ctx.output_token_id)
        .ok()
}

/// Computes `ceil(val * num / den)` over `U512`, returning `None` on division by zero or
/// 256-bit overflow.
fn u256_scale_u512_ceil(val: U256, num: U512, den: U512) -> Option<U256> {
    if val.is_zero() || num.is_zero() {
        return Some(U256::ZERO);
    }
    let out_512 = mul_div_u512(u256_to_u512(val), num, den, Rounding::Up).ok()?;
    u512_to_u256(out_512).ok()
}

/// Applies an exact, mathematically sound concave affine upper bound
/// `out(x) <= rate_ub * x + slack` for one directed hop `(pool_id, token_in -> token_out)`
/// across `(val_ub, slack_ub)` in pure checked `U256`/`U512` arithmetic (zero floats!).
///
/// Fails closed (`None`) for any pool kind, flavor, hook policy, metapool, zero reserve, or
/// arithmetic overflow where a strict concave upper tangent is not mathematically guaranteed.
#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive dispatch over proven-concave pool kinds with exact U512 upper tangents"
)]
fn apply_concave_hop_upper_bound(
    snapshot: &PoolSnapshot,
    hop: PathHop,
    val_ub: U256,
    slack_ub: U256,
) -> Option<(U256, U256)> {
    let loc = snapshot.csr.locator(hop.pool_id)?;
    if loc.flags.contains(PoolFlags::PAUSED) {
        return None;
    }
    let tokens = snapshot.csr.tokens_for_pool(hop.pool_id)?;
    let idx_in = tokens.iter().position(|&t| t == hop.token_in)?;
    let idx_out = tokens.iter().position(|&t| t == hop.token_out)?;
    if idx_in == idx_out {
        return None;
    }
    let row = usize::try_from(loc.row_index).ok()?;
    let ppm_u512 = u256_to_u512(PPM_DENOM);

    match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            if tokens.len() != 2 {
                return None;
            }
            let r0 = U256::from(*snapshot.uni_v2.reserve0.get(row)?);
            let r1 = U256::from(*snapshot.uni_v2.reserve1.get(row)?);
            let flavor = snapshot.uni_v2.flavor_at(row)?;
            let (eff_r0, eff_r1) = match flavor {
                UniV2Flavor::Standard | UniV2Flavor::AsymmetricFee => (r0, r1),
                UniV2Flavor::FraxswapTwamm => {
                    let (off0, off1) = snapshot.uni_v2.twamm_offsets_at(row);
                    (
                        apply_twamm_virtual_offset(r0, off0).ok()?,
                        apply_twamm_virtual_offset(r1, off1).ok()?,
                    )
                }
            };
            let (res_in, res_out, fee_ppm) = if idx_in == 0 {
                (eff_r0, eff_r1, snapshot.uni_v2.fee_ppm_01_at(row)?)
            } else {
                (eff_r1, eff_r0, snapshot.uni_v2.fee_ppm_10_at(row)?)
            };
            if res_in.is_zero() || res_out.is_zero() || fee_ppm >= 1_000_000 {
                return None;
            }
            let fee_factor = U512::from(1_000_000u32.checked_sub(fee_ppm)?);
            let num = u256_to_u512(res_out).checked_mul(fee_factor)?;
            let den = u256_to_u512(res_in).checked_mul(ppm_u512)?;
            Some((
                u256_scale_u512_ceil(val_ub, num, den)?,
                u256_scale_u512_ceil(slack_ub, num, den)?,
            ))
        }
        PoolKindTag::AeroV2 => {
            if tokens.len() != 2 {
                return None;
            }
            let curve_kind = snapshot.aero_v2.curve_kind.get(row).copied()?;
            let r0 = snapshot.aero_v2.reserve0.get(row)?.to_u256();
            let r1 = snapshot.aero_v2.reserve1.get(row)?.to_u256();
            let dec0 = snapshot.aero_v2.dec0_scale.get(row)?.to_u256();
            let dec1 = snapshot.aero_v2.dec1_scale.get(row)?.to_u256();
            let fee_ppm = snapshot.aero_v2.replay_fee_ppm(row)?;
            let (res_in, res_out, dec_in, dec_out) = if idx_in == 0 {
                (r0, r1, dec0, dec1)
            } else {
                (r1, r0, dec1, dec0)
            };
            if res_in.is_zero()
                || res_out.is_zero()
                || dec_in.is_zero()
                || dec_out.is_zero()
                || fee_ppm >= 1_000_000
            {
                return None;
            }
            let fee_factor = U512::from(1_000_000u32.checked_sub(fee_ppm)?);
            match curve_kind {
                SolidlyCurveKind::Volatile => {
                    let num = u256_to_u512(res_out).checked_mul(fee_factor)?;
                    let den = u256_to_u512(res_in).checked_mul(ppm_u512)?;
                    // Solidly floors `fee_paid`, so `dx_net = ceil(dx * (1 - f)) <= dx*(1-f) + 1`.
                    let hop_slack = u256_scale_u512_ceil(
                        U256::ONE,
                        u256_to_u512(res_out),
                        u256_to_u512(res_in),
                    )?;
                    let next_val = u256_scale_u512_ceil(val_ub, num, den)?;
                    let next_slack =
                        u256_scale_u512_ceil(slack_ub, num, den)?.checked_add(hop_slack)?;
                    Some((next_val, next_slack))
                }
                SolidlyCurveKind::Stable => {
                    // Fail closed on sub-1.0 normalized reserves where WAD Newton loses precision.
                    let x_norm = mul_div_down(res_in, WAD_U256, dec_in).ok()?;
                    let y_norm = mul_div_down(res_out, WAD_U256, dec_out).ok()?;
                    if x_norm < WAD_U256 || y_norm < WAD_U256 {
                        return None;
                    }
                    // Exact derivative of `x^3*y + y^3*x = k`: M(x, y) = (3*x^2*y + y^3)/(x^3 + 3*x*y^2).
                    let x512 = u256_to_u512(x_norm);
                    let y512 = u256_to_u512(y_norm);
                    let x2 = x512.checked_mul(x512)?;
                    let y2 = y512.checked_mul(y512)?;
                    let three = U512::from(3u64);
                    let m_num = x2.checked_mul(three)?.checked_add(y2)?.checked_mul(y512)?;
                    let m_den = y2.checked_mul(three)?.checked_add(x2)?.checked_mul(x512)?;
                    if m_den.is_zero() {
                        return None;
                    }
                    let apply_stable = |v: U256| -> Option<U256> {
                        let after_fee = u256_scale_u512_ceil(v, fee_factor, ppm_u512)?;
                        let after_slope = u256_scale_u512_ceil(after_fee, m_num, m_den)?;
                        u256_scale_u512_ceil(
                            after_slope,
                            u256_to_u512(dec_out),
                            u256_to_u512(dec_in),
                        )
                    };
                    // Slack absorbs 1 input wei of floored fee + 4 WAD units of `stable_k_wad` truncation.
                    let one_in_out_norm = u256_scale_u512_ceil(
                        WAD_U256,
                        m_num,
                        m_den.checked_mul(u256_to_u512(dec_in))?,
                    )
                    .or_else(|| {
                        let norm_1 = u256_scale_u512_ceil(
                            U256::ONE,
                            u256_to_u512(WAD_U256),
                            u256_to_u512(dec_in),
                        )?;
                        u256_scale_u512_ceil(norm_1, m_num, m_den)
                    })?;
                    let hop_slack = u256_scale_u512_ceil(
                        one_in_out_norm.checked_add(U256::from(4u64))?,
                        u256_to_u512(dec_out),
                        u256_to_u512(WAD_U256),
                    )?;
                    let next_val = apply_stable(val_ub)?;
                    let next_slack = apply_stable(slack_ub)?.checked_add(hop_slack)?;
                    Some((next_val, next_slack))
                }
            }
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4 => {
            if tokens.len() != 2 {
                return None;
            }
            let direction = if idx_in == 0 {
                SwapDirection::ZeroForOne
            } else {
                SwapDirection::OneForZero
            };
            let (clmm, fee_ppm) = match loc.protocol_tag {
                PoolKindTag::UniV3 => {
                    let clmm = &snapshot.uni_v3;
                    let fee = clmm_concave_fee_ppm(clmm, row, direction)?;
                    (clmm, fee)
                }
                PoolKindTag::AeroCl => {
                    let clmm = &snapshot.aero_cl;
                    let fee = clmm_concave_fee_ppm(clmm, row, direction)?;
                    (clmm, fee)
                }
                PoolKindTag::UniV4 => {
                    let policy = snapshot.uni_v4.hook_policy.get(row).copied()?;
                    if policy != HookPolicy::Hookless {
                        return None;
                    }
                    let lp_fee = snapshot.uni_v4.live_lp_fee_ppm_at(row)?;
                    let proto_fee = if idx_in == 0 {
                        snapshot
                            .uni_v4
                            .protocol_fee_01_ppm
                            .get(row)
                            .copied()
                            .unwrap_or(0)
                    } else {
                        snapshot
                            .uni_v4
                            .protocol_fee_10_ppm
                            .get(row)
                            .copied()
                            .unwrap_or(0)
                    };
                    let fee = composite_fee_lower_bound_ppm(proto_fee, lp_fee)?;
                    (&snapshot.uni_v4.clmm, fee)
                }
                _ => return None,
            };
            if fee_ppm >= 1_000_000 {
                return None;
            }
            let sqrt_p = clmm.sqrt_price_x96.get(row)?.to_u256();
            if sqrt_p < MIN_SQRT_RATIO || sqrt_p > MAX_SQRT_RATIO {
                return None;
            }
            let fee_factor = U512::from(1_000_000u32.checked_sub(fee_ppm)?);
            let sp512 = u256_to_u512(sqrt_p);
            let p_x192 = sp512.checked_mul(sp512)?;
            let apply_clmm = |v: U256| -> Option<U256> {
                if v.is_zero() {
                    return Some(U256::ZERO);
                }
                let after_fee = u256_scale_u512_ceil(v, fee_factor, ppm_u512)?;
                if idx_in == 0 {
                    // ZeroForOne: out <= after_fee * sqrt_p^2 / 2^192
                    let shifted =
                        mul_shr_u512(u256_to_u512(after_fee), p_x192, 192, Rounding::Up).ok()?;
                    u512_to_u256(shifted).ok()
                } else {
                    // OneForZero: out <= after_fee * 2^192 / sqrt_p^2
                    let q192 = U512::from(1u64).checked_shl(192)?;
                    u256_scale_u512_ceil(after_fee, q192, p_x192)
                }
            };
            Some((apply_clmm(val_ub)?, apply_clmm(slack_ub)?))
        }
        PoolKindTag::Balancer => {
            let flavor = snapshot.balancer.flavor_at(row)?;
            let range = snapshot.balancer.token_range.get(row).copied()?;
            let start = usize::try_from(range.start).ok()?;
            let len = usize::try_from(range.len).ok()?;
            let end = start.checked_add(len)?;
            let balances = snapshot.balancer.balances.get(start..end)?;
            let scales = snapshot.balancer.scaling_factors.get(start..end)?;
            let fee_wad = *snapshot.balancer.swap_fee_wad.get(row)?;
            if U256::from(fee_wad) >= WAD_U256 {
                return None;
            }
            let fee_keep = u256_to_u512(WAD_U256.checked_sub(U256::from(fee_wad))?);
            let wad_512 = u256_to_u512(WAD_U256);

            match flavor {
                BalancerFlavor::Weighted => {
                    let weights = snapshot.balancer.weights_wad.get(start..end)?;
                    let bal_in = balances.get(idx_in)?.to_u256();
                    let bal_out = balances.get(idx_out)?.to_u256();
                    let w_in = weights.get(idx_in)?.to_u256();
                    let w_out = weights.get(idx_out)?.to_u256();
                    let scale_in = scales.get(idx_in)?.to_u256();
                    let scale_out = scales.get(idx_out)?.to_u256();
                    if bal_in.is_zero()
                        || bal_out.is_zero()
                        || w_in.is_zero()
                        || w_out.is_zero()
                        || scale_in.is_zero()
                        || scale_out.is_zero()
                    {
                        return None;
                    }
                    let b_in = mul_div_down(bal_in, scale_in, WAD_U256).ok()?;
                    let b_out = mul_div_down(bal_out, scale_out, WAD_U256).ok()?;
                    if b_in.is_zero() || b_out.is_zero() {
                        return None;
                    }
                    let ratio_num = u256_to_u512(b_out).checked_mul(u256_to_u512(w_in))?;
                    let ratio_den = u256_to_u512(b_in).checked_mul(u256_to_u512(w_out))?;
                    let apply_bal = |v: U256| -> Option<U256> {
                        if v.is_zero() {
                            return Some(U256::ZERO);
                        }
                        let net = u256_scale_u512_ceil(v, fee_keep, wad_512)?;
                        let dx_s = u256_scale_u512_ceil(net, u256_to_u512(scale_in), wad_512)?;
                        let out_s = u256_scale_u512_ceil(dx_s, ratio_num, ratio_den)?;
                        u256_scale_u512_ceil(out_s, wad_512, u256_to_u512(scale_out))
                    };
                    Some((apply_bal(val_ub)?, apply_bal(slack_ub)?))
                }
                BalancerFlavor::ReClamm => {
                    if balances.len() != 2 || idx_in >= 2 || idx_out >= 2 {
                        return None;
                    }
                    let bal0 = balances.first()?.to_u256();
                    let bal1 = balances.get(1)?.to_u256();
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
                    let (eff_in, eff_out) = if idx_in == 0 {
                        (
                            u256_to_u512(bal0).checked_add(u256_to_u512(v0))?,
                            u256_to_u512(bal1).checked_add(u256_to_u512(v1))?,
                        )
                    } else {
                        (
                            u256_to_u512(bal1).checked_add(u256_to_u512(v1))?,
                            u256_to_u512(bal0).checked_add(u256_to_u512(v0))?,
                        )
                    };
                    if eff_in.is_zero() || eff_out.is_zero() {
                        return None;
                    }
                    let apply_rc = |v: U256| -> Option<U256> {
                        let net = u256_scale_u512_ceil(v, fee_keep, wad_512)?;
                        u256_scale_u512_ceil(net, eff_out, eff_in)
                    };
                    Some((apply_rc(val_ub)?, apply_rc(slack_ub)?))
                }
                BalancerFlavor::Stable | BalancerFlavor::StableSurge | BalancerFlavor::CowBPool => {
                    None
                }
            }
        }
        PoolKindTag::CurveNg => {
            // Exact 2-coin homogeneous concave upper tangent for V1Plain / StableNg (non-metapool).
            let flavor = snapshot.curve_ng.flavor_at(row)?;
            if !matches!(
                flavor,
                CurveStableFlavor::V1Plain | CurveStableFlavor::StableNg
            ) || snapshot.curve_ng.base_pool_id_at(row).is_some()
            {
                return None;
            }
            let range = snapshot.curve_ng.coin_range.get(row).copied()?;
            if range.len != 2 || idx_in >= 2 || idx_out >= 2 {
                return None;
            }
            let start = usize::try_from(range.start).ok()?;
            let end = start.checked_add(2)?;
            let balances = snapshot.curve_ng.balances.get(start..end)?;
            let rates = snapshot.curve_ng.stored_rates.get(start..end)?;
            let bal_in = balances.get(idx_in)?.to_u256();
            let bal_out = balances.get(idx_out)?.to_u256();
            let rate_in = rates.get(idx_in)?.to_u256();
            let rate_out = rates.get(idx_out)?.to_u256();
            let base_fee = *snapshot.curve_ng.fee.get(row)?;
            if bal_in.is_zero()
                || bal_out.is_zero()
                || rate_in.is_zero()
                || rate_out.is_zero()
                || U256::from(base_fee) >= CURVE_FEE_DENOM
            {
                return None;
            }
            let xp_in = mul_div_down(bal_in, rate_in, WAD_U256).ok()?;
            let xp_out = mul_div_down(bal_out, rate_out, WAD_U256).ok()?;
            if xp_in.is_zero() || xp_out.is_zero() {
                return None;
            }

            // For any 2-coin Curve StableSwap invariant `D(x_0, x_1)`, marginal rate `M(x_i, x_j)`
            // depends strictly monotonically on `x_j / x_i`:
            // - When `xp_in >= xp_out`: `M <= 1` unconditionally in O(1) (zero Newton solves!).
            // - When `xp_in < xp_out`: `M = (ann + a_prec * d_p / xp_in) / (ann + a_prec * d_p / xp_out)`.
            let (m_num, m_den) = if xp_in >= xp_out {
                (U512::ONE, U512::ONE)
            } else {
                let amp = ramped_a(
                    *snapshot.curve_ng.initial_a.get(row)?,
                    *snapshot.curve_ng.future_a.get(row)?,
                    *snapshot.curve_ng.initial_a_time.get(row)?,
                    *snapshot.curve_ng.future_a_time.get(row)?,
                    snapshot.header.timestamp,
                );
                let a_prec = snapshot.curve_ng.a_precision_at(row)?;
                let xp_pair = [xp_in, xp_out];
                let d_est = compute_d_with_precision(&xp_pair, amp, a_prec).ok()?;
                if d_est.is_zero() {
                    return None;
                }
                let d_ub = u256_to_u512(d_est.checked_add(U256::from(2u64))?);
                let two = U512::from(2u64);
                let ann = u256_to_u512(amp).checked_mul(two)?;
                let a_prec_512 = U512::from(a_prec);
                let step1 = mul_div_u512(
                    d_ub,
                    d_ub,
                    u256_to_u512(xp_in).checked_mul(two)?,
                    Rounding::Up,
                )
                .ok()?;
                let d_p_ub = mul_div_u512(
                    step1,
                    d_ub,
                    u256_to_u512(xp_out).checked_mul(two)?,
                    Rounding::Up,
                )
                .ok()?;
                let p_ub = d_p_ub.checked_mul(a_prec_512)?;
                let p_over_in_ub = div_ceil_u512(p_ub, u256_to_u512(xp_in)).ok()?;
                let p_over_out_lb = p_ub.checked_div(u256_to_u512(xp_out))?;
                (
                    ann.checked_add(p_over_in_ub)?,
                    ann.checked_add(p_over_out_lb)?,
                )
            };

            let fee_keep = u256_to_u512(CURVE_FEE_DENOM.checked_sub(U256::from(base_fee))?);
            let fee_den = u256_to_u512(CURVE_FEE_DENOM);
            let apply_curve = |v: U256| -> Option<U256> {
                if v.is_zero() {
                    return Some(U256::ZERO);
                }
                let in_s = u256_scale_u512_ceil(v, u256_to_u512(rate_in), u256_to_u512(WAD_U256))?;
                let gross_s = if m_num == m_den {
                    in_s
                } else {
                    u256_scale_u512_ceil(in_s, m_num, m_den)?
                };
                let net_s = u256_scale_u512_ceil(gross_s, fee_keep, fee_den)?;
                u256_scale_u512_ceil(net_s, u256_to_u512(WAD_U256), u256_to_u512(rate_out))
            };
            // Absorb up to 2 scaled units of Newton tolerance in `solve_curve_y`.
            let hop_slack = u256_scale_u512_ceil(
                U256::from(2u64),
                u256_to_u512(WAD_U256),
                u256_to_u512(rate_out),
            )?;
            let next_val = apply_curve(val_ub)?;
            let next_slack = apply_curve(slack_ub)?.checked_add(hop_slack)?;
            Some((next_val, next_slack))
        }
        PoolKindTag::ShiftedCp => {
            if tokens.len() != 2 {
                return None;
            }
            let flavor = snapshot.shifted_cp.flavor.get(row).copied()?;
            if !matches!(
                flavor,
                ShiftedFlavor::KyberDmm
                    | ShiftedFlavor::SmardexFictitious
                    | ShiftedFlavor::BancorV3
            ) {
                return None;
            }
            let real_r0 = snapshot.shifted_cp.real_r0.get(row)?.to_u256();
            let real_r1 = snapshot.shifted_cp.real_r1.get(row)?.to_u256();
            let (eff0, eff1) = if flavor == ShiftedFlavor::SmardexFictitious {
                let [f0, f1] = snapshot.shifted_cp.smardex_fictitious.get(row)?.as_ref()?;
                (u256_to_u512(f0.to_u256()), u256_to_u512(f1.to_u256()))
            } else {
                let v0 = snapshot.shifted_cp.virtual_r0.get(row)?.to_u256();
                let v1 = snapshot.shifted_cp.virtual_r1.get(row)?.to_u256();
                (
                    u256_to_u512(real_r0).checked_add(u256_to_u512(v0))?,
                    u256_to_u512(real_r1).checked_add(u256_to_u512(v1))?,
                )
            };
            let (eff_in, eff_out, real_out, fee_ppm) = if idx_in == 0 {
                (
                    eff0,
                    eff1,
                    real_r1,
                    *snapshot.shifted_cp.fee_ppm_01.get(row)?,
                )
            } else {
                (
                    eff1,
                    eff0,
                    real_r0,
                    *snapshot.shifted_cp.fee_ppm_10.get(row)?,
                )
            };
            if eff_in.is_zero() || eff_out.is_zero() || real_out.is_zero() || fee_ppm >= 1_000_000 {
                return None;
            }
            let fee_factor = U512::from(1_000_000u32.checked_sub(fee_ppm)?);
            let apply_shifted = |v: U256| -> Option<U256> {
                let after_fee = u256_scale_u512_ceil(v, fee_factor, ppm_u512)?;
                u256_scale_u512_ceil(after_fee, eff_out, eff_in)
            };
            Some((apply_shifted(val_ub)?, apply_shifted(slack_ub)?))
        }
        PoolKindTag::Erc4626 => {
            let mode = snapshot.erc4626.mode_at(row)?;
            if !matches!(
                mode,
                WrapperMode::Standard4626 | WrapperMode::OneWayMintOnly | WrapperMode::LinearRate
            ) {
                return None;
            }
            let asset_tok = *snapshot.erc4626.asset_token.get(row)?;
            let share_tok = *snapshot.erc4626.share_token.get(row)?;
            let pause = snapshot
                .erc4626
                .pause_state
                .get(row)
                .copied()
                .unwrap_or(VaultPauseState::Active);
            let total_assets = snapshot.erc4626.total_assets.get(row)?.to_u256();
            let total_supply = snapshot.erc4626.total_supply.get(row)?.to_u256();

            let (rate_num, rate_den, fee_bps) =
                if hop.token_in == asset_tok && hop.token_out == share_tok {
                    if matches!(
                        pause,
                        VaultPauseState::FullyPaused | VaultPauseState::DepositsPaused
                    ) {
                        return None;
                    }
                    let fee_bps = *snapshot.erc4626.entry_fee_bps.get(row)?;
                    if total_supply.is_zero() && total_assets.is_zero() {
                        (U512::ONE, U512::ONE, fee_bps)
                    } else if total_supply.is_zero() {
                        (
                            U512::ONE,
                            u256_to_u512(total_assets).checked_add(U512::ONE)?,
                            fee_bps,
                        )
                    } else if total_assets.is_zero() {
                        return None;
                    } else {
                        (
                            u256_to_u512(total_supply),
                            u256_to_u512(total_assets),
                            fee_bps,
                        )
                    }
                } else if hop.token_in == share_tok && hop.token_out == asset_tok {
                    if matches!(
                        pause,
                        VaultPauseState::FullyPaused | VaultPauseState::RedemptionsPaused
                    ) {
                        return None;
                    }
                    // Only linear/1:1 redeem is guaranteed non-increasing across repeated redemptions.
                    if mode != WrapperMode::LinearRate && total_assets != total_supply {
                        return None;
                    }
                    let fee_bps = *snapshot.erc4626.exit_fee_bps.get(row)?;
                    if total_supply.is_zero() && total_assets.is_zero() {
                        (U512::ONE, U512::ONE, fee_bps)
                    } else if total_supply.is_zero() || total_assets.is_zero() {
                        return None;
                    } else {
                        (
                            u256_to_u512(total_assets),
                            u256_to_u512(total_supply),
                            fee_bps,
                        )
                    }
                } else {
                    return None;
                };
            if u32::from(fee_bps) >= 10_000 {
                return None;
            }
            let keep_bps = U512::from(10_000u32.checked_sub(u32::from(fee_bps))?);
            let bps_den = u256_to_u512(BPS_DENOM);
            let apply_vault = |v: U256| -> Option<U256> {
                let after_fee = u256_scale_u512_ceil(v, keep_bps, bps_den)?;
                u256_scale_u512_ceil(after_fee, rate_num, rate_den)
            };
            Some((apply_vault(val_ub)?, apply_vault(slack_ub)?))
        }
        PoolKindTag::Pendle
        | PoolKindTag::CurveCrypto
        | PoolKindTag::GyroElliptic
        | PoolKindTag::DiscreteBin
        | PoolKindTag::ProactivePmm => None,
    }
}

fn clmm_concave_fee_ppm(
    clmm: &hpm_pool_state::ClmmSoA,
    row: usize,
    direction: SwapDirection,
) -> Option<u32> {
    match clmm.flavor_at(row)? {
        ClmmFlavor::UniV3Q96 | ClmmFlavor::AmbientL => clmm.replay_fee_ppm(row),
        ClmmFlavor::AlgebraDynFee => {
            let (lp_fee, proto_fee) = match direction {
                SwapDirection::ZeroForOne => (
                    clmm.replay_fee_ppm(row)?,
                    clmm.protocol_fee_01_ppm.get(row).copied().unwrap_or(0),
                ),
                SwapDirection::OneForZero => (
                    clmm.replay_fee_otz_ppm(row)?,
                    clmm.protocol_fee_10_ppm.get(row).copied().unwrap_or(0),
                ),
            };
            composite_fee_lower_bound_ppm(proto_fee, lp_fee)
        }
        ClmmFlavor::EkuboQ128 => None,
    }
}

/// Conservative lower bound on composite `(protocol_ppm, lp_ppm)` fee so `(1 - fee_lb/1e6)` is
/// guaranteed `>= (1 - protocol_ppm/1e6) * (1 - lp_ppm/1e6)`.
fn composite_fee_lower_bound_ppm(protocol_ppm: u32, lp_ppm: u32) -> Option<u32> {
    if protocol_ppm >= 1_000_000 || lp_ppm >= 1_000_000 {
        return None;
    }
    let overlap_ceil = u64::from(protocol_ppm)
        .checked_mul(u64::from(lp_ppm))?
        .div_ceil(1_000_000);
    let overlap_u32 = u32::try_from(overlap_ceil).ok()?;
    protocol_ppm.checked_add(lp_ppm)?.checked_sub(overlap_u32)
}

/// Computes an exact integer concave upper bound `U_gross` on the total gross output achievable
/// by ANY multi-leg split of `amount_in` (up to `max_splits` legs) over `paths`.
///
/// Fails closed (`None`) if any pool is traversed in conflicting directions across `paths` or if
/// any hop belongs to a pool kind/flavor without a proven closed-form concave upper tangent.
pub(crate) fn compute_concave_gross_upper_bound(
    snapshot: &PoolSnapshot,
    paths: &[CandidatePath],
    amount_in: U256,
    max_splits: u8,
) -> Option<U256> {
    if paths.len() < 2 || amount_in.is_zero() || max_splits < 2 {
        return None;
    }
    // Require unidirectional pool usage across all candidate paths so sequential execution on any
    // shared pool only shifts price adversely (preserving concave spot upper tangents).
    let mut pool_dirs: SmallVec<[(PoolId, TokenId, TokenId); 64]> = SmallVec::new();
    for path in paths {
        if path.hops.is_empty() {
            return None;
        }
        for &hop in &path.hops {
            if let Some(&(_, prev_in, prev_out)) =
                pool_dirs.iter().find(|&&(pid, _, _)| pid == hop.pool_id)
            {
                if prev_in != hop.token_in || prev_out != hop.token_out {
                    return None;
                }
            } else {
                pool_dirs.push((hop.pool_id, hop.token_in, hop.token_out));
            }
        }
    }

    let mut max_val = U256::ZERO;
    let mut max_slack = U256::ZERO;
    for path in paths {
        let mut val_ub = amount_in;
        let mut slack_ub = U256::ZERO;
        for &hop in &path.hops {
            (val_ub, slack_ub) = apply_concave_hop_upper_bound(snapshot, hop, val_ub, slack_ub)?;
        }
        max_val = max_val.max(val_ub);
        max_slack = max_slack.max(slack_ub);
    }

    let split_cap = U256::from(max_splits.clamp(1, 6));
    max_val.checked_add(max_slack.checked_mul(split_cap)?)
}

/// Returns `true` iff the top `required_finalists` distinct floor-satisfying `k = 1` single-path
/// incumbents in `singles` are mathematically guaranteed to strictly beat EVERY possible
/// multi-leg split (`|S| >= 2`) in [`cmp_candidates`].
pub(crate) fn certify_single_path_optimality(
    singles: &SinglePathIncumbentEval,
    required_finalists: usize,
    min_enforceable_floor: U256,
    u_gross: U256,
    g_min_2: U256,
) -> bool {
    if required_finalists == 0 || singles.evaluated.len() < required_finalists {
        return false;
    }
    let mut order: SmallVec<[usize; MAX_CANDIDATE_PATHS]> = (0..singles.evaluated.len()).collect();
    order.sort_by(
        |&a, &b| match (singles.evaluated.get(a), singles.evaluated.get(b)) {
            (Some(ea), Some(eb)) => cmp_candidates(ea, eb),
            _ => core::cmp::Ordering::Equal,
        },
    );

    let mut accepted: SmallVec<[usize; 8]> = SmallVec::new();
    for idx in order {
        let Some(cand) = singles.evaluated.get(idx) else {
            continue;
        };
        if cand.replay.total_min_amount_out < min_enforceable_floor {
            continue;
        }
        if accepted.iter().any(|&prev_idx| {
            singles
                .evaluated
                .get(prev_idx)
                .is_some_and(|prev| same_leg_signature(prev, cand))
        }) {
            continue;
        }
        accepted.push(idx);
        if accepted.len() >= required_finalists {
            break;
        }
    }

    if accepted.len() < required_finalists {
        return false;
    }
    let Some(&threshold_idx) = accepted.get(required_finalists.saturating_sub(1)) else {
        return false;
    };
    let Some(threshold) = singles.evaluated.get(threshold_idx) else {
        return false;
    };

    // Exact signed net-output dominance matching `cmp_candidates`:
    //   threshold.out - threshold.gas > U_gross - G_min_2
    //   <=> threshold.out + G_min_2 > U_gross + threshold.gas
    widen(threshold.replay.total_amount_out)
        .checked_add(widen(g_min_2))
        .zip(widen(u_gross).checked_add(widen(threshold.gas_cost_out_token)))
        .is_some_and(|(lhs, rhs)| lhs > rhs)
}

pub(crate) fn same_topology(a: &[SwapLeg], b: &[SwapLeg]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).enumerate().all(|(index, (la, lb))| {
            let previous = index.checked_sub(1);
            let same_split = |legs: &[SwapLeg], leg: &SwapLeg| {
                previous
                    .and_then(|i| legs.get(i))
                    .is_some_and(|prev| prev.split_index == leg.split_index)
            };
            la.pool_id == lb.pool_id
                && la.token_in == lb.token_in
                && la.token_out == lb.token_out
                && same_split(a, la) == same_split(b, lb)
        })
}

/// Reference notional (`1e15 wei` = 0.001 ETH) used to price small rollup fees that round to 0.
const GAS_PROBE_REF_WEI: U256 = U256::from_limbs([1_000_000_000_000_000u64, 0, 0, 0]);
const GAS_PROBE_REF_WEI_U128: u128 = 1_000_000_000_000_000;
const INLINE_TOKEN_CACHE_CAP: usize = 16;

#[inline]
fn u256_to_u128_opt(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    if (l2 | l3) == 0 {
        Some(u128::from(l0) | (u128::from(l1) << 64))
    } else {
        None
    }
}

#[inline]
fn u256_to_u64_opt(v: U256) -> Option<u64> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    ((l1 | l2 | l3) == 0).then_some(l0)
}

#[inline]
fn u128_to_limbs(v: u128) -> [u64; 2] {
    [
        u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0),
        u64::try_from(v >> 64).unwrap_or(0),
    ]
}

#[inline]
fn limbs_to_u128(limbs: [u64; 2]) -> u128 {
    u128::from(limbs[0]) | (u128::from(limbs[1]) << 64)
}

enum FastGasPoolQuote {
    Quoted(u128),
    Rejected,
    Fallback,
}

/// Fast exact `u128` quote helper for standard/asymmetric-fee `UniV2` gas pools (`source -> target`),
/// returning `(res_in, res_out, fee_ppm)` once so cold tokens can evaluate BOTH `GAS_PROBE_REF_WEI`
/// and `total_wei` in a single `SoA` read.
#[inline]
fn try_load_fast_univ2_gas_pool(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    source: TokenId,
    target: TokenId,
) -> FastGasPoolParams {
    if source == target {
        return FastGasPoolParams::Rejected;
    }
    let Some(loc) = snapshot.csr.locator(pool_id) else {
        return FastGasPoolParams::Fallback;
    };
    if loc.protocol_tag != PoolKindTag::UniV2 {
        return FastGasPoolParams::Fallback;
    }
    if loc.flags.contains(PoolFlags::PAUSED) {
        return FastGasPoolParams::Rejected;
    }
    let Some([t0, t1]) = snapshot.csr.tokens_for_pool(pool_id) else {
        return FastGasPoolParams::Fallback;
    };
    let zero_for_one = if *t0 == source && *t1 == target {
        true
    } else if *t1 == source && *t0 == target {
        false
    } else {
        return FastGasPoolParams::Rejected;
    };
    let Ok(row) = usize::try_from(loc.row_index) else {
        return FastGasPoolParams::Fallback;
    };
    let flavor = snapshot
        .uni_v2
        .flavor_at(row)
        .unwrap_or(UniV2Flavor::Standard);
    if !matches!(flavor, UniV2Flavor::Standard | UniV2Flavor::AsymmetricFee) {
        return FastGasPoolParams::Fallback;
    }
    let (Some(&r0), Some(&r1)) = (
        snapshot.uni_v2.reserve0.get(row),
        snapshot.uni_v2.reserve1.get(row),
    ) else {
        return FastGasPoolParams::Fallback;
    };
    if r0 == 0 || r1 == 0 {
        return FastGasPoolParams::Rejected;
    }
    let (Some(fee_ppm_01), Some(fee_ppm_10)) = (
        snapshot.uni_v2.fee_ppm_01_at(row),
        snapshot.uni_v2.fee_ppm_10_at(row),
    ) else {
        return FastGasPoolParams::Fallback;
    };
    let (res_in, res_out, fee_ppm) = if zero_for_one {
        (r0, r1, fee_ppm_01)
    } else {
        (r1, r0, fee_ppm_10)
    };
    if fee_ppm >= 1_000_000 {
        return FastGasPoolParams::Rejected;
    }
    FastGasPoolParams::Ready {
        res_in,
        res_out,
        fee_ppm,
    }
}

enum FastGasPoolParams {
    Ready {
        res_in: u128,
        res_out: u128,
        fee_ppm: u32,
    },
    Rejected,
    Fallback,
}

#[inline]
fn eval_fast_univ2_gas_amount(
    res_in: u128,
    res_out: u128,
    fee_ppm: u32,
    amount_in: u128,
) -> FastGasPoolQuote {
    if amount_in == 0 {
        return FastGasPoolQuote::Rejected;
    }
    if res_in.checked_add(amount_in).is_none() {
        return FastGasPoolQuote::Fallback;
    }
    let (num_lhs, denom) = if fee_ppm == 0 {
        let Some(d) = res_in.checked_add(amount_in) else {
            return FastGasPoolQuote::Fallback;
        };
        (amount_in, d)
    } else {
        let (fee_num, fee_den) = match fee_ppm {
            3_000 => (997u128, 1_000u128),
            2_500 => (399u128, 400u128),
            2_000 => (499u128, 500u128),
            500 => (1_999u128, 2_000u128),
            _ => (
                u128::from(1_000_000u32.saturating_sub(fee_ppm)),
                1_000_000u128,
            ),
        };
        let Some(amt_with_fee) = amount_in.checked_mul(fee_num) else {
            return FastGasPoolQuote::Fallback;
        };
        let Some(res_in_scaled) = res_in.checked_mul(fee_den) else {
            return FastGasPoolQuote::Fallback;
        };
        let Some(d) = res_in_scaled.checked_add(amt_with_fee) else {
            return FastGasPoolQuote::Fallback;
        };
        (amt_with_fee, d)
    };
    let out = if let Some(prod) = num_lhs.checked_mul(res_out) {
        let Some(q) = prod.checked_div(denom) else {
            return FastGasPoolQuote::Fallback;
        };
        q
    } else {
        let Ok(q) = mul_div_floor_u128(num_lhs, res_out, denom) else {
            return FastGasPoolQuote::Fallback;
        };
        q
    };
    if out >= res_out {
        return FastGasPoolQuote::Rejected;
    }
    FastGasPoolQuote::Quoted(out)
}

#[inline]
fn try_fast_univ2_gas_pool_quote(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    source: TokenId,
    target: TokenId,
    amount_in: u128,
) -> FastGasPoolQuote {
    match try_load_fast_univ2_gas_pool(snapshot, pool_id, source, target) {
        FastGasPoolParams::Ready {
            res_in,
            res_out,
            fee_ppm,
        } => eval_fast_univ2_gas_amount(res_in, res_out, fee_ppm, amount_in),
        FastGasPoolParams::Rejected => FastGasPoolQuote::Rejected,
        FastGasPoolParams::Fallback => FastGasPoolQuote::Fallback,
    }
}

#[inline]
fn quote_gas_pool_amount_out(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    source: TokenId,
    target: TokenId,
    amount_in: U256,
) -> Option<U256> {
    if let Some(amt_u128) = u256_to_u128_opt(amount_in) {
        match try_fast_univ2_gas_pool_quote(snapshot, pool_id, source, target, amt_u128) {
            FastGasPoolQuote::Quoted(out) => return Some(U256::from(out)),
            FastGasPoolQuote::Rejected => return None,
            FastGasPoolQuote::Fallback => {}
        }
    }
    hpm_protocols::math::quote_pool_swap(snapshot, pool_id, source, target, amount_in)
        .ok()
        .map(|q| q.amount_out)
}

#[derive(Clone, Copy, Debug)]
enum CompactGasRate {
    Identity,
    MissingToken,
    HintOnly,
    /// Fast path when a single verified pool (either native or wrapped) serves this token and its
    /// `1e15 wei` reference probe output fits in `u128` (`[0, 0]` encodes `None` / zero output).
    SinglePool {
        source: TokenId,
        pool: PoolId,
        ref_probe_out_limbs: [u64; 2],
    },
    /// Rare fallback when both native & wrapped pools exist or `ref_probe_out > u128::MAX`.
    FullFallback,
}

#[derive(Clone, Copy, Debug)]
struct ResolvedTokenEntry {
    rate: CompactGasRate,
    /// Cached most recent `(total_wei, out)` when `0 < total_wei <= u64::MAX` and
    /// `out <= u128::MAX` (stored as align-8 limbs so each cache entry is compact).
    last_wei: u64,
    last_out_limbs: [u64; 2],
}

impl ResolvedTokenEntry {
    #[inline]
    const fn new(rate: CompactGasRate) -> Self {
        Self {
            rate,
            last_wei: 0,
            last_out_limbs: [0, 0],
        }
    }

    #[inline]
    fn lookup_quote(&self, total_wei: U256) -> Option<U256> {
        if self.last_wei != 0 && u256_to_u64_opt(total_wei) == Some(self.last_wei) {
            Some(U256::from(limbs_to_u128(self.last_out_limbs)))
        } else {
            None
        }
    }

    #[inline]
    fn record_quote(&mut self, total_wei: U256, out: U256) {
        if let Some(wei_u64) = u256_to_u64_opt(total_wei)
            && wei_u64 != 0
            && let Some(out_u128) = u256_to_u128_opt(out)
        {
            self.last_wei = wei_u64;
            self.last_out_limbs = u128_to_limbs(out_u128);
        }
    }
}

/// Non-indexed gas-pool choices for the portfolio's base currency. All prefixes
/// price gas against the same immutable snapshot, independently of their swaps.
/// Only the chosen pool IDs (including misses) are shared, never quotes.
#[derive(Debug)]
pub(super) struct PortfolioGasPools<'a> {
    snapshot: &'a PoolSnapshot,
    selection: std::sync::OnceLock<BasePoolSelection>,
}

#[derive(Clone, Copy, Debug)]
struct BasePoolSelection {
    token: TokenId,
    native: Option<(TokenId, PoolId)>,
    wrapped: Option<(TokenId, PoolId)>,
}

impl<'a> PortfolioGasPools<'a> {
    pub(super) const fn new(snapshot: &'a PoolSnapshot) -> Self {
        Self {
            snapshot,
            selection: std::sync::OnceLock::new(),
        }
    }

    pub(super) const fn snapshot(&self) -> &'a PoolSnapshot {
        self.snapshot
    }

    pub(super) fn pricer(&self) -> ResolvedGasPricer<'_> {
        let mut pricer = ResolvedGasPricer::new(self.snapshot);
        pricer.portfolio = Some(self);
        pricer
    }
}

/// Per-trade gas conversion cache (zero cross-request state; stack-resident for <= 16 distinct
/// tokens with compact zero-eviction hash overflow for wide multi-hop Stage-1 screening).
///
/// Resolves native/wrapped token IDs, price hints, and deepest verified native-to-token gas pools
/// (plus their `1e15 wei` reference probe output) once per trade instead of rescanning all
/// native/WETH-incident pools on every Stage-1 edge and Stage-3 candidate.
#[derive(Debug)]
pub(crate) struct ResolvedGasPricer<'a> {
    portfolio: Option<&'a PortfolioGasPools<'a>>,
    snapshot: &'a PoolSnapshot,
    native_tid: Option<TokenId>,
    /// Native token ID only when it has at least one incident pool in `snapshot`.
    native_pool_source: Option<TokenId>,
    /// Wrapped native token ID only when distinct from `native_tid` and incident to >= 1 pool.
    wrapped_pool_source: Option<TokenId>,
    wrapped_addr: Option<Address>,
    native_hint_e18: Option<u128>,
    /// Single-slot MRU cache of the most recent `(target_token, total_wei) -> token_units` hit.
    last_token_quote: Option<(TokenId, U256, U256)>,
    /// `SoA` stack-resident per-token cache (`inline_keys` fits in one 64-byte cache line; drained
    /// into `overflow_tokens` on spill so lookups past 16 tokens do a single O(1) hash probe).
    inline_keys: [TokenId; INLINE_TOKEN_CACHE_CAP],
    inline_vals: [ResolvedTokenEntry; INLINE_TOKEN_CACHE_CAP],
    inline_len: usize,
    /// Compact zero-eviction hash overflow when > 16 distinct tokens are priced in one trade.
    overflow_tokens: Option<HashMap<TokenId, ResolvedTokenEntry>>,
    /// Single-slot cache of the most recent `(base_currency, output_token_id, fee_wei) -> (base, out)`.
    last_fee: Option<(AssetId, TokenId, U256, U256, U256)>,
    /// Single-slot cache of Stage-1 `(ctx, gas, bytes, target_token) -> dst_units`.
    last_screen_dst: Option<(GasContext, u64, u64, TokenId, U256)>,
    /// Single-slot cache of Stage-1 `(ctx, gas, bytes) -> fee_wei`.
    last_screen_wei: Option<(GasContext, u64, u64, U256)>,
    /// Cached `TokenId` resolution for `base_currency` ERC-20 lookups.
    base_token_cache: Option<(AssetId, Option<TokenId>)>,
}

impl<'a> ResolvedGasPricer<'a> {
    /// Constructs a per-trade gas pricer pinned to `snapshot`.
    #[must_use]
    pub(crate) fn new(snapshot: &'a PoolSnapshot) -> Self {
        let (native_tid, native_hint_e18) = resolve_native_token_and_hint(snapshot);
        let wrapped_addr = wrapped_native(snapshot.header.chain_id);
        let wrapped_tid = wrapped_addr.and_then(|address| snapshot.token_id(address));
        let native_pool_source =
            native_tid.filter(|&tid| snapshot.pools_for_token(tid).is_some_and(|p| !p.is_empty()));
        let wrapped_pool_source = wrapped_tid.filter(|&tid| {
            Some(tid) != native_tid && snapshot.pools_for_token(tid).is_some_and(|p| !p.is_empty())
        });
        Self {
            snapshot,
            portfolio: None,
            native_tid,
            native_pool_source,
            wrapped_pool_source,
            wrapped_addr,
            native_hint_e18,
            last_token_quote: None,
            inline_keys: [TokenId(u32::MAX); INLINE_TOKEN_CACHE_CAP],
            inline_vals: [ResolvedTokenEntry::new(CompactGasRate::HintOnly);
                INLINE_TOKEN_CACHE_CAP],
            inline_len: 0,
            overflow_tokens: None,
            last_fee: None,
            last_screen_dst: None,
            last_screen_wei: None,
            base_token_cache: None,
        }
    }

    /// Borrows the immutable snapshot this pricer is pinned to.
    #[inline]
    #[must_use]
    pub(crate) const fn snapshot(&self) -> &'a PoolSnapshot {
        self.snapshot
    }

    fn is_identity_rate(&self, meta: &hpm_pool_state::TokenMeta) -> bool {
        meta.custody_kind == CustodyKind::Native
            || (self.wrapped_addr == Some(meta.address.to_address()) && meta.decimals == 18)
    }

    /// Keep indexed pricing when a direct sale would otherwise scan a large
    /// native or wrapped-native row on every request. Selling into either of
    /// those assets normally needs only the identity conversion.
    pub(super) fn prefers_pair_index(&self, target: TokenId, limit: usize) -> bool {
        let sources = [self.native_pool_source, self.wrapped_pool_source];
        !self
            .snapshot
            .token_meta(target)
            .is_some_and(|meta| self.is_identity_rate(meta))
            && sources.into_iter().flatten().any(|id| {
                self.snapshot
                    .pools_for_token(id)
                    .is_some_and(|pools| pools.len() > limit)
            })
    }

    /// Runs the Stage-3 preflight validation using this pricer (priming `base_currency` and
    /// `output_token_id` rate entries in the process).
    pub(crate) fn preflight(&mut self, gas_ctx: GasContext) -> Result<(), RoutingError> {
        let backend = gas_ctx.execution_backend();
        let (_, fee) = price_transactions(
            self.snapshot,
            gas_ctx,
            PREFLIGHT_LEGS_GAS_UNITS.saturating_add(backend.dispatch_gas()),
            &[PER_LEG_CALLDATA_BYTES],
        )?;
        self.price_fee(gas_ctx, fee).map(|_| ())
    }

    /// Converts `fee` wei into `(base_currency_units, output_token_units)` rounded up.
    pub(crate) fn price_fee(
        &mut self,
        ctx: GasContext,
        fee: U256,
    ) -> Result<(U256, U256), RoutingError> {
        if fee.is_zero() {
            return Ok((U256::ZERO, U256::ZERO));
        }
        if let Some((cached_base, cached_out_tid, cached_fee, base, out)) = self.last_fee
            && cached_base == ctx.base_currency
            && cached_out_tid == ctx.output_token_id
            && cached_fee == fee
        {
            return Ok((base, out));
        }
        let base = self.wei_to_base_units(fee, ctx.base_currency)?;
        let out = self.convert_wei_to_token_units_ceil(fee, ctx.output_token_id)?;
        self.last_fee = Some((ctx.base_currency, ctx.output_token_id, fee, base, out));
        Ok((base, out))
    }

    /// Estimates a single Stage-1 screening leg's execution + L1 DA fee directly in
    /// `target_token` units (conservative ceiling), caching both `(ctx, gas, bytes) -> fee_wei`
    /// and `(ctx, gas, bytes, target_token) -> target_units` across repeated pool evaluations.
    #[inline]
    pub(crate) fn screen_fee_in_token_ceil(
        &mut self,
        ctx: GasContext,
        gas: u64,
        bytes: u64,
        target_token: TokenId,
        graph_index: Option<&GraphRoutingIndex>,
    ) -> Result<U256, RoutingError> {
        match ctx.pricing_mode {
            GasPricingMode::ExplicitZero => return Ok(U256::ZERO),
            GasPricingMode::Unpriced => {
                return Err(RoutingError::InvalidRequest(
                    "pinned gas pricing is unavailable",
                ));
            }
            GasPricingMode::Priced => {}
        }
        if let Some((cached_ctx, cached_gas, cached_bytes, cached_tok, cached_out)) =
            self.last_screen_dst
            && cached_tok == target_token
            && cached_gas == gas
            && cached_bytes == bytes
            && cached_ctx == ctx
        {
            return Ok(cached_out);
        }
        let fee_wei = if let Some((cached_ctx, cached_gas, cached_bytes, cached_wei)) =
            self.last_screen_wei
            && cached_gas == gas
            && cached_bytes == bytes
            && cached_ctx == ctx
        {
            cached_wei
        } else {
            let wei = estimate_screen_fee(self.snapshot, ctx, gas, bytes)?;
            self.last_screen_wei = Some((ctx, gas, bytes, wei));
            wei
        };
        let out =
            self.convert_wei_to_token_units_ceil_with_index(fee_wei, target_token, graph_index)?;
        self.last_screen_dst = Some((ctx, gas, bytes, target_token, out));
        Ok(out)
    }

    fn wei_to_base_units(
        &mut self,
        total_wei: U256,
        base_currency: AssetId,
    ) -> Result<U256, RoutingError> {
        match base_currency.kind {
            AssetKind::Native => Ok(total_wei),
            AssetKind::Erc20(addr) => {
                let base_tid_opt = match self.base_token_cache {
                    Some((cached, tid)) if cached == base_currency => tid,
                    _ => {
                        let tid = self.snapshot.token_id(addr);
                        self.base_token_cache = Some((base_currency, tid));
                        tid
                    }
                };
                let base_tid = base_tid_opt.ok_or(RoutingError::InvalidRequest(
                    "base_currency ERC-20 token is absent from pinned PoolSnapshot",
                ))?;
                self.convert_wei_to_token_units_ceil(total_wei, base_tid)
                    .map_err(|err| match err {
                        RoutingError::GasUnpriced { .. } => RoutingError::InvalidRequest(
                            "base_currency has no price hint and no active native pool",
                        ),
                        other => other,
                    })
            }
        }
    }

    /// Converts `total_wei` into `target_token` smallest units (conservative ceiling).
    #[inline]
    pub(crate) fn convert_wei_to_token_units_ceil(
        &mut self,
        total_wei: U256,
        target_token: TokenId,
    ) -> Result<U256, RoutingError> {
        self.convert_wei_to_token_units_ceil_with_index(total_wei, target_token, None)
    }

    /// Converts `total_wei` into `target_token` smallest units (conservative ceiling), using an
    /// optional verified [`GraphRoutingIndex`] for O(1) deepest-gas-pool lookup on cold tokens.
    pub(crate) fn convert_wei_to_token_units_ceil_with_index(
        &mut self,
        total_wei: U256,
        target_token: TokenId,
        graph_index: Option<&GraphRoutingIndex>,
    ) -> Result<U256, RoutingError> {
        if total_wei.is_zero() {
            return Ok(U256::ZERO);
        }
        if let Some((tok, wei, out)) = self.last_token_quote
            && tok == target_token
            && wei == total_wei
        {
            return Ok(out);
        }
        let len = self.inline_len.min(INLINE_TOKEN_CACHE_CAP);
        if let Some(pos) = self
            .inline_keys
            .get(..len)
            .unwrap_or_default()
            .iter()
            .position(|&tok| tok == target_token)
            && let Some(entry) = self.inline_vals.get_mut(pos)
        {
            if let Some(out) = entry.lookup_quote(total_wei) {
                self.last_token_quote = Some((target_token, total_wei, out));
                return Ok(out);
            }
            let out = eval_compact_gas_rate(
                self.snapshot,
                self.native_tid,
                self.native_hint_e18,
                entry.rate,
                target_token,
                total_wei,
            )?;
            entry.record_quote(total_wei, out);
            self.last_token_quote = Some((target_token, total_wei, out));
            return Ok(out);
        }

        if let Some(entry) = self
            .overflow_tokens
            .as_mut()
            .and_then(|overflow| overflow.get_mut(&target_token))
        {
            if let Some(out) = entry.lookup_quote(total_wei) {
                self.last_token_quote = Some((target_token, total_wei, out));
                return Ok(out);
            }
            let out = eval_compact_gas_rate(
                self.snapshot,
                self.native_tid,
                self.native_hint_e18,
                entry.rate,
                target_token,
                total_wei,
            )?;
            entry.record_quote(total_wei, out);
            self.last_token_quote = Some((target_token, total_wei, out));
            return Ok(out);
        }

        let (rate, eval_res) =
            self.resolve_and_eval_cold_token(target_token, total_wei, graph_index);
        let mut entry = ResolvedTokenEntry::new(rate);
        if let Ok(out) = eval_res {
            entry.record_quote(total_wei, out);
            self.last_token_quote = Some((target_token, total_wei, out));
        }
        if len < INLINE_TOKEN_CACHE_CAP {
            if let Some(kslot) = self.inline_keys.get_mut(len) {
                *kslot = target_token;
            }
            if let Some(vslot) = self.inline_vals.get_mut(len) {
                *vslot = entry;
            }
            self.inline_len = len.saturating_add(1);
        } else {
            self.overflow_tokens
                .get_or_insert_with(|| HashMap::with_capacity(64))
                .insert(target_token, entry);
        }
        eval_res
    }

    /// Resolves a cold token's gas rate and evaluates `total_wei` in one pass, reusing a single
    /// `UniV2` `SoA` read for both `GAS_PROBE_REF_WEI` and `total_wei` on single-pool tokens.
    #[expect(
        clippy::too_many_lines,
        reason = "single-pass cold token gas resolution combining identity, single-pool UniV2 fast path, and fallback"
    )]
    fn resolve_and_eval_cold_token(
        &self,
        target_token: TokenId,
        total_wei: U256,
        graph_index: Option<&GraphRoutingIndex>,
    ) -> (CompactGasRate, Result<U256, RoutingError>) {
        let Some(meta) = self.snapshot.token_meta(target_token) else {
            return (
                CompactGasRate::MissingToken,
                Err(RoutingError::InvalidSnapshot(
                    "gas conversion target token missing from PoolSnapshot",
                )),
            );
        };
        if self.is_identity_rate(meta) {
            return (CompactGasRate::Identity, Ok(total_wei));
        }
        let select = |source| {
            select_deepest_verified_gas_pool_with_index(
                self.snapshot,
                graph_index,
                source,
                target_token,
            )
            .map(|pool| (source, pool))
        };
        let resolve = || BasePoolSelection {
            token: target_token,
            native: self.native_pool_source.and_then(select),
            wrapped: self.wrapped_pool_source.and_then(select),
        };
        let choice = if graph_index.is_none()
            && self
                .base_token_cache
                .is_some_and(|(_, id)| id == Some(target_token))
            && let Some(portfolio) = self.portfolio
            && let cached = portfolio.selection.get_or_init(resolve)
            && cached.token == target_token
        {
            *cached
        } else {
            resolve()
        };
        match (choice.native, choice.wrapped) {
            (None, None) => (
                CompactGasRate::HintOnly,
                wei_to_token_via_hints(
                    total_wei,
                    self.native_hint_e18,
                    meta.decimals,
                    meta.base_price_hint_e18,
                    target_token,
                ),
            ),
            (Some((source, pool)), None) | (None, Some((source, pool))) => {
                // Single-read fast path when the selected gas pool is standard/asymmetric UniV2.
                if let Some(wei_u128) = u256_to_u128_opt(total_wei)
                    && let FastGasPoolParams::Ready {
                        res_in,
                        res_out,
                        fee_ppm,
                    } = try_load_fast_univ2_gas_pool(self.snapshot, pool, source, target_token)
                    && let FastGasPoolQuote::Quoted(ref_out_raw) =
                        eval_fast_univ2_gas_amount(res_in, res_out, fee_ppm, GAS_PROBE_REF_WEI_U128)
                    && let FastGasPoolQuote::Quoted(direct_out) =
                        eval_fast_univ2_gas_amount(res_in, res_out, fee_ppm, wei_u128)
                {
                    let ref_probe_out_limbs = if ref_out_raw > 0 {
                        u128_to_limbs(ref_out_raw)
                    } else {
                        [0, 0]
                    };
                    let rate = CompactGasRate::SinglePool {
                        source,
                        pool,
                        ref_probe_out_limbs,
                    };
                    let direct_val = U256::from(direct_out).saturating_add(U256::from(1u64));
                    let out = if wei_u128 <= GAS_PROBE_REF_WEI_U128 && ref_out_raw > 0 {
                        let probe_val =
                            mul_div_ceil_u128(wei_u128, ref_out_raw, GAS_PROBE_REF_WEI_U128)
                                .ok()
                                .map(U256::from)
                                .or_else(|| {
                                    u256_mul_div_ceil(
                                        total_wei,
                                        U256::from(ref_out_raw),
                                        GAS_PROBE_REF_WEI,
                                    )
                                    .ok()
                                });
                        probe_val.map_or(direct_val, |p| p.max(direct_val))
                    } else {
                        direct_val
                    };
                    return (rate, Ok(out));
                }

                let ref_out = quote_gas_pool_amount_out(
                    self.snapshot,
                    pool,
                    source,
                    target_token,
                    GAS_PROBE_REF_WEI,
                )
                .filter(|out| !out.is_zero());
                let rate = ref_out.map_or(
                    CompactGasRate::SinglePool {
                        source,
                        pool,
                        ref_probe_out_limbs: [0, 0],
                    },
                    |out| {
                        u256_to_u128_opt(out).map_or(CompactGasRate::FullFallback, |out_u128| {
                            CompactGasRate::SinglePool {
                                source,
                                pool,
                                ref_probe_out_limbs: u128_to_limbs(out_u128),
                            }
                        })
                    },
                );
                let res = eval_compact_gas_rate(
                    self.snapshot,
                    self.native_tid,
                    self.native_hint_e18,
                    rate,
                    target_token,
                    total_wei,
                );
                (rate, res)
            }
            (Some(_), Some(_)) => {
                let res = wei_to_token_units_ceil(
                    self.snapshot,
                    total_wei,
                    (self.native_tid, self.native_hint_e18),
                    target_token,
                );
                (CompactGasRate::FullFallback, res)
            }
        }
    }
}

fn eval_compact_gas_rate(
    snapshot: &PoolSnapshot,
    native_tid: Option<TokenId>,
    native_hint_e18: Option<u128>,
    rate: CompactGasRate,
    target_token: TokenId,
    total_wei: U256,
) -> Result<U256, RoutingError> {
    match rate {
        CompactGasRate::Identity => Ok(total_wei),
        CompactGasRate::MissingToken => Err(RoutingError::InvalidSnapshot(
            "gas conversion target token missing from PoolSnapshot",
        )),
        CompactGasRate::HintOnly => {
            let Some(meta) = snapshot.token_meta(target_token) else {
                return Err(RoutingError::InvalidSnapshot(
                    "gas conversion target token missing from PoolSnapshot",
                ));
            };
            wei_to_token_via_hints(
                total_wei,
                native_hint_e18,
                meta.decimals,
                meta.base_price_hint_e18,
                target_token,
            )
        }
        CompactGasRate::SinglePool {
            source,
            pool,
            ref_probe_out_limbs,
        } => {
            let ref_probe_u128 = limbs_to_u128(ref_probe_out_limbs);
            if let Some(val) = eval_single_gas_pool(
                snapshot,
                source,
                pool,
                (ref_probe_u128 > 0).then_some(ref_probe_u128),
                target_token,
                total_wei,
            ) {
                return Ok(val);
            }
            let Some(meta) = snapshot.token_meta(target_token) else {
                return Err(RoutingError::InvalidSnapshot(
                    "gas conversion target token missing from PoolSnapshot",
                ));
            };
            wei_to_token_via_hints(
                total_wei,
                native_hint_e18,
                meta.decimals,
                meta.base_price_hint_e18,
                target_token,
            )
        }
        CompactGasRate::FullFallback => wei_to_token_units_ceil(
            snapshot,
            total_wei,
            (native_tid, native_hint_e18),
            target_token,
        ),
    }
}

fn eval_single_gas_pool(
    snapshot: &PoolSnapshot,
    source: TokenId,
    pool: PoolId,
    ref_probe_out_u128: Option<u128>,
    target: TokenId,
    total_wei: U256,
) -> Option<U256> {
    if total_wei <= GAS_PROBE_REF_WEI {
        let probe = ref_probe_out_u128.and_then(|out_u128| {
            u256_to_u128_opt(total_wei).map_or_else(
                || u256_mul_div_ceil(total_wei, U256::from(out_u128), GAS_PROBE_REF_WEI).ok(),
                |wei_u128| {
                    mul_div_ceil_u128(wei_u128, out_u128, GAS_PROBE_REF_WEI_U128)
                        .ok()
                        .map(U256::from)
                        .or_else(|| {
                            u256_mul_div_ceil(total_wei, U256::from(out_u128), GAS_PROBE_REF_WEI)
                                .ok()
                        })
                },
            )
        });
        let direct = quote_gas_pool_amount_out(snapshot, pool, source, target, total_wei)
            .map(|out| out.saturating_add(U256::from(1u64)));
        probe.into_iter().chain(direct).max()
    } else {
        // When `total_wei > GAS_PROBE_REF_WEI`, `probe_wei == total_wei`, so a single quote
        // produces both `probe` (`out`) and `direct` (`out + 1`), whose max is `out + 1`.
        quote_gas_pool_amount_out(snapshot, pool, source, target, total_wei)
            .map(|out| out.saturating_add(U256::from(1u64)))
    }
}

fn wei_to_token_via_hints(
    total_wei: U256,
    native_hint_opt: Option<u128>,
    decimals: u8,
    target_hint_e18: u128,
    target_token: TokenId,
) -> Result<U256, RoutingError> {
    if let Some(native_hint_e18) = native_hint_opt
        && target_hint_e18 > 0
        && let Some(wei_u128) = u256_to_u128_opt(total_wei)
        && let Some(dec_scale_u128) = pow10_u128(decimals)
        && let Ok(value_base_e18) = mul_div_ceil_u128(wei_u128, native_hint_e18, WAD)
        && let Ok(tokens_out) = mul_div_ceil_u128(value_base_e18, dec_scale_u128, target_hint_e18)
    {
        return Ok(U256::from(tokens_out));
    }
    let wad = U256::from(WAD);
    let dec_scale = pow10_u256(decimals).ok_or(RoutingError::MathOverflow)?;
    if let Some(native_hint_e18) = native_hint_opt
        && target_hint_e18 > 0
    {
        let value_base_e18 = u256_mul_div_ceil(total_wei, U256::from(native_hint_e18), wad)?;
        return u256_mul_div_ceil(value_base_e18, dec_scale, U256::from(target_hint_e18));
    }
    if native_hint_opt.is_some() {
        return Err(RoutingError::GasUnpriced {
            token_id: target_token,
        });
    }
    Err(RoutingError::InvalidSnapshot(
        "cannot convert non-zero gas wei to target token without verified native/target price hints or active native pool",
    ))
}

/// Resolves the snapshot's native gas token ID and its `base_price_hint_e18` (if present and > 0).
fn resolve_native_token_and_hint(snapshot: &PoolSnapshot) -> (Option<TokenId>, Option<u128>) {
    if let Some(native_tid) = snapshot.token_id(Address::ZERO)
        && let Some(meta) = snapshot.token_meta(native_tid)
        && meta.custody_kind == CustodyKind::Native
    {
        let hint = (meta.base_price_hint_e18 > 0).then_some(meta.base_price_hint_e18);
        return (Some(native_tid), hint);
    }
    for (idx, meta) in snapshot.tokens.iter().enumerate() {
        if meta.custody_kind == CustodyKind::Native
            && let Ok(tid_u32) = u32::try_from(idx)
        {
            let hint = (meta.base_price_hint_e18 > 0).then_some(meta.base_price_hint_e18);
            return (Some(TokenId(tid_u32)), hint);
        }
    }
    (None, None)
}

/// Converts native execution wei into `target_token` smallest units (conservative ceiling).
///
/// Enforces dimensional unit integrity: NEVER falls back to `$1/ETH`, `1 ETH == 1 token`, or raw
/// unscaled wei for a non-native token! Uses:
/// 1. Exact 1:1 identity when `target_token` is `CustodyKind::Native`.
/// 2. Direct native or wrapped-native rates from verified active pools on the pinned snapshot.
/// 3. Snapshot price hints when a verified direct quote is unavailable.
/// 4. Fails closed otherwise: [`RoutingError::GasUnpriced`] when only the target is unpriced,
///    [`RoutingError::InvalidSnapshot`] when the native token is.
fn wei_to_token_units_ceil(
    snapshot: &PoolSnapshot,
    total_wei: U256,
    native_info: (Option<TokenId>, Option<u128>),
    target_token: TokenId,
) -> Result<U256, RoutingError> {
    if total_wei.is_zero() {
        return Ok(U256::ZERO);
    }

    let meta = snapshot
        .token_meta(target_token)
        .ok_or(RoutingError::InvalidSnapshot(
            "gas conversion target token missing from PoolSnapshot",
        ))?;
    if meta.custody_kind == CustodyKind::Native {
        return Ok(total_wei);
    }

    let (native_tid, native_hint_opt) = native_info;
    let wrapped = wrapped_native(snapshot.header.chain_id);
    if wrapped == Some(meta.address.to_address()) && meta.decimals == 18 {
        return Ok(total_wei);
    }
    let wrapped_tid = wrapped.and_then(|address| snapshot.token_id(address));
    for source in [native_tid, wrapped_tid].into_iter().flatten() {
        if let Some(quoted) = quote_native_gas_in_token(snapshot, total_wei, source, target_token) {
            return Ok(quoted);
        }
    }

    wei_to_token_via_hints(
        total_wei,
        native_hint_opt,
        meta.decimals,
        meta.base_price_hint_e18,
        target_token,
    )
}

const fn wrapped_native(chain_id: u64) -> Option<Address> {
    match chain_id {
        1 => Some(address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")),
        10 | 8453 => Some(address!("4200000000000000000000000000000000000006")),
        42161 => Some(address!("82aF49447D8a07e3bd95BD0d56f35241523fBab1")),
        _ => None,
    }
}

fn quote_native_gas_in_token(
    snapshot: &PoolSnapshot,
    total_wei: U256,
    native: TokenId,
    target: TokenId,
) -> Option<U256> {
    let pool = select_deepest_verified_gas_pool(snapshot, native, target)?;
    if total_wei <= GAS_PROBE_REF_WEI {
        let quote =
            |amount| hpm_protocols::math::quote_pool_swap(snapshot, pool, native, target, amount);
        let probe = quote(GAS_PROBE_REF_WEI)
            .ok()
            .filter(|q| !q.amount_out.is_zero())
            .and_then(|q| u256_mul_div_ceil(total_wei, q.amount_out, GAS_PROBE_REF_WEI).ok());
        let direct = quote(total_wei)
            .ok()
            .map(|q| q.amount_out.saturating_add(U256::from(1u64)));
        probe.into_iter().chain(direct).max()
    } else {
        hpm_protocols::math::quote_pool_swap(snapshot, pool, native, target, total_wei)
            .ok()
            .map(|q| q.amount_out.saturating_add(U256::from(1u64)))
    }
}

type GasPoolRank = (bool, u64, std::cmp::Reverse<u32>);

#[inline]
fn consider_verified_gas_pool(
    snapshot: &PoolSnapshot,
    pid: PoolId,
    best: &mut Option<(GasPoolRank, PoolId)>,
) {
    if !snapshot.bitmaps.active_pools.contains(pid.0)
        || !snapshot.bitmaps.hook_safe_pools.contains(pid.0)
    {
        return;
    }
    let Some(loc) = snapshot.csr.locator(pid) else {
        return;
    };
    if !loc.flags.contains(PoolFlags::ACTIVE)
        || !loc.flags.contains(PoolFlags::VERIFIED_CODEHASH)
        || !loc.flags.contains(PoolFlags::HOOK_SAFE)
        || loc.flags.contains(PoolFlags::PAUSED)
    {
        return;
    }
    let depth = fast_pool_depth_score(snapshot, pid);
    if depth == 0 {
        return;
    }
    let rank = (
        snapshot.bitmaps.liquid_tier_pools.contains(pid.0),
        depth,
        std::cmp::Reverse(pid.0),
    );
    if best.is_none_or(|(best_rank, _)| rank > best_rank) {
        *best = Some((rank, pid));
    }
}

fn select_deepest_verified_gas_pool_with_index(
    snapshot: &PoolSnapshot,
    graph_index: Option<&GraphRoutingIndex>,
    native_tid: TokenId,
    target_token: TokenId,
) -> Option<PoolId> {
    if let Some(index) = graph_index
        && native_tid != target_token
    {
        let (pair_entries, wide_pools) = index.pair_pools_for_gas(native_tid, target_token);
        let mut best: Option<(GasPoolRank, PoolId)> = None;
        for entry in pair_entries {
            if entry.base_score == 0 {
                break;
            }
            let pid = entry.pool_id;
            let is_liquid = snapshot.bitmaps.liquid_tier_pools.contains(pid.0);
            // `pair_entries` is pre-sorted descending by `(base_score, Reverse(pid.0))` where
            // `base_score == fast_pool_depth_score(snapshot, pid)`. Once a valid non-liquid pool
            // is recorded, only a `liquid_tier` pool can beat it; and the first valid
            // `liquid_tier` pool beats every subsequent entry in `pair_entries`.
            if !is_liquid && best.is_some() {
                continue;
            }
            if !snapshot.bitmaps.active_pools.contains(pid.0)
                || !snapshot.bitmaps.hook_safe_pools.contains(pid.0)
            {
                continue;
            }
            let Some(loc) = snapshot.csr.locator(pid) else {
                continue;
            };
            if !loc.flags.contains(PoolFlags::ACTIVE)
                || !loc.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                || !loc.flags.contains(PoolFlags::HOOK_SAFE)
                || loc.flags.contains(PoolFlags::PAUSED)
            {
                continue;
            }
            let rank = (is_liquid, entry.base_score, std::cmp::Reverse(pid.0));
            if best.is_none_or(|(best_rank, _)| rank > best_rank) {
                best = Some((rank, pid));
            }
            if is_liquid {
                break;
            }
        }
        if !wide_pools.is_empty() {
            for &pid in wide_pools {
                if snapshot
                    .csr
                    .tokens_for_pool(pid)
                    .is_some_and(|toks| toks.contains(&native_tid) && toks.contains(&target_token))
                {
                    consider_verified_gas_pool(snapshot, pid, &mut best);
                }
            }
        }
        return best.map(|(_, pid)| pid);
    }
    select_deepest_verified_gas_pool(snapshot, native_tid, target_token)
}

fn select_deepest_verified_gas_pool(
    snapshot: &PoolSnapshot,
    native_tid: TokenId,
    target_token: TokenId,
) -> Option<PoolId> {
    const STACK_WORDS: usize = 1_024;
    const STACK_MAX_POOLS: usize = STACK_WORDS * 64;

    let native_pools = snapshot.pools_for_token(native_tid)?;
    let target_pools = snapshot.pools_for_token(target_token)?;
    let (scan_pools, other_pools, other_token) = if target_pools.len() < native_pools.len() {
        (target_pools, native_pools, native_tid)
    } else {
        (native_pools, target_pools, target_token)
    };
    if scan_pools.is_empty() || other_pools.is_empty() {
        return None;
    }

    let mut best: Option<(GasPoolRank, PoolId)> = None;

    // Fast path for dense hub pairs: build a stack-resident bitset over `scan_pools` (up to
    // 65,536 pools = 8 KiB on stack, zero heap allocation, zero branch mispredictions, works even
    // on unsorted CSRs) and probe `other_pools` in a single pass so 99%+ of non-pair pools skip
    // Roaring bitmap, CSR locator, and `tokens_for_pool` random reads completely. Falls back
    // seamlessly if universe size or any encountered `PoolId` exceeds stack bitset capacity.
    let pool_universe = snapshot
        .csr
        .pool_locator
        .len()
        .max(usize::try_from(snapshot.csr.num_pools).unwrap_or(usize::MAX));
    if scan_pools.len() > 32
        && scan_pools.len().saturating_mul(4) >= other_pools.len()
        && pool_universe <= STACK_MAX_POOLS
    {
        let word_len = pool_universe.saturating_add(63) >> 6;
        let mut words = [0u64; STACK_WORDS];
        if let Some(active_words) = words.get_mut(..word_len) {
            let mut overflowed = false;
            for &pid in scan_pools {
                if let Ok(idx) = usize::try_from(pid.0)
                    && let Some(word) = active_words.get_mut(idx >> 6)
                {
                    *word |= 1u64 << (pid.0 & 63);
                } else {
                    overflowed = true;
                    break;
                }
            }
            if !overflowed {
                for &pid in other_pools {
                    if let Ok(idx) = usize::try_from(pid.0)
                        && let Some(&word) = active_words.get(idx >> 6)
                        && (word & (1u64 << (pid.0 & 63))) != 0
                    {
                        consider_verified_gas_pool(snapshot, pid, &mut best);
                    }
                }
                return best.map(|(_, pid)| pid);
            }
        }
    }

    // Skewed or large-universe fallback: iterate the smaller adjacency list directly.
    for &pid in scan_pools {
        if !snapshot.bitmaps.active_pools.contains(pid.0)
            || !snapshot.bitmaps.hook_safe_pools.contains(pid.0)
        {
            continue;
        }
        if !snapshot
            .csr
            .tokens_for_pool(pid)
            .is_some_and(|toks| toks.contains(&other_token))
        {
            continue;
        }
        consider_verified_gas_pool(snapshot, pid, &mut best);
    }
    best.map(|(_, pid)| pid)
}

#[cfg(test)]
mod gas_pool_stack_bitset_tests {
    use super::*;
    use alloy_primitives::{Address, B256};
    use hpm_domain::BlockRef;
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolKindTag, PoolLocator,
        PoolSnapshotHeader, TokenFlags, TokenMeta,
    };

    fn reference_select_deepest_verified_gas_pool(
        snapshot: &PoolSnapshot,
        native_tid: TokenId,
        target_token: TokenId,
    ) -> Option<PoolId> {
        let native_pools = snapshot.pools_for_token(native_tid)?;
        let target_pools = snapshot.pools_for_token(target_token)?;
        let (scan_pools, other_token) = if target_pools.len() < native_pools.len() {
            (target_pools, native_tid)
        } else {
            (native_pools, target_token)
        };
        let mut best: Option<(GasPoolRank, PoolId)> = None;
        for &pid in scan_pools {
            if !snapshot.bitmaps.active_pools.contains(pid.0)
                || !snapshot.bitmaps.hook_safe_pools.contains(pid.0)
            {
                continue;
            }
            if !snapshot
                .csr
                .tokens_for_pool(pid)
                .is_some_and(|toks| toks.contains(&other_token))
            {
                continue;
            }
            consider_verified_gas_pool(snapshot, pid, &mut best);
        }
        best.map(|(_, pid)| pid)
    }

    fn make_gas_test_snapshot(
        pool_pairs: &[(TokenId, TokenId, u128, bool, bool)],
        num_tokens: usize,
    ) -> PoolSnapshot {
        let mut tokens = Vec::with_capacity(num_tokens);
        for t in 0..num_tokens {
            let mut raw = [0u8; 20];
            let t_u32 = u32::try_from(t).expect("fits u32");
            if let Some(tail) = raw.get_mut(16..) {
                tail.copy_from_slice(&t_u32.to_be_bytes());
            }
            tokens.push(TokenMeta {
                address: AddressBytes::from(Address::from(raw)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            });
        }

        let pairs_vec: Vec<[TokenId; 2]> =
            pool_pairs.iter().map(|&(a, b, _, _, _)| [a, b]).collect();
        let pair_slices: Vec<&[TokenId]> = pairs_vec.iter().map(<[TokenId; 2]>::as_slice).collect();
        let mut locators = Vec::with_capacity(pool_pairs.len());
        for (idx, &(_, _, _, active_verified, _)) in pool_pairs.iter().enumerate() {
            let flags = if active_verified {
                PoolFlags::new(
                    PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                )
            } else {
                PoolFlags::new(PoolFlags::PAUSED)
            };
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: u32::try_from(idx).expect("idx fits u32"),
            });
        }
        let csr = PoolGraphCsr::build(
            u32::try_from(num_tokens).expect("fits u32"),
            &pair_slices,
            locators,
        )
        .expect("build csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        for (idx, &(_, _, _, _, is_liquid)) in pool_pairs.iter().enumerate() {
            if is_liquid {
                bitmaps
                    .liquid_tier_pools
                    .insert(u32::try_from(idx).expect("fits u32"));
            }
        }
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x22),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snapshot = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snapshot.uni_v2.pool_ids.reserve(pool_pairs.len());
        snapshot.uni_v2.addresses.reserve(pool_pairs.len());
        snapshot.uni_v2.reserve0.reserve(pool_pairs.len());
        snapshot.uni_v2.reserve1.reserve(pool_pairs.len());
        snapshot.uni_v2.fee_bps.reserve(pool_pairs.len());
        for (idx, &(_, _, reserve, _, _)) in pool_pairs.iter().enumerate() {
            let pid_u32 = u32::try_from(idx).expect("idx fits u32");
            let mut raw = [0u8; 20];
            if let Some(tail) = raw.get_mut(16..) {
                tail.copy_from_slice(&pid_u32.to_be_bytes());
            }
            snapshot.uni_v2.pool_ids.push(PoolId(pid_u32));
            snapshot
                .uni_v2
                .addresses
                .push(AddressBytes::from(Address::from(raw)));
            snapshot.uni_v2.reserve0.push(reserve);
            snapshot.uni_v2.reserve1.push(reserve);
            snapshot.uni_v2.fee_bps.push(30);
        }
        snapshot
    }

    #[test]
    fn portfolio_base_pool_matches_independent_trades_including_misses() {
        let native = TokenId(0);
        let base = TokenId(1);
        let output = TokenId(2);
        for available in [true, false] {
            let mut snap = make_gas_test_snapshot(
                &[
                    (native, base, 2_000_000_000_000_000_000, available, true),
                    (native, base, 5_000_000_000_000_000_000, false, true),
                    (native, output, 9_000_000_000_000_000_000, true, true),
                ],
                3,
            );
            snap.tokens.first_mut().expect("native token").custody_kind = CustodyKind::Native;
            let currency = AssetId::erc20(
                Chain::Base,
                snap.token_meta(base)
                    .expect("base token")
                    .address
                    .to_address(),
            );
            let ctx = GasContext::new(10, None, currency, output);
            let pools = PortfolioGasPools::new(&snap);
            assert!(pools.selection.get().is_none());
            for fee in [1, 1_000_000_000_000_000_u64, u64::MAX] {
                let wei = U256::from(fee);
                let expected = ResolvedGasPricer::new(&snap)
                    .price_fee(ctx, wei)
                    .expect("independent quote");
                assert_eq!(
                    pools.pricer().price_fee(ctx, wei).expect("portfolio quote"),
                    expected
                );
                let cached = pools.selection.get().expect("cached base selection");
                assert_eq!(cached.token, base);
                assert_eq!(cached.native, available.then_some((native, PoolId(0))));
                assert_eq!(cached.wrapped, None);
            }
        }
    }

    #[test]
    fn dense_native_gas_pairs_keep_indexed_pricing_except_for_identity() {
        let (native, token) = (TokenId(0), TokenId(1));
        let mut snapshot = make_gas_test_snapshot(&[(native, token, 1_000_000, true, true); 65], 2);
        snapshot
            .tokens
            .first_mut()
            .expect("native token")
            .custody_kind = CustodyKind::Native;
        let pricer = ResolvedGasPricer::new(&snapshot);
        assert!(pricer.prefers_pair_index(token, 64));
        assert!(!pricer.prefers_pair_index(token, 65));
        assert!(!pricer.prefers_pair_index(native, 64));

        let wrapped = wrapped_native(snapshot.header.chain_id).expect("wrapped native");
        snapshot.tokens.get_mut(1).expect("token").address = AddressBytes::from(wrapped);
        let mut pricer = ResolvedGasPricer::new(&snapshot);
        assert!(!pricer.prefers_pair_index(token, 64));
        let fee = U256::from(123_456);
        assert_eq!(
            pricer.convert_wei_to_token_units_ceil(fee, token).unwrap(),
            fee
        );
        snapshot.tokens.get_mut(1).expect("token").decimals = 6;
        assert!(ResolvedGasPricer::new(&snapshot).prefers_pair_index(token, 64));
    }

    #[test]
    fn stack_bitset_dense_hub_tie_breaking_and_empty_intersection_parity() {
        let native = TokenId(0);
        let target = TokenId(1);
        let mut specs = Vec::new();
        // 80 native-only pools (token 0 <-> token 2) and 80 target-only pools (token 1 <-> token 3).
        for _ in 0..80 {
            specs.push((native, TokenId(2), 1_000_000u128, true, true));
            specs.push((target, TokenId(3), 1_000_000u128, true, true));
        }

        // 1. Empty intersection on dense hubs.
        let empty_snap = make_gas_test_snapshot(&specs, 4);
        assert_eq!(
            select_deepest_verified_gas_pool(&empty_snap, native, target),
            None
        );
        assert_eq!(
            select_deepest_verified_gas_pool(&empty_snap, native, target),
            reference_select_deepest_verified_gas_pool(&empty_snap, native, target)
        );

        // 2. Shared pools testing paused filtering, liquid_tier priority, depth, and lowest PoolId tie-break.
        let pid_paused = u32::try_from(specs.len()).expect("fits u32");
        specs.push((native, target, 999_999_999_999u128, false, true)); // paused, must be skipped
        let pid_non_liquid_deep = u32::try_from(specs.len()).expect("fits u32");
        specs.push((native, target, 50_000_000_000u128, true, false)); // deeper, but not liquid_tier
        let pid_liquid_tie_low = u32::try_from(specs.len()).expect("fits u32");
        specs.push((native, target, 10_000_000u128, true, true)); // liquid_tier + lowest PoolId wins tie
        let pid_liquid_tie_high = u32::try_from(specs.len()).expect("fits u32");
        specs.push((native, target, 10_000_000u128, true, true)); // equal depth, higher PoolId loses

        let snap = make_gas_test_snapshot(&specs, 4);
        let fast = select_deepest_verified_gas_pool(&snap, native, target);
        let reference = reference_select_deepest_verified_gas_pool(&snap, native, target);
        assert_eq!(fast, Some(PoolId(pid_liquid_tie_low)));
        assert_eq!(fast, reference);
        assert_ne!(fast, Some(PoolId(pid_paused)));
        assert_ne!(fast, Some(PoolId(pid_non_liquid_deep)));
        assert_ne!(fast, Some(PoolId(pid_liquid_tie_high)));
    }

    #[test]
    fn stack_bitset_skewed_and_overflow_above_65536_fallback_parity() {
        let native = TokenId(0);
        let target = TokenId(1);

        // 1. Skewed lists (200 native pools vs 5 target pools -> direct fallback).
        let mut skewed_specs = Vec::new();
        for _ in 0..200 {
            skewed_specs.push((native, TokenId(2), 500_000u128, true, true));
        }
        for _ in 0..4 {
            skewed_specs.push((target, TokenId(3), 500_000u128, true, true));
        }
        let skewed_winner = u32::try_from(skewed_specs.len()).expect("fits u32");
        skewed_specs.push((native, target, 2_000_000u128, true, true));
        let skewed_snap = make_gas_test_snapshot(&skewed_specs, 4);
        assert_eq!(
            select_deepest_verified_gas_pool(&skewed_snap, native, target),
            Some(PoolId(skewed_winner))
        );
        assert_eq!(
            select_deepest_verified_gas_pool(&skewed_snap, native, target),
            reference_select_deepest_verified_gas_pool(&skewed_snap, native, target)
        );

        // 2. Pool universe > 65,536 with the deepest shared pool at PoolId >= 65,536.
        let mut big_specs = Vec::with_capacity(66_000);
        for i in 0..65_900usize {
            if i < 60 {
                big_specs.push((native, TokenId(2), 1_000u128, true, false));
            } else if i < 120 {
                big_specs.push((target, TokenId(3), 1_000u128, true, false));
            } else {
                big_specs.push((TokenId(2), TokenId(3), 1_000u128, false, false));
            }
        }
        let low_shared = u32::try_from(big_specs.len()).expect("fits u32");
        big_specs.push((native, target, 5_000_000u128, true, true));
        let high_winner = u32::try_from(big_specs.len()).expect("fits u32");
        assert!(high_winner >= 65_536);
        big_specs.push((native, target, 50_000_000u128, true, true));

        let big_snap = make_gas_test_snapshot(&big_specs, 4);
        let fast = select_deepest_verified_gas_pool(&big_snap, native, target);
        let reference = reference_select_deepest_verified_gas_pool(&big_snap, native, target);
        assert_eq!(fast, Some(PoolId(high_winner)));
        assert_ne!(fast, Some(PoolId(low_shared)));
        assert_eq!(fast, reference);
    }

    #[test]
    fn stack_bitset_inconsistent_out_of_range_pid_triggers_overflow_fallback_without_truncation() {
        let native = TokenId(0);
        let target = TokenId(1);
        let mut specs = Vec::new();
        for _ in 0..40 {
            specs.push((native, TokenId(2), 1_000u128, true, false));
            specs.push((target, TokenId(3), 1_000u128, true, false));
        }
        let valid_winner = u32::try_from(specs.len()).expect("fits u32");
        specs.push((native, target, 9_000_000u128, true, true));
        let mut snap = make_gas_test_snapshot(&specs, 4);

        // Inject an adversarial out-of-range PoolId(70_000) into native's CSR adjacency list while
        // num_pools remains < 65,536, proving the fast path falls back cleanly without panicking or
        // dropping valid intersections.
        if let Some(slot) = snap.csr.token_pool_indices.first_mut() {
            *slot = PoolId(70_000);
        }
        let fast = select_deepest_verified_gas_pool(&snap, native, target);
        let reference = reference_select_deepest_verified_gas_pool(&snap, native, target);
        assert_eq!(fast, Some(PoolId(valid_winner)));
        assert_eq!(fast, reference);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SteppedClock;

    const fn stepping(step_us: u64) -> SolveClock {
        SolveClock::Stepped(SteppedClock::new(step_us))
    }

    #[test]
    fn budget_gate_iterations_decide_without_reading_the_clock() {
        let clock = stepping(1_000_000);
        let budget = SolveBudget::Iterations {
            conic: 0,
            dual: 7,
            active_sets: 3,
        };
        let gate = BudgetGate::new(budget, &clock);

        assert!(!gate.admits_conic_seed(), "conic = 0 skips the conic seed");
        assert!(gate.admits_dual_seed());
        assert!(gate.admits_evaluation(0));
        assert!(gate.admits_evaluation(2));
        assert!(!gate.admits_evaluation(3), "the cap is exact");
        assert!(!gate.admits_evaluation(u32::MAX));
        assert_eq!(gate.budget(), budget);
        assert_eq!(
            clock.now_us(),
            0,
            "an iteration budget never reads the clock: the first read is still at 0"
        );
    }

    #[test]
    fn budget_gate_wall_clock_closes_at_the_deadline() {
        let clock = stepping(4_000);
        // 10 ms budget fixed at t = 0; each read advances 4 ms.
        let gate = BudgetGate::new(SolveBudget::WallClock { ms: 10 }, &clock);
        assert!(gate.admits_conic_seed(), "t = 4 ms");
        assert!(gate.admits_dual_seed(), "t = 8 ms");
        assert!(!gate.admits_evaluation(0), "t = 12 ms is past the deadline");
        assert_eq!(
            clock.now_us(),
            16_000,
            "a wall-clock budget read the clock 4 times"
        );
    }

    #[test]
    fn budget_gate_wall_clock_grants_the_minimum_budget() {
        let clock = stepping(9_000);
        let gate = BudgetGate::new(SolveBudget::WallClock { ms: 0 }, &clock);
        assert!(
            gate.admits_evaluation(0),
            "a zero budget is raised to MIN_WALL_CLOCK_MS (t = 9 ms < 10 ms)"
        );
        assert!(!gate.admits_evaluation(0), "t = 18 ms");
    }

    #[test]
    fn budget_gate_telemetry_reads_the_clock_in_every_mode() {
        let clock = stepping(5);
        let gate = BudgetGate::new(SolveBudget::DETERMINISTIC, &clock);
        let t0 = gate.now_us();
        assert_eq!(gate.elapsed_us(t0), 5);
        assert_eq!(clock.now_us(), 10, "two telemetry reads");
    }

    #[test]
    fn budget_deterministic_default_matches_wall_clock_iteration_caps() {
        let wall = SolveBudget::WallClock { ms: 150 };
        assert_eq!(
            SolveBudget::DETERMINISTIC.conic_iterations(),
            wall.conic_iterations()
        );
        assert_eq!(
            SolveBudget::DETERMINISTIC.dual_iterations(),
            wall.dual_iterations()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained shared-upstream 3-pool fixture verifying opposite split-seed orderings"
    )]
    fn split_seed_dedup_preserves_execution_order_on_shared_upstream_pool() {
        // Regression test (A-04): two paths P1 = (Pool 0 -> Pool 1) and P2 = (Pool 0 -> Pool 2)
        // share upstream Pool 0 (A -> M) and diverge downstream (M -> B). Because Stage 4 replays
        // splits sequentially, reversing execution order of equal-weight seeds changes output!
        // Opposite execution orders MUST NOT be deduplicated.
        use alloy_primitives::{Address, B256};
        use hpm_domain::{AssetId, BlockRef};
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolKindTag,
            PoolLocator, PoolSnapshotHeader, TokenFlags, TokenMeta,
        };
        use smallvec::smallvec;

        use crate::subgraph::PathHop;

        let make_addr = |b: u8| AddressBytes::from(Address::repeat_byte(b));
        let tokens = vec![
            TokenMeta {
                address: make_addr(0x01),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: make_addr(0x02),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: make_addr(0x03),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let p0 = [TokenId(0), TokenId(1)];
        let p1 = [TokenId(1), TokenId(2)];
        let p2 = [TokenId(1), TokenId(2)];
        let csr = PoolGraphCsr::build(
            3,
            &[p0.as_slice(), p1.as_slice(), p2.as_slice()],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 2,
                },
            ],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snapshot = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for (idx, (r0, r1)) in [
            (1_000_000u128, 1_000_000u128), // Pool 0: shared upstream A -> M
            (200_000u128, 2_000_000u128),   // Pool 1: shallow high-price M -> B
            (1_000_000u128, 4_000_000u128), // Pool 2: deeper medium-price M -> B
        ]
        .into_iter()
        .enumerate()
        {
            let pid_u32 = u32::try_from(idx).unwrap();
            snapshot.uni_v2.pool_ids.push(PoolId(pid_u32));
            snapshot
                .uni_v2
                .addresses
                .push(make_addr(u8::try_from(idx + 0x10).unwrap()));
            snapshot.uni_v2.reserve0.push(r0);
            snapshot.uni_v2.reserve1.push(r1);
            snapshot.uni_v2.fee_bps.push(0);
            snapshot.uni_v2.gas_overhead.push(110_000);
        }

        let path_1 = CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(0),
                    token_in: TokenId(0),
                    token_out: TokenId(1),
                },
                PathHop {
                    pool_id: PoolId(1),
                    token_in: TokenId(1),
                    token_out: TokenId(2),
                },
            ],
            heuristic_score: 100,
        };
        let path_2 = CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(0),
                    token_in: TokenId(0),
                    token_out: TokenId(1),
                },
                PathHop {
                    pool_id: PoolId(2),
                    token_in: TokenId(1),
                    token_out: TokenId(2),
                },
            ],
            heuristic_score: 100,
        };
        let subgraph = CandidateSubgraph {
            src: TokenId(0),
            dst: TokenId(2),
            pools: smallvec![PoolId(0), PoolId(1), PoolId(2)],
            paths: smallvec![path_1.clone(), path_2.clone()],
            pools_scanned: 3,
        };
        let amount_in = U256::from(2_000_000u64);
        let gas_ctx = GasContext::new(
            0,
            None,
            AssetId::erc20(Chain::Base, Address::repeat_byte(0x03)),
            TokenId(2),
        );

        let seed_12 = ContinuousSplitCandidate {
            backend: ConvexBackendUsed::ClarabelConic,
            paths: smallvec![path_1.clone(), path_2.clone()],
            weights: smallvec![500_000, 500_000],
            iterations: 1,
            relaxed_objective_out: 0.0,
        };
        let seed_21 = ContinuousSplitCandidate {
            backend: ConvexBackendUsed::DualDecompositionFrankWolfe,
            paths: smallvec![path_2, path_1],
            weights: smallvec![500_000, 500_000],
            iterations: 1,
            relaxed_objective_out: 0.0,
        };

        let clock = stepping(1);
        // Budget admits 2 single-path evals + 2 seed evals (4 total) so forward-greedy expansion
        // cannot mask whether `seed_21` was evaluated vs falsely deduplicated against `seed_12`.
        let gate_4 = BudgetGate::new(
            SolveBudget::Iterations {
                conic: 0,
                dual: 0,
                active_sets: 4,
            },
            &clock,
        );
        let gate_3 = BudgetGate::new(
            SolveBudget::Iterations {
                conic: 0,
                dual: 0,
                active_sets: 3,
            },
            &clock,
        );
        let only_12 = select_active_sets_with_fixed_gas(
            &snapshot,
            Chain::Base,
            &subgraph,
            std::slice::from_ref(&seed_12),
            amount_in,
            2,
            0,
            4,
            gas_ctx,
            &gate_3,
        )
        .unwrap();
        let both_orders = select_active_sets_with_fixed_gas(
            &snapshot,
            Chain::Base,
            &subgraph,
            &[seed_12.clone(), seed_21.clone()],
            amount_in,
            2,
            0,
            4,
            gas_ctx,
            &gate_4,
        )
        .unwrap();

        let gate_full = BudgetGate::new(SolveBudget::DETERMINISTIC, &clock);
        let full_only_12 = select_active_sets_with_fixed_gas(
            &snapshot,
            Chain::Base,
            &subgraph,
            std::slice::from_ref(&seed_12),
            amount_in,
            2,
            0,
            4,
            gas_ctx,
            &gate_full,
        )
        .unwrap();
        let full_both = select_active_sets_with_fixed_gas(
            &snapshot,
            Chain::Base,
            &subgraph,
            &[seed_12.clone(), seed_21.clone()],
            amount_in,
            2,
            0,
            4,
            gas_ctx,
            &gate_full,
        )
        .unwrap();
        let full_with_dup = select_active_sets_with_fixed_gas(
            &snapshot,
            Chain::Base,
            &subgraph,
            &[seed_12.clone(), seed_21, seed_12],
            amount_in,
            2,
            0,
            4,
            gas_ctx,
            &gate_full,
        )
        .unwrap();

        let best_12 = only_12.ranked_candidates.first().unwrap();
        let best_both = both_orders.ranked_candidates.first().unwrap();
        assert_eq!(
            both_orders.evaluations, 4,
            "both [P1, P2] and opposite-order [P2, P1] seeds must be evaluated"
        );
        assert!(
            best_both.replay.total_amount_out > best_12.replay.total_amount_out,
            "opposite execution order [P2, P1] ({}) must strictly beat [P1, P2] ({})",
            best_both.replay.total_amount_out,
            best_12.replay.total_amount_out
        );
        assert_eq!(
            best_both.replay.legs.get(1).map(|l| l.pool_id),
            Some(PoolId(2)),
            "winning candidate must execute Pool 2 (path_2) before Pool 1 (path_1)"
        );
        assert_eq!(
            full_both.evaluations,
            full_only_12.evaluations + 1,
            "opposite-order seed must add 1 evaluation (never deduplicated against [P1, P2])"
        );
        assert_eq!(
            full_both.evaluations, full_with_dup.evaluations,
            "exact same-order duplicate seed must still be deduplicated"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies concave upper tangent soundness and fail-closed guards across pool kinds and backends"
    )]
    fn concave_upper_tangent_and_min_two_leg_gas_fail_closed_and_bound_exact_replays() {
        use alloy_primitives::{Address, B256};
        use hpm_domain::{AssetId, BlockRef};
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolKindTag,
            PoolLocator, PoolSnapshotHeader, RangeU32, SolidlyCurveKind, TickWordCoverage,
            TokenFlags, TokenMeta, U256Bytes, UniV4PoolKey,
        };
        use smallvec::smallvec;

        use crate::math::clmm_sqrt_ratio_at_tick;
        use crate::replay::replay_split_sequential;
        use crate::subgraph::PathHop;

        const WAD_18: u128 = 1_000_000_000_000_000_000;
        const USDC_6: u128 = 1_000_000;
        let make_addr = |b: u8| AddressBytes::from(Address::repeat_byte(b));
        let tokens = vec![
            TokenMeta {
                address: make_addr(0x01),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000u128 * WAD_18,
            },
            TokenMeta {
                address: make_addr(0x02),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD_18,
            },
            TokenMeta {
                address: make_addr(0x03),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD_18,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000u128 * WAD_18,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pairs: [&[TokenId]; 7] = [
            &[TokenId(0), TokenId(1)], // 0: UniV2
            &[TokenId(0), TokenId(1)], // 1: AeroV2 Volatile
            &[TokenId(0), TokenId(1)], // 2: UniV3
            &[TokenId(0), TokenId(1)], // 3: UniV4 (Hookless)
            &[TokenId(0), TokenId(1)], // 4: Balancer Weighted
            &[TokenId(1), TokenId(2)], // 5: CurveNg 2-coin (imbalanced)
            &[TokenId(0), TokenId(2)], // 6: CurveCrypto (non-concave -> must fail closed!)
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV4,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveCrypto,
                flags,
                row_index: 0,
            },
        ];
        let csr = PoolGraphCsr::build(4, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x22),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

        // Pool 0: UniV2 WETH/USDC
        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2.addresses.push(make_addr(0x10));
        snap.uni_v2.reserve0.push(500 * WAD_18);
        snap.uni_v2.reserve1.push(1_500_000 * USDC_6);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);

        // Pool 1: AeroV2 Volatile WETH/USDC
        snap.aero_v2.pool_ids.push(PoolId(1));
        snap.aero_v2.addresses.push(make_addr(0x11));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(500 * WAD_18)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(1_500_000 * USDC_6)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(WAD_18)));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(USDC_6)));
        snap.aero_v2.fee_ppm.push(2_000);

        // Pool 2: UniV3 WETH/USDC
        let active_tick = -196_255;
        let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let word_bounds = TickWordCoverage::inclusive(-90, -65);
        let ticks = [
            (-206_260, 100_000_000_000_000_000i128),
            (-186_260, -100_000_000_000_000_000i128),
        ];
        let r_v3 = snap.uni_v3.ticks.push_page(&ticks).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(2));
        snap.uni_v3.addresses.push(make_addr(0x12));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(100_000_000_000_000_000u128);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(r_v3);
        snap.uni_v3.hydrated_word_bounds.push(word_bounds);

        // Pool 3: UniV4 Hookless WETH/USDC
        let r_v4 = snap.uni_v4.clmm.ticks.push_page(&ticks).unwrap();
        snap.uni_v4.pool_keys.push(UniV4PoolKey {
            currency0: make_addr(0x01),
            currency1: make_addr(0x02),
            fee: 500,
            tick_spacing: 10,
            hooks: AddressBytes::from(Address::ZERO),
        });
        snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
        snap.uni_v4.clmm.pool_ids.push(PoolId(3));
        snap.uni_v4.clmm.addresses.push(make_addr(0x13));
        snap.uni_v4
            .clmm
            .sqrt_price_x96
            .push(U256Bytes::from(sqrt_p));
        snap.uni_v4.clmm.tick.push(active_tick);
        snap.uni_v4.clmm.liquidity.push(100_000_000_000_000_000u128);
        snap.uni_v4.clmm.fee_ppm.push(500);
        snap.uni_v4.clmm.tick_spacing.push(10);
        snap.uni_v4.clmm.tick_page_range.push(r_v4);
        snap.uni_v4.clmm.hydrated_word_bounds.push(word_bounds);

        // Pool 4: Balancer Weighted WETH/USDC
        let usdc_scale = U256::from(1_000_000_000_000u128) * U256::from(WAD_18);
        snap.balancer.pool_ids.push(PoolId(4));
        snap.balancer.addresses.push(make_addr(0x14));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 2 });
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(500 * WAD_18)));
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(1_500_000 * USDC_6)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(U256::from(WAD_18)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(usdc_scale));
        snap.balancer.swap_fee_wad.push(1_500_000_000_000_000u64);
        snap.balancer.amplification.push(0);

        // Pool 5: Imbalanced 2-coin CurveNg USDC/USDT (xp_in < xp_out exercises Newton branch)
        snap.curve_ng.pool_ids.push(PoolId(5));
        snap.curve_ng.addresses.push(make_addr(0x15));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(3_000_000 * USDC_6)));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(6_000_000 * USDC_6)));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.initial_a.push(20_000);
        snap.curve_ng.future_a.push(20_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(1_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
        snap.curve_ng.admin_fee.push(5_000_000_000);

        // Pool 6: CurveCrypto (non-concave -> must fail closed!)
        snap.curve_crypto.pool_ids.push(PoolId(6));
        snap.curve_crypto.addresses.push(make_addr(0x16));
        snap.curve_crypto
            .coin_range
            .push(RangeU32 { start: 0, len: 2 });
        snap.curve_crypto
            .balances
            .push(U256Bytes::from(U256::from(500 * WAD_18)));
        snap.curve_crypto
            .balances
            .push(U256Bytes::from(U256::from(1_500_000 * USDC_6)));

        let mk_path = |pid: u32| CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(pid),
                token_in: TokenId(1),
                token_out: TokenId(0),
            }],
            heuristic_score: 100,
        };
        let concave_paths = [mk_path(0), mk_path(1), mk_path(2), mk_path(3), mk_path(4)];
        let amt = U256::from(5_000 * USDC_6);
        let u_gross = compute_concave_gross_upper_bound(&snap, &concave_paths, amt, 5)
            .expect("proven-concave pools must yield an exact U_gross upper bound");
        let split_refs: Vec<&CandidatePath> = concave_paths.iter().collect();
        let each = amt / U256::from(5u64);
        let replay =
            replay_split_sequential(&snap, Chain::Base, &split_refs, &[each; 5], 0).unwrap();
        assert!(
            u_gross >= replay.total_amount_out,
            "U_gross ({u_gross}) must strictly bound multi-leg replay ({})",
            replay.total_amount_out
        );

        // Imbalanced 2-coin CurveNg bound must also dominate exact CurveNg swap output.
        let curve_p1 = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(5),
                token_in: TokenId(1),
                token_out: TokenId(2),
            }],
            heuristic_score: 100,
        };
        let curve_u =
            compute_concave_gross_upper_bound(&snap, &[curve_p1.clone(), curve_p1.clone()], amt, 2)
                .expect("imbalanced 2-coin CurveNg must yield a valid upper bound");
        let curve_replay =
            replay_split_sequential(&snap, Chain::Base, &[&curve_p1], &[amt], 0).unwrap();
        assert!(
            curve_u >= curve_replay.total_amount_out,
            "CurveNg U_gross ({curve_u}) must bound exact CurveNg output ({})",
            curve_replay.total_amount_out
        );

        // Fail-closed 1: CurveCrypto path returns None.
        let crypto_path = CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(5),
                    token_in: TokenId(1),
                    token_out: TokenId(2),
                },
                PathHop {
                    pool_id: PoolId(6),
                    token_in: TokenId(2),
                    token_out: TokenId(0),
                },
            ],
            heuristic_score: 100,
        };
        assert_eq!(
            compute_concave_gross_upper_bound(&snap, &[mk_path(0), crypto_path], amt, 2),
            None,
            "CurveCrypto must fail closed to None"
        );

        // Fail-closed 2: opposing pool directions across paths returns None.
        let rev_path = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(0),
                token_in: TokenId(0),
                token_out: TokenId(1),
            }],
            heuristic_score: 100,
        };
        assert_eq!(
            compute_concave_gross_upper_bound(&snap, &[mk_path(0), rev_path], amt, 2),
            None,
            "conflicting pool traversal directions must fail closed to None"
        );

        // Fail-closed 3: ExplicitZero gas and WeirollVm (`pipes_outputs`) return None for G_min_2.
        let mut pricer = ResolvedGasPricer::new(&snap);
        let usdc_asset = AssetId::erc20(Chain::Base, Address::repeat_byte(0x02));
        let zero_ctx = GasContext::new(0, None, usdc_asset, TokenId(0));
        assert_eq!(
            compute_min_two_leg_gas_out_token(
                &snap,
                &mut pricer,
                Chain::Base,
                zero_ctx,
                &concave_paths
            ),
            None,
            "ExplicitZero pricing must fail closed"
        );
        let weiroll_ctx = GasContext::new(30_000_000_000, None, usdc_asset, TokenId(0))
            .with_backend(ExecutionBackendKind::WeirollVm);
        assert_eq!(
            compute_min_two_leg_gas_out_token(
                &snap,
                &mut pricer,
                Chain::Base,
                weiroll_ctx,
                &concave_paths
            ),
            None,
            "WeirollVm pipes_outputs backend must fail closed"
        );

        // Soundness check: G_min_2 <= actual gas_cost_out_token for EVERY distinct pair (i, j).
        let priced_ctx = GasContext::new(30_000_000_000, None, usdc_asset, TokenId(0));
        let g_min_2 = compute_min_two_leg_gas_out_token(
            &snap,
            &mut pricer,
            Chain::Base,
            priced_ctx,
            &concave_paths,
        )
        .expect("priced 2-leg gas floor");
        assert!(g_min_2 > U256::ZERO);
        for (i, path_i) in concave_paths.iter().enumerate() {
            for (j, path_j) in concave_paths.iter().enumerate() {
                if i == j {
                    continue;
                }
                let eval = evaluate_active_set_with_pricer(
                    &snap,
                    &mut pricer,
                    Chain::Base,
                    &[path_i, path_j],
                    &[500_000_000u64, 500_000_000u64],
                    amt,
                    100,
                    priced_ctx,
                    ConvexBackendUsed::BracketedKkt,
                )
                .unwrap();
                assert!(
                    g_min_2 <= eval.gas_cost_out_token,
                    "G_min_2 ({g_min_2}) exceeded actual pair ({i},{j}) gas ({})",
                    eval.gas_cost_out_token
                );
            }
        }
    }

    fn brute_force_min_two_leg_gas_out_token(
        snapshot: &PoolSnapshot,
        pricer: &mut ResolvedGasPricer<'_>,
        chain: Chain,
        gas_ctx: GasContext,
        paths: &[CandidatePath],
    ) -> U256 {
        let mut best_wei: Option<U256> = None;
        let mut legs: SmallVec<[SwapLeg; 8]> = SmallVec::new();
        for (i, pi) in paths.iter().enumerate() {
            for (j, pj) in paths.iter().enumerate() {
                if i == j {
                    continue;
                }
                legs.clear();
                append_zero_tick_path_legs(snapshot, chain, pi, 0, &mut legs).unwrap();
                append_zero_tick_path_legs(snapshot, chain, pj, 1, &mut legs).unwrap();
                let (_, fee) = price_execution_layout(snapshot, gas_ctx, &legs).unwrap();
                best_wei = Some(best_wei.map_or(fee, |prev| prev.min(fee)));
            }
        }
        pricer
            .convert_wei_to_token_units_ceil(best_wei.unwrap(), gas_ctx.output_token_id)
            .unwrap()
    }

    const MIXED_ABI_POOL_SPECS: [(u8, [TokenId; 2], SwapWireAbi, u32); 11] = [
        (
            0x10,
            [TokenId(0), TokenId(1)],
            SwapWireAbi::UniV4Singleton,
            90_000,
        ),
        (
            0x11,
            [TokenId(0), TokenId(1)],
            SwapWireAbi::UniV4Singleton,
            95_000,
        ),
        (
            0x12,
            [TokenId(0), TokenId(1)],
            SwapWireAbi::UniV4Singleton,
            105_000,
        ),
        (
            0x13,
            [TokenId(0), TokenId(1)],
            SwapWireAbi::FluidDex,
            115_000,
        ),
        (
            0x14,
            [TokenId(0), TokenId(1)],
            SwapWireAbi::FluidDex,
            120_000,
        ),
        (0x20, [TokenId(1), TokenId(2)], SwapWireAbi::UniV2, 65_000),
        (0x21, [TokenId(2), TokenId(0)], SwapWireAbi::UniV2, 65_000),
        (0x22, [TokenId(1), TokenId(2)], SwapWireAbi::UniV2, 66_000),
        (0x23, [TokenId(2), TokenId(0)], SwapWireAbi::UniV2, 66_000),
        (0x24, [TokenId(1), TokenId(2)], SwapWireAbi::UniV2, 67_000),
        (0x25, [TokenId(2), TokenId(0)], SwapWireAbi::UniV2, 67_000),
    ];

    fn build_mixed_abi_floor_snapshot() -> PoolSnapshot {
        use alloy_primitives::{Address, B256};
        use hpm_domain::{BlockRef, ProtocolId, ProtocolVersion};
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolKindTag,
            PoolLocator, PoolSnapshotHeader, PoolVenueMeta, TokenFlags, TokenMeta,
        };

        const WAD_18: u128 = 1_000_000_000_000_000_000;
        const USDC_6: u128 = 1_000_000;
        let addr = |b: u8| AddressBytes::from(Address::repeat_byte(b));
        let tok = |address, decimals, custody_kind, hint| TokenMeta {
            address,
            decimals,
            flags: TokenFlags::NONE,
            custody_kind,
            base_price_hint_e18: hint,
        };
        let tokens = vec![
            tok(addr(0x01), 18, CustodyKind::FungibleErc20, 3_000 * WAD_18),
            tok(addr(0x02), 6, CustodyKind::FungibleErc20, WAD_18),
            tok(addr(0x03), 6, CustodyKind::FungibleErc20, WAD_18),
            tok(
                AddressBytes::from(Address::ZERO),
                18,
                CustodyKind::Native,
                3_000 * WAD_18,
            ),
        ];

        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locators = (0..MIXED_ABI_POOL_SPECS.len())
            .map(|idx| PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                row_index: u32::try_from(idx).unwrap(),
                flags,
            })
            .collect();
        let slices: Vec<&[TokenId]> = MIXED_ABI_POOL_SPECS
            .iter()
            .map(|s| s.1.as_slice())
            .collect();
        let csr = PoolGraphCsr::build(4, &slices, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 25_000_000,
            hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::ZERO,
            timestamp: 1_740_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for (idx, &(addr_byte, _, wire_abi, base_gas_units)) in
            MIXED_ABI_POOL_SPECS.iter().enumerate()
        {
            snap.uni_v2
                .pool_ids
                .push(PoolId(u32::try_from(idx).unwrap()));
            snap.uni_v2.addresses.push(addr(addr_byte));
            snap.uni_v2.reserve0.push(500 * WAD_18);
            snap.uni_v2.reserve1.push(1_500_000 * USDC_6);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(base_gas_units);
            snap.venue_meta.push(PoolVenueMeta {
                protocol_id: ProtocolId::UniswapV2,
                version: ProtocolVersion::V2,
                wire_abi,
                venue_anchor: addr(addr_byte),
                base_gas_units,
                per_step_gas_units: 0,
                singleton_group: 0,
            });
        }
        snap
    }

    fn pair_fee_out_token(
        snapshot: &PoolSnapshot,
        pricer: &mut ResolvedGasPricer<'_>,
        chain: Chain,
        gas_ctx: GasContext,
        pa: &CandidatePath,
        pb: &CandidatePath,
    ) -> U256 {
        let mut legs: SmallVec<[SwapLeg; 8]> = SmallVec::new();
        append_zero_tick_path_legs(snapshot, chain, pa, 0, &mut legs).unwrap();
        append_zero_tick_path_legs(snapshot, chain, pb, 1, &mut legs).unwrap();
        let (_, fee_wei) = price_execution_layout(snapshot, gas_ctx, &legs).unwrap();
        pricer
            .convert_wei_to_token_units_ceil(fee_wei, gas_ctx.output_token_id)
            .unwrap()
    }

    #[test]
    fn min_two_leg_gas_floor_matches_brute_force_under_high_l1_da_atomic() {
        use alloy_primitives::Address;
        use hpm_domain::AssetId;
        use smallvec::smallvec;

        use crate::subgraph::PathHop;

        let snap = build_mixed_abi_floor_snapshot();
        let mk_single = |pid: u32| CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(pid),
                token_in: TokenId(1),
                token_out: TokenId(0),
            }],
            heuristic_score: 100,
        };
        let atomic_paths = [
            mk_single(0),
            mk_single(1),
            mk_single(2),
            mk_single(3),
            mk_single(4),
        ];
        let usdc_asset = AssetId::erc20(Chain::Base, Address::repeat_byte(0x02));
        let mut pricer = ResolvedGasPricer::new(&snap);

        // P0/P1/P2 sort ahead of P3/P4 by warm_gas, yet (P3, P4) is strictly cheapest under
        // high L1 DA fees because compact FluidDex calldata (132 B) dominates UniV4Singleton
        // calldata (1,156 B).
        for da_model in [
            RoutingDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 100_000_000_000,
                per_l1_calldata_byte_wei: 1_000_000_000_000,
                l2_base_fee_wei: 10_000_000,
            },
            RoutingDaModel::OpStack {
                l1_base_fee_wei: 100_000_000_000,
                blob_base_fee_wei: 10_000_000_000,
                base_fee_scalar: 1_368,
                blob_fee_scalar: 810_949,
                operator_fee_scalar: 0,
                operator_fee_constant: 0,
                is_fjord: true,
            },
        ] {
            let ctx = GasContext::new(10_000_000, None, usdc_asset, TokenId(0))
                .with_pricing(GasPricingMode::Priced, da_model);
            let fast = compute_min_two_leg_gas_out_token(
                &snap,
                &mut pricer,
                Chain::Base,
                ctx,
                &atomic_paths,
            )
            .expect("atomic G_min_2 under high L1 DA");
            let brute = brute_force_min_two_leg_gas_out_token(
                &snap,
                &mut pricer,
                Chain::Base,
                ctx,
                &atomic_paths,
            );
            assert_eq!(
                fast, brute,
                "atomic G_min_2 drifted from exhaustive brute force"
            );
            let fee_01 = pair_fee_out_token(
                &snap,
                &mut pricer,
                Chain::Base,
                ctx,
                atomic_paths.first().unwrap(),
                atomic_paths.get(1).unwrap(),
            );
            assert!(
                fast < fee_01,
                "later compact-ABI pair (P3, P4) ({fast}) must beat early heavy-ABI pair (P0, P1) ({fee_01})"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive 46-token gas pricer parity test across inline, overflow, TwoPools, wide pools, and DA modes"
    )]
    fn resolved_gas_pricer_with_index_matches_unindexed_across_50_tokens_and_wide_pools() {
        use alloy_primitives::{Address, B256, address};
        use hpm_domain::{AssetId, BlockRef};
        use hpm_pool_state::{
            AddressBytes, PoolBitmaps, PoolGraphCsr, PoolLocator, PoolSnapshotHeader, RangeU32,
            TokenFlags, TokenMeta, U256Bytes,
        };

        const NUM_TOKENS: usize = 46;
        type V2Spec = (u128, u128, u16, u32, u32, UniV2Flavor, i128, i128);
        let weth_addr = address!("4200000000000000000000000000000000000006");
        let eth_unit = 1_000_000_000_000_000_000u128;

        let mut tokens = Vec::with_capacity(NUM_TOKENS);
        // Token 0: canonical Base WETH; Token 1: native ETH; Tokens 2..44: diverse ERC-20s;
        // Token 45: unpriced ERC-20 with no pool & 0 hint.
        tokens.push(TokenMeta {
            address: AddressBytes::from(weth_addr),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000 * eth_unit,
        });
        tokens.push(TokenMeta {
            address: AddressBytes::from(Address::ZERO),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::Native,
            base_price_hint_e18: 3_000 * eth_unit,
        });
        for t in 2..NUM_TOKENS {
            let mut raw = [0u8; 20];
            raw[0] = 0xCC;
            let t_u32 = u32::try_from(t).expect("fits u32");
            if let Some(tail) = raw.get_mut(16..) {
                tail.copy_from_slice(&t_u32.to_be_bytes());
            }
            let (decimals, hint) = match t {
                2 | 3 => (6u8, eth_unit),
                4 => (8u8, 90_000 * eth_unit),
                45 => (18u8, 0u128),
                _ => (
                    18u8,
                    u128::from(t_u32).saturating_add(1).saturating_mul(eth_unit),
                ),
            };
            tokens.push(TokenMeta {
                address: AddressBytes::from(Address::from(raw)),
                decimals,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: hint,
            });
        }

        let active_flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let paused_flags = PoolFlags::new(PoolFlags::PAUSED);

        let mut pool_tokens: Vec<Vec<TokenId>> = Vec::new();
        let mut locators: Vec<PoolLocator> = Vec::new();
        let mut liquid_ids: Vec<u32> = Vec::new();
        let mut v2_specs: Vec<V2Spec> = Vec::new();

        // Add diverse WETH<->token pools for tokens 2..36 (exceeding INLINE_TOKEN_CACHE_CAP = 16):
        // includes paused deeper pool, non-liquid deeper pool vs liquid shallower pool, 0-fee,
        // asymmetric fee, Fraxswap TWAMM, and equal-depth tie-break.
        for t in 2..36u32 {
            // Paused giant pool (must be ignored).
            let pid_p = u32::try_from(pool_tokens.len()).expect("fits u32");
            pool_tokens.push(vec![TokenId(0), TokenId(t)]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: paused_flags,
                row_index: u32::try_from(v2_specs.len()).expect("fits u32"),
            });
            liquid_ids.push(pid_p);
            v2_specs.push((
                9_000 * eth_unit,
                9_000_000 * eth_unit,
                30,
                3_000,
                3_000,
                UniV2Flavor::Standard,
                0,
                0,
            ));

            // Non-liquid deeper pool.
            pool_tokens.push(vec![TokenId(0), TokenId(t)]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: active_flags,
                row_index: u32::try_from(v2_specs.len()).expect("fits u32"),
            });
            v2_specs.push((
                500 * eth_unit,
                500_000 * eth_unit,
                25,
                2_500,
                2_500,
                UniV2Flavor::Standard,
                0,
                0,
            ));

            // Liquid verified pool with varied fees/flavors (wins over non-liquid).
            let pid_l = u32::try_from(pool_tokens.len()).expect("fits u32");
            pool_tokens.push(vec![TokenId(0), TokenId(t)]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: active_flags,
                row_index: u32::try_from(v2_specs.len()).expect("fits u32"),
            });
            liquid_ids.push(pid_l);
            let (r0, r1) = match t {
                2 | 3 => (100 * eth_unit, 300_000 * 1_000_000u128),
                4 => (100 * eth_unit, 3 * 100_000_000u128),
                _ => (
                    100 * eth_unit,
                    u128::from(t)
                        .saturating_mul(1_000)
                        .saturating_add(100_000)
                        .saturating_mul(eth_unit),
                ),
            };
            let (bps, p01, p10, flv, tw0, tw1) = match t % 5 {
                0 => (0, 0, 0, UniV2Flavor::Standard, 0, 0),
                1 => (30, 1_500, 4_500, UniV2Flavor::AsymmetricFee, 0, 0),
                2 => (
                    30,
                    3_000,
                    3_000,
                    UniV2Flavor::FraxswapTwamm,
                    1_000_000_000_000,
                    -1_000_000_000_000,
                ),
                3 => (25, 2_500, 2_500, UniV2Flavor::Standard, 0, 0),
                _ => (30, 3_000, 3_000, UniV2Flavor::Standard, 0, 0),
            };
            v2_specs.push((r0, r1, bps, p01, p10, flv, tw0, tw1));
        }

        // Also add a native ETH <-> Token(5) pool so Token(5) exercises the TwoPools FullFallback path.
        let pid_nat = u32::try_from(pool_tokens.len()).expect("fits u32");
        pool_tokens.push(vec![TokenId(1), TokenId(5)]);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: active_flags,
            row_index: u32::try_from(v2_specs.len()).expect("fits u32"),
        });
        liquid_ids.push(pid_nat);
        v2_specs.push((
            150 * eth_unit,
            150_000 * eth_unit,
            30,
            3_000,
            3_000,
            UniV2Flavor::Standard,
            0,
            0,
        ));

        // Add a 10-token Balancer Weighted pool (> PAIR_INDEX_MAX_TOKENS = 8, in wide_multi_token_pools)
        // linking WETH (0) to tokens 36..45 so wide_multi_token_pools parity is proven.
        let pid_wide = u32::try_from(pool_tokens.len()).expect("fits u32");
        let wide_toks: Vec<TokenId> = core::iter::once(TokenId(0))
            .chain((36..45u32).map(TokenId))
            .collect();
        pool_tokens.push(wide_toks);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::Balancer,
            flags: active_flags,
            row_index: 0,
        });
        liquid_ids.push(pid_wide);

        let slices: Vec<&[TokenId]> = pool_tokens.iter().map(Vec::as_slice).collect();
        let csr = PoolGraphCsr::build(
            u32::try_from(NUM_TOKENS).expect("fits u32"),
            &slices,
            locators,
        )
        .expect("build csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        for pid in liquid_ids {
            bitmaps.liquid_tier_pools.insert(pid);
        }
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 63_600_000,
            hash: B256::repeat_byte(0x55),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_200_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for (idx, &(r0, r1, bps, p01, p10, flv, tw0, tw1)) in v2_specs.iter().enumerate() {
            let pid_u32 = u32::try_from(idx).expect("fits u32");
            let mut raw = [0u8; 20];
            raw[0] = 0xDD;
            if let Some(tail) = raw.get_mut(16..) {
                tail.copy_from_slice(&pid_u32.to_be_bytes());
            }
            snap.uni_v2.pool_ids.push(PoolId(pid_u32));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(Address::from(raw)));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(bps);
            snap.uni_v2.fee_ppm_01.push(p01);
            snap.uni_v2.fee_ppm_10.push(p10);
            snap.uni_v2.flavor.push(flv);
            snap.uni_v2.twamm_virtual_offset0.push(tw0);
            snap.uni_v2.twamm_virtual_offset1.push(tw1);
        }
        snap.balancer.pool_ids.push(PoolId(pid_wide));
        snap.balancer
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0xEE)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 10 });
        for _ in 0..10 {
            snap.balancer
                .balances
                .push(U256Bytes::from(U256::from(50 * eth_unit)));
            snap.balancer
                .weights_wad
                .push(U256Bytes::from(U256::from(100_000_000_000_000_000u128)));
            snap.balancer
                .scaling_factors
                .push(U256Bytes::from(U256::from(eth_unit)));
        }
        snap.balancer.swap_fee_wad.push(3_000_000_000_000_000);
        snap.balancer.amplification.push(0);

        let mut scratch = crate::subgraph::RoutingScratchpad::new();
        let graph_index = scratch.ensure_graph_index(&snap);
        assert!(graph_index.matches_snapshot_for_gas(&snap));

        let mut pricer = ResolvedGasPricer::new(&snap);
        let fee_samples = [
            U256::ZERO,
            U256::from(12_345_678_901_234u128),
            GAS_PROBE_REF_WEI,
            U256::from(5_000_000_000_000_000u128),
        ];

        // Query every token twice across all fee levels (exercising cold, inline, overflow,
        // TwoPools fallback, wide multi-token pools, HintOnly, Identity, and unpriced error).
        for _pass in 0..2 {
            for &fee_wei in &fee_samples {
                for t in 0..NUM_TOKENS {
                    let tid = TokenId(u32::try_from(t).expect("fits u32"));
                    let got = pricer.convert_wei_to_token_units_ceil_with_index(
                        fee_wei,
                        tid,
                        Some(graph_index.as_ref()),
                    );
                    let expected = convert_wei_fee_to_token_units_ceil(&snap, fee_wei, tid);
                    assert_eq!(
                        got.is_ok(),
                        expected.is_ok(),
                        "status mismatch for token={t} fee={fee_wei}: got={got:?} expected={expected:?}"
                    );
                    if let (Ok(g), Ok(e)) = (got, expected) {
                        assert_eq!(g, e, "value mismatch for token={t} fee={fee_wei}");
                    }
                }
            }
        }

        // Verify `screen_fee_in_token_ceil` matches `estimate_screen_fee` + unindexed conversion
        // across Priced (with OpStack Fjord DA), ExplicitZero, and Unpriced modes.
        let usdc_asset = AssetId::erc20(
            Chain::Base,
            snap.tokens.get(2).expect("usdc token").address.to_address(),
        );
        let mut op_ctx = GasContext::new(50_000_000, None, usdc_asset, TokenId(2));
        op_ctx.da_model = RoutingDaModel::OpStack {
            l1_base_fee_wei: 2_000_000_000,
            blob_base_fee_wei: 100_000_000,
            base_fee_scalar: 1_368,
            blob_fee_scalar: 810_949,
            is_fjord: true,
            operator_fee_scalar: 100,
            operator_fee_constant: 5_000,
        };
        let mut zero_ctx = op_ctx;
        zero_ctx.pricing_mode = GasPricingMode::ExplicitZero;
        let mut unpriced_ctx = op_ctx;
        unpriced_ctx.pricing_mode = GasPricingMode::Unpriced;

        for t in 0..45u32 {
            let tid = TokenId(t);
            let got_op = pricer
                .screen_fee_in_token_ceil(op_ctx, 105_000, 160, tid, Some(graph_index.as_ref()))
                .expect("op screen fee");
            let fee_wei = estimate_screen_fee(&snap, op_ctx, 105_000, 160).expect("fee wei");
            let exp_op = convert_wei_fee_to_token_units_ceil(&snap, fee_wei, tid).expect("conv");
            assert_eq!(got_op, exp_op, "screen_fee mismatch for token={t}");
            assert_eq!(
                pricer
                    .screen_fee_in_token_ceil(
                        zero_ctx,
                        105_000,
                        160,
                        tid,
                        Some(graph_index.as_ref())
                    )
                    .expect("zero fee"),
                U256::ZERO
            );
            assert!(
                pricer
                    .screen_fee_in_token_ceil(
                        unpriced_ctx,
                        105_000,
                        160,
                        tid,
                        Some(graph_index.as_ref()),
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn min_two_leg_gas_floor_matches_brute_force_under_mixed_hops_direct() {
        use alloy_primitives::Address;
        use hpm_domain::AssetId;
        use smallvec::smallvec;

        use crate::subgraph::PathHop;

        let mut snap = build_mixed_abi_floor_snapshot();
        snap.venue_meta.get_mut(3).unwrap().base_gas_units = 135_000;
        snap.venue_meta.get_mut(4).unwrap().base_gas_units = 138_000;
        let mk_single = |pid: u32| CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(pid),
                token_in: TokenId(1),
                token_out: TokenId(0),
            }],
            heuristic_score: 100,
        };
        let mk_two_hop = |p_a: u32, p_b: u32| CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(p_a),
                    token_in: TokenId(1),
                    token_out: TokenId(2),
                },
                PathHop {
                    pool_id: PoolId(p_b),
                    token_in: TokenId(2),
                    token_out: TokenId(0),
                },
            ],
            heuristic_score: 100,
        };
        // 2-hop paths have slightly lower warm_gas (130k, 132k, 134k) than 1-hop paths
        // (135k, 138k) but pay extra 21k base tx gas in DirectHolderSequence mode.
        let direct_paths = [
            mk_two_hop(5, 6),
            mk_two_hop(7, 8),
            mk_two_hop(9, 10),
            mk_single(3),
            mk_single(4),
        ];
        let usdc_asset = AssetId::erc20(Chain::Base, Address::repeat_byte(0x02));
        let direct_ctx = GasContext::new(30_000_000_000, None, usdc_asset, TokenId(0))
            .with_backend(ExecutionBackendKind::DirectHolderSequence);
        let mut pricer = ResolvedGasPricer::new(&snap);
        let fast = compute_min_two_leg_gas_out_token(
            &snap,
            &mut pricer,
            Chain::Base,
            direct_ctx,
            &direct_paths,
        )
        .expect("DirectHolderSequence G_min_2");
        let brute = brute_force_min_two_leg_gas_out_token(
            &snap,
            &mut pricer,
            Chain::Base,
            direct_ctx,
            &direct_paths,
        );
        assert_eq!(
            fast, brute,
            "DirectHolderSequence G_min_2 drifted from exhaustive brute force"
        );
        let fee_2hop = pair_fee_out_token(
            &snap,
            &mut pricer,
            Chain::Base,
            direct_ctx,
            direct_paths.first().unwrap(),
            direct_paths.get(1).unwrap(),
        );
        assert!(
            fast < fee_2hop,
            "later 1-hop pair ({fast}) must beat early 2-hop pair ({fee_2hop}) in DirectHolderSequence"
        );
    }
}
