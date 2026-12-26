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

use alloy_primitives::{Address, U256, address};
use hashbrown::HashMap;
use hpm_domain::{AssetId, AssetKind, Chain, SwapWireAbi};
use hpm_pool_state::{CustodyKind, PoolFlags, PoolId, PoolSnapshot, PoolVenueMeta, TokenId};
use hpm_protocols::amm_registry::{
    gas_profile_for_wire_abi, router_for_protocol_wire_indexed, router_for_venue_wire_indexed,
    swap_calldata_bytes,
};
use smallvec::SmallVec;

use crate::convex::{ContinuousSplitCandidate, SPLIT_WEIGHT_SCALE, Stage3PathModelCache};
use crate::error::RoutingError;
use crate::math::WAD;
use crate::num::{pow10_u256, u256_mul_div_ceil};
use crate::replay::{
    PreparedHopQuoteCache, SnapshotView, SplitReplayOutcome, SplitShape,
    replay_weighted_split_at_guaranteed_inputs,
    replay_weighted_split_at_guaranteed_inputs_with_cache, widen,
};
use crate::subgraph::{
    CandidatePath, CandidateSubgraph, MAX_CANDIDATE_PATHS, fast_pool_depth_score,
};
use crate::types::{
    ConvexBackendUsed, FinalistLimit, MonotonicClock, SolveBudget, SolveClock, SwapLeg,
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
    let mut model_cache = Stage3PathModelCache::new(amount_in);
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

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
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
    let max_splits_us = usize::from(max_splits.clamp(1, 6));
    let top_m_us = if top_m == u8::MAX {
        usize::MAX
    } else {
        usize::from(FinalistLimit::new(top_m)?.get())
    };

    // Pre-flight dimensional gas validation so missing native/base/output price hints fail closed
    // immediately (`InvalidSnapshot` / `InvalidRequest` / `GasUnpriced`) instead of collapsing
    // into `Infeasible`. Also primes `pricer` for `base_currency` and `output_token_id`.
    pricer.preflight(gas_ctx)?;

    let mut evaluated: Vec<EvaluatedActiveSet> = Vec::with_capacity(32);
    let mut evaluations: u32 = 0;
    let mut pruned_dust_splits: u32 = 0;
    let mut replay_us: u64 = 0;

    // 1. Evaluate all k = 1 single-path incumbents first (immediate executable fallback!).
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

#[derive(Clone, Copy, Debug)]
struct CachedGasPool {
    source: TokenId,
    pool: PoolId,
    /// Pre-quoted `quote_pool_swap(snapshot, pool, source, target, GAS_PROBE_REF_WEI)` output.
    ref_probe_out: Option<U256>,
}

#[derive(Clone, Copy, Debug)]
enum ResolvedTokenGasRate {
    Identity,
    DirectPools {
        native_pool: Option<CachedGasPool>,
        wrapped_pool: Option<CachedGasPool>,
        decimals: u8,
        target_hint_e18: u128,
    },
    HintOnly {
        decimals: u8,
        target_hint_e18: u128,
    },
    MissingToken,
}

/// Per-trade stack-allocated gas conversion cache (zero cross-request state, zero heap allocs).
///
/// Resolves native/wrapped token IDs, price hints, and deepest verified native-to-token gas pools
/// (plus their `1e15 wei` reference probe output) once per trade instead of rescanning all
/// native/WETH-incident pools on every Stage-1 edge and Stage-3 candidate.
#[derive(Debug)]
pub(crate) struct ResolvedGasPricer<'a> {
    snapshot: &'a PoolSnapshot,
    native_tid: Option<TokenId>,
    wrapped_tid: Option<TokenId>,
    wrapped_addr: Option<Address>,
    native_hint_e18: Option<u128>,
    /// Ring-bounded stack cache of resolved token gas rates.
    token_rates: SmallVec<[(TokenId, ResolvedTokenGasRate); 8]>,
    rate_cursor: usize,
    /// Ring-bounded stack cache of recent `(target_token, total_wei) -> token_units` hits.
    last_quotes: SmallVec<[(TokenId, U256, U256); 8]>,
    quote_cursor: usize,
    /// Single-slot cache of the most recent `(base_currency, output_token_id, fee_wei) -> (base, out)`.
    last_fee: Option<(AssetId, TokenId, U256, U256, U256)>,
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
        Self {
            snapshot,
            native_tid,
            wrapped_tid,
            wrapped_addr,
            native_hint_e18,
            token_rates: SmallVec::new(),
            rate_cursor: 0,
            last_quotes: SmallVec::new(),
            quote_cursor: 0,
            last_fee: None,
            base_token_cache: None,
        }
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
    pub(crate) fn convert_wei_to_token_units_ceil(
        &mut self,
        total_wei: U256,
        target_token: TokenId,
    ) -> Result<U256, RoutingError> {
        if total_wei.is_zero() {
            return Ok(U256::ZERO);
        }
        for &(tok, wei, out) in &self.last_quotes {
            if tok == target_token && wei == total_wei {
                return Ok(out);
            }
        }
        let rate = self.token_rate(target_token);
        let result = match rate {
            ResolvedTokenGasRate::Identity => Ok(total_wei),
            ResolvedTokenGasRate::MissingToken => Err(RoutingError::InvalidSnapshot(
                "gas conversion target token missing from PoolSnapshot",
            )),
            ResolvedTokenGasRate::DirectPools {
                native_pool,
                wrapped_pool,
                decimals,
                target_hint_e18,
            } => {
                let mut quoted = None;
                for pool_opt in [native_pool, wrapped_pool] {
                    if let Some(cp) = pool_opt
                        && let Some(val) =
                            eval_cached_gas_pool(self.snapshot, cp, target_token, total_wei)
                    {
                        quoted = Some(val);
                        break;
                    }
                }
                match quoted {
                    Some(val) => Ok(val),
                    None => wei_to_token_via_hints(
                        total_wei,
                        self.native_hint_e18,
                        decimals,
                        target_hint_e18,
                        target_token,
                    ),
                }
            }
            ResolvedTokenGasRate::HintOnly {
                decimals,
                target_hint_e18,
            } => wei_to_token_via_hints(
                total_wei,
                self.native_hint_e18,
                decimals,
                target_hint_e18,
                target_token,
            ),
        }?;
        self.record_quote(target_token, total_wei, result);
        Ok(result)
    }

    fn token_rate(&mut self, target_token: TokenId) -> ResolvedTokenGasRate {
        for &(tok, rate) in &self.token_rates {
            if tok == target_token {
                return rate;
            }
        }
        let rate = self.resolve_token_rate(target_token);
        if self.token_rates.len() < 8 {
            self.token_rates.push((target_token, rate));
        } else {
            let slot_idx = self.rate_cursor % 8;
            if let Some(slot) = self.token_rates.get_mut(slot_idx) {
                *slot = (target_token, rate);
            }
            self.rate_cursor = self.rate_cursor.wrapping_add(1);
        }
        rate
    }

    fn resolve_token_rate(&self, target_token: TokenId) -> ResolvedTokenGasRate {
        let Some(meta) = self.snapshot.token_meta(target_token) else {
            return ResolvedTokenGasRate::MissingToken;
        };
        if meta.custody_kind == CustodyKind::Native {
            return ResolvedTokenGasRate::Identity;
        }
        if self.wrapped_addr == Some(meta.address.to_address()) && meta.decimals == 18 {
            return ResolvedTokenGasRate::Identity;
        }
        let build_pool = |source_opt: Option<TokenId>| -> Option<CachedGasPool> {
            let source = source_opt?;
            let pool = select_deepest_verified_gas_pool(self.snapshot, source, target_token)?;
            let ref_probe_out = hpm_protocols::math::quote_pool_swap(
                self.snapshot,
                pool,
                source,
                target_token,
                GAS_PROBE_REF_WEI,
            )
            .ok()
            .filter(|q| !q.amount_out.is_zero())
            .map(|q| q.amount_out);
            Some(CachedGasPool {
                source,
                pool,
                ref_probe_out,
            })
        };
        let native_pool = build_pool(self.native_tid);
        let wrapped_pool = if self.wrapped_tid == self.native_tid {
            None
        } else {
            build_pool(self.wrapped_tid)
        };
        if native_pool.is_some() || wrapped_pool.is_some() {
            ResolvedTokenGasRate::DirectPools {
                native_pool,
                wrapped_pool,
                decimals: meta.decimals,
                target_hint_e18: meta.base_price_hint_e18,
            }
        } else {
            ResolvedTokenGasRate::HintOnly {
                decimals: meta.decimals,
                target_hint_e18: meta.base_price_hint_e18,
            }
        }
    }

    fn record_quote(&mut self, target_token: TokenId, total_wei: U256, out: U256) {
        if self.last_quotes.len() < 8 {
            self.last_quotes.push((target_token, total_wei, out));
        } else {
            let slot_idx = self.quote_cursor % 8;
            if let Some(slot) = self.last_quotes.get_mut(slot_idx) {
                *slot = (target_token, total_wei, out);
            }
            self.quote_cursor = self.quote_cursor.wrapping_add(1);
        }
    }
}

fn eval_cached_gas_pool(
    snapshot: &PoolSnapshot,
    cp: CachedGasPool,
    target: TokenId,
    total_wei: U256,
) -> Option<U256> {
    if total_wei <= GAS_PROBE_REF_WEI {
        let probe = cp
            .ref_probe_out
            .and_then(|out| u256_mul_div_ceil(total_wei, out, GAS_PROBE_REF_WEI).ok());
        let direct =
            hpm_protocols::math::quote_pool_swap(snapshot, cp.pool, cp.source, target, total_wei)
                .ok()
                .map(|q| q.amount_out.saturating_add(U256::from(1u64)));
        probe.into_iter().chain(direct).max()
    } else {
        // When `total_wei > GAS_PROBE_REF_WEI`, `probe_wei == total_wei`, so a single quote
        // produces both `probe` (`q.amount_out`) and `direct` (`q.amount_out + 1`), whose max is
        // `q.amount_out + 1`.
        hpm_protocols::math::quote_pool_swap(snapshot, cp.pool, cp.source, target, total_wei)
            .ok()
            .map(|q| q.amount_out.saturating_add(U256::from(1u64)))
    }
}

fn wei_to_token_via_hints(
    total_wei: U256,
    native_hint_opt: Option<u128>,
    decimals: u8,
    target_hint_e18: u128,
    target_token: TokenId,
) -> Result<U256, RoutingError> {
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

fn select_deepest_verified_gas_pool(
    snapshot: &PoolSnapshot,
    native_tid: TokenId,
    target_token: TokenId,
) -> Option<PoolId> {
    type PoolRank = (bool, u64, std::cmp::Reverse<u32>);
    let native_pools = snapshot.pools_for_token(native_tid)?;
    let target_pools = snapshot.pools_for_token(target_token)?;
    // Iterate the smaller adjacency list so non-hub targets never scan 2,000+ WETH pools.
    let (scan_pools, other_token) = if target_pools.len() < native_pools.len() {
        (target_pools, native_tid)
    } else {
        (native_pools, target_token)
    };
    let mut best: Option<(PoolRank, PoolId)> = None;
    for &pid in scan_pools {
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
        if !snapshot
            .csr
            .tokens_for_pool(pid)
            .is_some_and(|toks| toks.contains(&other_token))
        {
            continue;
        }
        let depth = fast_pool_depth_score(snapshot, pid);
        if depth == 0 {
            continue;
        }
        let rank = (
            snapshot.bitmaps.liquid_tier_pools.contains(pid.0),
            depth,
            std::cmp::Reverse(pid.0),
        );
        if best.is_none_or(|(best_rank, _)| rank > best_rank) {
            best = Some((rank, pid));
        }
    }
    best.map(|(_, pid)| pid)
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
}
