//! Dual Valuation Engine & Market-Inefficiency / Exit-Trap Detector (`SPEC-04 §3`).
//!
//! Simultaneously computes:
//! - Engine A (`onchain_mark_base`): pure onchain accounting/exchange-rate mark (monotonic `Known<T>`
//!   freshness — NEVER silently substitutes `0` on missing/stale prices!)
//! - Engine B (`swap_realizable_base`): ordered full unwind net of slippage, exit fees, gas, and
//!   claim costs, strictly bounded by real market exit capacity (`FC-09`), with explicit
//!   `Valued | Locked | Unpriced | NoExecutableRoute | Incomplete` outcomes.

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, BlockRef, Bps, DualValuation, FrictionBreakdown, InefficiencyStatus, Known,
    ValuationCompleteness, ValuationOutcome,
};
use hpm_kernel::{
    BPS_DENOMINATOR, CustodyNodeMode, KernelMathError, Rounding, inefficiency_gap_bps_u128,
};
use serde::{Deserialize, Serialize};

use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val};

/// Verifiable onchain oracle / exchange-rate provenance for a mark-to-model price input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceEvidence {
    /// Source oracle or vault contract address.
    pub source_contract: Address,
    /// Pinned EVM block reference.
    pub block_ref: BlockRef,
    /// Oracle update timestamp in Unix seconds.
    pub oracle_updated_at_unix_secs: u64,
    /// Oracle confidence score in basis points (`10_000` = 100%).
    pub confidence_bps: Bps,
}

/// Policy thresholds governing dual-valuation freshness and spread classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualValuationPolicy {
    /// Mandate maximum tolerated drain/spread before hard `CriticalAnomalyOrTrap` alert.
    pub max_drain_bps: Bps,
    /// Maximum tolerated staleness (in blocks) for `Known::Stale` oracle inputs (`0` = fresh only).
    pub max_stale_blocks: u64,
    /// Nominal liquid-exit ceiling (default `50` bps per `SPEC-04 §3.3`).
    pub nominal_spread_bps: u32,
    /// Elevated friction ceiling (default `200` bps).
    pub elevated_spread_bps: u32,
    /// High illiquidity ceiling (default `500` bps; above this is `CriticalAnomalyOrTrap`).
    pub high_illiquidity_spread_bps: u32,
}

impl DualValuationPolicy {
    /// Standard policy aligned 1:1 with `SPEC-04 §3.3` thresholds (`50 / 200 / 500` bps).
    #[must_use]
    pub const fn standard(max_drain_bps: Bps, max_stale_blocks: u64) -> Self {
        Self {
            max_drain_bps,
            max_stale_blocks,
            nominal_spread_bps: 50,
            elevated_spread_bps: 200,
            high_illiquidity_spread_bps: 500,
        }
    }
}

/// Ordered full-unwind valuation input (`SPEC-04 §3.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed realizable-unwind outcome ontology per SPEC-04 §3"
)]
#[expect(
    clippy::large_enum_variant,
    reason = "passed by reference into compute_dual_valuation; inline Executable variant avoids heap boxing on the hot valuation path"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnwindValuationInput {
    /// Legal, REVM-verified full unwind path exists at the pinned `BlockRef`.
    Executable {
        /// Net realizable `base_currency` proceeds after unwinding, repaying in-unwind debt,
        /// paying slippage, protocol exit fees, claim costs, and gas.
        net_realizable_base: U256,
        /// Optional joint portfolio unwind share (captures shared pool depth & netting).
        joint_realizable_base: Option<U256>,
        /// Optional real market exit liquidity capacity cap in `base_currency` (`FC-09`).
        exit_capacity_cap_base: Option<U256>,
        /// AMM slippage / price impact cost in `base_currency`.
        slippage_base: U256,
        /// Protocol withdrawal / exit / claim fees in `base_currency`.
        protocol_exit_fees_base: U256,
        /// EVM execution + Base L1 DA + operator gas cost in `base_currency`.
        gas_cost_base: U256,
    },
    /// Asset is subject to a lockup, unstaking queue, or pre-maturity redemption restriction.
    Locked {
        /// Optional unlock Unix timestamp in seconds.
        unlock_unix_secs: Option<u64>,
        /// Explanation.
        reason: String,
    },
    /// No legal executable unwind route exists (paused contract, zero liquidity, etc.).
    NoExecutableRoute {
        /// Explanation.
        reason: String,
    },
    /// Synthesized unwind route reverted inside local REVM (potential honeypot / trapped vault!).
    Reverted {
        /// Decoded revert reason.
        reason: String,
    },
}

/// Computes a canonical [`DualValuation`] DTO simultaneously evaluating onchain mark-to-model worth
/// and capacity-bounded realizable unwind worth (`SPEC-04 §3.3`, `ACCT-002`).
///
/// Enforces:
/// - Missing or overly stale mark prices emit `mark_outcome = ValuationOutcome::Unpriced` and
///   `onchain_mark_base = None` (NEVER zero!).
/// - Locked positions emit `unwind_outcome = ValuationOutcome::Locked` and
///   `swap_realizable_base = None`.
/// - Reverted unwinds emit `unwind_outcome = ValuationOutcome::NoExecutableRoute` and
///   `status = InefficiencyStatus::CriticalAnomalyOrTrap`.
/// - Realizable proceeds are strictly capped by `exit_capacity_cap_base` (`FC-09`).
/// - Spread basis points are rounded conservatively [`Rounding::Up`].
///
/// # Errors
///
/// Returns [`AccountingError::Math`] on 256-bit arithmetic overflow.
pub fn compute_dual_valuation(
    base_currency: AssetId,
    mark_input: Known<U256>,
    unwind_input: &UnwindValuationInput,
    policy: DualValuationPolicy,
) -> Result<DualValuation, AccountingError> {
    let resolved_mark: Option<U256> = mark_input.accept_stale(policy.max_stale_blocks).ok();
    let mark_outcome = if resolved_mark.is_some() {
        ValuationOutcome::Valued
    } else {
        ValuationOutcome::Unpriced
    };

    match unwind_input {
        UnwindValuationInput::Executable {
            net_realizable_base,
            joint_realizable_base,
            exit_capacity_cap_base,
            slippage_base,
            protocol_exit_fees_base,
            gas_cost_base,
        } => compute_executable_dual_valuation(
            base_currency,
            resolved_mark,
            mark_outcome,
            &ExecutableUnwindRef {
                net_realizable: *net_realizable_base,
                joint_realizable: *joint_realizable_base,
                exit_capacity_cap: *exit_capacity_cap_base,
                slippage: *slippage_base,
                protocol_exit_fees: *protocol_exit_fees_base,
                gas_cost: *gas_cost_base,
            },
            policy,
        ),
        UnwindValuationInput::Locked { .. } => Ok(non_executable_dual_valuation(
            base_currency,
            resolved_mark,
            mark_outcome,
            ValuationOutcome::Locked,
            InefficiencyStatus::Incomplete,
        )),
        UnwindValuationInput::NoExecutableRoute { .. } => Ok(non_executable_dual_valuation(
            base_currency,
            resolved_mark,
            mark_outcome,
            ValuationOutcome::NoExecutableRoute,
            InefficiencyStatus::Incomplete,
        )),
        UnwindValuationInput::Reverted { .. } => Ok(reverted_dual_valuation(
            base_currency,
            resolved_mark,
            mark_outcome,
        )),
    }
}

struct ExecutableUnwindRef {
    net_realizable: U256,
    joint_realizable: Option<U256>,
    exit_capacity_cap: Option<U256>,
    slippage: U256,
    protocol_exit_fees: U256,
    gas_cost: U256,
}

fn compute_executable_dual_valuation(
    base_currency: AssetId,
    resolved_mark: Option<U256>,
    mark_outcome: ValuationOutcome,
    u: &ExecutableUnwindRef,
    policy: DualValuationPolicy,
) -> Result<DualValuation, AccountingError> {
    let bounded_realizable = u
        .exit_capacity_cap
        .map_or(u.net_realizable, |cap| u.net_realizable.min(cap));
    let bounded_joint = u
        .joint_realizable
        .map(|j| u.exit_capacity_cap.map_or(j, |cap| j.min(cap)));

    let (gap_base_opt, gap_bps_opt, unexplained_leak) = if let Some(mark) = resolved_mark {
        let signed_gap = SignedU256::from_diff(mark, bounded_realizable);
        let positive_gap = mark.saturating_sub(bounded_realizable);
        let bps = compute_gap_bps_u256(mark, bounded_realizable)?;
        let explained = u
            .slippage
            .checked_add(u.protocol_exit_fees)
            .ok_or(KernelMathError::Overflow)?
            .checked_add(u.gas_cost)
            .ok_or(KernelMathError::Overflow)?;
        let unexplained = positive_gap.saturating_sub(explained);
        (
            Some(signed_gap.to_raw_signed_string()),
            Some(bps),
            unexplained,
        )
    } else {
        (None, None, U256::ZERO)
    };

    let (status, completeness) = gap_bps_opt.map_or(
        (
            InefficiencyStatus::Incomplete,
            ValuationCompleteness::Partial,
        ),
        |bps| {
            (
                classify_spread_status(bps, policy),
                ValuationCompleteness::Complete,
            )
        },
    );

    Ok(DualValuation {
        base_currency,
        mark_outcome,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: resolved_mark.map(|v| v.to_string()),
        swap_realizable_base: Some(bounded_realizable.to_string()),
        joint_realizable_base: bounded_joint.map(|v| v.to_string()),
        inefficiency_gap_base: gap_base_opt,
        inefficiency_gap_bps: gap_bps_opt,
        friction_breakdown: FrictionBreakdown {
            slippage_base: u.slippage.to_string(),
            protocol_exit_fees_base: u.protocol_exit_fees.to_string(),
            gas_cost_base: u.gas_cost.to_string(),
            unexplained_leak_base: unexplained_leak.to_string(),
        },
        status,
        completeness,
    })
}

fn non_executable_dual_valuation(
    base_currency: AssetId,
    resolved_mark: Option<U256>,
    mark_outcome: ValuationOutcome,
    unwind_outcome: ValuationOutcome,
    status: InefficiencyStatus,
) -> DualValuation {
    let completeness = if resolved_mark.is_some() {
        ValuationCompleteness::Partial
    } else {
        ValuationCompleteness::Unavailable
    };
    DualValuation {
        base_currency,
        mark_outcome,
        unwind_outcome,
        onchain_mark_base: resolved_mark.map(|v| v.to_string()),
        swap_realizable_base: None,
        joint_realizable_base: None,
        inefficiency_gap_base: None,
        inefficiency_gap_bps: None,
        friction_breakdown: zero_friction(),
        status,
        completeness,
    }
}

fn reverted_dual_valuation(
    base_currency: AssetId,
    resolved_mark: Option<U256>,
    mark_outcome: ValuationOutcome,
) -> DualValuation {
    DualValuation {
        base_currency,
        mark_outcome,
        unwind_outcome: ValuationOutcome::NoExecutableRoute,
        onchain_mark_base: resolved_mark.map(|v| v.to_string()),
        swap_realizable_base: None,
        joint_realizable_base: None,
        inefficiency_gap_base: None,
        inefficiency_gap_bps: Some(BPS_DENOMINATOR),
        friction_breakdown: FrictionBreakdown {
            slippage_base: "0".to_owned(),
            protocol_exit_fees_base: "0".to_owned(),
            gas_cost_base: "0".to_owned(),
            unexplained_leak_base: resolved_mark.map_or_else(|| "0".to_owned(), |v| v.to_string()),
        },
        status: InefficiencyStatus::CriticalAnomalyOrTrap,
        completeness: if resolved_mark.is_some() {
            ValuationCompleteness::Partial
        } else {
            ValuationCompleteness::Unavailable
        },
    }
}

#[derive(Default)]
struct HeldValuationAcc {
    sum_mark: U256,
    sum_realizable: U256,
    sum_slip: U256,
    sum_exit_fees: U256,
    sum_gas: U256,
    sum_unexplained: U256,
    held_count: usize,
    mark_valued_count: usize,
    unwind_valued_count: usize,
    flags: u8,
}

impl HeldValuationAcc {
    const FLAG_LOCKED: u8 = 1 << 0;
    const FLAG_NO_ROUTE: u8 = 1 << 1;
    const FLAG_TRAP: u8 = 1 << 2;

    const fn has(&self, mask: u8) -> bool {
        (self.flags & mask) != 0
    }

    fn fold_held(&mut self, val: &DualValuation) -> Result<(), AccountingError> {
        self.held_count = self.held_count.saturating_add(1);
        if val.status == InefficiencyStatus::CriticalAnomalyOrTrap {
            self.flags |= Self::FLAG_TRAP;
        }
        if val.unwind_outcome == ValuationOutcome::Locked {
            self.flags |= Self::FLAG_LOCKED;
        }
        if val.unwind_outcome == ValuationOutcome::NoExecutableRoute {
            self.flags |= Self::FLAG_NO_ROUTE;
        }
        if val.mark_outcome == ValuationOutcome::Valued
            && let Some(ref raw) = val.onchain_mark_base
        {
            self.sum_mark = self
                .sum_mark
                .checked_add(parse_u256(raw)?)
                .ok_or(KernelMathError::Overflow)?;
            self.mark_valued_count = self.mark_valued_count.saturating_add(1);
        }
        if val.unwind_outcome == ValuationOutcome::Valued
            && let Some(ref raw) = val.swap_realizable_base
        {
            let parsed = parse_u256(raw)?;
            self.sum_realizable = self
                .sum_realizable
                .checked_add(parsed)
                .ok_or(KernelMathError::Overflow)?;
            self.unwind_valued_count = self.unwind_valued_count.saturating_add(1);
        }
        self.sum_slip = self
            .sum_slip
            .checked_add(parse_u256(&val.friction_breakdown.slippage_base)?)
            .ok_or(KernelMathError::Overflow)?;
        self.sum_exit_fees = self
            .sum_exit_fees
            .checked_add(parse_u256(&val.friction_breakdown.protocol_exit_fees_base)?)
            .ok_or(KernelMathError::Overflow)?;
        self.sum_gas = self
            .sum_gas
            .checked_add(parse_u256(&val.friction_breakdown.gas_cost_base)?)
            .ok_or(KernelMathError::Overflow)?;
        self.sum_unexplained = self
            .sum_unexplained
            .checked_add(parse_u256(&val.friction_breakdown.unexplained_leak_base)?)
            .ok_or(KernelMathError::Overflow)?;
        Ok(())
    }
}

/// Aggregates a slice of `(&DualValuation, CustodyNodeMode)` strictly over `CustodyNodeMode::Held`
/// entries (NEVER double-counting `LookThroughOnly` inner layers!), deducting un-repaid liabilities
/// at most once.
///
/// Per `FC-09` (`M17`), this function NEVER sums per-position `joint_realizable_base` quotes into
/// a portfolio-level joint realizable figure (which would overstate proceeds when multiple
/// positions share venue liquidity); `joint_realizable_base` is always `None` here. Call
/// [`aggregate_held_dual_valuations_with_portfolio_joint`] when a single portfolio-wide joint
/// unwind quote has been computed.
///
/// # Errors
///
/// Returns [`AccountingError::DenominationMismatch`] if any held item has a different
/// `base_currency`, or [`AccountingError::Math`] on 256-bit overflow.
pub fn aggregate_held_dual_valuations(
    base_currency: AssetId,
    items: &[(&DualValuation, CustodyNodeMode)],
    unrepaid_liabilities_base: U256,
    policy: DualValuationPolicy,
) -> Result<DualValuation, AccountingError> {
    aggregate_held_dual_valuations_with_portfolio_joint(
        base_currency,
        items,
        unrepaid_liabilities_base,
        None,
        policy,
    )
}

/// Aggregates held [`DualValuation`] entries with an optional explicit portfolio-wide joint unwind
/// quote (`portfolio_joint_unwind_base`, gross of `unrepaid_liabilities_base`).
///
/// NEVER sums per-position `joint_realizable_base` values into portfolio `joint_realizable_base`:
/// if `portfolio_joint_unwind_base` is `None`, portfolio `joint_realizable_base` is strictly `None`.
///
/// # Errors
///
/// Returns [`AccountingError::DenominationMismatch`] if any held item has a different
/// `base_currency`, or [`AccountingError::Math`] on 256-bit overflow.
pub fn aggregate_held_dual_valuations_with_portfolio_joint(
    base_currency: AssetId,
    items: &[(&DualValuation, CustodyNodeMode)],
    unrepaid_liabilities_base: U256,
    portfolio_joint_unwind_base: Option<U256>,
    policy: DualValuationPolicy,
) -> Result<DualValuation, AccountingError> {
    let mut acc = HeldValuationAcc::default();
    for &(val, mode) in items {
        if mode == CustodyNodeMode::LookThroughOnly {
            continue;
        }
        if val.base_currency != base_currency {
            return Err(AccountingError::DenominationMismatch {
                expected: base_currency,
                actual: val.base_currency,
            });
        }
        acc.fold_held(val)?;
    }
    finalize_held_aggregation(
        base_currency,
        &acc,
        unrepaid_liabilities_base,
        portfolio_joint_unwind_base,
        policy,
    )
}

fn finalize_held_aggregation(
    base_currency: AssetId,
    acc: &HeldValuationAcc,
    unrepaid_liabilities_base: U256,
    portfolio_joint_unwind_base: Option<U256>,
    policy: DualValuationPolicy,
) -> Result<DualValuation, AccountingError> {
    let net_mark = acc.sum_mark.saturating_sub(unrepaid_liabilities_base);
    let net_realizable = acc.sum_realizable.saturating_sub(unrepaid_liabilities_base);

    let mark_outcome = if acc.held_count == 0 || acc.mark_valued_count == acc.held_count {
        ValuationOutcome::Valued
    } else if acc.mark_valued_count == 0 {
        ValuationOutcome::Unpriced
    } else {
        ValuationOutcome::Incomplete
    };

    let unwind_outcome = if acc.held_count == 0 || acc.unwind_valued_count == acc.held_count {
        ValuationOutcome::Valued
    } else if acc.unwind_valued_count == 0 {
        if acc.has(HeldValuationAcc::FLAG_NO_ROUTE) {
            ValuationOutcome::NoExecutableRoute
        } else if acc.has(HeldValuationAcc::FLAG_LOCKED) {
            ValuationOutcome::Locked
        } else {
            ValuationOutcome::Incomplete
        }
    } else {
        ValuationOutcome::Incomplete
    };

    // Track mark-level and realizable-level insolvency explicitly so underwater portfolios
    // (`liabilities >= gross_mark` or `liabilities >= gross_realizable` with nonzero debt) are
    // NEVER misclassified as `Nominal` with `0 bps` spread!
    let mark_insolvent = !unrepaid_liabilities_base.is_zero()
        && mark_outcome == ValuationOutcome::Valued
        && unrepaid_liabilities_base >= acc.sum_mark;
    let realizable_insolvent = !unrepaid_liabilities_base.is_zero()
        && unwind_outcome == ValuationOutcome::Valued
        && unrepaid_liabilities_base >= acc.sum_realizable;
    let is_insolvent = mark_insolvent || realizable_insolvent;

    let (gap_base, gap_bps) =
        if mark_outcome == ValuationOutcome::Valued && unwind_outcome == ValuationOutcome::Valued {
            if mark_insolvent {
                // Both `net_mark` and `net_realizable` saturated to 0; preserve the true gross
                // economic exit spread `(sum_mark - sum_realizable)` and report 100% (`10_000 bps`)
                // net-equity wipeout rather than a misleading `0 bps`.
                let signed = SignedU256::from_diff(acc.sum_mark, acc.sum_realizable);
                (Some(signed.to_raw_signed_string()), Some(BPS_DENOMINATOR))
            } else {
                let signed = SignedU256::from_diff(net_mark, net_realizable);
                let bps = compute_gap_bps_u256(net_mark, net_realizable)?;
                (Some(signed.to_raw_signed_string()), Some(bps))
            }
        } else {
            (None, None)
        };

    let completeness =
        if mark_outcome == ValuationOutcome::Valued && unwind_outcome == ValuationOutcome::Valued {
            ValuationCompleteness::Complete
        } else if acc.mark_valued_count > 0 || acc.unwind_valued_count > 0 {
            ValuationCompleteness::Partial
        } else {
            ValuationCompleteness::Unavailable
        };

    let status = if acc.has(HeldValuationAcc::FLAG_TRAP) || is_insolvent {
        InefficiencyStatus::CriticalAnomalyOrTrap
    } else if let Some(bps) = gap_bps {
        classify_spread_status(bps, policy)
    } else {
        InefficiencyStatus::Incomplete
    };

    let has_mark =
        mark_outcome == ValuationOutcome::Valued || mark_outcome == ValuationOutcome::Incomplete;
    let has_unwind = unwind_outcome == ValuationOutcome::Valued
        || unwind_outcome == ValuationOutcome::Incomplete;
    // FC-09 (M17): Publish portfolio `joint_realizable_base` ONLY from an explicit portfolio-wide
    // joint unwind quote — NEVER from summing per-position joint estimates!
    let joint_realizable_base = if acc.held_count > 0 && unwind_outcome == ValuationOutcome::Valued
    {
        portfolio_joint_unwind_base
            .map(|gross| gross.saturating_sub(unrepaid_liabilities_base).to_string())
    } else {
        None
    };

    Ok(DualValuation {
        base_currency,
        mark_outcome,
        unwind_outcome,
        onchain_mark_base: has_mark.then(|| net_mark.to_string()),
        swap_realizable_base: has_unwind.then(|| net_realizable.to_string()),
        joint_realizable_base,
        inefficiency_gap_base: gap_base,
        inefficiency_gap_bps: gap_bps,
        friction_breakdown: FrictionBreakdown {
            slippage_base: acc.sum_slip.to_string(),
            protocol_exit_fees_base: acc.sum_exit_fees.to_string(),
            gas_cost_base: acc.sum_gas.to_string(),
            unexplained_leak_base: acc.sum_unexplained.to_string(),
        },
        status,
        completeness,
    })
}

/// Computes `ceil(max(0, mark - realizable) * 10_000 / mark)` over full 256-bit integers,
/// delegating directly to `hpm_kernel::inefficiency_gap_bps_u128` for `u128` values.
///
/// # Errors
///
/// Returns [`AccountingError::Math`] if the resulting bps overflows `u32`.
pub fn compute_gap_bps_u256(mark: U256, realizable: U256) -> Result<u32, AccountingError> {
    if mark.is_zero() || realizable >= mark {
        return Ok(0);
    }
    if let (Ok(m128), Ok(r128)) = (u128::try_from(mark), u128::try_from(realizable)) {
        return Ok(inefficiency_gap_bps_u128(m128, r128)?);
    }
    let gap = mark
        .checked_sub(realizable)
        .ok_or(KernelMathError::Underflow)?;
    let bps_u256 = checked_mul_div_u256_val(gap, U256::from(BPS_DENOMINATOR), mark, Rounding::Up)?;
    u32::try_from(bps_u256).map_err(|_| AccountingError::Math(KernelMathError::Overflow))
}

/// Classifies exit-friction spread bps into [`InefficiencyStatus`] (`SPEC-04 §3.3`).
#[must_use]
pub const fn classify_spread_status(
    spread_bps: u32,
    policy: DualValuationPolicy,
) -> InefficiencyStatus {
    if spread_bps > policy.max_drain_bps.raw() || spread_bps > policy.high_illiquidity_spread_bps {
        InefficiencyStatus::CriticalAnomalyOrTrap
    } else if spread_bps > policy.elevated_spread_bps {
        InefficiencyStatus::HighIlliquidity
    } else if spread_bps > policy.nominal_spread_bps {
        InefficiencyStatus::ElevatedFriction
    } else {
        InefficiencyStatus::Nominal
    }
}

fn zero_friction() -> FrictionBreakdown {
    FrictionBreakdown {
        slippage_base: "0".to_owned(),
        protocol_exit_fees_base: "0".to_owned(),
        gas_cost_base: "0".to_owned(),
        unexplained_leak_base: "0".to_owned(),
    }
}

/// Reconciles a [`DualValuation`] against a merged, exit-capacity-bounded [`ClaimGraph`]
/// realizable bound (`FC-09`), clamping `swap_realizable_base` and `joint_realizable_base` to
/// `bounded_claim_realizable` and recomputing spread, unexplained leak, and inefficiency status.
///
/// # Errors
///
/// Returns [`AccountingError::InvalidInput`] or [`AccountingError::Math`] if string amounts cannot
/// be parsed or 256-bit arithmetic overflows.
pub(crate) fn reconcile_dual_valuation_with_capacity_bound(
    val: &DualValuation,
    bounded_claim_realizable: U256,
    policy: DualValuationPolicy,
) -> Result<DualValuation, AccountingError> {
    if val.unwind_outcome != ValuationOutcome::Valued {
        return Ok(val.clone());
    }
    let Some(ref raw_real) = val.swap_realizable_base else {
        return Ok(val.clone());
    };
    let current_real = parse_u256(raw_real)?;
    let clamped_real = current_real.min(bounded_claim_realizable);
    let clamped_joint = match &val.joint_realizable_base {
        Some(raw_j) => Some(parse_u256(raw_j)?.min(bounded_claim_realizable)),
        None => None,
    };
    if clamped_real == current_real
        && clamped_joint.as_ref().map(ToString::to_string).as_deref()
            == val.joint_realizable_base.as_deref()
    {
        return Ok(val.clone());
    }

    let slip = parse_u256(&val.friction_breakdown.slippage_base)?;
    let exit_fees = parse_u256(&val.friction_breakdown.protocol_exit_fees_base)?;
    let gas = parse_u256(&val.friction_breakdown.gas_cost_base)?;
    let explained = slip
        .checked_add(exit_fees)
        .ok_or(KernelMathError::Overflow)?
        .checked_add(gas)
        .ok_or(KernelMathError::Overflow)?;

    let (gap_base, gap_bps, unexplained_leak, status) = if val.mark_outcome
        == ValuationOutcome::Valued
        && let Some(ref raw_mark) = val.onchain_mark_base
    {
        let mark = parse_u256(raw_mark)?;
        let signed_gap = SignedU256::from_diff(mark, clamped_real);
        let positive_gap = mark.saturating_sub(clamped_real);
        let bps = compute_gap_bps_u256(mark, clamped_real)?;
        let unexplained = positive_gap.saturating_sub(explained);
        let next_status = if val.status == InefficiencyStatus::CriticalAnomalyOrTrap {
            InefficiencyStatus::CriticalAnomalyOrTrap
        } else {
            classify_spread_status(bps, policy)
        };
        (
            Some(signed_gap.to_raw_signed_string()),
            Some(bps),
            unexplained.to_string(),
            next_status,
        )
    } else {
        (
            val.inefficiency_gap_base.clone(),
            val.inefficiency_gap_bps,
            val.friction_breakdown.unexplained_leak_base.clone(),
            val.status,
        )
    };

    Ok(DualValuation {
        base_currency: val.base_currency,
        mark_outcome: val.mark_outcome,
        unwind_outcome: val.unwind_outcome,
        onchain_mark_base: val.onchain_mark_base.clone(),
        swap_realizable_base: Some(clamped_real.to_string()),
        joint_realizable_base: clamped_joint.map(|v| v.to_string()),
        inefficiency_gap_base: gap_base,
        inefficiency_gap_bps: gap_bps,
        friction_breakdown: FrictionBreakdown {
            slippage_base: val.friction_breakdown.slippage_base.clone(),
            protocol_exit_fees_base: val.friction_breakdown.protocol_exit_fees_base.clone(),
            gas_cost_base: val.friction_breakdown.gas_cost_base.clone(),
            unexplained_leak_base: unexplained_leak,
        },
        status,
        completeness: val.completeness,
    })
}

pub(crate) fn parse_u256(raw: &str) -> Result<U256, AccountingError> {
    U256::from_str_radix(raw, 10)
        .map_err(|e| AccountingError::InvalidInput(format!("invalid U256 decimal '{raw}': {e}")))
}
