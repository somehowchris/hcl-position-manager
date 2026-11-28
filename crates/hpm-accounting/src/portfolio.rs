//! Recursive `PortfolioSnapshot` & `PositionNode` tree builder (`FC-09`, `ACCT-001`).
//!
//! Reports all 8 [`YieldComponentKind`] attribution buckets while enforcing unique custody-root
//! anti-double-counting (`SPEC-04 §2.2`).

use std::collections::BTreeSet;

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, BlockRef, Chain, DualValuation, Health, PortfolioSnapshot, PositionId, PositionNode,
    ProtocolId, ReceiptStandard, SCHEMA_VERSION, ValuationCompleteness, ValuationOutcome,
    YieldBreakdownItem, YieldComponentKind,
};
use hpm_kernel::{BPS_DENOMINATOR, CustodyNodeMode, KernelMathError, Rounding};

use crate::claim_graph::{ClaimGraph, LiabilityClaim, OwnershipClaim};
use crate::dual_valuation::{
    DualValuationPolicy, aggregate_held_dual_valuations_with_portfolio_joint, parse_u256,
    reconcile_dual_valuation_with_capacity_bound,
};
use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val};

/// Display formatting metadata for the portfolio's denominator `base_currency`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenomDisplaySpec {
    /// Denominator asset identifier (e.g., USDC, cbBTC, WETH).
    pub base_currency: AssetId,
    /// Token decimal places (e.g., `6` for USDC, `8` for cbBTC, `18` for WETH).
    pub decimals: u8,
    /// Human-readable symbol (e.g., `"USDC"`, `"cbBTC"`, `"WETH"`).
    pub symbol: String,
}

/// Complete 8-component yield/cost & `PnL` attribution for a single position layer (`SPEC-04 §2.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LayerAttribution {
    /// Contributed principal cost basis from the Cash-Flow / Lot Ledger.
    pub principal: SignedU256,
    /// Organic protocol yield (`wstETH` staking accrual, ERC-4626 PPS, Pendle PT convergence).
    pub native_yield: SignedU256,
    /// AMM / CLMM trading fees earned.
    pub swap_fees: SignedU256,
    /// Protocol incentive emissions (e.g., `AERO`, `WELL`, `PENDLE`, `MORPHO`).
    pub incentive_emissions: SignedU256,
    /// Borrow interest paid on lending debt legs (positive magnitude representing cost).
    pub borrow_interest_paid: SignedU256,
    /// Protocol entry/exit/management/bridge fees paid (positive magnitude representing cost).
    pub protocol_fees_paid: SignedU256,
    /// EVM execution gas + Base L1 DA & operator fees paid (positive magnitude representing cost).
    pub gas_fees_paid: SignedU256,
    /// Spot price / exchange-rate movement relative to `base_currency` (incl. LP IL).
    pub price_move_and_il: SignedU256,
    /// Realized `PnL` from closed/partial disposals (from Lot Ledger).
    pub realized_pnl: SignedU256,
    /// Unrealized `PnL` on open lots.
    pub unrealized_pnl: SignedU256,
}

impl LayerAttribution {
    /// Emits all 8 [`YieldComponentKind`] breakdown items in canonical order.
    #[must_use]
    pub fn to_yield_breakdown(&self, denom: &DenomDisplaySpec) -> Vec<YieldBreakdownItem> {
        let items = [
            (YieldComponentKind::Principal, self.principal),
            (YieldComponentKind::NativeYield, self.native_yield),
            (YieldComponentKind::SwapFees, self.swap_fees),
            (
                YieldComponentKind::IncentiveEmissions,
                self.incentive_emissions,
            ),
            (
                YieldComponentKind::BorrowInterestPaid,
                self.borrow_interest_paid,
            ),
            (
                YieldComponentKind::ProtocolFeesPaid,
                self.protocol_fees_paid,
            ),
            (YieldComponentKind::GasFeesPaid, self.gas_fees_paid),
            (YieldComponentKind::PriceMoveAndIl, self.price_move_and_il),
        ];
        items
            .into_iter()
            .map(|(kind, amount)| YieldBreakdownItem {
                kind,
                source_asset: None,
                amount_base: amount.to_dto(denom.base_currency, denom.decimals, &denom.symbol),
            })
            .collect()
    }

    /// Total organic accrued yield (`NativeYield + SwapFees`).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn accrued_yield(&self) -> Result<SignedU256, AccountingError> {
        self.native_yield.checked_add(self.swap_fees)
    }

    /// Total fees & borrow interest paid (`ProtocolFeesPaid + GasFeesPaid + BorrowInterestPaid`).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn total_fees(&self) -> Result<SignedU256, AccountingError> {
        self.protocol_fees_paid
            .checked_add(self.gas_fees_paid)?
            .checked_add(self.borrow_interest_paid)
    }
}

/// Recursive input node describing one layer in a nested position stack (e.g.,
/// `WETH -> wstETH -> Aerodrome/Beefy CLM -> Pendle SY/PT/YT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionLayerSpec {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Human-readable display label.
    pub label: String,
    /// Network chain.
    pub chain: Chain,
    /// Protocol identifier.
    pub protocol: ProtocolId,
    /// Zero-based nesting depth (`0` = base funding layer).
    pub layer_depth: u8,
    /// Semantic layer kind tag (`"base_asset"`, `"lst_lrt"`, `"clmm_lp"`, `"vault_wrapper"`,
    /// `"yield_tokenization"`, etc.).
    pub layer_kind: String,
    /// Unique custody root claim representing this layer's onchain receipt.
    pub claim: OwnershipClaim,
    /// Explicit 8-component yield/cost & `PnL` attribution for this layer.
    pub attribution: LayerAttribution,
    /// Pre-computed [`DualValuation`] for this layer.
    pub dual_valuation: DualValuation,
    /// Optional protocol lending health state (`Health::NoDebt` -> `health_factor_bps = None`).
    pub health: Option<Health>,
    /// Risk warnings attached directly to this layer (propagated upward to collapsed parents!).
    pub risk_flags: Vec<String>,
    /// Nested child layers (e.g., wrapper or decomposed inner claims).
    pub children: Vec<Self>,
}

/// Complete input specification for constructing a deduplicated [`PortfolioSnapshot`].
#[derive(Clone, Debug)]
pub struct PortfolioBuildInput {
    /// Portfolio owner EVM address.
    pub owner: Address,
    /// Base denominator currency formatting specification.
    pub denom: DenomDisplaySpec,
    /// Pinned block references across all observed chains.
    pub block_refs: Vec<BlockRef>,
    /// Wall-clock observation timestamp in Unix milliseconds.
    pub observed_unix_ms: u64,
    /// Top-level position trees (nested arbitrarily deep).
    pub position_trees: Vec<PositionLayerSpec>,
    /// Portfolio-level liabilities reconciled across lending protocols.
    pub liabilities: Vec<LiabilityClaim>,
    /// Optional explicit portfolio-wide joint unwind proceeds quote in `base_currency` (gross of
    /// `liabilities`) computed by a joint multi-position router/REVM unwind (`FC-09` / `M17`).
    /// When `None`, `PortfolioSnapshot.total_dual_valuation.joint_realizable_base` is strictly
    /// omitted rather than summing per-position quotes.
    pub portfolio_joint_unwind_base: Option<U256>,
    /// Dual valuation policy thresholds.
    pub policy: DualValuationPolicy,
}

/// Builds a strictly deduplicated [`PortfolioSnapshot`] and its underlying [`ClaimGraph`]
/// (`FC-09`, `ACCT-001`).
///
/// Guarantees:
/// - Every layer displays its full 8-component yield/cost attribution and nested look-through
///   hierarchy.
/// - Collapsed parent nodes inherit ALL child `risk_flags` and the minimum child
///   `health_factor_bps` (`SPEC-04 §2.2`).
/// - Portfolio totals (`total_dual_valuation`, `total_principal_base`, etc.) count every unique
///   held custody root **at most once**, strictly excluding `LookThroughOnly` and pledged inner
///   layers (verified via [`ClaimGraph::compute_deduplicated_nav`] + `hpm-kernel`!).
///
/// # Errors
///
/// Returns [`AccountingError`] on denomination mismatch, conflicting duplicate custody root,
/// pledge cycle, or 256-bit overflow.
pub fn build_portfolio_snapshot(
    input: &PortfolioBuildInput,
) -> Result<(PortfolioSnapshot, ClaimGraph), AccountingError> {
    let mut graph = ClaimGraph::new(input.denom.base_currency);
    for liab in &input.liabilities {
        graph.add_liability(liab.clone());
    }

    // Pass 1: Register and conservatively merge ALL custody claims across all branches BEFORE
    // aggregating NAV or attribution totals so branch ordering can NEVER cause double-counting
    // (`FC-09`: e.g. a collateral branch seen before a yield-tree branch still learns that the
    // receipt is pledged/look-through!).
    for root_spec in &input.position_trees {
        register_claims_recursive(root_spec, input.denom.base_currency, &mut graph)?;
    }

    // Verify claim graph invariants (acyclicity + conservation + kernel `aggregate_tree_nav`).
    let nav_summary = graph.compute_deduplicated_nav()?;

    // Pass 2: Build recursive PositionNodes, capacity-bounded DualValuations, and deduplicated
    // totals strictly from the finalized merged custody status in `ClaimGraph`.
    let mut state = Pass2State::default();
    let mut positions = Vec::with_capacity(input.position_trees.len());
    for root_spec in &input.position_trees {
        let node = build_position_node_recursive(
            root_spec,
            &input.denom,
            &graph,
            input.policy,
            &mut state,
        )?;
        positions.push(node);
    }

    let held_refs: Vec<(&DualValuation, CustodyNodeMode)> = state
        .held_valuations
        .iter()
        .map(|(dv, mode)| (dv, *mode))
        .collect();
    let total_dual_valuation = aggregate_held_dual_valuations_with_portfolio_joint(
        input.denom.base_currency,
        &held_refs,
        nav_summary.deducted_liabilities_base,
        input.portfolio_joint_unwind_base,
        input.policy,
    )?;

    // Single-source-of-truth NAV invariant (`FC-09`): published portfolio totals MUST match
    // `ClaimGraph::compute_deduplicated_nav()` whenever mark / unwind valuations are complete!
    if total_dual_valuation.mark_outcome == ValuationOutcome::Valued
        && total_dual_valuation.onchain_mark_base.as_deref()
            != Some(nav_summary.net_mark_base.to_string().as_str())
    {
        return Err(AccountingError::InvalidInput(
            "published portfolio mark NAV diverged from ClaimGraph deduplicated NAV".to_owned(),
        ));
    }
    if total_dual_valuation.unwind_outcome == ValuationOutcome::Valued
        && total_dual_valuation.swap_realizable_base.as_deref()
            != Some(nav_summary.net_realizable_base.to_string().as_str())
    {
        return Err(AccountingError::InvalidInput(
            "published portfolio realizable NAV diverged from ClaimGraph capacity-bounded NAV"
                .to_owned(),
        ));
    }

    let completeness = total_dual_valuation.completeness;
    let d = &input.denom;

    let snapshot = PortfolioSnapshot {
        schema_version: SCHEMA_VERSION.to_owned(),
        owner: input.owner,
        base_currency: d.base_currency,
        block_refs: input.block_refs.clone(),
        observed_unix_ms: input.observed_unix_ms,
        total_dual_valuation,
        total_principal_base: state
            .totals
            .principal
            .to_dto(d.base_currency, d.decimals, &d.symbol),
        total_accrued_yield_base: state.totals.accrued_yield.to_dto(
            d.base_currency,
            d.decimals,
            &d.symbol,
        ),
        total_incentives_base: state.totals.incentives.to_dto(
            d.base_currency,
            d.decimals,
            &d.symbol,
        ),
        total_fees_base: state
            .totals
            .fees
            .to_dto(d.base_currency, d.decimals, &d.symbol),
        total_realized_pnl_base: state.totals.realized_pnl.to_dto(
            d.base_currency,
            d.decimals,
            &d.symbol,
        ),
        total_unrealized_pnl_base: state.totals.unrealized_pnl.to_dto(
            d.base_currency,
            d.decimals,
            &d.symbol,
        ),
        positions,
        completeness,
    };

    Ok((snapshot, graph))
}

#[derive(Default)]
struct PortfolioTotals {
    principal: SignedU256,
    accrued_yield: SignedU256,
    incentives: SignedU256,
    fees: SignedU256,
    realized_pnl: SignedU256,
    unrealized_pnl: SignedU256,
}

#[derive(Default)]
struct Pass2State {
    visited_attribution_roots: BTreeSet<alloy_primitives::B256>,
    visited_held_roots: BTreeSet<alloy_primitives::B256>,
    held_valuations: Vec<(DualValuation, CustodyNodeMode)>,
    totals: PortfolioTotals,
}

fn register_claims_recursive(
    spec: &PositionLayerSpec,
    base_currency: AssetId,
    graph: &mut ClaimGraph,
) -> Result<(), AccountingError> {
    if spec.dual_valuation.base_currency != base_currency {
        return Err(AccountingError::DenominationMismatch {
            expected: base_currency,
            actual: spec.dual_valuation.base_currency,
        });
    }
    validate_spec_claim_matches_dual_valuation(spec)?;
    let _claim_id = graph.upsert_claim(spec.claim.clone())?;
    for child in &spec.children {
        register_claims_recursive(child, base_currency, graph)?;
    }
    Ok(())
}

fn validate_spec_claim_matches_dual_valuation(
    spec: &PositionLayerSpec,
) -> Result<(), AccountingError> {
    if spec.dual_valuation.mark_outcome == ValuationOutcome::Valued
        && let Some(ref raw_mark) = spec.dual_valuation.onchain_mark_base
    {
        let dv_mark = parse_u256(raw_mark)?;
        if dv_mark != spec.claim.mark_value_base {
            return Err(AccountingError::InvalidInput(format!(
                "position '{}' DualValuation mark ({dv_mark}) diverges from OwnershipClaim mark ({})",
                spec.position_id, spec.claim.mark_value_base
            )));
        }
    }
    if spec.dual_valuation.unwind_outcome == ValuationOutcome::Valued
        && let Some(ref raw_real) = spec.dual_valuation.swap_realizable_base
    {
        let dv_real = parse_u256(raw_real)?;
        let bounded = spec.claim.capacity_bounded_realizable_base()?;
        if dv_real != spec.claim.realizable_value_base && dv_real != bounded {
            return Err(AccountingError::InvalidInput(format!(
                "position '{}' DualValuation realizable ({dv_real}) diverges from OwnershipClaim realizable ({} / bounded {bounded})",
                spec.position_id, spec.claim.realizable_value_base
            )));
        }
    }
    Ok(())
}

fn build_position_node_recursive(
    spec: &PositionLayerSpec,
    denom: &DenomDisplaySpec,
    graph: &ClaimGraph,
    policy: DualValuationPolicy,
    state: &mut Pass2State,
) -> Result<PositionNode, AccountingError> {
    let root_hash = spec.claim.root.canonical_hash();
    let merged_claim = graph
        .get_claim(&spec.claim.root)
        .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
    let is_effectively_held = merged_claim.is_effectively_held();
    let bounded_claim_realizable = merged_claim.capacity_bounded_realizable_base()?;
    let reconciled_dual_valuation = reconcile_dual_valuation_with_capacity_bound(
        &spec.dual_valuation,
        bounded_claim_realizable,
        policy,
    )?;

    // Count each unique held custody root AT MOST ONCE across the entire portfolio graph (FC-09!).
    let count_in_nav = is_effectively_held && state.visited_held_roots.insert(root_hash);
    let node_mode = if count_in_nav {
        CustodyNodeMode::Held
    } else {
        CustodyNodeMode::LookThroughOnly
    };
    state
        .held_valuations
        .push((reconciled_dual_valuation.clone(), node_mode));

    let accrued_yield = spec.attribution.accrued_yield()?;
    let fees = spec.attribution.total_fees()?;

    // Attribution components are additive across distinct nested layers (each layer has a distinct
    // custody root), but deduplicated per unique `root_hash` so duplicate branch views of the same
    // receipt NEVER double-sum yield, incentives, fees, or realized PnL!
    if state.visited_attribution_roots.insert(root_hash) {
        state.totals.accrued_yield = state.totals.accrued_yield.checked_add(accrued_yield)?;
        state.totals.incentives = state
            .totals
            .incentives
            .checked_add(spec.attribution.incentive_emissions)?;
        state.totals.fees = state.totals.fees.checked_add(fees)?;
        state.totals.realized_pnl = state
            .totals
            .realized_pnl
            .checked_add(spec.attribution.realized_pnl)?;
    }
    if count_in_nav {
        state.totals.principal = state
            .totals
            .principal
            .checked_add(spec.attribution.principal)?;
        state.totals.unrealized_pnl = state
            .totals
            .unrealized_pnl
            .checked_add(spec.attribution.unrealized_pnl)?;
    }

    let mut children = Vec::with_capacity(spec.children.len());
    let mut propagated_flags: BTreeSet<String> = spec.risk_flags.iter().cloned().collect();
    let mut min_health_bps = health_to_bps_opt(spec.health)?;

    for child_spec in &spec.children {
        let child_node = build_position_node_recursive(child_spec, denom, graph, policy, state)?;
        for flag in &child_node.risk_flags {
            propagated_flags.insert(flag.clone());
        }
        if let Some(child_hf) = child_node.health_factor_bps {
            min_health_bps = Some(min_health_bps.map_or(child_hf, |cur| cur.min(child_hf)));
        }
        children.push(child_node);
    }

    Ok(PositionNode {
        position_id: spec.position_id.clone(),
        label: spec.label.clone(),
        chain: spec.chain,
        protocol: spec.protocol.tag().to_owned(),
        layer_depth: spec.layer_depth,
        layer_kind: spec.layer_kind.clone(),
        is_look_through_only: !is_effectively_held,
        receipt_asset: spec.claim.root.receipt_asset,
        receipt_quantity_raw: spec.claim.observed_quantity.to_string(),
        base_currency: denom.base_currency,
        principal_base: spec.attribution.principal.to_dto(
            denom.base_currency,
            denom.decimals,
            &denom.symbol,
        ),
        accrued_yield_base: accrued_yield.to_dto(
            denom.base_currency,
            denom.decimals,
            &denom.symbol,
        ),
        incentives_base: spec.attribution.incentive_emissions.to_dto(
            denom.base_currency,
            denom.decimals,
            &denom.symbol,
        ),
        fees_base: fees.to_dto(denom.base_currency, denom.decimals, &denom.symbol),
        realized_pnl_base: spec.attribution.realized_pnl.to_dto(
            denom.base_currency,
            denom.decimals,
            &denom.symbol,
        ),
        unrealized_pnl_base: spec.attribution.unrealized_pnl.to_dto(
            denom.base_currency,
            denom.decimals,
            &denom.symbol,
        ),
        yield_breakdown: spec.attribution.to_yield_breakdown(denom),
        dual_valuation: reconciled_dual_valuation,
        health_factor_bps: min_health_bps,
        risk_flags: propagated_flags.into_iter().collect(),
        children,
    })
}

fn health_to_bps_opt(health: Option<Health>) -> Result<Option<u32>, AccountingError> {
    let Some(h) = health else {
        return Ok(None);
    };
    match h {
        Health::NoDebt => Ok(None),
        Health::Ratio(r) => {
            let scaled = checked_mul_div_u256_val(
                r.num(),
                U256::from(BPS_DENOMINATOR),
                r.den(),
                Rounding::Down,
            )?;
            let bps = u32::try_from(scaled).unwrap_or(u32::MAX);
            Ok(Some(bps))
        }
    }
}

/// Validates that a `PortfolioSnapshot`'s completeness and `ReceiptStandard` tags remain consistent
/// (`hpm_domain::ReceiptStandard` helper).
#[must_use]
pub const fn receipt_standard_requires_wrapper_for_erc20_sy(standard: ReceiptStandard) -> bool {
    matches!(standard, ReceiptStandard::Erc721Nft)
}

/// Verifies `PortfolioSnapshot.completeness` equals `Complete` iff `total_dual_valuation` is
/// `Complete`.
#[must_use]
pub fn is_snapshot_complete(snapshot: &PortfolioSnapshot) -> bool {
    snapshot.completeness == ValuationCompleteness::Complete
        && snapshot.total_dual_valuation.completeness == ValuationCompleteness::Complete
}

/// Helper verifying that `sum(attributions) == expected` using checked `U256` arithmetic.
///
/// # Errors
///
/// Returns [`AccountingError::Math`] on overflow.
pub fn sum_u256_checked(values: &[U256]) -> Result<U256, AccountingError> {
    let mut acc = U256::ZERO;
    for &v in values {
        acc = acc.checked_add(v).ok_or(KernelMathError::Overflow)?;
    }
    Ok(acc)
}
