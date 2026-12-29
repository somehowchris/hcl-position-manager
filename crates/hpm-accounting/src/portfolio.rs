//! Recursive `PortfolioSnapshot` & `PositionNode` tree builder (`FC-09`, `ACCT-001`).
//!
//! Reports all 8 [`YieldComponentKind`] attribution buckets while enforcing unique custody-root
//! anti-double-counting (`SPEC-04 §2.2`).

use std::collections::BTreeSet;

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, BlockRef, Chain, DualValuation, Health, PortfolioSnapshot, PositionId, PositionNode,
    ProtocolId, ReceiptStandard, SCHEMA_VERSION, SignedBaseAmountDto, ValuationCompleteness,
    ValuationOutcome, YieldBreakdownItem, YieldComponentKind,
};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};
use smallvec::{SmallVec, smallvec};

use crate::claim_graph::{ClaimGraph, ClaimNodeId, LiabilityClaim, OwnershipClaim};
use crate::dual_valuation::{
    DualValuationPolicy, HeldValuationAcc, parse_u256, reconcile_dual_valuation_with_known_values,
};
use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val, format_u256_raw};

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
    let mut graph = ClaimGraph::with_capacity(
        input.denom.base_currency,
        input.position_trees.len().saturating_mul(2),
    );
    for liab in &input.liabilities {
        graph.add_liability(liab.clone());
    }

    // Pass 1: Register and conservatively merge ALL custody claims across all branches BEFORE
    // aggregating NAV or attribution totals so branch ordering can NEVER cause double-counting
    // (`FC-09`: e.g. a collateral branch seen before a yield-tree branch still learns that the
    // receipt is pledged/look-through!). Record each node's dense `ClaimNodeId` and parsed mark /
    // realizable values so Pass 2 avoids redundant `canonical_hash()`, map lookups, and parsing.
    let mut pass1_nodes = Vec::with_capacity(input.position_trees.len().saturating_mul(2));
    for root_spec in &input.position_trees {
        register_claims_recursive(
            root_spec,
            input.denom.base_currency,
            &mut graph,
            &mut pass1_nodes,
        )?;
    }

    // Verify claim graph invariants (acyclicity + conservation + checked held NAV aggregation)
    // without allocating unused per-root `canonical_hash()` attribution vectors.
    let nav_summary = graph.compute_deduplicated_nav_totals()?;

    let d = &input.denom;
    let zero_display = format_zero_display(&d.symbol);

    // Pass 2: Build recursive PositionNodes, capacity-bounded DualValuations, and deduplicated
    // totals strictly from the finalized merged custody status in `ClaimGraph`.
    let claim_count = graph.claims().len();
    let pass2_ctx = Pass2Context {
        denom: d,
        zero_display: &zero_display,
        graph: &graph,
        pass1_nodes: &pass1_nodes,
        policy: input.policy,
    };
    let mut state = Pass2State::with_claim_count(claim_count);
    let mut positions = Vec::with_capacity(input.position_trees.len());
    for root_spec in &input.position_trees {
        let node = build_position_node_recursive(root_spec, pass2_ctx, &mut state, None)?;
        positions.push(node);
    }

    let finalized = state.held_acc.finalize_with_raw(
        d.base_currency,
        nav_summary.deducted_liabilities_base,
        input.portfolio_joint_unwind_base,
        input.policy,
    )?;
    verify_nav_matches_claim_graph(&finalized, &nav_summary)?;
    let snapshot = build_final_snapshot(
        input,
        finalized.dual_valuation,
        &state.totals,
        &zero_display,
        positions,
    );

    Ok((snapshot, graph))
}

fn format_zero_display(symbol: &str) -> String {
    if symbol.is_empty() {
        String::from("0")
    } else {
        let mut out = String::with_capacity(2usize.saturating_add(symbol.len()));
        out.push_str("0 ");
        out.push_str(symbol);
        out
    }
}

fn verify_nav_matches_claim_graph(
    finalized: &crate::dual_valuation::FinalizedHeldValuation,
    nav_summary: &crate::claim_graph::DeduplicatedNavTotals,
) -> Result<(), AccountingError> {
    if finalized.dual_valuation.mark_outcome == ValuationOutcome::Valued
        && finalized.net_mark_base != nav_summary.net_mark_base
    {
        return Err(AccountingError::InvalidInput(
            "published portfolio mark NAV diverged from ClaimGraph deduplicated NAV".to_owned(),
        ));
    }
    if finalized.dual_valuation.unwind_outcome == ValuationOutcome::Valued
        && finalized.net_realizable_base != nav_summary.net_realizable_base
    {
        return Err(AccountingError::InvalidInput(
            "published portfolio realizable NAV diverged from ClaimGraph capacity-bounded NAV"
                .to_owned(),
        ));
    }
    Ok(())
}

fn build_final_snapshot(
    input: &PortfolioBuildInput,
    total_dual_valuation: DualValuation,
    totals: &PortfolioTotals,
    zero_display: &str,
    positions: Vec<PositionNode>,
) -> PortfolioSnapshot {
    let completeness = total_dual_valuation.completeness;
    let d = &input.denom;
    let to_dto = |v: SignedU256| {
        v.to_dto_with_zero_display(d.base_currency, d.decimals, &d.symbol, zero_display)
    };
    PortfolioSnapshot {
        schema_version: SCHEMA_VERSION.to_owned(),
        owner: input.owner,
        base_currency: d.base_currency,
        block_refs: input.block_refs.clone(),
        observed_unix_ms: input.observed_unix_ms,
        total_dual_valuation,
        total_principal_base: to_dto(totals.principal),
        total_accrued_yield_base: to_dto(totals.accrued_yield),
        total_incentives_base: to_dto(totals.incentives),
        total_fees_base: to_dto(totals.fees),
        total_realized_pnl_base: to_dto(totals.realized_pnl),
        total_unrealized_pnl_base: to_dto(totals.unrealized_pnl),
        positions,
        completeness,
    }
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

#[derive(Clone, Copy)]
struct Pass1NodeInfo {
    claim_id: ClaimNodeId,
    dv_mark: Option<U256>,
    dv_realizable: Option<U256>,
}

const VISITED_FLAG_ATTR: u8 = 1 << 0;
const VISITED_FLAG_HELD: u8 = 1 << 1;

struct Pass2State {
    visited_flags: SmallVec<[u8; 512]>,
    held_acc: HeldValuationAcc,
    totals: PortfolioTotals,
    cursor: usize,
}

impl Pass2State {
    fn with_claim_count(claim_count: usize) -> Self {
        Self {
            visited_flags: smallvec![0u8; claim_count],
            held_acc: HeldValuationAcc::default(),
            totals: PortfolioTotals::default(),
            cursor: 0,
        }
    }

    #[inline]
    fn mark_first_visit(&mut self, claim_idx: usize, bit: u8) -> bool {
        let Some(slot) = self.visited_flags.get_mut(claim_idx) else {
            return false;
        };
        let already = (*slot & bit) != 0;
        *slot |= bit;
        !already
    }
}

fn register_claims_recursive(
    spec: &PositionLayerSpec,
    base_currency: AssetId,
    graph: &mut ClaimGraph,
    pass1_nodes: &mut Vec<Pass1NodeInfo>,
) -> Result<(), AccountingError> {
    if spec.dual_valuation.base_currency != base_currency {
        return Err(AccountingError::DenominationMismatch {
            expected: base_currency,
            actual: spec.dual_valuation.base_currency,
        });
    }
    let (dv_mark, dv_realizable) = validate_spec_claim_matches_dual_valuation(spec)?;
    let claim_id = graph.upsert_claim(spec.claim.clone())?;
    pass1_nodes.push(Pass1NodeInfo {
        claim_id,
        dv_mark,
        dv_realizable,
    });
    for child in &spec.children {
        register_claims_recursive(child, base_currency, graph, pass1_nodes)?;
    }
    Ok(())
}

fn validate_spec_claim_matches_dual_valuation(
    spec: &PositionLayerSpec,
) -> Result<(Option<U256>, Option<U256>), AccountingError> {
    let dv_mark = if spec.dual_valuation.mark_outcome == ValuationOutcome::Valued
        && let Some(ref raw_mark) = spec.dual_valuation.onchain_mark_base
    {
        let parsed = parse_u256(raw_mark)?;
        if parsed != spec.claim.mark_value_base {
            return Err(AccountingError::InvalidInput(format!(
                "position '{}' DualValuation mark ({parsed}) diverges from OwnershipClaim mark ({})",
                spec.position_id, spec.claim.mark_value_base
            )));
        }
        Some(parsed)
    } else {
        None
    };
    let dv_realizable = if spec.dual_valuation.unwind_outcome == ValuationOutcome::Valued
        && let Some(ref raw_real) = spec.dual_valuation.swap_realizable_base
    {
        let parsed = parse_u256(raw_real)?;
        let bounded = spec.claim.capacity_bounded_realizable_base()?;
        if parsed != spec.claim.realizable_value_base && parsed != bounded {
            return Err(AccountingError::InvalidInput(format!(
                "position '{}' DualValuation realizable ({parsed}) diverges from OwnershipClaim realizable ({} / bounded {bounded})",
                spec.position_id, spec.claim.realizable_value_base
            )));
        }
        Some(parsed)
    } else {
        None
    };
    Ok((dv_mark, dv_realizable))
}

fn accumulate_layer_totals(
    totals: &mut PortfolioTotals,
    attribution: &LayerAttribution,
    accrued_yield: SignedU256,
    fees: SignedU256,
    visit_mode: AttributionVisitMode,
) -> Result<(), AccountingError> {
    if matches!(visit_mode, AttributionVisitMode::FirstVisit { .. }) {
        totals.accrued_yield = totals.accrued_yield.checked_add(accrued_yield)?;
        totals.incentives = totals
            .incentives
            .checked_add(attribution.incentive_emissions)?;
        totals.fees = totals.fees.checked_add(fees)?;
        totals.realized_pnl = totals.realized_pnl.checked_add(attribution.realized_pnl)?;
    }
    if matches!(
        visit_mode,
        AttributionVisitMode::FirstVisit {
            nav_mode: NavCountMode::CountInNav
        } | AttributionVisitMode::RepeatVisit {
            nav_mode: NavCountMode::CountInNav
        }
    ) {
        totals.principal = totals.principal.checked_add(attribution.principal)?;
        totals.unrealized_pnl = totals
            .unrealized_pnl
            .checked_add(attribution.unrealized_pnl)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum NavCountMode {
    CountInNav,
    ExcludeFromNav,
}

#[derive(Clone, Copy)]
enum AttributionVisitMode {
    FirstVisit { nav_mode: NavCountMode },
    RepeatVisit { nav_mode: NavCountMode },
}

struct AssembledNodeInputs {
    accrued_yield: SignedU256,
    fees: SignedU256,
    dv_mark: Option<U256>,
    dual_valuation: DualValuation,
    health_factor_bps: Option<u32>,
    risk_flags: Vec<String>,
    children: Vec<PositionNode>,
    custody_visibility: CustodyVisibility,
}

#[derive(Clone, Copy)]
enum CustodyVisibility {
    Held,
    LookThroughOnly,
}

#[inline]
fn copy_signed_dto(src: &SignedBaseAmountDto) -> SignedBaseAmountDto {
    SignedBaseAmountDto {
        denom: src.denom,
        raw_signed: String::from(src.raw_signed.as_str()),
        display: String::from(src.display.as_str()),
    }
}

#[inline]
fn is_canonical_u256_decimal(s: &str) -> bool {
    match s.as_bytes() {
        [] => false,
        [b'0'] => true,
        [first, rest @ ..] => {
            first.is_ascii_digit() && *first != b'0' && rest.iter().all(u8::is_ascii_digit)
        }
    }
}

fn build_yield_breakdown_reusing_summaries(
    attr: &LayerAttribution,
    denom: &DenomDisplaySpec,
    zero_display: &str,
    principal_base: &SignedBaseAmountDto,
    accrued_yield_base: &SignedBaseAmountDto,
    incentives_base: &SignedBaseAmountDto,
    fees_base: &SignedBaseAmountDto,
) -> Vec<YieldBreakdownItem> {
    let base = denom.base_currency;
    let dec = denom.decimals;
    let sym = denom.symbol.as_str();
    let fmt = |v: SignedU256| v.to_dto_with_zero_display(base, dec, sym, zero_display);

    let native_yield_dto = if attr.swap_fees.is_zero() {
        copy_signed_dto(accrued_yield_base)
    } else {
        fmt(attr.native_yield)
    };
    let swap_fees_dto = if attr.native_yield.is_zero() {
        copy_signed_dto(accrued_yield_base)
    } else {
        fmt(attr.swap_fees)
    };
    let borrow_interest_dto = if attr.protocol_fees_paid.is_zero() && attr.gas_fees_paid.is_zero() {
        copy_signed_dto(fees_base)
    } else {
        fmt(attr.borrow_interest_paid)
    };
    let protocol_fees_dto = if attr.borrow_interest_paid.is_zero() && attr.gas_fees_paid.is_zero() {
        copy_signed_dto(fees_base)
    } else {
        fmt(attr.protocol_fees_paid)
    };
    let gas_fees_dto = if attr.borrow_interest_paid.is_zero() && attr.protocol_fees_paid.is_zero() {
        copy_signed_dto(fees_base)
    } else {
        fmt(attr.gas_fees_paid)
    };

    vec![
        YieldBreakdownItem {
            kind: YieldComponentKind::Principal,
            source_asset: None,
            amount_base: copy_signed_dto(principal_base),
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::NativeYield,
            source_asset: None,
            amount_base: native_yield_dto,
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::SwapFees,
            source_asset: None,
            amount_base: swap_fees_dto,
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::IncentiveEmissions,
            source_asset: None,
            amount_base: copy_signed_dto(incentives_base),
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::BorrowInterestPaid,
            source_asset: None,
            amount_base: borrow_interest_dto,
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::ProtocolFeesPaid,
            source_asset: None,
            amount_base: protocol_fees_dto,
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::GasFeesPaid,
            source_asset: None,
            amount_base: gas_fees_dto,
        },
        YieldBreakdownItem {
            kind: YieldComponentKind::PriceMoveAndIl,
            source_asset: None,
            amount_base: fmt(attr.price_move_and_il),
        },
    ]
}

fn assemble_position_node(
    spec: &PositionLayerSpec,
    denom: &DenomDisplaySpec,
    zero_display: &str,
    assembled: AssembledNodeInputs,
) -> PositionNode {
    let base = denom.base_currency;
    let dec = denom.decimals;
    let sym = denom.symbol.as_str();
    let attr = &spec.attribution;
    let fmt = |v: SignedU256| v.to_dto_with_zero_display(base, dec, sym, zero_display);

    let receipt_quantity_raw = if assembled.dv_mark == Some(spec.claim.observed_quantity)
        && let Some(ref raw_mark) = spec.dual_valuation.onchain_mark_base
        && is_canonical_u256_decimal(raw_mark)
    {
        String::from(raw_mark.as_str())
    } else {
        format_u256_raw(spec.claim.observed_quantity)
    };

    let principal_base = fmt(attr.principal);
    let accrued_yield_base = fmt(assembled.accrued_yield);
    let incentives_base = fmt(attr.incentive_emissions);
    let fees_base = fmt(assembled.fees);
    let realized_pnl_base = fmt(attr.realized_pnl);
    let unrealized_pnl_base = fmt(attr.unrealized_pnl);
    let yield_breakdown = build_yield_breakdown_reusing_summaries(
        attr,
        denom,
        zero_display,
        &principal_base,
        &accrued_yield_base,
        &incentives_base,
        &fees_base,
    );

    PositionNode {
        position_id: spec.position_id.clone(),
        label: spec.label.clone(),
        chain: spec.chain,
        protocol: spec.protocol.tag().to_owned(),
        layer_depth: spec.layer_depth,
        layer_kind: spec.layer_kind.clone(),
        is_look_through_only: matches!(
            assembled.custody_visibility,
            CustodyVisibility::LookThroughOnly
        ),
        receipt_asset: spec.claim.root.receipt_asset,
        receipt_quantity_raw,
        base_currency: base,
        principal_base,
        accrued_yield_base,
        incentives_base,
        fees_base,
        realized_pnl_base,
        unrealized_pnl_base,
        yield_breakdown,
        dual_valuation: assembled.dual_valuation,
        health_factor_bps: assembled.health_factor_bps,
        risk_flags: assembled.risk_flags,
        children: assembled.children,
    }
}

#[derive(Clone, Copy)]
struct Pass2Context<'ctx> {
    denom: &'ctx DenomDisplaySpec,
    zero_display: &'ctx str,
    graph: &'ctx ClaimGraph,
    pass1_nodes: &'ctx [Pass1NodeInfo],
    policy: DualValuationPolicy,
}

fn build_position_node_recursive<'a>(
    spec: &'a PositionLayerSpec,
    ctx: Pass2Context<'_>,
    state: &mut Pass2State,
    parent_flags: Option<&mut BTreeSet<&'a str>>,
) -> Result<PositionNode, AccountingError> {
    let node_info = ctx
        .pass1_nodes
        .get(state.cursor)
        .copied()
        .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
    state.cursor = state.cursor.saturating_add(1);
    let claim_idx = usize::try_from(node_info.claim_id.0)
        .map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
    let merged_claim = ctx
        .graph
        .claims()
        .get(claim_idx)
        .ok_or(AccountingError::Math(KernelMathError::InvalidInput))?;
    let is_effectively_held = merged_claim.is_effectively_held();
    let bounded_claim_realizable = merged_claim.capacity_bounded_realizable_base()?;
    let reconciled = reconcile_dual_valuation_with_known_values(
        &spec.dual_valuation,
        node_info.dv_mark,
        node_info.dv_realizable,
        bounded_claim_realizable,
        ctx.policy,
    )?;

    // Count each unique held custody root AT MOST ONCE across the entire portfolio graph (FC-09!).
    let count_in_nav = is_effectively_held && state.mark_first_visit(claim_idx, VISITED_FLAG_HELD);
    if count_in_nav {
        state.held_acc.fold_held_raw(&reconciled)?;
    }

    let accrued_yield = spec.attribution.accrued_yield()?;
    let fees = spec.attribution.total_fees()?;

    // Attribution components are additive across distinct nested layers (each layer has a distinct
    // custody root), but deduplicated per unique `ClaimNodeId` so duplicate branch views of the
    // same receipt NEVER double-sum yield, incentives, fees, or realized PnL!
    let first_attribution_visit = state.mark_first_visit(claim_idx, VISITED_FLAG_ATTR);
    let nav_mode = if count_in_nav {
        NavCountMode::CountInNav
    } else {
        NavCountMode::ExcludeFromNav
    };
    let visit_mode = if first_attribution_visit {
        AttributionVisitMode::FirstVisit { nav_mode }
    } else {
        AttributionVisitMode::RepeatVisit { nav_mode }
    };
    accumulate_layer_totals(
        &mut state.totals,
        &spec.attribution,
        accrued_yield,
        fees,
        visit_mode,
    )?;

    let rolled = build_children_and_rollup_flags(spec, ctx, state, parent_flags)?;

    let custody_visibility = if is_effectively_held {
        CustodyVisibility::Held
    } else {
        CustodyVisibility::LookThroughOnly
    };
    Ok(assemble_position_node(
        spec,
        ctx.denom,
        ctx.zero_display,
        AssembledNodeInputs {
            accrued_yield,
            fees,
            dv_mark: node_info.dv_mark,
            dual_valuation: reconciled.dual_valuation,
            health_factor_bps: rolled.min_health_bps,
            risk_flags: rolled.risk_flags,
            children: rolled.children,
            custody_visibility,
        },
    ))
}

struct RolledUpChildren {
    children: Vec<PositionNode>,
    risk_flags: Vec<String>,
    min_health_bps: Option<u32>,
}

fn build_children_and_rollup_flags<'a>(
    spec: &'a PositionLayerSpec,
    ctx: Pass2Context<'_>,
    state: &mut Pass2State,
    parent_flags: Option<&mut BTreeSet<&'a str>>,
) -> Result<RolledUpChildren, AccountingError> {
    let mut children = Vec::with_capacity(spec.children.len());
    let mut min_health_bps = health_to_bps_opt(spec.health)?;

    let risk_flags = if spec.children.is_empty() {
        collect_leaf_risk_flags(&spec.risk_flags, parent_flags)
    } else {
        let mut own_flags: BTreeSet<&'a str> = BTreeSet::new();
        for flag in &spec.risk_flags {
            own_flags.insert(flag.as_str());
        }
        for child_spec in &spec.children {
            let child_node =
                build_position_node_recursive(child_spec, ctx, state, Some(&mut own_flags))?;
            if let Some(child_hf) = child_node.health_factor_bps {
                min_health_bps = Some(min_health_bps.map_or(child_hf, |cur| cur.min(child_hf)));
            }
            children.push(child_node);
        }
        let materialized = materialize_flag_set(&own_flags);
        if let Some(pf) = parent_flags
            && !own_flags.is_empty()
        {
            if pf.len() < own_flags.len() {
                core::mem::swap(pf, &mut own_flags);
            }
            pf.extend(own_flags);
        }
        materialized
    };

    Ok(RolledUpChildren {
        children,
        risk_flags,
        min_health_bps,
    })
}

fn collect_leaf_risk_flags<'a>(
    spec_flags: &'a [String],
    parent_flags: Option<&mut BTreeSet<&'a str>>,
) -> Vec<String> {
    match spec_flags {
        [] => Vec::new(),
        [only] => {
            let flag = only.as_str();
            if let Some(pf) = parent_flags {
                pf.insert(flag);
            }
            vec![flag.to_owned()]
        }
        many => {
            let mut local: SmallVec<[&'a str; 16]> = SmallVec::with_capacity(many.len());
            for flag in many {
                local.push(flag.as_str());
            }
            local.sort_unstable();
            local.dedup();
            if let Some(pf) = parent_flags {
                pf.extend(local.iter().copied());
            }
            let mut out = Vec::with_capacity(local.len());
            for flag in local {
                out.push(flag.to_owned());
            }
            out
        }
    }
}

fn materialize_flag_set(flags: &BTreeSet<&str>) -> Vec<String> {
    if flags.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(flags.len());
    for &flag in flags {
        out.push(flag.to_owned());
    }
    out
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

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{
        AssetId, BlockRef, Bps, Chain, Health, Known, PositionId, PositionNode, ProtocolId, Ratio,
        ReceiptStandard,
    };
    use hpm_kernel::CustodyNodeMode;

    use super::{
        DenomDisplaySpec, LayerAttribution, PortfolioBuildInput, PositionLayerSpec,
        build_portfolio_snapshot, health_to_bps_opt,
    };
    use crate::claim_graph::{CustodyRootKey, OwnershipClaim};
    use crate::dual_valuation::{
        DualValuationPolicy, UnwindValuationInput, compute_dual_valuation,
    };

    const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
    const BASE_ADDR: Address = address!("0x4200000000000000000000000000000000000006");

    fn test_addr(seed: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = 0xCC;
        let sb = seed.to_be_bytes();
        bytes[16] = sb[0];
        bytes[17] = sb[1];
        bytes[18] = sb[2];
        bytes[19] = sb[3];
        Address::from(bytes)
    }

    fn make_pid(idx: u32) -> PositionId {
        PositionId::new(format!("tree_node_{idx}")).expect("valid test position id")
    }

    fn make_node(
        idx: u32,
        depth: u8,
        base: AssetId,
        policy: DualValuationPolicy,
        health: Option<Health>,
        risk_flags: Vec<String>,
        children: Vec<PositionLayerSpec>,
    ) -> PositionLayerSpec {
        let mark = U256::from(100_000u64.saturating_add(u64::from(idx)));
        let real = U256::from(99_000u64.saturating_add(u64::from(idx)));
        let dv = compute_dual_valuation(
            base,
            Known::Known(mark),
            &UnwindValuationInput::Executable {
                net_realizable_base: real,
                joint_realizable_base: None,
                exit_capacity_cap_base: None,
                slippage_base: U256::from(500u64),
                protocol_exit_fees_base: U256::from(250u64),
                gas_cost_base: U256::from(250u64),
            },
            policy,
        )
        .expect("dual valuation succeeds");
        PositionLayerSpec {
            position_id: make_pid(idx),
            label: format!("Node {idx}"),
            chain: Chain::Base,
            protocol: ProtocolId::BeefyClm,
            layer_depth: depth,
            layer_kind: "vault_wrapper".to_owned(),
            claim: OwnershipClaim {
                root: CustodyRootKey {
                    chain: Chain::Base,
                    owner: OWNER,
                    protocol: ProtocolId::BeefyClm,
                    receipt_asset: AssetId::erc20(Chain::Base, test_addr(idx)),
                    token_id: None,
                },
                standard: ReceiptStandard::Erc4626Share,
                observed_quantity: mark,
                exit_capacity_quantity: None,
                custody_mode: CustodyNodeMode::Held,
                pledged_into: None,
                mark_value_base: mark,
                realizable_value_base: real,
            },
            attribution: LayerAttribution::default(),
            dual_valuation: dv,
            health,
            risk_flags,
            children,
        }
    }

    /// Reference oracle mirroring the original `Vec<String>` extend + sort + dedup rollup.
    fn reference_rollup(spec: &PositionLayerSpec) -> (Vec<String>, Option<u32>, Vec<Vec<String>>) {
        let mut flags: Vec<String> = Vec::new();
        if !spec.risk_flags.is_empty() {
            flags.extend_from_slice(&spec.risk_flags);
        }
        let mut min_hf = health_to_bps_opt(spec.health).unwrap_or(None);
        let mut preorder = Vec::new();
        let mut child_preorders = Vec::new();
        for child in &spec.children {
            let (child_flags, child_hf, child_sub) = reference_rollup(child);
            if !child_flags.is_empty() {
                flags.extend_from_slice(&child_flags);
            }
            if let Some(hf) = child_hf {
                min_hf = Some(min_hf.map_or(hf, |cur| cur.min(hf)));
            }
            child_preorders.push(child_sub);
        }
        if flags.len() > 1 {
            flags.sort();
            flags.dedup();
        }
        preorder.push(flags.clone());
        for sub in child_preorders {
            preorder.extend(sub);
        }
        (flags, min_hf, preorder)
    }

    fn collect_node_flags_and_verify(
        spec: &PositionLayerSpec,
        node: &PositionNode,
        visited: &mut usize,
    ) -> (Vec<String>, Option<u32>) {
        *visited = visited.saturating_add(1);
        let mut expected_flags: Vec<String> = Vec::new();
        if !spec.risk_flags.is_empty() {
            expected_flags.extend_from_slice(&spec.risk_flags);
        }
        let mut expected_hf = health_to_bps_opt(spec.health).unwrap_or(None);
        assert_eq!(
            node.children.len(),
            spec.children.len(),
            "child count must match spec"
        );
        for (child_spec, child_node) in spec.children.iter().zip(&node.children) {
            let (cf, chf) = collect_node_flags_and_verify(child_spec, child_node, visited);
            if !cf.is_empty() {
                expected_flags.extend_from_slice(&cf);
            }
            if let Some(hf) = chf {
                expected_hf = Some(expected_hf.map_or(hf, |cur| cur.min(hf)));
            }
        }
        if expected_flags.len() > 1 {
            expected_flags.sort();
            expected_flags.dedup();
        }
        assert_eq!(
            node.risk_flags, expected_flags,
            "node {} risk_flags must be bit-exact vs reference",
            node.position_id
        );
        assert_eq!(
            node.health_factor_bps, expected_hf,
            "node {} health_factor_bps must match reference",
            node.position_id
        );
        (expected_flags, expected_hf)
    }

    fn build_full_4ary_tree(
        depth: u8,
        max_depth: u8,
        counter: &mut u32,
        base: AssetId,
        policy: DualValuationPolicy,
    ) -> PositionLayerSpec {
        let idx = *counter;
        *counter = counter.saturating_add(1);
        // 8 flags/node mixing duplicates, unsorted order, overlapping pool, and unicode.
        let mut flags = Vec::with_capacity(8);
        for k in 0u32..8u32 {
            let bucket = idx.saturating_mul(3).saturating_add(k) % 64;
            let f = if k == 7 {
                format!("z_dup_{}", idx % 5)
            } else if k == 0 && idx.is_multiple_of(17) {
                format!("α_unicode_{bucket:02}")
            } else {
                format!("flag_{bucket:02}")
            };
            flags.push(f);
        }
        let health = if idx.is_multiple_of(11) {
            Ratio::new(
                U256::from(120u64.saturating_add(u64::from(idx % 50))),
                U256::from(100u64),
            )
            .ok()
            .map(Health::Ratio)
        } else if idx.is_multiple_of(7) {
            Some(Health::NoDebt)
        } else {
            None
        };
        let mut children = Vec::new();
        if depth.saturating_add(1) < max_depth {
            for _ in 0u8..4u8 {
                children.push(build_full_4ary_tree(
                    depth.saturating_add(1),
                    max_depth,
                    counter,
                    base,
                    policy,
                ));
            }
        }
        make_node(idx, depth, base, policy, health, flags, children)
    }

    fn make_input(
        base: AssetId,
        policy: DualValuationPolicy,
        trees: Vec<PositionLayerSpec>,
    ) -> PortfolioBuildInput {
        PortfolioBuildInput {
            owner: OWNER,
            denom: DenomDisplaySpec {
                base_currency: base,
                decimals: 18,
                symbol: "WETH".to_owned(),
            },
            block_refs: vec![BlockRef {
                chain: Chain::Base,
                number: 47_000_000,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0xA9),
                state_root: B256::repeat_byte(0xAB),
                timestamp: 1_782_414_000,
            }],
            observed_unix_ms: 1_782_414_000_000,
            position_trees: trees,
            liabilities: Vec::new(),
            portfolio_joint_unwind_base: None,
            policy,
        }
    }

    #[test]
    fn deep_portfolio_tree_risk_flags_match_reference_oracle() {
        let base = AssetId::erc20(Chain::Base, BASE_ADDR);
        let policy = DualValuationPolicy::standard(Bps::new(200).unwrap_or(Bps::ZERO), 5);
        let mut counter = 0u32;
        let root_spec = build_full_4ary_tree(0, 6, &mut counter, base, policy);
        assert_eq!(counter, 1_365, "depth-6 4-ary tree has exactly 1,365 nodes");

        let input = make_input(base, policy, vec![root_spec.clone()]);
        let (snapshot, _graph) = build_portfolio_snapshot(&input).expect("snapshot builds");
        let root_node = snapshot.positions.first().expect("root node emitted");

        let mut visited = 0usize;
        let (exp_root_flags, exp_root_hf) =
            collect_node_flags_and_verify(&root_spec, root_node, &mut visited);
        assert_eq!(
            visited, 1_365,
            "verified every single node in the 1,365-node tree"
        );
        let (ref_root_flags, ref_root_hf, ref_preorder) = reference_rollup(&root_spec);
        assert_eq!(
            ref_preorder.len(),
            1_365,
            "reference preorder has 1,365 entries"
        );
        assert_eq!(
            root_node.risk_flags, ref_root_flags,
            "root risk_flags matches reference"
        );
        assert_eq!(
            root_node.risk_flags, exp_root_flags,
            "root risk_flags matches recursive verification"
        );
        assert_eq!(
            root_node.health_factor_bps, ref_root_hf,
            "root health_factor_bps matches reference"
        );
        assert_eq!(
            root_node.health_factor_bps, exp_root_hf,
            "root health_factor_bps matches recursive verification"
        );
    }

    #[test]
    fn portfolio_risk_flags_edge_cases_empty_single_duplicate_spill_and_linear_chain() {
        let base = AssetId::erc20(Chain::Base, BASE_ADDR);
        let policy = DualValuationPolicy::standard(Bps::new(200).unwrap_or(Bps::ZERO), 5);

        // Tree 1: Completely empty flags across multi-level tree.
        let empty_tree = make_node(
            1,
            0,
            base,
            policy,
            None,
            Vec::new(),
            vec![make_node(2, 1, base, policy, None, Vec::new(), Vec::new())],
        );

        // Tree 2: Single-flag leaf, duplicate-flag leaf, and >16-flag SmallVec-spill leaf.
        let mut spill_flags = Vec::with_capacity(24);
        for i in (0u32..24u32).rev() {
            spill_flags.push(format!("spill_{:02}", i % 20));
        }
        let multi_sibling = make_node(
            10,
            0,
            base,
            policy,
            None,
            vec!["parent_only".to_owned(), "dup_flag".to_owned()],
            vec![
                make_node(
                    11,
                    1,
                    base,
                    policy,
                    None,
                    vec!["single_leaf".to_owned()],
                    Vec::new(),
                ),
                make_node(
                    12,
                    1,
                    base,
                    policy,
                    None,
                    vec![
                        "z_leaf".to_owned(),
                        "a_leaf".to_owned(),
                        "z_leaf".to_owned(),
                        "dup_flag".to_owned(),
                    ],
                    Vec::new(),
                ),
                make_node(13, 1, base, policy, None, spill_flags, Vec::new()),
                make_node(14, 1, base, policy, None, Vec::new(), Vec::new()),
            ],
        );

        // Tree 3: Depth-12 linear chain where empty parents propagate child set via O(1) swap.
        let mut chain_node = make_node(
            100,
            11,
            base,
            policy,
            None,
            vec![
                "deep_leaf_b".to_owned(),
                "deep_leaf_a".to_owned(),
                String::new(),
            ],
            Vec::new(),
        );
        for depth in (0u8..11u8).rev() {
            let extra = if depth == 5 {
                vec!["mid_chain_flag".to_owned()]
            } else {
                Vec::new()
            };
            chain_node = make_node(
                100u32.saturating_add(u32::from(depth)).saturating_add(1),
                depth,
                base,
                policy,
                None,
                extra,
                vec![chain_node],
            );
        }

        let specs = vec![empty_tree, multi_sibling, chain_node];
        let input = make_input(base, policy, specs.clone());
        let (snapshot, _graph) = build_portfolio_snapshot(&input).expect("edge-case trees build");
        assert_eq!(
            snapshot.positions.len(),
            specs.len(),
            "all 3 top-level trees emitted"
        );
        let mut visited = 0usize;
        for (spec, node) in specs.iter().zip(&snapshot.positions) {
            let _ = collect_node_flags_and_verify(spec, node, &mut visited);
        }
        assert_eq!(
            visited, 19,
            "visited all 19 nodes across the 3 edge-case trees"
        );
    }

    #[test]
    fn non_canonical_mark_string_and_signed_attribution_shortcuts_stay_exact() {
        let base = AssetId::erc20(Chain::Base, BASE_ADDR);
        let policy = DualValuationPolicy::standard(Bps::new(200).unwrap_or(Bps::ZERO), 5);

        // 1. Adversarial non-canonical leading-zero `onchain_mark_base`:
        //    `receipt_quantity_raw` MUST emit canonical `"100001"` rather than copying `"000100001"`.
        let mut leading_zero_spec = make_node(1, 0, base, policy, None, Vec::new(), Vec::new());
        leading_zero_spec.dual_valuation.onchain_mark_base = Some("000100001".to_owned());
        leading_zero_spec.attribution = LayerAttribution {
            principal: crate::SignedU256::positive(U256::from(50_000u64)),
            native_yield: crate::SignedU256::negative(U256::from(125u64)),
            swap_fees: crate::SignedU256::ZERO,
            incentive_emissions: crate::SignedU256::positive(U256::from(77u64)),
            borrow_interest_paid: crate::SignedU256::ZERO,
            protocol_fees_paid: crate::SignedU256::ZERO,
            gas_fees_paid: crate::SignedU256::positive(U256::from(42u64)),
            price_move_and_il: crate::SignedU256::negative(U256::from(999u64)),
            realized_pnl: crate::SignedU256::ZERO,
            unrealized_pnl: crate::SignedU256::negative(U256::from(1_000u64)),
        };

        // 2. Second node with both `native_yield` & `swap_fees` non-zero and all 3 fee legs non-zero
        //    plus empty symbol denominator check.
        let mut mixed_spec = make_node(2, 0, base, policy, None, Vec::new(), Vec::new());
        mixed_spec.attribution = LayerAttribution {
            principal: crate::SignedU256::positive(U256::from(80_000u64)),
            native_yield: crate::SignedU256::positive(U256::from(300u64)),
            swap_fees: crate::SignedU256::negative(U256::from(50u64)),
            incentive_emissions: crate::SignedU256::ZERO,
            borrow_interest_paid: crate::SignedU256::positive(U256::from(10u64)),
            protocol_fees_paid: crate::SignedU256::positive(U256::from(20u64)),
            gas_fees_paid: crate::SignedU256::positive(U256::from(30u64)),
            price_move_and_il: crate::SignedU256::ZERO,
            realized_pnl: crate::SignedU256::positive(U256::from(15u64)),
            unrealized_pnl: crate::SignedU256::positive(U256::from(25u64)),
        };

        // 3. Capacity-clamped node where `joint_realizable_base == swap_realizable_base` must clamp BOTH.
        let mut clamped_spec = make_node(3, 0, base, policy, None, Vec::new(), Vec::new());
        clamped_spec.claim.exit_capacity_quantity = Some(U256::from(50_000u64));
        clamped_spec.dual_valuation.joint_realizable_base =
            clamped_spec.dual_valuation.swap_realizable_base.clone();

        for (symbol, decimals) in [("WETH", 18u8), ("", 0u8), ("USDC", 6u8)] {
            let mut input = make_input(
                base,
                policy,
                vec![
                    leading_zero_spec.clone(),
                    mixed_spec.clone(),
                    clamped_spec.clone(),
                ],
            );
            input.denom.symbol = symbol.to_owned();
            input.denom.decimals = decimals;
            let (snapshot, _graph) = build_portfolio_snapshot(&input).expect("snapshot builds");
            let first = snapshot.positions.first().expect("node 0");
            assert_eq!(
                first.receipt_quantity_raw, "100001",
                "leading-zero mark string must not leak into receipt_quantity_raw"
            );
            assert_eq!(
                first.yield_breakdown,
                leading_zero_spec
                    .attribution
                    .to_yield_breakdown(&input.denom),
                "reused yield_breakdown must match reference to_yield_breakdown (symbol={symbol})"
            );
            let second = snapshot.positions.get(1).expect("node 1");
            assert_eq!(
                second.yield_breakdown,
                mixed_spec.attribution.to_yield_breakdown(&input.denom),
                "mixed yield_breakdown must match reference to_yield_breakdown (symbol={symbol})"
            );
            let third = snapshot.positions.get(2).expect("node 2");
            assert_eq!(
                third.dual_valuation.joint_realizable_base,
                third.dual_valuation.swap_realizable_base,
                "clamped equal joint_realizable_base must stay equal to clamped swap_realizable_base"
            );
        }

        // 4. Malformed `joint_realizable_base` differing from `swap_realizable_base` MUST still fail closed.
        let mut bad_joint = make_node(4, 0, base, policy, None, Vec::new(), Vec::new());
        bad_joint.dual_valuation.joint_realizable_base = Some("not_a_number".to_owned());
        let bad_input = make_input(base, policy, vec![bad_joint]);
        assert!(
            matches!(
                build_portfolio_snapshot(&bad_input),
                Err(crate::AccountingError::InvalidInput(_))
            ),
            "malformed joint_realizable_base must still fail closed"
        );
    }
}
