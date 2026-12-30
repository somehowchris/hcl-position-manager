//! Comprehensive test & property-test suite for `hpm-accounting`:
//! - `FC-09`: Unique Custody-Root Claim Graph deduplication + real exit capacity bound
//! - `ACCT-001`: 4-layer nested `WETH -> wstETH -> Aerodrome/Beefy CLM -> Pendle` tree with all 8
//!   `YieldComponentKind` components, risk-flag propagation, and zero double counting
//! - `ACCT-002`: Dual Valuation Engine (`onchain_mark` vs `swap_realizable`, `Locked`/`Unpriced`/
//!   `NoExecutableRoute`/reverted trap, `Known::Stale` preservation, zero debt double subtraction)
//! - Cash-Flow & Cost-Basis Lot Ledger (`Fifo`, `WeightedAverage`, `SpecificId`) + `PnL` conservation
//! - `ACCT-003`: 100% general historical TWR, fixed-point MWR/XIRR, max drawdown, RFC 4180 CSV,
//!   and canonical JSON export (ZERO hardcoded addresses!).

#![expect(
    clippy::expect_used,
    reason = "integration test fixture helpers assert setup invariants with expect"
)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256, address};
use hpm_accounting::{
    AccountingError, AcquisitionRequest, AcquisitionSeq, CashFlowKind, ClaimAttribution,
    ClaimGraph, CustodyRootKey, DebtRepaymentMode, DenomDisplaySpec, DisposalRequest,
    DisposalResult, DistributionRequest, DualValuationPolicy, HISTORICAL_CSV_HEADER,
    HistoricalCheckpointInput, HistoricalPositionCheckpoint, LayerAttribution, LedgerOperation,
    LiabilityClaim, LotLedger, MwrHorizon, MwrOutcome, OwnershipClaim, PortfolioBuildInput,
    PositionLayerSpec, SignedU256, TaxLot, TimedCashFlow, TransferRequest, TransferResult,
    UnwindValuationInput, WideTimedCashFlow, aggregate_held_dual_valuations,
    build_historical_analytics_export, build_portfolio_snapshot, compute_dual_valuation,
    compute_mwr_bps, compute_mwr_outcome, compute_mwr_outcome_wide, compute_prefix_mwr_series,
    export_historical_csv, export_historical_json, format_unix_secs_utc,
};
use hpm_domain::{
    AssetId, BlockRef, Bps, Chain, CostBasisMethod, Debt, Health, InefficiencyStatus, Known,
    PositionId, ProtocolId, Ratio, ReceiptStandard, UnknownReason, ValuationCompleteness,
    ValuationOutcome, YieldComponentKind,
};
use hpm_kernel::{CustodyNodeMode, KernelMathError, pro_rata_allocate_u128};
use proptest::collection::vec as vec_of;
use proptest::prelude::{Just, ProptestConfig, Strategy, any, prop_oneof, proptest};
use proptest::test_runner::TestRunner;

// Synthetic deterministic test addresses (100% general, zero real wallet addresses).
const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
const WSTETH_BASE: Address = address!("0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452");
const BEEFY_CLM_VAULT: Address = address!("0x2222222222222222222222222222222222222222");
const PENDLE_LP_TOKEN: Address = address!("0x3333333333333333333333333333333333333333");
const AERO_TOKEN: Address = address!("0x940181a94A35A4569E4529A3CDfB74e38FD98631");
const USDC_MAINNET: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const CBBTC_BASE: Address = address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf");

fn sample_block(chain: Chain, number: u64, timestamp: u64) -> BlockRef {
    let tag = u8::try_from(number % 251).unwrap_or(1);
    BlockRef {
        chain,
        number,
        hash: B256::repeat_byte(tag),
        parent_hash: B256::repeat_byte(tag.saturating_sub(1)),
        state_root: B256::repeat_byte(tag.wrapping_add(7)),
        timestamp,
    }
}

fn register_fc09_attributions(
    graph: &mut ClaimGraph,
    outer_root: CustodyRootKey,
    pledged_root: CustodyRootKey,
) {
    graph
        .add_attribution(ClaimAttribution {
            root: outer_root,
            position_id: PositionId::new("strat_a").expect("id"),
            branch_tag: "yield_tree".to_owned(),
            quantity: U256::from(6_000u64),
            branch_mode: CustodyNodeMode::Held,
        })
        .expect("attr 1");
    graph
        .add_attribution(ClaimAttribution {
            root: outer_root,
            position_id: PositionId::new("strat_b").expect("id"),
            branch_tag: "yield_tree".to_owned(),
            quantity: U256::from(3_999u64),
            branch_mode: CustodyNodeMode::Held,
        })
        .expect("attr 2");
    graph
        .add_attribution(ClaimAttribution {
            root: pledged_root,
            position_id: PositionId::new("borrow_branch").expect("id"),
            branch_tag: "lending_collateral".to_owned(),
            quantity: U256::from(10_000u64),
            branch_mode: CustodyNodeMode::LookThroughOnly,
        })
        .expect("look-through branch attr");
}

#[test]
fn fc09_pledged_receipt_deduplicated_across_branches_and_bounded_by_exit_capacity() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let pledged_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::BeefyClm,
        receipt_asset: AssetId::erc20(Chain::Base, BEEFY_CLM_VAULT),
        token_id: None,
    };
    let outer_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: AssetId::erc20(Chain::Base, PENDLE_LP_TOKEN),
        token_id: None,
    };

    let mut graph = ClaimGraph::new(base_weth);

    // Register outer held Pendle LP: displayed mark = 10_000, observed_qty = 10_000,
    // BUT real exit liquidity capacity is only 6_000 (60%!) -> realizable MUST be capped at 6_000!
    graph
        .upsert_claim(OwnershipClaim {
            root: outer_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(10_000u64),
            exit_capacity_quantity: Some(U256::from(6_000u64)),
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(10_000u64),
            realizable_value_base: U256::from(10_000u64),
        })
        .expect("outer claim");

    // Branch A (yield tree) observes the underlying Beefy CLM receipt pledged into Pendle LP
    graph
        .upsert_claim(OwnershipClaim {
            root: pledged_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(10_000u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(outer_root),
            mark_value_base: U256::from(10_000u64),
            realizable_value_base: U256::from(10_000u64),
        })
        .expect("pledged branch A");

    // Branch B (collateralized borrowing view) ALSO references the EXACT same pledged receipt
    // claiming CustodyNodeMode::Held — upsert_claim MUST preserve pledged/look-through status so
    // it is NEVER counted twice!
    graph
        .upsert_claim(OwnershipClaim {
            root: pledged_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(10_000u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(10_000u64),
            realizable_value_base: U256::from(10_000u64),
        })
        .expect("pledged branch B merged safely");

    register_fc09_attributions(&mut graph, outer_root, pledged_root);

    let summary = graph.compute_deduplicated_nav().expect("deduplicated nav");
    assert_eq!(
        summary.held_root_count, 1,
        "only outer root counted as held"
    );
    assert_eq!(
        summary.excluded_look_through_count, 1,
        "pledged receipt excluded from NAV sum"
    );
    assert_eq!(
        summary.net_mark_base,
        U256::from(10_000u64),
        "FC-09: mark NAV must NOT double count pledged receipt"
    );
    assert_eq!(
        summary.net_realizable_base,
        U256::from(6_000u64),
        "FC-09: realizable NAV must be bounded by actual exit capacity (6_000)"
    );
    assert_eq!(summary.capacity_haircut_base, U256::from(4_000u64));
    // Verify attribution residual conservation: 6_000 + 3_999 + 1 == 10_000
    let outer_attr = summary
        .verified_attributions
        .iter()
        .find(|v| v.root_hash == outer_root.canonical_hash())
        .expect("outer attribution verified");
    assert_eq!(outer_attr.total_attributed, U256::from(9_999u64));
    assert_eq!(outer_attr.rounding_residual, U256::from(1u64));

    // Attempting to attach a primary Held attribution to a pledged/look-through root MUST fail!
    graph
        .add_attribution(ClaimAttribution {
            root: pledged_root,
            position_id: PositionId::new("illegal_held_branch").expect("id"),
            branch_tag: "double_count_attempt".to_owned(),
            quantity: U256::from(1u64),
            branch_mode: CustodyNodeMode::Held,
        })
        .expect("attribution inserted");
    assert!(
        graph.compute_deduplicated_nav().is_err(),
        "FC-09: primary Held attribution on a pledged root MUST be rejected"
    );
}

#[test]
fn unattributed_custody_root_retains_full_residual_conservation_record() {
    // Regression test (A-10): a registered custody root holding nonzero balance (100 units)
    // with zero primary attributions must still produce a verification record with
    // `total_attributed = 0` and `rounding_residual = 100` in both `verify_all_attributions()`
    // and `DeduplicatedNavSummary.verified_attributions`.
    let base = AssetId::erc20(Chain::Base, WETH_BASE);
    let mut graph = ClaimGraph::new(base);
    let unattributed_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::MorphoBlue,
        receipt_asset: AssetId::erc20(Chain::Base, WETH_BASE),
        token_id: None,
    };
    graph
        .upsert_claim(OwnershipClaim {
            root: unattributed_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(100u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(100u64),
            realizable_value_base: U256::from(100u64),
        })
        .expect("register unattributed root");

    let expected_hash = unattributed_root.canonical_hash();
    let verified = graph.verify_all_attributions().expect("verify all");
    assert_eq!(
        verified.len(),
        1,
        "unattributed root must appear in verify_all_attributions()"
    );
    let rec = verified.first().expect("one verification record");
    assert_eq!(rec.root_hash, expected_hash, "root hash matches");
    assert_eq!(
        rec.observed_quantity,
        U256::from(100u64),
        "observed quantity preserved"
    );
    assert_eq!(rec.total_attributed, U256::ZERO, "zero attributed");
    assert_eq!(
        rec.rounding_residual,
        U256::from(100u64),
        "full balance recorded as residual"
    );

    let summary = graph.compute_deduplicated_nav().expect("deduplicated nav");
    assert_eq!(
        summary.verified_attributions.len(),
        1,
        "unattributed root must appear in DeduplicatedNavSummary.verified_attributions"
    );
    assert_eq!(
        summary.verified_attributions.first(),
        Some(rec),
        "summary matches verify_all_attributions record"
    );

    // Also verify when another root carries a primary attribution while this root remains
    // unattributed (or carries only a LookThroughOnly attribution).
    let attributed_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        receipt_asset: AssetId::erc20(Chain::Base, WSTETH_BASE),
        token_id: None,
    };
    graph
        .upsert_claim(OwnershipClaim {
            root: attributed_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(50u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(50u64),
            realizable_value_base: U256::from(50u64),
        })
        .expect("register attributed root");
    graph
        .add_attribution(ClaimAttribution {
            root: attributed_root,
            position_id: PositionId::new("attributed_pos").expect("id"),
            branch_tag: "primary".to_owned(),
            quantity: U256::from(40u64),
            branch_mode: CustodyNodeMode::Held,
        })
        .expect("add held attribution");

    let verified_mixed = graph.verify_all_attributions().expect("verify mixed");
    assert_eq!(
        verified_mixed.len(),
        2,
        "both unattributed and attributed custody roots must appear"
    );
    let rec_unattr = verified_mixed
        .iter()
        .find(|v| v.root_hash == expected_hash)
        .expect("unattributed root present in mixed graph");
    assert_eq!(rec_unattr.total_attributed, U256::ZERO);
    assert_eq!(rec_unattr.rounding_residual, U256::from(100u64));

    let summary_mixed = graph.compute_deduplicated_nav().expect("nav mixed");
    assert_eq!(summary_mixed.verified_attributions, verified_mixed);
}

fn make_simple_dv(
    base: AssetId,
    mark: u128,
    real: u128,
    policy: DualValuationPolicy,
) -> hpm_domain::DualValuation {
    compute_dual_valuation(
        base,
        Known::Known(U256::from(mark)),
        &UnwindValuationInput::Executable {
            net_realizable_base: U256::from(real),
            joint_realizable_base: Some(U256::from(real)),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(mark.saturating_sub(real)),
            protocol_exit_fees_base: U256::ZERO,
            gas_cost_base: U256::ZERO,
        },
        policy,
    )
    .expect("dual val")
}

fn build_acct001_layer3(
    base_weth: AssetId,
    e18: u128,
    policy: DualValuationPolicy,
) -> (CustodyRootKey, PositionLayerSpec) {
    let pendle_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: AssetId::erc20(Chain::Base, PENDLE_LP_TOKEN),
        token_id: None,
    };
    let layer3 = PositionLayerSpec {
        position_id: PositionId::new("eth_stack.pendle_lp").expect("id"),
        label: "Pendle v2 SY/PT/YT LP".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::PendleV4,
        layer_depth: 3,
        layer_kind: "yield_tokenization".to_owned(),
        claim: OwnershipClaim {
            root: pendle_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(985 * e18 / 100),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(985 * e18 / 100),
            realizable_value_base: U256::from(980 * e18 / 100),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(950 * e18 / 100)),
            native_yield: SignedU256::positive(U256::from(20 * e18 / 100)),
            swap_fees: SignedU256::positive(U256::from(5 * e18 / 100)),
            incentive_emissions: SignedU256::positive(U256::from(10 * e18 / 100)),
            borrow_interest_paid: SignedU256::ZERO,
            protocol_fees_paid: SignedU256::positive(U256::from(e18 / 100)),
            gas_fees_paid: SignedU256::positive(U256::from(e18 / 100)),
            price_move_and_il: SignedU256::positive(U256::from(2 * e18 / 100)),
            realized_pnl: SignedU256::ZERO,
            unrealized_pnl: SignedU256::positive(U256::from(35 * e18 / 100)),
        },
        dual_valuation: make_simple_dv(base_weth, 985 * e18 / 100, 980 * e18 / 100, policy),
        health: Some(Health::Ratio(
            Ratio::new(U256::from(18_500u64), U256::from(10_000u64)).expect("ratio"),
        )),
        risk_flags: vec!["pendle_maturity_30d".to_owned()],
        children: Vec::new(),
    };
    (pendle_root, layer3)
}

fn build_acct001_nested_eth_stack(
    base_weth: AssetId,
    e18: u128,
    policy: DualValuationPolicy,
) -> PositionLayerSpec {
    let (pendle_root, layer3) = build_acct001_layer3(base_weth, e18, policy);

    let beefy_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::BeefyClm,
        receipt_asset: AssetId::erc20(Chain::Base, BEEFY_CLM_VAULT),
        token_id: None,
    };
    let layer2 = PositionLayerSpec {
        position_id: PositionId::new("eth_stack.beefy_aero_clm").expect("id"),
        label: "Beefy CLM over Aerodrome Slipstream".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::BeefyClm,
        layer_depth: 2,
        layer_kind: "vault_wrapper".to_owned(),
        claim: OwnershipClaim {
            root: beefy_root,
            standard: ReceiptStandard::Erc4626Share,
            observed_quantity: U256::from(985 * e18 / 100),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(pendle_root),
            mark_value_base: U256::from(985 * e18 / 100),
            realizable_value_base: U256::from(980 * e18 / 100),
        },
        attribution: LayerAttribution {
            swap_fees: SignedU256::positive(U256::from(8 * e18 / 100)),
            incentive_emissions: SignedU256::positive(U256::from(12 * e18 / 100)),
            ..LayerAttribution::default()
        },
        dual_valuation: make_simple_dv(base_weth, 985 * e18 / 100, 980 * e18 / 100, policy),
        health: Some(Health::NoDebt),
        risk_flags: vec!["narrow_tick_range".to_owned()],
        children: vec![layer3],
    };

    let wsteth_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::Lido,
        receipt_asset: AssetId::erc20(Chain::Base, WSTETH_BASE),
        token_id: None,
    };
    PositionLayerSpec {
        position_id: PositionId::new("eth_stack.wsteth").expect("id"),
        label: "Lido wstETH".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::Lido,
        layer_depth: 1,
        layer_kind: "lst_lrt".to_owned(),
        claim: OwnershipClaim {
            root: wsteth_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(900 * e18 / 100),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(beefy_root),
            mark_value_base: U256::from(985 * e18 / 100),
            realizable_value_base: U256::from(980 * e18 / 100),
        },
        attribution: LayerAttribution {
            native_yield: SignedU256::positive(U256::from(15 * e18 / 100)),
            ..LayerAttribution::default()
        },
        dual_valuation: make_simple_dv(base_weth, 985 * e18 / 100, 980 * e18 / 100, policy),
        health: None,
        risk_flags: Vec::new(),
        children: vec![layer2],
    }
}

fn build_acct001_side_positions(
    base_weth: AssetId,
    e18: u128,
    policy: DualValuationPolicy,
) -> (PositionLayerSpec, PositionLayerSpec) {
    let dust_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::Weth,
        receipt_asset: base_weth,
        token_id: None,
    };
    let dust_node = PositionLayerSpec {
        position_id: PositionId::new("wallet_dust.weth").expect("id"),
        label: "Unconsumed WETH Dust".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::Weth,
        layer_depth: 0,
        layer_kind: "wallet_residual".to_owned(),
        claim: OwnershipClaim {
            root: dust_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(5 * e18 / 100),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(5 * e18 / 100),
            realizable_value_base: U256::from(5 * e18 / 100),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(5 * e18 / 100)),
            ..LayerAttribution::default()
        },
        dual_valuation: make_simple_dv(base_weth, 5 * e18 / 100, 5 * e18 / 100, policy),
        health: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };

    let aero_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::AerodromeSlipstream,
        receipt_asset: AssetId::erc20(Chain::Base, AERO_TOKEN),
        token_id: None,
    };
    let aero_node = PositionLayerSpec {
        position_id: PositionId::new("claimable.aero").expect("id"),
        label: "Claimable AERO Rewards".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::AerodromeSlipstream,
        layer_depth: 0,
        layer_kind: "claimable_reward".to_owned(),
        claim: OwnershipClaim {
            root: aero_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(42 * e18),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(10 * e18 / 100),
            realizable_value_base: U256::from(9 * e18 / 100),
        },
        attribution: LayerAttribution::default(),
        dual_valuation: make_simple_dv(base_weth, 10 * e18 / 100, 9 * e18 / 100, policy),
        health: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };
    (dust_node, aero_node)
}

#[test]
fn acct001_four_layer_nested_stack_reports_all_8_yield_kinds_without_double_counting() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let denom = DenomDisplaySpec {
        base_currency: base_weth,
        decimals: 18,
        symbol: "WETH".to_owned(),
    };
    let policy = DualValuationPolicy::standard(Bps::new(200).expect("bps"), 5);
    let e18 = 1_000_000_000_000_000_000u128;

    let layer1 = build_acct001_nested_eth_stack(base_weth, e18, policy);
    let (dust_node, aero_node) = build_acct001_side_positions(base_weth, e18, policy);
    let input = PortfolioBuildInput {
        owner: OWNER,
        denom,
        block_refs: vec![sample_block(Chain::Base, 47_000_000, 1_782_414_000)],
        observed_unix_ms: 1_782_414_000_000,
        position_trees: vec![layer1, dust_node, aero_node],
        liabilities: Vec::new(),
        portfolio_joint_unwind_base: None,
        policy,
    };

    let (snapshot, _graph) = build_portfolio_snapshot(&input).expect("snapshot builds");
    // Total NAV MUST be 9.85 + 0.05 + 0.10 = 10.00 WETH (NOT 30 WETH!)
    assert_eq!(
        snapshot.total_dual_valuation.onchain_mark_base.as_deref(),
        Some((10 * e18).to_string().as_str()),
        "ACCT-001: total mark NAV must equal held Pendle LP + dust + claimable AERO only"
    );
    assert_eq!(
        snapshot
            .total_dual_valuation
            .swap_realizable_base
            .as_deref(),
        Some((994 * e18 / 100).to_string().as_str())
    );
    // Parent node (layer1) MUST propagate child risk_flags AND child health_factor_bps!
    let top_stack = snapshot.positions.first().expect("stack node");
    assert!(top_stack.is_look_through_only);
    assert!(
        top_stack
            .risk_flags
            .contains(&"pendle_maturity_30d".to_owned())
            && top_stack
                .risk_flags
                .contains(&"narrow_tick_range".to_owned()),
        "collapsed parent MUST inherit all child risk_flags"
    );
    assert_eq!(
        top_stack.health_factor_bps,
        Some(18_500),
        "collapsed parent MUST inherit child health factor"
    );
    // All 8 YieldComponentKind variants are emitted cleanly on every node
    assert_eq!(top_stack.yield_breakdown.len(), 8);
    assert_eq!(
        top_stack.yield_breakdown.first().map(|i| i.kind),
        Some(YieldComponentKind::Principal)
    );
    assert_eq!(
        top_stack.yield_breakdown.last().map(|i| i.kind),
        Some(YieldComponentKind::PriceMoveAndIl)
    );
}

#[test]
fn acct002_dual_valuation_detects_exit_trap_locked_unpriced_and_non_usd_denoms() {
    let usdc = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
    let cbbtc = AssetId::erc20(Chain::Base, CBBTC_BASE);
    let policy = DualValuationPolicy::standard(Bps::new(75).expect("bps"), 5);

    // Scenario from SPEC-04 ACCT-002: 100,000 USDC mark vs 91,200 USDC unwind => 880 bps trap!
    let trap = compute_dual_valuation(
        usdc,
        Known::Known(U256::from(100_000_000_000u64)),
        &UnwindValuationInput::Executable {
            net_realizable_base: U256::from(91_200_000_000u64),
            joint_realizable_base: Some(U256::from(90_500_000_000u64)),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(5_000_000_000u64),
            protocol_exit_fees_base: U256::from(3_000_000_000u64),
            gas_cost_base: U256::from(100_000_000u64),
        },
        policy,
    )
    .expect("trap dual val");
    assert_eq!(trap.mark_outcome, ValuationOutcome::Valued);
    assert_eq!(trap.unwind_outcome, ValuationOutcome::Valued);
    assert_eq!(trap.onchain_mark_base.as_deref(), Some("100000000000"));
    assert_eq!(trap.swap_realizable_base.as_deref(), Some("91200000000"));
    assert_eq!(trap.inefficiency_gap_base.as_deref(), Some("8800000000"));
    assert_eq!(trap.inefficiency_gap_bps, Some(880));
    assert_eq!(trap.friction_breakdown.unexplained_leak_base, "700000000");
    assert_eq!(trap.status, InefficiencyStatus::CriticalAnomalyOrTrap);

    // Locked position (e.g., LBTC denominated in cbBTC on Base with unstaking queue)
    let locked = compute_dual_valuation(
        cbbtc,
        Known::Known(U256::from(500_000_000u64)), // 5.0 cbBTC
        &UnwindValuationInput::Locked {
            unlock_unix_secs: Some(1_800_000_000),
            reason: "unstaking queue 7d".to_owned(),
        },
        policy,
    )
    .expect("locked");
    assert_eq!(locked.mark_outcome, ValuationOutcome::Valued);
    assert_eq!(locked.unwind_outcome, ValuationOutcome::Locked);
    assert_eq!(locked.swap_realizable_base, None);
    assert_eq!(locked.status, InefficiencyStatus::Incomplete);
    assert_eq!(locked.completeness, ValuationCompleteness::Partial);

    // Unpriced stale/unknown oracle (NEVER silently returns zero!)
    let unpriced = compute_dual_valuation(
        cbbtc,
        Known::Unknown(UnknownReason::MissingOraclePrice),
        &UnwindValuationInput::Reverted {
            reason: "vault withdraw paused".to_owned(),
        },
        policy,
    )
    .expect("unpriced + reverted");
    assert_eq!(unpriced.mark_outcome, ValuationOutcome::Unpriced);
    assert_eq!(unpriced.onchain_mark_base, None);
    assert_eq!(unpriced.unwind_outcome, ValuationOutcome::NoExecutableRoute);
    assert_eq!(unpriced.status, InefficiencyStatus::CriticalAnomalyOrTrap);

    // Verify debt repaid inside unwind is NEVER subtracted twice in ClaimGraph!
    let mut graph = ClaimGraph::new(usdc);
    let root = CustodyRootKey {
        chain: Chain::EthereumMainnet,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        receipt_asset: usdc,
        token_id: None,
    };
    graph
        .upsert_claim(OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(50_000u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(50_000u64),
            realizable_value_base: U256::from(50_000u64),
        })
        .expect("claim");
    graph.add_liability(LiabilityClaim {
        chain: Chain::EthereumMainnet,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        risk_account: B256::ZERO,
        debt: Debt {
            asset: usdc,
            raw: U256::from(20_000u64),
        },
        collateral_base: U256::from(70_000u64),
        debt_base: U256::from(20_000u64),
        health: Health::Ratio(Ratio::new(U256::from(35_000u64), U256::from(10_000u64)).expect("r")),
        debt_repayment_mode: DebtRepaymentMode::RepaidInsideUnwind,
    });
    let nav = graph.compute_deduplicated_nav().expect("nav");
    assert_eq!(nav.deducted_liabilities_base, U256::ZERO);
    assert_eq!(nav.net_realizable_base, U256::from(50_000u64));
}

fn seed_two_sample_lots(
    base_usdc: AssetId,
    wsteth: AssetId,
    pos: &PositionId,
    method: CostBasisMethod,
) -> LotLedger {
    let mut ledger = LotLedger::new(base_usdc, method);
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot-1".to_owned(),
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_000_000,
            quantity: U256::from(100u64),
            cost_base: U256::from(1_000u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("acq 1");
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot-2".to_owned(),
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_086_400,
            quantity: U256::from(100u64),
            cost_base: U256::from(2_000u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("acq 2");
    ledger
}

#[test]
fn lot_ledger_fifo_weighted_avg_specific_id_and_pnl_conservation() {
    let base_usdc = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
    let wsteth = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let pos = PositionId::new("vault_alpha").expect("id");

    // 1. FIFO: buy 100 @ 1000 (10/unit), buy 100 @ 2000 (20/unit), sell 150 @ 3000 proceeds.
    let mut fifo = seed_two_sample_lots(base_usdc, wsteth, &pos, CostBasisMethod::Fifo);
    let disp = fifo
        .record_disposal(&DisposalRequest {
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_172_800,
            quantity: U256::from(150u64),
            proceeds_base: U256::from(3_000u64),
            specific_lot_id: None,
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        })
        .expect("fifo disposal");
    assert_eq!(disp.relieved_cost_base, U256::from(2_000u64));
    assert_eq!(
        disp.realized_pnl_base,
        SignedU256::positive(U256::from(1_000u64))
    );
    assert_eq!(
        fifo.total_remaining_cost_basis().expect("cost"),
        U256::from(1_000u64)
    );
    assert!(
        fifo.verify_pnl_conservation(U256::ZERO, U256::from(1_250u64))
            .expect("conservation"),
        "FIFO PnL conservation identity must hold exactly"
    );

    // 2. WeightedAverage: avg cost = 3000 / 200 = 15/unit -> 150 units = 2250 cost.
    let mut wavg = seed_two_sample_lots(base_usdc, wsteth, &pos, CostBasisMethod::WeightedAverage);
    let wdisp = wavg
        .record_disposal(&DisposalRequest {
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_172_800,
            quantity: U256::from(150u64),
            proceeds_base: U256::from(3_000u64),
            specific_lot_id: None,
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        })
        .expect("wavg disposal");
    assert_eq!(wdisp.relieved_cost_base, U256::from(2_250u64));
    assert_eq!(
        wdisp.realized_pnl_base,
        SignedU256::positive(U256::from(750u64))
    );
    assert!(
        wavg.verify_pnl_conservation(U256::ZERO, U256::from(1_250u64))
            .expect("wavg conservation")
    );

    // 3. SpecificId: explicitly relieve lot-2 (cost 2000 for 100 units)
    let mut spec = seed_two_sample_lots(base_usdc, wsteth, &pos, CostBasisMethod::SpecificId);
    let sdisp = spec
        .record_disposal(&DisposalRequest {
            position_id: pos,
            asset: wsteth,
            timestamp_unix_secs: 1_700_172_800,
            quantity: U256::from(100u64),
            proceeds_base: U256::from(2_200u64),
            specific_lot_id: Some("lot-2".to_owned()),
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        })
        .expect("spec disposal");
    assert_eq!(sdisp.relieved_cost_base, U256::from(2_000u64));
    assert_eq!(
        sdisp.realized_pnl_base,
        SignedU256::positive(U256::from(200u64))
    );
    assert_eq!(
        spec.total_remaining_cost_basis().expect("cost"),
        U256::from(1_000u64)
    );
}

#[test]
fn lot_ledger_rejects_duplicate_lot_id_for_same_position_and_asset() {
    let base_usdc = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
    let wsteth = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let pos = PositionId::new("vault_dup_lot").expect("id");

    let mut ledger = seed_two_sample_lots(base_usdc, wsteth, &pos, CostBasisMethod::Fifo);
    let dup = ledger.record_acquisition(AcquisitionRequest {
        lot_id: "lot-1".to_owned(),
        position_id: pos.clone(),
        asset: wsteth,
        timestamp_unix_secs: 1_700_200_000,
        quantity: U256::from(50u64),
        cost_base: U256::from(500u64),
        cash_flow_kind: CashFlowKind::ExternalDeposit,
    });
    assert_eq!(
        dup,
        Err(AccountingError::DuplicateLotId {
            position_id: pos,
            asset: wsteth,
            lot_id: "lot-1".to_owned(),
        }),
        "duplicate lot_id for the same (position_id, asset) must be rejected with a typed error"
    );
}

#[test]
fn mwr_zero_duration_window_returns_none_instead_of_negative_9999_bps() {
    let t0 = 1_767_225_600u64;
    let same_ts_flows = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -10_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: 10_000,
        },
    ];
    assert_eq!(
        compute_mwr_bps(&same_ts_flows, MwrHorizon::CumulativeWindow),
        None,
        "zero-duration cumulative window must return None, never -9999 bps"
    );
    assert_eq!(
        compute_mwr_bps(&same_ts_flows, MwrHorizon::Annualized365Days),
        None,
        "zero-duration annualized window must return None, never -9999 bps"
    );
}

fn build_fc09_duplicate_branch_trees(
    base_weth: AssetId,
    policy: DualValuationPolicy,
) -> (PositionLayerSpec, PositionLayerSpec) {
    let outer_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: AssetId::erc20(Chain::Base, PENDLE_LP_TOKEN),
        token_id: None,
    };
    let pledged_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::BeefyClm,
        receipt_asset: AssetId::erc20(Chain::Base, BEEFY_CLM_VAULT),
        token_id: None,
    };

    let collateral_view = PositionLayerSpec {
        position_id: PositionId::new("collateral_view.beefy").expect("id"),
        label: "Collateral View of Beefy CLM".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::BeefyClm,
        layer_depth: 0,
        layer_kind: "collateral_view".to_owned(),
        claim: OwnershipClaim {
            root: pledged_root,
            standard: ReceiptStandard::Erc4626Share,
            observed_quantity: U256::from(10_000u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(10_000u64),
            realizable_value_base: U256::from(9_950u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(9_500u64)),
            native_yield: SignedU256::positive(U256::from(300u64)),
            incentive_emissions: SignedU256::positive(U256::from(100u64)),
            protocol_fees_paid: SignedU256::positive(U256::from(20u64)),
            realized_pnl: SignedU256::positive(U256::from(50u64)),
            unrealized_pnl: SignedU256::positive(U256::from(500u64)),
            ..LayerAttribution::default()
        },
        dual_valuation: make_simple_dv(base_weth, 10_000, 9_950, policy),
        health: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };

    let outer_held = PositionLayerSpec {
        position_id: PositionId::new("yield_tree.pendle").expect("id"),
        label: "Held Pendle LP".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::PendleV4,
        layer_depth: 1,
        layer_kind: "yield_tokenization".to_owned(),
        claim: OwnershipClaim {
            root: outer_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(10_000u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(10_000u64),
            realizable_value_base: U256::from(9_950u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(9_500u64)),
            native_yield: SignedU256::positive(U256::from(150u64)),
            unrealized_pnl: SignedU256::positive(U256::from(500u64)),
            ..LayerAttribution::default()
        },
        dual_valuation: make_simple_dv(base_weth, 10_000, 9_950, policy),
        health: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };
    let yield_tree = PositionLayerSpec {
        position_id: PositionId::new("yield_tree.beefy").expect("id"),
        claim: OwnershipClaim {
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(outer_root),
            ..collateral_view.claim
        },
        children: vec![outer_held],
        ..collateral_view.clone()
    };
    (collateral_view, yield_tree)
}

#[test]
fn fc09_portfolio_snapshot_is_order_independent_and_deduplicates_duplicate_branch_yield() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let policy = DualValuationPolicy::standard(Bps::new(200).expect("bps"), 5);
    let (collateral_view, yield_tree) = build_fc09_duplicate_branch_trees(base_weth, policy);

    let make_input = |trees: Vec<PositionLayerSpec>| PortfolioBuildInput {
        owner: OWNER,
        denom: DenomDisplaySpec {
            base_currency: base_weth,
            decimals: 18,
            symbol: "WETH".to_owned(),
        },
        block_refs: vec![sample_block(Chain::Base, 47_000_000, 1_782_414_000)],
        observed_unix_ms: 1_782_414_000_000,
        position_trees: trees,
        liabilities: Vec::new(),
        portfolio_joint_unwind_base: None,
        policy,
    };

    let (snap_ab, _) = build_portfolio_snapshot(&make_input(vec![
        collateral_view.clone(),
        yield_tree.clone(),
    ]))
    .expect("order [A, B] builds");
    let (snap_ba, _) = build_portfolio_snapshot(&make_input(vec![yield_tree, collateral_view]))
        .expect("order [B, A] builds");

    assert_eq!(
        snap_ab.total_dual_valuation.onchain_mark_base.as_deref(),
        Some("10000"),
        "FC-09: collateral-first ordering MUST NOT double-count pledged receipt"
    );
    assert_eq!(snap_ab.total_dual_valuation, snap_ba.total_dual_valuation);
    assert_eq!(snap_ab.total_principal_base, snap_ba.total_principal_base);
    assert_eq!(snap_ab.total_principal_base.raw_signed, "9500");
    // Yield = 300 (pledged_root counted ONCE) + 150 (outer_root counted ONCE) = 450 (NOT 750!).
    assert_eq!(snap_ab.total_accrued_yield_base.raw_signed, "450");
    assert_eq!(
        snap_ab.total_accrued_yield_base,
        snap_ba.total_accrued_yield_base
    );
    assert_eq!(snap_ab.total_incentives_base.raw_signed, "100");
    assert_eq!(snap_ab.total_fees_base.raw_signed, "20");
    assert_eq!(snap_ab.total_realized_pnl_base.raw_signed, "50");
    assert_eq!(snap_ab.total_unrealized_pnl_base.raw_signed, "500");
    assert!(
        snap_ab
            .positions
            .first()
            .expect("collateral node")
            .is_look_through_only,
        "collateral view node referencing pledged root MUST have is_look_through_only == true"
    );
}

fn build_acct003_checkpoints(t0: u64, day: u64) -> Vec<HistoricalCheckpointInput> {
    vec![
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 40_000_000, t0),
            onchain_mark_base: Some(U256::from(10_000u64)),
            swap_realizable_base: Some(U256::from(9_980u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(10_000u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: vec![HistoricalPositionCheckpoint {
                position_id: PositionId::new("weth_stack").expect("id"),
                protocol: "pendle_v4".to_owned(),
                layer_depth: 3,
                onchain_mark_base: Some(U256::from(10_000u64)),
                swap_realizable_base: Some(U256::from(9_980u64)),
                external_cashflow_base: SignedU256::ZERO,
                principal_base: SignedU256::positive(U256::from(10_000u64)),
                native_yield_base: SignedU256::ZERO,
                swap_fees_base: SignedU256::ZERO,
                incentives_base: SignedU256::ZERO,
                protocol_fees_base: SignedU256::ZERO,
                gas_fees_base: SignedU256::ZERO,
                realized_pnl_base: SignedU256::ZERO,
                unrealized_pnl_base: SignedU256::ZERO,
                completeness: ValuationCompleteness::Complete,
            }],
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 41_296_000, t0 + 30 * day),
            onchain_mark_base: Some(U256::from(10_250u64)),
            swap_realizable_base: Some(U256::from(10_220u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(10_000u64)),
            native_yield_base: SignedU256::positive(U256::from(250u64)),
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::positive(U256::from(250u64)),
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 41_944_000, t0 + 45 * day),
            onchain_mark_base: Some(U256::from(6_250u64)),
            swap_realizable_base: Some(U256::from(6_230u64)),
            external_cashflow_base: SignedU256::negative(U256::from(4_000u64)),
            principal_base: SignedU256::positive(U256::from(6_000u64)),
            native_yield_base: SignedU256::positive(U256::from(250u64)),
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::positive(U256::from(250u64)),
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 43_888_000, t0 + 90 * day),
            onchain_mark_base: Some(U256::from(6_330u64)),
            swap_realizable_base: Some(U256::from(6_310u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(6_000u64)),
            native_yield_base: SignedU256::positive(U256::from(250u64)),
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::positive(U256::from(100u64)),
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::positive(U256::from(20u64)),
            realized_pnl_base: SignedU256::positive(U256::from(80u64)),
            unrealized_pnl_base: SignedU256::positive(U256::from(250u64)),
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
    ]
}

// Exercise both formatters that the terminal path skips. A failure building
// the full bundle must be compared with the summary just like an arithmetic error.
#[expect(
    clippy::panic_in_result_fn,
    reason = "the Result is the actual export outcome under test, a mismatch must fail the test"
)]
fn compare_historical_outputs(
    checkpoints: &[HistoricalCheckpointInput],
) -> Result<hpm_domain::HistoricalAnalyticsExport, AccountingError> {
    let full = build_historical_analytics_export(
        OWNER,
        AssetId::native(Chain::Base),
        CostBasisMethod::Fifo,
        checkpoints,
    )
    .and_then(|export| {
        let csv = export_historical_csv(&export);
        assert_eq!(
            csv.lines().count(),
            export.series.len() + 1,
            "expected a header and one CSV line per fixture row"
        );
        let json = export_historical_json(&export)?;
        assert_eq!(
            json,
            serde_json::to_string_pretty(&export).expect("canonical JSON"),
            "formatted JSON differs from the complete export"
        );
        Ok(export)
    });
    let summary = hpm_accounting::build_historical_performance_summary(checkpoints);
    assert_eq!(
        summary.as_ref(),
        full.as_ref().map(|export| &export.summary),
        "terminal and formatted results differ for {checkpoints:?}"
    );
    full
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn historical_summary_matches_mixed_layers(
        samples in vec_of((1_000u64..2_000, -100i128..100, any::<bool>(), 0u8..5, 0u8..5), 3..9),
    ) {
        let price = |tag| match tag {
            0 => None,
            1 => Some(U256::ZERO),
            2 => Some(U256::ONE),
            3 => Some(U256::from(u128::MAX)),
            _ => Some(U256::MAX),
        };
        let mut layer = build_acct003_checkpoints(0, 86_400)
            .into_iter().flat_map(|cp| cp.position_layers).next().expect("fixture layer");
        let mut checkpoints = Vec::new();
        for (day, (nav, flow, use_swap, mark, unwind)) in (1u64..).zip(samples) {
            let mut cp = make_mwr_cp(day * 86_400, day, None, SignedU256::from_i128(flow));
            if use_swap {
                cp.swap_realizable_base = Some(U256::from(nav));
            } else {
                cp.onchain_mark_base = Some(U256::from(nav));
            }
            layer.onchain_mark_base = price(mark);
            layer.swap_realizable_base = price(unwind);
            cp.position_layers.push(layer.clone());
            checkpoints.push(cp);
        }
        let full = compare_historical_outputs(&checkpoints).expect("bounded portfolio returns");
        assert!(full.summary.cumulative_twr_bps.is_some(), "complete portfolio marks");

        // The same layered window must also fail identically on an overflowing withdrawal.
        let last = checkpoints.last_mut().expect("at least three checkpoints");
        last.external_cashflow_base = SignedU256::negative(U256::MAX);
        let error = compare_historical_outputs(&checkpoints).expect_err("withdrawal plus NAV exceeds U256");
        assert_eq!(error, AccountingError::Math(KernelMathError::Overflow));
    }
}

#[test]
fn historical_summary_matches_export_including_intermediate_errors() {
    let checkpoints = build_acct003_checkpoints(1_767_225_600, 86_400);
    assert!(
        compare_historical_outputs(&checkpoints).is_ok(),
        "priced layers and withdrawals"
    );
    assert_eq!(
        compare_historical_outputs(&[]),
        Err(AccountingError::EmptySeries)
    );

    let cp = |ts, nav| make_mwr_cp(ts, ts, nav, SignedU256::ZERO);
    let start = cp(1, Some(U256::ONE));
    let spike = cp(2, Some(U256::from(u64::MAX)));
    let recovered = cp(3, Some(U256::ONE));
    // The final return would fit, but the prefix return at t=2 does not fit i64.
    assert_eq!(
        compare_historical_outputs(&[start.clone(), spike.clone(), recovered]),
        Err(AccountingError::Math(KernelMathError::Overflow))
    );
    assert_eq!(
        compare_historical_outputs(&[start.clone(), spike, start.clone()]),
        Err(AccountingError::NonMonotonicTimestamp {
            previous: 2,
            current: 1
        })
    );
    let unpriced = make_mwr_cp(2, 2, None, SignedU256::positive(U256::ONE));
    let summary = compare_historical_outputs(&[start, unpriced])
        .expect("missing closing mark is allowed")
        .summary;
    assert_eq!(summary.total_pnl_base_raw, None);
    assert_eq!(summary.cumulative_twr_bps, None);
    assert_eq!(summary.cumulative_mwr_bps, None);

    // An unpriced deposit breaks TWR, but net cashflows must still be checked.
    let mut sparse = vec![
        cp(1, Some(U256::ONE)),
        make_mwr_cp(2, 2, None, SignedU256::positive(U256::MAX)),
        make_mwr_cp(3, 3, None, SignedU256::positive(U256::ONE)),
    ];
    assert_eq!(
        compare_historical_outputs(&sparse),
        Err(AccountingError::Math(KernelMathError::Overflow))
    );
    sparse.push(cp(2, None));
    assert_eq!(
        compare_historical_outputs(&sparse),
        Err(AccountingError::NonMonotonicTimestamp {
            previous: 3,
            current: 2
        })
    );
}

#[test]
fn historical_summary_and_export_keep_the_last_of_tied_checkpoints() {
    let opening = make_mwr_cp(0, 1, Some(U256::from(100)), SignedU256::ZERO);
    let mut earlier = make_mwr_cp(86_400, 2, Some(U256::from(90)), SignedU256::ZERO);
    let mut closing = make_mwr_cp(86_400, 3, Some(U256::from(120)), SignedU256::ZERO);
    let mut layer = build_acct003_checkpoints(0, 86_400)
        .into_iter()
        .flat_map(|cp| cp.position_layers)
        .next()
        .expect("fixture layer");
    layer.protocol = String::from("Vault, \"β\"");
    earlier.position_layers.push(layer.clone());
    closing.position_layers.push(layer);

    // Sorting moves both portfolio rows ahead of the tied positions. Only
    // the last portfolio row in input order receives the window MWR.
    let full = compare_historical_outputs(&[opening, earlier, closing]).expect("tied rows");
    let mwr = full.summary.cumulative_mwr_bps.expect("priced endpoints");
    assert_eq!(full.summary.cumulative_twr_bps, Some(2_000));
    let order: Vec<_> = full
        .series
        .iter()
        .map(|r| {
            (
                r.block_number,
                r.position_id.is_some(),
                r.cumulative_mwr_bps,
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            (1, false, None),
            (2, false, None),
            (3, false, Some(mwr)),
            (2, true, None),
            (3, true, None),
        ]
    );
    assert_eq!(
        export_historical_csv(&full)
            .matches("\"Vault, \"\"β\"\"\"")
            .count(),
        2
    );
}

#[test]
fn historical_summary_checks_zero_and_extreme_marks_across_a_gap() {
    let cp = |ts, nav| make_mwr_cp(ts, ts, nav, SignedU256::ZERO);
    let mut gap = cp(2, None);
    gap.completeness = ValuationCompleteness::Unavailable;

    for (start, end, twr, drawdown, [opening_gap, closing_gap]) in [
        (U256::ZERO, U256::MAX, None, 0, [0, 10_000]),
        (U256::MAX, U256::ZERO, Some(-10_000), 10_000, [10_000, 0]),
        (U256::MAX, U256::MAX, Some(0), 0, [0, 0]),
    ] {
        let mut first = cp(1, Some(start));
        let mut last = cp(3, Some(end));
        first.swap_realizable_base = Some(end);
        last.swap_realizable_base = Some(start);
        let full = compare_historical_outputs(&[first, gap.clone(), last])
            .expect("zero and extreme marks are valid");
        assert_eq!(full.summary.cumulative_twr_bps, twr);
        assert_eq!(full.summary.max_drawdown_bps, drawdown);
        assert_eq!(
            full.series
                .iter()
                .map(|row| row.inefficiency_gap_bps)
                .collect::<Vec<_>>(),
            [Some(opening_gap), None, Some(closing_gap)]
        );
    }

    // The gap cannot hide the overflow at the next priced point, even if
    // the final NAV would imply a flat return.
    let spike = [
        cp(1, Some(U256::ONE)),
        gap,
        cp(3, Some(U256::MAX)),
        cp(4, Some(U256::ONE)),
    ];
    assert_eq!(
        compare_historical_outputs(&spike),
        Err(AccountingError::Math(KernelMathError::Overflow))
    );
}

#[test]
fn historical_summary_tracks_each_sparse_prefix() {
    // Without a flow a missing price leaves the last linked return intact.
    // With a flow it invalidates that return even after prices recover.
    let mut window = Vec::new();
    for (time, mark, swap, deposit, twr, pnl) in [
        (1, Some(100u64), Some(90u64), 0u64, None, Some("0")),
        (2, None, Some(80), 0, Some(-2000), Some("-20")),
        (2, None, None, 0, Some(-2000), None),
        (3, Some(100), None, 0, Some(0), Some("0")),
        (4, None, None, 25, None, None),
        (5, Some(125), None, 0, None, Some("0")),
    ] {
        let mut cp = make_mwr_cp(
            time,
            time,
            mark.map(U256::from),
            SignedU256::positive(U256::from(deposit)),
        );
        cp.swap_realizable_base = swap.map(U256::from);
        if mark.is_none() {
            cp.completeness = if swap.is_some() {
                ValuationCompleteness::Partial
            } else {
                ValuationCompleteness::Unavailable
            };
        }
        window.push(cp);
        let full = compare_historical_outputs(&window).expect("sparse export");
        assert_eq!((full.from_unix_secs, full.to_unix_secs), (1, time));
        let summary = full.summary;
        assert_eq!(summary.cumulative_twr_bps, twr);
        assert_eq!(summary.total_pnl_base_raw.as_deref(), pnl);
        assert_eq!(summary.max_drawdown_bps, if time == 1 { 0 } else { 2000 });
        let terminal = full.series.last().expect("terminal portfolio row");
        assert_eq!(terminal.cumulative_twr_bps, twr);
        assert_eq!(terminal.cumulative_mwr_bps, summary.cumulative_mwr_bps);
    }
}

#[test]
fn acct003_historical_twr_mwr_pnl_and_rfc4180_csv_json_export() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let t0 = 1_767_225_600u64; // 2026-01-01T00:00:00Z
    let day = 86_400u64;
    let checkpoints = build_acct003_checkpoints(t0, day);

    let export =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &checkpoints)
            .expect("historical export succeeds");

    assert_eq!(export.summary.net_external_cashflow_base_raw, "-4000");
    assert_eq!(export.summary.total_pnl_base_raw.as_deref(), Some("330"));
    assert_eq!(
        export.summary.max_drawdown_bps, 0,
        "external withdrawal MUST NOT create a fake drawdown"
    );
    // Exact TWR: (10250 / 10000) * (6250 / 6250) * (6330 / 6250) = 1.025 * 1.0128 = 1.03812 => +381 bps!
    assert_eq!(export.summary.cumulative_twr_bps, Some(381));
    let mwr = export.summary.cumulative_mwr_bps.expect("mwr solved");
    assert!(
        (400..=425).contains(&mwr),
        "expected cumulative MWR in [400, 425] bps, got {mwr}"
    );

    // Verify closed-form annualized XIRR: -1000 at t=0, +1100 at t=365d => exactly +1000 bps (10.00%)!
    let xirr = compute_mwr_bps(
        &[
            TimedCashFlow {
                timestamp_unix_secs: t0,
                amount_base: -1_000_000,
            },
            TimedCashFlow {
                timestamp_unix_secs: t0 + 365 * day,
                amount_base: 1_100_000,
            },
        ],
        MwrHorizon::Annualized365Days,
    )
    .expect("exact 10% XIRR");
    assert!(
        (999..=1_001).contains(&xirr),
        "expected 1000 bps (+/- 1 bps), got {xirr}"
    );

    // Verify RFC 4180 CSV export format, UTC ISO-8601 date, header, and canonical JSON round-trip!
    assert_eq!(format_unix_secs_utc(t0), "2026-01-01T00:00:00Z");
    let csv = export_historical_csv(&export);
    let mut lines = csv.split("\r\n");
    assert_eq!(lines.next(), Some(HISTORICAL_CSV_HEADER));
    let first_data_row = lines.next().expect("first row");
    assert!(
        first_data_row.starts_with("2026-01-01T00:00:00Z,8453,40000000,"),
        "unexpected first CSV row: {first_data_row}"
    );
    assert_eq!(
        first_data_row.split(',').count(),
        HISTORICAL_CSV_HEADER.split(',').count(),
        "every CSV row must match exact column count"
    );

    let json = export_historical_json(&export).expect("json export");
    let parsed: hpm_domain::HistoricalAnalyticsExport =
        serde_json::from_str(&json).expect("json roundtrip");
    assert_eq!(parsed, export);
}

#[test]
fn fc09_capacity_cap_bounds_published_portfolio_dual_valuation_and_rejects_conflicts() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let policy = DualValuationPolicy::standard(Bps::new(200).expect("bps"), 5);
    let root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: AssetId::erc20(Chain::Base, PENDLE_LP_TOKEN),
        token_id: None,
    };

    // Uncapped DualValuation says realizable = 100, while OwnershipClaim caps exit capacity to 40!
    // Published PortfolioSnapshot AND PositionNode MUST both publish 40 (matching ClaimGraph!).
    let node = PositionLayerSpec {
        position_id: PositionId::new("capped_pendle").expect("id"),
        label: "Capacity-Capped LP".to_owned(),
        chain: Chain::Base,
        protocol: ProtocolId::PendleV4,
        layer_depth: 0,
        layer_kind: "yield_tokenization".to_owned(),
        claim: OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(100u64),
            exit_capacity_quantity: Some(U256::from(40u64)),
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(100u64),
            realizable_value_base: U256::from(100u64),
        },
        attribution: LayerAttribution::default(),
        dual_valuation: make_simple_dv(base_weth, 100, 100, policy),
        health: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };
    let input = PortfolioBuildInput {
        owner: OWNER,
        denom: DenomDisplaySpec {
            base_currency: base_weth,
            decimals: 18,
            symbol: "WETH".to_owned(),
        },
        block_refs: vec![sample_block(Chain::Base, 47_000_000, 1_782_414_000)],
        observed_unix_ms: 1_782_414_000_000,
        position_trees: vec![node],
        liabilities: Vec::new(),
        portfolio_joint_unwind_base: None,
        policy,
    };
    let (snapshot, graph) = build_portfolio_snapshot(&input).expect("snapshot builds");
    let nav = graph.compute_deduplicated_nav().expect("nav");
    assert_eq!(nav.net_realizable_base, U256::from(40u64));
    assert_eq!(
        snapshot
            .total_dual_valuation
            .swap_realizable_base
            .as_deref(),
        Some("40"),
        "FC-09: published portfolio realizable NAV MUST match capacity-bounded ClaimGraph NAV"
    );
    assert_eq!(
        snapshot.total_dual_valuation.joint_realizable_base, None,
        "FC-09 (M17): portfolio joint_realizable_base MUST stay None without explicit portfolio-wide joint unwind quote"
    );
    assert_eq!(
        snapshot.total_dual_valuation.inefficiency_gap_bps,
        Some(6_000)
    );
    assert_eq!(
        snapshot.total_dual_valuation.status,
        InefficiencyStatus::CriticalAnomalyOrTrap
    );
    let published_node = snapshot.positions.first().expect("node");
    assert_eq!(
        published_node
            .dual_valuation
            .swap_realizable_base
            .as_deref(),
        Some("40"),
        "FC-09: published node DualValuation MUST reflect exit-capacity cap"
    );
}

#[test]
fn fc09_claim_graph_rejects_conflicting_duplicate_valuations_dangling_pledges_and_cycles() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: AssetId::erc20(Chain::Base, PENDLE_LP_TOKEN),
        token_id: None,
    };

    // Equal-quantity duplicate claims with conflicting mark/realizable/standard MUST fail!
    let mut conflict_graph = ClaimGraph::new(base_weth);
    conflict_graph
        .upsert_claim(OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(100u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(100u64),
            realizable_value_base: U256::from(99u64),
        })
        .expect("first");
    let conflict_err = conflict_graph.upsert_claim(OwnershipClaim {
        root,
        standard: ReceiptStandard::Erc20Fungible,
        observed_quantity: U256::from(100u64),
        exit_capacity_quantity: None,
        custody_mode: CustodyNodeMode::Held,
        pledged_into: None,
        mark_value_base: U256::from(120u64),
        realizable_value_base: U256::from(99u64),
    });
    assert!(
        matches!(
            conflict_err,
            Err(AccountingError::DuplicateCustodyRoot { .. })
        ),
        "conflicting duplicate claim valuation must be rejected"
    );

    // Dangling `pledged_into` pointing to an unregistered outer custody root MUST be rejected!
    let unregistered_outer = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::BeefyClm,
        receipt_asset: AssetId::erc20(Chain::Base, BEEFY_CLM_VAULT),
        token_id: None,
    };
    let mut dangling_graph = ClaimGraph::new(base_weth);
    dangling_graph
        .upsert_claim(OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(100u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(unregistered_outer),
            mark_value_base: U256::from(100u64),
            realizable_value_base: U256::from(100u64),
        })
        .expect("insert");
    assert!(
        matches!(
            dangling_graph.verify_acyclic_pledges(),
            Err(AccountingError::InvalidInput(_))
        ),
        "dangling pledged_into target must be rejected"
    );

    // 2-node cycle A -> B -> A MUST be rejected by indexed 3-color DFS!
    let mut cycle_graph = ClaimGraph::new(base_weth);
    cycle_graph
        .upsert_claim(OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(100u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(unregistered_outer),
            mark_value_base: U256::from(100u64),
            realizable_value_base: U256::from(100u64),
        })
        .expect("a");
    cycle_graph
        .upsert_claim(OwnershipClaim {
            root: unregistered_outer,
            standard: ReceiptStandard::Erc4626Share,
            observed_quantity: U256::from(100u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(root),
            mark_value_base: U256::from(100u64),
            realizable_value_base: U256::from(100u64),
        })
        .expect("b");
    assert!(
        matches!(
            cycle_graph.verify_acyclic_pledges(),
            Err(AccountingError::CycleDetected { .. })
        ),
        "pledge cycle must be detected"
    );
}

#[test]
fn dual_valuation_aggregate_never_sums_per_position_joint_and_requires_explicit_portfolio_joint() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let policy = DualValuationPolicy::standard(Bps::new(200).expect("bps"), 5);
    let pos_a = compute_dual_valuation(
        base_weth,
        Known::Known(U256::from(1_000u64)),
        &UnwindValuationInput::Executable {
            net_realizable_base: U256::from(990u64),
            joint_realizable_base: Some(U256::from(980u64)),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(10u64),
            protocol_exit_fees_base: U256::ZERO,
            gas_cost_base: U256::ZERO,
        },
        policy,
    )
    .expect("pos_a");
    let pos_b = compute_dual_valuation(
        base_weth,
        Known::Known(U256::from(2_000u64)),
        &UnwindValuationInput::Executable {
            net_realizable_base: U256::from(1_990u64),
            joint_realizable_base: Some(U256::from(1_970u64)),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(10u64),
            protocol_exit_fees_base: U256::ZERO,
            gas_cost_base: U256::ZERO,
        },
        policy,
    )
    .expect("pos_b");

    // Even when EVERY held position has a per-position joint quote, `aggregate_held_dual_valuations`
    // MUST NOT sum them into portfolio `joint_realizable_base` (shared venue liquidity trap - M17)!
    let summed = aggregate_held_dual_valuations(
        base_weth,
        &[
            (&pos_a, CustodyNodeMode::Held),
            (&pos_b, CustodyNodeMode::Held),
        ],
        U256::ZERO,
        policy,
    )
    .expect("summed aggregate");
    assert_eq!(summed.swap_realizable_base.as_deref(), Some("2980"));
    assert_eq!(
        summed.joint_realizable_base, None,
        "FC-09 (M17): summing per-position joint quotes MUST NOT populate portfolio joint_realizable_base"
    );

    // Explicit portfolio-wide joint unwind quote (accounting for shared pool depth = 2_850, minus
    // 50 liabilities = 2_800) IS published cleanly.
    let explicit_joint = hpm_accounting::aggregate_held_dual_valuations_with_portfolio_joint(
        base_weth,
        &[
            (&pos_a, CustodyNodeMode::Held),
            (&pos_b, CustodyNodeMode::Held),
        ],
        U256::from(50u64),
        Some(U256::from(2_850u64)),
        policy,
    )
    .expect("explicit portfolio joint aggregate");
    assert_eq!(explicit_joint.swap_realizable_base.as_deref(), Some("2930"));
    assert_eq!(
        explicit_joint.joint_realizable_base.as_deref(),
        Some("2800")
    );
}

#[test]
fn twr_marks_incomplete_across_unpriced_external_cashflow() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let t0 = 1_767_225_600u64;
    let day = 86_400u64;

    // 1. TWR across unpriced deposit: 100 -> (None, +100 deposit) -> 200 MUST be None, NEVER +100%!
    let cp_unpriced_flow = vec![
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 1, t0),
            onchain_mark_base: Some(U256::from(100u64)),
            swap_realizable_base: Some(U256::from(100u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(100u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 2, t0 + 10 * day),
            onchain_mark_base: None,
            swap_realizable_base: None,
            external_cashflow_base: SignedU256::positive(U256::from(100u64)),
            principal_base: SignedU256::positive(U256::from(200u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Unavailable,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 3, t0 + 20 * day),
            onchain_mark_base: Some(U256::from(200u64)),
            swap_realizable_base: Some(U256::from(200u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(200u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
    ];
    let export = build_historical_analytics_export(
        OWNER,
        base_weth,
        CostBasisMethod::Fifo,
        &cp_unpriced_flow,
    )
    .expect("export succeeds");
    assert_eq!(
        export.summary.cumulative_twr_bps, None,
        "TWR MUST be None across an unpriced cashflow boundary, NEVER bridging as +100% return"
    );
    assert!(
        export.series.iter().all(|r| r.cumulative_twr_bps.is_none()),
        "no checkpoint after unpriced cashflow may emit a bridged TWR"
    );
    // MWR for 100 + 100 deposit -> 200 ending NAV is exactly 0 bps!
    assert_eq!(export.summary.cumulative_mwr_bps, Some(0));

    let prefix = compute_prefix_mwr_series(&cp_unpriced_flow, MwrHorizon::CumulativeWindow);
    assert_eq!(prefix.len(), 3);
    assert_eq!(prefix.first(), Some(&MwrOutcome::InsufficientData));
    assert_eq!(prefix.get(1), Some(&MwrOutcome::InsufficientData));
    assert_eq!(prefix.get(2), Some(&MwrOutcome::Solved(0)));
}

#[test]
fn mwr_handles_wide_u256_flows_and_distinguishes_multiple_roots_no_root_and_insufficient() {
    let t0 = 1_767_225_600u64;
    let year = 365 * 86_400u64;

    // 1. Multi-root series [-100, +230, -132] at t=0, 1yr, 2yr has roots at +1000 bps AND +2000 bps!
    let multi_root_flows = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -100,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 230,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 2 * year,
            amount_base: -132,
        },
    ];
    let outcome = compute_mwr_outcome(&multi_root_flows, MwrHorizon::Annualized365Days);
    let MwrOutcome::AmbiguousMultipleRoots { roots_bps } = outcome else {
        assert!(
            matches!(outcome, MwrOutcome::AmbiguousMultipleRoots { .. }),
            "expected AmbiguousMultipleRoots for [-100, +230, -132], got {outcome:?}"
        );
        return;
    };
    assert_eq!(roots_bps.len(), 2, "expected 2 roots, got {roots_bps:?}");
    let r0 = *roots_bps.first().expect("root 0");
    let r1 = *roots_bps.get(1).expect("root 1");
    assert!(
        (998..=1_002).contains(&r0),
        "first root ~1000 bps, got {r0}"
    );
    assert!(
        (1_998..=2_002).contains(&r1),
        "second root ~2000 bps, got {r1}"
    );
    assert_eq!(
        compute_mwr_bps(&multi_root_flows, MwrHorizon::Annualized365Days),
        None
    );

    // 2. Wide U256 cashflows (> i128::MAX) MUST NOT be silently dropped!
    let huge = U256::from(1u64) << 150usize;
    let huge_plus_10pct = huge + (huge / U256::from(10u64));
    let wide_outcome = compute_mwr_outcome_wide(
        &[
            WideTimedCashFlow {
                timestamp_unix_secs: t0,
                amount_base: SignedU256::negative(huge),
            },
            WideTimedCashFlow {
                timestamp_unix_secs: t0 + year,
                amount_base: SignedU256::positive(huge_plus_10pct),
            },
        ],
        MwrHorizon::Annualized365Days,
    );
    let MwrOutcome::Solved(bps) = wide_outcome else {
        assert!(
            matches!(wide_outcome, MwrOutcome::Solved(_)),
            "expected Solved(~1000 bps) for 2^150 wide flows, got {wide_outcome:?}"
        );
        return;
    };
    assert!(
        (999..=1_001).contains(&bps),
        "expected ~1000 bps, got {bps}"
    );

    // 3. Out-of-range vs insufficient data distinction.
    assert_eq!(
        compute_mwr_outcome(
            &[
                TimedCashFlow {
                    timestamp_unix_secs: t0,
                    amount_base: -1,
                },
                TimedCashFlow {
                    timestamp_unix_secs: t0 + year,
                    amount_base: 1_000_000,
                },
            ],
            MwrHorizon::Annualized365Days,
        ),
        MwrOutcome::NoRootInRange
    );
    assert_eq!(
        compute_mwr_outcome(
            &[
                TimedCashFlow {
                    timestamp_unix_secs: t0,
                    amount_base: 100,
                },
                TimedCashFlow {
                    timestamp_unix_secs: t0 + year,
                    amount_base: 200,
                },
            ],
            MwrHorizon::Annualized365Days,
        ),
        MwrOutcome::InsufficientData
    );
}

#[test]
fn mwr_descartes_rolle_isolates_close_multi_roots_and_rejects_underflowing_shift() {
    let t0 = 1_767_225_600u64;
    let year = 365 * 86_400u64;

    // 1. Exact roots at 30 bps and 70 bps: (1+r - 1.003)(1+r - 1.007) = 0
    //    -> [-1_000_000, +2_010_000, -1_010_021] at t=0, 1yr, 2yr.
    let close_30_70 = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -1_000_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 2_010_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 2 * year,
            amount_base: -1_010_021,
        },
    ];
    let out_30_70 = compute_mwr_outcome(&close_30_70, MwrHorizon::Annualized365Days);
    let MwrOutcome::AmbiguousMultipleRoots { roots_bps } = out_30_70 else {
        assert!(
            matches!(out_30_70, MwrOutcome::AmbiguousMultipleRoots { .. }),
            "M18: 30 & 70 bps multi-root series MUST return AmbiguousMultipleRoots, got {out_30_70:?}"
        );
        return;
    };
    assert_eq!(roots_bps.len(), 2, "expected 2 roots, got {roots_bps:?}");
    let r0 = *roots_bps.first().expect("r0");
    let r1 = *roots_bps.get(1).expect("r1");
    assert!((29..=31).contains(&r0), "expected ~30 bps, got {r0}");
    assert!((69..=71).contains(&r1), "expected ~70 bps, got {r1}");

    // 2. Even closer roots at 10.1% (1010 bps) and 10.2% (1020 bps):
    //    (1+r - 1.101)(1+r - 1.102) = 0 -> [-1_000_000, +2_203_000, -1_213_302].
    let close_1010_1020 = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -1_000_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 2_203_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 2 * year,
            amount_base: -1_213_302,
        },
    ];
    let out_1010 = compute_mwr_outcome(&close_1010_1020, MwrHorizon::Annualized365Days);
    let MwrOutcome::AmbiguousMultipleRoots {
        roots_bps: roots_close,
    } = out_1010
    else {
        assert!(
            matches!(out_1010, MwrOutcome::AmbiguousMultipleRoots { .. }),
            "M18: 10.1% & 10.2% multi-root series MUST return AmbiguousMultipleRoots, got {out_1010:?}"
        );
        return;
    };
    assert_eq!(
        roots_close.len(),
        2,
        "expected 2 roots, got {roots_close:?}"
    );
    let c0 = *roots_close.first().expect("c0");
    let c1 = *roots_close.get(1).expect("c1");
    assert!(
        (1_009..=1_011).contains(&c0),
        "expected ~1010 bps, got {c0}"
    );
    assert!(
        (1_019..=1_021).contains(&c1),
        "expected ~1020 bps, got {c1}"
    );

    // 3. Shared right-shift rounding ANY non-zero cashflow to zero MUST return NumericOverflow!
    let huge = U256::from(1u64) << 150usize;
    let huge_plus_10pct = huge + (huge / U256::from(10u64));
    let underflow_out = compute_mwr_outcome_wide(
        &[
            WideTimedCashFlow {
                timestamp_unix_secs: t0,
                amount_base: SignedU256::negative(huge),
            },
            WideTimedCashFlow {
                timestamp_unix_secs: t0 + year / 2,
                amount_base: SignedU256::positive(U256::from(1u64)),
            },
            WideTimedCashFlow {
                timestamp_unix_secs: t0 + year,
                amount_base: SignedU256::positive(huge_plus_10pct),
            },
        ],
        MwrHorizon::Annualized365Days,
    );
    assert_eq!(
        underflow_out,
        MwrOutcome::NumericOverflow,
        "shared right-shift rounding non-zero flow to 0 MUST fail closed with NumericOverflow"
    );
}

#[test]
fn mwr_m18_zero_flow_stripping_double_tangent_root_and_high_rate_close_multi_roots() {
    let t0 = 1_767_225_600u64;
    let year = 31_536_000u64;

    // 1. Appending a zero cash flow (or canceling +50/-50 flows) at a later date MUST NOT skew
    //    t_span / horizon or distort an exact 0 bps series!
    let with_trailing_zero = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -100,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 100,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 10 * year,
            amount_base: 0,
        },
    ];
    assert_eq!(
        compute_mwr_outcome(&with_trailing_zero, MwrHorizon::Annualized365Days),
        MwrOutcome::Solved(0),
        "M18 #1: trailing zero cashflow must be stripped before annualized horizon math"
    );
    assert_eq!(
        compute_mwr_outcome(&with_trailing_zero, MwrHorizon::CumulativeWindow),
        MwrOutcome::Solved(0),
        "M18 #1: trailing zero cashflow must be stripped before cumulative horizon math"
    );

    // 2. Exact even-multiplicity tangent double root at 10% (`1000 bps`):
    //    f(u) = -100 + 220 * e^{-u} - 121 * e^{-2u} = -(10 - 11 * e^{-u})^2 == 0 at r = 10%.
    let double_root = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -100,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 220,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 2 * year,
            amount_base: -121,
        },
    ];
    assert_eq!(
        compute_mwr_outcome(&double_root, MwrHorizon::Annualized365Days),
        MwrOutcome::Solved(1_000),
        "M18 #2: exact tangent double root [-100, 220, -121] MUST return Solved(1000)"
    );
    // Strict near-miss with NO real root (`-(10 - 11x)^2 - 1e-5 < 0` everywhere) MUST remain NoRootInRange!
    let near_miss = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -100_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 220_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 2 * year,
            amount_base: -121_001,
        },
    ];
    assert_eq!(
        compute_mwr_outcome(&near_miss, MwrHorizon::Annualized365Days),
        MwrOutcome::NoRootInRange,
        "M18 #2: strict near-miss with no real root must NOT trigger false tangent hit"
    );

    // 3. Two close roots near the upper rate bound (`999_980 bps` and `999_986 bps`):
    //    (1 - 100.9980 x)(1 - 100.9986 x) * 10^7 = 10_000_000 - 2_019_966_000 x + 102_006_566_028 x^2.
    let high_rate_close = [
        TimedCashFlow {
            timestamp_unix_secs: t0,
            amount_base: -10_000_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + year,
            amount_base: 2_019_966_000,
        },
        TimedCashFlow {
            timestamp_unix_secs: t0 + 2 * year,
            amount_base: -102_006_566_028,
        },
    ];
    let high_out = compute_mwr_outcome(&high_rate_close, MwrHorizon::Annualized365Days);
    assert_eq!(
        high_out,
        MwrOutcome::AmbiguousMultipleRoots {
            roots_bps: vec![999_980, 999_986],
        },
        "M18 #3: must isolate exact high-rate multi-roots [999_980, 999_986] without precision collapse"
    );
}

#[test]
fn historical_export_preserves_missing_endpoint_nav_and_omits_fabricated_pnl() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let t0 = 1_767_225_600u64;
    let day = 86_400u64;

    // Missing opening NAV -> start_nav_base_raw and total_pnl_base_raw MUST be None (never 0!).
    let missing_open = vec![
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 1, t0),
            onchain_mark_base: None,
            swap_realizable_base: None,
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::ZERO,
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Unavailable,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 2, t0 + day),
            onchain_mark_base: Some(U256::from(500u64)),
            swap_realizable_base: Some(U256::from(495u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(500u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
    ];
    let exp_open =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &missing_open)
            .expect("missing open builds");
    assert_eq!(exp_open.summary.start_nav_base_raw, None);
    assert_eq!(exp_open.summary.end_nav_base_raw.as_deref(), Some("500"));
    assert_eq!(
        exp_open.summary.total_pnl_base_raw, None,
        "missing opening NAV MUST NOT fabricate +500 gain P&L"
    );
    assert_eq!(
        hpm_accounting::build_historical_performance_summary(&missing_open),
        Ok(exp_open.summary)
    );

    // Missing closing NAV -> end_nav_base_raw and total_pnl_base_raw MUST be None (never -500!).
    let missing_close = vec![
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 1, t0),
            onchain_mark_base: Some(U256::from(500u64)),
            swap_realizable_base: Some(U256::from(495u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(500u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 2, t0 + day),
            onchain_mark_base: None,
            swap_realizable_base: None,
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(500u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Unavailable,
            position_layers: Vec::new(),
        },
    ];
    let exp_close =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &missing_close)
            .expect("missing close builds");
    assert_eq!(exp_close.summary.start_nav_base_raw.as_deref(), Some("500"));
    assert_eq!(exp_close.summary.end_nav_base_raw, None);
    assert_eq!(
        exp_close.summary.total_pnl_base_raw, None,
        "missing closing NAV MUST NOT fabricate -500 loss P&L"
    );
    assert_eq!(
        hpm_accounting::build_historical_performance_summary(&missing_close),
        Ok(exp_close.summary)
    );
}

#[test]
fn lot_ledger_errors_are_atomic_and_never_corrupt_lots_or_counters() {
    let base_usdc = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
    let wsteth = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let pos = PositionId::new("atomic_ledger").expect("id");

    // 1. Acquisition overflow MUST leave `seen_lot_ids`, `lots`, and `journal` untouched!
    let mut acq_ledger = LotLedger::new(base_usdc, CostBasisMethod::Fifo);
    let near_max = U256::MAX - U256::from(10u64);
    acq_ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot-huge".to_owned(),
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_000_000,
            quantity: U256::from(100u64),
            cost_base: near_max,
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("first huge acquisition");

    let overflow_acq = acq_ledger.record_acquisition(AcquisitionRequest {
        lot_id: "lot-retryable".to_owned(),
        position_id: pos.clone(),
        asset: wsteth,
        timestamp_unix_secs: 1_700_000_100,
        quantity: U256::from(50u64),
        cost_base: U256::from(100u64),
        cash_flow_kind: CashFlowKind::ExternalDeposit,
    });
    assert!(
        overflow_acq.is_err(),
        "overflowing external cashflow must fail"
    );
    assert_eq!(acq_ledger.journal().len(), 1);
    assert_eq!(
        acq_ledger.total_remaining_cost_basis().expect("cost"),
        near_max
    );
    // Because the failed acquisition rolled back atomically, `lot-retryable` was NOT poisoned in
    // `seen_lot_ids` and succeeds with a non-overflowing cost!
    acq_ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot-retryable".to_owned(),
            position_id: pos,
            asset: wsteth,
            timestamp_unix_secs: 1_700_000_200,
            quantity: U256::from(50u64),
            cost_base: U256::from(5u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("retrying same lot_id after failed acquisition must succeed");
}

#[test]
fn lot_ledger_disposal_overflow_is_atomic_and_preserves_lots_and_counters() {
    let base_usdc = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
    let wsteth = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let pos = PositionId::new("atomic_ledger_disp").expect("id");

    let mut disp_ledger = LotLedger::new(base_usdc, CostBasisMethod::Fifo);
    disp_ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot-a".to_owned(),
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_000_000,
            quantity: U256::from(10u64),
            cost_base: U256::from(10u64),
            cash_flow_kind: CashFlowKind::InternalRebalance,
        })
        .expect("lot-a");
    disp_ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot-b".to_owned(),
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_000_100,
            quantity: U256::from(10u64),
            cost_base: U256::from(10u64),
            cash_flow_kind: CashFlowKind::InternalRebalance,
        })
        .expect("lot-b");
    let huge_proceeds = U256::MAX - U256::from(5u64);
    disp_ledger
        .record_disposal(&DisposalRequest {
            position_id: pos.clone(),
            asset: wsteth,
            timestamp_unix_secs: 1_700_000_200,
            quantity: U256::from(10u64),
            proceeds_base: huge_proceeds,
            specific_lot_id: None,
            cash_flow_kind: CashFlowKind::InternalRebalance,
        })
        .expect("first disposal realizes huge gain");

    let cost_before = disp_ledger.total_remaining_cost_basis().expect("cost");
    let pnl_before = disp_ledger.cumulative_realized_pnl();
    let journal_before = disp_ledger.journal().len();

    let overflow_disp = disp_ledger.record_disposal(&DisposalRequest {
        position_id: pos,
        asset: wsteth,
        timestamp_unix_secs: 1_700_000_300,
        quantity: U256::from(10u64),
        proceeds_base: U256::from(1_000u64),
        specific_lot_id: None,
        cash_flow_kind: CashFlowKind::InternalRebalance,
    });
    assert!(
        overflow_disp.is_err(),
        "second disposal overflowing cumulative_realized_pnl must fail"
    );
    assert_eq!(
        disp_ledger.total_remaining_cost_basis().expect("cost"),
        cost_before,
        "failed disposal MUST NOT consume or mutate remaining lots"
    );
    assert_eq!(disp_ledger.cumulative_realized_pnl(), pnl_before);
    assert_eq!(disp_ledger.journal().len(), journal_before);
}

// --- Claimed income (design §5.7 A1, SPEC-12 §5.1) -------------------------------------------

/// Synthetic reward token (100% general, no real address).
const REWARD_TOKEN: Address = address!("0x4444444444444444444444444444444444444444");

const COST_BASIS_METHODS: [CostBasisMethod; 3] = [
    CostBasisMethod::Fifo,
    CostBasisMethod::WeightedAverage,
    CostBasisMethod::SpecificId,
];

/// The ledgers' base currency (USDC); the reward and principal assets are on another chain.
const BASE_CURRENCY: AssetId = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
const REWARD: AssetId = AssetId::erc20(Chain::Base, REWARD_TOKEN);

/// Acquisition time of every lot booked by [`book_lot`].
const CLAIMED_AT: u64 = 1_760_000_000;

/// Books a lot of `asset` at `cost` under `kind`, panicking on a fixture error.
fn book_lot(
    ledger: &mut LotLedger,
    position_id: &PositionId,
    lot: (&str, AssetId),
    quantity: u64,
    cost: u64,
    kind: CashFlowKind,
) {
    let (lot_id, asset) = lot;
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: lot_id.to_owned(),
            position_id: position_id.clone(),
            asset,
            timestamp_unix_secs: CLAIMED_AT,
            quantity: U256::from(quantity),
            cost_base: U256::from(cost),
            cash_flow_kind: kind,
        })
        .expect("fixture acquisition");
}

/// `ΔNAV - CF - (realized + unrealized)` from `start_nav = 0`: the part of the `PnL` identity the
/// ordinary-income term must explain.
fn identity_gap_without_income(ledger: &LotLedger, end_nav: U256) -> SignedU256 {
    let lhs = SignedU256::positive(end_nav)
        .checked_sub(ledger.cumulative_external_cashflow())
        .expect("lhs");
    let rhs = ledger
        .cumulative_realized_pnl()
        .checked_add(ledger.unrealized_pnl_base(end_nav).expect("unrealized"))
        .expect("rhs");
    lhs.checked_sub(rhs).expect("gap")
}

/// Total `PnL` at mark `nav` (`realized + unrealized + income`, which conservation equates to
/// `ΔNAV - CF` from a fresh ledger).
fn total_pnl(ledger: &LotLedger, nav: u64) -> SignedU256 {
    ledger
        .cumulative_realized_pnl()
        .checked_add(
            ledger
                .unrealized_pnl_base(U256::from(nav))
                .expect("unrealized"),
        )
        .and_then(|sum| {
            sum.checked_add(SignedU256::positive(
                ledger.cumulative_ordinary_income_base(),
            ))
        })
        .expect("total pnl")
}

#[test]
fn lot_ledger_claim_then_sale_conserves_pnl_with_ordinary_income() {
    let principal = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let pos = PositionId::new("staked_principal").expect("id");
    for method in COST_BASIS_METHODS {
        for sale_kind in [
            CashFlowKind::InternalRebalance,
            CashFlowKind::ExternalWithdrawal,
        ] {
            let mut ledger = LotLedger::new(BASE_CURRENCY, method);
            book_lot(
                &mut ledger,
                &pos,
                ("principal", principal),
                10_000,
                10_000,
                CashFlowKind::ExternalDeposit,
            );
            // Claim 250 reward units worth 500 at claim time: income, not external capital.
            book_lot(
                &mut ledger,
                &pos,
                ("claim-1", REWARD),
                250,
                500,
                CashFlowKind::YieldOrIncentiveClaim,
            );
            assert_eq!(ledger.cumulative_ordinary_income_base(), U256::from(500u64));
            assert_eq!(
                ledger.cumulative_external_cashflow(),
                SignedU256::positive(U256::from(10_000u64)),
                "a claim is not external capital"
            );
            let nav_after_claim = U256::from(10_500u64);
            assert_eq!(
                identity_gap_without_income(&ledger, nav_after_claim),
                SignedU256::positive(U256::from(500u64)),
                "without the income term the identity is off by exactly the claimed value"
            );
            assert!(
                ledger
                    .verify_pnl_conservation(U256::ZERO, nav_after_claim)
                    .expect("conservation"),
                "{method:?}: the claim alone must conserve PnL"
            );

            // Sell the reward for 450: a 50 realised loss against its claim-time basis.
            let sale = ledger
                .record_disposal(&DisposalRequest {
                    position_id: pos.clone(),
                    asset: REWARD,
                    timestamp_unix_secs: 1_760_086_400,
                    quantity: U256::from(250u64),
                    proceeds_base: U256::from(450u64),
                    specific_lot_id: Some("claim-1".to_owned()),
                    cash_flow_kind: sale_kind,
                })
                .expect("sale");
            assert_eq!(sale.relieved_cost_base, U256::from(500u64));
            assert_eq!(
                sale.realized_pnl_base,
                SignedU256::negative(U256::from(50u64))
            );
            let proceeds_kept = sale_kind == CashFlowKind::InternalRebalance;
            if proceeds_kept {
                book_lot(
                    &mut ledger,
                    &pos,
                    ("sale-proceeds", BASE_CURRENCY),
                    450,
                    450,
                    CashFlowKind::InternalRebalance,
                );
            }

            // The principal marks at 10_200 at the end; the proceeds are held at par or left.
            let end_nav = U256::from(if proceeds_kept { 10_650u64 } else { 10_200u64 });
            assert_eq!(ledger.cumulative_ordinary_income_base(), U256::from(500u64));
            assert!(
                ledger
                    .verify_pnl_conservation(U256::ZERO, end_nav)
                    .expect("conservation"),
                "{method:?}/{sale_kind:?}: claim followed by a sale must conserve PnL"
            );
            assert_eq!(
                identity_gap_without_income(&ledger, end_nav),
                SignedU256::positive(U256::from(500u64)),
                "after the sale the income term still explains exactly the claimed value"
            );
        }
    }
}

#[test]
fn lot_ledger_income_overflow_is_atomic() {
    let pos = PositionId::new("income_overflow").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "claim-huge".to_owned(),
            position_id: pos.clone(),
            asset: REWARD,
            timestamp_unix_secs: 1_760_000_000,
            quantity: U256::from(1u64),
            cost_base: U256::MAX,
            cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
        })
        .expect("first claim");
    let overflow = ledger.record_acquisition(AcquisitionRequest {
        lot_id: "claim-next".to_owned(),
        position_id: pos.clone(),
        asset: REWARD,
        timestamp_unix_secs: 1_760_000_100,
        quantity: U256::from(1u64),
        cost_base: U256::from(1u64),
        cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
    });
    assert!(
        matches!(overflow, Err(AccountingError::Math(_))),
        "overflowing ordinary income must fail with a math error, got {overflow:?}"
    );
    assert_eq!(ledger.cumulative_ordinary_income_base(), U256::MAX);
    assert_eq!(
        ledger.journal().len(),
        1,
        "a failed claim writes no journal entry"
    );
    assert_eq!(ledger.open_lots().len(), 1, "a failed claim opens no lot");
    book_lot(
        &mut ledger,
        &pos,
        ("claim-next", REWARD),
        1,
        0,
        CashFlowKind::YieldOrIncentiveClaim,
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_claim_then_sale_conserves_pnl(
        principal_cost in 1u64..1_000_000_000,
        claim_qty in 1u64..1_000_000_000,
        claim_value in 0u64..1_000_000_000,
        sale_bps in 1u64..=10_000,
        sale_price_bps in 0u64..30_000,
        end_mark in 0u64..2_000_000_000,
        method_idx in 0usize..3,
    ) {
        let method = COST_BASIS_METHODS.get(method_idx).copied().expect("index in range");
        let pos = PositionId::new("prop_claim").expect("id");
        let principal = AssetId::erc20(Chain::Base, WSTETH_BASE);
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        book_lot(&mut ledger, &pos, ("principal", principal), 1_000, principal_cost, CashFlowKind::ExternalDeposit);
        book_lot(&mut ledger, &pos, ("claim", REWARD), claim_qty, claim_value, CashFlowKind::YieldOrIncentiveClaim);

        let sold = (u128::from(claim_qty) * u128::from(sale_bps) / 10_000).max(1);
        let proceeds = u128::from(claim_value) * u128::from(sale_bps) / 10_000 * u128::from(sale_price_bps) / 10_000;
        ledger.record_disposal(&DisposalRequest {
            position_id: pos.clone(),
            asset: REWARD,
            timestamp_unix_secs: 1_760_086_400,
            quantity: U256::from(sold),
            proceeds_base: U256::from(proceeds),
            specific_lot_id: Some("claim".to_owned()),
            cash_flow_kind: CashFlowKind::InternalRebalance,
        }).expect("sale");
        if proceeds > 0 {
            ledger.record_acquisition(AcquisitionRequest {
                lot_id: "proceeds".to_owned(),
                position_id: pos,
                asset: BASE_CURRENCY,
                timestamp_unix_secs: 1_760_086_400,
                quantity: U256::from(proceeds),
                cost_base: U256::from(proceeds),
                cash_flow_kind: CashFlowKind::InternalRebalance,
            }).expect("proceeds");
        }

        // The end mark enters both sides of the identity (ΔNAV and unrealized), so any mark of the
        // principal and the unsold reward must satisfy it.
        let end_nav = U256::from(u128::from(end_mark) + proceeds);
        assert_eq!(ledger.cumulative_ordinary_income_base(), U256::from(claim_value));
        assert!(
            ledger.verify_pnl_conservation(U256::ZERO, end_nav).expect("conservation"),
            "{method:?}: realized + unrealized + income must equal ΔNAV - CF"
        );
    }
}

// --- Distributions and internal transfers (design §5.7 A2) ------------------------------------

/// Synthetic external recipient (100% general, no real address).
const RECIPIENT: Address = address!("0x5555555555555555555555555555555555555555");

/// Source lot to name under `SpecificId`; ignored by the other methods.
fn specific_lot(method: CostBasisMethod, lot_id: &str) -> Option<String> {
    (method == CostBasisMethod::SpecificId).then(|| lot_id.to_owned())
}

fn reward_transfer(id: &str, from: &PositionId, to: &PositionId, quantity: u64) -> TransferRequest {
    TransferRequest {
        transfer_id: id.to_owned(),
        from_position_id: from.clone(),
        to_position_id: to.clone(),
        asset: REWARD,
        timestamp_unix_secs: 1_760_100_000,
        quantity: U256::from(quantity),
        specific_lot_id: None,
    }
}

fn reward_distribution(
    id: &str,
    from: &PositionId,
    quantity: u64,
    value: u64,
) -> DistributionRequest {
    DistributionRequest {
        distribution_id: id.to_owned(),
        position_id: from.clone(),
        asset: REWARD,
        timestamp_unix_secs: 1_760_200_000,
        quantity: U256::from(quantity),
        value_base: U256::from(value),
        recipient: RECIPIENT,
        specific_lot_id: None,
    }
}

/// Splits `total` by `weights` with the kernel's floor allocation, the remainder on the last leg.
fn split_legs<const N: usize>(total: u64, weights: [u128; N]) -> [u64; N] {
    let mut legs = [0u128; N];
    let remainder = pro_rata_allocate_u128(u128::from(total), &weights, &mut legs).expect("split");
    if let Some(last) = legs.last_mut() {
        *last += remainder;
    }
    legs.map(|leg| u64::try_from(leg).expect("leg fits u64"))
}

#[test]
fn lot_ledger_claim_split_transfer_distribution_conserves_value_and_basis() {
    let stake = PositionId::new("stake").expect("id");
    let vault = PositionId::new("vault_leg").expect("id");
    for method in COST_BASIS_METHODS {
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        // Claim 1_001 reward units worth 500: ordinary income, no external cash flow.
        book_lot(
            &mut ledger,
            &stake,
            ("claim", REWARD),
            1_001,
            500,
            CashFlowKind::YieldOrIncentiveClaim,
        );

        // Split 60/40: floors 600 and 400, the remainder unit on the last (distribution) leg.
        let [vault_leg, recipient_leg] = split_legs(1_001, [6_000, 4_000]);
        assert_eq!((vault_leg, recipient_leg), (600, 401));

        // Internal transfer of the vault leg: basis moves, nothing is realised.
        let moved = ledger
            .record_internal_transfer(TransferRequest {
                specific_lot_id: specific_lot(method, "claim"),
                ..reward_transfer("tx-1:3", &stake, &vault, vault_leg)
            })
            .expect("transfer");
        assert_eq!(
            moved.moved_cost_base,
            U256::from(299u64),
            "{method:?}: ⌊500·600/1001⌋"
        );
        assert_eq!(ledger.cumulative_realized_pnl(), SignedU256::ZERO);
        assert_eq!(ledger.cumulative_external_cashflow(), SignedU256::ZERO);
        assert_eq!(
            ledger.total_remaining_cost_basis().expect("basis"),
            U256::from(500u64)
        );
        assert_eq!(
            ledger
                .remaining_cost_basis_for_position(&vault)
                .expect("vault"),
            U256::from(299u64)
        );
        assert_eq!(
            ledger
                .remaining_cost_basis_for_position(&stake)
                .expect("stake"),
            U256::from(201u64)
        );

        // Distribution of the recipient leg at 250: only the move since the claim is realised.
        let paid = ledger
            .record_distribution(DistributionRequest {
                specific_lot_id: specific_lot(method, "claim"),
                ..reward_distribution("tx-1:4", &stake, recipient_leg, 250)
            })
            .expect("distribution");
        assert_eq!(paid.relieved_cost_base, U256::from(201u64));
        assert_eq!(paid.proceeds_base, U256::from(250u64));
        assert_eq!(
            paid.realized_pnl_base,
            SignedU256::positive(U256::from(49u64))
        );
        assert_eq!(
            moved.moved_cost_base + paid.relieved_cost_base,
            U256::from(500u64),
            "{method:?}: the legs' bases sum to the claim's basis exactly"
        );
        assert_eq!(ledger.cumulative_ordinary_income_base(), U256::from(500u64));
        assert_eq!(
            ledger.cumulative_external_cashflow(),
            SignedU256::negative(U256::from(250u64))
        );
        assert_eq!(
            ledger
                .remaining_cost_basis_for_position(&stake)
                .expect("stake"),
            U256::ZERO
        );

        // The vault leg marks at 360: realised 49 + unrealised 61 + income 500 = 610 = ΔNAV 360 − CF (−250).
        let end_nav = U256::from(360u64);
        assert!(
            ledger
                .verify_pnl_conservation(U256::ZERO, end_nav)
                .expect("conservation"),
            "{method:?}: claim, split, transfer and distribution must conserve PnL"
        );
        assert_eq!(
            ledger.unrealized_pnl_base(end_nav).expect("unrealized"),
            SignedU256::positive(U256::from(61u64))
        );

        assert_claim_split_journal(&ledger, method, &stake, &vault);
    }
}

/// The claim → transfer → distribution journal: typed operations, positions, counterparty, entry
/// ids, flows, and the transferred slice opened in the destination under `<transfer id>/<source>`.
fn assert_claim_split_journal(
    ledger: &LotLedger,
    method: CostBasisMethod,
    stake: &PositionId,
    vault: &PositionId,
) {
    let entries: Vec<_> = ledger
        .journal()
        .iter()
        .map(|ev| {
            (
                ev.operation,
                ev.kind,
                ev.position_id.as_ref(),
                ev.counterparty,
                ev.entry_id.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        vec![
            (
                LedgerOperation::Acquisition,
                CashFlowKind::YieldOrIncentiveClaim,
                Some(stake),
                None,
                Some("claim")
            ),
            (
                LedgerOperation::TransferOut,
                CashFlowKind::InternalRebalance,
                Some(stake),
                None,
                Some("tx-1:3")
            ),
            (
                LedgerOperation::TransferIn,
                CashFlowKind::InternalRebalance,
                Some(vault),
                None,
                Some("tx-1:3")
            ),
            (
                LedgerOperation::Distribution,
                CashFlowKind::Distribution,
                Some(stake),
                Some(RECIPIENT),
                Some("tx-1:4")
            ),
        ],
        "every entry is typed by operation, kind, position, counterparty and entry id"
    );
    let cash_flows: Vec<&str> = ledger
        .journal()
        .iter()
        .map(|ev| ev.external_cashflow_base_raw.as_str())
        .collect();
    assert_eq!(
        cash_flows,
        ["0", "0", "0", "-250"],
        "only the distribution is external cash flow"
    );
    let vault_lots: Vec<_> = ledger
        .open_lots()
        .into_iter()
        .filter(|lot| &lot.position_id == vault)
        .map(|lot| {
            (
                lot.lot_id.as_str(),
                lot.acquired_unix_secs,
                lot.remaining_quantity,
                lot.remaining_cost_base,
            )
        })
        .collect();
    assert_eq!(
        vault_lots,
        [(
            "tx-1:3/claim",
            CLAIMED_AT,
            U256::from(600u64),
            U256::from(299u64)
        )],
        "{method:?}: the destination holds the moved slice with its basis and claim time"
    );
}

#[test]
fn lot_ledger_internal_transfer_realises_no_pnl() {
    let principal = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let wallet = PositionId::new("wallet").expect("id");
    let vault = PositionId::new("vault").expect("id");
    for method in COST_BASIS_METHODS {
        let mut ledger = seed_two_sample_lots(BASE_CURRENCY, principal, &wallet, method);
        let before = (
            ledger.cumulative_realized_pnl(),
            ledger.cumulative_external_cashflow(),
            ledger.cumulative_ordinary_income_base(),
            ledger.total_remaining_cost_basis().expect("basis"),
        );
        let moved = ledger
            .record_internal_transfer(TransferRequest {
                asset: principal,
                specific_lot_id: specific_lot(method, "lot-2"),
                ..reward_transfer("move-1", &wallet, &vault, 50)
            })
            .expect("transfer");
        let after = (
            ledger.cumulative_realized_pnl(),
            ledger.cumulative_external_cashflow(),
            ledger.cumulative_ordinary_income_base(),
            ledger.total_remaining_cost_basis().expect("basis"),
        );
        assert_eq!(
            before, after,
            "{method:?}: a transfer realises nothing and keeps total basis"
        );

        // FIFO relieves lot-1 (10/unit), WeightedAverage the pool (15/unit), SpecificId lot-2 (20/unit).
        let expected_moved = match method {
            CostBasisMethod::Fifo => 500u64,
            CostBasisMethod::WeightedAverage => 750,
            CostBasisMethod::SpecificId => 1_000,
        };
        assert_eq!(moved.moved_cost_base, U256::from(expected_moved));
        assert_eq!(
            ledger
                .remaining_cost_basis_for_position(&vault)
                .expect("vault"),
            U256::from(expected_moved)
        );

        // A later sale from the destination realises against the moved basis, not the market.
        let sale = ledger
            .record_disposal(&DisposalRequest {
                position_id: vault.clone(),
                asset: principal,
                timestamp_unix_secs: 1_760_300_000,
                quantity: U256::from(50u64),
                proceeds_base: U256::from(1_100u64),
                specific_lot_id: specific_lot(method, "move-1/lot-2"),
                cash_flow_kind: CashFlowKind::ExternalWithdrawal,
            })
            .expect("sale from destination");
        assert_eq!(sale.relieved_cost_base, U256::from(expected_moved));
        assert_eq!(
            sale.realized_pnl_base,
            SignedU256::from_diff(U256::from(1_100u64), U256::from(expected_moved))
        );
    }
}

/// The payout itself is never a loss: when the reward's price fell between claim and payout, only
/// that price move is realised (negative here), and total `PnL` is unchanged by the payout.
#[test]
fn lot_ledger_distribution_realises_only_the_price_move_since_acquisition() {
    let stake = PositionId::new("stake_loss").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    book_lot(
        &mut ledger,
        &stake,
        ("claim", REWARD),
        100,
        1_000,
        CashFlowKind::YieldOrIncentiveClaim,
    );
    // The reward marks at 900 when it is paid out, 100 below its claim value.
    let before = total_pnl(&ledger, 900);
    let paid = ledger
        .record_distribution(reward_distribution("d-1", &stake, 100, 900))
        .expect("distribution");
    assert_eq!(
        paid.realized_pnl_base,
        SignedU256::negative(U256::from(100u64)),
        "the price move since the claim is realised, not the payout"
    );
    assert_eq!(
        total_pnl(&ledger, 0),
        before,
        "the payout leaves total PnL unchanged"
    );
    assert_eq!(
        ledger.cumulative_ordinary_income_base(),
        U256::from(1_000u64)
    );
    assert_eq!(
        ledger.cumulative_external_cashflow(),
        SignedU256::negative(U256::from(900u64))
    );
    assert!(CashFlowKind::Distribution.is_external_cashflow());
    assert!(
        ledger
            .verify_pnl_conservation(U256::ZERO, U256::ZERO)
            .expect("conservation")
    );
}

/// Spec delta `position-accounting`, "Distributions are not losses", scenario "Recipient leg": a leg
/// pays 5 USDC of claimed proceeds to a listed recipient. The ledger records a 5 USDC distribution
/// to that address, realises nothing, and the position's `PnL` is unchanged by it.
#[test]
fn lot_ledger_distribution_of_base_currency_proceeds_leaves_pnl_unchanged() {
    const FIVE_USDC: u64 = 5_000_000;
    let stake = PositionId::new("stake_proceeds").expect("id");
    for method in COST_BASIS_METHODS {
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        book_lot(
            &mut ledger,
            &stake,
            ("rx-1:2", BASE_CURRENCY),
            FIVE_USDC,
            FIVE_USDC,
            CashFlowKind::YieldOrIncentiveClaim,
        );
        let before = total_pnl(&ledger, FIVE_USDC);

        let paid = ledger
            .record_distribution(DistributionRequest {
                asset: BASE_CURRENCY,
                specific_lot_id: specific_lot(method, "rx-1:2"),
                ..reward_distribution("rx-1:5", &stake, FIVE_USDC, FIVE_USDC)
            })
            .expect("distribution");

        assert_eq!(paid.realized_pnl_base, SignedU256::ZERO, "{method:?}");
        assert_eq!(ledger.cumulative_realized_pnl(), SignedU256::ZERO);
        assert_eq!(
            total_pnl(&ledger, 0),
            before,
            "{method:?}: the position's PnL is unchanged by the distribution"
        );
        let entry = ledger.journal().last().expect("distribution entry");
        assert_eq!(
            (
                entry.operation,
                entry.kind,
                entry.counterparty,
                entry.external_cashflow_base_raw.as_str(),
                entry.entry_id.as_deref(),
            ),
            (
                LedgerOperation::Distribution,
                CashFlowKind::Distribution,
                Some(RECIPIENT),
                "-5000000",
                Some("rx-1:5"),
            ),
            "{method:?}: a 5 USDC distribution to the recipient"
        );
        assert!(
            ledger
                .verify_pnl_conservation(U256::ZERO, U256::ZERO)
                .expect("conservation")
        );
    }
}

/// Books `quantity` of `REWARD` at `cost` into `position_id`, acquired at `at`.
fn acquire_reward_at(
    ledger: &mut LotLedger,
    position_id: &PositionId,
    lot_id: &str,
    at: u64,
    quantity: u64,
    cost: u64,
) {
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: lot_id.to_owned(),
            position_id: position_id.clone(),
            asset: REWARD,
            timestamp_unix_secs: at,
            quantity: U256::from(quantity),
            cost_base: U256::from(cost),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("fixture acquisition");
}

/// Sells `quantity` of `REWARD` from `position_id` for `proceeds`.
fn sell_reward(
    ledger: &mut LotLedger,
    position_id: &PositionId,
    quantity: u64,
    proceeds: u64,
    specific_lot_id: Option<String>,
) -> DisposalResult {
    ledger
        .record_disposal(&DisposalRequest {
            position_id: position_id.clone(),
            asset: REWARD,
            timestamp_unix_secs: 9_000,
            quantity: U256::from(quantity),
            proceeds_base: U256::from(proceeds),
            specific_lot_id,
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        })
        .expect("sale")
}

/// Open `(lot id, acquired at, quantity, basis)` of `position_id`, in relief order.
fn lots_of(ledger: &LotLedger, position_id: &PositionId) -> Vec<(String, u64, U256, U256)> {
    ledger
        .open_lots()
        .into_iter()
        .filter(|lot| &lot.position_id == position_id)
        .map(|lot| {
            (
                lot.lot_id.clone(),
                lot.acquired_unix_secs,
                lot.remaining_quantity,
                lot.remaining_cost_base,
            )
        })
        .collect()
}

/// A transfer moves each relieved slice as its own lot with its acquisition time, so a round trip
/// through a position holding none of the moved acquisitions leaves every later FIFO relief as it
/// was.
#[test]
fn lot_ledger_transfer_round_trip_leaves_later_fifo_relief_unchanged() {
    let a = PositionId::new("round_trip_a").expect("id");
    let b = PositionId::new("round_trip_b").expect("id");
    let seeded = || {
        let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
        acquire_reward_at(&mut ledger, &a, "l1", 100, 10, 10);
        acquire_reward_at(&mut ledger, &a, "l2", 200, 10, 30);
        ledger
    };
    let mut plain = seeded();
    let without_transfers = sell_reward(&mut plain, &a, 10, 20, None);

    let mut ledger = seeded();
    let there = ledger
        .record_internal_transfer(TransferRequest {
            timestamp_unix_secs: 300,
            ..reward_transfer("t1", &a, &b, 20)
        })
        .expect("a to b");
    assert_eq!(there.moved_cost_base, U256::from(40u64));
    assert_eq!(
        lots_of(&ledger, &b),
        [
            (
                "t1/l1".to_owned(),
                100,
                U256::from(10u64),
                U256::from(10u64)
            ),
            (
                "t1/l2".to_owned(),
                200,
                U256::from(10u64),
                U256::from(30u64)
            ),
        ],
        "each source slice arrives as its own lot with its acquisition time"
    );
    ledger
        .record_internal_transfer(TransferRequest {
            timestamp_unix_secs: 400,
            ..reward_transfer("t2", &b, &a, 20)
        })
        .expect("b to a");
    let after_round_trip = sell_reward(&mut ledger, &a, 10, 20, None);

    assert_eq!(
        after_round_trip.realized_pnl_base, without_transfers.realized_pnl_base,
        "a round trip changes no later realised PnL"
    );
    assert_eq!(
        after_round_trip.realized_pnl_base,
        SignedU256::positive(U256::from(10u64))
    );
    assert_eq!(
        lots_of(&ledger, &a),
        [(
            "t2/t1/l2".to_owned(),
            200,
            U256::from(10u64),
            U256::from(30u64)
        )]
    );
}

/// A moved lot keeps its place by acquisition time in the destination, so FIFO relieves it before
/// a destination lot acquired later.
#[test]
fn lot_ledger_transferred_lot_is_relieved_in_acquisition_order() {
    let a = PositionId::new("order_a").expect("id");
    let b = PositionId::new("order_b").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    acquire_reward_at(&mut ledger, &a, "old", 100, 10, 10);
    acquire_reward_at(&mut ledger, &b, "new", 500, 10, 50);
    ledger
        .record_internal_transfer(TransferRequest {
            timestamp_unix_secs: 600,
            ..reward_transfer("t1", &a, &b, 10)
        })
        .expect("transfer");

    let sale = sell_reward(&mut ledger, &b, 10, 30, None);
    assert_eq!(
        sale.consumed_lots
            .iter()
            .map(|slice| (slice.lot_id.as_str(), slice.acquired_unix_secs))
            .collect::<Vec<_>>(),
        [("t1/old", 100)],
        "the lot acquired at 100 goes before the one acquired at 500"
    );
    assert_eq!(
        sale.realized_pnl_base,
        SignedU256::positive(U256::from(20u64))
    );
    assert_eq!(
        lots_of(&ledger, &b),
        [("new".to_owned(), 500, U256::from(10u64), U256::from(50u64))]
    );
}

/// Under `SpecificId` a moved slice is named `<transfer id>/<source lot id>` in the destination; the
/// source id alone names nothing there.
#[test]
fn lot_ledger_specific_id_names_a_moved_lot_by_its_derived_id() {
    let stake = PositionId::new("specific_stake").expect("id");
    let vault = PositionId::new("specific_vault").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::SpecificId);
    book_lot(
        &mut ledger,
        &stake,
        ("rx-9:7", REWARD),
        100,
        500,
        CashFlowKind::YieldOrIncentiveClaim,
    );
    ledger
        .record_internal_transfer(TransferRequest {
            specific_lot_id: Some("rx-9:7".to_owned()),
            ..reward_transfer("rx-9:8", &stake, &vault, 60)
        })
        .expect("transfer");
    assert_eq!(
        lots_of(&ledger, &vault),
        [(
            "rx-9:8/rx-9:7".to_owned(),
            CLAIMED_AT,
            U256::from(60u64),
            U256::from(300u64)
        )]
    );

    let by_source_id = ledger.record_distribution(DistributionRequest {
        specific_lot_id: Some("rx-9:7".to_owned()),
        ..reward_distribution("rx-9:9", &vault, 10, 50)
    });
    assert_eq!(
        by_source_id.map(|_| ()),
        Err(AccountingError::UnknownLotId("rx-9:7".to_owned()))
    );
    let paid = ledger
        .record_distribution(DistributionRequest {
            specific_lot_id: Some("rx-9:8/rx-9:7".to_owned()),
            ..reward_distribution("rx-9:9", &vault, 10, 50)
        })
        .expect("distribution by derived id");
    assert_eq!(paid.relieved_cost_base, U256::from(50u64));
    assert_eq!(paid.realized_pnl_base, SignedU256::ZERO);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one refusal per case, each followed by its atomicity check"
)]
fn lot_ledger_distribution_and_transfer_refusals_are_atomic() {
    let stake = PositionId::new("stake_refusals").expect("id");
    let vault = PositionId::new("vault_refusals").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    book_lot(
        &mut ledger,
        &stake,
        ("claim", REWARD),
        100,
        1_000,
        CashFlowKind::YieldOrIncentiveClaim,
    );
    book_lot(
        &mut ledger,
        &vault,
        ("taken/claim", REWARD),
        1,
        1,
        CashFlowKind::InternalRebalance,
    );
    let snapshot = |ledger: &LotLedger| {
        (
            ledger.journal().len(),
            ledger.total_remaining_cost_basis().expect("basis"),
            ledger.cumulative_realized_pnl(),
            ledger.cumulative_external_cashflow(),
        )
    };
    let untouched = snapshot(&ledger);

    let empty_id = ledger.record_distribution(reward_distribution("", &stake, 1, 10));
    assert!(
        matches!(empty_id, Err(AccountingError::InvalidInput(_))),
        "{empty_id:?}"
    );
    let zero_qty = ledger.record_internal_transfer(reward_transfer("t-0", &stake, &vault, 0));
    assert!(
        matches!(zero_qty, Err(AccountingError::InvalidInput(_))),
        "{zero_qty:?}"
    );
    let self_transfer = ledger.record_internal_transfer(reward_transfer("t-1", &stake, &stake, 1));
    assert_eq!(
        self_transfer,
        Err(AccountingError::SelfTransfer(stake.clone()))
    );
    let too_much = ledger.record_distribution(reward_distribution("d-1", &stake, 101, 10));
    assert!(
        matches!(
            too_much,
            Err(AccountingError::InsufficientLotQuantity { .. })
        ),
        "{too_much:?}"
    );
    let collides = ledger.record_internal_transfer(reward_transfer("taken", &stake, &vault, 1));
    assert_eq!(
        collides.map(|_| ()),
        Err(AccountingError::DuplicateLotId {
            position_id: vault.clone(),
            asset: REWARD,
            lot_id: "taken/claim".to_owned(),
        }),
        "the moved slice's derived lot id is already taken in the destination"
    );
    let disposal_as_distribution = ledger.record_disposal(&DisposalRequest {
        position_id: stake.clone(),
        asset: REWARD,
        timestamp_unix_secs: 1_760_000_000,
        quantity: U256::from(1u64),
        proceeds_base: U256::from(10u64),
        specific_lot_id: None,
        cash_flow_kind: CashFlowKind::Distribution,
    });
    assert_eq!(
        disposal_as_distribution.map(|_| ()),
        Err(AccountingError::UnsupportedCashFlowKind {
            operation: LedgerOperation::Disposal,
            kind: CashFlowKind::Distribution,
        })
    );
    let acquisition_as_distribution = ledger.record_acquisition(AcquisitionRequest {
        lot_id: "inbound".to_owned(),
        position_id: stake.clone(),
        asset: REWARD,
        timestamp_unix_secs: 1_760_000_000,
        quantity: U256::from(1u64),
        cost_base: U256::from(1u64),
        cash_flow_kind: CashFlowKind::Distribution,
    });
    assert!(
        matches!(
            acquisition_as_distribution,
            Err(AccountingError::UnsupportedCashFlowKind { .. })
        ),
        "{acquisition_as_distribution:?}"
    );
    assert_eq!(
        snapshot(&ledger),
        untouched,
        "every refusal must leave the ledger untouched"
    );

    // Refused ids are not poisoned; a booked id is never booked twice, whatever the operation.
    ledger
        .record_distribution(reward_distribution("d-1", &stake, 10, 100))
        .expect("refused id is free");
    let replay = ledger.record_distribution(reward_distribution("d-1", &stake, 10, 100));
    assert_eq!(
        replay.map(|_| ()),
        Err(AccountingError::DuplicateEntryId("d-1".to_owned()))
    );
    let reuse = ledger.record_internal_transfer(reward_transfer("d-1", &stake, &vault, 1));
    assert_eq!(
        reuse.map(|_| ()),
        Err(AccountingError::DuplicateEntryId("d-1".to_owned()))
    );

    // Cash-flow overflow on a payout is a math error and changes nothing.
    ledger
        .record_distribution(reward_distribution("d-2", &stake, 10, 0))
        .expect("zero-value payout");
    ledger
        .record_distribution(DistributionRequest {
            value_base: U256::MAX - U256::from(100u64),
            ..reward_distribution("d-3", &stake, 10, 0)
        })
        .expect("huge payout");
    let before_overflow = snapshot(&ledger);
    let overflow = ledger.record_distribution(reward_distribution("d-4", &stake, 10, 1));
    assert!(
        matches!(overflow, Err(AccountingError::Math(_))),
        "{overflow:?}"
    );
    assert_eq!(snapshot(&ledger), before_overflow);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_claim_split_transfer_distribute_conserves_value_and_basis(
        claim_qty in 1u64..1_000_000_000_000,
        claim_value in 0u64..1_000_000_000_000,
        vault_weight in 1u128..10_000,
        paid_value in 0u64..2_000_000_000_000,
        end_mark in 0u64..2_000_000_000_000,
        method_idx in 0usize..3,
    ) {
        let method = COST_BASIS_METHODS.get(method_idx).copied().expect("index in range");
        let stake = PositionId::new("prop_stake").expect("id");
        let vault = PositionId::new("prop_vault").expect("id");
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        book_lot(&mut ledger, &stake, ("claim", REWARD), claim_qty, claim_value, CashFlowKind::YieldOrIncentiveClaim);

        let [vault_leg, recipient_leg] = split_legs(claim_qty, [vault_weight, 10_000 - vault_weight]);
        assert_eq!(vault_leg + recipient_leg, claim_qty, "the split is exact");
        let mut moved = U256::ZERO;
        if vault_leg > 0 {
            moved = ledger
                .record_internal_transfer(TransferRequest {
                    specific_lot_id: specific_lot(method, "claim"),
                    ..reward_transfer("t", &stake, &vault, vault_leg)
                })
                .expect("transfer")
                .moved_cost_base;
            assert_eq!(ledger.cumulative_realized_pnl(), SignedU256::ZERO, "a transfer realises nothing");
        }
        let mut relieved = U256::ZERO;
        if recipient_leg > 0 {
            let paid = ledger
                .record_distribution(DistributionRequest {
                    specific_lot_id: specific_lot(method, "claim"),
                    ..reward_distribution("d", &stake, recipient_leg, paid_value)
                })
                .expect("distribution");
            relieved = paid.relieved_cost_base;
            assert_eq!(
                ledger.cumulative_realized_pnl(),
                SignedU256::from_diff(U256::from(paid_value), relieved),
                "only the move since the claim is realised"
            );
        }

        assert_eq!(moved + relieved, U256::from(claim_value), "the legs' bases sum to the claim's");
        assert_eq!(ledger.remaining_cost_basis_for_position(&vault).expect("vault"), moved);
        assert_eq!(ledger.remaining_cost_basis_for_position(&stake).expect("stake"), U256::ZERO);
        assert!(
            ledger.verify_pnl_conservation(U256::ZERO, U256::from(end_mark)).expect("conservation"),
            "{method:?}: claim, split, transfer and distribution must conserve PnL"
        );
    }
}

// --- Lot identity and lineage across transfers (PR-09 review) --------------------------------

/// Moves `quantity` of `REWARD` from `from` to `to` at `at`, naming `specific_lot_id` if given.
fn move_reward(
    ledger: &mut LotLedger,
    transfer_id: &str,
    (from, to): (&PositionId, &PositionId),
    quantity: u64,
    specific_lot_id: Option<String>,
) -> TransferResult {
    ledger
        .record_internal_transfer(TransferRequest {
            specific_lot_id,
            ..reward_transfer(transfer_id, from, to, quantity)
        })
        .expect("fixture transfer")
}

/// Two lots acquired in one block keep their order through a round trip: moving the first out and
/// back must not put it behind the second (review P1-1).
#[test]
fn lot_ledger_round_trip_keeps_the_order_of_lots_acquired_in_one_block() {
    let a = PositionId::new("same_block_a").expect("id");
    let b = PositionId::new("same_block_b").expect("id");
    let seeded = || {
        let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
        acquire_reward_at(&mut ledger, &a, "first", 100, 1, 10);
        acquire_reward_at(&mut ledger, &a, "second", 100, 1, 30);
        ledger
    };
    let without_transfers = sell_reward(&mut seeded(), &a, 1, 50, None);
    assert_eq!(without_transfers.relieved_cost_base, U256::from(10u64));

    let mut ledger = seeded();
    move_reward(&mut ledger, "t1", (&a, &b), 1, None);
    move_reward(&mut ledger, "t2", (&b, &a), 1, None);
    let after_round_trip = sell_reward(&mut ledger, &a, 1, 50, None);
    assert_eq!(
        (
            after_round_trip.relieved_cost_base,
            after_round_trip.realized_pnl_base
        ),
        (
            without_transfers.relieved_cost_base,
            without_transfers.realized_pnl_base
        ),
        "the lot acquired first in the block is still relieved first"
    );
}

/// A weighted-average transfer moves every lot with its own acquisition date and quantity, and
/// spreads the pool's basis over them (review P1-2).
#[test]
fn lot_ledger_weighted_average_transfer_keeps_each_lots_acquisition_date() {
    let a = PositionId::new("average_a").expect("id");
    let b = PositionId::new("average_b").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::WeightedAverage);
    acquire_reward_at(&mut ledger, &a, "early", 10, 1, 10);
    acquire_reward_at(&mut ledger, &a, "late", 20, 1, 30);

    let moved = move_reward(&mut ledger, "t1", (&a, &b), 2, None);
    assert_eq!(moved.moved_cost_base, U256::from(40u64));
    assert_eq!(
        lots_of(&ledger, &b),
        [
            (
                "t1/early".to_owned(),
                10,
                U256::from(1u64),
                U256::from(20u64)
            ),
            (
                "t1/late".to_owned(),
                20,
                U256::from(1u64),
                U256::from(20u64)
            ),
        ],
        "each unit keeps its acquisition date and carries the average cost"
    );
}

/// Slices of one lot that a round trip through an empty position splits are relieved against
/// their combined basis once they are reunited, as if they had never moved (review P2-1).
/// `lot_ledger_round_trip_through_a_slice_of_the_same_acquisition_conserves_only_the_total` covers
/// a position that already holds a slice of the lot.
#[test]
fn lot_ledger_partial_round_trip_relieves_the_reunited_lot_against_its_whole_basis() {
    let a = PositionId::new("reunite_a").expect("id");
    let b = PositionId::new("reunite_b").expect("id");
    for method in [CostBasisMethod::Fifo, CostBasisMethod::SpecificId] {
        let seeded = || {
            let mut ledger = LotLedger::new(BASE_CURRENCY, method);
            acquire_reward_at(&mut ledger, &a, "lot", 100, 5, 2);
            ledger
        };
        let mut plain = seeded();
        let without_transfers = sell_reward(&mut plain, &a, 3, 3, specific_lot(method, "lot"));
        assert_eq!(without_transfers.relieved_cost_base, U256::from(1u64));

        let mut ledger = seeded();
        move_reward(&mut ledger, "t1", (&a, &b), 2, specific_lot(method, "lot"));
        move_reward(
            &mut ledger,
            "t2",
            (&b, &a),
            2,
            specific_lot(method, "t1/lot"),
        );
        assert_eq!(
            lots_of(&ledger, &a),
            [("lot".to_owned(), 100, U256::from(5u64), U256::from(2u64))],
            "{method:?}: the returning slice rejoins its lot"
        );
        let after_round_trip = sell_reward(&mut ledger, &a, 3, 3, specific_lot(method, "lot"));
        assert_eq!(
            (
                after_round_trip.relieved_cost_base,
                after_round_trip.realized_pnl_base
            ),
            (
                without_transfers.relieved_cost_base,
                without_transfers.realized_pnl_base
            ),
            "{method:?}: ⌊2·3/5⌋ = 1, as without the round trip"
        );
        assert_eq!(lots_of(&ledger, &a), lots_of(&plain, &a));
    }
}

/// Weighted-average relief keeps every lot under its own id, so no synthetic id can collide with
/// an acquisition (review P2-2).
#[test]
fn lot_ledger_weighted_average_relief_keeps_lot_ids_unique() {
    let a = PositionId::new("average_ids").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::WeightedAverage);
    acquire_reward_at(&mut ledger, &a, "a", 100, 10, 100);
    acquire_reward_at(&mut ledger, &a, "b", 200, 10, 300);
    let sale = sell_reward(&mut ledger, &a, 5, 100, None);
    assert_eq!(sale.relieved_cost_base, U256::from(100u64), "⌊400·5/20⌋");
    acquire_reward_at(&mut ledger, &a, "weighted_avg_pool", 300, 1, 1);

    let ids: Vec<String> = lots_of(&ledger, &a)
        .into_iter()
        .map(|(lot_id, ..)| lot_id)
        .collect();
    assert_eq!(
        ids,
        ["a", "b", "weighted_avg_pool"],
        "every open lot keeps the id it was acquired under"
    );
    assert_eq!(
        ledger.remaining_cost_basis_for_position(&a).expect("basis"),
        U256::from(301u64)
    );
}

/// The `PnL` identity holds when a claim's income offsets an equally large realised loss, even
/// though the loss and the unrealised loss together do not fit 256 bits (review P2-3).
#[test]
fn lot_ledger_pnl_identity_offsets_income_against_losses_without_overflow() {
    let pos = PositionId::new("identity_extremes").expect("id");
    let principal = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "claim".to_owned(),
            position_id: pos.clone(),
            asset: REWARD,
            timestamp_unix_secs: 100,
            quantity: U256::from(1u64),
            cost_base: U256::MAX,
            cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
        })
        .expect("claim worth U256::MAX");
    let sale = sell_reward(&mut ledger, &pos, 1, 0, None);
    assert_eq!(sale.realized_pnl_base, SignedU256::negative(U256::MAX));
    book_lot(
        &mut ledger,
        &pos,
        ("deposit", principal),
        1,
        1,
        CashFlowKind::ExternalDeposit,
    );

    // ΔNAV − CF = 0 − 1 = −1 and realised + unrealised + income = −MAX − 1 + MAX = −1.
    assert_eq!(
        ledger.verify_pnl_conservation(U256::ZERO, U256::ZERO),
        Ok(true),
        "the identity holds and its check must not overflow"
    );
    assert_eq!(
        ledger.verify_pnl_conservation(U256::from(1u64), U256::ZERO),
        Ok(false),
        "a wrong start NAV still breaks the identity"
    );
}

/// Under weighted average a slice leaves its position at that position's average cost, so a round
/// trip through a position holding a lot that stays there brings it back at that position's
/// average and leaves that lot at the same average, where FIFO brings it back at its own basis. Each
/// transfer moves exactly the basis it reports, so the ledger's total basis is conserved (PR-09
/// review, round 2).
#[test]
fn lot_ledger_weighted_average_round_trip_through_another_pool_comes_back_at_its_average() {
    let home = PositionId::new("average_home").expect("id");
    let transit = PositionId::new("average_transit").expect("id");
    // (method, basis the slice comes home with, basis the transit lot keeps)
    for (method, returned, kept) in [
        (CostBasisMethod::Fifo, 10u64, 30u64),
        (CostBasisMethod::WeightedAverage, 20, 20),
    ] {
        let seeded = || {
            let mut ledger = LotLedger::new(BASE_CURRENCY, method);
            acquire_reward_at(&mut ledger, &home, "home", 1, 1, 10);
            acquire_reward_at(&mut ledger, &transit, "transit", 2, 1, 30);
            ledger
        };
        let without_transfers = sell_reward(&mut seeded(), &home, 1, 100, None);
        assert_eq!(without_transfers.relieved_cost_base, U256::from(10u64));

        let mut ledger = seeded();
        let there = move_reward(&mut ledger, "t1", (&home, &transit), 1, None);
        let back = move_reward(&mut ledger, "t2", (&transit, &home), 1, None);
        assert_eq!(
            (there.moved_cost_base, back.moved_cost_base),
            (U256::from(10u64), U256::from(returned)),
            "{method:?}: each transfer moves the basis the source relieves"
        );
        assert_eq!(
            lots_of(&ledger, &home),
            [(
                "t2/t1/home".to_owned(),
                1,
                U256::from(1u64),
                U256::from(returned)
            )],
            "{method:?}: the slice is home with its date"
        );
        assert_eq!(
            lots_of(&ledger, &transit),
            [("transit".to_owned(), 2, U256::from(1u64), U256::from(kept))],
            "{method:?}: the transit position's own lot"
        );
        assert_eq!(
            ledger.total_remaining_cost_basis(),
            Ok(U256::from(40u64)),
            "{method:?}: the ledger's total basis is conserved"
        );
        assert_eq!(
            sell_reward(&mut ledger, &home, 1, 100, None).relieved_cost_base,
            U256::from(returned),
            "{method:?}: the next sale at home relieves the basis the slice came back with"
        );
    }
}

/// Under `SpecificId` a slice that rejoins its lot keeps the lot's id, but a lot that left its
/// position entirely comes back as a new lot under the transfer's derived name. `open_lot_of`
/// finds it from the slice's acquisition, and named that way it relieves what the original lot
/// would have (PR-09 review, round 2).
#[test]
fn lot_ledger_specific_id_full_round_trip_reopens_the_lot_under_its_derived_name() {
    let a = PositionId::new("specific_home").expect("id");
    let b = PositionId::new("specific_away").expect("id");
    let x = |id: &str| Some(id.to_owned());
    let seeded = || {
        let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::SpecificId);
        acquire_reward_at(&mut ledger, &a, "x", 100, 5, 10);
        ledger
    };
    let without_transfers = sell_reward(&mut seeded(), &a, 5, 50, x("x"));

    let mut partial = seeded();
    move_reward(&mut partial, "t1", (&a, &b), 2, x("x"));
    move_reward(&mut partial, "t2", (&b, &a), 2, x("t1/x"));
    assert_eq!(
        lots_of(&partial, &a),
        [("x".to_owned(), 100, U256::from(5u64), U256::from(10u64))],
        "a slice that rejoins its lot keeps the lot's id"
    );

    let mut full = seeded();
    move_reward(&mut full, "t1", (&a, &b), 5, x("x"));
    let back = move_reward(&mut full, "t2", (&b, &a), 5, x("t1/x"));
    let named_x = full.record_disposal(&DisposalRequest {
        position_id: a.clone(),
        asset: REWARD,
        timestamp_unix_secs: 9_000,
        quantity: U256::from(5u64),
        proceeds_base: U256::from(50u64),
        specific_lot_id: x("x"),
        cash_flow_kind: CashFlowKind::ExternalWithdrawal,
    });
    assert_eq!(
        named_x,
        Err(AccountingError::UnknownLotId("x".to_owned())),
        "the lot left its position entirely, so its id is gone"
    );
    let slice = back.consumed_lots.first().expect("one slice");
    let returned = full
        .open_lot_of(&a, REWARD, slice.acquisition_seq)
        .expect("the acquisition is home again");
    assert_eq!(
        returned.lot_id, "t2/t1/x",
        "the derived name of the move home"
    );
    let returned_id = returned.lot_id.clone();
    let after_round_trip = sell_reward(&mut full, &a, 5, 50, Some(returned_id));
    assert_eq!(
        (
            after_round_trip.relieved_cost_base,
            after_round_trip.realized_pnl_base
        ),
        (
            without_transfers.relieved_cost_base,
            without_transfers.realized_pnl_base
        ),
        "named by its new id, the lot relieves what it did before the round trip"
    );
}

/// A slice that rejoins its lot opens none, yet the transfer still books its `TransferIn` entry
/// for the destination (PR-09 review, round 2).
#[test]
fn lot_ledger_transfer_in_entry_books_a_slice_that_rejoins_its_lot() {
    let a = PositionId::new("rejoin_home").expect("id");
    let b = PositionId::new("rejoin_away").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    acquire_reward_at(&mut ledger, &a, "x", 100, 5, 50);
    move_reward(&mut ledger, "t1", (&a, &b), 2, None);
    move_reward(&mut ledger, "t2", (&b, &a), 2, None);

    assert_eq!(
        lots_of(&ledger, &a),
        [("x".to_owned(), 100, U256::from(5u64), U256::from(50u64))],
        "the slice rejoined its lot"
    );
    assert!(lots_of(&ledger, &b).is_empty(), "nothing is left away");
    let entry = ledger.journal().last().expect("journal entry");
    assert_eq!(
        (
            entry.operation,
            entry.position_id.as_ref(),
            entry.entry_id.as_deref()
        ),
        (LedgerOperation::TransferIn, Some(&a), Some("t2")),
        "the destination leg is journaled"
    );
}

/// A round trip through a position that already holds a slice of the same acquisition can shift
/// basis between positions: the returning slice leaves the lot it joined there at that lot's basis
/// pro rata, rounded down. The total basis, and each acquisition's, is conserved, and once every
/// slice is home the lot is whole again (PR-09 review, round 3, P2-2).
#[test]
fn lot_ledger_round_trip_through_a_slice_of_the_same_acquisition_conserves_only_the_total() {
    let a = PositionId::new("shared_transit_a").expect("id");
    let b = PositionId::new("shared_transit_b").expect("id");
    let units = |quantity: u64, basis: u64| (U256::from(quantity), U256::from(basis));
    for method in [CostBasisMethod::Fifo, CostBasisMethod::SpecificId] {
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        acquire_reward_at(&mut ledger, &a, "lot", 100, 3, 2);
        let pools = |ledger: &LotLedger| (pool_of(ledger, &a), pool_of(ledger, &b));

        move_reward(&mut ledger, "t1", (&a, &b), 1, specific_lot(method, "lot"));
        assert_eq!(
            pools(&ledger),
            (units(2, 2), units(1, 0)),
            "{method:?}: the first unit leaves at ⌊2·1/3⌋ = 0"
        );

        move_reward(&mut ledger, "t2", (&a, &b), 1, specific_lot(method, "lot"));
        move_reward(
            &mut ledger,
            "t3",
            (&b, &a),
            1,
            specific_lot(method, "t1/lot"),
        );
        assert_eq!(
            pools(&ledger),
            (units(2, 1), units(1, 1)),
            "{method:?}: the round trip's unit left at ⌊2·1/2⌋ = 1, joined b's unit and came \
             back at ⌊1·1/2⌋ = 0, so a unit of basis moved from a to b"
        );
        assert_eq!(
            ledger.total_remaining_cost_basis(),
            Ok(U256::from(2u64)),
            "{method:?}: the total basis is conserved"
        );

        move_reward(
            &mut ledger,
            "t4",
            (&b, &a),
            1,
            specific_lot(method, "t1/lot"),
        );
        assert_eq!(
            lots_of(&ledger, &a),
            [("lot".to_owned(), 100, U256::from(3u64), U256::from(2u64))],
            "{method:?}: with every slice home the lot is whole again"
        );
        assert!(
            lots_of(&ledger, &b).is_empty(),
            "{method:?}: nothing is away"
        );
    }
}

/// Lots moved by `lot_ledger_large_transfer_opens_unique_lot_ids_without_a_pairwise_scan`.
const MANY_LOTS: u64 = 100_000;

/// A weighted-average transfer of many lots into an empty position opens one lot per source lot,
/// each named `<transfer_id>/<source lot id>`, without comparing the ids it opens pairwise (PR-09
/// review, round 3, P2-4): source lot ids are unique within their position and one transfer id
/// prefixes them all. That pairwise scan made `MANY_LOTS²/2` (5 billion) lot-key comparisons and
/// took minutes in a debug build, against well under a second without it; the bound sits between
/// the two. It guards against that check only: each opened lot is still inserted at its place in
/// the destination queue, which costs little here because the destination starts empty.
#[test]
fn lot_ledger_large_transfer_opens_unique_lot_ids_without_a_pairwise_scan() {
    let a = PositionId::new("many_lots_home").expect("id");
    let b = PositionId::new("many_lots_away").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::WeightedAverage);
    for index in 0..MANY_LOTS {
        acquire_reward_at(&mut ledger, &a, &format!("l{index}"), index, 1, 3);
    }

    let started = Instant::now();
    let moved = move_reward(&mut ledger, "t", (&a, &b), MANY_LOTS, None);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "moving {MANY_LOTS} lots took {elapsed:?}: the opened ids are compared pairwise again"
    );

    assert_eq!(moved.moved_cost_base, U256::from(3 * MANY_LOTS));
    assert!(lots_of(&ledger, &a).is_empty(), "every lot moved");
    let opened: Vec<String> = lots_of(&ledger, &b)
        .into_iter()
        .map(|(lot_id, ..)| lot_id)
        .collect();
    let expected: Vec<String> = (0..MANY_LOTS).map(|index| format!("t/l{index}")).collect();
    assert_eq!(opened, expected, "one derived id per source lot, in order");
    assert_lot_identity(&ledger);
    assert_eq!(
        ledger.remaining_cost_basis_for_position(&b),
        Ok(U256::from(3 * MANY_LOTS)),
        "the destination holds the whole basis"
    );
}

/// FIFO relieves lots in order of acquisition time, not of booking: an acquisition booked after
/// a later-dated one is relieved first (PR-09 review, round 3, P1).
#[test]
fn lot_ledger_fifo_relieves_a_backdated_acquisition_first() {
    let a = PositionId::new("backdated").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::Fifo);
    acquire_reward_at(&mut ledger, &a, "late", 200, 1, 90);
    acquire_reward_at(&mut ledger, &a, "early", 100, 1, 10);
    assert_eq!(
        lots_of(&ledger, &a),
        [
            ("early".to_owned(), 100, U256::from(1u64), U256::from(10u64)),
            ("late".to_owned(), 200, U256::from(1u64), U256::from(90u64)),
        ],
        "the backdated lot takes its place by acquisition time"
    );

    let sale = sell_reward(&mut ledger, &a, 1, 100, None);
    assert_eq!(
        (sale.relieved_cost_base, sale.realized_pnl_base),
        (U256::from(10u64), SignedU256::positive(U256::from(90u64))),
        "the lot acquired first is relieved first, whatever the booking order"
    );
    let relieved: Vec<&str> = sale
        .consumed_lots
        .iter()
        .map(|slice| slice.lot_id.as_str())
        .collect();
    assert_eq!(relieved, ["early"]);
}

/// Acquisitions booked in time order, as a block-order replay books them, with sales in between:
/// `(acquisition or sale, seconds since the previous booking, quantity, basis, share sold in
/// bps)`.
type BookingSeed = (bool, u64, u64, u64, u64);

/// What one sale relieves: `(relieved basis, realised PnL, (lot id, quantity, basis) per slice)`.
type ModelRelief = (U256, SignedU256, Vec<(String, U256, U256)>);

/// Reference model of a ledger booked in time order, as the ledger behaved before lots took
/// their place by acquisition time: units leave in booking order, `Fifo` splitting a lot's basis
/// pro rata rounded down, `WeightedAverage` relieving `⌊pool basis · quantity / pool quantity⌋`.
/// It shares no code with the ledger.
#[derive(Default)]
struct BookingOrderModel {
    /// Open lots in booking order: `(lot id, quantity, basis)`.
    lots: std::collections::VecDeque<(String, U256, U256)>,
    /// Basis of all open lots together.
    pool_basis: U256,
}

impl BookingOrderModel {
    fn held(&self) -> U256 {
        self.lots.iter().fold(U256::ZERO, |sum, lot| sum + lot.1)
    }

    fn acquire(&mut self, lot_id: String, quantity: u64, basis: u64) {
        self.lots
            .push_back((lot_id, U256::from(quantity), U256::from(basis)));
        self.pool_basis += U256::from(basis);
    }

    fn sell(&mut self, method: CostBasisMethod, quantity: U256, proceeds: U256) -> ModelRelief {
        let held = self.held();
        let mut slices = Vec::new();
        let mut outstanding = quantity;
        while !outstanding.is_zero() {
            let front = self
                .lots
                .front_mut()
                .expect("the model holds the sold quantity");
            if front.1 <= outstanding {
                outstanding -= front.1;
                slices.push(self.lots.pop_front().expect("front lot"));
            } else {
                let basis = front.2 * outstanding / front.1;
                front.1 -= outstanding;
                front.2 -= basis;
                slices.push((front.0.clone(), outstanding, basis));
                outstanding = U256::ZERO;
            }
        }
        let relieved = if method == CostBasisMethod::WeightedAverage {
            self.pool_basis * quantity / held
        } else {
            slices.iter().fold(U256::ZERO, |sum, slice| sum + slice.2)
        };
        self.pool_basis -= relieved;
        (relieved, SignedU256::from_diff(proceeds, relieved), slices)
    }
}

/// Books `bookings` in time order on a ledger and on [`BookingOrderModel`], then sells what is
/// left: every sale relieves the basis the model relieves from the same units (under `Fifo`, the
/// same basis from each lot).
fn check_booking_order(method: CostBasisMethod, bookings: &[BookingSeed]) {
    let a = PositionId::new("booking_order").expect("id");
    let mut ledger = LotLedger::new(BASE_CURRENCY, method);
    let mut model = BookingOrderModel::default();
    let mut clock = 1_000u64;
    let sell_both = |ledger: &mut LotLedger, model: &mut BookingOrderModel, quantity: U256| {
        let proceeds = quantity * U256::from(2u64);
        let sale = ledger
            .record_disposal(&DisposalRequest {
                position_id: a.clone(),
                asset: REWARD,
                timestamp_unix_secs: 9_000,
                quantity,
                proceeds_base: proceeds,
                specific_lot_id: None,
                cash_flow_kind: CashFlowKind::ExternalWithdrawal,
            })
            .expect("sale of an open quantity");
        let (relieved, pnl, slices) = model.sell(method, quantity, proceeds);
        assert_eq!(
            (sale.relieved_cost_base, sale.realized_pnl_base),
            (relieved, pnl),
            "{method:?}: the sale relieves what booking order relieves"
        );
        let units: Vec<(String, U256)> = sale
            .consumed_lots
            .iter()
            .map(|slice| (slice.lot_id.clone(), slice.quantity))
            .collect();
        let model_units: Vec<(String, U256)> = slices
            .iter()
            .map(|(lot_id, quantity, _)| (lot_id.clone(), *quantity))
            .collect();
        assert_eq!(
            units, model_units,
            "{method:?}: units leave in booking order"
        );
        if method == CostBasisMethod::Fifo {
            let bases: Vec<U256> = sale
                .consumed_lots
                .iter()
                .map(|slice| slice.cost_basis_relieved_base)
                .collect();
            let model_bases: Vec<U256> = slices.iter().map(|slice| slice.2).collect();
            assert_eq!(bases, model_bases, "FIFO relieves each lot's own basis");
        }
    };

    for (index, &(acquire, elapsed, quantity, basis, bps)) in bookings.iter().enumerate() {
        clock += elapsed;
        let held = model.held();
        if acquire || held.is_zero() {
            let lot_id = format!("l{index}");
            acquire_reward_at(&mut ledger, &a, &lot_id, clock, quantity, basis);
            model.acquire(lot_id, quantity, basis);
        } else {
            sell_both(&mut ledger, &mut model, share_of(held, bps));
        }
    }
    let held = model.held();
    if !held.is_zero() {
        sell_both(&mut ledger, &mut model, held);
    }
    assert_eq!(
        ledger.total_remaining_cost_basis(),
        Ok(U256::ZERO),
        "{method:?}: selling everything relieves all the basis"
    );
}

/// An acquisition of the round-trip property: `(home position, acquired at, quantity, basis)`.
type LotSeed = (usize, u64, u64, u64);

/// A transfer or sale of the round-trip property: `(position, destination, lot pick, share in
/// bps)`; a sale has no destination.
type StepSeed = (usize, usize, usize, u64);

/// A lot apart from its id, which a round trip may change: `(acquisition, acquired at, original
/// quantity, remaining quantity, basis)`.
type Lineage = (AcquisitionSeq, u64, U256, U256, U256);

/// A relief apart from lot ids: `(relieved basis, realised PnL, (acquisition, acquired at,
/// quantity, basis) per slice)`.
type ReliefLineage = (U256, SignedU256, Vec<(AcquisitionSeq, u64, U256, U256)>);

const fn lineage(lot: &TaxLot) -> Lineage {
    (
        lot.acquisition_seq,
        lot.acquired_unix_secs,
        lot.original_quantity,
        lot.remaining_quantity,
        lot.remaining_cost_base,
    )
}

fn relief_lineage(relief: &DisposalResult) -> ReliefLineage {
    let slices = relief
        .consumed_lots
        .iter()
        .map(|slice| {
            (
                slice.acquisition_seq,
                slice.acquired_unix_secs,
                slice.quantity,
                slice.cost_basis_relieved_base,
            )
        })
        .collect();
    (relief.relieved_cost_base, relief.realized_pnl_base, slices)
}

/// Open lots of `position_id`, in relief order (the ledger holds one asset here).
fn open_lots_of<'a>(ledger: &'a LotLedger, position_id: &PositionId) -> Vec<&'a TaxLot> {
    ledger
        .open_lots()
        .into_iter()
        .filter(|lot| &lot.position_id == position_id)
        .collect()
}

/// `bps` of `quantity`, at least one unit.
fn share_of(quantity: U256, bps: u64) -> U256 {
    (quantity * U256::from(bps) / U256::from(10_000u64)).max(U256::from(1u64))
}

/// What a step relieves from the `open` lots of one position: a share of them all, or under
/// `SpecificId` a share of the picked lot, named. `None` when nothing is open.
fn pick_relief(
    method: CostBasisMethod,
    open: &[&TaxLot],
    pick: usize,
    bps: u64,
) -> Option<(U256, Option<String>)> {
    if method == CostBasisMethod::SpecificId {
        let lot = open.get(pick.checked_rem(open.len())?)?;
        return Some((
            share_of(lot.remaining_quantity, bps),
            Some(lot.lot_id.clone()),
        ));
    }
    let total = open
        .iter()
        .fold(U256::ZERO, |sum, lot| sum + lot.remaining_quantity);
    (!total.is_zero()).then(|| (share_of(total, bps), None))
}

/// Every open lot id is unique within its `(position, asset)`, and no position holds two lots of
/// one acquisition.
fn assert_lot_identity(ledger: &LotLedger) {
    let lots = ledger.open_lots();
    let ids: BTreeSet<_> = lots
        .iter()
        .map(|lot| (&lot.position_id, lot.asset, lot.lot_id.as_str()))
        .collect();
    let acquisitions: BTreeSet<_> = lots
        .iter()
        .map(|lot| (&lot.position_id, lot.asset, lot.acquisition_seq))
        .collect();
    assert_eq!(ids.len(), lots.len(), "duplicate open lot id: {lots:?}");
    assert_eq!(
        acquisitions.len(),
        lots.len(),
        "two open lots of one acquisition in one position: {lots:?}"
    );
}

/// Moves `quantity` of `REWARD` and checks the move: nothing realised, no cash flow, the basis
/// kept, and every slice in the destination lot the result names.
fn move_and_check(
    ledger: &mut LotLedger,
    transfer_id: String,
    (from, to): (&PositionId, &PositionId),
    quantity: U256,
    specific_lot_id: Option<String>,
) -> TransferResult {
    let totals = |ledger: &LotLedger| {
        (
            ledger.cumulative_realized_pnl(),
            ledger.cumulative_external_cashflow(),
            ledger.total_remaining_cost_basis().expect("basis"),
        )
    };
    let before = totals(ledger);
    let moved = ledger
        .record_internal_transfer(TransferRequest {
            transfer_id,
            from_position_id: from.clone(),
            to_position_id: to.clone(),
            asset: REWARD,
            timestamp_unix_secs: 1_000,
            quantity,
            specific_lot_id,
        })
        .expect("transfer of an open quantity");
    assert_eq!(totals(ledger), before, "a transfer realises nothing");
    let slices_basis = moved.consumed_lots.iter().fold(U256::ZERO, |sum, slice| {
        sum + slice.cost_basis_relieved_base
    });
    assert_eq!(
        moved.moved_cost_base, slices_basis,
        "the moved basis is the slices' basis"
    );
    for slice in &moved.consumed_lots {
        let arrived = ledger.open_lot_of(to, REWARD, slice.acquisition_seq);
        assert!(
            arrived.is_some_and(|lot| lot.acquired_unix_secs == slice.acquired_unix_secs),
            "slice {slice:?} has no lot of its acquisition in {to}"
        );
    }
    assert_lot_identity(ledger);
    moved
}

/// Positions of the round-trip property; lots live in the first two.
fn round_trip_positions() -> [PositionId; 3] {
    ["round_trip_a", "round_trip_b", "round_trip_c"].map(|id| PositionId::new(id).expect("id"))
}

/// Moves every open lot that is away from its home back there, one lot at a time.
fn bring_every_slice_home(
    ledger: &mut LotLedger,
    positions: &[PositionId; 3],
    home_of: &[usize],
    transfers: &mut usize,
) {
    for (away, position) in positions.iter().enumerate() {
        let strays: Vec<(String, AcquisitionSeq, U256)> = open_lots_of(ledger, position)
            .into_iter()
            .map(|lot| {
                (
                    lot.lot_id.clone(),
                    lot.acquisition_seq,
                    lot.remaining_quantity,
                )
            })
            .collect();
        for (lot_id, acquisition, quantity) in strays {
            let index = usize::try_from(acquisition.get()).expect("index fits usize");
            let home = *home_of.get(index).expect("every lot has a home");
            if home != away {
                *transfers += 1;
                let route = (position, positions.get(home).expect("home in range"));
                let specific = specific_lot(ledger.method(), &lot_id);
                move_and_check(ledger, format!("t{transfers}"), route, quantity, specific);
            }
        }
    }
}

/// Sells the same share of `at` on both ledgers, naming under `SpecificId` the same acquisition
/// (by its own id on each ledger), and checks that both sales relieve the same.
fn sell_on_both(
    (plain, travelled): (&mut LotLedger, &mut LotLedger),
    at: &PositionId,
    pick: usize,
    bps: u64,
) {
    let method = plain.method();
    let plain_open = open_lots_of(plain, at);
    let Some((quantity, plain_lot)) = pick_relief(method, &plain_open, pick, bps) else {
        return;
    };
    let travelled_lot = plain_lot.as_ref().map(|plain_id| {
        let acquisition = plain_open
            .iter()
            .find(|lot| &lot.lot_id == plain_id)
            .expect("picked lot is open")
            .acquisition_seq;
        open_lots_of(travelled, at)
            .into_iter()
            .find(|lot| lot.acquisition_seq == acquisition)
            .expect("the acquisition is home again")
            .lot_id
            .clone()
    });
    let sell = |ledger: &mut LotLedger, specific_lot_id| {
        ledger
            .record_disposal(&DisposalRequest {
                position_id: at.clone(),
                asset: REWARD,
                timestamp_unix_secs: 2_000,
                quantity,
                proceeds_base: quantity * U256::from(3u64),
                specific_lot_id,
                cash_flow_kind: CashFlowKind::ExternalWithdrawal,
            })
            .expect("sale of an open quantity")
    };
    let expected = sell(plain, plain_lot);
    let actual = sell(travelled, travelled_lot);
    assert_eq!(
        relief_lineage(&actual),
        relief_lineage(&expected),
        "{method:?}: transfers changed a later sale"
    );
    assert_lot_identity(travelled);
}

/// Books `lots` in their homes, moves them around with `moves`, brings every slice home, then
/// sells with `sales`: every sale must relieve what it relieves on a ledger that never moved.
fn check_round_trips(
    method: CostBasisMethod,
    lots: &[LotSeed],
    moves: &[StepSeed],
    sales: &[StepSeed],
) {
    let positions = round_trip_positions();
    let position = |index: usize| {
        positions
            .get(index % positions.len())
            .expect("index in range")
    };
    // FIFO and weighted average cannot name a lot, so every lot shares one home they all return to.
    let homes = if method == CostBasisMethod::SpecificId {
        2
    } else {
        1
    };

    let mut plain = LotLedger::new(BASE_CURRENCY, method);
    let mut home_of = Vec::with_capacity(lots.len());
    for (index, &(home, at, quantity, cost)) in lots.iter().enumerate() {
        let home = home % homes;
        acquire_reward_at(
            &mut plain,
            position(home),
            &format!("l{index}"),
            at,
            quantity,
            cost,
        );
        home_of.push(home);
    }
    let mut travelled = plain.clone();
    let mut transfers = 0usize;
    for &(from, to, pick, bps) in moves {
        let (from, to) = (position(from), position(to));
        let open = open_lots_of(&travelled, from);
        if let Some((quantity, specific)) = pick_relief(method, &open, pick, bps)
            && from != to
        {
            transfers += 1;
            let transfer_id = format!("t{transfers}");
            move_and_check(&mut travelled, transfer_id, (from, to), quantity, specific);
        }
    }
    bring_every_slice_home(&mut travelled, &positions, &home_of, &mut transfers);

    for &(at, _, pick, bps) in sales {
        sell_on_both(
            (&mut plain, &mut travelled),
            position(at % homes),
            pick,
            bps,
        );
    }
    assert_eq!(
        travelled.cumulative_realized_pnl(),
        plain.cumulative_realized_pnl(),
        "{method:?}: transfers changed the realised PnL"
    );
    for position in &positions {
        let lineages = |ledger: &LotLedger| {
            open_lots_of(ledger, position)
                .into_iter()
                .map(lineage)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lineages(&travelled),
            lineages(&plain),
            "{method:?}: {position} holds other lots after the round trips"
        );
    }
}

/// `(quantity, basis)` of the lots `position_id` holds.
fn pool_of(ledger: &LotLedger, position_id: &PositionId) -> (U256, U256) {
    open_lots_of(ledger, position_id).into_iter().fold(
        (U256::ZERO, U256::ZERO),
        |(quantity, basis), lot| {
            (
                quantity + lot.remaining_quantity,
                basis + lot.remaining_cost_base,
            )
        },
    )
}

/// Every open lot carries its acquisition's date and quantity, and together the lots of each
/// acquisition hold all of its quantity and, unless the method re-averages, all of its basis.
fn assert_acquisitions_kept(ledger: &LotLedger, acquired: &[(u64, U256, U256)]) {
    let method = ledger.method();
    let mut held = vec![(U256::ZERO, U256::ZERO); acquired.len()];
    for lot in ledger.open_lots() {
        let index = usize::try_from(lot.acquisition_seq.get()).expect("index fits usize");
        let &(at, quantity, _) = acquired.get(index).expect("an acquisition");
        assert_eq!(
            (lot.acquired_unix_secs, lot.original_quantity),
            (at, quantity),
            "{method:?}: {lot:?} lost its acquisition's date or quantity"
        );
        let (held_quantity, held_basis) = held.get_mut(index).expect("an acquisition");
        *held_quantity += lot.remaining_quantity;
        *held_basis += lot.remaining_cost_base;
    }
    for (&(held_quantity, held_basis), &(_, quantity, basis)) in held.iter().zip(acquired) {
        assert_eq!(
            held_quantity, quantity,
            "{method:?}: an acquisition's quantity changed"
        );
        if method != CostBasisMethod::WeightedAverage {
            assert_eq!(
                held_basis, basis,
                "{method:?}: an acquisition's basis changed"
            );
        }
    }
}

/// Books `lots` across the round-trip positions, then makes `moves` among them. Every transfer
/// moves exactly the basis it reports from its source to its destination, which is the source's
/// average cost under weighted average, and keeps every acquisition whole; positions may hold
/// other acquisitions, so a weighted-average slice is re-averaged on its way.
fn check_transfers_move_their_basis(method: CostBasisMethod, lots: &[LotSeed], moves: &[StepSeed]) {
    let positions = round_trip_positions();
    let position = |index: usize| {
        positions
            .get(index % positions.len())
            .expect("index in range")
    };
    let mut ledger = LotLedger::new(BASE_CURRENCY, method);
    let mut acquired = Vec::with_capacity(lots.len());
    for (index, &(home, at, quantity, cost)) in lots.iter().enumerate() {
        acquire_reward_at(
            &mut ledger,
            position(home),
            &format!("l{index}"),
            at,
            quantity,
            cost,
        );
        acquired.push((at, U256::from(quantity), U256::from(cost)));
    }
    let total_basis = ledger.total_remaining_cost_basis();

    for (step, &(from, to, pick, bps)) in moves.iter().enumerate() {
        let (from, to) = (position(from), position(to));
        let open = open_lots_of(&ledger, from);
        let Some((quantity, specific)) = pick_relief(method, &open, pick, bps) else {
            continue;
        };
        if from == to {
            continue;
        }
        let before: Vec<(U256, U256)> = positions.iter().map(|p| pool_of(&ledger, p)).collect();
        let (source_quantity, source_basis) = pool_of(&ledger, from);
        let moved_basis = move_and_check(
            &mut ledger,
            format!("t{step}"),
            (from, to),
            quantity,
            specific,
        )
        .moved_cost_base;
        if method == CostBasisMethod::WeightedAverage {
            assert_eq!(
                moved_basis,
                source_basis * quantity / source_quantity,
                "a weighted-average transfer moves the source's average cost"
            );
        }
        for (position, &(pool_quantity, pool_basis)) in positions.iter().zip(&before) {
            let expected = if position == from {
                (pool_quantity - quantity, pool_basis - moved_basis)
            } else if position == to {
                (pool_quantity + quantity, pool_basis + moved_basis)
            } else {
                (pool_quantity, pool_basis)
            };
            assert_eq!(
                pool_of(&ledger, position),
                expected,
                "{method:?}: {position} must change by exactly the transfer"
            );
        }
        assert_eq!(
            ledger.total_remaining_cost_basis(),
            total_basis,
            "{method:?}: a transfer keeps the ledger's total basis"
        );
        assert_acquisitions_kept(&ledger, &acquired);
    }
}

/// A ledger with `lots` booked across the round-trip positions and `moves` made among them.
fn ledger_after_moves(method: CostBasisMethod, lots: &[LotSeed], moves: &[StepSeed]) -> LotLedger {
    let positions = round_trip_positions();
    let position = |index: usize| {
        positions
            .get(index % positions.len())
            .expect("index in range")
    };
    let mut ledger = LotLedger::new(BASE_CURRENCY, method);
    for (index, &(home, at, quantity, cost)) in lots.iter().enumerate() {
        acquire_reward_at(
            &mut ledger,
            position(home),
            &format!("l{index}"),
            at,
            quantity,
            cost,
        );
    }
    for (step, &(from, to, pick, bps)) in moves.iter().enumerate() {
        let (from, to) = (position(from), position(to));
        let open = open_lots_of(&ledger, from);
        if let Some((quantity, specific)) = pick_relief(method, &open, pick, bps)
            && from != to
        {
            move_and_check(
                &mut ledger,
                format!("t{step}"),
                (from, to),
                quantity,
                specific,
            );
        }
    }
    ledger
}

/// Open lots of each round-trip position, lot ids aside.
fn holdings(ledger: &LotLedger) -> Vec<Vec<Lineage>> {
    round_trip_positions()
        .iter()
        .map(|position| {
            open_lots_of(ledger, position)
                .into_iter()
                .map(lineage)
                .collect()
        })
        .collect()
}

/// `(acquisition, quantity, basis)` of each slice a transfer moved.
fn moved_slices(moved: &TransferResult) -> Vec<(AcquisitionSeq, U256, U256)> {
    moved
        .consumed_lots
        .iter()
        .map(|slice| {
            (
                slice.acquisition_seq,
                slice.quantity,
                slice.cost_basis_relieved_base,
            )
        })
        .collect()
}

/// Books `lots` across the round-trip positions, makes `moves` among them, then sends a share
/// out of one position and back: when the position it passes through holds no lot of an
/// acquisition it moves (and under `Fifo` none relieved before them, so the way back takes exactly
/// what went out), every position holds the lots it held before the trip, lot ids aside. Returns
/// whether the trip qualified and ran.
fn check_round_trip_through_a_clear_position(
    method: CostBasisMethod,
    lots: &[LotSeed],
    moves: &[StepSeed],
    (from, to, pick, bps): StepSeed,
) -> bool {
    let positions = round_trip_positions();
    let position = |index: usize| {
        positions
            .get(index % positions.len())
            .expect("index in range")
    };
    let mut ledger = ledger_after_moves(method, lots, moves);
    // The trip passes through one of the two other positions.
    let (from, to) = (position(from), position(from + 1 + to % 2));
    let Some((quantity, specific)) = pick_relief(method, &open_lots_of(&ledger, from), pick, bps)
    else {
        return false;
    };
    let before = holdings(&ledger);
    let transit: Vec<(u64, AcquisitionSeq)> = open_lots_of(&ledger, to)
        .into_iter()
        .map(|lot| (lot.acquired_unix_secs, lot.acquisition_seq))
        .collect();
    let out = move_and_check(
        &mut ledger,
        "out".to_owned(),
        (from, to),
        quantity,
        specific,
    );
    let clear = out.consumed_lots.iter().all(|slice| {
        let place = (slice.acquired_unix_secs, slice.acquisition_seq);
        transit
            .iter()
            .all(|held| held.1 != place.1 && (method != CostBasisMethod::Fifo || *held > place))
    });
    if !clear {
        return false;
    }
    let back_lot = out.consumed_lots.first().and_then(|slice| {
        let arrived = ledger.open_lot_of(to, REWARD, slice.acquisition_seq)?;
        specific_lot(method, &arrived.lot_id)
    });
    let back = move_and_check(
        &mut ledger,
        "back".to_owned(),
        (to, from),
        quantity,
        back_lot,
    );
    assert_eq!(
        moved_slices(&back),
        moved_slices(&out),
        "{method:?}: the way back takes what went out"
    );
    assert_eq!(
        holdings(&ledger),
        before,
        "{method:?}: a round trip through a position holding none of its acquisitions moved basis"
    );
    true
}

/// An amount anywhere in `U256`, biased to the edges.
fn wide_amount() -> impl Strategy<Value = U256> {
    prop_oneof![
        Just(U256::ZERO),
        Just(U256::MAX),
        (0u64..1_000).prop_map(U256::from),
        any::<u64>().prop_map(|below| U256::MAX - U256::from(below)),
        any::<[u64; 4]>().prop_map(U256::from_limbs),
    ]
}

/// Books one step of the identity property on `ledger`: a claim, a deposit, a sale or a payout of
/// one unit of `amount`. A booking whose counters would leave 256 bits, or that finds nothing to
/// relieve, is refused and changes nothing.
fn book_extreme(ledger: &mut LotLedger, step: usize, kind: usize, amount: U256) {
    let pos = PositionId::new("identity_property").expect("id");
    let first_open = ledger.open_lots().first().map(|lot| lot.lot_id.clone());
    let specific_lot_id = (ledger.method() == CostBasisMethod::SpecificId)
        .then_some(first_open)
        .flatten();
    let acquire = |cash_flow_kind| AcquisitionRequest {
        lot_id: format!("lot-{step}"),
        position_id: pos.clone(),
        asset: REWARD,
        timestamp_unix_secs: 100,
        quantity: U256::from(1u64),
        cost_base: amount,
        cash_flow_kind,
    };
    let booked = match kind {
        0 => ledger.record_acquisition(acquire(CashFlowKind::YieldOrIncentiveClaim)),
        1 => ledger.record_acquisition(acquire(CashFlowKind::ExternalDeposit)),
        2 => ledger
            .record_disposal(&DisposalRequest {
                position_id: pos.clone(),
                asset: REWARD,
                timestamp_unix_secs: 200,
                quantity: U256::from(1u64),
                proceeds_base: amount,
                specific_lot_id,
                cash_flow_kind: CashFlowKind::ExternalWithdrawal,
            })
            .map(|_| ()),
        _ => ledger
            .record_distribution(DistributionRequest {
                distribution_id: format!("payout-{step}"),
                position_id: pos.clone(),
                asset: REWARD,
                timestamp_unix_secs: 200,
                quantity: U256::from(1u64),
                value_base: amount,
                recipient: RECIPIENT,
                specific_lot_id,
            })
            .map(|_| ()),
    };
    if let Err(refusal) = booked {
        assert!(
            matches!(
                refusal,
                AccountingError::Math(_) | AccountingError::InsufficientLotQuantity { .. }
            ),
            "unexpected refusal {refusal:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Internal transfers that bring every slice home change no later relief, realised `PnL` or
    /// open lot (lot ids aside), and never leave two open lots with one id. `Fifo` and
    /// `WeightedAverage` cannot name the lot to bring home, so their lots share one home and away
    /// positions hold only lots from there: under `WeightedAverage` a position holding lots that
    /// stay there would re-average a passing slice, which
    /// `prop_transfers_move_exactly_their_basis_between_positions` covers instead. Slices of one
    /// acquisition may meet away from home and shift basis between positions by integer rounding
    /// while some stay away
    /// (`lot_ledger_round_trip_through_a_slice_of_the_same_acquisition_conserves_only_the_total`);
    /// what this checks holds once every slice is home, because transfers conserve each
    /// acquisition's basis under `Fifo` and `SpecificId` and the home pool's under
    /// `WeightedAverage`.
    #[test]
    fn prop_transfer_round_trips_leave_later_relief_unchanged(
        method_idx in 0usize..3,
        lots in vec_of((0usize..2, 0u64..3, 1u64..1_000, 0u64..1_000), 1..6),
        moves in vec_of((0usize..3, 0usize..3, any::<usize>(), 1u64..=10_000), 0..10),
        sales in vec_of((0usize..2, 0usize..1, any::<usize>(), 1u64..=10_000), 1..4),
    ) {
        let method = COST_BASIS_METHODS.get(method_idx).copied().expect("index in range");
        check_round_trips(method, &lots, &moves, &sales);
    }

    /// Every transfer moves exactly the basis it reports, the source's average cost under
    /// `WeightedAverage`, from its source to its destination under every cost-basis method, also
    /// through positions holding other acquisitions, and keeps every acquisition's quantity, date
    /// and (except under `WeightedAverage`) basis.
    #[test]
    fn prop_transfers_move_exactly_their_basis_between_positions(
        method_idx in 0usize..3,
        lots in vec_of((0usize..3, 0u64..3, 1u64..1_000, 0u64..1_000), 1..6),
        moves in vec_of((0usize..3, 0usize..3, any::<usize>(), 1u64..=10_000), 1..12),
    ) {
        let method = COST_BASIS_METHODS.get(method_idx).copied().expect("index in range");
        check_transfers_move_their_basis(method, &lots, &moves);
    }

    /// Acquisitions booked in time order, many in one second, are relieved in booking order:
    /// ordering lots by acquisition time changes nothing for such a ledger.
    #[test]
    fn prop_bookings_in_time_order_relieve_in_booking_order(
        average in any::<bool>(),
        bookings in vec_of((any::<bool>(), prop_oneof![Just(0u64), 0u64..3, 0u64..100], 1u64..1_000, 0u64..1_000, 1u64..=10_000), 1..24),
    ) {
        let method = if average { CostBasisMethod::WeightedAverage } else { CostBasisMethod::Fifo };
        check_booking_order(method, &bookings);
    }

    /// The `PnL` identity check never overflows on a ledger whose bookings fit 256 bits, however
    /// large its terms, and holds exactly when the start NAV of the fresh ledger is zero.
    #[test]
    fn prop_pnl_identity_never_overflows(
        method_idx in 0usize..3,
        steps in vec_of((0usize..4, wide_amount()), 1..12),
        start_nav in wide_amount(),
        end_nav in wide_amount(),
    ) {
        let method = COST_BASIS_METHODS.get(method_idx).copied().expect("index in range");
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        for (step, &(kind, amount)) in steps.iter().enumerate() {
            book_extreme(&mut ledger, step, kind, amount);
            assert_portfolio_basis(&ledger, ledger.open_lots(), end_nav);
        }
        assert_eq!(ledger.verify_pnl_conservation(U256::ZERO, end_nav), Ok(true));
        assert_eq!(
            ledger.verify_pnl_conservation(start_nav, end_nav),
            Ok(start_nav.is_zero()),
            "a fresh ledger's identity is off by exactly the start NAV"
        );
    }
}

/// Under `Fifo` and `SpecificId` a round trip through a position holding no slice of the
/// acquisitions it moves leaves every position's lots as they were (lot ids aside), also when the
/// positions hold other acquisitions and slices that moved before. A case with nothing to move,
/// or whose transit position holds a slice of a moved acquisition (or, under `Fifo`, a lot the way
/// back would relieve first), checks nothing, so the property also requires that at least 64 of
/// its 512 cases make the trip; about 200 do.
#[test]
fn prop_round_trip_through_a_clear_position_keeps_every_position() {
    let strategy = (
        any::<bool>(),
        vec_of((0usize..3, 0u64..3, 1u64..1_000, 0u64..1_000), 1..6),
        vec_of((0usize..3, 0usize..3, any::<usize>(), 1u64..=10_000), 0..8),
        (0usize..3, 0usize..3, any::<usize>(), 1u64..=10_000),
    );
    let trips = Cell::new(0u32);
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 512,
        source_file: Some(file!()),
        ..ProptestConfig::default()
    });
    runner
        .run(&strategy, |(specific, lots, moves, trip)| {
            let method = if specific {
                CostBasisMethod::SpecificId
            } else {
                CostBasisMethod::Fifo
            };
            if check_round_trip_through_a_clear_position(method, &lots, &moves, trip) {
                trips.set(trips.get().saturating_add(1));
            }
            Ok(())
        })
        .expect("a round trip through a clear position keeps every position");
    assert!(
        trips.get() >= 64,
        "only {} of 512 cases made a round trip through a clear position",
        trips.get()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_signed_u256_add_sub_roundtrip(a in -1_000_000_000i128..1_000_000_000i128, b in -1_000_000_000i128..1_000_000_000i128) {
        let sa = SignedU256::from_i128(a);
        let sb = SignedU256::from_i128(b);
        let sum = sa.checked_add(sb).expect("no overflow");
        let back = sum.checked_sub(sb).expect("no overflow");
        assert_eq!(back, sa);
        assert_eq!(sum.to_i128(), a.checked_add(b));
    }

    #[test]
    fn prop_fifo_cost_basis_conserved_across_partial_disposals(
        qty1 in 1u64..100_000u64,
        cost1 in 1u64..1_000_000u64,
        qty2 in 1u64..100_000u64,
        cost2 in 1u64..1_000_000u64,
        sell_frac_bps in 1u64..=10_000u64,
    ) {
        let base_usdc = AssetId::erc20(Chain::EthereumMainnet, USDC_MAINNET);
        let asset = AssetId::erc20(Chain::Base, WSTETH_BASE);
        let pos = PositionId::new("prop_pos").expect("id");

        let mut ledger = LotLedger::new(base_usdc, CostBasisMethod::Fifo);
        ledger.record_acquisition(AcquisitionRequest {
            lot_id: "l1".to_owned(),
            position_id: pos.clone(),
            asset,
            timestamp_unix_secs: 1_700_000_000,
            quantity: U256::from(qty1),
            cost_base: U256::from(cost1),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        }).expect("acq1");
        ledger.record_acquisition(AcquisitionRequest {
            lot_id: "l2".to_owned(),
            position_id: pos.clone(),
            asset,
            timestamp_unix_secs: 1_700_001_000,
            quantity: U256::from(qty2),
            cost_base: U256::from(cost2),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        }).expect("acq2");

        let total_qty = u128::from(qty1) + u128::from(qty2);
        let total_cost = u128::from(cost1) + u128::from(cost2);
        let sell_qty = ((total_qty * u128::from(sell_frac_bps)) / 10_000).max(1);
        let rem_qty = total_qty - sell_qty;

        let d1 = ledger.record_disposal(&DisposalRequest {
            position_id: pos.clone(),
            asset,
            timestamp_unix_secs: 1_700_002_000,
            quantity: U256::from(sell_qty),
            proceeds_base: U256::from(sell_qty * 2),
            specific_lot_id: None,
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        }).expect("disp1");

        let rem_cost = ledger.total_remaining_cost_basis().expect("rem cost");
        assert_eq!(d1.relieved_cost_base + rem_cost, U256::from(total_cost));

        if rem_qty > 0 {
            let d2 = ledger.record_disposal(&DisposalRequest {
                position_id: pos,
                asset,
                timestamp_unix_secs: 1_700_003_000,
                quantity: U256::from(rem_qty),
                proceeds_base: U256::from(rem_qty * 2),
                specific_lot_id: None,
                cash_flow_kind: CashFlowKind::ExternalWithdrawal,
            }).expect("disp2");
            assert_eq!(
                d1.relieved_cost_base + d2.relieved_cost_base,
                U256::from(total_cost),
                "full liquidation must relieve 100% of original cost basis with zero dust loss"
            );
            assert_eq!(ledger.total_remaining_cost_basis().expect("zero"), U256::ZERO);
        }
    }
}

#[test]
fn twr_aligns_end_of_period_cashflows_and_captures_full_exit_returns() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let t0 = 1_767_225_600u64;
    let day = 86_400u64;

    // 1. Full exit after +20% gain: 1000 -> grows to 1200, then full withdrawal -1200 -> c_nav = 0.
    let full_exit_gain = vec![
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 1, t0),
            onchain_mark_base: Some(U256::from(1_000u64)),
            swap_realizable_base: Some(U256::from(1_000u64)),
            external_cashflow_base: SignedU256::ZERO,
            principal_base: SignedU256::positive(U256::from(1_000u64)),
            native_yield_base: SignedU256::ZERO,
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 2, t0 + 30 * day),
            onchain_mark_base: Some(U256::ZERO),
            swap_realizable_base: Some(U256::ZERO),
            external_cashflow_base: SignedU256::negative(U256::from(1_200u64)),
            principal_base: SignedU256::ZERO,
            native_yield_base: SignedU256::positive(U256::from(200u64)),
            swap_fees_base: SignedU256::ZERO,
            incentives_base: SignedU256::ZERO,
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::ZERO,
            realized_pnl_base: SignedU256::positive(U256::from(200u64)),
            unrealized_pnl_base: SignedU256::ZERO,
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        },
    ];
    let exit_exp =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &full_exit_gain)
            .expect("full exit export");
    assert_eq!(
        exit_exp.summary.cumulative_twr_bps,
        Some(2_000),
        "full exit after +20% gain MUST report +2000 bps TWR (never skipped!)"
    );
    assert_eq!(
        exit_exp.summary.cumulative_mwr_bps,
        Some(2_000),
        "MWR must match +2000 bps on full exit"
    );

    // 2. Full exit after -50% loss: 1000 -> drops to 500, full withdrawal -500 -> c_nav = 0.
    let cp0 = full_exit_gain.first().expect("cp0");
    let cp1 = full_exit_gain.get(1).expect("cp1");
    let full_exit_loss = vec![
        cp0.clone(),
        HistoricalCheckpointInput {
            external_cashflow_base: SignedU256::negative(U256::from(500u64)),
            realized_pnl_base: SignedU256::negative(U256::from(500u64)),
            ..cp1.clone()
        },
    ];
    let loss_exp =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &full_exit_loss)
            .expect("full exit loss export");
    assert_eq!(loss_exp.summary.cumulative_twr_bps, Some(-5_000));
    assert_eq!(loss_exp.summary.max_drawdown_bps, 5_000);

    // 3. End-of-period deposit alignment with MWR: 1000 -> grows to 2000, then +1000 deposit => c_nav = 3000.
    let eop_deposit = vec![
        cp0.clone(),
        HistoricalCheckpointInput {
            block_ref: sample_block(Chain::Base, 2, t0 + 30 * day),
            onchain_mark_base: Some(U256::from(3_000u64)),
            swap_realizable_base: Some(U256::from(3_000u64)),
            external_cashflow_base: SignedU256::positive(U256::from(1_000u64)),
            principal_base: SignedU256::positive(U256::from(2_000u64)),
            ..cp1.clone()
        },
    ];
    let dep_exp =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &eop_deposit)
            .expect("eop deposit export");
    assert_eq!(
        dep_exp.summary.cumulative_twr_bps,
        Some(10_000),
        "TWR must match end-of-period +100% return"
    );
    assert_eq!(
        dep_exp.summary.cumulative_mwr_bps,
        Some(10_000),
        "MWR must match end-of-period +100% return"
    );
}

#[test]
fn insolvent_portfolio_tracks_deficit_and_classifies_critical_anomaly_or_trap() {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let policy = DualValuationPolicy::standard(Bps::new(200).expect("bps"), 5);
    let root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        receipt_asset: AssetId::erc20(Chain::Base, WETH_BASE),
        token_id: None,
    };

    // Gross mark = 1000, gross realizable = 600 (40% haircut), unrepaid debt = 1200 (insolvent!).
    let dv = make_simple_dv(base_weth, 1_000, 600, policy);
    let agg = aggregate_held_dual_valuations(
        base_weth,
        &[(&dv, CustodyNodeMode::Held)],
        U256::from(1_200u64),
        policy,
    )
    .expect("insolvent aggregation");
    assert_eq!(agg.onchain_mark_base.as_deref(), Some("0"));
    assert_eq!(agg.swap_realizable_base.as_deref(), Some("0"));
    assert_eq!(
        agg.inefficiency_gap_base.as_deref(),
        Some("400"),
        "gross exit haircut must not collapse to 0 when both net values saturate"
    );
    assert_eq!(
        agg.inefficiency_gap_bps,
        Some(10_000),
        "insolvent equity wipeout must never report 0 bps"
    );
    assert_eq!(
        agg.status,
        InefficiencyStatus::CriticalAnomalyOrTrap,
        "insolvent portfolio MUST classify as CriticalAnomalyOrTrap, never Nominal"
    );

    // ClaimGraph tracks mark and realizable insolvency deficits explicitly.
    let mut graph = ClaimGraph::new(base_weth);
    graph
        .upsert_claim(OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(1_000u64),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(1_000u64),
            realizable_value_base: U256::from(600u64),
        })
        .expect("claim");
    graph.add_liability(LiabilityClaim {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        risk_account: B256::ZERO,
        debt: Debt {
            asset: base_weth,
            raw: U256::from(1_200u64),
        },
        collateral_base: U256::from(1_000u64),
        debt_base: U256::from(1_200u64),
        health: Health::Ratio(Ratio::new(U256::from(8_333u64), U256::from(10_000u64)).expect("r")),
        debt_repayment_mode: DebtRepaymentMode::DeductFromGrossNav,
    });
    let nav = graph.compute_deduplicated_nav().expect("deduplicated nav");
    assert_eq!(nav.net_mark_base, U256::ZERO);
    assert_eq!(nav.net_realizable_base, U256::ZERO);
    assert_eq!(nav.mark_insolvency_deficit_base, U256::from(200u64));
    assert_eq!(nav.realizable_insolvency_deficit_base, U256::from(600u64));
    assert!(nav.is_insolvent());
    assert!(nav.has_mark_deficit());
    assert!(nav.has_realizable_deficit());
}

#[test]
fn signed_u256_to_i128_handles_i128_min_and_overflow() {
    let min_val = SignedU256::from_i128(i128::MIN);
    assert_eq!(min_val.to_i128(), Some(i128::MIN));

    let max_val = SignedU256::from_i128(i128::MAX);
    assert_eq!(max_val.to_i128(), Some(i128::MAX));

    let below_min = SignedU256::negative(U256::from(i128::MIN.unsigned_abs()) + U256::from(1u64));
    assert_eq!(below_min.to_i128(), None);
}

// =================================================================================================
// Permanent Differential Equivalence Tests:
// 1. Lazy epoch-tagged `WeightedAverage` & indexed `LotStorage` vs Eager `VecDeque` Reference
// 2. Incremental warm-started `compute_prefix_mwr_series` vs Cold Reference `compute_mwr_outcome_wide`
// =================================================================================================

/// Consumed slice returned by [`EagerRefLedger`].
struct RefSlice {
    lot_id: String,
    acquisition_seq: u64,
    acquired_unix_secs: u64,
    original_quantity: U256,
    quantity: U256,
    cost_base: U256,
}

/// Independent eager `VecDeque` reference ledger mirroring the pre-optimization `e892d2d`
/// specification (zero shared internals with `LotLedger`'s lazy spread or slot/tree storage).
#[derive(Clone)]
struct EagerRefLedger {
    method: CostBasisMethod,
    next_seq: u64,
    queues: BTreeMap<(PositionId, AssetId), std::collections::VecDeque<TaxLot>>,
}

impl EagerRefLedger {
    const fn new(method: CostBasisMethod) -> Self {
        Self {
            method,
            next_seq: 0,
            queues: BTreeMap::new(),
        }
    }

    fn spread_eager(lots: &mut [(U256, &mut U256)], total_qty: U256, total_cost: U256) {
        let mut cum = U256::ZERO;
        let mut spread = U256::ZERO;
        for (q, basis) in lots.iter_mut() {
            cum += *q;
            let through = hpm_accounting::checked_mul_div_u256_val(
                total_cost,
                cum,
                total_qty,
                hpm_kernel::Rounding::Down,
            )
            .expect("ref spread");
            **basis = through - spread;
            spread = through;
        }
    }

    fn acquire(&mut self, req: &AcquisitionRequest) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let lot = TaxLot {
            lot_id: req.lot_id.clone(),
            position_id: req.position_id.clone(),
            asset: req.asset,
            acquisition_seq: AcquisitionSeq::deserialize_from_u64_test(seq),
            acquired_unix_secs: req.timestamp_unix_secs,
            original_quantity: req.quantity,
            remaining_quantity: req.quantity,
            remaining_cost_base: req.cost_base,
        };
        let q = self
            .queues
            .entry((req.position_id.clone(), req.asset))
            .or_default();
        let place = q.partition_point(|open| {
            (open.acquired_unix_secs, open.acquisition_seq)
                < (lot.acquired_unix_secs, lot.acquisition_seq)
        });
        q.insert(place, lot);
    }

    fn relieve_fifo(
        q: &mut std::collections::VecDeque<TaxLot>,
        quantity: U256,
    ) -> (U256, Vec<RefSlice>) {
        let mut out = Vec::new();
        let mut rem = quantity;
        let mut total_cost = U256::ZERO;
        while !rem.is_zero() {
            let front = q.front_mut().expect("ref front");
            if front.remaining_quantity <= rem {
                let popped = q.pop_front().expect("pop");
                rem -= popped.remaining_quantity;
                total_cost += popped.remaining_cost_base;
                out.push(RefSlice {
                    lot_id: popped.lot_id,
                    acquisition_seq: popped.acquisition_seq.get(),
                    acquired_unix_secs: popped.acquired_unix_secs,
                    original_quantity: popped.original_quantity,
                    quantity: popped.remaining_quantity,
                    cost_base: popped.remaining_cost_base,
                });
            } else {
                let cost = hpm_accounting::checked_mul_div_u256_val(
                    front.remaining_cost_base,
                    rem,
                    front.remaining_quantity,
                    hpm_kernel::Rounding::Down,
                )
                .expect("pro rata");
                front.remaining_quantity -= rem;
                front.remaining_cost_base -= cost;
                total_cost += cost;
                out.push(RefSlice {
                    lot_id: front.lot_id.clone(),
                    acquisition_seq: front.acquisition_seq.get(),
                    acquired_unix_secs: front.acquired_unix_secs,
                    original_quantity: front.original_quantity,
                    quantity: rem,
                    cost_base: cost,
                });
                rem = U256::ZERO;
            }
        }
        (total_cost, out)
    }

    fn relieve_weighted_average(
        q: &mut std::collections::VecDeque<TaxLot>,
        quantity: U256,
    ) -> (U256, Vec<RefSlice>) {
        let pool_qty: U256 = q.iter().fold(U256::ZERO, |a, l| a + l.remaining_quantity);
        let pool_cost: U256 = q.iter().fold(U256::ZERO, |a, l| a + l.remaining_cost_base);
        let relieved_cost = hpm_accounting::checked_mul_div_u256_val(
            pool_cost,
            quantity,
            pool_qty,
            hpm_kernel::Rounding::Down,
        )
        .expect("wavg relief");
        let rem_pool_qty = pool_qty - quantity;
        let rem_pool_cost = pool_cost - relieved_cost;
        let mut out = Vec::new();
        let mut rem = quantity;
        while !rem.is_zero() {
            let front = q.front_mut().expect("ref front");
            if front.remaining_quantity <= rem {
                let popped = q.pop_front().expect("pop");
                rem -= popped.remaining_quantity;
                out.push(RefSlice {
                    lot_id: popped.lot_id,
                    acquisition_seq: popped.acquisition_seq.get(),
                    acquired_unix_secs: popped.acquired_unix_secs,
                    original_quantity: popped.original_quantity,
                    quantity: popped.remaining_quantity,
                    cost_base: U256::ZERO,
                });
            } else {
                front.remaining_quantity -= rem;
                out.push(RefSlice {
                    lot_id: front.lot_id.clone(),
                    acquisition_seq: front.acquisition_seq.get(),
                    acquired_unix_secs: front.acquired_unix_secs,
                    original_quantity: front.original_quantity,
                    quantity: rem,
                    cost_base: U256::ZERO,
                });
                rem = U256::ZERO;
            }
        }
        let mut slice_pairs: Vec<(U256, &mut U256)> = out
            .iter_mut()
            .map(|s| (s.quantity, &mut s.cost_base))
            .collect();
        Self::spread_eager(&mut slice_pairs, quantity, relieved_cost);
        if !rem_pool_qty.is_zero() {
            let mut rem_pairs: Vec<(U256, &mut U256)> = q
                .iter_mut()
                .map(|l| (l.remaining_quantity, &mut l.remaining_cost_base))
                .collect();
            Self::spread_eager(&mut rem_pairs, rem_pool_qty, rem_pool_cost);
        }
        (relieved_cost, out)
    }

    fn relieve_specific_id(
        q: &mut std::collections::VecDeque<TaxLot>,
        quantity: U256,
        target_id: &str,
    ) -> (U256, Vec<RefSlice>) {
        let idx = q
            .iter()
            .position(|l| l.lot_id == target_id)
            .expect("lot present");
        let lot = q.get_mut(idx).expect("lot");
        if lot.remaining_quantity == quantity {
            let popped = q.remove(idx).expect("remove");
            (
                popped.remaining_cost_base,
                vec![RefSlice {
                    lot_id: popped.lot_id,
                    acquisition_seq: popped.acquisition_seq.get(),
                    acquired_unix_secs: popped.acquired_unix_secs,
                    original_quantity: popped.original_quantity,
                    quantity: popped.remaining_quantity,
                    cost_base: popped.remaining_cost_base,
                }],
            )
        } else {
            let cost = hpm_accounting::checked_mul_div_u256_val(
                lot.remaining_cost_base,
                quantity,
                lot.remaining_quantity,
                hpm_kernel::Rounding::Down,
            )
            .expect("pro rata");
            lot.remaining_quantity -= quantity;
            lot.remaining_cost_base -= cost;
            (
                cost,
                vec![RefSlice {
                    lot_id: lot.lot_id.clone(),
                    acquisition_seq: lot.acquisition_seq.get(),
                    acquired_unix_secs: lot.acquired_unix_secs,
                    original_quantity: lot.original_quantity,
                    quantity,
                    cost_base: cost,
                }],
            )
        }
    }

    fn relieve(
        &mut self,
        pos: &PositionId,
        asset: AssetId,
        quantity: U256,
        specific_lot_id: Option<&str>,
    ) -> (U256, Vec<RefSlice>) {
        let q = self
            .queues
            .get_mut(&(pos.clone(), asset))
            .expect("ref queue");
        match self.method {
            CostBasisMethod::Fifo => Self::relieve_fifo(q, quantity),
            CostBasisMethod::WeightedAverage => Self::relieve_weighted_average(q, quantity),
            CostBasisMethod::SpecificId => {
                Self::relieve_specific_id(q, quantity, specific_lot_id.expect("specific id"))
            }
        }
    }

    fn transfer(
        &mut self,
        transfer_id: &str,
        from: &PositionId,
        to: &PositionId,
        asset: AssetId,
        quantity: U256,
        specific_lot_id: Option<&str>,
    ) -> (U256, Vec<RefSlice>) {
        let (moved, slices) = self.relieve(from, asset, quantity, specific_lot_id);
        let dst = self.queues.entry((to.clone(), asset)).or_default();
        for s in &slices {
            let seq_val = AcquisitionSeq::deserialize_from_u64_test(s.acquisition_seq);
            let place = dst.partition_point(|open| {
                (open.acquired_unix_secs, open.acquisition_seq) < (s.acquired_unix_secs, seq_val)
            });
            if let Some(existing) = dst.get_mut(place).filter(|l| l.acquisition_seq == seq_val) {
                existing.remaining_quantity += s.quantity;
                existing.remaining_cost_base += s.cost_base;
            } else {
                dst.insert(
                    place,
                    TaxLot {
                        lot_id: format!("{transfer_id}/{}", s.lot_id),
                        position_id: to.clone(),
                        asset,
                        acquisition_seq: seq_val,
                        acquired_unix_secs: s.acquired_unix_secs,
                        original_quantity: s.original_quantity,
                        remaining_quantity: s.quantity,
                        remaining_cost_base: s.cost_base,
                    },
                );
            }
        }
        (moved, slices)
    }

    fn open_lots_sorted(&self) -> Vec<TaxLot> {
        let mut all: Vec<TaxLot> = self
            .queues
            .values()
            .flat_map(|q| q.iter().cloned())
            .collect();
        all.sort_by(|a, b| {
            (
                a.acquired_unix_secs,
                &a.position_id,
                a.asset,
                a.acquisition_seq,
            )
                .cmp(&(
                    b.acquired_unix_secs,
                    &b.position_id,
                    b.asset,
                    b.acquisition_seq,
                ))
        });
        all
    }
}

trait AcquisitionSeqTestExt {
    fn deserialize_from_u64_test(seq: u64) -> Self;
}

impl AcquisitionSeqTestExt for AcquisitionSeq {
    fn deserialize_from_u64_test(seq: u64) -> Self {
        serde_json::from_str(&seq.to_string()).expect("AcquisitionSeq serde transparent")
    }
}

/// Independent checked sum, including a read error when the open basis exceeds 256 bits.
fn assert_portfolio_basis<'a>(
    ledger: &LotLedger,
    lots: impl IntoIterator<Item = &'a TaxLot>,
    nav: U256,
) {
    let basis = lots
        .into_iter()
        .try_fold(U256::ZERO, |sum, lot| {
            sum.checked_add(lot.remaining_cost_base)
        })
        .ok_or(AccountingError::Math(KernelMathError::Overflow));
    assert_eq!(
        ledger.total_remaining_cost_basis(),
        basis,
        "{:?} portfolio basis differs from open lots",
        ledger.method()
    );
    assert_eq!(
        ledger.unrealized_pnl_base(nav),
        basis.map(|cost| SignedU256::from_diff(nav, cost)),
        "{:?} unrealized PnL differs from NAV less open basis",
        ledger.method()
    );
}

fn assert_ledger_matches_eager_ref(actual: &LotLedger, expected: &EagerRefLedger, context: &str) {
    let actual_lots: Vec<TaxLot> = actual.open_lots().into_iter().cloned().collect();
    let expected_lots = expected.open_lots_sorted();
    assert_eq!(
        actual_lots, expected_lots,
        "{context}: open_lots() diverged from eager reference"
    );
    for lot in &expected_lots {
        let found = actual.open_lot_of(&lot.position_id, lot.asset, lot.acquisition_seq);
        assert_eq!(
            found,
            Some(lot),
            "{context}: open_lot_of({:?}, {:?}) diverged from eager reference",
            lot.position_id,
            lot.acquisition_seq
        );
    }
    let cloned = actual.clone();
    assert_portfolio_basis(&cloned, &expected_lots, U256::MAX);
    let cloned_lots: Vec<TaxLot> = cloned.open_lots().into_iter().cloned().collect();
    assert_eq!(
        cloned_lots, expected_lots,
        "{context}: cloned ledger open_lots() diverged"
    );
}

const fn xorshift64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn pick_relief_qty_and_lot(
    method: CostBasisMethod,
    q: &std::collections::VecDeque<TaxLot>,
    rng: &mut u64,
) -> (U256, Option<String>) {
    if method == CostBasisMethod::SpecificId {
        let pick =
            usize::try_from(xorshift64(rng) % u64::try_from(q.len()).expect("u64")).expect("usize");
        let target = q.get(pick).expect("lot");
        let take = if xorshift64(rng).is_multiple_of(3) {
            target.remaining_quantity
        } else {
            U256::from(1u64) + (U256::from(xorshift64(rng)) % target.remaining_quantity)
        };
        (take, Some(target.lot_id.clone()))
    } else {
        let avail: U256 = q.iter().fold(U256::ZERO, |a, l| a + l.remaining_quantity);
        let take = if xorshift64(rng).is_multiple_of(8) {
            avail
        } else {
            U256::from(1u64) + (U256::from(xorshift64(rng)) % avail)
        };
        (take, None)
    }
}

fn assert_slices_match_ref(
    consumed: &[hpm_accounting::ConsumedLot],
    expected: &[RefSlice],
    context: &str,
) {
    let act: Vec<_> = consumed
        .iter()
        .map(|c| {
            (
                c.lot_id.as_str(),
                c.acquisition_seq.get(),
                c.acquired_unix_secs,
                c.quantity,
                c.cost_basis_relieved_base,
            )
        })
        .collect();
    let exp: Vec<_> = expected
        .iter()
        .map(|s| {
            (
                s.lot_id.as_str(),
                s.acquisition_seq,
                s.acquired_unix_secs,
                s.quantity,
                s.cost_base,
            )
        })
        .collect();
    assert_eq!(act, exp, "{context}: consumed_lots mismatch");
}

fn run_differential_ledger_fuzz(method: CostBasisMethod, seed: u64, positions: &[&PositionId; 3]) {
    let mut actual = LotLedger::new(BASE_CURRENCY, method);
    let mut expected = EagerRefLedger::new(method);
    let mut rng = seed;

    for step in 0u64..180u64 {
        let op = xorshift64(&mut rng) % 10;
        let p_idx = usize::try_from(xorshift64(&mut rng) % 3).expect("idx");
        let pos = *positions.get(p_idx).expect("pos");

        if op < 4 {
            let ts = match xorshift64(&mut rng) % 3 {
                0 => 1_700_000_000u64 + step * 100,
                1 => 1_700_000_000u64.saturating_sub((xorshift64(&mut rng) % 50) * 100),
                _ => 1_700_000_000u64 + (xorshift64(&mut rng) % 40) * 100,
            };
            let req = AcquisitionRequest {
                lot_id: format!("lot-{step}"),
                position_id: pos.clone(),
                asset: REWARD,
                timestamp_unix_secs: ts,
                quantity: U256::from(1u64 + (xorshift64(&mut rng) % 500)),
                cost_base: U256::from(1u64 + (xorshift64(&mut rng) % 10_000)),
                cash_flow_kind: CashFlowKind::ExternalDeposit,
            };
            expected.acquire(&req);
            actual.record_acquisition(req).expect("acquire");
        } else if op < 7 {
            let Some(q) = expected.queues.get(&(pos.clone(), REWARD)) else {
                continue;
            };
            if q.is_empty() {
                continue;
            }
            let (qty, spec_id) = pick_relief_qty_and_lot(method, q, &mut rng);
            let (exp_cost, exp_slices) = expected.relieve(pos, REWARD, qty, spec_id.as_deref());
            let res = actual
                .record_disposal(&DisposalRequest {
                    position_id: pos.clone(),
                    asset: REWARD,
                    timestamp_unix_secs: 1_800_000_000 + step,
                    quantity: qty,
                    proceeds_base: qty * U256::from(7u64),
                    specific_lot_id: spec_id,
                    cash_flow_kind: CashFlowKind::ExternalWithdrawal,
                })
                .expect("dispose");
            assert_eq!(
                res.relieved_cost_base, exp_cost,
                "{method:?} step {step}: relieved_cost_base mismatch"
            );
            assert_slices_match_ref(
                &res.consumed_lots,
                &exp_slices,
                &format!("{method:?} dispose step {step}"),
            );
        } else {
            let dst_idx = (p_idx + 1 + usize::try_from(xorshift64(&mut rng) % 2).expect("d")) % 3;
            let dst = *positions.get(dst_idx).expect("dst");
            let Some(q) = expected.queues.get(&(pos.clone(), REWARD)) else {
                continue;
            };
            if q.is_empty() {
                continue;
            }
            let (qty, spec_id) = pick_relief_qty_and_lot(method, q, &mut rng);
            let tid = format!("tx-{step}");
            let (exp_moved, exp_slices) =
                expected.transfer(&tid, pos, dst, REWARD, qty, spec_id.as_deref());
            let moved = actual
                .record_internal_transfer(TransferRequest {
                    transfer_id: tid,
                    from_position_id: pos.clone(),
                    to_position_id: dst.clone(),
                    asset: REWARD,
                    timestamp_unix_secs: 1_800_000_000 + step,
                    quantity: qty,
                    specific_lot_id: spec_id,
                })
                .expect("transfer");
            assert_eq!(
                moved.moved_cost_base, exp_moved,
                "{method:?} step {step}: moved_cost_base mismatch"
            );
            assert_slices_match_ref(
                &moved.consumed_lots,
                &exp_slices,
                &format!("{method:?} transfer step {step}"),
            );
        }

        // Read the running total without materializing any pending weighted-average spread.
        assert_portfolio_basis(
            &actual,
            expected.queues.values().flatten(),
            U256::from(10_000),
        );
        if step.is_multiple_of(3) || step == 179 {
            assert_ledger_matches_eager_ref(&actual, &expected, &format!("{method:?} step {step}"));
        }
    }
}

/// Differential test exercising every tricky lazy-`WeightedAverage` & indexed-storage interaction:
/// - sequential reliefs without intermediate reads,
/// - post-relief acquisitions (including backdated front & middle acquisitions) keeping acquired basis,
/// - transfer-in rejoins into dirty participating lots (single AND multiple rejoins before relief),
/// - subsequent relief superseding prior pending spreads & rejoin deltas,
/// - full drains, clones, and `open_lot_of` / `open_lots` inspections across all 3 methods.
#[test]
fn differential_lazy_weighted_average_and_indexed_storage_match_eager_reference_bit_for_bit() {
    let pos_a = PositionId::new("diff_pos_a").expect("id");
    let pos_b = PositionId::new("diff_pos_b").expect("id");
    let pos_c = PositionId::new("diff_pos_c").expect("id");
    let positions = [&pos_a, &pos_b, &pos_c];
    for (method, seed) in [
        (CostBasisMethod::WeightedAverage, 0x51a7_9921_c0de_cafe),
        (CostBasisMethod::Fifo, 0x7711_3344_5566_7788),
        (CostBasisMethod::SpecificId, 0x99ab_cdef_1020_3040),
    ] {
        run_differential_ledger_fuzz(method, seed, &positions);
    }
}

fn verify_dirty_rejoin_within_u256_max_succeeds(pos_a: &PositionId, pos_b: &PositionId) {
    // `pool_cost(pos_b) + incoming > U256::MAX` (triggers conservative flush), while
    // `true_share(seq 0) + incoming < U256::MAX` -> MUST SUCCEED bit-exactly.
    let mut ledger = LotLedger::new(BASE_CURRENCY, CostBasisMethod::WeightedAverage);
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot0".to_owned(),
            position_id: pos_a.clone(),
            asset: REWARD,
            timestamp_unix_secs: 100,
            quantity: U256::from(4u64),
            cost_base: U256::from(400u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("acq 0");
    ledger
        .record_internal_transfer(TransferRequest {
            transfer_id: "t0".to_owned(),
            from_position_id: pos_a.clone(),
            to_position_id: pos_b.clone(),
            asset: REWARD,
            timestamp_unix_secs: 110,
            quantity: U256::from(3u64),
            specific_lot_id: None,
        })
        .expect("t0");
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot1".to_owned(),
            position_id: pos_b.clone(),
            asset: REWARD,
            timestamp_unix_secs: 200,
            quantity: U256::from(3u64),
            cost_base: U256::MAX - U256::from(400u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .expect("acq 1");
    ledger
        .record_disposal(&DisposalRequest {
            position_id: pos_b.clone(),
            asset: REWARD,
            timestamp_unix_secs: 210,
            quantity: U256::from(1u64),
            proceeds_base: U256::ZERO,
            specific_lot_id: None,
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        })
        .expect("dispose 1 from pos_b");
    let add_a = (U256::MAX / U256::from(5u64)) * U256::from(2u64);
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: "lot_a_big".to_owned(),
            position_id: pos_a.clone(),
            asset: REWARD,
            timestamp_unix_secs: 300,
            quantity: U256::from(1u64),
            cost_base: add_a,
            cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
        })
        .expect("acq a big");
    let moved = ledger
        .record_internal_transfer(TransferRequest {
            transfer_id: "t_rejoin_ok".to_owned(),
            from_position_id: pos_a.clone(),
            to_position_id: pos_b.clone(),
            asset: REWARD,
            timestamp_unix_secs: 310,
            quantity: U256::from(1u64),
            specific_lot_id: None,
        })
        .expect("rejoin whose true per-lot sum fits U256 must succeed");
    assert!(!moved.moved_cost_base.is_zero(), "moved non-zero basis");
}

fn verify_dirty_rejoin_exceeding_u256_max_fails_atomically(pos_a: &PositionId, pos_b: &PositionId) {
    let seventy_pct = (U256::MAX / U256::from(10u64)) * U256::from(7u64);
    let thirty_five_pct = (U256::MAX / U256::from(100u64)) * U256::from(35u64);
    let sixty_pct = (U256::MAX / U256::from(10u64)) * U256::from(6u64);
    let mut ovf = LotLedger::new(BASE_CURRENCY, CostBasisMethod::WeightedAverage);
    ovf.record_acquisition(AcquisitionRequest {
        lot_id: "s0".to_owned(),
        position_id: pos_a.clone(),
        asset: REWARD,
        timestamp_unix_secs: 100,
        quantity: U256::from(10u64),
        cost_base: seventy_pct,
        cash_flow_kind: CashFlowKind::ExternalDeposit,
    })
    .expect("acq s0");
    ovf.record_internal_transfer(TransferRequest {
        transfer_id: "t_move9".to_owned(),
        from_position_id: pos_a.clone(),
        to_position_id: pos_b.clone(),
        asset: REWARD,
        timestamp_unix_secs: 110,
        quantity: U256::from(9u64),
        specific_lot_id: None,
    })
    .expect("move 9");
    ovf.record_acquisition(AcquisitionRequest {
        lot_id: "b_pad".to_owned(),
        position_id: pos_b.clone(),
        asset: REWARD,
        timestamp_unix_secs: 200,
        quantity: U256::from(1u64),
        cost_base: thirty_five_pct,
        cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
    })
    .expect("b_pad");
    ovf.record_disposal(&DisposalRequest {
        position_id: pos_b.clone(),
        asset: REWARD,
        timestamp_unix_secs: 210,
        quantity: U256::from(1u64),
        proceeds_base: U256::ZERO,
        specific_lot_id: None,
        cash_flow_kind: CashFlowKind::ExternalWithdrawal,
    })
    .expect("dispose 1");
    ovf.record_acquisition(AcquisitionRequest {
        lot_id: "a_pad".to_owned(),
        position_id: pos_a.clone(),
        asset: REWARD,
        timestamp_unix_secs: 220,
        quantity: U256::from(1u64),
        cost_base: sixty_pct,
        cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
    })
    .expect("a_pad");
    let before_open: Vec<TaxLot> = ovf.clone().open_lots().into_iter().cloned().collect();
    let before_journal_len = ovf.journal().len();
    let err = ovf.record_internal_transfer(TransferRequest {
        transfer_id: "t_overflow".to_owned(),
        from_position_id: pos_a.clone(),
        to_position_id: pos_b.clone(),
        asset: REWARD,
        timestamp_unix_secs: 230,
        quantity: U256::from(1u64),
        specific_lot_id: None,
    });
    assert!(
        matches!(err, Err(AccountingError::Math(KernelMathError::Overflow))),
        "rejoin exceeding U256::MAX must fail with Overflow, got {err:?}"
    );
    let after_open: Vec<TaxLot> = ovf.open_lots().into_iter().cloned().collect();
    assert_eq!(
        after_open, before_open,
        "failed dirty rejoin must leave open_lots() completely unchanged"
    );
    assert_eq!(
        ovf.journal().len(),
        before_journal_len,
        "failed dirty rejoin must append no journal entries"
    );
}

/// Verifies that a transfer-in rejoin into a dirty `WeightedAverage` lot near `U256::MAX`
/// materializes the destination spread before checking `checked_add`, so both fit and overflow
/// cases behave atomically and bit-exactly.
#[test]
fn weighted_average_dirty_rejoin_near_u256_max_checks_exact_overflow_atomically() {
    let pos_a = PositionId::new("u256_wavg_a").expect("id");
    let pos_b = PositionId::new("u256_wavg_b").expect("id");
    verify_dirty_rejoin_within_u256_max_succeeds(&pos_a, &pos_b);
    verify_dirty_rejoin_exceeding_u256_max_fails_atomically(&pos_a, &pos_b);
}

/// Each successful step is followed by an invalid payout. When a lot is available the
/// payout stages a real relief before failing the cumulative gain check.
fn check_basis_and_refusal(ledger: &mut LotLedger, source: &PositionId) {
    let nav = U256::from(100);
    let before = ledger.open_lots();
    assert_portfolio_basis(ledger, before.iter().copied(), nav);
    let first = before.first();
    let payout = DistributionRequest {
        value_base: U256::MAX,
        specific_lot_id: first.and_then(|lot| specific_lot(ledger.method(), &lot.lot_id)),
        ..reward_distribution(
            "refused",
            first.map_or(source, |lot| &lot.position_id),
            1,
            0,
        )
    };
    let lots: Vec<_> = before.into_iter().cloned().collect();
    let journal_len = ledger.journal().len();
    let error = ledger
        .record_distribution(payout)
        .expect_err("payout must fail");
    if lots.is_empty() {
        assert!(
            matches!(error, AccountingError::InsufficientLotQuantity { .. }),
            "empty queue"
        );
    } else {
        assert_eq!(
            error,
            AccountingError::Math(KernelMathError::Overflow),
            "gain overflow"
        );
    }
    assert_eq!(
        ledger.journal().len(),
        journal_len,
        "failed payout was journaled"
    );
    assert!(
        ledger.open_lots().into_iter().eq(&lots),
        "failed payout changed lots"
    );
    assert_portfolio_basis(ledger, &lots, nav);
    assert_eq!(
        ledger.verify_pnl_conservation(U256::ZERO, nav),
        Ok(true),
        "counters drifted"
    );
}

#[test]
fn running_basis_survives_interleaved_relief_and_rejection() {
    let a = PositionId::new("home").expect("id");
    let b = PositionId::new("away").expect("id");
    for method in COST_BASIS_METHODS {
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        // A gain larger than every subsequent cost combined keeps the refusal deterministic.
        acquire_reward_at(&mut ledger, &a, "seed", 1, 1, 0);
        sell_reward(&mut ledger, &a, 1, 1_000_000, specific_lot(method, "seed"));
        for i in 0..256 {
            let late = format!("late-{i}");
            let early = format!("early-{i}");
            let out = format!("out-{i}");
            let away = format!("{out}/{early}");
            let split = 2 + i % 8;
            book_lot(
                &mut ledger,
                &a,
                (&late, REWARD),
                10,
                2 * i + 11,
                CashFlowKind::YieldOrIncentiveClaim,
            );
            check_basis_and_refusal(&mut ledger, &a);
            acquire_reward_at(&mut ledger, &a, &early, CLAIMED_AT - 1, 10, 257 - i);
            check_basis_and_refusal(&mut ledger, &a);
            let moved = move_reward(
                &mut ledger,
                &out,
                (&a, &b),
                split,
                specific_lot(method, &early),
            );
            assert_eq!(moved.consumed_lots.first().expect("split").lot_id, early);
            check_basis_and_refusal(&mut ledger, &a);
            ledger
                .record_distribution(DistributionRequest {
                    specific_lot_id: specific_lot(method, &away),
                    ..reward_distribution(&format!("pay-{i}"), &b, 1, i)
                })
                .expect("payout");
            check_basis_and_refusal(&mut ledger, &a);
            move_reward(
                &mut ledger,
                &format!("back-{i}"),
                (&b, &a),
                split - 1,
                specific_lot(method, &away),
            );
            check_basis_and_refusal(&mut ledger, &a);
            sell_reward(&mut ledger, &a, 9, 23, specific_lot(method, &early));
            check_basis_and_refusal(&mut ledger, &a);
            sell_reward(&mut ledger, &a, 10, i + 1, specific_lot(method, &late));
            check_basis_and_refusal(&mut ledger, &a);
            assert_eq!(ledger.total_remaining_cost_basis(), Ok(U256::ZERO));
        }
    }
}

#[test]
fn portfolio_basis_overflow_is_repeatable_and_recoverable() {
    let a = PositionId::new("principal").expect("id");
    let b = PositionId::new("income").expect("id");
    for method in COST_BASIS_METHODS {
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        ledger
            .record_acquisition(AcquisitionRequest {
                lot_id: "principal".to_owned(),
                position_id: a.clone(),
                asset: REWARD,
                timestamp_unix_secs: CLAIMED_AT,
                quantity: U256::from(1),
                cost_base: U256::MAX,
                cash_flow_kind: CashFlowKind::ExternalDeposit,
            })
            .expect("full-width deposit");
        for id in ["first", "second"] {
            let claim = AcquisitionRequest {
                lot_id: id.to_owned(),
                position_id: b.clone(),
                asset: REWARD,
                timestamp_unix_secs: CLAIMED_AT,
                quantity: U256::from(2),
                cost_base: U256::from(2),
                cash_flow_kind: CashFlowKind::YieldOrIncentiveClaim,
            };
            ledger.record_acquisition(claim.clone()).expect("wide sum");
            assert!(matches!(
                ledger.record_acquisition(claim),
                Err(AccountingError::DuplicateLotId { .. })
            ));
            for _ in 0..2 {
                assert_portfolio_basis(&ledger, ledger.open_lots(), U256::MAX);
                assert_eq!(
                    ledger.total_remaining_cost_basis(),
                    Err(AccountingError::Math(KernelMathError::Overflow))
                );
            }
            assert_eq!(
                ledger.verify_pnl_conservation(U256::ZERO, U256::MAX),
                Ok(true)
            );

            // In a discarded branch the entire wide basis lands in one queue. Only
            // weighted average must narrow that pool before relieving the first lot.
            let mut merged = ledger.clone();
            move_reward(&mut merged, "merge", (&b, &a), 2, specific_lot(method, id));
            assert_portfolio_basis(&merged, merged.open_lots(), U256::MAX);
            let payout = merged.record_distribution(DistributionRequest {
                specific_lot_id: specific_lot(method, "principal"),
                ..reward_distribution("pay", &a, 1, 1)
            });
            if method == CostBasisMethod::WeightedAverage {
                assert_eq!(
                    payout,
                    Err(AccountingError::Math(KernelMathError::Overflow))
                );
            } else {
                assert_eq!(payout.expect("first lot").relieved_cost_base, U256::MAX);
                assert_eq!(merged.total_remaining_cost_basis(), Ok(U256::from(2)));
            }
            assert_portfolio_basis(&merged, merged.open_lots(), U256::ZERO);
            drop(merged);

            ledger
                .record_distribution(DistributionRequest {
                    specific_lot_id: specific_lot(method, id),
                    ..reward_distribution(id, &b, 1, 1)
                })
                .expect("partial payout while wide");
            assert_portfolio_basis(&ledger, ledger.open_lots(), U256::ZERO);
            sell_reward(&mut ledger, &b, 1, 1, specific_lot(method, id));
            assert_eq!(ledger.total_remaining_cost_basis(), Ok(U256::MAX));
            assert_eq!(ledger.unrealized_pnl_base(U256::MAX), Ok(SignedU256::ZERO));
        }
    }
}

#[test]
fn sparse_portfolio_reads_follow_the_ledger_across_clones_and_moves() {
    let a = PositionId::new("source").expect("id");
    let b = PositionId::new("destination").expect("id");
    for method in COST_BASIS_METHODS {
        let mut ledger = LotLedger::new(BASE_CURRENCY, method);
        for i in 0..32 {
            acquire_reward_at(&mut ledger, &a, &format!("lot-{i}"), i, 10, 101 + i);
        }
        book_lot(
            &mut ledger,
            &a,
            ("cash", BASE_CURRENCY),
            5,
            5,
            CashFlowKind::InternalRebalance,
        );
        move_reward(
            &mut ledger,
            "out",
            (&a, &b),
            3,
            specific_lot(method, "lot-0"),
        );
        move_reward(
            &mut ledger,
            "back",
            (&b, &a),
            3,
            specific_lot(method, "out/lot-0"),
        );

        let mut branch = ledger.clone();
        for kind in [
            CashFlowKind::FeeOrGasPayment,
            CashFlowKind::BorrowInterestPayment,
        ] {
            let fee = DisposalRequest {
                position_id: a.clone(),
                asset: REWARD,
                timestamp_unix_secs: CLAIMED_AT,
                quantity: U256::from(2),
                proceeds_base: U256::ZERO,
                specific_lot_id: specific_lot(method, "lot-0"),
                cash_flow_kind: kind,
            };
            branch.record_disposal(&fee).expect("fee");
            assert!(matches!(
                branch.record_disposal(&DisposalRequest {
                    quantity: U256::MAX,
                    ..fee
                }),
                Err(AccountingError::InsufficientLotQuantity { .. })
            ));
        }
        assert!(matches!(
            branch.record_distribution(reward_distribution("out", &a, 1, 1)),
            Err(AccountingError::DuplicateEntryId(_))
        ));
        assert!(matches!(
            branch.record_internal_transfer(reward_transfer("self", &a, &a, 1)),
            Err(AccountingError::SelfTransfer(_))
        ));
        std::mem::swap(&mut ledger, &mut branch);
        assert_portfolio_basis(&ledger, ledger.open_lots(), U256::ZERO);
        assert_portfolio_basis(&branch, branch.open_lots(), U256::ZERO);
        assert_ne!(
            ledger.total_remaining_cost_basis(),
            branch.total_remaining_cost_basis()
        );
    }
}

/// Sequential cold prefix MWR reference matching the pre-optimization naive loop verbatim.
fn reference_cold_prefix_mwr_series_seq(
    checkpoints: &[HistoricalCheckpointInput],
    horizon: MwrHorizon,
) -> Vec<MwrOutcome> {
    let mut outcomes = Vec::with_capacity(checkpoints.len());
    let mut flows: Vec<WideTimedCashFlow> = Vec::with_capacity(checkpoints.len());
    let mut has_start_nav = false;
    for (idx, cp) in checkpoints.iter().enumerate() {
        let nav_opt = cp.onchain_mark_base.or(cp.swap_realizable_base);
        if idx == 0 {
            if let Some(start_nav) = nav_opt {
                has_start_nav = true;
                if !start_nav.is_zero() {
                    flows.push(WideTimedCashFlow {
                        timestamp_unix_secs: cp.block_ref.timestamp,
                        amount_base: SignedU256::negative(start_nav),
                    });
                }
            }
            outcomes.push(MwrOutcome::InsufficientData);
            continue;
        }
        if !cp.external_cashflow_base.is_zero() {
            flows.push(WideTimedCashFlow {
                timestamp_unix_secs: cp.block_ref.timestamp,
                amount_base: cp.external_cashflow_base.negate(),
            });
        }
        if has_start_nav && let Some(cur_nav) = nav_opt {
            flows.push(WideTimedCashFlow {
                timestamp_unix_secs: cp.block_ref.timestamp,
                amount_base: SignedU256::positive(cur_nav),
            });
            outcomes.push(compute_mwr_outcome_wide(&flows, horizon));
            let _ = flows.pop();
        } else {
            outcomes.push(MwrOutcome::InsufficientData);
        }
    }
    outcomes
}

struct ColdMwrJob {
    cp_idx: usize,
    prefix_len: usize,
    timestamp: u64,
    cur_nav: U256,
}

fn collect_cold_mwr_jobs(
    checkpoints: &[HistoricalCheckpointInput],
) -> (Vec<WideTimedCashFlow>, Vec<ColdMwrJob>) {
    let mut base_flows: Vec<WideTimedCashFlow> = Vec::with_capacity(checkpoints.len());
    let mut jobs: Vec<ColdMwrJob> = Vec::with_capacity(checkpoints.len());
    let mut has_start_nav = false;
    for (idx, cp) in checkpoints.iter().enumerate() {
        let nav_opt = cp.onchain_mark_base.or(cp.swap_realizable_base);
        if idx == 0 {
            if let Some(start_nav) = nav_opt {
                has_start_nav = true;
                if !start_nav.is_zero() {
                    base_flows.push(WideTimedCashFlow {
                        timestamp_unix_secs: cp.block_ref.timestamp,
                        amount_base: SignedU256::negative(start_nav),
                    });
                }
            }
            continue;
        }
        if !cp.external_cashflow_base.is_zero() {
            base_flows.push(WideTimedCashFlow {
                timestamp_unix_secs: cp.block_ref.timestamp,
                amount_base: cp.external_cashflow_base.negate(),
            });
        }
        if has_start_nav && let Some(cur_nav) = nav_opt {
            jobs.push(ColdMwrJob {
                cp_idx: idx,
                prefix_len: base_flows.len(),
                timestamp: cp.block_ref.timestamp,
                cur_nav,
            });
        }
    }
    (base_flows, jobs)
}

fn eval_cold_mwr_job(
    base_flows: &[WideTimedCashFlow],
    job: &ColdMwrJob,
    horizon: MwrHorizon,
    local_flows: &mut Vec<WideTimedCashFlow>,
) -> MwrOutcome {
    local_flows.clear();
    if let Some(prefix) = base_flows.get(..job.prefix_len) {
        local_flows.extend_from_slice(prefix);
    }
    local_flows.push(WideTimedCashFlow {
        timestamp_unix_secs: job.timestamp,
        amount_base: SignedU256::positive(job.cur_nav),
    });
    compute_mwr_outcome_wide(local_flows, horizon)
}

/// Maximum scoped worker threads for parallel cold MWR reference evaluation (avoids
/// oversubscription under parallel `cargo nextest` test runners).
const MAX_COLD_MWR_WORKERS: usize = 16;

/// Parallelized cold prefix MWR oracle: invokes the exact same independent cold
/// [`compute_mwr_outcome_wide`] solver on every checkpoint's prefix cashflow slice, dispatched in
/// longest-prefix-first (LPT) order across a bounded pool of scoped worker threads.
fn reference_cold_prefix_mwr_series(
    checkpoints: &[HistoricalCheckpointInput],
    horizon: MwrHorizon,
) -> Vec<MwrOutcome> {
    const PARALLEL_THRESHOLD: usize = 32;

    if checkpoints.len() < PARALLEL_THRESHOLD {
        return reference_cold_prefix_mwr_series_seq(checkpoints, horizon);
    }

    let (base_flows, jobs) = collect_cold_mwr_jobs(checkpoints);
    let mut outcomes = vec![MwrOutcome::InsufficientData; checkpoints.len()];
    if jobs.is_empty() {
        return outcomes;
    }

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_COLD_MWR_WORKERS)
        .min(jobs.len());
    if workers <= 1 {
        let mut local_flows = Vec::with_capacity(base_flows.len().saturating_add(1));
        for job in &jobs {
            if let Some(slot) = outcomes.get_mut(job.cp_idx) {
                *slot = eval_cold_mwr_job(&base_flows, job, horizon, &mut local_flows);
            }
        }
        return outcomes;
    }

    let next_from_back = core::sync::atomic::AtomicUsize::new(0);
    let base_ref = base_flows.as_slice();
    let jobs_ref = jobs.as_slice();
    let total_jobs = jobs_ref.len();
    let worker_results: Vec<Vec<(usize, MwrOutcome)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let counter = &next_from_back;
            handles.push(scope.spawn(move || {
                let mut local_flows = Vec::with_capacity(base_ref.len().saturating_add(1));
                let mut local_out = Vec::with_capacity(total_jobs / workers + 4);
                loop {
                    // Dispatch longest cashflow prefixes first (LPT) to avoid tail stragglers.
                    let claimed = counter.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    if claimed >= total_jobs {
                        break;
                    }
                    let job_idx = total_jobs - 1 - claimed;
                    let Some(job) = jobs_ref.get(job_idx) else {
                        break;
                    };
                    let outcome = eval_cold_mwr_job(base_ref, job, horizon, &mut local_flows);
                    local_out.push((job.cp_idx, outcome));
                }
                local_out
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("cold MWR reference worker panicked"))
            .collect()
    });

    for batch in worker_results {
        for (cp_idx, outcome) in batch {
            if let Some(slot) = outcomes.get_mut(cp_idx) {
                *slot = outcome;
            }
        }
    }
    outcomes
}

/// Evaluates both `CumulativeWindow` and `Annualized365Days` warm-started series and their cold
/// reference oracles on `series` inside a single bounded `std::thread::scope` pool, returning
/// `[(cum_actual, cum_expected), (ann_actual, ann_expected)]`.
fn evaluate_both_horizons_parallel(
    series: &[HistoricalCheckpointInput],
) -> [(Vec<MwrOutcome>, Vec<MwrOutcome>); 2] {
    const HORIZONS: [MwrHorizon; 2] = [MwrHorizon::CumulativeWindow, MwrHorizon::Annualized365Days];
    let (base_flows, jobs) = collect_cold_mwr_jobs(series);
    let total_pairs = jobs.len().saturating_mul(2);
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_COLD_MWR_WORKERS)
        .min(total_pairs.max(1));

    let next_from_back = core::sync::atomic::AtomicUsize::new(0);
    let base_ref = base_flows.as_slice();
    let jobs_ref = jobs.as_slice();
    let jobs_len = jobs_ref.len();
    let drain_cold_jobs = || {
        let mut local_flows = Vec::with_capacity(base_ref.len().saturating_add(1));
        let mut local_out: Vec<(usize, usize, MwrOutcome)> = Vec::new();
        loop {
            let claimed = next_from_back.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if claimed >= total_pairs {
                break;
            }
            // Longest prefix first (LPT), alternating horizons at each prefix length.
            let horizon_idx = claimed & 1;
            let job_idx = jobs_len - 1 - (claimed >> 1);
            let Some(job) = jobs_ref.get(job_idx) else {
                break;
            };
            let Some(&horizon) = HORIZONS.get(horizon_idx) else {
                break;
            };
            let outcome = eval_cold_mwr_job(base_ref, job, horizon, &mut local_flows);
            local_out.push((horizon_idx, job.cp_idx, outcome));
        }
        local_out
    };

    let (actual_cum, actual_ann, cold_batches) = std::thread::scope(|scope| {
        let cum_handle = scope.spawn(|| {
            let actual = compute_prefix_mwr_series(series, MwrHorizon::CumulativeWindow);
            let extra = drain_cold_jobs();
            (actual, extra)
        });
        let ann_handle = scope.spawn(|| {
            let actual = compute_prefix_mwr_series(series, MwrHorizon::Annualized365Days);
            let extra = drain_cold_jobs();
            (actual, extra)
        });
        let extra_workers = workers.saturating_sub(2);
        let mut handles = Vec::with_capacity(extra_workers);
        for _ in 0..extra_workers {
            handles.push(scope.spawn(drain_cold_jobs));
        }
        let mut batches: Vec<Vec<(usize, usize, MwrOutcome)>> =
            Vec::with_capacity(extra_workers.saturating_add(2));
        for h in handles {
            batches.push(h.join().expect("cold MWR reference worker panicked"));
        }
        let (actual_cum, extra_cum) = cum_handle.join().expect("cumulative MWR worker panicked");
        let (actual_ann, extra_ann) = ann_handle.join().expect("annualized MWR worker panicked");
        batches.push(extra_cum);
        batches.push(extra_ann);
        (actual_cum, actual_ann, batches)
    });

    let mut expected_cum = vec![MwrOutcome::InsufficientData; series.len()];
    let mut expected_ann = vec![MwrOutcome::InsufficientData; series.len()];
    for batch in cold_batches {
        for (horizon_idx, cp_idx, outcome) in batch {
            let target = if horizon_idx == 0 {
                expected_cum.get_mut(cp_idx)
            } else {
                expected_ann.get_mut(cp_idx)
            };
            if let Some(slot) = target {
                *slot = outcome;
            }
        }
    }
    [(actual_cum, expected_cum), (actual_ann, expected_ann)]
}

#[test]
fn parallel_cold_prefix_mwr_reference_matches_sequential_oracle() {
    let t0 = 1_700_000_000u64;
    let day = 86_400u64;
    let full = build_cp1000_cf_every_50(t0, day);
    let sample = full.get(..120).expect("120 checkpoints");
    let seq_cum = reference_cold_prefix_mwr_series_seq(sample, MwrHorizon::CumulativeWindow);
    let seq_ann = reference_cold_prefix_mwr_series_seq(sample, MwrHorizon::Annualized365Days);
    assert_eq!(
        reference_cold_prefix_mwr_series(sample, MwrHorizon::CumulativeWindow),
        seq_cum,
        "parallel cold oracle must match sequential cold oracle bit-for-bit (CumulativeWindow)"
    );
    assert_eq!(
        reference_cold_prefix_mwr_series(sample, MwrHorizon::Annualized365Days),
        seq_ann,
        "parallel cold oracle must match sequential cold oracle bit-for-bit (Annualized365Days)"
    );
    let [(_, pair_cum), (_, pair_ann)] = evaluate_both_horizons_parallel(sample);
    assert_eq!(pair_cum, seq_cum);
    assert_eq!(pair_ann, seq_ann);
}

fn make_mwr_cp(ts: u64, num: u64, nav: Option<U256>, cf: SignedU256) -> HistoricalCheckpointInput {
    HistoricalCheckpointInput {
        block_ref: sample_block(Chain::Base, num, ts),
        onchain_mark_base: nav,
        swap_realizable_base: nav,
        external_cashflow_base: cf,
        principal_base: SignedU256::ZERO,
        native_yield_base: SignedU256::ZERO,
        swap_fees_base: SignedU256::ZERO,
        incentives_base: SignedU256::ZERO,
        protocol_fees_base: SignedU256::ZERO,
        gas_fees_base: SignedU256::ZERO,
        realized_pnl_base: SignedU256::ZERO,
        unrealized_pnl_base: SignedU256::ZERO,
        completeness: ValuationCompleteness::Complete,
        position_layers: Vec::new(),
    }
}

#[test]
fn mwr_cash_balance_requires_exact_unshifted_single_sign_change() {
    let quarter = 31_536_000 / 4;
    let mut series = vec![
        make_mwr_cp(0, 1, Some(U256::from(100)), SignedU256::ZERO),
        make_mwr_cp(quarter, 2, Some(U256::from(140)), SignedU256::from_i128(40)),
        make_mwr_cp(2 * quarter, 3, Some(U256::from(140)), SignedU256::ZERO),
        make_mwr_cp(
            3 * quarter,
            4,
            Some(U256::from(110)),
            SignedU256::from_i128(-30),
        ),
        make_mwr_cp(
            4 * quarter,
            5,
            Some(U256::from(70)),
            SignedU256::from_i128(-40),
        ),
    ];
    // A tiny deposit disappears when the solver shifts oversized terms.
    // Even on a balanced window it must retain the overflow outcome.
    let large = U256::ONE << 121;
    let shifted = [
        make_mwr_cp(0, 1, Some(large), SignedU256::ZERO),
        make_mwr_cp(1, 2, Some(large + U256::ONE), SignedU256::from_i128(1)),
        make_mwr_cp(2, 3, Some(large + U256::ONE), SignedU256::ZERO),
    ];
    for horizon in [MwrHorizon::CumulativeWindow, MwrHorizon::Annualized365Days] {
        let expected = vec![
            MwrOutcome::InsufficientData,
            MwrOutcome::Solved(0),
            MwrOutcome::Solved(0),
            MwrOutcome::Solved(0),
            MwrOutcome::Solved(0),
        ];
        assert_eq!(compute_prefix_mwr_series(&series, horizon), expected);
        assert_eq!(
            reference_cold_prefix_mwr_series_seq(&series, horizon),
            expected
        );
        for result in [
            compute_prefix_mwr_series(&shifted, horizon),
            reference_cold_prefix_mwr_series_seq(&shifted, horizon),
        ] {
            assert_eq!(result.last(), Some(&MwrOutcome::NumericOverflow));
        }
    }
    series
        .last_mut()
        .expect("closing checkpoint")
        .onchain_mark_base = Some(U256::from(71));
    let result = compute_prefix_mwr_series(&series, MwrHorizon::CumulativeWindow);
    assert_eq!(
        result,
        reference_cold_prefix_mwr_series_seq(&series, MwrHorizon::CumulativeWindow)
    );
    assert_ne!(result.last(), Some(&MwrOutcome::Solved(0)));
}

#[test]
fn mwr_rolle_limit_counts_net_flows_and_recovers_after_cancellation() {
    // Nine (-1, +1) pairs have a unique root at zero and need all 16 derivatives.
    let mut series = vec![make_mwr_cp(0, 0, Some(U256::ONE), SignedU256::ZERO)];
    for day in 1..=18 {
        let flow = SignedU256::from_i128(if day % 2 == 0 { 1 } else { -1 });
        series.push(make_mwr_cp(day * 86_400, day, Some(U256::ZERO), flow));
    }
    // Day 18 added a negative term. First cancel it with the temporary
    // terminal NAV, then permanently with a withdrawal at the same timestamp.
    let ts = 18 * 86_400;
    series.push(make_mwr_cp(ts, 19, None, SignedU256::ZERO));
    series.push(make_mwr_cp(ts, 20, Some(U256::ONE), SignedU256::ZERO));
    series.push(make_mwr_cp(
        ts,
        21,
        Some(U256::ZERO),
        SignedU256::from_i128(-1),
    ));
    // Adding the terminal NAV to +MAX overflows for just this checkpoint.
    // A subsequent checked merge can still cancel the withdrawal.
    series.push(make_mwr_cp(
        ts,
        22,
        Some(U256::ONE),
        SignedU256::negative(U256::MAX),
    ));
    series.push(make_mwr_cp(
        ts,
        23,
        Some(U256::ZERO),
        SignedU256::positive(U256::MAX),
    ));

    for horizon in [MwrHorizon::CumulativeWindow, MwrHorizon::Annualized365Days] {
        let outcomes = compute_prefix_mwr_series(&series, horizon);
        assert_eq!(
            outcomes.get(17..).expect("boundary and recovery"),
            [
                MwrOutcome::Solved(0),
                MwrOutcome::NumericOverflow,
                MwrOutcome::InsufficientData,
                MwrOutcome::Solved(0),
                MwrOutcome::Solved(0),
                MwrOutcome::NumericOverflow,
                MwrOutcome::Solved(0),
            ]
        );
        assert_eq!(
            outcomes,
            reference_cold_prefix_mwr_series_seq(&series, horizon)
        );
    }
}

fn build_cp1000_cf_every_50(t0: u64, day: u64) -> Vec<HistoricalCheckpointInput> {
    let mut series = Vec::with_capacity(1_000);
    let mut nav = 100_000_000u64;
    let mut cf_idx = 0u64;
    for d in 0u64..1_000u64 {
        let cf = if d > 0 && d.is_multiple_of(50) {
            cf_idx += 1;
            if cf_idx.is_multiple_of(2) {
                nav = nav.saturating_sub(8_000_000);
                SignedU256::negative(U256::from(8_000_000u64))
            } else {
                nav = nav.saturating_add(12_000_000);
                SignedU256::positive(U256::from(12_000_000u64))
            }
        } else {
            SignedU256::ZERO
        };
        nav = nav.saturating_add(35_000).saturating_add((d % 11) * 1_000);
        series.push(make_mwr_cp(
            t0 + d * day,
            100 + d,
            Some(U256::from(nav)),
            cf,
        ));
    }
    series
}

fn build_edge_and_multi_root_suites(
    t0: u64,
    day: u64,
) -> (
    Vec<HistoricalCheckpointInput>,
    Vec<HistoricalCheckpointInput>,
) {
    let year = 365 * day;
    let multi_root_series = vec![
        make_mwr_cp(t0, 1, Some(U256::from(100u64)), SignedU256::ZERO),
        make_mwr_cp(
            t0 + year,
            2,
            Some(U256::from(10u64)),
            SignedU256::negative(U256::from(230u64)),
        ),
        make_mwr_cp(
            t0 + 2 * year,
            3,
            Some(U256::ZERO),
            SignedU256::positive(U256::from(132u64)),
        ),
        make_mwr_cp(t0 + 3 * year, 4, Some(U256::from(200u64)), SignedU256::ZERO),
        make_mwr_cp(
            t0 + 4 * year,
            5,
            Some(U256::from(1u64)),
            SignedU256::positive(U256::from(50u64)),
        ),
    ];
    let edge_and_jump_series = vec![
        make_mwr_cp(t0, 1, Some(U256::from(1_000_000u64)), SignedU256::ZERO),
        make_mwr_cp(t0, 2, Some(U256::from(1_050_000u64)), SignedU256::ZERO),
        make_mwr_cp(t0 + day, 3, None, SignedU256::ZERO),
        make_mwr_cp(
            t0 + 2 * day,
            4,
            Some(U256::from(5_000_000u64)),
            SignedU256::ZERO,
        ),
        make_mwr_cp(
            t0 + 30 * day,
            5,
            Some(U256::from(20_000u64)),
            SignedU256::ZERO,
        ),
        make_mwr_cp(
            t0 + 60 * day,
            6,
            Some(U256::from(50_000u64)),
            SignedU256::positive(U256::from(50_000u64)),
        ),
        make_mwr_cp(
            t0 + 180 * day,
            7,
            Some(U256::from(2_200_000u64)),
            SignedU256::ZERO,
        ),
        make_mwr_cp(
            t0 + 200 * day,
            8,
            Some(U256::ZERO),
            SignedU256::negative(U256::from(2_200_000u64)),
        ),
        make_mwr_cp(
            t0 + 250 * day,
            9,
            Some(U256::from(600_000u64)),
            SignedU256::positive(U256::from(500_000u64)),
        ),
    ];
    (multi_root_series, edge_and_jump_series)
}

/// Bit-for-bit differential proof that incremental warm-started [`compute_prefix_mwr_series`]
/// matches the cold [`compute_mwr_outcome_wide`] reference at EVERY single checkpoint across:
/// - `cp1000_cfEvery50` (alternating deposits & withdrawals up to & past `MAX_ROLLE_DEPTH`),
/// - multi-root `AmbiguousMultipleRoots` sign-flip transitions,
/// - zero/unpriced NAV, same-timestamp cancellations, and duplicate timestamps,
/// - pathological jumps across `u = 0`, `NoRootInRange`, and recovery back into range,
/// - permanent `SignedU256` cashflow overflow propagation.
#[test]
fn differential_prefix_mwr_series_matches_cold_reference_bit_for_bit() {
    let t0 = 1_700_000_000u64;
    let day = 86_400u64;
    let cp1000_cf50 = build_cp1000_cf_every_50(t0, day);
    let (multi_root_series, edge_and_jump_series) = build_edge_and_multi_root_suites(t0, day);
    let missing_start = vec![
        make_mwr_cp(t0, 1, None, SignedU256::ZERO),
        make_mwr_cp(t0 + day, 2, Some(U256::from(1_000u64)), SignedU256::ZERO),
    ];
    let zero_start = vec![
        make_mwr_cp(t0, 1, Some(U256::ZERO), SignedU256::ZERO),
        make_mwr_cp(
            t0 + day,
            2,
            Some(U256::from(1_000u64)),
            SignedU256::positive(U256::from(1_000u64)),
        ),
        make_mwr_cp(
            t0 + 10 * day,
            3,
            Some(U256::from(1_200u64)),
            SignedU256::ZERO,
        ),
    ];
    let overflow_series = vec![
        make_mwr_cp(t0, 1, Some(U256::MAX), SignedU256::ZERO),
        make_mwr_cp(
            t0,
            2,
            Some(U256::from(100u64)),
            SignedU256::positive(U256::from(10u64)),
        ),
        make_mwr_cp(t0 + day, 3, Some(U256::from(200u64)), SignedU256::ZERO),
    ];

    let suites: [(&str, &[HistoricalCheckpointInput]); 6] = [
        ("cp1000_cfEvery50", &cp1000_cf50),
        ("multi_root_series", &multi_root_series),
        ("edge_and_jump_series", &edge_and_jump_series),
        ("missing_start", &missing_start),
        ("zero_start", &zero_start),
        ("overflow_series", &overflow_series),
    ];

    let assert_match = |name: &str,
                        horizon: MwrHorizon,
                        actual: &[MwrOutcome],
                        expected: &[MwrOutcome]| {
        assert_eq!(
            actual.len(),
            expected.len(),
            "{name} ({horizon:?}): length mismatch"
        );
        for (idx, (got, want)) in actual.iter().zip(expected.iter()).enumerate() {
            assert_eq!(
                got, want,
                "{name} ({horizon:?}) checkpoint {idx}: incremental warm MWR diverged from cold reference"
            );
        }
    };

    // Run both horizons' warm-started curves and all 1,998 cold oracle solves in one shared
    // bounded worker pool so the two sequential warm curves overlap cleanly with the cold oracle.
    let [(cum_actual, cum_expected), (ann_actual, ann_expected)] =
        evaluate_both_horizons_parallel(&cp1000_cf50);
    assert_match(
        "cp1000_cfEvery50",
        MwrHorizon::CumulativeWindow,
        &cum_actual,
        &cum_expected,
    );
    assert_match(
        "cp1000_cfEvery50",
        MwrHorizon::Annualized365Days,
        &ann_actual,
        &ann_expected,
    );

    for (name, series) in suites.iter().skip(1) {
        for horizon in [MwrHorizon::CumulativeWindow, MwrHorizon::Annualized365Days] {
            let actual = compute_prefix_mwr_series(series, horizon);
            let expected = reference_cold_prefix_mwr_series(series, horizon);
            assert_match(name, horizon, &actual, &expected);
        }
    }

    let multi_ann = compute_prefix_mwr_series(&multi_root_series, MwrHorizon::Annualized365Days);
    assert!(
        matches!(
            multi_ann.get(2),
            Some(MwrOutcome::AmbiguousMultipleRoots { roots_bps }) if roots_bps == &[1_000, 2_000]
        ),
        "multi-root checkpoint must return AmbiguousMultipleRoots([1000, 2000]), got {:?}",
        multi_ann.get(2)
    );
}

fn assert_prefix_matches_cold(
    series: &[HistoricalCheckpointInput],
    horizon: MwrHorizon,
    label: &str,
) -> Vec<MwrOutcome> {
    let warm = compute_prefix_mwr_series(series, horizon);
    let cold = reference_cold_prefix_mwr_series(series, horizon);
    assert_eq!(warm.len(), cold.len(), "{label} ({horizon:?}): len");
    for (idx, (got, want)) in warm.iter().zip(cold.iter()).enumerate() {
        assert_eq!(
            got, want,
            "{label} ({horizon:?}) checkpoint {idx}: warm prefix MWR diverged from cold solver"
        );
    }
    warm
}

/// Regression test for half-basis-point rounding boundaries (Codex P2 counterexample + sweep):
/// certifies exact parity between warm-started `compute_prefix_mwr_series`, cold
/// `compute_mwr_outcome_wide`, and exact integer half-away-from-zero basis-point rounding across
/// `-1`, `0`, and `+1` wei perturbations on positive/negative returns, cumulative/annualized
/// horizons, and cashflow-bearing (single & multi sign-change) sequences.
#[test]
fn differential_prefix_mwr_certifies_half_basis_point_boundaries() {
    let e18 = U256::from(1_000_000_000_000_000_000u128);
    let nav0 = U256::from(20_000u64) * e18;

    // 1. Exact Codex counterexample: timestamps 0, 1, 2; zero external flows;
    //    NAVs 20_000e18, 20_030e18, 20_031e18 + 1 -> exact 15.5 bps + 5e-19 bps => Solved(16)!
    let codex_cps = vec![
        make_mwr_cp(0, 1, Some(nav0), SignedU256::ZERO),
        make_mwr_cp(1, 2, Some(U256::from(20_030u64) * e18), SignedU256::ZERO),
        make_mwr_cp(
            2,
            3,
            Some(U256::from(20_031u64) * e18 + U256::from(1u64)),
            SignedU256::ZERO,
        ),
    ];
    let codex_res =
        assert_prefix_matches_cold(&codex_cps, MwrHorizon::CumulativeWindow, "codex_repro");
    assert_eq!(
        codex_res.get(2),
        Some(&MwrOutcome::Solved(16)),
        "Codex counterexample (20_031e18 + 1 over 20_000e18) must round to Solved(16)"
    );

    // 2. Cumulative & 1-year Annualized sweep over positive and negative half-bps thresholds:
    //    For nav0 = 20_000e18, 0.5 bps = 1e18 wei, so `(20_000 + 2*k +- 1) * 1e18` sits EXACTLY on
    //    the `(k +- 0.5) bps` half-basis-point rounding boundary.
    let year = 365 * 86_400u64;
    for k in [-500i64, -50, -15, -1, 0, 1, 15, 50, 500, 5_000, 99_000] {
        let nav1_units = u64::try_from(20_000i64 + 2 * k).expect("positive nav1");
        let nav1 = U256::from(nav1_units) * e18;
        let half_units = if k >= 0 {
            u64::try_from(20_000i64 + 2 * k + 1).expect("pos")
        } else {
            u64::try_from(20_000i64 + 2 * k - 1).expect("pos")
        };
        let half_base = U256::from(half_units) * e18;
        for delta in [-1i64, 0, 1] {
            let nav2 = if delta < 0 {
                half_base - U256::from(delta.unsigned_abs())
            } else {
                half_base + U256::from(delta.unsigned_abs())
            };
            let exact_bps = if k >= 0 {
                if delta < 0 { k } else { k + 1 }
            } else if delta > 0 {
                k
            } else {
                k - 1
            };
            let cum_cps = vec![
                make_mwr_cp(0, 1, Some(nav0), SignedU256::ZERO),
                make_mwr_cp(1, 2, Some(nav1), SignedU256::ZERO),
                make_mwr_cp(2, 3, Some(nav2), SignedU256::ZERO),
            ];
            let got_cum = assert_prefix_matches_cold(
                &cum_cps,
                MwrHorizon::CumulativeWindow,
                &format!("half_bps_cum_k{k}_d{delta}"),
            );
            if delta != 0 {
                assert_eq!(
                    got_cum.get(2),
                    Some(&MwrOutcome::Solved(exact_bps)),
                    "cumulative half-bps exact rounding mismatch for k={k}, delta={delta}"
                );
            }

            let ann_cps = vec![
                make_mwr_cp(0, 1, Some(nav0), SignedU256::ZERO),
                make_mwr_cp(180 * 86_400, 2, Some(nav1), SignedU256::ZERO),
                make_mwr_cp(year, 3, Some(nav2), SignedU256::ZERO),
            ];
            let got_ann = assert_prefix_matches_cold(
                &ann_cps,
                MwrHorizon::Annualized365Days,
                &format!("half_bps_ann1y_k{k}_d{delta}"),
            );
            if delta != 0 {
                assert_eq!(
                    got_ann.get(2),
                    Some(&MwrOutcome::Solved(exact_bps)),
                    "annualized 1y half-bps exact rounding mismatch for k={k}, delta={delta}"
                );
            }
        }
    }
}

/// Differential half-bps boundary check for multi-year annualized horizons and cashflow-bearing
/// series (both single sign-change and multi-sign-change Rolle recursion).
#[test]
fn differential_prefix_mwr_half_bps_with_cashflows_and_multi_year() {
    let e18 = U256::from(1_000_000_000_000_000_000u128);
    let year = 365 * 86_400u64;

    // 1. 2-year annualized boundary: `nav0 = 400_000_000 * e18`, `(1 + 15.5/10_000)^2 =
    //    (20_031 / 20_000)^2 = 401_240_961 / 400_000_000` -> exact 15.5 bps annualized over 2y!
    let nav0_2y = U256::from(400_000_000u64) * e18;
    let nav1_2y = U256::from(400_600_000u64) * e18;
    let half_2y = U256::from(401_240_961u64) * e18;
    for delta in [-1i64, 0, 1] {
        let nav2 = if delta < 0 {
            half_2y - U256::from(delta.unsigned_abs())
        } else {
            half_2y + U256::from(delta.unsigned_abs())
        };
        let expected_bps = if delta < 0 { 15 } else { 16 };
        let cps = vec![
            make_mwr_cp(0, 1, Some(nav0_2y), SignedU256::ZERO),
            make_mwr_cp(year, 2, Some(nav1_2y), SignedU256::ZERO),
            make_mwr_cp(2 * year, 3, Some(nav2), SignedU256::ZERO),
        ];
        let got = assert_prefix_matches_cold(
            &cps,
            MwrHorizon::Annualized365Days,
            &format!("half_bps_ann2y_d{delta}"),
        );
        if delta != 0 {
            assert_eq!(
                got.get(2),
                Some(&MwrOutcome::Solved(expected_bps)),
                "2-year annualized half-bps mismatch for delta={delta}"
            );
        }
    }

    // 2. Cashflow-bearing series hitting exact `r = 15.5 bps` (`1 + r = 20_031 / 20_000`):
    //    t=0: start NAV = 400_000_000e18 (-CF_0)
    //    t=1y: external deposit +20_000_000e18 (-CF_1) -> grows 1y at 15.5 bps to 20_031_000e18
    //    t=1.5y: external withdrawal -10_000_000e18 (+CF_2, creates multi-sign-change Rolle!)
    //    t=2y: terminal NAV near exact 15.5 bps balance (sweeping delta in {-1, 0, +1} wei).
    //    Exact 1-deposit (single sign change) at t=0, 1y, 2y:
    //    `400_000_000 * (20_031/20_000)^2 + 20_000_000 * (20_031/20_000) = 421_271_961`.
    let cf_dep = SignedU256::positive(U256::from(20_000_000u64) * e18);
    let exact_dep_nav2 = U256::from(421_271_961u64) * e18;
    //    Multi-sign-change (deposit at 1y, withdrawal at 2y, terminal at 3y):
    //    At `1 + r = 20_031 / 20_000`:
    //    Start `8_000_000_000_000` (`20_000^3`) -> grows 3y to `20_031^3 = 8_037_257_689_791`,
    //    Deposit `400_000_000` at 1y -> grows 2y to `401_240_961`,
    //    Withdraw `200_000_000` at 2y -> costs `200_310_000` at 3y,
    //    Terminal NAV = `8_037_257_689_791 + 401_240_961 - 200_310_000 = 8_037_458_620_752`.
    let scale3 = U256::from(1_000_000u64);
    let base3 = U256::from(8_000_000_000_000u64) * scale3;
    let dep3 = SignedU256::positive(U256::from(400_000_000u64) * scale3);
    let wdr3 = SignedU256::negative(U256::from(200_000_000u64) * scale3);
    let r_num = U256::from(20_031u64);
    let exact_multi_nav3 =
        (r_num * r_num * r_num + r_num * r_num - U256::from(10_000u64) * r_num) * scale3;

    for delta in [-1i64, 0, 1] {
        let nav2 = if delta < 0 {
            exact_dep_nav2 - U256::from(delta.unsigned_abs())
        } else {
            exact_dep_nav2 + U256::from(delta.unsigned_abs())
        };
        let expected_bps = if delta < 0 { 15 } else { 16 };
        let dep_cps = vec![
            make_mwr_cp(0, 1, Some(nav0_2y), SignedU256::ZERO),
            make_mwr_cp(year, 2, Some(U256::from(420_600_000u64) * e18), cf_dep),
            make_mwr_cp(2 * year, 3, Some(nav2), SignedU256::ZERO),
        ];
        for horizon in [MwrHorizon::CumulativeWindow, MwrHorizon::Annualized365Days] {
            let got =
                assert_prefix_matches_cold(&dep_cps, horizon, &format!("half_bps_dep_d{delta}"));
            if horizon == MwrHorizon::Annualized365Days && delta != 0 {
                assert_eq!(
                    got.get(2),
                    Some(&MwrOutcome::Solved(expected_bps)),
                    "deposit half-bps annualized mismatch for delta={delta}"
                );
            }
        }

        let nav3 = if delta < 0 {
            exact_multi_nav3 - U256::from(delta.unsigned_abs())
        } else {
            exact_multi_nav3 + U256::from(delta.unsigned_abs())
        };
        let multi_cps = vec![
            make_mwr_cp(0, 1, Some(base3), SignedU256::ZERO),
            make_mwr_cp(
                year,
                2,
                Some(U256::from(8_012_400_000_000u64) * U256::from(1_000_000u64)),
                dep3,
            ),
            make_mwr_cp(
                2 * year,
                3,
                Some(U256::from(8_024_600_000_000u64) * U256::from(1_000_000u64)),
                wdr3,
            ),
            make_mwr_cp(3 * year, 4, Some(nav3), SignedU256::ZERO),
        ];
        for horizon in [MwrHorizon::CumulativeWindow, MwrHorizon::Annualized365Days] {
            let got = assert_prefix_matches_cold(
                &multi_cps,
                horizon,
                &format!("half_bps_multiflip_d{delta}"),
            );
            if horizon == MwrHorizon::Annualized365Days && delta != 0 {
                assert_eq!(
                    got.get(3),
                    Some(&MwrOutcome::Solved(expected_bps)),
                    "multi-sign-change half-bps annualized mismatch for delta={delta}"
                );
            }
        }
    }
}
