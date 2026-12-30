//! Reproducible 2-vCPU Criterion benchmarks for `hpm-accounting`:
//! 1. 500-position nested Claim Graph deduplication + Dual Valuation + `PortfolioSnapshot` build
//! 2. 365-day historical TWR + fixed-point MWR/XIRR + FIFO lot attribution + RFC 4180 CSV export
//! 3. Chronological acquisitions with and without tracking one open lot

use std::hint::black_box;

use alloy_primitives::{Address, B256, U256, address};
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_accounting::{
    AcquisitionRequest, CashFlowKind, CustodyRootKey, DenomDisplaySpec, DisposalRequest,
    DualValuationPolicy, HistoricalCheckpointInput, LayerAttribution, LotLedger, OwnershipClaim,
    PortfolioBuildInput, PositionLayerSpec, SignedU256, UnwindValuationInput,
    build_historical_analytics_export, build_portfolio_snapshot, compute_dual_valuation,
    export_historical_csv,
};
use hpm_domain::{
    AssetId, BlockRef, Bps, Chain, CostBasisMethod, Known, PositionId, ProtocolId, ReceiptStandard,
    ValuationCompleteness,
};
use hpm_kernel::CustodyNodeMode;

const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");

fn make_token_addr(index: u32) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x55;
    let idx_bytes = index.to_be_bytes();
    bytes[16] = idx_bytes[0];
    bytes[17] = idx_bytes[1];
    bytes[18] = idx_bytes[2];
    bytes[19] = idx_bytes[3];
    Address::from(bytes)
}

fn build_two_layer_stack(
    idx: u32,
    base_weth: AssetId,
    policy: DualValuationPolicy,
) -> PositionLayerSpec {
    let inner_asset = AssetId::erc20(Chain::Base, make_token_addr(idx.saturating_mul(2)));
    let outer_asset = AssetId::erc20(
        Chain::Base,
        make_token_addr(idx.saturating_mul(2).saturating_add(1)),
    );

    let outer_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: outer_asset,
        token_id: None,
    };
    let inner_root = CustodyRootKey {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::BeefyClm,
        receipt_asset: inner_asset,
        token_id: None,
    };

    let mark = U256::from(10_000_000u64.saturating_add(u64::from(idx)));
    let real = U256::from(9_960_000u64.saturating_add(u64::from(idx)));
    let Ok(dv) = compute_dual_valuation(
        base_weth,
        Known::Known(mark),
        &UnwindValuationInput::Executable {
            net_realizable_base: real,
            joint_realizable_base: Some(real),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(30_000u64),
            protocol_exit_fees_base: U256::from(5_000u64),
            gas_cost_base: U256::from(5_000u64),
        },
        policy,
    ) else {
        std::process::abort();
    };

    let Ok(outer_id) = PositionId::new(format!("pos_{idx}_outer")) else {
        std::process::abort();
    };
    let Ok(inner_id) = PositionId::new(format!("pos_{idx}_inner")) else {
        std::process::abort();
    };

    let outer_node = PositionLayerSpec {
        position_id: outer_id,
        label: format!("Pendle Wrapper #{idx}"),
        chain: Chain::Base,
        protocol: ProtocolId::PendleV4,
        layer_depth: 1,
        layer_kind: "yield_tokenization".to_owned(),
        claim: OwnershipClaim {
            root: outer_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: mark,
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: mark,
            realizable_value_base: real,
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(9_500_000u64)),
            native_yield: SignedU256::positive(U256::from(300_000u64)),
            swap_fees: SignedU256::positive(U256::from(100_000u64)),
            incentive_emissions: SignedU256::positive(U256::from(100_000u64)),
            ..LayerAttribution::default()
        },
        dual_valuation: dv.clone(),
        health: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };

    PositionLayerSpec {
        position_id: inner_id,
        label: format!("Beefy Underlying #{idx}"),
        chain: Chain::Base,
        protocol: ProtocolId::BeefyClm,
        layer_depth: 0,
        layer_kind: "vault_wrapper".to_owned(),
        claim: OwnershipClaim {
            root: inner_root,
            standard: ReceiptStandard::Erc4626Share,
            observed_quantity: mark,
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(outer_root),
            mark_value_base: mark,
            realizable_value_base: real,
        },
        attribution: LayerAttribution::default(),
        dual_valuation: dv,
        health: None,
        risk_flags: Vec::new(),
        children: vec![outer_node],
    }
}

fn build_500_nested_positions(policy: DualValuationPolicy) -> PortfolioBuildInput {
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    // 250 two-layer stacks = 500 nested position nodes (250 look-through + 250 held outer roots).
    let trees = (0u32..250u32)
        .map(|idx| build_two_layer_stack(idx, base_weth, policy))
        .collect();

    PortfolioBuildInput {
        owner: OWNER,
        denom: DenomDisplaySpec {
            base_currency: base_weth,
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

fn build_365_day_series() -> Vec<HistoricalCheckpointInput> {
    let t0 = 1_767_225_600u64;
    let day = 86_400u64;
    let mut series = Vec::with_capacity(365);
    let mut nav = 100_000_000u64;

    for d in 0u64..365u64 {
        let cf = if d == 90 {
            nav = nav.saturating_add(25_000_000);
            SignedU256::positive(U256::from(25_000_000u64))
        } else if d == 210 {
            nav = nav.saturating_sub(20_000_000);
            SignedU256::negative(U256::from(20_000_000u64))
        } else {
            SignedU256::ZERO
        };
        nav = nav.saturating_add(45_000);
        let mark = U256::from(nav);
        let real = U256::from(nav.saturating_sub(nav / 500));

        series.push(HistoricalCheckpointInput {
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 40_000_000u64.saturating_add(d.saturating_mul(43_200)),
                hash: B256::repeat_byte(u8::try_from(d % 251).unwrap_or(1)),
                parent_hash: B256::repeat_byte(
                    u8::try_from((d.saturating_add(250)) % 251).unwrap_or(1),
                ),
                state_root: B256::repeat_byte(0x42),
                timestamp: t0.saturating_add(d.saturating_mul(day)),
            },
            onchain_mark_base: Some(mark),
            swap_realizable_base: Some(real),
            external_cashflow_base: cf,
            principal_base: SignedU256::positive(U256::from(105_000_000u64)),
            native_yield_base: SignedU256::positive(U256::from(d.saturating_mul(30_000))),
            swap_fees_base: SignedU256::positive(U256::from(d.saturating_mul(10_000))),
            incentives_base: SignedU256::positive(U256::from(d.saturating_mul(5_000))),
            protocol_fees_base: SignedU256::ZERO,
            gas_fees_base: SignedU256::positive(U256::from(d.saturating_mul(500))),
            realized_pnl_base: SignedU256::ZERO,
            unrealized_pnl_base: SignedU256::positive(U256::from(d.saturating_mul(44_500))),
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        });
    }
    series
}

fn bench_lot_appends(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    asset: AssetId,
    position: &PositionId,
) {
    for method in [CostBasisMethod::Fifo, CostBasisMethod::WeightedAverage] {
        for every in [0, 1, 16] {
            let name = format!("lot_append_{method:?}_8192_lookup_every_{every}");
            group.bench_function(name, |b| {
                b.iter(|| {
                    let mut ledger = LotLedger::new(asset, method);
                    let mut tracked = None;
                    for i in 1_u64..=8192 {
                        let request = AcquisitionRequest {
                            lot_id: format!("lot-{i}"),
                            position_id: position.clone(),
                            asset,
                            timestamp_unix_secs: i,
                            quantity: U256::from(100),
                            cost_base: U256::from(10_000),
                            cash_flow_kind: CashFlowKind::ExternalDeposit,
                        };
                        assert!(ledger.record_acquisition(request).is_ok(), "book lot");
                        if every == 0 || !i.is_multiple_of(every) {
                            continue;
                        }
                        let seq = tracked.get_or_insert_with(|| {
                            let lots = ledger.open_lots();
                            let Some(first) = lots.first() else {
                                std::process::abort();
                            };
                            first.acquisition_seq
                        });
                        let lot = ledger.open_lot_of(position, asset, black_box(*seq));
                        assert!(
                            black_box(lot).is_some_and(|l| l.lot_id == "lot-1"),
                            "track first lot"
                        );
                    }
                    black_box(ledger)
                });
            });
        }
    }
}

fn bench_multi_pos_ledger(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    base_weth: AssetId,
) {
    let multi_pos_ids: Vec<PositionId> = (0u32..10u32)
        .filter_map(|p| PositionId::new(format!("nuanced_pos_{p}")).ok())
        .collect();
    let multi_assets: Vec<AssetId> = (0u32..10u32)
        .map(|p| AssetId::erc20(Chain::Base, make_token_addr(2_000u32.saturating_add(p))))
        .collect();
    group.bench_function("nuanced_multi_pos_fifo_and_specific_id_365", |b| {
        b.iter(|| {
            let mut ledger = LotLedger::new(black_box(base_weth), CostBasisMethod::Fifo);
            for i in 0u64..365u64 {
                let slot = usize::try_from(i % 10).unwrap_or(0);
                if let (Some(pid), Some(&ast)) = (multi_pos_ids.get(slot), multi_assets.get(slot)) {
                    let _ = ledger.record_acquisition(AcquisitionRequest {
                        lot_id: format!("nlot-{i}"),
                        position_id: pid.clone(),
                        asset: ast,
                        timestamp_unix_secs: 1_767_225_600u64
                            .saturating_add(i.saturating_mul(86_400)),
                        quantity: U256::from(1_000u64.saturating_add(i % 250)),
                        cost_base: U256::from(10_000u64.saturating_add(i.saturating_mul(7))),
                        cash_flow_kind: CashFlowKind::ExternalDeposit,
                    });
                }
            }
            for i in 0u64..180u64 {
                let slot = usize::try_from(i % 10).unwrap_or(0);
                if let (Some(pid), Some(&ast)) = (multi_pos_ids.get(slot), multi_assets.get(slot)) {
                    let _ = ledger.record_disposal(&DisposalRequest {
                        position_id: pid.clone(),
                        asset: ast,
                        timestamp_unix_secs: 1_798_761_600u64
                            .saturating_add(i.saturating_mul(86_400)),
                        quantity: U256::from(1_200u64.saturating_add(i % 100)),
                        proceeds_base: U256::from(14_000u64.saturating_add(i)),
                        specific_lot_id: None,
                        cash_flow_kind: CashFlowKind::ExternalWithdrawal,
                    });
                }
            }
            let mut total_pos_basis = U256::ZERO;
            for pid in &multi_pos_ids {
                total_pos_basis = total_pos_basis.saturating_add(
                    ledger
                        .remaining_cost_basis_for_position(pid)
                        .unwrap_or(U256::ZERO),
                );
            }
            black_box((ledger.total_remaining_cost_basis(), total_pos_basis))
        });
    });
}

fn bench_accounting(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_accounting");
    let policy = DualValuationPolicy::standard(Bps::new(200).unwrap_or(Bps::ZERO), 5);
    let portfolio_input = build_500_nested_positions(policy);

    group.bench_function("claim_graph_dual_valuation_500_positions", |b| {
        b.iter(|| build_portfolio_snapshot(black_box(&portfolio_input)));
    });

    let series_365 = build_365_day_series();
    let base_weth = AssetId::erc20(Chain::Base, WETH_BASE);
    group.bench_function("historical_365d_twr_mwr_csv_export", |b| {
        b.iter(|| {
            if let Ok(exp) = build_historical_analytics_export(
                black_box(OWNER),
                black_box(base_weth),
                CostBasisMethod::Fifo,
                black_box(&series_365),
            ) {
                black_box(export_historical_csv(&exp));
            }
        });
    });

    let Ok(pos_id) = PositionId::new("bench_lot_pos") else {
        std::process::abort();
    };
    let asset = AssetId::erc20(Chain::Base, make_token_addr(999));
    bench_lot_appends(&mut group, asset, &pos_id);
    group.bench_function("fifo_lot_ledger_365_acquisitions_and_disposals", |b| {
        b.iter(|| {
            let mut ledger = LotLedger::new(base_weth, CostBasisMethod::Fifo);
            for i in 0u64..365u64 {
                let _ = ledger.record_acquisition(AcquisitionRequest {
                    lot_id: format!("lot-{i}"),
                    position_id: pos_id.clone(),
                    asset,
                    timestamp_unix_secs: 1_767_225_600u64.saturating_add(i.saturating_mul(86_400)),
                    quantity: U256::from(1_000u64),
                    cost_base: U256::from(10_000u64.saturating_add(i)),
                    cash_flow_kind: CashFlowKind::ExternalDeposit,
                });
            }
            for i in 0u64..180u64 {
                let _ = ledger.record_disposal(&DisposalRequest {
                    position_id: pos_id.clone(),
                    asset,
                    timestamp_unix_secs: 1_798_761_600u64.saturating_add(i.saturating_mul(86_400)),
                    quantity: U256::from(1_500u64),
                    proceeds_base: U256::from(16_000u64),
                    specific_lot_id: None,
                    cash_flow_kind: CashFlowKind::ExternalWithdrawal,
                });
            }
            black_box(ledger.total_remaining_cost_basis())
        });
    });

    if let Ok(exp_for_csv) =
        build_historical_analytics_export(OWNER, base_weth, CostBasisMethod::Fifo, &series_365)
    {
        group.bench_function("export_historical_csv_only_365d", |b| {
            b.iter(|| black_box(export_historical_csv(black_box(&exp_for_csv))));
        });
    }

    bench_multi_pos_ledger(&mut group, base_weth);

    group.finish();
}

criterion_group!(benches, bench_accounting);
criterion_main!(benches);
