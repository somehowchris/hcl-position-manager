//! Reproducible Criterion benchmarks for `hpm-kernel` hot-path math and rewrite validators.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use hpm_kernel::{
    CustodyNodeMode, ExactAllocationCheck, FlatTreeNode, Rounding, aggregate_tree_nav,
    check_exact_allocation, checked_mul_div_u64, checked_mul_div_u128, checked_mul_div_u256,
    compound_threshold_met, deviation_exceeds, evaluate_gate_freshness, evaluate_time_gate,
    exceeds_drain_guard_u128, fee_drag_within_bps, min_economic_amount, share_within_tolerance,
    split_exact_u128, verify_flow_rewrite, verify_round_conservation, verify_topo_order,
};

fn bench_mul_div(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_kernel/mul_div");
    group.bench_function("u64_ceil", |b| {
        b.iter(|| {
            checked_mul_div_u64(
                black_box(15_372_286_728_091_293_012),
                black_box(6),
                black_box(5),
                Rounding::Up,
            )
        });
    });
    group.bench_function("u128_wide_ceil", |b| {
        b.iter(|| {
            checked_mul_div_u128(
                black_box(10u128.pow(24)),
                black_box(1_045_321_987_654_321_098),
                black_box(10u128.pow(18)),
                Rounding::Up,
            )
        });
    });
    group.bench_function("u256_single_limb_bps", |b| {
        b.iter(|| {
            checked_mul_div_u256(
                black_box([0x1234_5678, 0x9ABC_DEF0, 123, 0]),
                black_box([9_970, 0, 0, 0]),
                black_box([10_000, 0, 0, 0]),
                Rounding::Down,
            )
        });
    });
    group.bench_function("u256_full_4limb_div", |b| {
        b.iter(|| {
            checked_mul_div_u256(
                black_box([0xDEAD_BEEF, 0xCAFE_BABE, 0x1111_2222, 1]),
                black_box([0x1000, 0x2000, 0x3000, 0]),
                black_box([0xFFFF, 0xAAAA, 0x5555, 1]),
                Rounding::Up,
            )
        });
    });
    group.finish();
}

fn bench_guards_and_rewrites(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_kernel/validators");
    group.bench_function("drain_guard_u128", |b| {
        b.iter(|| {
            exceeds_drain_guard_u128(
                black_box(100_000_000_000_000_000_000),
                black_box(99_249_000_000_000_000_000),
                black_box(75),
            )
        });
    });

    let tree: Vec<FlatTreeNode> = (0u128..512)
        .map(|i| FlatTreeNode {
            nav_base: 1_000_000 + i,
            custody_mode: if i % 4 == 3 {
                CustodyNodeMode::Held
            } else {
                CustodyNodeMode::LookThroughOnly
            },
        })
        .collect();
    group.bench_function("aggregate_tree_nav_512", |b| {
        b.iter(|| aggregate_tree_nav(black_box(&tree)));
    });

    let edges: Vec<(u32, u32)> = (0u32..1023).map(|i| (i, i + 1)).collect();
    let ranks: Vec<u32> = (0u32..1024).collect();
    group.bench_function("verify_topo_order_1024", |b| {
        b.iter(|| verify_topo_order(black_box(&edges), black_box(&ranks)));
    });

    let ext_out = [15_000u128; 16];
    let pos_in = [35_000u128; 16];
    let pos_out = [50_000u128; 16];
    let child_out = [35_000u128; 32];
    let child_min = [34_900u128; 32];
    group.bench_function("verify_flow_rewrite_32", |b| {
        b.iter(|| {
            verify_flow_rewrite(
                black_box(&[]),
                black_box(&ext_out),
                black_box(&pos_in),
                black_box(&pos_out),
                black_box(&child_out),
                black_box(&child_min),
            )
        });
    });
    group.finish();
}

fn bench_policy_math(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_kernel/policy_math");

    // 20 entries: the largest allocation a policy binds in one call.
    let weights: [u128; 20] = core::array::from_fn(|i| 400 + u128::try_from(i).unwrap_or(0));
    let stake = 1_234_567_890_123_456_789_012_345u128;
    group.bench_function("split_exact_u128_20", |b| {
        let mut out = [0u128; 20];
        b.iter(|| split_exact_u128(black_box(stake), black_box(&weights), black_box(&mut out)));
    });
    // Sanity check once outside the measurement loop, so the next two benches measure the exact
    // path rather than an early return (zero unwrap/panic!).
    let mut amounts = [0u128; 20];
    assert!(
        split_exact_u128(stake, &weights, &mut amounts).is_ok()
            && check_exact_allocation(stake, &amounts, 20) == ExactAllocationCheck::Exact,
        "policy_math bench fixture must split exactly"
    );
    group.bench_function("check_exact_allocation_20", |b| {
        b.iter(|| check_exact_allocation(black_box(stake), black_box(&amounts), black_box(20)));
    });
    group.bench_function("verify_round_conservation_20", |b| {
        b.iter(|| verify_round_conservation(black_box(stake), black_box(&amounts), black_box(0)));
    });

    group.bench_function("deviation_exceeds", |b| {
        b.iter(|| {
            deviation_exceeds(
                black_box(1_000_000_000_000_000_011_000),
                black_box(1_000_000_000_000_000_000_000),
                black_box(1),
                black_box(1_000),
            )
        });
    });
    group.bench_function("share_within_tolerance", |b| {
        b.iter(|| {
            share_within_tolerance(
                black_box(208_400_000_000_000_000_000),
                black_box(1_000_000_000_000_000_000_000),
                black_box(2_084),
                black_box(1),
            )
        });
    });
    group.bench_function("fee_drag_within_bps", |b| {
        b.iter(|| {
            fee_drag_within_bps(
                black_box(25_000_000_000),
                black_box(150_000),
                black_box(300),
            )
        });
    });
    group.bench_function("min_economic_amount", |b| {
        b.iter(|| min_economic_amount(black_box(150_000), black_box(300)));
    });
    group.bench_function("compound_threshold_met_wide", |b| {
        b.iter(|| {
            compound_threshold_met(
                black_box(u128::MAX >> 1),
                black_box(u128::MAX >> 3),
                black_box(u128::MAX >> 2),
            )
        });
    });
    group.bench_function("evaluate_time_gate", |b| {
        b.iter(|| {
            evaluate_time_gate(
                black_box(1_793_901_600 + 169_199),
                black_box(1_793_901_600),
                black_box(169_200),
            )
        });
    });
    group.bench_function("evaluate_gate_freshness", |b| {
        b.iter(|| {
            evaluate_gate_freshness(
                black_box(64_184_800),
                black_box(64_184_812),
                black_box(1_793_905_200),
                black_box(1_793_905_230),
                black_box(120),
            )
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_mul_div,
    bench_guards_and_rewrites,
    bench_policy_math
);
criterion_main!(benches);
