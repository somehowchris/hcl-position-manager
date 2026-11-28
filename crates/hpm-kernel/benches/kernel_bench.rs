//! Reproducible Criterion benchmarks for `hpm-kernel` hot-path math and rewrite validators.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use hpm_kernel::{
    CustodyNodeMode, FlatTreeNode, Rounding, aggregate_tree_nav, checked_mul_div_u64,
    checked_mul_div_u128, checked_mul_div_u256, exceeds_drain_guard_u128, verify_flow_rewrite,
    verify_topo_order,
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

criterion_group!(benches, bench_mul_div, bench_guards_and_rewrites);
criterion_main!(benches);
