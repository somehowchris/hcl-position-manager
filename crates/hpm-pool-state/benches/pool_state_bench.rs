//! Reproducible Criterion benchmarks for `hpm-pool-state` CSR traversal, Roaring bitmap
//! pruning, and `rkyv` zero-copy snapshot loading (`ADR-021`).

use std::hint::black_box;

use alloy_primitives::{Address, B256};
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{BlockRef, Chain};
use hpm_pool_state::{
    AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, SubgraphFilterFlags, TokenFlags, TokenId,
    TokenMeta,
};

fn build_benchmark_snapshot(num_tokens: u32, num_pools: u32) -> Option<PoolSnapshot> {
    let tokens: Vec<TokenMeta> = (0..num_tokens)
        .map(|i| {
            let mut bytes = [0u8; 20];
            let le = i.to_le_bytes();
            bytes[16] = le[0];
            bytes[17] = le[1];
            bytes[18] = le[2];
            bytes[19] = le[3];
            TokenMeta {
                address: AddressBytes::from(Address::new(bytes)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            }
        })
        .collect();

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(usize::try_from(num_pools).unwrap_or(0));
    let mut locators = Vec::with_capacity(usize::try_from(num_pools).unwrap_or(0));
    for p in 0..num_pools {
        let t0 = TokenId(p % 8); // hub-heavy distribution
        let t1 = TokenId((p % (num_tokens - 1)) + 1);
        pairs.push([t0, t1]);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: p,
        });
    }
    let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let csr = PoolGraphCsr::build(num_tokens, &slices, locators).ok()?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..num_pools);
    bitmaps.touching_hubs.insert_range(0..num_pools);

    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: 63_456_538,
        hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0x99),
        state_root: B256::repeat_byte(0x88),
        timestamp: 1_795_000_000,
    });
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    for p in 0..num_pools {
        snap.uni_v2.pool_ids.push(PoolId(p));
        snap.uni_v2.addresses.push(AddressBytes::default());
        snap.uni_v2.reserve0.push(1_000_000_000_000);
        snap.uni_v2.reserve1.push(2_000_000_000_000);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);
    }
    Some(snap)
}

fn bench_pool_state(c: &mut Criterion) {
    let Some(snap) = build_benchmark_snapshot(1_024, 10_000) else {
        return;
    };
    let Ok(rkyv_bytes) = snap.to_rkyv_bytes() else {
        return;
    };

    let mut group = c.benchmark_group("hpm_pool_state");
    group.bench_function("csr_hub_traverse_10k_pools", |b| {
        b.iter(|| {
            let mut sum = 0u64;
            if let Some(pools) = snap.pools_for_token(black_box(TokenId(0))) {
                for &pid in pools {
                    if let Some(loc) = snap.csr.locator(pid)
                        && let Ok(row) = usize::try_from(loc.row_index)
                        && let Some(&r0) = snap.uni_v2.reserve0.get(row)
                    {
                        sum = sum.wrapping_add(u64::try_from(r0 & 0xFFFF).unwrap_or(0));
                    }
                }
            }
            sum
        });
    });

    group.bench_function("roaring_eligible_10k_pools", |b| {
        b.iter(|| {
            snap.bitmaps.eligible_pools(
                black_box(u16::MAX),
                black_box(SubgraphFilterFlags::DEFAULT_ROUTING),
            )
        });
    });

    group.bench_function("rkyv_zero_copy_access_10k_pools", |b| {
        b.iter(|| {
            PoolSnapshot::access_archived(black_box(rkyv_bytes.as_slice()))
                .ok()
                .and_then(|archived| archived.csr.pools_for_token(TokenId(0)).map(<[_]>::len))
        });
    });

    group.bench_function("rkyv_zero_copy_prevalidated_10k_pools", |b| {
        b.iter(|| {
            PoolSnapshot::access_archived_prevalidated(black_box(rkyv_bytes.as_slice()))
                .ok()
                .and_then(|archived| archived.csr.pools_for_token(TokenId(0)).map(<[_]>::len))
        });
    });

    group.bench_function("from_rkyv_bytes_owned_10k_pools", |b| {
        b.iter(|| {
            PoolSnapshot::from_rkyv_bytes(black_box(rkyv_bytes.as_slice()))
                .ok()
                .map(|s| black_box(s.csr.num_pools))
        });
    });

    group.finish();
}

criterion_group!(benches, bench_pool_state);
criterion_main!(benches);
