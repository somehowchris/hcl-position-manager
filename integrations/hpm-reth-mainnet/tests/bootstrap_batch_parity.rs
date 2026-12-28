//! Differential parity tests for `bootstrap_pool_snapshot_from_mdbx` verifying `O(N)` batched
//! admission against sequential single-pool admission across empty specs, single-spec fast-path,
//! active & `Empty`-liquidity `UniV2`/`UniV3`/`AeroCl` pools, undeployed accounts, empty codehash
//! EOAs, EIP-7702 delegated EOAs (`0xef0100`), duplicate specs, and unsupported pool kinds.

#![forbid(unsafe_code)]
#![expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "differential bootstrap parity tests assert loudly on exact bit-for-bit equality"
)]

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, keccak256};
use hpm_domain::{BlockRef, Chain, SwapWireAbi};
use hpm_exex_core::{CanonicalStateReader, DiscoveredEntityKind, DiscoveryTrustTier};
use hpm_exex_indexer::discovery::{
    DiscoveredEntityRecord, DiscoveredPoolParams, SAFETY_FLAGS_ALL_CLEAN,
};
use hpm_exex_indexer::{
    DecodedClmmSlot0, InitialLiquidity, PoolSnapshotMutator, decode_univ2_slot8,
    decode_univ3_slot0, encode_univ2_slot8, encode_univ3_slot0, find_pool_by_address,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, PoolFlags, PoolKindTag, PoolSnapshot, ReversibleBlockDelta,
};
use hpm_reth_mainnet::{BootstrapPoolSpec, bootstrap_pool_snapshot_from_mdbx, empty_pool_snapshot};
use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, SimStateRead, WitnessMissPolicy};

fn make_addr(tag: u32) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0xAA;
    bytes[16..20].copy_from_slice(&tag.to_be_bytes());
    Address::from(bytes)
}

const fn make_head_ref() -> BlockRef {
    BlockRef {
        chain: Chain::EthereumMainnet,
        number: 22_000_000,
        hash: B256::repeat_byte(0x42),
        parent_hash: B256::repeat_byte(0x41),
        state_root: B256::repeat_byte(0x43),
        // Pre-Cancun timestamp so `maybe_session` is deterministically `None` (pure storage parity).
        timestamp: 1_700_000_000,
    }
}

fn encode_slot0(sqrt_price_x96: U256, tick: i32) -> U256 {
    encode_univ3_slot0(&DecodedClmmSlot0 {
        sqrt_price_x96,
        tick,
        observation_index: 0,
        observation_cardinality: 1,
        observation_cardinality_next: 1,
        fee_protocol: 0,
        unlocked: true,
    })
}

fn reference_bootstrap_sequential(
    head_ref: BlockRef,
    reader: &CanonicalStateReader,
    specs: &[BootstrapPoolSpec],
) -> (PoolSnapshot, usize) {
    let mut snapshot = empty_pool_snapshot(head_ref).expect("empty snapshot");
    let mut hydrated_count = 0usize;
    let mut scratch_delta = ReversibleBlockDelta {
        block_number: head_ref.number,
        block_hash: B256Bytes::from(head_ref.hash),
        parent_hash: B256Bytes::from(head_ref.parent_hash),
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    let mut scratch_touched = Vec::new();

    for spec in specs {
        let Some(acct) = reader.basic_account(spec.address).expect("acct read") else {
            continue;
        };
        if acct.code_hash == KECCAK256_EMPTY || acct.code_hash.is_zero() {
            continue;
        }
        if let Ok(code) = reader.code_by_hash(acct.code_hash)
            && code.original_byte_slice().starts_with(&[0xef, 0x01, 0x00])
        {
            continue;
        }
        let record = DiscoveredEntityRecord {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            block_number: head_ref.number,
            block_hash: B256Bytes::from(head_ref.hash),
            tx_hash: B256Bytes::default(),
            codehash: B256Bytes::from(acct.code_hash),
            impl_address: None,
            impl_codehash: None,
            safety_flags: SAFETY_FLAGS_ALL_CLEAN,
            entity: DiscoveredEntityKind::AmmPool {
                address: AddressBytes::from(spec.address),
                singleton_pool_id: None,
                pool_kind_tag: spec.pool_kind as u8,
                wire_abi: spec.wire_abi as u8,
                tokens: vec![
                    AddressBytes::from(spec.tokens[0]),
                    AddressBytes::from(spec.tokens[1]),
                ],
                trust_tier: DiscoveryTrustTier::ManifestPinned,
            },
            pool_params: DiscoveredPoolParams {
                fee_ppm: spec.fee_ppm,
                tick_spacing: spec.tick_spacing,
                is_stable: None,
                token0_decimals: spec.token0_decimals,
                token1_decimals: spec.token1_decimals,
                factory_address: None,
            },
        };
        match spec.pool_kind {
            PoolKindTag::UniV2 => {
                let slot8 = reader
                    .storage_at(spec.address, U256::from(8u64))
                    .expect("slot8");
                let decoded = decode_univ2_slot8(slot8);
                let init_liq = if decoded.reserve0 > 0 && decoded.reserve1 > 0 {
                    InitialLiquidity::NonZero
                } else {
                    InitialLiquidity::Empty
                };
                if PoolSnapshotMutator::admit_discovered_amm_pool(
                    &mut snapshot,
                    &record,
                    None,
                    init_liq,
                )
                .expect("admit v2")
                .is_some()
                    && let Some((_, row_idx, _)) = find_pool_by_address(&snapshot, spec.address)
                {
                    PoolSnapshotMutator::apply_univ2_reserves(
                        &mut snapshot,
                        row_idx,
                        decoded.reserve0,
                        decoded.reserve1,
                        &mut scratch_delta,
                        &mut scratch_touched,
                    )
                    .expect("apply v2");
                    hydrated_count += 1;
                }
            }
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                let slot0_word = reader.storage_at(spec.address, U256::ZERO).expect("slot0");
                let decoded = decode_univ3_slot0(slot0_word);
                let liq_word = reader
                    .storage_at(spec.address, U256::from(4u64))
                    .expect("slot4");
                let liquidity = u128::try_from(liq_word & U256::from(u128::MAX)).unwrap_or(0);
                let init_liq = if liquidity > 0 && !decoded.sqrt_price_x96.is_zero() {
                    InitialLiquidity::NonZero
                } else {
                    InitialLiquidity::Empty
                };
                if PoolSnapshotMutator::admit_discovered_amm_pool(
                    &mut snapshot,
                    &record,
                    None,
                    init_liq,
                )
                .expect("admit clmm")
                .is_some()
                    && let Some((_, row_idx, _)) = find_pool_by_address(&snapshot, spec.address)
                {
                    let sqrt_price = if decoded.sqrt_price_x96.is_zero() {
                        U256::from(1u128 << 96)
                    } else {
                        decoded.sqrt_price_x96
                    };
                    PoolSnapshotMutator::apply_clmm_state(
                        &mut snapshot,
                        spec.pool_kind,
                        row_idx,
                        sqrt_price,
                        decoded.tick,
                        liquidity,
                        &mut scratch_delta,
                        &mut scratch_touched,
                    )
                    .expect("apply clmm");
                    hydrated_count += 1;
                }
            }
            _ => {}
        }
    }
    snapshot.validate_invariants().expect("seq invariants");
    (snapshot, hydrated_count)
}

#[test]
fn bootstrap_empty_and_single_spec_fast_paths() {
    let head_ref = make_head_ref();
    let mut witness = OfflineWitnessSnapshot::new();
    let pool_addr = make_addr(10);
    let tok0 = make_addr(1);
    let tok1 = make_addr(2);
    let _ = witness.insert_contract(pool_addr, &[0x60, 0x00, 0x60, 0x00, 0xf3], U256::ZERO, 1);
    witness.insert_storage(
        pool_addr,
        U256::from(8u64),
        encode_univ2_slot8(500_000, 750_000, 1_700_000_000),
    );
    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    // Empty fast path.
    let (empty_snap, empty_count) =
        bootstrap_pool_snapshot_from_mdbx(head_ref, Some(0), &reader, &[]).expect("empty specs");
    assert_eq!(empty_count, 0);
    assert_eq!(empty_snap.csr.num_pools, 0);
    empty_snap.validate_invariants().expect("empty invariants");

    // Single-spec fast path.
    let single_spec = [BootstrapPoolSpec {
        address: pool_addr,
        pool_kind: PoolKindTag::UniV2,
        tokens: [tok0, tok1],
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(3_000),
        tick_spacing: None,
        token0_decimals: Some(18),
        token1_decimals: Some(6),
    }];
    let (single_snap, single_count) =
        bootstrap_pool_snapshot_from_mdbx(head_ref, Some(0), &reader, &single_spec)
            .expect("single spec");
    assert_eq!(single_count, 1);
    assert_eq!(single_snap.uni_v2.reserve0, vec![500_000]);
    assert_eq!(single_snap.uni_v2.reserve1, vec![750_000]);
    assert!(single_snap.bitmaps.active_pools.contains(0));
}

#[test]
fn bootstrap_batch_matches_sequential_keccak_across_empty_liq_duplicates_and_7702() {
    let head_ref = make_head_ref();
    let mut witness = OfflineWitnessSnapshot::new();
    let mut specs = Vec::new();
    let dummy_code: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];

    // 1. Interleaved active & Empty-liquidity UniV2 pools (30 total: 20 active, 10 empty).
    for i in 0u32..30u32 {
        let addr = make_addr(1_000 + i);
        let t0 = make_addr(1 + (i % 6));
        let t1 = make_addr(10 + (i % 15));
        let _ = witness.insert_contract(addr, dummy_code, U256::ZERO, 1);
        let (r0, r1) = if i % 3 == 0 {
            if i % 6 == 0 {
                (0, 500_000)
            } else {
                (500_000, 0)
            }
        } else {
            (
                1_000_000 + u128::from(i) * 100,
                2_000_000 + u128::from(i) * 50,
            )
        };
        witness.insert_storage(
            addr,
            U256::from(8u64),
            encode_univ2_slot8(r0, r1, 1_700_000_000),
        );
        specs.push(BootstrapPoolSpec {
            address: addr,
            pool_kind: PoolKindTag::UniV2,
            tokens: [t0, t1],
            wire_abi: SwapWireAbi::UniV2,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            token0_decimals: Some(18),
            token1_decimals: Some(6),
        });
    }

    // 2. Interleaved active & Empty-liquidity UniV3 & AeroCl pools (30 total).
    for i in 0u32..30u32 {
        let addr = make_addr(2_000 + i);
        let t0 = make_addr(1 + (i % 5));
        let t1 = make_addr(30 + (i % 12));
        let _ = witness.insert_contract(addr, dummy_code, U256::ZERO, 1);
        let kind = if i % 5 == 0 {
            PoolKindTag::AeroCl
        } else {
            PoolKindTag::UniV3
        };
        let (sqrt_price, tick, liq) = match i % 4 {
            0 => (U256::ZERO, 0i32, 0u128),
            1 => (
                U256::from((1u128 << 96) + u128::from(i) * 7),
                -120i32,
                0u128,
            ),
            _ => (
                U256::from((1u128 << 96) + u128::from(i) * 1_000),
                if i % 2 == 0 { 240 } else { -360 },
                5_000_000 + u128::from(i) * 10_000,
            ),
        };
        witness.insert_storage(addr, U256::ZERO, encode_slot0(sqrt_price, tick));
        witness.insert_storage(addr, U256::from(4u64), U256::from(liq));
        specs.push(BootstrapPoolSpec {
            address: addr,
            pool_kind: kind,
            tokens: [t0, t1],
            wire_abi: SwapWireAbi::UniV3Router02,
            fee_ppm: Some(500),
            tick_spacing: Some(10),
            token0_decimals: Some(18),
            token1_decimals: Some(18),
        });
    }

    // 3. Undeployed pool (no account in witness).
    specs.push(BootstrapPoolSpec {
        address: make_addr(8_001),
        pool_kind: PoolKindTag::UniV2,
        tokens: [make_addr(1), make_addr(2)],
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(3_000),
        tick_spacing: None,
        token0_decimals: Some(18),
        token1_decimals: Some(18),
    });

    // 4. EIP-7702 delegated EOA (`0xef0100` prefix) — MUST be rejected.
    let eip7702_addr = make_addr(8_002);
    let mut del_code = vec![0xef, 0x01, 0x00];
    del_code.extend_from_slice(make_addr(99).as_slice());
    let _ = witness.insert_contract(eip7702_addr, &del_code, U256::ZERO, 1);
    witness.insert_storage(
        eip7702_addr,
        U256::from(8u64),
        encode_univ2_slot8(999, 999, 1_700_000_000),
    );
    specs.push(BootstrapPoolSpec {
        address: eip7702_addr,
        pool_kind: PoolKindTag::UniV2,
        tokens: [make_addr(1), make_addr(2)],
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(3_000),
        tick_spacing: None,
        token0_decimals: Some(18),
        token1_decimals: Some(18),
    });

    // 5. Unsupported pool kind (must be skipped cleanly).
    let unsupported_addr = make_addr(8_003);
    let _ = witness.insert_contract(unsupported_addr, dummy_code, U256::ZERO, 1);
    specs.push(BootstrapPoolSpec {
        address: unsupported_addr,
        pool_kind: PoolKindTag::CurveNg,
        tokens: [make_addr(1), make_addr(2)],
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(400),
        tick_spacing: None,
        token0_decimals: Some(18),
        token1_decimals: Some(18),
    });

    // 6. Duplicate specs (exact duplicates + invalid tok0 == tok1 preceding a valid spec).
    specs.push(specs[0].clone());
    specs.push(specs[3].clone());
    specs.push(specs[30].clone());
    specs.push(specs[32].clone());

    let dup_edge_addr = make_addr(8_004);
    let _ = witness.insert_contract(dup_edge_addr, dummy_code, U256::ZERO, 1);
    witness.insert_storage(
        dup_edge_addr,
        U256::from(8u64),
        encode_univ2_slot8(444_444, 555_555, 1_700_000_000),
    );
    specs.push(BootstrapPoolSpec {
        address: dup_edge_addr,
        pool_kind: PoolKindTag::UniV2,
        tokens: [make_addr(1), make_addr(1)], // Invalid tok0 == tok1!
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(3_000),
        tick_spacing: None,
        token0_decimals: Some(18),
        token1_decimals: Some(18),
    });
    specs.push(BootstrapPoolSpec {
        address: dup_edge_addr,
        pool_kind: PoolKindTag::UniV2,
        tokens: [make_addr(1), make_addr(2)], // Valid spec for same address!
        wire_abi: SwapWireAbi::UniV2,
        fee_ppm: Some(3_000),
        tick_spacing: None,
        token0_decimals: Some(18),
        token1_decimals: Some(18),
    });

    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let (batch_snap, batch_count) =
        bootstrap_pool_snapshot_from_mdbx(head_ref, Some(0), &reader, &specs)
            .expect("batched bootstrap");
    let (seq_snap, seq_count) = reference_bootstrap_sequential(head_ref, &reader, &specs);

    assert_eq!(batch_count, seq_count);
    assert_eq!(batch_count, 61);
    assert_eq!(batch_snap.csr.num_pools, 61);
    assert_eq!(
        batch_snap.bitmaps.active_pools.len(),
        seq_snap.bitmaps.active_pools.len()
    );
    let mut empty_seen = 0usize;
    for (idx, loc) in batch_snap.csr.pool_locator.iter().enumerate() {
        let pid = u32::try_from(idx).expect("pid u32");
        if !loc.flags.contains(PoolFlags::ACTIVE) {
            assert!(!batch_snap.bitmaps.active_pools.contains(pid));
            empty_seen += 1;
        }
    }
    assert!(
        empty_seen > 0,
        "expected Empty-liquidity pools to be tested"
    );

    let batch_rkyv = batch_snap.to_rkyv_bytes().expect("batch rkyv");
    let seq_rkyv = seq_snap.to_rkyv_bytes().expect("seq rkyv");
    assert_eq!(keccak256(&batch_rkyv), keccak256(&seq_rkyv));
    assert_eq!(batch_rkyv.as_slice(), seq_rkyv.as_slice());
}
