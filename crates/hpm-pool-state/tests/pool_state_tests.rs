//! Integration tests covering CSR incidence, all 9 `SoA` tables, sparse tick pages, Roaring
//! bitmap pruning, safe zero-copy `rkyv` snapshots, and `redb` ACID reorg rollback.

use alloy_primitives::{Address, B256, U256, address};
use hpm_domain::{BlockRef, Chain};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BlockHeaderRecord, ClmmDelta, CustodyKind, HookPolicy, PoolBitmaps,
    PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader,
    PoolStateError, RangeU32, RedbJournal, ReversibleBlockDelta, SolidlyCurveKind,
    SubgraphFilterFlags, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2Delta, UniV4PoolKey,
    VaultPauseState, apply_reverse_deltas,
};
use tempfile::tempdir;

fn sample_snapshot() -> Result<PoolSnapshot, PoolStateError> {
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let wsteth = address!("c1CBa3fCea344f92D9239c08C0568f6F2F0ee452");

    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(weth),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(usdc),
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(wsteth),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 3_500_000_000_000_000_000_000,
        },
    ];

    let active_safe =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let denied_hook = PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH);
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: active_safe,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroCl,
            flags: active_safe,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags: denied_hook,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags: active_safe,
            row_index: 0,
        },
    ];

    let csr = PoolGraphCsr::build(
        3,
        &[
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(2)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1), TokenId(2)],
        ],
        locators,
    )?;

    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..4);
    bitmaps.touching_hubs.insert_range(0..4);

    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: 63_456_538,
        hash: B256::repeat_byte(0x10),
        parent_hash: B256::repeat_byte(0x09),
        state_root: B256::repeat_byte(0x20),
        timestamp: 1_795_000_000,
    });

    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    populate_sample_tables(&mut snap, weth, usdc);
    Ok(snap)
}

fn populate_sample_tables(snap: &mut PoolSnapshot, weth: Address, usdc: Address) {
    // Populate UniV2
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2.addresses.push(AddressBytes::from(address!(
        "1111111111111111111111111111111111111111"
    )));
    snap.uni_v2.reserve0.push(10_000_000_000_000_000_000);
    snap.uni_v2.reserve1.push(30_000_000_000);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(95_000);

    // Populate AeroCL with sparse initialized tick page
    let page = snap
        .aero_cl
        .ticks
        .push_page(&[(-100, 50_000), (0, 25_000), (100, -75_000)])
        .unwrap_or_default();
    snap.aero_cl.pool_ids.push(PoolId(1));
    snap.aero_cl.addresses.push(AddressBytes::from(address!(
        "2222222222222222222222222222222222222222"
    )));
    snap.aero_cl
        .sqrt_price_x96
        .push(U256Bytes::from(U256::from(1u128 << 96)));
    snap.aero_cl.tick.push(0);
    snap.aero_cl.liquidity.push(1_000_000);
    snap.aero_cl.fee_ppm.push(100);
    snap.aero_cl.tick_spacing.push(1);
    snap.aero_cl.tick_page_range.push(page);

    // Populate UniV4 with denied hook
    snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(weth),
        currency1: AddressBytes::from(usdc),
        fee: 3_000,
        tick_spacing: 60,
        hooks: AddressBytes::from(address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")),
    });
    snap.uni_v4.hook_policy.push(HookPolicy::Denied);
    snap.uni_v4.clmm.pool_ids.push(PoolId(2));
    snap.uni_v4.clmm.addresses.push(AddressBytes::from(address!(
        "498581fF718922c3f8e6A244956aF099B2652b2b"
    )));
    snap.uni_v4
        .clmm
        .sqrt_price_x96
        .push(U256Bytes::from(U256::from(1u128 << 96)));
    snap.uni_v4.clmm.tick.push(0);
    snap.uni_v4.clmm.liquidity.push(500_000);
    snap.uni_v4.clmm.fee_ppm.push(3_000);
    snap.uni_v4.clmm.tick_spacing.push(60);
    snap.uni_v4.clmm.tick_page_range.push(RangeU32::default());

    // Populate AeroV2 and ERC4626 rows
    snap.aero_v2.pool_ids.push(PoolId(3));
    snap.aero_v2.addresses.push(AddressBytes::from(address!(
        "3333333333333333333333333333333333333333"
    )));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.aero_v2
        .reserve1
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(10u128.pow(6))));
    snap.aero_v2.fee_ppm.push(400);
    snap.erc4626.pause_state.push(VaultPauseState::Active);
}

fn header_rec(
    block_number: u64,
    block_hash: B256Bytes,
    parent_hash: B256Bytes,
    timestamp: u64,
) -> BlockHeaderRecord {
    BlockHeaderRecord {
        block_number,
        block_hash,
        parent_hash,
        state_root: B256Bytes::default(),
        timestamp,
        base_fee_per_gas: 1_000_000,
    }
}

const fn empty_delta(
    block_number: u64,
    block_hash: B256Bytes,
    parent_hash: B256Bytes,
) -> ReversibleBlockDelta {
    ReversibleBlockDelta {
        block_number,
        block_hash,
        parent_hash,
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    }
}

#[test]
fn csr_roaring_and_rkyv_zero_copy_roundtrip() {
    let snap = sample_snapshot().unwrap();
    let weth = address!("4200000000000000000000000000000000000006");
    assert_eq!(snap.token_id(weth), Some(TokenId(0)));
    assert_eq!(
        snap.pools_for_token(TokenId(0)),
        Some([PoolId(0), PoolId(1), PoolId(2), PoolId(3)].as_slice())
    );
    assert_eq!(
        snap.csr.tokens_for_pool(PoolId(3)),
        Some([TokenId(0), TokenId(1), TokenId(2)].as_slice())
    );

    // Roaring bitmap filters out denied-hook UniV4 pool (PoolId(2))!
    let eligible = snap
        .bitmaps
        .eligible_pools(u16::MAX, SubgraphFilterFlags::DEFAULT_ROUTING);
    assert!(eligible.contains(0));
    assert!(eligible.contains(1));
    assert!(!eligible.contains(2));
    assert!(eligible.contains(3));

    // Zero-copy rkyv serialization -> safe validated access -> full roundtrip!
    let bytes = snap.to_rkyv_bytes().unwrap();
    let archived = PoolSnapshot::access_archived(bytes.as_slice()).unwrap();
    assert_eq!(archived.header.block_number.to_native(), 63_456_538);
    assert_eq!(
        archived.csr.pools_for_token(TokenId(0)).map(<[_]>::len),
        Some(4)
    );

    let restored = PoolSnapshot::from_rkyv_bytes(bytes.as_slice()).unwrap();
    assert_eq!(restored.header, snap.header);
    assert_eq!(restored.csr, snap.csr);
    assert_eq!(restored.bitmaps, snap.bitmaps);
    let page_range = snap.aero_cl.tick_page_range.first().copied().unwrap();
    assert_eq!(
        restored.aero_cl.ticks.page(page_range),
        Some((
            [-100, 0, 100].as_slice(),
            [50_000, 25_000, -75_000].as_slice()
        ))
    );

    // Crash-atomic file write (sibling temp + fsync + rename) leaves zero stray temp files.
    let dir = tempdir().unwrap();
    let snap_path = dir.path().join("base.rkyv");
    snap.write_rkyv_file(&snap_path).unwrap();
    let aligned = PoolSnapshot::read_aligned_file(&snap_path).unwrap();
    let from_disk = PoolSnapshot::access_archived(aligned.as_slice()).unwrap();
    assert_eq!(from_disk.header.block_number.to_native(), 63_456_538);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn redb_acid_journal_reorg_detection_and_reversible_rollback() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("index.redb")).unwrap();
    let mut snap = sample_snapshot().unwrap();

    let h099 = B256Bytes::from(B256::repeat_byte(0x09));
    let h100 = B256Bytes::from(B256::repeat_byte(0x10));
    let h101 = B256Bytes::from(B256::repeat_byte(0x11));
    let h102 = B256Bytes::from(B256::repeat_byte(0x12));
    let orig_r0 = snap.uni_v2.reserve0.first().copied().unwrap();
    let orig_tick = snap.aero_cl.tick.first().copied().unwrap();

    // Append block 100 (baseline).
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(100, h100, h099, 1_795_000_100),
            &empty_delta(100, h100, h099),
        )
        .unwrap();

    // Append block 101 mutating UniV2 & AeroCL.
    let delta_101 = ReversibleBlockDelta {
        block_number: 101,
        block_hash: h101,
        parent_hash: h100,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: orig_r0,
            prev_reserve1: 30_000_000_000,
            next_reserve0: orig_r0 + 500,
            next_reserve1: 29_999_999_000,
        }],
        clmm_deltas: vec![ClmmDelta {
            protocol: PoolKindTag::AeroCl,
            row_index: 0,
            prev_sqrt_price_x96: U256Bytes::from(U256::from(1u128 << 96)),
            prev_tick: orig_tick,
            prev_liquidity: 1_000_000,
            next_sqrt_price_x96: U256Bytes::from(U256::from((1u128 << 96) + 42)),
            next_tick: 5,
            next_liquidity: 1_200_000,
        }],
    };
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(101, h101, h100, 1_795_000_102),
            &delta_101,
        )
        .unwrap();
    if let Some(slot) = snap.uni_v2.reserve0.first_mut() {
        *slot = orig_r0 + 500;
    }
    if let Some(slot) = snap.aero_cl.tick.first_mut() {
        *slot = 5;
    }

    // Incoming block 102 with mismatched parent hash MUST fail with ParentHashMismatch!
    let bad_parent = B256Bytes::from(B256::repeat_byte(0xFF));
    let reorg_err = journal
        .append_block_delta(
            Chain::Base,
            header_rec(102, h102, bad_parent, 1_795_000_104),
            &empty_delta(102, h102, bad_parent),
        )
        .unwrap_err();
    assert!(matches!(
        reorg_err,
        PoolStateError::ParentHashMismatch { .. }
    ));

    // Timestamp index lookup works cleanly.
    assert_eq!(
        journal
            .block_at_or_before_timestamp(Chain::Base, 1_795_000_103)
            .unwrap(),
        Some(101)
    );

    // Roll back to common ancestor 100 and restore snapshot state identically!
    let popped = journal.rollback_to_block(Chain::Base, 100).unwrap();
    assert_eq!(popped.len(), 1);
    apply_reverse_deltas(&mut snap, &popped).unwrap();
    assert_eq!(snap.uni_v2.reserve0.first().copied(), Some(orig_r0));
    assert_eq!(snap.aero_cl.tick.first().copied(), Some(orig_tick));
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(100)
    );
}
