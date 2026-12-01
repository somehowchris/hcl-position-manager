//! Integration tests covering CSR incidence, all 9 `SoA` tables, sparse tick pages, Roaring
//! bitmap pruning, safe zero-copy `rkyv` snapshots, and `redb` ACID reorg rollback.

use alloy_primitives::{Address, B256, U256, address};
use hpm_domain::{BlockRef, Chain};
use hpm_pool_state::{
    AddressBytes, AuxDeltaPresencePolicy, B256Bytes, BlockHeaderRecord, ClmmDelta, CustodyKind,
    HookPolicy, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator,
    PoolSnapshot, PoolSnapshotArchive, PoolSnapshotHeader, PoolStateError, RangeU32, RedbJournal,
    ReversibleBlockDelta, SolidlyCurveKind, SubgraphFilterFlags, TickWordCoverage, TokenFlags,
    TokenId, TokenMeta, U256Bytes, UniV2Delta, UniV4PoolKey, apply_forward_delta,
    apply_reverse_deltas,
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
    snap.aero_cl
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));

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
    snap.uni_v4
        .clmm
        .hydrated_word_bounds
        .push(TickWordCoverage::None);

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

fn sample_block_101_delta(
    h100: B256Bytes,
    h101: B256Bytes,
    orig_r0: u128,
    orig_tick: i32,
) -> ReversibleBlockDelta {
    ReversibleBlockDelta {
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
    }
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

    // Append block 100 (baseline) and block 101 mutating UniV2 & AeroCL.
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(100, h100, h099, 1_795_000_100),
            &empty_delta(100, h100, h099),
        )
        .unwrap();
    let delta_101 = sample_block_101_delta(h100, h101, orig_r0, orig_tick);
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(101, h101, h100, 1_795_000_102),
            &delta_101,
        )
        .unwrap();
    apply_forward_delta(&mut snap, &delta_101).unwrap();
    snap.header.block_number = 101;
    snap.header.block_hash = h101;
    snap.header.parent_hash = h100;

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

    // Read-only plan_rollback_to_block MUST NOT truncate the journal!
    let preview = journal
        .plan_rollback_to_block(Chain::Base, 100, h100)
        .unwrap();
    assert_eq!(preview.len(), 1);
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(101)
    );

    // Roll back atomically under a single recoverable generation with snapshot file publication!
    let (generation, popped) = journal
        .rollback_snapshot_to_block(Chain::Base, &mut snap, 100, h100, dir.path())
        .unwrap();
    assert_eq!(generation.generation, 1);
    assert_eq!(generation.tip_block_number, 100);
    assert_eq!(generation.tip_block_hash, h100);
    assert_ne!(generation.snapshot_file, "");
    assert_eq!(popped.len(), 1);
    assert_eq!(snap.uni_v2.reserve0.first().copied(), Some(orig_r0));
    assert_eq!(snap.aero_cl.tick.first().copied(), Some(orig_tick));
    assert_eq!(snap.header.block_number, 100);
    assert_eq!(snap.header.block_hash, h100);
    assert_eq!(
        journal.current_generation(Chain::Base).unwrap(),
        Some(generation.clone())
    );

    // Published generation snapshot file is durably readable and passes full validation!
    let pub_aligned =
        PoolSnapshot::read_aligned_file(&dir.path().join(&generation.snapshot_file)).unwrap();
    let pub_snap = PoolSnapshot::from_rkyv_bytes(pub_aligned.as_slice()).unwrap();
    assert_eq!(pub_snap.header.block_number, 100);
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(100)
    );
}

#[test]
fn journal_rejects_mismatched_tuples_and_stages_rollback_without_partial_mutation() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("staged.redb")).unwrap();
    let mut snap = sample_snapshot().unwrap();

    let h099 = B256Bytes::from(B256::repeat_byte(0x09));
    let h100 = B256Bytes::from(B256::repeat_byte(0x10));
    let h101 = B256Bytes::from(B256::repeat_byte(0x11));
    let orig_r0 = snap.uni_v2.reserve0.first().copied().unwrap();
    let orig_r1 = snap.uni_v2.reserve1.first().copied().unwrap();

    // 1. append_block_delta rejects header/delta height or hash disagreement!
    let mismatched_height = journal
        .append_block_delta(
            Chain::Base,
            header_rec(100, h100, h099, 1_795_000_100),
            &empty_delta(999, h100, h099),
        )
        .unwrap_err();
    assert!(matches!(
        mismatched_height,
        PoolStateError::JournalIntegrity(_)
    ));

    let mismatched_hash = journal
        .append_block_delta(
            Chain::Base,
            header_rec(100, h100, h099, 1_795_000_100),
            &empty_delta(100, h101, h099),
        )
        .unwrap_err();
    assert!(matches!(
        mismatched_hash,
        PoolStateError::JournalIntegrity(_)
    ));

    // Seed valid blocks 100 and 101 where block 101 has a bad second delta row (row 99 OOB).
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(100, h100, h099, 1_795_000_100),
            &empty_delta(100, h100, h099),
        )
        .unwrap();
    let bad_row_delta = ReversibleBlockDelta {
        block_number: 101,
        block_hash: h101,
        parent_hash: h100,
        uni_v2_deltas: vec![
            UniV2Delta {
                row_index: 99, // invalid OOB row!
                prev_reserve0: 1,
                prev_reserve1: 2,
                next_reserve0: 3,
                next_reserve1: 4,
            },
            UniV2Delta {
                row_index: 0, // valid row processed FIRST in reverse iteration!
                prev_reserve0: orig_r0.saturating_sub(10),
                prev_reserve1: orig_r1,
                next_reserve0: orig_r0,
                next_reserve1: orig_r1,
            },
        ],
        clmm_deltas: Vec::new(),
    };
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(101, h101, h100, 1_795_000_102),
            &bad_row_delta,
        )
        .unwrap();
    snap.header.block_number = 101;
    snap.header.block_hash = h101;
    snap.header.parent_hash = h100;

    // 2. Staged rollback MUST fail on row 99 with ZERO mutation to row 0 AND ZERO journal deletion!
    let err = journal
        .rollback_snapshot_to_block(Chain::Base, &mut snap, 100, h100, dir.path())
        .unwrap_err();
    assert!(matches!(err, PoolStateError::InvalidReference(_)));
    assert_eq!(snap.uni_v2.reserve0.first().copied(), Some(orig_r0));
    assert_eq!(snap.header.block_number, 101);
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(101)
    );
}

#[test]
fn journal_rejects_empty_publish_dir_and_post_value_mismatch() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("publish_guard.redb")).unwrap();
    let mut snap = sample_snapshot().unwrap();

    let h099 = B256Bytes::from(B256::repeat_byte(0x09));
    let h100 = B256Bytes::from(B256::repeat_byte(0x10));
    let h101 = B256Bytes::from(B256::repeat_byte(0x11));
    let orig_r0 = snap.uni_v2.reserve0.first().copied().unwrap();
    let orig_r1 = snap.uni_v2.reserve1.first().copied().unwrap();

    journal
        .append_block_delta(
            Chain::Base,
            header_rec(100, h100, h099, 1_795_000_100),
            &empty_delta(100, h100, h099),
        )
        .unwrap();
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(101, h101, h100, 1_795_000_102),
            &empty_delta(101, h101, h100),
        )
        .unwrap();
    snap.header.block_number = 101;
    snap.header.block_hash = h101;
    snap.header.parent_hash = h100;

    // 1. Missing/empty snapshot_publish_dir MUST fail closed (no empty snapshot_file durability gap)!
    let bad_dir_err = journal
        .rollback_snapshot_to_block(Chain::Base, &mut snap, 100, h100, std::path::Path::new(""))
        .unwrap_err();
    assert!(matches!(bad_dir_err, PoolStateError::JournalIntegrity(_)));
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(101)
    );

    // 2. Expected post-value mismatch in apply_reverse_deltas leaves snapshot untouched!
    let wrong_post_delta = ReversibleBlockDelta {
        block_number: 101,
        block_hash: h101,
        parent_hash: h100,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: 123,
            prev_reserve1: orig_r1,
            next_reserve0: orig_r0 + 999, // does NOT match current snapshot reserve0!
            next_reserve1: orig_r1,
        }],
        clmm_deltas: Vec::new(),
    };
    let post_err = apply_reverse_deltas(&mut snap, &[wrong_post_delta]).unwrap_err();
    assert!(matches!(post_err, PoolStateError::JournalIntegrity(_)));
    assert_eq!(snap.uni_v2.reserve0.first().copied(), Some(orig_r0));
}

#[test]
fn snapshot_validation_rejects_corrupt_csr_locators_soa_and_bitmaps() {
    let snap = sample_snapshot().unwrap();
    let valid_bytes = snap.to_rkyv_bytes().unwrap();
    let base_archive: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(valid_bytes.as_slice())
            .unwrap();

    // 1. Non-monotonic CSR offsets rejected by BOTH access_archived and from_rkyv_bytes!
    let mut bad_csr = base_archive.clone();
    bad_csr.csr.token_offsets = vec![0, 5, 4, 9];
    let bad_csr_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_csr).unwrap();
    assert!(PoolSnapshot::access_archived(bad_csr_bytes.as_slice()).is_err());
    assert!(PoolSnapshot::from_rkyv_bytes(bad_csr_bytes.as_slice()).is_err());

    // 2. Locator pointing to wrong SoA row / out-of-bounds row rejected!
    let mut bad_loc = base_archive.clone();
    if let Some(loc) = bad_loc.csr.pool_locator.first_mut() {
        loc.row_index = 99;
    }
    let bad_loc_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_loc).unwrap();
    assert!(PoolSnapshot::access_archived(bad_loc_bytes.as_slice()).is_err());
    assert!(PoolSnapshot::from_rkyv_bytes(bad_loc_bytes.as_slice()).is_err());

    // 3. Mismatched SoA pool_id (locator points to a row belonging to a different PoolId) rejected!
    let mut bad_pid = base_archive.clone();
    if let Some(pid) = bad_pid.uni_v2.pool_ids.first_mut() {
        *pid = PoolId(3);
    }
    let bad_pid_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_pid).unwrap();
    assert!(PoolSnapshot::access_archived(bad_pid_bytes.as_slice()).is_err());

    // 4. Out-of-bounds Roaring bitmap entry (>= num_pools) rejected!
    let mut bad_bm = base_archive;
    let mut bm = roaring::RoaringBitmap::new();
    bm.insert(0);
    bm.insert(99);
    let mut raw_bm = Vec::new();
    bm.serialize_into(&mut raw_bm).unwrap();
    bad_bm.active_pools_bytes = raw_bm;
    let bad_bm_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_bm).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bm_bytes.as_slice()).is_err());
    assert!(PoolSnapshot::from_rkyv_bytes(bad_bm_bytes.as_slice()).is_err());
}

#[test]
fn r2_m3_atomic_append_and_rollback_with_aux_and_missing_aux_fail_closed() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("atomic_aux.redb")).unwrap();
    let mut snap = sample_snapshot().unwrap();

    let h099 = B256Bytes::from(B256::repeat_byte(0x09));
    let h100 = B256Bytes::from(B256::repeat_byte(0x10));
    let h101 = B256Bytes::from(B256::repeat_byte(0x11));
    let h102 = B256Bytes::from(B256::repeat_byte(0x12));
    let h103 = B256Bytes::from(B256::repeat_byte(0x13));

    for (blk, h, p, ts, aux) in [
        (100u64, h100, h099, 1_795_000_100u64, b"aux-100".as_slice()),
        (101u64, h101, h100, 1_795_000_102u64, b"aux-101".as_slice()),
        (102u64, h102, h101, 1_795_000_104u64, b"aux-102".as_slice()),
    ] {
        journal
            .append_block_delta_with_aux(
                Chain::Base,
                header_rec(blk, h, p, ts),
                &empty_delta(blk, h, p),
                aux,
            )
            .unwrap();
    }

    for (blk, expected) in [
        (101u64, b"aux-101".as_slice()),
        (102u64, b"aux-102".as_slice()),
    ] {
        assert_eq!(
            journal
                .aux_delta_bytes(Chain::Base, blk)
                .unwrap()
                .as_deref(),
            Some(expected)
        );
    }

    snap.header.block_number = 102;
    snap.header.block_hash = h102;
    snap.header.parent_hash = h101;

    // Atomic rollback 102 -> 101 delivers exact aux payload and deletes block 102's aux row!
    let mut seen_aux: Vec<(u64, Vec<u8>)> = Vec::new();
    let (_gen, unwound) = journal
        .rollback_snapshot_to_block_with_aux(
            Chain::Base,
            &mut snap,
            101,
            h101,
            dir.path(),
            |_staged, aux_rows| {
                seen_aux = aux_rows.to_vec();
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(unwound.len(), 1);
    assert_eq!(seen_aux, vec![(102u64, b"aux-102".to_vec())]);
    assert_eq!(journal.aux_delta_bytes(Chain::Base, 102).unwrap(), None);
    assert_eq!(
        journal
            .aux_delta_bytes(Chain::Base, 101)
            .unwrap()
            .as_deref(),
        Some(b"aux-101".as_slice())
    );

    // Commit block 102 again via legacy primary-only API (NO aux row!) -> RequirePresent MUST fail closed!
    journal
        .append_block_delta(
            Chain::Base,
            header_rec(102, h103, h101, 1_795_000_106),
            &empty_delta(102, h103, h101),
        )
        .unwrap();
    let plan_err = journal
        .plan_rollback_to_block_with_aux(
            Chain::Base,
            101,
            h101,
            AuxDeltaPresencePolicy::RequirePresent,
        )
        .unwrap_err();
    assert!(matches!(plan_err, PoolStateError::JournalIntegrity(_)));

    snap.header.block_number = 102;
    snap.header.block_hash = h103;
    snap.header.parent_hash = h101;
    let rb_err = journal
        .rollback_snapshot_to_block_with_aux(
            Chain::Base,
            &mut snap,
            101,
            h101,
            dir.path(),
            |_staged, _aux_rows| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(rb_err, PoolStateError::JournalIntegrity(_)));
    // Snapshot and journal remain untouched on fail-closed error!
    assert_eq!(snap.header.block_number, 102);
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(102)
    );
}

fn sample_pendle_snapshot(reserve_fee_percent: u8) -> Result<PoolSnapshot, PoolStateError> {
    let pt = address!("0000000000000000000000000000000000009001");
    let sy = address!("0000000000000000000000000000000000009002");
    let mkt = address!("0000000000000000000000000000000000009003");
    let tokens = [pt, sy]
        .into_iter()
        .map(|addr| TokenMeta {
            address: AddressBytes::from(addr),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        })
        .collect();
    let csr = PoolGraphCsr::build(
        2,
        &[&[TokenId(0), TokenId(1)]],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::Pendle,
            flags: PoolFlags::new(PoolFlags::ACTIVE),
            row_index: 0,
        }],
    )?;
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: 1_795_000_000,
        }),
        tokens,
        csr,
        bitmaps,
    );
    snap.pendle.pool_ids.push(PoolId(0));
    snap.pendle.addresses.push(AddressBytes::from(mkt));
    snap.pendle.total_pt.push(1_000_000);
    snap.pendle.total_sy.push(1_000_000);
    snap.pendle.total_lp.push(1_000_000);
    snap.pendle.scalar_root.push(50_000_000_000_000_000_000);
    snap.pendle.initial_anchor.push(1_050_000_000_000_000_000);
    snap.pendle.expiry.push(1_850_000_000);
    snap.pendle.ln_fee_rate_root.push(1_000_000_000_000_000);
    snap.pendle.reserve_fee_percent.push(reserve_fee_percent);
    snap.pendle
        .last_ln_implied_rate
        .push(50_000_000_000_000_000);
    snap.pendle
        .py_index_stored
        .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)));
    snap.pendle.py_index_last_updated.push(1_795_000_000);
    Ok(snap)
}

#[test]
fn r2_m4_m5_snapshot_invariants_reject_invalid_tick_coverage_zero_gross_and_invalid_pendle_fee() {
    let base_snap = sample_snapshot().unwrap();
    let valid_bytes = base_snap.to_rkyv_bytes().unwrap();
    let base_archive: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(valid_bytes.as_slice())
            .unwrap();

    // 1. Inverted TickWordCoverage (min > max) rejected in BOTH owned & archived paths!
    let mut bad_cov = base_snap.clone();
    *bad_cov
        .aero_cl
        .hydrated_word_bounds
        .first_mut()
        .expect("aero_cl row exists") = TickWordCoverage::inclusive(5, 2);
    assert!(matches!(
        bad_cov.validate_invariants(),
        Err(PoolStateError::Archive(_))
    ));
    let mut bad_cov_arch = base_archive.clone();
    *bad_cov_arch
        .aero_cl
        .hydrated_word_bounds
        .first_mut()
        .expect("archived aero_cl row exists") = TickWordCoverage::inclusive(5, 2);
    let bad_cov_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_cov_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_cov_bytes.as_slice()).is_err());

    // 2. Zero liquidity_gross entry in TickPageStore rejected in BOTH owned & archived paths!
    let mut bad_gross = base_snap;
    *bad_gross
        .aero_cl
        .ticks
        .liquidity_gross
        .first_mut()
        .expect("aero_cl tick gross exists") = 0;
    assert!(matches!(
        bad_gross.validate_invariants(),
        Err(PoolStateError::Archive(_))
    ));
    let mut bad_gross_arch = base_archive;
    *bad_gross_arch
        .aero_cl
        .ticks
        .liquidity_gross
        .first_mut()
        .expect("archived aero_cl tick gross exists") = 0;
    let bad_gross_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_gross_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_gross_bytes.as_slice()).is_err());

    // 3. Pendle reserve_fee_percent > 100 rejected in BOTH owned & archived paths; 0 & 100 accepted!
    let mut pendle_snap = sample_pendle_snapshot(100).unwrap();
    pendle_snap.validate_invariants().unwrap();
    let pendle_valid_bytes = pendle_snap.to_rkyv_bytes().unwrap();
    let mut pendle_arch: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(pendle_valid_bytes.as_slice())
            .unwrap();
    *pendle_snap
        .pendle
        .reserve_fee_percent
        .first_mut()
        .expect("pendle fee exists") = 101;
    assert!(matches!(
        pendle_snap.validate_invariants(),
        Err(PoolStateError::Archive(_))
    ));
    *pendle_arch
        .pendle
        .reserve_fee_percent
        .first_mut()
        .expect("archived pendle fee exists") = 101;
    let bad_pendle_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&pendle_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_pendle_bytes.as_slice()).is_err());
}

#[test]
fn fee_cap_archive_round_trip_format_v3_and_rejects_v2() {
    assert_eq!(PoolSnapshot::FORMAT_VERSION, 3);

    // 1. Round-trip valid fee_cap_ppm columns on AeroV2 and AeroCl.
    let mut snap = sample_snapshot().unwrap();
    snap.aero_v2.fee_cap_ppm = vec![10_000; snap.aero_v2.fee_ppm.len()];
    snap.aero_cl.fee_cap_ppm = vec![20_000; snap.aero_cl.fee_ppm.len()];
    snap.validate_invariants().unwrap();

    let bytes = snap.to_rkyv_bytes().unwrap();
    let archived = PoolSnapshot::access_archived(bytes.as_slice()).unwrap();
    assert_eq!(archived.format_version.to_native(), 3);
    assert_eq!(
        archived.aero_v2.fee_cap_ppm.len(),
        snap.aero_v2.fee_ppm.len()
    );
    assert_eq!(
        archived.aero_cl.fee_cap_ppm.len(),
        snap.aero_cl.fee_ppm.len()
    );
    let decoded = PoolSnapshot::from_rkyv_bytes(bytes.as_slice()).unwrap();
    assert_eq!(decoded.aero_v2.fee_cap_ppm, snap.aero_v2.fee_cap_ppm);
    assert_eq!(decoded.aero_cl.fee_cap_ppm, snap.aero_cl.fee_cap_ppm);

    // 2. Old format_version = 2 archive is refused clearly in both deserialization & zero-copy access.
    let mut v2_archive: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(bytes.as_slice()).unwrap();
    v2_archive.format_version = 2;
    let v2_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&v2_archive).unwrap();
    let err_access = PoolSnapshot::access_archived(v2_bytes.as_slice())
        .err()
        .expect("v2 archive must be rejected");
    assert!(
        matches!(err_access, PoolStateError::Archive(ref msg) if msg.contains("format_version 2")),
        "expected format_version 2 rejection, got {err_access:?}"
    );
    let err_decode = PoolSnapshot::from_rkyv_bytes(v2_bytes.as_slice()).unwrap_err();
    assert!(
        matches!(err_decode, PoolStateError::Archive(ref msg) if msg.contains("format_version 2")),
        "expected format_version 2 rejection, got {err_decode:?}"
    );
}

#[test]
fn fee_cap_invariants_enforced_in_owned_and_archived_paths() {
    let mut snap = sample_snapshot().unwrap();
    snap.aero_v2.fee_cap_ppm = vec![10_000; snap.aero_v2.fee_ppm.len()];
    snap.aero_cl.fee_cap_ppm = vec![20_000; snap.aero_cl.fee_ppm.len()];
    let bytes = snap.to_rkyv_bytes().unwrap();
    let mut base_archive: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(bytes.as_slice()).unwrap();

    // Invalid fee_cap_ppm (below fee, >= PPM_DENOMINATOR, wrong column length) refused in BOTH owned & archived paths.
    let mut below_fee = snap.clone();
    if let Some(cap) = below_fee.aero_cl.fee_cap_ppm.first_mut() {
        *cap = below_fee
            .aero_cl
            .fee_ppm
            .first()
            .copied()
            .unwrap_or(1)
            .saturating_sub(1);
    }
    assert!(matches!(
        below_fee.validate_invariants(),
        Err(PoolStateError::FeeCapBelowFee {
            kind: PoolKindTag::AeroCl,
            ..
        })
    ));
    let saved_cl_caps = std::mem::replace(
        &mut base_archive.aero_cl.fee_cap_ppm,
        below_fee.aero_cl.fee_cap_ppm,
    );
    let below_fee_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&base_archive).unwrap();
    base_archive.aero_cl.fee_cap_ppm = saved_cl_caps;
    assert!(matches!(
        PoolSnapshot::access_archived(below_fee_bytes.as_slice()),
        Err(PoolStateError::FeeCapBelowFee {
            kind: PoolKindTag::AeroCl,
            ..
        })
    ));

    let mut out_of_range = snap.clone();
    if let Some(cap) = out_of_range.aero_v2.fee_cap_ppm.first_mut() {
        *cap = 1_000_000;
    }
    if !out_of_range.aero_v2.fee_cap_ppm.is_empty() {
        assert!(matches!(
            out_of_range.validate_invariants(),
            Err(PoolStateError::FeeCapOutOfRange {
                kind: PoolKindTag::AeroV2,
                ..
            })
        ));
        let saved_v2_caps = std::mem::replace(
            &mut base_archive.aero_v2.fee_cap_ppm,
            out_of_range.aero_v2.fee_cap_ppm,
        );
        let oor_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&base_archive).unwrap();
        base_archive.aero_v2.fee_cap_ppm = saved_v2_caps;
        assert!(matches!(
            PoolSnapshot::access_archived(oor_bytes.as_slice()),
            Err(PoolStateError::FeeCapOutOfRange {
                kind: PoolKindTag::AeroV2,
                ..
            })
        ));
    }

    let mut bad_len = snap;
    bad_len.aero_cl.fee_cap_ppm.push(10_000);
    assert!(matches!(
        bad_len.validate_invariants(),
        Err(PoolStateError::FeeCapColumnLength {
            kind: PoolKindTag::AeroCl,
            ..
        })
    ));
    let mut bad_len_arch = base_archive;
    bad_len_arch.aero_cl.fee_cap_ppm = bad_len.aero_cl.fee_cap_ppm;
    let bad_len_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_len_arch).unwrap();
    assert!(matches!(
        PoolSnapshot::access_archived(bad_len_bytes.as_slice()),
        Err(PoolStateError::FeeCapColumnLength {
            kind: PoolKindTag::AeroCl,
            ..
        })
    ));
}

#[test]
fn w3_reorg_rollback_restores_surviving_ancestor_same_second_timestamp_index() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("ts_rollback.redb")).unwrap();
    let mut snap = sample_snapshot().unwrap();
    let chain = Chain::Base;
    let base_ts = 1_764_370_500u64;

    let h099 = B256Bytes::from(B256::repeat_byte(0x19));
    let h100 = B256Bytes::from(B256::repeat_byte(0x20));
    let h101 = B256Bytes::from(B256::repeat_byte(0x21));
    let h102 = B256Bytes::from(B256::repeat_byte(0x22));
    let h103 = B256Bytes::from(B256::repeat_byte(0x23));

    // Append blocks 99 (ts=T-1), 100 (ts=T), 101 (ts=T), 102 (ts=T), 103 (ts=T+1).
    let rows = [
        (
            99u64,
            h099,
            B256Bytes::from(B256::repeat_byte(0x18)),
            base_ts - 1,
        ),
        (100, h100, h099, base_ts),
        (101, h101, h100, base_ts),
        (102, h102, h101, base_ts),
        (103, h103, h102, base_ts + 1),
    ];
    for (num, hash, parent, ts) in rows {
        journal
            .append_block_delta(
                chain,
                BlockHeaderRecord {
                    block_number: num,
                    block_hash: hash,
                    parent_hash: parent,
                    state_root: B256Bytes::from(B256::ZERO),
                    timestamp: ts,
                    base_fee_per_gas: 0,
                },
                &ReversibleBlockDelta {
                    block_number: num,
                    block_hash: hash,
                    parent_hash: parent,
                    uni_v2_deltas: Vec::new(),
                    clmm_deltas: Vec::new(),
                },
            )
            .unwrap();
    }
    snap.header.block_number = 103;
    snap.header.block_hash = h103;
    snap.header.parent_hash = h102;
    snap.header.timestamp = base_ts + 1;

    assert_eq!(
        journal
            .block_at_or_before_timestamp(chain, base_ts)
            .unwrap(),
        Some(102)
    );
    assert_eq!(
        journal
            .block_at_or_before_timestamp(chain, base_ts + 1)
            .unwrap(),
        Some(103)
    );

    // Roll back to block 100 (same second `base_ts` as unwound blocks 101 & 102!):
    // `TS_TO_BLOCK_TABLE[(cid, base_ts)]` MUST restore to `100` (never fall back to `99`!).
    let _ = journal
        .rollback_snapshot_to_block(chain, &mut snap, 100, h100, dir.path())
        .unwrap();
    assert_eq!(
        journal
            .block_at_or_before_timestamp(chain, base_ts)
            .unwrap(),
        Some(100),
        "surviving ancestor sharing unwound Unix second MUST remain indexed"
    );
    assert_eq!(
        journal
            .block_at_or_before_timestamp(chain, base_ts + 1)
            .unwrap(),
        Some(100),
        "unwound timestamp T+1 deleted so T+1 resolves to surviving block 100"
    );
    assert_eq!(
        journal
            .block_at_or_before_timestamp(chain, base_ts - 1)
            .unwrap(),
        Some(99)
    );

    // Roll back further to block 99: now ZERO surviving blocks have `base_ts`, so `(cid, base_ts)`
    // is cleanly removed and `block_at_or_before_timestamp(base_ts)` resolves to `99`.
    let _ = journal
        .rollback_snapshot_to_block(chain, &mut snap, 99, h099, dir.path())
        .unwrap();
    assert_eq!(
        journal
            .block_at_or_before_timestamp(chain, base_ts)
            .unwrap(),
        Some(99)
    );
}
