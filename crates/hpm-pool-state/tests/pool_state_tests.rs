//! Integration tests covering CSR incidence, all 9 `SoA` tables, sparse tick pages, Roaring
//! bitmap pruning, safe zero-copy `rkyv` snapshots, and `redb` ACID reorg rollback.

use alloy_primitives::{Address, B256, I256, U256, address};
use hpm_domain::{BlockRef, Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::{
    AddressBytes, ArchivedPoolVenueMeta, AuxDeltaPresencePolicy, B256Bytes, BalancerFlavor,
    BinFlavor, BlockHeaderRecord, ClmmDelta, ClmmFlavor, CurveStableFlavor, CustodyKind,
    GyroFlavor, HookPolicy, I256Bytes, NO_LINKED_POOL, PmmFlavor, PoolBitmaps, PoolFlags,
    PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotArchive,
    PoolSnapshotHeader, PoolStateError, PoolVenueMeta, RangeU32, RedbJournal, ReversibleBlockDelta,
    ShiftedFlavor, SingletonVariant, SolidlyCurveKind, SubgraphFilterFlags, TickWordCoverage,
    TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2Delta, UniV2Flavor, UniV4PoolKey,
    VaultPauseState, WrapperMode, apply_forward_delta, apply_reverse_deltas,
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
fn v8_native_fee_and_reserve_columns_validate_and_round_trip() {
    let mut snap = sample_all_14_tables_snapshot().unwrap();
    snap.uni_v3.protocol_fee_01_ppm.push(1_000);
    snap.uni_v3.protocol_fee_10_ppm.push(500);
    snap.uni_v3.protocol_take.push(64);
    snap.uni_v4.protocol_fee_01_ppm.push(800);
    snap.uni_v4.protocol_fee_10_ppm.push(900);
    snap.discrete_bin.protocol_fee_01_ppm.push(0);
    snap.discrete_bin.protocol_fee_10_ppm.push(0);
    snap.discrete_bin.protocol_share_bps.push(2_000);
    snap.shifted_cp
        .smardex_fictitious
        .push(Some([U256::from(200).into(), U256::from(100).into()]));
    snap.curve_ng
        .lp_total_supply
        .push(U256::from(2_000_000).into());

    let bytes = snap.to_rkyv_bytes().unwrap();
    PoolSnapshot::access_archived(&bytes).unwrap();
    let restored = PoolSnapshot::from_rkyv_bytes(&bytes).unwrap();
    assert_eq!(restored.uni_v3, snap.uni_v3);
    assert_eq!(restored.uni_v4, snap.uni_v4);
    assert_eq!(restored.discrete_bin, snap.discrete_bin);
    assert_eq!(restored.shifted_cp, snap.shifted_cp);
    assert_eq!(restored.curve_ng, snap.curve_ng);

    snap.discrete_bin.protocol_share_bps = vec![10_001];
    assert!(snap.validate_invariants().is_err());
    let bytes = snap.to_rkyv_bytes().unwrap();
    assert!(PoolSnapshot::access_archived(&bytes).is_err());
}

#[test]
fn fee_cap_archive_round_trip_and_rejects_v3_and_v2() {
    assert_eq!(PoolSnapshot::FORMAT_VERSION, 8);

    // 1. Round-trip valid fee_cap_ppm columns on AeroV2 and AeroCl.
    let mut snap = sample_snapshot().unwrap();
    snap.aero_v2.fee_cap_ppm = vec![10_000; snap.aero_v2.fee_ppm.len()];
    snap.aero_cl.fee_cap_ppm = vec![20_000; snap.aero_cl.fee_ppm.len()];
    snap.validate_invariants().unwrap();

    let bytes = snap.to_rkyv_bytes().unwrap();
    let archived = PoolSnapshot::access_archived(bytes.as_slice()).unwrap();
    assert_eq!(
        archived.format_version.to_native(),
        PoolSnapshot::FORMAT_VERSION
    );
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

    // 2. Old format_version = 3 and 2 archives are refused clearly in both access & decode.
    for old_ver in [3u32, 2u32] {
        let mut old_archive: PoolSnapshotArchive =
            rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(bytes.as_slice()).unwrap();
        old_archive.format_version = old_ver;
        let old_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&old_archive).unwrap();
        let expected_needle = format!("format_version {old_ver}");
        let err_access = PoolSnapshot::access_archived(old_bytes.as_slice())
            .err()
            .expect("legacy format_version archive must be rejected");
        assert!(
            matches!(err_access, PoolStateError::Archive(ref msg) if msg.contains(&expected_needle)),
            "expected {expected_needle} rejection, got {err_access:?}"
        );
        let err_decode = PoolSnapshot::from_rkyv_bytes(old_bytes.as_slice()).unwrap_err();
        assert!(
            matches!(err_decode, PoolStateError::Archive(ref msg) if msg.contains(&expected_needle)),
            "expected {expected_needle} rejection, got {err_decode:?}"
        );
    }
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

#[expect(
    clippy::too_many_lines,
    reason = "constructs one populated row for every single one of the 14 PoolKindTag SoA tables + PoolVenueMeta"
)]
fn sample_all_14_tables_snapshot() -> Result<PoolSnapshot, PoolStateError> {
    let tokens: Vec<TokenMeta> = (0u8..4u8)
        .map(|idx| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(idx + 1)),
            decimals: if idx == 1 { 6 } else { 18 },
            flags: TokenFlags::NONE,
            custody_kind: if idx == 3 {
                CustodyKind::VaultShare
            } else {
                CustodyKind::FungibleErc20
            },
            base_price_hint_e18: 1_000_000_000_000_000_000,
        })
        .collect();

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let locators: Vec<PoolLocator> = PoolKindTag::ALL
        .into_iter()
        .map(|tag| PoolLocator {
            protocol_tag: tag,
            flags,
            row_index: 0,
        })
        .collect();

    let pair_01 = [TokenId(0), TokenId(1)];
    let triple_012 = [TokenId(0), TokenId(1), TokenId(2)];
    let pair_03 = [TokenId(0), TokenId(3)];
    let pool_tokens: Vec<&[TokenId]> = vec![
        &pair_01,    // 0: UniV2
        &pair_01,    // 1: AeroV2
        &pair_01,    // 2: UniV3 (Algebra)
        &pair_01,    // 3: AeroCl
        &pair_01,    // 4: UniV4 (PancakeInfinityCl)
        &pair_01,    // 5: CurveNg (MetaPool -> links to pool 9)
        &pair_01,    // 6: Balancer (StableSurge)
        &pair_01,    // 7: Pendle
        &pair_03,    // 8: Erc4626 (ConvexCurveBooster -> links to pool 5)
        &triple_012, // 9: CurveCrypto (3-coin TriCrypto-NG)
        &pair_01,    // 10: GyroElliptic (GyroE)
        &pair_01,    // 11: DiscreteBin (LiquidityBook)
        &pair_01,    // 12: ProactivePmm (WooFiSpmm)
        &pair_01,    // 13: ShiftedCp (FluidDex)
    ];

    let csr = PoolGraphCsr::build(4, &pool_tokens, locators)?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..14);
    bitmaps.touching_hubs.insert_range(0..14);

    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::EthereumMainnet,
        number: 26_543_876,
        hash: B256::repeat_byte(0x41),
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: 1_796_000_000,
    });

    let venue_meta = vec![
        PoolVenueMeta {
            protocol_id: ProtocolId::CamelotV2,
            version: ProtocolVersion::V2,
            wire_abi: SwapWireAbi::UniV2,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA0)),
            base_gas_units: 95_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::AeroMetaDex,
            version: ProtocolVersion::MetaDex,
            wire_abi: SwapWireAbi::AeroMetaRouter,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA1)),
            base_gas_units: 110_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::CamelotV3,
            version: ProtocolVersion::Algebra,
            wire_abi: SwapWireAbi::AlgebraV3,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA2)),
            base_gas_units: 130_000,
            per_step_gas_units: 22_000,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::AerodromeSlipstream,
            version: ProtocolVersion::SlipstreamV2,
            wire_abi: SwapWireAbi::SlipstreamCl,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA3)),
            base_gas_units: 120_000,
            per_step_gas_units: 20_000,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::PancakeSwapInfinity,
            version: ProtocolVersion::Infinity,
            wire_abi: SwapWireAbi::PancakeInfinity,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA4)),
            base_gas_units: 115_000,
            per_step_gas_units: 18_000,
            singleton_group: 1,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::CurveStableSwapNg,
            version: ProtocolVersion::Ng,
            wire_abi: SwapWireAbi::CurveNgReceiver,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA5)),
            base_gas_units: 140_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::BalancerV3,
            version: ProtocolVersion::V3,
            wire_abi: SwapWireAbi::BalancerV3Router,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA6)),
            base_gas_units: 135_000,
            per_step_gas_units: 0,
            singleton_group: 2,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::PendleV4,
            version: ProtocolVersion::V4,
            wire_abi: SwapWireAbi::PendleV4,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA7)),
            base_gas_units: 185_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::Convex,
            version: ProtocolVersion::Boosted,
            wire_abi: SwapWireAbi::ConvexBooster,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA8)),
            base_gas_units: 150_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::CurveCryptoSwap,
            version: ProtocolVersion::Ng,
            wire_abi: SwapWireAbi::CurveV2Uint256,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xA9)),
            base_gas_units: 210_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::Gyroscope,
            version: ProtocolVersion::V2,
            wire_abi: SwapWireAbi::BalancerV2Vault,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xAA)),
            base_gas_units: 165_000,
            per_step_gas_units: 0,
            singleton_group: 3,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::TraderJoeLb,
            version: ProtocolVersion::V2_2,
            wire_abi: SwapWireAbi::LiquidityBook,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xAB)),
            base_gas_units: 145_000,
            per_step_gas_units: 14_000,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::WooFi,
            version: ProtocolVersion::Spmm,
            wire_abi: SwapWireAbi::WooFiRouter,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xAC)),
            base_gas_units: 125_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
        PoolVenueMeta {
            protocol_id: ProtocolId::FluidDex,
            version: ProtocolVersion::V1,
            wire_abi: SwapWireAbi::FluidDex,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xAD)),
            base_gas_units: 105_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        },
    ];

    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps).with_venue_meta(venue_meta)?;

    // 0: UniV2 with asymmetric Camelot fees + TWAMM offsets
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x10)));
    snap.uni_v2.reserve0.push(10_000_000);
    snap.uni_v2.reserve1.push(20_000_000);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(95_000);
    snap.uni_v2.fee_ppm_01.push(2_500);
    snap.uni_v2.fee_ppm_10.push(3_500);
    snap.uni_v2.flavor.push(UniV2Flavor::AsymmetricFee);
    snap.uni_v2.twamm_virtual_offset0.push(-100);
    snap.uni_v2.twamm_virtual_offset1.push(250);

    // 1: AeroV2
    snap.aero_v2.pool_ids.push(PoolId(1));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x11)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.aero_v2
        .reserve1
        .push(U256Bytes::from(U256::from(2_000_000u64)));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(10u128.pow(6))));
    snap.aero_v2.fee_ppm.push(500);
    snap.aero_v2.fee_cap_ppm.push(5_000);

    // 2: UniV3 (AlgebraDynFee + ambient_liq + tick_spacing_ext)
    let t_v3 = snap
        .uni_v3
        .ticks
        .push_page(&[(-60, 10_000), (60, -10_000)])
        .ok_or(PoolStateError::CapacityExceeded)?;
    snap.uni_v3.pool_ids.push(PoolId(2));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x12)));
    snap.uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(U256::from(1u128 << 96)));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(500_000);
    snap.uni_v3.fee_ppm.push(400);
    snap.uni_v3.fee_cap_ppm.push(3_000);
    snap.uni_v3.tick_spacing.push(60);
    snap.uni_v3.tick_page_range.push(t_v3);
    snap.uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));
    snap.uni_v3.flavor.push(ClmmFlavor::AlgebraDynFee);
    snap.uni_v3.fee_otz_ppm.push(650);
    snap.uni_v3.ambient_liq.push(12_345);
    snap.uni_v3.tick_spacing_ext.push(60);

    // 3: AeroCl
    let t_acl = snap
        .aero_cl
        .ticks
        .push_page(&[(-10, 5_000), (10, -5_000)])
        .ok_or(PoolStateError::CapacityExceeded)?;
    snap.aero_cl.pool_ids.push(PoolId(3));
    snap.aero_cl
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x13)));
    snap.aero_cl
        .sqrt_price_x96
        .push(U256Bytes::from(U256::from(1u128 << 96)));
    snap.aero_cl.tick.push(0);
    snap.aero_cl.liquidity.push(250_000);
    snap.aero_cl.fee_ppm.push(100);
    snap.aero_cl.tick_spacing.push(10);
    snap.aero_cl.tick_page_range.push(t_acl);
    snap.aero_cl
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));

    // 4: UniV4 (PancakeInfinityCl + dynamic_lp_fee_ppm + fee_cap_ppm)
    snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(Address::repeat_byte(0x01)),
        currency1: AddressBytes::from(Address::repeat_byte(0x02)),
        fee: 0x0080_0000,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::repeat_byte(0x99)),
    });
    snap.uni_v4
        .hook_policy
        .push(HookPolicy::AllowlistedDeterministic(42));
    snap.uni_v4
        .singleton_variant
        .push(SingletonVariant::PancakeInfinityCl);
    snap.uni_v4.dynamic_lp_fee_ppm.push(1_200);
    snap.uni_v4.fee_cap_ppm.push(5_000);
    snap.uni_v4.clmm.pool_ids.push(PoolId(4));
    snap.uni_v4
        .clmm
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x14)));
    snap.uni_v4
        .clmm
        .sqrt_price_x96
        .push(U256Bytes::from(U256::from(1u128 << 96)));
    snap.uni_v4.clmm.tick.push(0);
    snap.uni_v4.clmm.liquidity.push(300_000);
    snap.uni_v4.clmm.fee_ppm.push(1_200);
    snap.uni_v4.clmm.tick_spacing.push(10);
    snap.uni_v4.clmm.tick_page_range.push(RangeU32::default());
    snap.uni_v4
        .clmm
        .hydrated_word_bounds
        .push(TickWordCoverage::None);

    // 5: CurveNg (MetaPool with a_precision=100, base_pool_id=NO_LINKED_POOL)
    snap.curve_ng.pool_ids.push(PoolId(5));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x15)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.curve_ng.initial_a.push(200);
    snap.curve_ng.future_a.push(200);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000);
    snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
    snap.curve_ng.admin_fee.push(5_000_000_000);
    snap.curve_ng.flavor.push(CurveStableFlavor::MetaPool);
    snap.curve_ng.a_precision.push(100);
    snap.curve_ng.base_pool_id.push(NO_LINKED_POOL);
    snap.curve_ng
        .base_virtual_price
        .push(U256Bytes::from(U256::from(1_020_000_000_000_000_000u128)));

    // 6: Balancer (StableSurge, v3, amp_precision=1000)
    snap.balancer.pool_ids.push(PoolId(6));
    snap.balancer
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x16)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(5_000_000u64)));
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(5_000_000u64)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.balancer.swap_fee_wad.push(1_000_000_000_000_000);
    snap.balancer.amplification.push(500_000);
    snap.balancer.flavor.push(BalancerFlavor::StableSurge);
    snap.balancer.vault_version.push(3);
    snap.balancer.v2_pool_id.push(B256Bytes::default());
    snap.balancer.amp_precision.push(1_000);
    snap.balancer
        .max_surge_fee_wad
        .push(950_000_000_000_000_000);
    snap.balancer
        .surge_threshold_wad
        .push(300_000_000_000_000_000);
    snap.balancer.virtual_balance_0.push(U256Bytes::default());
    snap.balancer.virtual_balance_1.push(U256Bytes::default());

    // 7: Pendle
    snap.pendle.pool_ids.push(PoolId(7));
    snap.pendle
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x17)));
    snap.pendle.total_pt.push(1_000_000);
    snap.pendle.total_sy.push(1_000_000);
    snap.pendle.total_lp.push(1_000_000);
    snap.pendle.expiry.push(1_900_000_000);
    snap.pendle.scalar_root.push(50_000_000_000_000_000_000);
    snap.pendle.initial_anchor.push(1_050_000_000_000_000_000);
    snap.pendle.ln_fee_rate_root.push(1_000_000_000_000_000);
    snap.pendle.reserve_fee_percent.push(80);
    snap.pendle
        .last_ln_implied_rate
        .push(50_000_000_000_000_000);
    snap.pendle
        .py_index_stored
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.pendle.py_index_last_updated.push(1_796_000_000);

    // 8: Erc4626 (ConvexCurveBooster linked to CurveNg PoolId(5))
    snap.erc4626.pool_ids.push(PoolId(8));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(Address::repeat_byte(0x18)));
    snap.erc4626.asset_token.push(TokenId(0));
    snap.erc4626.share_token.push(TokenId(3));
    snap.erc4626
        .total_assets
        .push(U256Bytes::from(U256::from(10_000_000u64)));
    snap.erc4626
        .total_supply
        .push(U256Bytes::from(U256::from(10_000_000u64)));
    snap.erc4626.max_deposit.push(U256Bytes::from(U256::MAX));
    snap.erc4626.max_redeem.push(U256Bytes::from(U256::MAX));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);
    snap.erc4626.mode.push(WrapperMode::ConvexCurveBooster);
    snap.erc4626.linked_pool_id.push(5);
    snap.erc4626.booster_pid.push(177);

    // 9: CurveCrypto (3-coin TriCrypto-NG)
    snap.curve_crypto.pool_ids.push(PoolId(9));
    snap.curve_crypto
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x19)));
    snap.curve_crypto.token_count.push(3);
    snap.curve_crypto
        .coin_range
        .push(RangeU32 { start: 0, len: 3 });
    for bal in [1_000_000u64, 2_000_000u64, 3_000_000u64] {
        snap.curve_crypto
            .balances
            .push(U256Bytes::from(U256::from(bal)));
    }
    for ps in [
        1_000_000_000_000_000_000u128,
        3_000_000_000_000_000_000_000u128,
        90_000_000_000_000_000_000_000u128,
    ] {
        snap.curve_crypto
            .price_scale
            .push(U256Bytes::from(U256::from(ps)));
    }
    for prec in [1u64, 1_000_000_000_000u64, 1u64] {
        snap.curve_crypto
            .precisions
            .push(U256Bytes::from(U256::from(prec)));
    }
    snap.curve_crypto
        .a
        .push(U256Bytes::from(U256::from(2_000_000u64)));
    snap.curve_crypto
        .gamma
        .push(U256Bytes::from(U256::from(10_000_000_000_000u64)));
    snap.curve_crypto
        .d
        .push(U256Bytes::from(U256::from(10u128.pow(24))));
    snap.curve_crypto.mid_fee.push(3_000_000);
    snap.curve_crypto.out_fee.push(30_000_000);
    snap.curve_crypto
        .fee_gamma
        .push(U256Bytes::from(U256::from(500_000_000_000_000u64)));
    snap.curve_crypto.admin_fee.push(5_000_000_000);

    // 10: GyroElliptic (GyroE with signed I256 E-CLP derived params)
    snap.gyro.pool_ids.push(PoolId(10));
    snap.gyro
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x1A)));
    snap.gyro.flavor.push(GyroFlavor::GyroE);
    snap.gyro.token_range.push(RangeU32 { start: 0, len: 2 });
    snap.gyro
        .balances
        .push(U256Bytes::from(U256::from(4_000_000u64)));
    snap.gyro
        .balances
        .push(U256Bytes::from(U256::from(4_000_000u64)));
    snap.gyro
        .scaling_factors
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.gyro
        .scaling_factors
        .push(U256Bytes::from(U256::from(10u128.pow(18))));
    snap.gyro.swap_fee_wad.push(500_000_000_000_000);
    snap.gyro.vault_version.push(2);
    snap.gyro
        .v2_pool_id
        .push(B256Bytes::from(B256::repeat_byte(0x55)));
    let neg_sample = I256Bytes::from(
        I256::try_from(-123_456_789_i128).map_err(|_| PoolStateError::CapacityExceeded)?,
    );
    let pos_sample = I256Bytes::from(
        I256::try_from(1_000_000_000_000_000_000_i128)
            .map_err(|_| PoolStateError::CapacityExceeded)?,
    );
    snap.gyro.c.push(pos_sample);
    snap.gyro.s.push(pos_sample);
    snap.gyro.alpha.push(pos_sample);
    snap.gyro.beta.push(pos_sample);
    snap.gyro.lambda.push(pos_sample);
    snap.gyro.tau_alpha_x.push(neg_sample);
    snap.gyro.tau_alpha_y.push(pos_sample);
    snap.gyro.tau_beta_x.push(pos_sample);
    snap.gyro.tau_beta_y.push(pos_sample);
    snap.gyro.u.push(neg_sample);
    snap.gyro.v.push(pos_sample);
    snap.gyro.w.push(neg_sample);
    snap.gyro.z.push(pos_sample);
    snap.gyro.d_sq.push(pos_sample);

    // 11: DiscreteBin (LiquidityBook with BinPageStore)
    let bin_page = snap
        .discrete_bin
        .bins
        .push_page(&[
            (8_388_607, 0, 500_000),
            (8_388_608, 250_000, 250_000),
            (8_388_609, 500_000, 0),
        ])
        .ok_or(PoolStateError::CapacityExceeded)?;
    snap.discrete_bin.pool_ids.push(PoolId(11));
    snap.discrete_bin
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x1B)));
    snap.discrete_bin.pool_key_id.push(B256Bytes::default());
    snap.discrete_bin.flavor.push(BinFlavor::LiquidityBook);
    snap.discrete_bin.active_id.push(8_388_608);
    snap.discrete_bin.bin_step.push(15);
    snap.discrete_bin.base_factor.push(5_000);
    snap.discrete_bin.var_fee_ctl.push(20_000);
    snap.discrete_bin.vol_accum.push(0);
    snap.discrete_bin.fee_a_in_ppm.push(750);
    snap.discrete_bin.fee_b_in_ppm.push(750);
    snap.discrete_bin.bin_page_range.push(bin_page);

    // 12: ProactivePmm (WooFi sPMM v2.1)
    snap.proactive_pmm.pool_ids.push(PoolId(12));
    snap.proactive_pmm
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x1C)));
    snap.proactive_pmm.flavor.push(PmmFlavor::WooFiSpmm);
    snap.proactive_pmm
        .reserve0
        .push(U256Bytes::from(U256::from(100_000_000u64)));
    snap.proactive_pmm
        .reserve1
        .push(U256Bytes::from(U256::from(300_000_000u64)));
    snap.proactive_pmm.guide_price_e18.push(U256Bytes::from(
        U256::from(3_000u64) * U256::from(10u128.pow(18)),
    ));
    snap.proactive_pmm.k_e18.push(U256Bytes::default());
    snap.proactive_pmm.b0.push(U256Bytes::default());
    snap.proactive_pmm.q0.push(U256Bytes::default());
    snap.proactive_pmm.r_state.push(0);
    snap.proactive_pmm.lp_fee_e18.push(250_000_000_000_000);
    snap.proactive_pmm.mt_fee_e18.push(0);
    snap.proactive_pmm.spread_e18.push(100_000_000_000_000);
    snap.proactive_pmm.coeff_e18.push(10_000_000_000);
    snap.proactive_pmm
        .max_gamma_e18
        .push(100_000_000_000_000_000);

    // 13: ShiftedCp (FluidDex)
    snap.shifted_cp.pool_ids.push(PoolId(13));
    snap.shifted_cp
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x1D)));
    snap.shifted_cp.flavor.push(ShiftedFlavor::FluidDex);
    snap.shifted_cp
        .real_r0
        .push(U256Bytes::from(U256::from(2_000_000u64)));
    snap.shifted_cp
        .real_r1
        .push(U256Bytes::from(U256::from(6_000_000u64)));
    snap.shifted_cp
        .virtual_r0
        .push(U256Bytes::from(U256::from(8_000_000u64)));
    snap.shifted_cp
        .virtual_r1
        .push(U256Bytes::from(U256::from(24_000_000u64)));
    snap.shifted_cp.fee_ppm_01.push(100);
    snap.shifted_cp.fee_ppm_10.push(150);

    snap.validate_invariants()?;
    Ok(snap)
}

#[test]
fn all_14_soa_tables_and_venue_meta_zero_copy_rkyv_round_trip() {
    let snap = sample_all_14_tables_snapshot().unwrap();

    // Verify accessors across extended existing & new tables.
    assert_eq!(snap.uni_v2.fee_ppm_01_at(0), Some(2_500));
    assert_eq!(snap.uni_v2.fee_ppm_10_at(0), Some(3_500));
    assert_eq!(snap.uni_v2.flavor_at(0), Some(UniV2Flavor::AsymmetricFee));
    assert_eq!(snap.uni_v2.twamm_offsets_at(0), (-100, 250));
    assert_eq!(snap.uni_v3.flavor_at(0), Some(ClmmFlavor::AlgebraDynFee));
    assert_eq!(snap.uni_v3.fee_otz_ppm_at(0), Some(650));
    assert_eq!(snap.uni_v3.replay_fee_otz_ppm(0), Some(650));
    assert_eq!(snap.uni_v3.ambient_liq_at(0), 12_345);
    assert_eq!(
        snap.uni_v4.singleton_variant_at(0),
        Some(SingletonVariant::PancakeInfinityCl)
    );
    assert_eq!(snap.uni_v4.effective_fee_ppm_at(0), Some(5_000));
    assert_eq!(
        snap.curve_ng.flavor_at(0),
        Some(CurveStableFlavor::MetaPool)
    );
    assert_eq!(snap.curve_ng.a_precision_at(0), Some(100));
    assert_eq!(snap.curve_ng.base_pool_id_at(0), None);
    assert_eq!(
        snap.balancer.flavor_at(0),
        Some(BalancerFlavor::StableSurge)
    );
    assert_eq!(snap.balancer.vault_version_at(0), Some(3));
    assert_eq!(snap.balancer.amp_precision_at(0), Some(1_000));
    assert_eq!(
        snap.erc4626.mode_at(0),
        Some(WrapperMode::ConvexCurveBooster)
    );
    assert_eq!(snap.erc4626.linked_pool_id_at(0), Some(PoolId(5)));
    assert_eq!(snap.erc4626.booster_pid_at(0), Some(177));
    assert_eq!(snap.curve_crypto.effective_fee_ppm_at(0), Some(3_000));
    assert_eq!(snap.gyro.fee_ppm_at(0), Some(500));
    assert_eq!(snap.discrete_bin.max_fee_ppm_at(0), Some(750));
    assert_eq!(snap.proactive_pmm.total_fee_ppm_at(0), Some(250));
    assert_eq!(snap.shifted_cp.max_fee_ppm_at(0), Some(150));

    // Verify orthogonal PoolVenueMeta lookup for every pool.
    assert_eq!(
        snap.venue_meta(PoolId(11))
            .map(|m| (m.protocol_id, m.version, m.wire_abi)),
        Some((
            ProtocolId::TraderJoeLb,
            ProtocolVersion::V2_2,
            SwapWireAbi::LiquidityBook
        ))
    );
    assert_eq!(
        snap.venue_meta(PoolId(13))
            .map(|m| (m.protocol_id, m.wire_abi)),
        Some((ProtocolId::FluidDex, SwapWireAbi::FluidDex))
    );

    // Zero-clone rkyv serialization via PoolSnapshotArchiveRef -> zero-copy access -> decode.
    let bytes = snap.to_rkyv_bytes().unwrap();
    let archived = PoolSnapshot::access_archived(bytes.as_slice()).unwrap();
    assert_eq!(
        archived.format_version.to_native(),
        PoolSnapshot::FORMAT_VERSION
    );
    assert_eq!(archived.venue_meta.len(), 14);
    assert_eq!(
        archived
            .venue_meta
            .get(10)
            .and_then(ArchivedPoolVenueMeta::protocol_id),
        Some(ProtocolId::Gyroscope)
    );
    assert_eq!(archived.curve_crypto.pool_ids.len(), 1);
    assert_eq!(archived.gyro.pool_ids.len(), 1);
    assert_eq!(archived.discrete_bin.bins.bin_id.len(), 3);
    assert_eq!(archived.proactive_pmm.pool_ids.len(), 1);
    assert_eq!(archived.shifted_cp.pool_ids.len(), 1);

    let restored = PoolSnapshot::from_rkyv_bytes(bytes.as_slice()).unwrap();
    assert_eq!(restored.venue_meta, snap.venue_meta);
    assert_eq!(restored.uni_v2, snap.uni_v2);
    assert_eq!(restored.uni_v3, snap.uni_v3);
    assert_eq!(restored.uni_v4, snap.uni_v4);
    assert_eq!(restored.curve_ng, snap.curve_ng);
    assert_eq!(restored.balancer, snap.balancer);
    assert_eq!(restored.erc4626, snap.erc4626);
    assert_eq!(restored.curve_crypto, snap.curve_crypto);
    assert_eq!(restored.gyro, snap.gyro);
    assert_eq!(restored.discrete_bin, snap.discrete_bin);
    assert_eq!(restored.proactive_pmm, snap.proactive_pmm);
    assert_eq!(restored.shifted_cp, snap.shifted_cp);
    assert_eq!(restored.bitmaps, snap.bitmaps);

    // Verify Roaring bitmap filtering covers all 5 new PoolKindTag bits!
    let new_5_mask = PoolKindTag::CurveCrypto.mask_bit()
        | PoolKindTag::GyroElliptic.mask_bit()
        | PoolKindTag::DiscreteBin.mask_bit()
        | PoolKindTag::ProactivePmm.mask_bit()
        | PoolKindTag::ShiftedCp.mask_bit();
    let new_5 = restored
        .bitmaps
        .eligible_pools(new_5_mask, SubgraphFilterFlags::DEFAULT_ROUTING);
    let ids: Vec<u32> = new_5.iter().collect();
    assert_eq!(ids, vec![9, 10, 11, 12, 13]);
}

#[test]
fn new_soa_tables_and_venue_meta_reject_corrupt_invariants_in_owned_and_archived_paths() {
    let base = sample_all_14_tables_snapshot().unwrap();
    let valid_bytes = base.to_rkyv_bytes().unwrap();
    let base_arch: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(valid_bytes.as_slice())
            .unwrap();

    // 1. Partial venue_meta rejected in owned, setter, and archived paths.
    let mut partial_vm = base.clone();
    partial_vm.venue_meta.pop();
    assert!(partial_vm.validate_invariants().is_err());
    assert!(base.clone().with_venue_meta(partial_vm.venue_meta).is_err());
    let mut partial_vm_arch = base_arch.clone();
    partial_vm_arch.venue_meta.pop();
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&partial_vm_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());

    // 2. CurveCrypto invalid token_count (4) rejected in owned & archived paths.
    let mut bad_cc = base.clone();
    *bad_cc.curve_crypto.token_count.first_mut().unwrap() = 4;
    assert!(bad_cc.validate_invariants().is_err());
    let mut bad_cc_arch = base_arch.clone();
    *bad_cc_arch.curve_crypto.token_count.first_mut().unwrap() = 4;
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_cc_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());

    // 3. Gyro invalid vault_version (1) rejected in owned & archived paths.
    let mut bad_gyro = base.clone();
    *bad_gyro.gyro.vault_version.first_mut().unwrap() = 1;
    assert!(bad_gyro.validate_invariants().is_err());
    let mut bad_gyro_arch = base_arch.clone();
    *bad_gyro_arch.gyro.vault_version.first_mut().unwrap() = 1;
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_gyro_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());

    // 4. DiscreteBin non-ascending bin_id rejected in owned & archived paths.
    let mut bad_bins = base.clone();
    *bad_bins.discrete_bin.bins.bin_id.get_mut(1).unwrap() = 8_388_607;
    assert!(bad_bins.validate_invariants().is_err());
    let mut bad_bins_arch = base_arch.clone();
    *bad_bins_arch.discrete_bin.bins.bin_id.get_mut(1).unwrap() = 8_388_607;
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_bins_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());

    // 5. ProactivePmm invalid r_state (3) rejected in owned & archived paths.
    let mut bad_pmm = base.clone();
    *bad_pmm.proactive_pmm.r_state.first_mut().unwrap() = 3;
    assert!(bad_pmm.validate_invariants().is_err());
    let mut bad_pmm_arch = base_arch.clone();
    *bad_pmm_arch.proactive_pmm.r_state.first_mut().unwrap() = 3;
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_pmm_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());

    // 6. ShiftedCp fee >= 1_000_000 ppm rejected in owned & archived paths.
    let mut bad_scp = base.clone();
    *bad_scp.shifted_cp.fee_ppm_01.first_mut().unwrap() = 1_000_000;
    assert!(bad_scp.validate_invariants().is_err());
    let mut bad_scp_arch = base_arch.clone();
    *bad_scp_arch.shifted_cp.fee_ppm_01.first_mut().unwrap() = 1_000_000;
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_scp_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());

    // 7. Out-of-bounds linked_pool_id on Erc4626 rejected in owned & archived paths.
    let mut bad_link = base;
    *bad_link.erc4626.linked_pool_id.first_mut().unwrap() = 99;
    assert!(bad_link.validate_invariants().is_err());
    let mut bad_link_arch = base_arch;
    *bad_link_arch.erc4626.linked_pool_id.first_mut().unwrap() = 99;
    let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_link_arch).unwrap();
    assert!(PoolSnapshot::access_archived(bad_bytes.as_slice()).is_err());
}

#[test]
fn redb_journal_rollback_preserves_all_14_tables_and_venue_meta_v4() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("v4_all14.redb")).unwrap();
    let mut snap = sample_all_14_tables_snapshot().unwrap();

    let h099 = B256Bytes::from(B256::repeat_byte(0x09));
    let h100 = B256Bytes::from(B256::repeat_byte(0x10));
    let h101 = B256Bytes::from(B256::repeat_byte(0x11));

    journal
        .append_block_delta(
            Chain::EthereumMainnet,
            header_rec(100, h100, h099, 1_796_000_100),
            &empty_delta(100, h100, h099),
        )
        .unwrap();
    let delta_101 = ReversibleBlockDelta {
        block_number: 101,
        block_hash: h101,
        parent_hash: h100,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: 10_000_000,
            prev_reserve1: 20_000_000,
            next_reserve0: 10_500_000,
            next_reserve1: 19_500_000,
        }],
        clmm_deltas: Vec::new(),
    };
    journal
        .append_block_delta(
            Chain::EthereumMainnet,
            header_rec(101, h101, h100, 1_796_000_112),
            &delta_101,
        )
        .unwrap();
    apply_forward_delta(&mut snap, &delta_101).unwrap();
    snap.header.block_number = 101;
    snap.header.block_hash = h101;
    snap.header.parent_hash = h100;

    let (generation, unwound) = journal
        .rollback_snapshot_to_block(Chain::EthereumMainnet, &mut snap, 100, h100, dir.path())
        .unwrap();
    assert_eq!(unwound.len(), 1);
    assert_eq!(snap.uni_v2.reserve0.first().copied(), Some(10_000_000));
    assert_eq!(snap.venue_meta.len(), 14);

    let disk =
        PoolSnapshot::read_aligned_file(&dir.path().join(&generation.snapshot_file)).unwrap();
    let reloaded = PoolSnapshot::from_rkyv_bytes(disk.as_slice()).unwrap();
    assert_eq!(reloaded.venue_meta, snap.venue_meta);
    assert_eq!(reloaded.curve_crypto, snap.curve_crypto);
    assert_eq!(reloaded.gyro, snap.gyro);
    assert_eq!(reloaded.discrete_bin, snap.discrete_bin);
    assert_eq!(reloaded.proactive_pmm, snap.proactive_pmm);
    assert_eq!(reloaded.shifted_cp, snap.shifted_cp);
}

fn naive_eligible_pools(
    bitmaps: &PoolBitmaps,
    allowed_protocol_mask: u16,
    filter: SubgraphFilterFlags,
) -> roaring::RoaringBitmap {
    let mut acc = roaring::RoaringBitmap::new();
    for tag in PoolKindTag::ALL {
        if (allowed_protocol_mask & tag.mask_bit()) != 0
            && let Some(bm) = bitmaps.by_protocol.get(tag.index())
        {
            acc |= bm;
        }
    }
    if filter.contains(SubgraphFilterFlags::REQUIRE_ACTIVE) {
        acc &= &bitmaps.active_pools;
    }
    if filter.contains(SubgraphFilterFlags::REQUIRE_HOOK_SAFE) {
        acc &= &bitmaps.hook_safe_pools;
    }
    if filter.contains(SubgraphFilterFlags::REQUIRE_LIQUID_TIER) {
        acc &= &bitmaps.liquid_tier_pools;
    }
    if filter.contains(SubgraphFilterFlags::REQUIRE_HUB_INCIDENT) {
        acc &= &bitmaps.touching_hubs;
    }
    acc
}

fn build_multi_protocol_bitmaps(num_pools: u32) -> Result<PoolBitmaps, PoolStateError> {
    let mut locators = Vec::with_capacity(usize::try_from(num_pools).unwrap_or(0));
    let pair = [TokenId(0), TokenId(1)];
    let mut pool_tokens = Vec::with_capacity(usize::try_from(num_pools).unwrap_or(0));
    for pid in 0..num_pools {
        // Leave 2 protocols (Pendle=7, GyroElliptic=10) intentionally empty to exercise sparse masks.
        let mut tag_idx = usize::try_from(pid % 12).unwrap_or(0);
        if tag_idx >= 7 {
            tag_idx = tag_idx.saturating_add(1);
        }
        if tag_idx >= 10 {
            tag_idx = tag_idx.saturating_add(1);
        }
        let protocol_tag = PoolKindTag::ALL
            .get(tag_idx)
            .copied()
            .unwrap_or(PoolKindTag::UniV2);
        let mut raw_flags = PoolFlags::VERIFIED_CODEHASH;
        if pid % 5 != 0 {
            raw_flags |= PoolFlags::ACTIVE;
        }
        if pid % 3 != 0 {
            raw_flags |= PoolFlags::HOOK_SAFE;
        }
        if pid % 19 == 0 {
            raw_flags |= PoolFlags::PAUSED;
        }
        locators.push(PoolLocator {
            protocol_tag,
            flags: PoolFlags::new(raw_flags),
            row_index: pid,
        });
        pool_tokens.push(pair.as_slice());
    }
    let csr = PoolGraphCsr::build(2, &pool_tokens, locators)?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    for pid in 0..num_pools {
        if pid % 2 == 0 {
            bitmaps.liquid_tier_pools.insert(pid);
        }
        if pid % 7 == 0 || pid % 11 == 0 {
            bitmaps.touching_hubs.insert(pid);
        }
    }
    Ok(bitmaps)
}

#[test]
fn eligible_pools_fast_paths_match_naive_across_all_masks_and_flags() {
    let all_mask: u16 = (1u16 << PoolKindTag::COUNT) - 1;
    let bitmaps = build_multi_protocol_bitmaps(600).unwrap();

    let mut masks = vec![
        0u16,
        u16::MAX,
        all_mask,
        all_mask | 0xC000,
        0b0000_0000_0000_0011,
        0b0000_0000_0000_0111,
        0b0000_0000_0111_1111, // exact 7-vs-7 boundary
        0b0000_0000_1111_1111, // 8 included vs 6 excluded
        0b0011_1111_1111_1000, // 11 included vs 3 excluded
        0b0010_1010_1010_1010, // alternating 7
        0b0001_0101_0101_0101, // alternating 7
        PoolKindTag::Pendle.mask_bit() | PoolKindTag::GyroElliptic.mask_bit(), // only empty protocols
    ];
    for tag in PoolKindTag::ALL {
        masks.push(tag.mask_bit());
        masks.push(all_mask ^ tag.mask_bit());
        masks.push((all_mask ^ tag.mask_bit()) | 0x8000);
    }

    for &mask in &masks {
        for flag_bits in 0u8..16u8 {
            let filter = SubgraphFilterFlags::new(flag_bits);
            let actual = bitmaps.eligible_pools(mask, filter);
            let expected = naive_eligible_pools(&bitmaps, mask, filter);
            assert_eq!(
                actual, expected,
                "eligible_pools mismatch for mask={mask:#06x}, flags={flag_bits:#04x}"
            );
        }
    }

    // Also test empty filter bitmap early-exit and single-protocol universe (benchmark shape).
    let mut empty_hubs = bitmaps;
    empty_hubs.touching_hubs.clear();
    for &mask in &[0u16, u16::MAX, all_mask ^ 1u16, 1u16] {
        for flag_bits in 0u8..16u8 {
            let filter = SubgraphFilterFlags::new(flag_bits);
            assert_eq!(
                empty_hubs.eligible_pools(mask, filter),
                naive_eligible_pools(&empty_hubs, mask, filter),
                "empty_hubs mismatch for mask={mask:#06x}, flags={flag_bits:#04x}"
            );
        }
    }
}

fn build_large_uni_v2_snapshot(num_pools: u32) -> Result<PoolSnapshot, PoolStateError> {
    let tokens: Vec<TokenMeta> = (0u32..4u32)
        .map(|i| {
            let mut raw = [0u8; 20];
            let le = i.to_be_bytes();
            if let Some(tail) = raw.get_mut(16..20) {
                tail.copy_from_slice(&le);
            }
            TokenMeta {
                address: AddressBytes::from(Address::new(raw)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            }
        })
        .collect();
    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let pair = [TokenId(0), TokenId(1)];
    let slices = vec![pair.as_slice(); usize::try_from(num_pools).unwrap_or(0)];
    let locators: Vec<PoolLocator> = (0..num_pools)
        .map(|p| PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: p,
        })
        .collect();
    let csr = PoolGraphCsr::build(4, &slices, locators)?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    // Run container (contiguous 0..num_pools)
    bitmaps.liquid_tier_pools.insert_range(0..num_pools);
    // Bitmap container (>4096 non-contiguous elements: every even pool in 0..num_pools)
    for p in (0..num_pools).step_by(2) {
        bitmaps.touching_hubs.insert(p);
    }
    // Array container (sparse <= 4096 elements)
    bitmaps.hook_safe_pools.clear();
    for p in (0..num_pools).step_by(50) {
        bitmaps.hook_safe_pools.insert(p);
    }
    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: 50_000_000,
        hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0x99),
        state_root: B256::repeat_byte(0x88),
        timestamp: 1_795_000_000,
    });
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    for p in 0..num_pools {
        snap.uni_v2.pool_ids.push(PoolId(p));
        snap.uni_v2.addresses.push(AddressBytes::default());
        snap.uni_v2.reserve0.push(1_000_000);
        snap.uni_v2.reserve1.push(2_000_000);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);
    }
    Ok(snap)
}

#[test]
fn roaring_in_place_validator_rejects_malformed_streams() {
    let snap = build_large_uni_v2_snapshot(10_000).unwrap();
    let valid_bytes = snap.to_rkyv_bytes().unwrap();
    let base_archive: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(valid_bytes.as_slice())
            .unwrap();

    let assert_rejects_roaring = |bad_raw: Vec<u8>, label: &str| {
        let mut mutated = base_archive.clone();
        mutated.active_pools_bytes = bad_raw;
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&mutated).unwrap();
        let err = PoolSnapshot::access_archived(bytes.as_slice())
            .err()
            .expect("malformed roaring stream must be rejected");
        assert!(
            matches!(err, PoolStateError::BitmapIo(_)),
            "{label}: expected BitmapIo, got {err:?}"
        );
    };

    // Empty, truncated, bad cookie, huge container count, trailing garbage.
    assert_rejects_roaring(Vec::new(), "empty roaring stream");
    assert_rejects_roaring(vec![0x3a, 0x30], "truncated cookie");
    assert_rejects_roaring(0xDEAD_BEEFu32.to_le_bytes().to_vec(), "unknown cookie");
    let mut huge_cnt = 12_346u32.to_le_bytes().to_vec();
    huge_cnt.extend_from_slice(&65_537u32.to_le_bytes());
    assert_rejects_roaring(huge_cnt, "container count > 65536");

    let mut trailing = base_archive.active_pools_bytes.clone();
    trailing.push(0xFF);
    assert_rejects_roaring(trailing, "trailing garbage byte");

    let mut trunc_arr = base_archive.hook_safe_pools_bytes.clone();
    trunc_arr.pop();
    assert_rejects_roaring(trunc_arr, "truncated array container");

    // Duplicate element in Array container.
    let mut dup_arr = Vec::new();
    dup_arr.extend_from_slice(&12_346u32.to_le_bytes());
    dup_arr.extend_from_slice(&1u32.to_le_bytes());
    dup_arr.extend_from_slice(&0u16.to_le_bytes());
    dup_arr.extend_from_slice(&1u16.to_le_bytes());
    dup_arr.extend_from_slice(&16u32.to_le_bytes());
    dup_arr.extend_from_slice(&5u16.to_le_bytes());
    dup_arr.extend_from_slice(&5u16.to_le_bytes());
    assert_rejects_roaring(dup_arr, "duplicate array element");

    // Bad container offset in offset table.
    let mut bad_off = Vec::new();
    bad_off.extend_from_slice(&12_346u32.to_le_bytes());
    bad_off.extend_from_slice(&1u32.to_le_bytes());
    bad_off.extend_from_slice(&0u16.to_le_bytes());
    bad_off.extend_from_slice(&0u16.to_le_bytes());
    bad_off.extend_from_slice(&999u32.to_le_bytes());
    bad_off.extend_from_slice(&0u16.to_le_bytes());
    assert_rejects_roaring(bad_off, "bad container offset");

    // Unsorted container keys.
    let mut unsorted_keys = Vec::new();
    unsorted_keys.extend_from_slice(&12_346u32.to_le_bytes());
    unsorted_keys.extend_from_slice(&2u32.to_le_bytes());
    unsorted_keys.extend_from_slice(&1u16.to_le_bytes());
    unsorted_keys.extend_from_slice(&0u16.to_le_bytes());
    unsorted_keys.extend_from_slice(&0u16.to_le_bytes());
    unsorted_keys.extend_from_slice(&0u16.to_le_bytes());
    unsorted_keys.extend_from_slice(&24u32.to_le_bytes());
    unsorted_keys.extend_from_slice(&26u32.to_le_bytes());
    unsorted_keys.extend_from_slice(&0u16.to_le_bytes());
    unsorted_keys.extend_from_slice(&0u16.to_le_bytes());
    assert_rejects_roaring(unsorted_keys, "unsorted container keys");

    // Bitmap container popcount mismatch.
    let mut bad_bm = base_archive.touching_hubs_bytes.clone();
    if let Some(last_byte) = bad_bm.last_mut() {
        *last_byte ^= 0x01;
    }
    assert_rejects_roaring(bad_bm, "bitmap container cardinality mismatch");

    // Run container with zero runs, adjacent runs, and u16 overflow.
    let mut zero_runs = Vec::new();
    zero_runs.extend_from_slice(&12_347u32.to_le_bytes());
    zero_runs.push(0x01);
    zero_runs.extend_from_slice(&0u16.to_le_bytes());
    zero_runs.extend_from_slice(&0u16.to_le_bytes());
    zero_runs.extend_from_slice(&0u16.to_le_bytes());
    assert_rejects_roaring(zero_runs, "run container with zero runs");

    let mut adj_runs = Vec::new();
    adj_runs.extend_from_slice(&12_347u32.to_le_bytes());
    adj_runs.push(0x01);
    adj_runs.extend_from_slice(&0u16.to_le_bytes());
    adj_runs.extend_from_slice(&3u16.to_le_bytes());
    adj_runs.extend_from_slice(&2u16.to_le_bytes());
    adj_runs.extend_from_slice(&0u16.to_le_bytes());
    adj_runs.extend_from_slice(&1u16.to_le_bytes());
    adj_runs.extend_from_slice(&2u16.to_le_bytes());
    adj_runs.extend_from_slice(&1u16.to_le_bytes());
    assert_rejects_roaring(adj_runs, "adjacent run intervals");

    let mut overflow_run = Vec::new();
    overflow_run.extend_from_slice(&12_347u32.to_le_bytes());
    overflow_run.push(0x01);
    overflow_run.extend_from_slice(&0u16.to_le_bytes());
    overflow_run.extend_from_slice(&10u16.to_le_bytes());
    overflow_run.extend_from_slice(&1u16.to_le_bytes());
    overflow_run.extend_from_slice(&65_530u16.to_le_bytes());
    overflow_run.extend_from_slice(&10u16.to_le_bytes());
    assert_rejects_roaring(overflow_run, "overflowing run interval");
}

#[test]
fn roaring_in_place_validator_covers_array_bitmap_run_bounds_and_protocol_tags() {
    // 10_000-pool snapshot exercises Array (hook_safe), Bitmap (touching_hubs), and Run (liquid_tier & active).
    let snap = build_large_uni_v2_snapshot(10_000).unwrap();
    let valid_bytes = snap.to_rkyv_bytes().unwrap();
    let archived = PoolSnapshot::access_archived(valid_bytes.as_slice()).unwrap();
    assert_eq!(archived.csr.num_pools.to_native(), 10_000);
    let restored = PoolSnapshot::from_rkyv_bytes(valid_bytes.as_slice()).unwrap();
    assert_eq!(restored.bitmaps, snap.bitmaps);

    let base_archive: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(valid_bytes.as_slice())
            .unwrap();

    // Wrong protocol tag in by_protocol_bytes for Run, Bitmap, and Array containers!
    for (label, raw) in [
        (
            "run container",
            base_archive.liquid_tier_pools_bytes.clone(),
        ),
        ("bitmap container", base_archive.touching_hubs_bytes.clone()),
        (
            "array container",
            base_archive.hook_safe_pools_bytes.clone(),
        ),
    ] {
        let mut wrong_proto = base_archive.clone();
        if let Some(slot) = wrong_proto
            .by_protocol_bytes
            .get_mut(PoolKindTag::AeroV2.index())
        {
            *slot = raw;
        }
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&wrong_proto).unwrap();
        let err = PoolSnapshot::access_archived(bytes.as_slice())
            .err()
            .expect("wrong protocol bitmap entry must fail");
        assert!(
            matches!(err, PoolStateError::Archive(_)),
            "wrong protocol in {label}: expected Archive error, got {err:?}"
        );
    }

    // Out-of-bounds pool ID in Run, Bitmap, and Array containers!
    let mut oob_run = roaring::RoaringBitmap::new();
    oob_run.insert_range(0..10_001);
    let mut oob_bitmap = roaring::RoaringBitmap::new();
    for p in (0..10_002).step_by(2) {
        oob_bitmap.insert(p);
    }
    let mut oob_array = roaring::RoaringBitmap::new();
    oob_array.insert(10_000);
    for (label, bm) in [
        ("oob run", oob_run),
        ("oob bitmap", oob_bitmap),
        ("oob array", oob_array),
    ] {
        let mut raw = Vec::new();
        bm.serialize_into(&mut raw).unwrap();
        let mut mutated = base_archive.clone();
        mutated.active_pools_bytes = raw;
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&mutated).unwrap();
        let err = PoolSnapshot::access_archived(bytes.as_slice())
            .err()
            .expect("out-of-bounds bitmap entry must fail");
        assert!(
            matches!(err, PoolStateError::Archive(_)),
            "{label}: expected Archive error, got {err:?}"
        );
    }
}

#[test]
fn access_archived_prevalidated_checks_alignment_header_and_o1_lengths() {
    let snap = sample_all_14_tables_snapshot().unwrap();
    let valid_bytes = snap.to_rkyv_bytes().unwrap();

    // 1. Valid 16-byte aligned buffer succeeds and matches strict access_archived.
    let pre = PoolSnapshot::access_archived_prevalidated(valid_bytes.as_slice()).unwrap();
    let strict = PoolSnapshot::access_archived(valid_bytes.as_slice()).unwrap();
    assert_eq!(
        pre.header.block_number.to_native(),
        strict.header.block_number.to_native()
    );
    assert_eq!(
        pre.csr.num_pools.to_native(),
        strict.csr.num_pools.to_native()
    );

    // 2. Misaligned slice rejected cleanly without unsafe or UB.
    let mut unaligned = vec![0u8; valid_bytes.len().saturating_add(16)];
    let offset = (16 - unaligned.as_ptr().align_offset(16)) % 16;
    let mis_start = if offset == 0 {
        1
    } else {
        offset.saturating_sub(1)
    };
    let mis_end = mis_start.saturating_add(valid_bytes.len());
    if let Some(dst) = unaligned.get_mut(mis_start..mis_end) {
        dst.copy_from_slice(valid_bytes.as_slice());
    }
    let mis_slice = unaligned.get(mis_start..mis_end).unwrap();
    assert_ne!(mis_slice.as_ptr().align_offset(16), 0);
    assert!(matches!(
        PoolSnapshot::access_archived_prevalidated(mis_slice),
        Err(PoolStateError::Archive(_))
    ));

    let base_arch: PoolSnapshotArchive =
        rkyv::from_bytes::<PoolSnapshotArchive, rkyv::rancor::Error>(valid_bytes.as_slice())
            .unwrap();

    // 3. Unsupported format_version rejected.
    let mut bad_ver = base_arch.clone();
    bad_ver.format_version = 999;
    let bad_ver_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_ver).unwrap();
    assert!(matches!(
        PoolSnapshot::access_archived_prevalidated(bad_ver_bytes.as_slice()),
        Err(PoolStateError::Archive(_))
    ));

    // 4. Unsupported chain_id rejected.
    let mut bad_chain = base_arch.clone();
    bad_chain.header.chain_id = 999_999;
    let bad_chain_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_chain).unwrap();
    assert!(matches!(
        PoolSnapshot::access_archived_prevalidated(bad_chain_bytes.as_slice()),
        Err(PoolStateError::Domain(_))
    ));

    // 5. O(1) length mismatches (tokens, pool_locator, token_offsets, pool_offsets, venue_meta).
    let mut bad_tokens = base_arch.clone();
    bad_tokens.tokens.pop();
    let b = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_tokens).unwrap();
    assert!(PoolSnapshot::access_archived_prevalidated(b.as_slice()).is_err());

    let mut bad_loc = base_arch.clone();
    bad_loc.csr.pool_locator.pop();
    let b = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_loc).unwrap();
    assert!(PoolSnapshot::access_archived_prevalidated(b.as_slice()).is_err());

    let mut bad_tok_off = base_arch.clone();
    bad_tok_off.csr.token_offsets.pop();
    let b = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_tok_off).unwrap();
    assert!(PoolSnapshot::access_archived_prevalidated(b.as_slice()).is_err());

    let mut bad_pool_off = base_arch.clone();
    bad_pool_off.csr.pool_offsets.pop();
    let b = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_pool_off).unwrap();
    assert!(PoolSnapshot::access_archived_prevalidated(b.as_slice()).is_err());

    let mut bad_vm = base_arch;
    bad_vm.venue_meta.pop();
    let b = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_vm).unwrap();
    assert!(PoolSnapshot::access_archived_prevalidated(b.as_slice()).is_err());
}

#[test]
fn write_preencoded_rkyv_file_and_direct_read_aligned_file_roundtrip() {
    let snap = sample_all_14_tables_snapshot().unwrap();
    let encoded = snap.to_rkyv_bytes().unwrap();

    let dir = tempdir().unwrap();
    let versioned = dir.path().join("snap-26543876.rkyv");
    let latest = dir.path().join("latest.rkyv");
    PoolSnapshot::write_preencoded_rkyv_file(encoded.as_slice(), &versioned).unwrap();
    PoolSnapshot::write_preencoded_rkyv_file(encoded.as_slice(), &latest).unwrap();

    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);

    for path in [&versioned, &latest] {
        let aligned = PoolSnapshot::read_aligned_file(path).unwrap();
        assert_eq!(aligned.as_ptr().align_offset(16), 0);
        assert_eq!(aligned.as_slice(), encoded.as_slice());
        let pre = PoolSnapshot::access_archived_prevalidated(aligned.as_slice()).unwrap();
        assert_eq!(pre.header.block_number.to_native(), 26_543_876);
        let decoded = PoolSnapshot::from_rkyv_bytes(aligned.as_slice()).unwrap();
        assert_eq!(decoded.header, snap.header);
        assert_eq!(decoded.csr, snap.csr);
    }

    // Direct aligned read of an empty file returns an empty AlignedVec without panicking.
    let empty_path = dir.path().join("empty.rkyv");
    std::fs::write(&empty_path, []).unwrap();
    let empty_buf = PoolSnapshot::read_aligned_file(&empty_path).unwrap();
    assert!(empty_buf.is_empty());
}

#[test]
fn validate_incremental_reserve_mutation_enforces_touched_invariants() {
    let base = sample_snapshot().unwrap();
    base.validate_incremental_reserve_mutation(&[]).unwrap();
    base.validate_incremental_reserve_mutation(&[PoolId(0), PoolId(1), PoolId(3)])
        .unwrap();

    // 1. Invalid chain ID rejected.
    let mut bad_chain = base.clone();
    bad_chain.header.chain_id = 999_999;
    assert!(matches!(
        bad_chain.validate_incremental_reserve_mutation(&[PoolId(0)]),
        Err(PoolStateError::Domain(_))
    ));

    // 2. Out-of-bounds touched PoolId rejected.
    assert!(matches!(
        base.validate_incremental_reserve_mutation(&[PoolId(99)]),
        Err(PoolStateError::Archive(_))
    ));

    // 3. Corrupted locator row_index rejected.
    let mut bad_row = base.clone();
    if let Some(loc) = bad_row.csr.pool_locator.first_mut() {
        loc.row_index = 42;
    }
    assert!(matches!(
        bad_row.validate_incremental_reserve_mutation(&[PoolId(0)]),
        Err(PoolStateError::Archive(_))
    ));

    // 4. Mismatched SoA pool_ids[row] rejected.
    let mut bad_pid = base.clone();
    if let Some(pid) = bad_pid.uni_v2.pool_ids.first_mut() {
        *pid = PoolId(3);
    }
    assert!(matches!(
        bad_pid.validate_incremental_reserve_mutation(&[PoolId(0)]),
        Err(PoolStateError::Archive(_))
    ));

    // 5. Touched pool missing from its protocol bitmap rejected.
    let mut missing_proto = base.clone();
    if let Some(bm) = missing_proto
        .bitmaps
        .by_protocol
        .get_mut(PoolKindTag::UniV2.index())
    {
        bm.remove(0);
    }
    assert!(matches!(
        missing_proto.validate_incremental_reserve_mutation(&[PoolId(0)]),
        Err(PoolStateError::Archive(_))
    ));

    // 6. Touched pool also present in wrong protocol bitmap rejected.
    let mut wrong_proto = base.clone();
    if let Some(bm) = wrong_proto
        .bitmaps
        .by_protocol
        .get_mut(PoolKindTag::AeroV2.index())
    {
        bm.insert(0);
    }
    assert!(matches!(
        wrong_proto.validate_incremental_reserve_mutation(&[PoolId(0)]),
        Err(PoolStateError::Archive(_))
    ));

    // 7. Out-of-bounds bitmap entry rejected even with empty touched slice.
    let mut oob_bm = base;
    oob_bm.bitmaps.active_pools.insert(99);
    assert!(matches!(
        oob_bm.validate_incremental_reserve_mutation(&[]),
        Err(PoolStateError::Archive(_))
    ));
}

#[test]
fn duplicate_token_address_rejected_in_sorted_and_unsorted_token_tables() {
    let base = sample_snapshot().unwrap();
    let addr0 = base.tokens.first().unwrap().address;
    let addr2 = base.tokens.get(2).unwrap().address;

    // 1. Adjacent duplicate in sorted order.
    let mut adj_dup = base.clone();
    if let Some(t1) = adj_dup.tokens.get_mut(1) {
        t1.address = addr0;
    }
    assert!(adj_dup.validate_invariants().is_err());
    let adj_bytes = adj_dup.to_rkyv_bytes().unwrap();
    assert!(PoolSnapshot::access_archived(adj_bytes.as_slice()).is_err());
    assert!(PoolSnapshot::from_rkyv_bytes(adj_bytes.as_slice()).is_err());

    // 2. Non-adjacent duplicate in unsorted order (exercises inline open-addressing table <= 2048).
    let mut non_adj = base;
    if let Some(t0) = non_adj.tokens.first_mut() {
        t0.address = addr2;
    }
    if let Some(t1) = non_adj.tokens.get_mut(1) {
        t1.address = addr0;
    }
    assert!(non_adj.validate_invariants().is_err());
    let non_adj_bytes = non_adj.to_rkyv_bytes().unwrap();
    assert!(PoolSnapshot::access_archived(non_adj_bytes.as_slice()).is_err());
    assert!(PoolSnapshot::from_rkyv_bytes(non_adj_bytes.as_slice()).is_err());

    // 3. Large (> 2048) unsorted token table exercises heap degree Vec & HashSet fallback paths.
    let num_tokens: u32 = 2_100;
    let mut big_tokens: Vec<TokenMeta> = (0..num_tokens)
        .rev()
        .map(|i| {
            let mut raw = [0u8; 20];
            if let Some(tail) = raw.get_mut(16..20) {
                tail.copy_from_slice(&i.to_be_bytes());
            }
            TokenMeta {
                address: AddressBytes::from(Address::new(raw)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            }
        })
        .collect();
    let csr = PoolGraphCsr::build(num_tokens, &[], Vec::new()).unwrap();
    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: 1,
        hash: B256::repeat_byte(0x01),
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1_795_000_000,
    });
    let big_valid = PoolSnapshot::new(
        header,
        big_tokens.clone(),
        csr.clone(),
        PoolBitmaps::default(),
    );
    big_valid.validate_invariants().unwrap();
    let valid_bytes = big_valid.to_rkyv_bytes().unwrap();
    PoolSnapshot::access_archived(valid_bytes.as_slice()).unwrap();
    PoolSnapshot::from_rkyv_bytes(valid_bytes.as_slice()).unwrap();

    let first_addr = big_tokens.first().map(|t| t.address);
    if let (Some(addr), Some(last)) = (first_addr, big_tokens.last_mut()) {
        last.address = addr;
    }
    let big_dup = PoolSnapshot::new(header, big_tokens, csr, PoolBitmaps::default());
    assert!(big_dup.validate_invariants().is_err());
    let dup_bytes = big_dup.to_rkyv_bytes().unwrap();
    assert!(PoolSnapshot::access_archived(dup_bytes.as_slice()).is_err());
    assert!(PoolSnapshot::from_rkyv_bytes(dup_bytes.as_slice()).is_err());
}

#[test]
fn active_pool_missing_from_by_protocol_rejected_by_validators_and_excluded_from_filters() {
    // Regression test (A-02): an active UniV2 pool absent from `by_protocol[UniV2]` must:
    // 1. Fail full owned (`validate_invariants`), full archived (`access_archived`),
    //    `from_rkyv_bytes`, incremental (`validate_incremental_reserve_mutation`), and
    //    prevalidated (`access_archived_prevalidated` when partition becomes empty); AND
    // 2. Never survive a protocol-exclusion filter (or full mask) in `PoolBitmaps::eligible_pools`
    //    even if constructed directly in memory without running validation.
    let mut snap = sample_snapshot().unwrap();
    let uni_v2_pid = snap.uni_v2.pool_ids.first().copied().unwrap();
    assert!(
        snap.bitmaps.active_pools.contains(uni_v2_pid.0),
        "sample UniV2 pool must be active"
    );
    snap.bitmaps
        .by_protocol
        .get_mut(PoolKindTag::UniV2.index())
        .expect("UniV2 bitmap")
        .remove(uni_v2_pid.0);

    assert!(
        matches!(snap.validate_invariants(), Err(PoolStateError::Archive(_))),
        "validate_invariants must reject pool missing from by_protocol[UniV2]"
    );
    assert!(
        matches!(
            snap.validate_incremental_reserve_mutation(&[]),
            Err(PoolStateError::Archive(_))
        ),
        "validate_incremental_reserve_mutation must reject pool missing from by_protocol[UniV2]"
    );
    let raw_bytes = snap.to_rkyv_bytes().unwrap();
    assert!(
        matches!(
            PoolSnapshot::access_archived(raw_bytes.as_slice()),
            Err(PoolStateError::Archive(_))
        ),
        "access_archived must reject pool missing from by_protocol[UniV2]"
    );
    assert!(
        matches!(
            PoolSnapshot::from_rkyv_bytes(raw_bytes.as_slice()),
            Err(PoolStateError::Archive(_))
        ),
        "from_rkyv_bytes must reject pool missing from by_protocol[UniV2]"
    );
    if snap.uni_v2.pool_ids.len() == 1 {
        assert!(
            matches!(
                PoolSnapshot::access_archived_prevalidated(raw_bytes.as_slice()),
                Err(PoolStateError::Archive(_))
            ),
            "access_archived_prevalidated must reject empty by_protocol[UniV2] for non-empty SoA"
        );
    }

    // Even if a caller constructs the malformed `PoolBitmaps` directly in memory and excludes
    // UniV2 (triggering the former subtraction path where excluded_count < included_count),
    // the missing active UniV2 pool MUST NOT survive!
    let all_mask: u16 = (1u16 << PoolKindTag::COUNT) - 1;
    let exclude_univ2 = all_mask ^ PoolKindTag::UniV2.mask_bit();
    let filtered_excl = snap
        .bitmaps
        .eligible_pools(exclude_univ2, SubgraphFilterFlags::DEFAULT_ROUTING);
    assert!(
        !filtered_excl.contains(uni_v2_pid.0),
        "active UniV2 pool missing from by_protocol[UniV2] must not survive UniV2 exclusion"
    );
    assert_eq!(
        filtered_excl,
        naive_eligible_pools(
            &snap.bitmaps,
            exclude_univ2,
            SubgraphFilterFlags::DEFAULT_ROUTING
        ),
        "eligible_pools must match union semantics on malformed bitmaps when excluding UniV2"
    );
    let filtered_all = snap
        .bitmaps
        .eligible_pools(u16::MAX, SubgraphFilterFlags::DEFAULT_ROUTING);
    assert!(
        !filtered_all.contains(uni_v2_pid.0),
        "pool missing from all by_protocol partitions must not leak under full mask"
    );
    assert_eq!(
        filtered_all,
        naive_eligible_pools(
            &snap.bitmaps,
            u16::MAX,
            SubgraphFilterFlags::DEFAULT_ROUTING
        ),
        "eligible_pools must match union semantics on malformed bitmaps under full mask"
    );
}

#[test]
fn cyclic_curve_base_pool_links_rejected_by_validators() {
    // Regression test supporting A-03: cyclic `curve_ng.base_pool_id` links are rejected by both
    // owned and archived snapshot validators.
    let base = sample_snapshot().unwrap();
    let tokens = base.tokens.clone();
    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let pair = [TokenId(0), TokenId(1)];
    let csr = PoolGraphCsr::build(
        u32::try_from(tokens.len()).unwrap(),
        &[pair.as_slice(), pair.as_slice()],
        vec![
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 1,
            },
        ],
    )
    .unwrap();
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(base.header, tokens, csr, bitmaps);
    for idx in 0u32..2u32 {
        snap.curve_ng.pool_ids.push(PoolId(idx));
        snap.curve_ng
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(
                u8::try_from(idx + 0x10).unwrap(),
            )));
        snap.curve_ng.coin_range.push(RangeU32 {
            start: idx * 2,
            len: 2,
        });
        snap.curve_ng.initial_a.push(100);
        snap.curve_ng.future_a.push(100);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(0);
        snap.curve_ng.admin_fee.push(0);
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(1_000u64)));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(1_000u64)));
        snap.curve_ng
            .stored_rates
            .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
        snap.curve_ng
            .stored_rates
            .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
    }
    // Create a 2-cycle: pool 0 -> base pool 1, pool 1 -> base pool 0.
    snap.curve_ng.base_pool_id = vec![1, 0];

    assert!(
        matches!(snap.validate_invariants(), Err(PoolStateError::Archive(_))),
        "validate_invariants must reject cyclic curve_ng.base_pool_id"
    );
    let bytes = snap.to_rkyv_bytes().unwrap();
    assert!(
        matches!(
            PoolSnapshot::access_archived(bytes.as_slice()),
            Err(PoolStateError::Archive(_))
        ),
        "access_archived must reject cyclic curve_ng.base_pool_id"
    );

    // Acyclic link (pool 0 -> base pool 1, pool 1 -> NO_LINKED_POOL) must still pass.
    snap.curve_ng.base_pool_id = vec![1, NO_LINKED_POOL];
    snap.validate_invariants()
        .expect("acyclic curve_ng.base_pool_id must be accepted");
    let ok_bytes = snap.to_rkyv_bytes().unwrap();
    PoolSnapshot::access_archived(ok_bytes.as_slice())
        .expect("archived acyclic curve_ng.base_pool_id must be accepted");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end assertions for instance_id uniqueness, revision bumps, and rkyv byte invariance"
)]
fn snapshot_instance_id_and_revision_tracking_preserve_rkyv_bytes() {
    let mut snap = sample_snapshot().unwrap();
    assert_ne!(
        snap.instance_id(),
        0,
        "constructed snapshot must have non-zero instance_id"
    );
    assert_eq!(
        snap.venue_meta_revision(),
        0,
        "initial venue_meta_revision must be 0"
    );
    assert_eq!(snap.state_revision(), 0, "initial state_revision must be 0");

    let bytes_before = snap.to_rkyv_bytes().unwrap();

    // Clone must allocate a fresh distinct non-zero instance_id.
    let cloned = snap.clone();
    assert_ne!(
        cloned.instance_id(),
        0,
        "cloned snapshot must have non-zero instance_id"
    );
    assert_ne!(
        cloned.instance_id(),
        snap.instance_id(),
        "cloned snapshot must not collide with source instance_id"
    );

    // State-only revision bump leaves venue_meta_revision untouched.
    snap.bump_state_revision();
    assert_eq!(
        snap.venue_meta_revision(),
        0,
        "bump_state_revision must not increment venue_meta_revision"
    );
    assert_eq!(
        snap.state_revision(),
        1,
        "bump_state_revision must increment state_revision"
    );

    // Venue-meta revision bump increments both venue_meta_revision and state_revision.
    snap.bump_venue_meta_revision();
    assert_eq!(
        snap.venue_meta_revision(),
        1,
        "bump_venue_meta_revision must increment venue_meta_revision"
    );
    assert_eq!(
        snap.state_revision(),
        2,
        "bump_venue_meta_revision must also increment state_revision"
    );

    // set_venue_meta and set_pool_venue_meta bump both revisions monotonically.
    let num_pools = snap.csr.pool_locator.len();
    let sample_meta = PoolVenueMeta {
        protocol_id: ProtocolId::UniswapV2,
        version: ProtocolVersion::V2,
        wire_abi: SwapWireAbi::UniV2,
        venue_anchor: AddressBytes::from(Address::repeat_byte(0xAA)),
        base_gas_units: 95_000,
        per_step_gas_units: 0,
        singleton_group: 0,
    };
    snap.set_venue_meta(vec![sample_meta; num_pools]).unwrap();
    assert_eq!(
        snap.venue_meta_revision(),
        2,
        "set_venue_meta must bump venue_meta_revision"
    );
    assert_eq!(
        snap.state_revision(),
        3,
        "set_venue_meta must bump state_revision"
    );

    snap.set_pool_venue_meta(PoolId(1), sample_meta).unwrap();
    assert_eq!(
        snap.venue_meta_revision(),
        3,
        "set_pool_venue_meta must bump venue_meta_revision"
    );
    assert_eq!(
        snap.state_revision(),
        4,
        "set_pool_venue_meta must bump state_revision"
    );

    // Runtime-only tracking fields must not alter archived rkyv bytes.
    snap.set_venue_meta(Vec::new()).unwrap();
    let bytes_after = snap.to_rkyv_bytes().unwrap();
    assert_eq!(
        bytes_before.as_slice(),
        bytes_after.as_slice(),
        "runtime instance_id and revision counters must not affect rkyv archive bytes"
    );

    // Deserialization allocates a brand-new instance_id and resets revisions to 0.
    let restored = PoolSnapshot::from_rkyv_bytes(bytes_after.as_slice()).unwrap();
    assert_ne!(
        restored.instance_id(),
        0,
        "deserialized snapshot must have non-zero instance_id"
    );
    assert_ne!(
        restored.instance_id(),
        snap.instance_id(),
        "deserialized snapshot must have distinct instance_id from source"
    );
    assert_ne!(
        restored.instance_id(),
        cloned.instance_id(),
        "deserialized snapshot must have distinct instance_id from clone"
    );
    assert_eq!(
        restored.venue_meta_revision(),
        0,
        "deserialized venue_meta_revision must start at 0"
    );
    assert_eq!(
        restored.state_revision(),
        0,
        "deserialized state_revision must start at 0"
    );
}

fn synthetic_block_hash(block_num: u64, salt: u8) -> B256Bytes {
    let mut bytes = [0u8; 32];
    bytes[0] = salt;
    let be = block_num.to_be_bytes();
    bytes[24..32].copy_from_slice(&be);
    B256Bytes(bytes)
}

fn populate_clmm_rows(
    clmm: &mut hpm_pool_state::ClmmSoA,
    per_table: u32,
    start_pid: u32,
    base_liq: u128,
    fee_ppm: u32,
    tick_spacing: i32,
) -> Result<u32, PoolStateError> {
    let base_sqrt = U256Bytes::from(U256::from(1u128 << 96));
    let mut pid = start_pid;
    for i in 0..per_table {
        let range = clmm
            .ticks
            .push_page(&[(-60, 500), (60, -500)])
            .ok_or(PoolStateError::CapacityExceeded)?;
        clmm.pool_ids.push(PoolId(pid));
        clmm.addresses.push(AddressBytes::default());
        clmm.sqrt_price_x96.push(base_sqrt);
        clmm.tick.push(0);
        clmm.liquidity.push(base_liq + u128::from(i));
        clmm.fee_ppm.push(fee_ppm);
        clmm.tick_spacing.push(tick_spacing);
        clmm.tick_page_range.push(range);
        clmm.hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-2, 2));
        pid += 1;
    }
    Ok(pid)
}

fn build_multi_table_snapshot(per_table: u32) -> Result<PoolSnapshot, PoolStateError> {
    let num_tokens = 16u32;
    let tokens: Vec<TokenMeta> = (0..num_tokens)
        .map(|i| {
            let mut addr = [0u8; 20];
            addr[16..20].copy_from_slice(&i.to_le_bytes());
            TokenMeta {
                address: AddressBytes(addr),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            }
        })
        .collect();

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let total_usize =
        usize::try_from(per_table * 4).map_err(|_| PoolStateError::CapacityExceeded)?;
    let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(total_usize);
    let mut locators = Vec::with_capacity(total_usize);
    for proto in [
        PoolKindTag::UniV2,
        PoolKindTag::UniV3,
        PoolKindTag::AeroCl,
        PoolKindTag::UniV4,
    ] {
        for row in 0..per_table {
            pairs.push([TokenId(row % 4), TokenId((row % (num_tokens - 1)) + 1)]);
            locators.push(PoolLocator {
                protocol_tag: proto,
                flags,
                row_index: row,
            });
        }
    }
    let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let csr = PoolGraphCsr::build(num_tokens, &slices, locators)?;
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: 1_000,
        hash: synthetic_block_hash(1_000, 0xAA).to_b256(),
        parent_hash: synthetic_block_hash(999, 0xAA).to_b256(),
        state_root: B256::repeat_byte(0x77),
        timestamp: 1_795_000_000,
    });
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    let mut pid = 0u32;

    for i in 0..per_table {
        snap.uni_v2.pool_ids.push(PoolId(pid));
        snap.uni_v2.addresses.push(AddressBytes::default());
        snap.uni_v2.reserve0.push(1_000_000 + u128::from(i) * 100);
        snap.uni_v2.reserve1.push(2_000_000 + u128::from(i) * 200);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);
        pid += 1;
    }
    pid = populate_clmm_rows(&mut snap.uni_v3, per_table, pid, 10_000_000, 500, 10)?;
    pid = populate_clmm_rows(&mut snap.aero_cl, per_table, pid, 20_000_000, 100, 1)?;
    let _ = populate_clmm_rows(&mut snap.uni_v4.clmm, per_table, pid, 30_000_000, 3000, 60)?;
    Ok(snap)
}

/// Reference full-table-clone implementation matching pre-optimization semantics byte-for-byte.
fn reference_apply_forward(
    snapshot: &mut PoolSnapshot,
    delta: &ReversibleBlockDelta,
) -> Result<(), PoolStateError> {
    let mut staged_v2 = snapshot.uni_v2.clone();
    let mut staged_v3 = snapshot.uni_v3.clone();
    let mut staged_aero = snapshot.aero_cl.clone();
    let mut staged_v4 = snapshot.uni_v4.clmm.clone();

    for d in &delta.uni_v2_deltas {
        let row = usize::try_from(d.row_index)
            .map_err(|_| PoolStateError::InvalidReference("uni_v2 row_index".to_owned()))?;
        let r0 = staged_v2
            .reserve0
            .get_mut(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
        let r1 = staged_v2
            .reserve1
            .get_mut(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
        if *r0 != d.prev_reserve0 || *r1 != d.prev_reserve1 {
            return Err(PoolStateError::JournalIntegrity("pre mismatch".to_owned()));
        }
        *r0 = d.next_reserve0;
        *r1 = d.next_reserve1;
    }

    for d in &delta.clmm_deltas {
        let row = usize::try_from(d.row_index)
            .map_err(|_| PoolStateError::InvalidReference("clmm row_index".to_owned()))?;
        let clmm = match d.protocol {
            PoolKindTag::UniV3 => &mut staged_v3,
            PoolKindTag::AeroCl => &mut staged_aero,
            PoolKindTag::UniV4 => &mut staged_v4,
            other => {
                return Err(PoolStateError::InvalidReference(format!(
                    "non-CLMM protocol {other:?}"
                )));
            }
        };
        let sp = clmm
            .sqrt_price_x96
            .get_mut(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
        let tick = clmm
            .tick
            .get_mut(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
        let liq = clmm
            .liquidity
            .get_mut(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
        if *sp != d.prev_sqrt_price_x96 || *tick != d.prev_tick || *liq != d.prev_liquidity {
            return Err(PoolStateError::JournalIntegrity("pre mismatch".to_owned()));
        }
        *sp = d.next_sqrt_price_x96;
        *tick = d.next_tick;
        *liq = d.next_liquidity;
    }

    snapshot.uni_v2 = staged_v2;
    snapshot.uni_v3 = staged_v3;
    snapshot.aero_cl = staged_aero;
    snapshot.uni_v4.clmm = staged_v4;
    Ok(())
}

/// Reference full-table-clone reverse implementation matching pre-optimization semantics byte-for-byte.
fn reference_apply_reverse(
    snapshot: &mut PoolSnapshot,
    reverse_deltas: &[ReversibleBlockDelta],
) -> Result<(), PoolStateError> {
    for pair in reverse_deltas.windows(2) {
        if let (Some(newer), Some(older)) = (pair.first(), pair.get(1)) {
            let expected_newer = older
                .block_number
                .checked_add(1)
                .ok_or(PoolStateError::CapacityExceeded)?;
            if newer.block_number != expected_newer || newer.parent_hash != older.block_hash {
                return Err(PoolStateError::ParentHashMismatch {
                    block_number: newer.block_number,
                    expected_parent: older.block_hash,
                    observed_parent: newer.parent_hash,
                });
            }
        }
    }

    let mut staged_v2 = snapshot.uni_v2.clone();
    let mut staged_v3 = snapshot.uni_v3.clone();
    let mut staged_aero = snapshot.aero_cl.clone();
    let mut staged_v4 = snapshot.uni_v4.clmm.clone();

    for block_delta in reverse_deltas {
        for d in block_delta.uni_v2_deltas.iter().rev() {
            let row = usize::try_from(d.row_index)
                .map_err(|_| PoolStateError::InvalidReference("uni_v2 row_index".to_owned()))?;
            let r0 = staged_v2
                .reserve0
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
            let r1 = staged_v2
                .reserve1
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
            if *r0 != d.next_reserve0 || *r1 != d.next_reserve1 {
                return Err(PoolStateError::JournalIntegrity("post mismatch".to_owned()));
            }
            *r0 = d.prev_reserve0;
            *r1 = d.prev_reserve1;
        }
        for d in block_delta.clmm_deltas.iter().rev() {
            let row = usize::try_from(d.row_index)
                .map_err(|_| PoolStateError::InvalidReference("clmm row_index".to_owned()))?;
            let clmm = match d.protocol {
                PoolKindTag::UniV3 => &mut staged_v3,
                PoolKindTag::AeroCl => &mut staged_aero,
                PoolKindTag::UniV4 => &mut staged_v4,
                other => {
                    return Err(PoolStateError::InvalidReference(format!(
                        "non-CLMM protocol {other:?}"
                    )));
                }
            };
            let sp = clmm
                .sqrt_price_x96
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
            let tick = clmm
                .tick
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
            let liq = clmm
                .liquidity
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
            if *sp != d.next_sqrt_price_x96 || *tick != d.next_tick || *liq != d.next_liquidity {
                return Err(PoolStateError::JournalIntegrity("post mismatch".to_owned()));
            }
            *sp = d.prev_sqrt_price_x96;
            *tick = d.prev_tick;
            *liq = d.prev_liquidity;
        }
    }

    snapshot.uni_v2 = staged_v2;
    snapshot.uni_v3 = staged_v3;
    snapshot.aero_cl = staged_aero;
    snapshot.uni_v4.clmm = staged_v4;
    Ok(())
}

struct DetRng(u64);

impl DetRng {
    const fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn next_usize(&mut self, bound: usize) -> Result<usize, PoolStateError> {
        let bound_u64 = u64::try_from(bound).map_err(|_| PoolStateError::CapacityExceeded)?;
        usize::try_from(self.next_u64() % bound_u64).map_err(|_| PoolStateError::CapacityExceeded)
    }
}

#[derive(Clone, Copy)]
enum DeltaRowOrder {
    SortedUnique,
    ClusteredDuplicates,
}

fn gen_block_v2_deltas(
    cur: &mut PoolSnapshot,
    rng: &mut DetRng,
    count: usize,
    order: DeltaRowOrder,
) -> Result<Vec<UniV2Delta>, PoolStateError> {
    let per_table = cur.uni_v2.reserve0.len();
    let mut deltas = Vec::with_capacity(count);
    for op in 0..count {
        let row = match order {
            DeltaRowOrder::SortedUnique => op % per_table,
            DeltaRowOrder::ClusteredDuplicates => rng.next_usize(per_table.min(12))?,
        };
        let pr0 = *cur
            .uni_v2
            .reserve0
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference("v2 r0".to_owned()))?;
        let pr1 = *cur
            .uni_v2
            .reserve1
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference("v2 r1".to_owned()))?;
        let nr0 = pr0.wrapping_add(u128::from((rng.next_u64() % 500) + 1));
        let nr1 = pr1.wrapping_sub(u128::from((rng.next_u64() % 250) + 1));
        if let Some(slot) = cur.uni_v2.reserve0.get_mut(row) {
            *slot = nr0;
        }
        if let Some(slot) = cur.uni_v2.reserve1.get_mut(row) {
            *slot = nr1;
        }
        deltas.push(UniV2Delta {
            row_index: u32::try_from(row).map_err(|_| PoolStateError::CapacityExceeded)?,
            prev_reserve0: pr0,
            prev_reserve1: pr1,
            next_reserve0: nr0,
            next_reserve1: nr1,
        });
    }
    Ok(deltas)
}

fn gen_block_clmm_deltas(
    cur: &mut PoolSnapshot,
    rng: &mut DetRng,
    count: usize,
    order: DeltaRowOrder,
) -> Result<Vec<ClmmDelta>, PoolStateError> {
    let per_table = cur.uni_v3.sqrt_price_x96.len();
    let mut deltas = Vec::with_capacity(count);
    for op in 0..count {
        let proto = match match order {
            DeltaRowOrder::SortedUnique => op % 3,
            DeltaRowOrder::ClusteredDuplicates => rng.next_usize(3)?,
        } {
            0 => PoolKindTag::UniV3,
            1 => PoolKindTag::AeroCl,
            _ => PoolKindTag::UniV4,
        };
        let row = match order {
            DeltaRowOrder::SortedUnique => (op / 3) % per_table,
            DeltaRowOrder::ClusteredDuplicates => rng.next_usize(per_table.min(12))?,
        };
        let clmm = match proto {
            PoolKindTag::UniV3 => &mut cur.uni_v3,
            PoolKindTag::AeroCl => &mut cur.aero_cl,
            _ => &mut cur.uni_v4.clmm,
        };
        let psp = *clmm
            .sqrt_price_x96
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference("clmm sp".to_owned()))?;
        let ptk = *clmm
            .tick
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference("clmm tk".to_owned()))?;
        let plq = *clmm
            .liquidity
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference("clmm lq".to_owned()))?;
        let step = (rng.next_u64() % 97) + 1;
        let nsp = U256Bytes::from(psp.to_u256().wrapping_add(U256::from(step)));
        let ntk = ptk.wrapping_add(if step.is_multiple_of(2) { 1 } else { -1 });
        let nlq = plq.wrapping_add(u128::from(step * 10));
        if let Some(slot) = clmm.sqrt_price_x96.get_mut(row) {
            *slot = nsp;
        }
        if let Some(slot) = clmm.tick.get_mut(row) {
            *slot = ntk;
        }
        if let Some(slot) = clmm.liquidity.get_mut(row) {
            *slot = nlq;
        }
        deltas.push(ClmmDelta {
            protocol: proto,
            row_index: u32::try_from(row).map_err(|_| PoolStateError::CapacityExceeded)?,
            prev_sqrt_price_x96: psp,
            prev_tick: ptk,
            prev_liquidity: plq,
            next_sqrt_price_x96: nsp,
            next_tick: ntk,
            next_liquidity: nlq,
        });
    }
    Ok(deltas)
}

fn generate_valid_block_sequence(
    base: &PoolSnapshot,
    num_blocks: u64,
    v2_ops_per_block: usize,
    clmm_ops_per_block: usize,
    seed: u64,
    order: DeltaRowOrder,
) -> Result<Vec<ReversibleBlockDelta>, PoolStateError> {
    let mut rng = DetRng(seed);
    let mut cur = base.clone();
    let cap = usize::try_from(num_blocks).map_err(|_| PoolStateError::CapacityExceeded)?;
    let mut out = Vec::with_capacity(cap);
    for offset in 1..=num_blocks {
        let blk = base.header.block_number + offset;
        let uni_v2_deltas = gen_block_v2_deltas(&mut cur, &mut rng, v2_ops_per_block, order)?;
        let clmm_deltas = gen_block_clmm_deltas(&mut cur, &mut rng, clmm_ops_per_block, order)?;
        out.push(ReversibleBlockDelta {
            block_number: blk,
            block_hash: synthetic_block_hash(blk, 0xAA),
            parent_hash: synthetic_block_hash(blk - 1, 0xAA),
            uni_v2_deltas,
            clmm_deltas,
        });
    }
    Ok(out)
}

#[test]
fn inplace_forward_and_reverse_match_reference_cloned_application_across_permutations() {
    let base = build_multi_table_snapshot(64).unwrap();
    let base_bytes = base.to_rkyv_bytes().unwrap();

    // Cover strictly-ascending fast path, small unsorted/duplicate path (<= 64), and large
    // HashMap overlay path (> 64 ops per block) across 28 randomized trials.
    let configs = [
        (8u64, 1usize, 1usize, DeltaRowOrder::SortedUnique),
        (8, 16, 24, DeltaRowOrder::SortedUnique),
        (8, 24, 32, DeltaRowOrder::ClusteredDuplicates),
        (6, 80, 96, DeltaRowOrder::ClusteredDuplicates),
        (12, 12, 18, DeltaRowOrder::ClusteredDuplicates),
        (10, 0, 72, DeltaRowOrder::ClusteredDuplicates),
        (10, 72, 0, DeltaRowOrder::ClusteredDuplicates),
    ];

    for (trial, &(blocks, v2_ops, clmm_ops, order)) in configs.iter().enumerate() {
        for rep in 0u64..4 {
            let seed = u64::try_from(trial).unwrap() * 1_000 + rep + 42;
            let fwd_seq =
                generate_valid_block_sequence(&base, blocks, v2_ops, clmm_ops, seed, order)
                    .unwrap();

            let mut snap_inplace = base.clone();
            let mut snap_ref = base.clone();
            for delta in &fwd_seq {
                apply_forward_delta(&mut snap_inplace, delta)
                    .expect("in-place forward delta must succeed");
                reference_apply_forward(&mut snap_ref, delta)
                    .expect("reference forward delta must succeed");
                assert_eq!(
                    snap_inplace.to_rkyv_bytes().unwrap().as_slice(),
                    snap_ref.to_rkyv_bytes().unwrap().as_slice(),
                    "in-place forward delta must match reference byte-for-byte (trial={trial} rep={rep})"
                );
            }

            let mut rev_seq = fwd_seq;
            rev_seq.reverse();
            apply_reverse_deltas(&mut snap_inplace, &rev_seq)
                .expect("in-place multi-block reverse must succeed");
            reference_apply_reverse(&mut snap_ref, &rev_seq)
                .expect("reference multi-block reverse must succeed");

            let inplace_after_rev = snap_inplace.to_rkyv_bytes().unwrap();
            let ref_after_rev = snap_ref.to_rkyv_bytes().unwrap();
            assert_eq!(
                inplace_after_rev.as_slice(),
                ref_after_rev.as_slice(),
                "in-place reverse must match reference byte-for-byte"
            );
            assert_eq!(
                inplace_after_rev.as_slice(),
                base_bytes.as_slice(),
                "forward then reverse must return byte-for-byte to original baseline"
            );
        }
    }
}

#[test]
fn inplace_forward_strict_atomicity_when_last_entry_or_duplicate_fails() {
    let base = build_multi_table_snapshot(64).unwrap();
    let base_bytes = base.to_rkyv_bytes().unwrap();

    let valid_large =
        generate_valid_block_sequence(&base, 1, 80, 80, 777, DeltaRowOrder::ClusteredDuplicates)
            .unwrap();
    let template = valid_large.first().unwrap();

    // 1. Last CLMM entry OOB -> zero mutation
    let mut bad_oob = template.clone();
    bad_oob.clmm_deltas.last_mut().unwrap().row_index = 99_999;
    let mut snap = base.clone();
    assert!(matches!(
        apply_forward_delta(&mut snap, &bad_oob),
        Err(PoolStateError::InvalidReference(_))
    ));
    assert_eq!(
        snap.to_rkyv_bytes().unwrap().as_slice(),
        base_bytes.as_slice(),
        "forward OOB failure on last entry must leave snapshot byte-for-byte untouched"
    );

    // 2. Last CLMM entry non-CLMM protocol tag -> zero mutation
    let mut bad_proto = template.clone();
    bad_proto.clmm_deltas.last_mut().unwrap().protocol = PoolKindTag::CurveNg;
    assert!(matches!(
        apply_forward_delta(&mut snap, &bad_proto),
        Err(PoolStateError::InvalidReference(_))
    ));
    assert_eq!(
        snap.to_rkyv_bytes().unwrap().as_slice(),
        base_bytes.as_slice(),
        "forward invalid protocol on last entry must leave snapshot byte-for-byte untouched"
    );

    // 3. Duplicate UniV2 row with stale pre-value fails atomically in both small and large paths!
    for count in [4usize, 70usize] {
        let mut stale_dup = ReversibleBlockDelta {
            block_number: base.header.block_number + 1,
            block_hash: synthetic_block_hash(base.header.block_number + 1, 0xAA),
            parent_hash: base.header.block_hash,
            uni_v2_deltas: Vec::with_capacity(count),
            clmm_deltas: Vec::new(),
        };
        let orig_r0 = *base.uni_v2.reserve0.first().unwrap();
        let orig_r1 = *base.uni_v2.reserve1.first().unwrap();
        stale_dup.uni_v2_deltas.push(UniV2Delta {
            row_index: 0,
            prev_reserve0: orig_r0,
            prev_reserve1: orig_r1,
            next_reserve0: orig_r0 + 50,
            next_reserve1: orig_r1 - 25,
        });
        for extra in 1..count.saturating_sub(1) {
            let row = extra % base.uni_v2.reserve0.len();
            if row == 0 {
                continue;
            }
            let r0 = *base.uni_v2.reserve0.get(row).unwrap();
            let r1 = *base.uni_v2.reserve1.get(row).unwrap();
            stale_dup.uni_v2_deltas.push(UniV2Delta {
                row_index: u32::try_from(row).unwrap(),
                prev_reserve0: r0,
                prev_reserve1: r1,
                next_reserve0: r0 + 1,
                next_reserve1: r1,
            });
        }
        stale_dup.uni_v2_deltas.push(UniV2Delta {
            row_index: 0,
            prev_reserve0: orig_r0,
            prev_reserve1: orig_r1,
            next_reserve0: orig_r0 + 99,
            next_reserve1: orig_r1,
        });

        let mut s_in = base.clone();
        let mut s_ref = base.clone();
        assert!(matches!(
            apply_forward_delta(&mut s_in, &stale_dup),
            Err(PoolStateError::JournalIntegrity(_))
        ));
        assert!(matches!(
            reference_apply_forward(&mut s_ref, &stale_dup),
            Err(PoolStateError::JournalIntegrity(_))
        ));
        assert_eq!(
            s_in.to_rkyv_bytes().unwrap().as_slice(),
            base_bytes.as_slice(),
            "stale duplicate pre-value must fail atomically with zero mutation (count={count})"
        );
    }
}

#[test]
fn inplace_multi_block_reverse_strict_atomicity_on_mid_and_final_failures() {
    let base = build_multi_table_snapshot(64).unwrap();
    let fwd_16 =
        generate_valid_block_sequence(&base, 16, 20, 24, 9_999, DeltaRowOrder::ClusteredDuplicates)
            .unwrap();
    let mut tip = base;
    for d in &fwd_16 {
        apply_forward_delta(&mut tip, d).unwrap();
    }
    let tip_bytes = tip.to_rkyv_bytes().unwrap();

    let mut rev_16 = fwd_16;
    rev_16.reverse();

    // 1. Corrupt index 0 of uni_v2_deltas in the VERY LAST block (processed last in reverse!)
    let mut bad_rev_v2 = rev_16.clone();
    bad_rev_v2
        .last_mut()
        .unwrap()
        .uni_v2_deltas
        .first_mut()
        .unwrap()
        .next_reserve0 += 1;
    assert!(matches!(
        apply_reverse_deltas(&mut tip, &bad_rev_v2),
        Err(PoolStateError::JournalIntegrity(_))
    ));
    assert_eq!(
        tip.to_rkyv_bytes().unwrap().as_slice(),
        tip_bytes.as_slice(),
        "multi-block reverse failure on final uni_v2 delta must restore all 16 blocks byte-for-byte"
    );

    // 2. Corrupt index 0 of clmm_deltas in the VERY LAST block (processed last in reverse!)
    let mut bad_rev_clmm = rev_16.clone();
    bad_rev_clmm
        .last_mut()
        .unwrap()
        .clmm_deltas
        .first_mut()
        .unwrap()
        .next_liquidity += 7;
    assert!(matches!(
        apply_reverse_deltas(&mut tip, &bad_rev_clmm),
        Err(PoolStateError::JournalIntegrity(_))
    ));
    assert_eq!(
        tip.to_rkyv_bytes().unwrap().as_slice(),
        tip_bytes.as_slice(),
        "multi-block reverse failure on final clmm delta must restore all 16 blocks byte-for-byte"
    );

    // 3. Middle block (index 9 of 16) fails with OOB row
    let mut bad_rev_mid_oob = rev_16.clone();
    bad_rev_mid_oob
        .get_mut(9)
        .unwrap()
        .clmm_deltas
        .get_mut(3)
        .unwrap()
        .row_index = 123_456;
    assert!(matches!(
        apply_reverse_deltas(&mut tip, &bad_rev_mid_oob),
        Err(PoolStateError::InvalidReference(_))
    ));
    assert_eq!(
        tip.to_rkyv_bytes().unwrap().as_slice(),
        tip_bytes.as_slice(),
        "multi-block reverse OOB mid-batch must restore all earlier blocks byte-for-byte"
    );

    // 4. Broken parent hash in block 14 -> ParentHashMismatch, zero mutation
    let mut bad_rev_link = rev_16;
    bad_rev_link.get_mut(14).unwrap().parent_hash = B256Bytes::from(B256::repeat_byte(0xFE));
    assert!(matches!(
        apply_reverse_deltas(&mut tip, &bad_rev_link),
        Err(PoolStateError::ParentHashMismatch { .. })
    ));
    assert_eq!(
        tip.to_rkyv_bytes().unwrap().as_slice(),
        tip_bytes.as_slice(),
        "broken reverse chain linkage must leave snapshot byte-for-byte untouched"
    );
}

fn make_journal_block_pair(blk: u64, salt: u8) -> (BlockHeaderRecord, ReversibleBlockDelta) {
    let h = synthetic_block_hash(blk, salt);
    let p = synthetic_block_hash(blk - 1, salt);
    let hdr = header_rec(blk, h, p, 1_795_000_000 + blk * 2);
    let delta = ReversibleBlockDelta {
        block_number: blk,
        block_hash: h,
        parent_hash: p,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: 1_000 + u128::from(blk),
            prev_reserve1: 2_000,
            next_reserve0: 1_001 + u128::from(blk),
            next_reserve1: 2_000,
        }],
        clmm_deltas: Vec::new(),
    };
    (hdr, delta)
}

#[test]
fn redb_journal_batched_append_atomicity_and_aux_chaining() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("batched_atomic.redb")).unwrap();

    journal
        .append_block_deltas_batch(Chain::Base, &[])
        .expect("empty batch must succeed");
    journal
        .append_block_deltas_batch_with_aux(Chain::Base, &[])
        .expect("empty aux batch must succeed");
    assert_eq!(journal.latest_block(Chain::Base).unwrap(), None);

    seed_mixed_aux_journal(&journal).expect("chained primary + aux batches must commit atomically");
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(209)
    );
    assert_eq!(
        journal
            .latest_block(Chain::ArbitrumOne)
            .unwrap()
            .map(|h| h.block_number),
        Some(49)
    );
    assert_eq!(
        journal
            .aux_delta_bytes(Chain::Base, 160)
            .unwrap()
            .as_deref(),
        Some(b"aux-160".as_slice())
    );
    assert_eq!(
        journal
            .aux_delta_bytes(Chain::Base, 209)
            .unwrap()
            .as_deref(),
        Some(b"aux-209".as_slice())
    );

    // All-or-nothing atomicity on invalid batches (tip remains 209 in every case).
    let mut bad_mid: Vec<_> = (210u64..=219u64)
        .map(|b| make_journal_block_pair(b, 0xB1))
        .collect();
    bad_mid.get_mut(5).unwrap().0.parent_hash = B256Bytes::from(B256::repeat_byte(0xEE));
    bad_mid.get_mut(5).unwrap().1.parent_hash = B256Bytes::from(B256::repeat_byte(0xEE));
    assert!(matches!(
        journal.append_block_deltas_batch(Chain::Base, &bad_mid),
        Err(PoolStateError::ParentHashMismatch {
            block_number: 215,
            ..
        })
    ));

    let mut bad_tuple: Vec<_> = (210u64..=214u64)
        .map(|b| make_journal_block_pair(b, 0xB1))
        .collect();
    bad_tuple.last_mut().unwrap().1.block_hash = B256Bytes::from(B256::repeat_byte(0xDD));
    assert!(matches!(
        journal.append_block_deltas_batch(Chain::Base, &bad_tuple),
        Err(PoolStateError::JournalIntegrity(_))
    ));

    let mut bad_tip: Vec<_> = (210u64..=212u64)
        .map(|b| make_journal_block_pair(b, 0xB1))
        .collect();
    bad_tip.first_mut().unwrap().0.parent_hash = B256Bytes::from(B256::repeat_byte(0xCC));
    bad_tip.first_mut().unwrap().1.parent_hash = B256Bytes::from(B256::repeat_byte(0xCC));
    assert!(matches!(
        journal.append_block_deltas_batch(Chain::Base, &bad_tip),
        Err(PoolStateError::ParentHashMismatch {
            block_number: 210,
            ..
        })
    ));
    assert_eq!(
        journal
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(209)
    );
}

fn seed_mixed_aux_journal(journal: &RedbJournal) -> Result<(), PoolStateError> {
    let base_batch_1: Vec<_> = (10u64..=159u64)
        .map(|b| make_journal_block_pair(b, 0xB1))
        .collect();
    let base_batch_2_aux_owned: Vec<_> = (160u64..=209u64)
        .map(|b| {
            let (hdr, delta) = make_journal_block_pair(b, 0xB1);
            (hdr, delta, format!("aux-{b}").into_bytes())
        })
        .collect();
    let base_batch_2_aux: Vec<_> = base_batch_2_aux_owned
        .iter()
        .map(|(hdr, delta, aux)| (*hdr, delta, aux.as_slice()))
        .collect();
    let arb_batch: Vec<_> = (10u64..=49u64)
        .map(|b| make_journal_block_pair(b, 0xA1))
        .collect();
    journal.append_block_deltas_batch(Chain::Base, &base_batch_1)?;
    journal.append_block_deltas_batch_with_aux(Chain::Base, &base_batch_2_aux)?;
    journal.append_block_deltas_batch(Chain::ArbitrumOne, &arb_batch)?;
    Ok(())
}

#[test]
fn redb_journal_bounded_load_forward_pool_deltas_and_mixed_aux_range() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("bounded_range.redb")).unwrap();
    seed_mixed_aux_journal(&journal).unwrap();

    for (from, to) in [(50u64, 50u64), (60, 50), (u64::MAX, u64::MAX)] {
        assert_eq!(
            journal
                .load_forward_pool_deltas(Chain::Base, from, to)
                .unwrap()
                .len(),
            0
        );
    }

    let mid = journal
        .load_forward_pool_deltas(Chain::Base, 50, 75)
        .expect("bounded interior range must succeed");
    assert_eq!(mid.len(), 25);
    for (idx, (hdr, delta)) in mid.iter().enumerate() {
        let expected_blk = 51 + u64::try_from(idx).unwrap();
        assert_eq!(hdr.block_number, expected_blk);
        assert_eq!(delta.block_number, expected_blk);
        assert_eq!(hdr.block_hash, synthetic_block_hash(expected_blk, 0xB1));
    }

    let full = journal
        .load_forward_pool_deltas(Chain::Base, 9, 209)
        .expect("full range must succeed");
    assert_eq!(full.len(), 200);
    let arb_slice = journal
        .load_forward_pool_deltas(Chain::ArbitrumOne, 19, 30)
        .expect("ArbitrumOne bounded range must succeed");
    assert_eq!(arb_slice.len(), 11);
    assert_eq!(
        arb_slice.first().unwrap().0.block_hash,
        synthetic_block_hash(20, 0xA1)
    );

    assert!(matches!(
        journal.load_forward_pool_deltas(Chain::Base, 200, 215),
        Err(PoolStateError::JournalIntegrity(_))
    ));
    assert!(matches!(
        journal.load_forward_pool_deltas(Chain::Base, 0, 15),
        Err(PoolStateError::JournalIntegrity(_))
    ));

    let mixed_optional = journal
        .plan_rollback_to_block_with_aux(
            Chain::Base,
            155,
            synthetic_block_hash(155, 0xB1),
            AuxDeltaPresencePolicy::Optional,
        )
        .expect("mixed aux range must succeed under Optional policy");
    assert_eq!(mixed_optional.len(), 54);
    for item in &mixed_optional {
        let expected = (item.delta.block_number >= 160)
            .then(|| format!("aux-{}", item.delta.block_number).into_bytes());
        assert_eq!(item.aux_bytes, expected);
    }
    assert!(matches!(
        journal.plan_rollback_to_block_with_aux(
            Chain::Base,
            155,
            synthetic_block_hash(155, 0xB1),
            AuxDeltaPresencePolicy::RequirePresent,
        ),
        Err(PoolStateError::JournalIntegrity(_))
    ));
    let all_aux_present = journal
        .plan_rollback_to_block_with_aux(
            Chain::Base,
            159,
            synthetic_block_hash(159, 0xB1),
            AuxDeltaPresencePolicy::RequirePresent,
        )
        .expect("160..=209 all have aux rows so RequirePresent must succeed");
    assert_eq!(all_aux_present.len(), 50);
}

#[test]
fn rollback_count_checks_required_rows_and_preserves_the_journal() {
    let journal = RedbJournal::open_in_memory().unwrap();
    seed_mixed_aux_journal(&journal).unwrap();
    let tip = journal.latest_block(Chain::Base).unwrap();
    for (chain, height, salt) in [
        (Chain::Base, 159, 0xB1),
        (Chain::Base, 209, 0xB1),
        (Chain::Base, 155, 0xB1),
        (Chain::Base, 159, 0xA1),
        (Chain::Base, 210, 0xB1),
        (Chain::ArbitrumOne, 48, 0xA1),
    ] {
        let hash = synthetic_block_hash(height, salt);
        let expected = journal
            .plan_rollback_to_block_with_aux(
                chain,
                height,
                hash,
                AuxDeltaPresencePolicy::RequirePresent,
            )
            .map(|plan| plan.len())
            .map_err(|error| format!("{error:?}"));
        let actual = journal
            .validate_rollback_to_block_with_aux(chain, height, hash)
            .map_err(|error| format!("{error:?}"));
        assert_eq!(actual, expected, "{chain} at {height}");
    }
    assert_eq!(journal.latest_block(Chain::Base).unwrap(), tip);
    assert_eq!(
        journal
            .aux_delta_bytes(Chain::Base, 209)
            .unwrap()
            .as_deref(),
        Some(b"aux-209".as_slice())
    );
}
