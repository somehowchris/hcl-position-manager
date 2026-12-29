//! Integration tests verifying `TierATouchedOverlay` lazy `CoW` bypass parity, multi-tx same-pool
//! latest-write-wins semantics, reorg/revert overlay isolation, empty/zero-touch blocks,
//! `DestroyedChanged`/EIP-161 read precedence, and `GroupCommit` vs `Immediate` WAL durability
//! bit-exact BLAKE3 parity.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests assert loudly on exact snapshot parity and reorg isolation"
)]

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256, address};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ChainFeedEvent, StorageSlotDiff,
};
use hpm_exex_indexer::{
    DecodedClmmSlot0, ExExIndexerConfig, ExExIndexerEngine, SlotLayoutKind, WalDurabilityPolicy,
    encode_univ2_slot8, encode_univ3_slot0,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, ClmmSoA, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, TickWordCoverage,
    TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2SoA,
};
use hpm_sim::{
    MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy,
};
use tempfile::tempdir;

const TOKEN_A: Address = address!("0x1000000000000000000000000000000000000001");
const TOKEN_B: Address = address!("0x1000000000000000000000000000000000000002");
const UNIV2_POOL: Address = address!("0x2000000000000000000000000000000000000001");
const UNIV3_POOL: Address = address!("0x3000000000000000000000000000000000000001");

fn build_univ2_view_runtime() -> Bytes {
    let mut code = Vec::new();
    // SLOAD(8) -> unpack (uint112 r0, uint112 r1, uint32 ts) -> RETURN(0, 96)
    code.extend_from_slice(&[0x60, 0x08, 0x54]);
    code.push(0x80);
    code.push(0x6d);
    code.extend_from_slice(&[0xFF; 14]);
    code.extend_from_slice(&[0x16, 0x60, 0x00, 0x52]);
    code.push(0x80);
    code.extend_from_slice(&[0x60, 112, 0x1c, 0x6d]);
    code.extend_from_slice(&[0xFF; 14]);
    code.extend_from_slice(&[0x16, 0x60, 0x20, 0x52]);
    code.extend_from_slice(&[0x60, 224, 0x1c, 0x60, 0x40, 0x52]);
    code.extend_from_slice(&[0x60, 0x60, 0x60, 0x00, 0xf3]);
    Bytes::from(code)
}

fn build_univ3_view_runtime() -> Bytes {
    // Selector dispatch: 0x1a686502 (liquidity()) -> SLOAD(4), else slot0() -> SLOAD(0)
    let mut code = Vec::new();
    code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 224, 0x1c, 0x63, 0x1a, 0x68, 0x65, 0x02, 0x14, 0x60,
    ]);
    let liq_pc_idx = code.len();
    code.push(0x00);
    code.push(0x57);

    // slot0(): SLOAD(0)
    code.extend_from_slice(&[0x60, 0x00, 0x54]);
    code.push(0x80);
    code.push(0x73);
    code.extend_from_slice(&[0xFF; 20]);
    code.extend_from_slice(&[0x16, 0x60, 0x00, 0x52]);
    code.push(0x80);
    code.extend_from_slice(&[0x60, 160, 0x1c, 0x62, 0xFF, 0xFF, 0xFF, 0x16]);
    code.extend_from_slice(&[0x60, 0x02, 0x0b, 0x60, 0x20, 0x52]);
    code.push(0x80);
    code.extend_from_slice(&[0x60, 184, 0x1c, 0x61, 0xFF, 0xFF, 0x16, 0x60, 0x40, 0x52]);
    code.push(0x80);
    code.extend_from_slice(&[0x60, 200, 0x1c, 0x61, 0xFF, 0xFF, 0x16, 0x60, 0x60, 0x52]);
    code.push(0x80);
    code.extend_from_slice(&[0x60, 216, 0x1c, 0x61, 0xFF, 0xFF, 0x16, 0x60, 0x80, 0x52]);
    code.push(0x80);
    code.extend_from_slice(&[0x60, 232, 0x1c, 0x60, 0xFF, 0x16, 0x60, 0xa0, 0x52]);
    code.extend_from_slice(&[0x60, 240, 0x1c, 0x60, 0x01, 0x16, 0x60, 0xc0, 0x52]);
    code.extend_from_slice(&[0x60, 0xe0, 0x60, 0x00, 0xf3]);

    let liq_pc = u8::try_from(code.len()).expect("small v3 view bytecode");
    code[liq_pc_idx] = liq_pc;
    // JUMPDEST, SLOAD(4), MSTORE(0), RETURN(0, 32)
    code.extend_from_slice(&[
        0x5b, 0x60, 0x04, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]);
    Bytes::from(code)
}

fn build_two_pool_snapshot(chain: Chain, block_number: u64, block_hash: B256) -> PoolSnapshot {
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(TOKEN_A),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN_B),
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let pair = [TokenId(0), TokenId(1)];
    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags,
            row_index: 0,
        },
    ];
    let csr = PoolGraphCsr::build(2, &[&pair, &pair], locators).expect("valid csr");
    let bitmaps = PoolBitmaps::from_csr(&csr);

    let mut uni_v2 = UniV2SoA::default();
    uni_v2.pool_ids.push(PoolId(0));
    uni_v2.addresses.push(AddressBytes::from(UNIV2_POOL));
    uni_v2.reserve0.push(1_000_000);
    uni_v2.reserve1.push(2_000_000);
    uni_v2.fee_bps.push(30);
    uni_v2.gas_overhead.push(110_000);

    let mut uni_v3 = ClmmSoA::default();
    uni_v3.pool_ids.push(PoolId(1));
    uni_v3.addresses.push(AddressBytes::from(UNIV3_POOL));
    uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(U256::from(1u128 << 96)));
    uni_v3.tick.push(0);
    uni_v3.liquidity.push(5_000_000);
    uni_v3.fee_ppm.push(500);
    uni_v3.tick_spacing.push(10);
    uni_v3.tick_page_range.push(RangeU32 { start: 0, len: 0 });
    uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));

    let header = PoolSnapshotHeader {
        chain_id: chain.chain_id().0,
        block_number,
        block_hash: B256Bytes::from(block_hash),
        parent_hash: B256Bytes::from(B256::ZERO),
        state_root: B256Bytes::from(B256::repeat_byte(0xAA)),
        timestamp: MAINNET_BPO2_TIMESTAMP,
    };
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.uni_v2 = uni_v2;
    snap.uni_v3 = uni_v3;
    snap.validate_invariants().expect("valid baseline snapshot");
    snap
}

const fn mk_frame(
    chain: Chain,
    number: u64,
    parent_hash: B256,
    hash: B256,
    ts: u64,
) -> CanonicalBlockFrame {
    CanonicalBlockFrame {
        header: BlockRef {
            chain,
            number,
            hash,
            parent_hash,
            state_root: B256::repeat_byte(0xAA),
            timestamp: ts,
        },
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: B256::ZERO,
        timestamp_ms: None,
        transactions: Vec::new(),
    }
}

fn slot0_word(sqrt_price_x96: U256, tick: i32) -> U256 {
    encode_univ3_slot0(&DecodedClmmSlot0 {
        sqrt_price_x96,
        tick,
        observation_index: 0,
        observation_cardinality: 0,
        observation_cardinality_next: 0,
        fee_protocol: 0,
        unlocked: true,
    })
}

fn build_witness() -> (OfflineWitnessSnapshot, B256, B256) {
    let mut witness = OfflineWitnessSnapshot::new();
    let v2_code = build_univ2_view_runtime();
    let v3_code = build_univ3_view_runtime();
    let v2_codehash = witness.insert_contract(UNIV2_POOL, v2_code.as_ref(), U256::ZERO, 1);
    let v3_codehash = witness.insert_contract(UNIV3_POOL, v3_code.as_ref(), U256::ZERO, 1);
    witness.insert_storage(
        UNIV2_POOL,
        U256::from(8u64),
        encode_univ2_slot8(1_000_000, 2_000_000, 1_793_901_700),
    );
    witness.insert_storage(
        UNIV3_POOL,
        U256::ZERO,
        slot0_word(U256::from(1u128 << 96), 0),
    );
    witness.insert_storage(UNIV3_POOL, U256::from(4u64), U256::from(5_000_000u128));
    (witness, v2_codehash, v3_codehash)
}

fn make_unrelated_noise_diffs(count: usize, seed: u64) -> Vec<StorageSlotDiff> {
    let mut diffs = Vec::with_capacity(count);
    for i in 0..count {
        let mut raw = [0x99u8; 20];
        let bucket = u32::try_from(i / 5).unwrap_or(0).to_be_bytes();
        raw[16..20].copy_from_slice(&bucket);
        diffs.push(StorageSlotDiff {
            address: Address::from(raw),
            slot: U256::from(u64::try_from(i % 5).unwrap_or(0)),
            prev_value: U256::ZERO,
            next_value: U256::from(seed.saturating_add(u64::try_from(i).unwrap_or(0))),
        });
    }
    diffs
}

fn open_test_engine(
    dir: &std::path::Path,
    chain: Chain,
    baseline: PoolSnapshot,
    witness: OfflineWitnessSnapshot,
    codehashes: (B256, B256),
    durability: WalDurabilityPolicy,
    cross_verify_interval: u64,
) -> ExExIndexerEngine {
    let (v2_codehash, v3_codehash) = codehashes;
    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    let mut cfg = ExExIndexerConfig::new(chain, dir);
    cfg.wal_durability_policy = durability;
    cfg.cross_verify_interval_blocks = cross_verify_interval;
    let mut engine = ExExIndexerEngine::open(cfg, baseline, Some(reader)).expect("open engine");
    engine
        .decoders_mut()
        .pin_binding(UNIV2_POOL, v2_codehash, SlotLayoutKind::UniV2PackedSlot8);
    engine
        .decoders_mut()
        .pin_binding(UNIV3_POOL, v3_codehash, SlotLayoutKind::UniV3Canonical);
    engine
}

#[test]
fn tier_a_multi_tx_same_pool_latest_write_wins_and_matches_tier_b_overlay() {
    let dir_a = tempdir().expect("dir_a");
    let dir_b = tempdir().expect("dir_b");
    let chain = Chain::Base;
    let g_hash = B256::repeat_byte(0x01);
    let baseline = build_two_pool_snapshot(chain, 1_000, g_hash);
    let (witness, v2_hash, v3_hash) = build_witness();

    // Engine A: pure Tier-A lazy overlay (`cross_verify_interval = 0`).
    let mut engine_a = open_test_engine(
        dir_a.path(),
        chain,
        baseline.clone(),
        witness.clone(),
        (v2_hash, v3_hash),
        WalDurabilityPolicy::Immediate,
        0,
    );
    // Engine B: forces Tier-B cross-verification on every block (`cross_verify_interval = 1`),
    // exercising the full `diff.to_cow_state_delta()` + `LayeredOverlayDb` ground-truth path!
    let mut engine_b = open_test_engine(
        dir_b.path(),
        chain,
        baseline,
        witness,
        (v2_hash, v3_hash),
        WalDurabilityPolicy::Immediate,
        1,
    );

    // Block 1_001: 300 unrelated noise diffs + 3 sequential writes to UNIV2_POOL (tx0, tx1, tx2)
    // and 3 sequential writes to UNIV3_POOL (tx0, tx1, tx2) — the 3rd (latest) write MUST win!
    let mut storage_diffs = make_unrelated_noise_diffs(300, 1);
    let v2_tx1 = encode_univ2_slot8(1_111_111, 1_900_000, 1_793_901_702);
    let v2_tx2 = encode_univ2_slot8(1_222_222, 1_800_000, 1_793_901_702);
    let v2_tx3 = encode_univ2_slot8(1_333_333, 1_700_000, 1_793_901_702);
    storage_diffs.push(StorageSlotDiff {
        address: UNIV2_POOL,
        slot: U256::from(8u64),
        prev_value: U256::ZERO,
        next_value: v2_tx1,
    });
    storage_diffs.push(StorageSlotDiff {
        address: UNIV2_POOL,
        slot: U256::from(8u64),
        prev_value: v2_tx1,
        next_value: v2_tx2,
    });
    storage_diffs.push(StorageSlotDiff {
        address: UNIV2_POOL,
        slot: U256::from(8u64),
        prev_value: v2_tx2,
        next_value: v2_tx3,
    });

    let v3_sqrt_final = U256::from((1u128 << 96) + 999_999u128);
    let v3_tick_final = -420i32;
    let v3_liq_final = 9_876_543u128;
    storage_diffs.push(StorageSlotDiff {
        address: UNIV3_POOL,
        slot: U256::ZERO,
        prev_value: U256::ZERO,
        next_value: slot0_word(U256::from((1u128 << 96) + 100), 10),
    });
    storage_diffs.push(StorageSlotDiff {
        address: UNIV3_POOL,
        slot: U256::from(4u64),
        prev_value: U256::from(5_000_000u128),
        next_value: U256::from(6_000_000u128),
    });
    storage_diffs.push(StorageSlotDiff {
        address: UNIV3_POOL,
        slot: U256::ZERO,
        prev_value: U256::ZERO,
        next_value: slot0_word(v3_sqrt_final, v3_tick_final),
    });
    storage_diffs.push(StorageSlotDiff {
        address: UNIV3_POOL,
        slot: U256::from(4u64),
        prev_value: U256::from(6_000_000u128),
        next_value: U256::from(v3_liq_final),
    });

    let b1_hash = B256::repeat_byte(0x11);
    let frame = mk_frame(chain, 1_001, g_hash, b1_hash, MAINNET_BPO2_TIMESTAMP + 2);
    let diff = Arc::new(BundleDiffView {
        first_block: 1_001,
        storage_diffs,
        ..BundleDiffView::default()
    });

    engine_a
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![frame.clone()],
            diff: Arc::clone(&diff),
        })
        .expect("tier-a commit");
    engine_b
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![frame],
            diff,
        })
        .expect("tier-b cross-verify commit");

    assert_eq!(engine_a.working_pools().uni_v2.reserve0[0], 1_333_333);
    assert_eq!(engine_a.working_pools().uni_v2.reserve1[0], 1_700_000);
    assert_eq!(engine_a.working_pools().uni_v3.tick[0], v3_tick_final);
    assert_eq!(engine_a.working_pools().uni_v3.liquidity[0], v3_liq_final);
    assert_eq!(
        engine_a.working_pools().uni_v3.sqrt_price_x96[0].to_u256(),
        v3_sqrt_final
    );

    let bytes_a = engine_a.working_pools().to_rkyv_bytes().expect("rkyv a");
    let bytes_b = engine_b.working_pools().to_rkyv_bytes().expect("rkyv b");
    assert_eq!(blake3::hash(&bytes_a), blake3::hash(&bytes_b));
    assert_eq!(bytes_a.as_slice(), bytes_b.as_slice());
}

#[test]
fn tier_a_reorg_and_empty_blocks_have_zero_stale_overlay_leakage() {
    let dir = tempdir().expect("dir");
    let chain = Chain::Base;
    let g_hash = B256::repeat_byte(0x01);
    let baseline = build_two_pool_snapshot(chain, 1_000, g_hash);
    let (witness, v2_hash, v3_hash) = build_witness();

    let mut engine = open_test_engine(
        dir.path(),
        chain,
        baseline,
        witness,
        (v2_hash, v3_hash),
        WalDurabilityPolicy::Immediate,
        0,
    );

    // Block 1_001: completely empty block (0 storage diffs, 0 account diffs).
    let h1 = B256::repeat_byte(0x11);
    let f1 = mk_frame(chain, 1_001, g_hash, h1, MAINNET_BPO2_TIMESTAMP + 2);
    engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![f1],
            diff: Arc::new(BundleDiffView {
                first_block: 1_001,
                ..BundleDiffView::default()
            }),
        })
        .expect("empty block commit");
    assert_eq!(engine.working_pools().uni_v2.reserve0[0], 1_000_000);
    assert_eq!(engine.working_pools().uni_v3.liquidity[0], 5_000_000);

    // Block 1_002: zero-touch block (200 unrelated contract diffs, 0 tracked pools).
    let h2 = B256::repeat_byte(0x12);
    let f2 = mk_frame(chain, 1_002, h1, h2, MAINNET_BPO2_TIMESTAMP + 4);
    engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![f2],
            diff: Arc::new(BundleDiffView {
                first_block: 1_002,
                storage_diffs: make_unrelated_noise_diffs(200, 10),
                ..BundleDiffView::default()
            }),
        })
        .expect("zero-touch block commit");
    assert_eq!(engine.working_pools().header.block_number, 1_002);
    assert_eq!(engine.working_pools().uni_v2.reserve0[0], 1_000_000);
    let snap_1002_rkyv = engine.working_pools().to_rkyv_bytes().expect("rkyv 1002");

    // Block 1_003 (Fork A): mutates both UniV2 & UniV3.
    let h3a = B256::repeat_byte(0x3a);
    let f3a = mk_frame(chain, 1_003, h2, h3a, MAINNET_BPO2_TIMESTAMP + 6);
    let f3a_ref = f3a.header;
    engine
        .process_event(ChainFeedEvent::CanonicalCommitted {
            chain,
            blocks: vec![f3a],
            diff: Arc::new(BundleDiffView {
                first_block: 1_003,
                storage_diffs: vec![
                    StorageSlotDiff {
                        address: UNIV2_POOL,
                        slot: U256::from(8u64),
                        prev_value: U256::ZERO,
                        next_value: encode_univ2_slot8(7_777_777, 8_888_888, 1_793_901_706),
                    },
                    StorageSlotDiff {
                        address: UNIV3_POOL,
                        slot: U256::from(4u64),
                        prev_value: U256::from(5_000_000u128),
                        next_value: U256::from(99_999_999u128),
                    },
                ],
                ..BundleDiffView::default()
            }),
        })
        .expect("fork A commit");
    assert_eq!(engine.working_pools().uni_v2.reserve0[0], 7_777_777);
    assert_eq!(engine.working_pools().uni_v3.liquidity[0], 99_999_999);

    // Reorg block 1_003: revert Fork A and commit Fork B that ONLY touches UniV2 (NOT UniV3).
    // If any overlay state leaked from Fork A, UniV3 liquidity would falsely remain 99_999_999!
    let h3b = B256::repeat_byte(0x3b);
    let f3b = mk_frame(chain, 1_003, h2, h3b, MAINNET_BPO2_TIMESTAMP + 6);
    let f2_ref = BlockRef {
        chain,
        number: 1_002,
        hash: h2,
        parent_hash: h1,
        state_root: B256::repeat_byte(0xAA),
        timestamp: MAINNET_BPO2_TIMESTAMP + 4,
    };
    engine
        .process_event(ChainFeedEvent::CanonicalReorged {
            chain,
            reverted_blocks: vec![f3a_ref],
            committed_blocks: vec![f3b],
            new_diff: Arc::new(BundleDiffView {
                first_block: 1_003,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL,
                    slot: U256::from(8u64),
                    prev_value: U256::ZERO,
                    next_value: encode_univ2_slot8(2_500_000, 3_500_000, 1_793_901_706),
                }],
                ..BundleDiffView::default()
            }),
        })
        .expect("reorg to fork B");

    assert_eq!(engine.working_pools().uni_v2.reserve0[0], 2_500_000);
    assert_eq!(engine.working_pools().uni_v2.reserve1[0], 3_500_000);
    assert_eq!(
        engine.working_pools().uni_v3.liquidity[0],
        5_000_000,
        "Fork A overlay MUST NOT leak into Fork B"
    );

    // Revert Fork B back to 1_002 -> bit-for-bit identical snapshot!
    engine
        .process_event(ChainFeedEvent::CanonicalReverted {
            chain,
            reverted_blocks: vec![BlockRef {
                chain,
                number: 1_003,
                hash: h3b,
                parent_hash: h2,
                state_root: B256::repeat_byte(0xAA),
                timestamp: MAINNET_BPO2_TIMESTAMP + 6,
            }],
            reverted_to: f2_ref,
        })
        .expect("revert fork B");
    let snap_after_revert = engine.working_pools().to_rkyv_bytes().expect("rkyv revert");
    assert_eq!(
        blake3::hash(&snap_after_revert),
        blake3::hash(&snap_1002_rkyv)
    );
    assert_eq!(snap_after_revert.as_slice(), snap_1002_rkyv.as_slice());
}

#[test]
fn tier_a_destroyed_changed_and_group_commit_vs_immediate_blake3_parity() {
    let dir_imm = tempdir().expect("dir_imm");
    let dir_grp = tempdir().expect("dir_grp");
    let dir_ref = tempdir().expect("dir_ref");
    let chain = Chain::Base;
    let g_hash = B256::repeat_byte(0x01);
    let baseline = build_two_pool_snapshot(chain, 1_000, g_hash);
    let (witness, v2_hash, v3_hash) = build_witness();

    let mut eng_imm = open_test_engine(
        dir_imm.path(),
        chain,
        baseline.clone(),
        witness.clone(),
        (v2_hash, v3_hash),
        WalDurabilityPolicy::Immediate,
        0,
    );
    let mut eng_grp = open_test_engine(
        dir_grp.path(),
        chain,
        baseline.clone(),
        witness.clone(),
        (v2_hash, v3_hash),
        WalDurabilityPolicy::GroupCommit {
            fsync_every_blocks: 4,
        },
        0,
    );
    // Ground-truth Tier-B reference (`cross_verify_interval = 1`) using full `CoWStateDelta`.
    let mut eng_ref = open_test_engine(
        dir_ref.path(),
        chain,
        baseline,
        witness,
        (v2_hash, v3_hash),
        WalDurabilityPolicy::Immediate,
        1,
    );

    let h1 = B256::repeat_byte(0x21);
    let h2 = B256::repeat_byte(0x22);
    let h3 = B256::repeat_byte(0x23);

    // Block 1_001: normal Tier-A update on both pools.
    let e1 = ChainFeedEvent::CanonicalCommitted {
        chain,
        blocks: vec![mk_frame(
            chain,
            1_001,
            g_hash,
            h1,
            MAINNET_BPO2_TIMESTAMP + 2,
        )],
        diff: Arc::new(BundleDiffView {
            first_block: 1_001,
            storage_diffs: vec![
                StorageSlotDiff {
                    address: UNIV2_POOL,
                    slot: U256::from(8u64),
                    prev_value: U256::ZERO,
                    next_value: encode_univ2_slot8(1_500_000, 2_500_000, 1_793_901_702),
                },
                StorageSlotDiff {
                    address: UNIV3_POOL,
                    slot: U256::from(4u64),
                    prev_value: U256::from(5_000_000u128),
                    next_value: U256::from(7_500_000u128),
                },
            ],
            ..BundleDiffView::default()
        }),
    };

    // Block 1_002: zero-touch noise block.
    let e2 = ChainFeedEvent::CanonicalCommitted {
        chain,
        blocks: vec![mk_frame(chain, 1_002, h1, h2, MAINNET_BPO2_TIMESTAMP + 4)],
        diff: Arc::new(BundleDiffView {
            first_block: 1_002,
            storage_diffs: make_unrelated_noise_diffs(120, 42),
            ..BundleDiffView::default()
        }),
    };

    // Block 1_003: `DestroyedChanged` on UNIV3_POOL — wipes slot 4 (liquidity MUST become 0, NOT
    // stale witness 5_000_000!) while overwriting slot 0 with a new sqrtPrice/tick!
    let new_sqrt = U256::from((1u128 << 96) + 777u128);
    let e3 = ChainFeedEvent::CanonicalCommitted {
        chain,
        blocks: vec![mk_frame(chain, 1_003, h2, h3, MAINNET_BPO2_TIMESTAMP + 6)],
        diff: Arc::new(BundleDiffView {
            first_block: 1_003,
            account_diffs: vec![AccountDiff {
                address: UNIV3_POOL,
                status: AccountTransitionKind::DestroyedChanged,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_nonce: 1,
                next_nonce: 1,
                prev_codehash: v3_hash,
                next_codehash: v3_hash,
            }],
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV3_POOL,
                slot: U256::ZERO,
                prev_value: U256::ZERO,
                next_value: slot0_word(new_sqrt, 120),
            }],
            ..BundleDiffView::default()
        }),
    };

    for event in [e1, e2, e3] {
        eng_imm.process_event(event.clone()).expect("imm");
        eng_grp.process_event(event.clone()).expect("grp");
        eng_ref.process_event(event).expect("ref");

        let b_imm = eng_imm.working_pools().to_rkyv_bytes().expect("rkyv imm");
        let b_grp = eng_grp.working_pools().to_rkyv_bytes().expect("rkyv grp");
        let b_ref = eng_ref.working_pools().to_rkyv_bytes().expect("rkyv ref");
        assert_eq!(blake3::hash(&b_imm), blake3::hash(&b_ref));
        assert_eq!(blake3::hash(&b_grp), blake3::hash(&b_ref));
        assert_eq!(b_imm.as_slice(), b_ref.as_slice());
        assert_eq!(b_grp.as_slice(), b_ref.as_slice());
    }

    // Explicitly prove `DestroyedChanged` wiped slot 4 to 0 while keeping post-wipe slot 0 write.
    assert_eq!(eng_imm.working_pools().uni_v3.liquidity[0], 0);
    assert_eq!(eng_imm.working_pools().uni_v3.tick[0], 120);
    assert_eq!(
        eng_imm.working_pools().uni_v3.sqrt_price_x96[0].to_u256(),
        new_sqrt
    );
}
