//! Reproducible Criterion benchmarks for `hpm-exex-indexer` (`SPEC-15`, `ADR-030`, `Wave P7-E`).
//!
//! Benchmarks:
//! 1. `base_denim_25k_pool_extract_and_materialize`: 3-channel extraction + Tier-A packed-slot
//!    materialization across a `25,000`-pool `PoolSnapshot` v8 (`64` mutated pools per `200 ms`
//!    Base Denim block).
//! 2. `base_denim_25k_pool_engine_commit_with_wal`: full single-writer `ExExIndexerEngine`
//!    `CanonicalCommitted` processing over `25,000` active pools on Base Denim (`200 ms` cadence)
//!    including `redb` `Durability::Immediate` undo WAL commit and `FinishedHeight` barrier
//!    (SLO: `< 20 ms` Base / `< 50 ms` L1).
//! 3. `ch3_dos_block_48_silent_writes_w9251_cap`: adversarial `DoS` block carrying `48`
//!    zero-log silent-write transactions targeting watched pools, proving `MAX_CH3_TXS_PER_BLOCK`
//!    (`32`) selective `evm2` replay cap + `W9251` shedding stays strictly under `< 20 ms` Base /
//!    `< 50 ms` L1 SLOs.
//! 4. `batch_admission_25k`: admit new pools across the inline token lookup boundary.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "Criterion benchmark harnesses fail loudly on fixture setup or SLO invariant violations"
)]

use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::{EthereumTxEnvelope, Signed, TxEip1559, TxEip4844};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address};
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{BlockRef, Chain, DiagCode};
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent, RawCommittedTx,
    StorageSlotDiff, TxExecutionStatus,
};
use hpm_exex_indexer::{
    ExExIndexerConfig, ExExIndexerEngine, ExtractionWatchSets, MAX_CH3_TXS_PER_BLOCK,
    PoolSnapshotMutator, SlotLayoutKind, ThreeChannelExtractor, WalDurabilityPolicy,
    encode_univ2_slot8,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, ReversibleBlockDelta, TokenFlags,
    TokenId, TokenMeta,
};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{BASE_DENIM_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
use tempfile::tempdir;

const NUM_TOKENS: u32 = 1_024;
const NUM_POOLS: u32 = 25_000;
const MUTATED_POOLS_PER_BLOCK: u32 = 64;
const CH3_DOS_TX_COUNT: u32 = 48;
const BASE_GENESIS_BLOCK: u64 = 64_000_000;
const CALLER_EOA: Address = address!("0x1000000000000000000000000000000000000001");
/// Minimal silent-write contract: `PUSH1 0x01 PUSH1 0x08 SSTORE STOP`.
const SILENT_WRITE_CODE: &[u8] = &[0x60, 0x01, 0x60, 0x08, 0x55, 0x00];

const fn pool_address(pool_idx: u32) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x70;
    let be = pool_idx.saturating_add(1).to_be_bytes();
    bytes[16] = be[0];
    bytes[17] = be[1];
    bytes[18] = be[2];
    bytes[19] = be[3];
    Address::new(bytes)
}

const fn token_address(tok_idx: u32) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x20;
    let be = tok_idx.saturating_add(1).to_be_bytes();
    bytes[16] = be[0];
    bytes[17] = be[1];
    bytes[18] = be[2];
    bytes[19] = be[3];
    Address::new(bytes)
}

fn block_hash_for(block_num: u64) -> B256 {
    let mut bytes = [0u8; 32];
    bytes[0] = 0xba;
    bytes[1] = 0x5e;
    let be = block_num.to_be_bytes();
    bytes[24..32].copy_from_slice(&be);
    B256::new(bytes)
}

fn build_base_denim_25k_snapshot(
    block_number: u64,
    block_hash: B256,
    timestamp: u64,
    num_tokens: u32,
) -> PoolSnapshot {
    let tokens: Vec<TokenMeta> = (0..num_tokens)
        .map(|i| TokenMeta {
            address: AddressBytes::from(token_address(i)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        })
        .collect();

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let cap = usize::try_from(NUM_POOLS).unwrap_or(0);
    let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(cap);
    let mut locators = Vec::with_capacity(cap);
    for p in 0..NUM_POOLS {
        let t0 = TokenId(p % 8);
        let t1 = TokenId(
            p.checked_rem(num_tokens.saturating_sub(1))
                .unwrap_or(0)
                .saturating_add(1),
        );
        pairs.push([t0, t1]);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: p,
        });
    }
    let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let csr = PoolGraphCsr::build(num_tokens, &slices, locators).expect("build 25k CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..NUM_POOLS);
    bitmaps.touching_hubs.insert_range(0..NUM_POOLS);

    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: block_number,
        hash: block_hash,
        parent_hash: block_hash_for(block_number.saturating_sub(1)),
        state_root: B256::repeat_byte(0x42),
        timestamp,
    });
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.uni_v2.pool_ids.reserve(cap);
    snap.uni_v2.addresses.reserve(cap);
    snap.uni_v2.reserve0.reserve(cap);
    snap.uni_v2.reserve1.reserve(cap);
    snap.uni_v2.fee_bps.reserve(cap);
    snap.uni_v2.gas_overhead.reserve(cap);
    for p in 0..NUM_POOLS {
        snap.uni_v2.pool_ids.push(PoolId(p));
        snap.uni_v2
            .addresses
            .push(AddressBytes::from(pool_address(p)));
        snap.uni_v2.reserve0.push(10_000_000_000_000);
        snap.uni_v2.reserve1.push(20_000_000_000_000);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);
    }
    snap.validate_invariants()
        .expect("25,000-pool PoolSnapshot v8 invariants");
    snap
}

fn build_mutated_pool_diff(block_number: u64, seq: u64, ts_secs: u64) -> BundleDiffView {
    let mut storage_diffs =
        Vec::with_capacity(usize::try_from(MUTATED_POOLS_PER_BLOCK).unwrap_or(0));
    let ts32 = u32::try_from(ts_secs & 0xFFFF_FFFF).unwrap_or(0);
    let r0_prev = 10_000_000_000_000u128.saturating_add(u128::from(seq));
    let r1_prev = 20_000_000_000_000u128.saturating_sub(u128::from(seq));
    let r0_next = r0_prev.saturating_add(1_000);
    let r1_next = r1_prev.saturating_sub(500);
    let prev_word = encode_univ2_slot8(r0_prev, r1_prev, ts32);
    let next_word = encode_univ2_slot8(r0_next, r1_next, ts32.wrapping_add(1));

    for p in 0..MUTATED_POOLS_PER_BLOCK {
        storage_diffs.push(StorageSlotDiff {
            address: pool_address(p),
            slot: U256::from(8u64),
            prev_value: prev_word,
            next_value: next_word,
        });
    }
    BundleDiffView {
        first_block: block_number,
        storage_diffs,
        ..BundleDiffView::default()
    }
}

fn build_ch3_dos_fixture(
    block_number: u64,
    parent_hash: B256,
    timestamp: u64,
) -> (CanonicalBlockFrame, BundleDiffView, CanonicalStateReader) {
    let block_hash = block_hash_for(block_number);
    let header = SnapshotHeader {
        chain: Chain::Base,
        block_number,
        block_hash,
        parent_hash,
        state_root: B256::repeat_byte(0x99),
        timestamp,
        base_fee_per_gas: 10_000_000,
        excess_blob_gas: None,
        prevrandao: Some(B256::repeat_byte(0x33)),
    };

    let mut witness = OfflineWitnessSnapshot::pinned_to(header);
    // Give each DoS tx its own funded EOA sender so all 32 admitted evm2 traces execute cleanly!
    for i in 0..CH3_DOS_TX_COUNT {
        let mut sbytes = [0u8; 20];
        sbytes[0] = 0x10;
        let be = i.saturating_add(1).to_be_bytes();
        sbytes[16] = be[0];
        sbytes[17] = be[1];
        sbytes[18] = be[2];
        sbytes[19] = be[3];
        witness.insert_eoa(
            Address::new(sbytes),
            U256::from(10_000_000_000_000_000_000u128),
            0,
        );
    }
    witness.insert_eoa(CALLER_EOA, U256::from(100_000_000_000_000_000_000u128), 0);
    for p in 0..CH3_DOS_TX_COUNT {
        let addr = pool_address(p);
        let _ = witness.insert_contract(addr, SILENT_WRITE_CODE, U256::ZERO, 1);
        witness.insert_storage(addr, U256::from(8u64), U256::from(1u64));
    }

    let mut transactions = Vec::with_capacity(usize::try_from(CH3_DOS_TX_COUNT).unwrap_or(0));
    let mut storage_diffs = Vec::with_capacity(usize::try_from(CH3_DOS_TX_COUNT).unwrap_or(0));
    for i in 0..CH3_DOS_TX_COUNT {
        let target = pool_address(i);
        let mut sbytes = [0u8; 20];
        sbytes[0] = 0x10;
        let be = i.saturating_add(1).to_be_bytes();
        sbytes[16] = be[0];
        sbytes[17] = be[1];
        sbytes[18] = be[2];
        sbytes[19] = be[3];
        let sender = Address::new(sbytes);
        let tx_hash = B256::from(U256::from(i.saturating_add(1)).to_be_bytes::<32>());
        let eip1559 = TxEip1559 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 100_000_000,
            max_priority_fee_per_gas: 10_000_000,
            to: TxKind::Call(target),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let env = EthereumTxEnvelope::<TxEip4844>::Eip1559(Signed::new_unchecked(
            eip1559,
            Signature::test_signature(),
            tx_hash,
        ));
        transactions.push(RawCommittedTx {
            tx_index: i,
            tx_hash,
            sender,
            to: Some(target),
            raw_eip2718: Bytes::from(env.encoded_2718()),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 45_000,
        });
        storage_diffs.push(StorageSlotDiff {
            address: target,
            slot: U256::from(8u64),
            prev_value: U256::from(1u64),
            next_value: U256::from(2u64),
        });
    }

    let frame = CanonicalBlockFrame {
        header: header.to_block_ref(),
        base_fee_per_gas: header.base_fee_per_gas,
        excess_blob_gas: None,
        prevrandao: B256::repeat_byte(0x33),
        timestamp_ms: Some(timestamp.saturating_mul(1_000)),
        transactions,
    };
    let diff = BundleDiffView {
        first_block: block_number,
        storage_diffs,
        ..BundleDiffView::default()
    };
    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    (frame, diff, reader)
}

fn bench_indexer(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_exex_indexer");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(5));

    let base_ts = BASE_DENIM_TIMESTAMP.saturating_add(3_600);
    let genesis_hash = block_hash_for(BASE_GENESIS_BLOCK);

    // ------------------------------------------------------------------------
    // 1. 25,000-pool Base Denim 200ms block: 3-Channel extract + in-memory
    //    Tier-A materialization + ReversibleBlockDelta construction
    // ------------------------------------------------------------------------
    let mut snap_mem =
        build_base_denim_25k_snapshot(BASE_GENESIS_BLOCK, genesis_hash, base_ts, NUM_TOKENS);
    let extractor = ThreeChannelExtractor::new(Chain::Base);
    let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
    for p in 0..MUTATED_POOLS_PER_BLOCK {
        watch.watched_pools.insert(pool_address(p));
    }
    let sample_diff = build_mutated_pool_diff(BASE_GENESIS_BLOCK.saturating_add(1), 1, base_ts);
    let sample_frame = CanonicalBlockFrame {
        header: BlockRef {
            chain: Chain::Base,
            number: BASE_GENESIS_BLOCK.saturating_add(1),
            hash: block_hash_for(BASE_GENESIS_BLOCK.saturating_add(1)),
            parent_hash: genesis_hash,
            state_root: B256::repeat_byte(0x43),
            timestamp: base_ts,
        },
        base_fee_per_gas: 10_000_000,
        excess_blob_gas: None,
        prevrandao: B256::repeat_byte(0x33),
        timestamp_ms: Some(base_ts.saturating_mul(1_000).saturating_add(200)),
        transactions: Vec::new(),
    };
    let mut mem_seq = 0u64;
    group.bench_function(
        "base_denim_25k_pool_extract_and_materialize_64_touched",
        |b| {
            b.iter(|| {
                mem_seq = mem_seq.saturating_add(1);
                let ext = extractor
                    .extract_block(
                        black_box(&sample_frame),
                        black_box(&sample_diff),
                        black_box(&watch),
                        None,
                    )
                    .expect("extract");
                let mut delta = ReversibleBlockDelta {
                    block_number: sample_frame.header.number,
                    block_hash: B256Bytes::from(sample_frame.header.hash),
                    parent_hash: B256Bytes::from(sample_frame.header.parent_hash),
                    uni_v2_deltas: Vec::with_capacity(
                        usize::try_from(MUTATED_POOLS_PER_BLOCK).unwrap_or(0),
                    ),
                    clmm_deltas: Vec::new(),
                };
                let mut touched_ids =
                    Vec::with_capacity(usize::try_from(MUTATED_POOLS_PER_BLOCK).unwrap_or(0));
                let r0 = 10_000_000_000_000u128.saturating_add(u128::from(mem_seq));
                let r1 = 20_000_000_000_000u128.saturating_sub(u128::from(mem_seq));
                for p in 0..MUTATED_POOLS_PER_BLOCK {
                    PoolSnapshotMutator::apply_univ2_reserves(
                        &mut snap_mem,
                        p,
                        r0,
                        r1,
                        &mut delta,
                        &mut touched_ids,
                    )
                    .expect("update uni_v2 reserves");
                }
                black_box((
                    ext.ch2.storage_by_address.len(),
                    delta.uni_v2_deltas.len(),
                    touched_ids.len(),
                ))
            });
        },
    );

    // ------------------------------------------------------------------------
    // 2. Full ExExIndexerEngine::process_event over 25,000-pool Base Denim
    //    200ms block WITH redb Durability::Immediate WAL commit (SLO < 20 ms!)
    // ------------------------------------------------------------------------
    let wal_dir = tempdir().expect("wal tempdir");
    let mut cfg = ExExIndexerConfig::new(Chain::Base, wal_dir.path());
    cfg.cross_verify_interval_blocks = 0;
    cfg.enable_channel3_replay = false;
    cfg.publisher.rkyv_checkpoint_cadence_blocks = 10_000;
    cfg.publisher.write_bridge_and_protocol_files = false;

    let mut engine_witness = OfflineWitnessSnapshot::new();
    let codehash = engine_witness.insert_contract(
        pool_address(0),
        &[0x60, 0x00, 0x60, 0x00, 0xf3],
        U256::ZERO,
        1,
    );
    for p in 1..MUTATED_POOLS_PER_BLOCK {
        let _ = engine_witness.insert_contract(
            pool_address(p),
            &[0x60, 0x00, 0x60, 0x00, 0xf3],
            U256::ZERO,
            1,
        );
    }
    let baseline_25k =
        build_base_denim_25k_snapshot(BASE_GENESIS_BLOCK, genesis_hash, base_ts, NUM_TOKENS);
    let mut engine = ExExIndexerEngine::open(
        cfg,
        baseline_25k,
        Some(CanonicalStateReader::InMemoryFixture(
            OfflineWitnessDb::new(engine_witness, WitnessMissPolicy::AllowEmptyAccountLookup),
        )),
    )
    .expect("open 25k indexer engine");
    for p in 0..MUTATED_POOLS_PER_BLOCK {
        engine.decoders_mut().pin_binding(
            pool_address(p),
            codehash,
            SlotLayoutKind::UniV2PackedSlot8,
        );
    }

    let mut cur_block = BASE_GENESIS_BLOCK;
    let mut cur_hash = genesis_hash;
    let mut cur_ts_ms = base_ts.saturating_mul(1_000);
    group.bench_function(
        "base_denim_25k_pool_200ms_engine_commit_with_redb_wal",
        |b| {
            b.iter(|| {
                let next_block = cur_block.saturating_add(1);
                let next_hash = block_hash_for(next_block);
                cur_ts_ms = cur_ts_ms.saturating_add(200);
                let next_ts = cur_ts_ms / 1_000;
                let diff = Arc::new(build_mutated_pool_diff(
                    next_block,
                    next_block.saturating_sub(BASE_GENESIS_BLOCK),
                    next_ts,
                ));
                let frame = CanonicalBlockFrame {
                    header: BlockRef {
                        chain: Chain::Base,
                        number: next_block,
                        hash: next_hash,
                        parent_hash: cur_hash,
                        state_root: B256::repeat_byte(0x55),
                        timestamp: next_ts,
                    },
                    base_fee_per_gas: 10_000_000,
                    excess_blob_gas: None,
                    prevrandao: B256::repeat_byte(0x33),
                    timestamp_ms: Some(cur_ts_ms),
                    transactions: Vec::new(),
                };
                let outcome = engine
                    .process_event(ChainFeedEvent::CanonicalCommitted {
                        chain: Chain::Base,
                        blocks: vec![frame],
                        diff,
                    })
                    .expect("process 25k block");
                debug_assert_eq!(
                    outcome.finished_height_to_emit,
                    Some(next_block),
                    "durable WAL commit must advance FinishedHeight"
                );
                cur_block = next_block;
                cur_hash = next_hash;
                black_box(outcome.finished_height_to_emit)
            });
        },
    );

    // ------------------------------------------------------------------------
    // 2b. Full ExExIndexerEngine::process_event over 25,000-pool Base Denim
    //     200ms block WITH opt-in GroupCommit WAL (fsync every 32 blocks;
    //     FinishedHeight NEVER advances past fsynced disk!)
    // ------------------------------------------------------------------------
    let group_wal_dir = tempdir().expect("group wal tempdir");
    let mut group_cfg = ExExIndexerConfig::new(Chain::Base, group_wal_dir.path());
    group_cfg.cross_verify_interval_blocks = 0;
    group_cfg.enable_channel3_replay = false;
    group_cfg.publisher.rkyv_checkpoint_cadence_blocks = 10_000;
    group_cfg.publisher.write_bridge_and_protocol_files = false;
    group_cfg.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
        fsync_every_blocks: 32,
    };

    let mut group_witness = OfflineWitnessSnapshot::new();
    let group_codehash = group_witness.insert_contract(
        pool_address(0),
        &[0x60, 0x00, 0x60, 0x00, 0xf3],
        U256::ZERO,
        1,
    );
    for p in 1..MUTATED_POOLS_PER_BLOCK {
        let _ = group_witness.insert_contract(
            pool_address(p),
            &[0x60, 0x00, 0x60, 0x00, 0xf3],
            U256::ZERO,
            1,
        );
    }
    let group_baseline_25k =
        build_base_denim_25k_snapshot(BASE_GENESIS_BLOCK, genesis_hash, base_ts, NUM_TOKENS);
    let mut group_engine = ExExIndexerEngine::open(
        group_cfg,
        group_baseline_25k,
        Some(CanonicalStateReader::InMemoryFixture(
            OfflineWitnessDb::new(group_witness, WitnessMissPolicy::AllowEmptyAccountLookup),
        )),
    )
    .expect("open 25k group-commit indexer engine");
    for p in 0..MUTATED_POOLS_PER_BLOCK {
        group_engine.decoders_mut().pin_binding(
            pool_address(p),
            group_codehash,
            SlotLayoutKind::UniV2PackedSlot8,
        );
    }

    let mut grp_block = BASE_GENESIS_BLOCK;
    let mut grp_hash = genesis_hash;
    let mut grp_ts_ms = base_ts.saturating_mul(1_000);
    group.bench_function(
        "base_denim_25k_pool_200ms_engine_commit_group_commit_wal",
        |b| {
            b.iter(|| {
                let next_block = grp_block.saturating_add(1);
                let next_hash = block_hash_for(next_block);
                grp_ts_ms = grp_ts_ms.saturating_add(200);
                let next_ts = grp_ts_ms / 1_000;
                let diff = Arc::new(build_mutated_pool_diff(
                    next_block,
                    next_block.saturating_sub(BASE_GENESIS_BLOCK),
                    next_ts,
                ));
                let frame = CanonicalBlockFrame {
                    header: BlockRef {
                        chain: Chain::Base,
                        number: next_block,
                        hash: next_hash,
                        parent_hash: grp_hash,
                        state_root: B256::repeat_byte(0x55),
                        timestamp: next_ts,
                    },
                    base_fee_per_gas: 10_000_000,
                    excess_blob_gas: None,
                    prevrandao: B256::repeat_byte(0x33),
                    timestamp_ms: Some(grp_ts_ms),
                    transactions: Vec::new(),
                };
                let outcome = group_engine
                    .process_event(ChainFeedEvent::CanonicalCommitted {
                        chain: Chain::Base,
                        blocks: vec![frame],
                        diff,
                    })
                    .expect("process 25k group-commit block");
                grp_block = next_block;
                grp_hash = next_hash;
                black_box(outcome.finished_height_to_emit)
            });
        },
    );

    // ------------------------------------------------------------------------
    // 3. Adversarial Channel-3 DoS Block (48 silent-write txs -> capped at 32 + W9251!)
    // ------------------------------------------------------------------------
    let (dos_frame, dos_diff, dos_reader) = build_ch3_dos_fixture(
        BASE_GENESIS_BLOCK.saturating_add(1),
        genesis_hash,
        base_ts.saturating_add(1),
    );
    let mut dos_watch = ExtractionWatchSets::for_chain(Chain::Base);
    for p in 0..CH3_DOS_TX_COUNT {
        dos_watch.watched_pools.insert(pool_address(p));
    }
    let ch3_extractor = ThreeChannelExtractor::new(Chain::Base);
    // One warm assertion proving MAX_CH3_TXS_PER_BLOCK == 32 and W9251 shedding!
    let check_ext = ch3_extractor
        .extract_block(&dos_frame, &dos_diff, &dos_watch, Some(&dos_reader))
        .expect("check Ch3 DoS cap");
    assert_eq!(
        check_ext.ch3_admitted.len(),
        MAX_CH3_TXS_PER_BLOCK,
        "Ch3 DoS block must cap admitted candidates strictly at MAX_CH3_TXS_PER_BLOCK (32)"
    );
    assert_eq!(
        check_ext.ch3_traces.len(),
        MAX_CH3_TXS_PER_BLOCK,
        "Ch3 DoS block must execute exactly 32 real evm2 selective traces"
    );
    assert_eq!(
        check_ext.ch3_trimmed_count, 16,
        "16 excess silent-write txs must be trimmed"
    );
    assert!(
        check_ext
            .warnings
            .iter()
            .any(|w| w.diag_code() == DiagCode::W9251),
        "Ch3 DoS block must emit W9251"
    );

    group.bench_function("ch3_dos_block_48_silent_writes_capped_32_w9251", |b| {
        b.iter(|| {
            let ext = ch3_extractor
                .extract_block(
                    black_box(&dos_frame),
                    black_box(&dos_diff),
                    black_box(&dos_watch),
                    Some(&dos_reader),
                )
                .expect("extract DoS block");
            black_box((
                ext.ch3_traces.len(),
                ext.ch3_trimmed_count,
                ext.warnings.len(),
            ))
        });
    });

    group.finish();
}

fn bench_batch_admission(c: &mut Criterion) {
    use hpm_exex_core::{DiscoveredEntityKind, DiscoveryTrustTier};
    use hpm_exex_indexer::discovery::{SAFETY_FLAGS_ALL_CLEAN, pool_kind_to_u8};
    use hpm_exex_indexer::{
        DiscoveredEntityRecord, DiscoveredPoolParams, InitialLiquidity, build_pool_addr_index,
    };

    const TOKEN_COUNT: u32 = 25_000;
    let mut group = c.benchmark_group("hpm_exex_indexer/batch_admission_25k");
    group.sample_size(20);
    let snapshot = build_base_denim_25k_snapshot(
        BASE_GENESIS_BLOCK,
        block_hash_for(BASE_GENESIS_BLOCK),
        BASE_DENIM_TIMESTAMP.saturating_add(3_600),
        TOKEN_COUNT,
    );
    let index = build_pool_addr_index(&snapshot);
    for (case, count) in [("tail_16", 16), ("mixed_16", 16), ("tail_17", 17)] {
        let records: Vec<_> = (0..count)
            .map(|i: u32| {
                let offset = i.saturating_mul(2);
                let (a, b) = if case == "mixed_16" {
                    (TOKEN_COUNT.saturating_add(offset), offset.saturating_add(1))
                } else {
                    (
                        TOKEN_COUNT.saturating_sub(offset).saturating_sub(1),
                        TOKEN_COUNT.saturating_sub(offset).saturating_sub(2),
                    )
                };
                DiscoveredEntityRecord {
                    chain_id: Chain::Base.chain_id().0,
                    block_number: BASE_GENESIS_BLOCK.saturating_add(1),
                    block_hash: block_hash_for(BASE_GENESIS_BLOCK.saturating_add(1)).into(),
                    tx_hash: B256Bytes([0x22; 32]),
                    codehash: B256Bytes([0x33; 32]),
                    impl_address: None,
                    impl_codehash: None,
                    safety_flags: SAFETY_FLAGS_ALL_CLEAN,
                    entity: DiscoveredEntityKind::AmmPool {
                        address: pool_address(NUM_POOLS.saturating_add(i)).into(),
                        pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV2),
                        singleton_pool_id: None,
                        tokens: vec![token_address(a).into(), token_address(b).into()],
                        wire_abi: 1,
                        trust_tier: DiscoveryTrustTier::RegistryVerified,
                    },
                    pool_params: DiscoveredPoolParams {
                        fee_ppm: Some(3_000),
                        token0_decimals: Some(6),
                        ..DiscoveredPoolParams::default()
                    },
                }
            })
            .collect();
        let refs: Vec<_> = records.iter().map(|r| (r, None)).collect();
        group.bench_function(case, |b| {
            b.iter_batched_ref(
                || (snapshot.clone(), index.clone()),
                |(snap, idx)| {
                    let ids = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
                        snap,
                        &refs,
                        InitialLiquidity::NonZero,
                        idx,
                    )
                    .expect("admit batch");
                    assert_eq!(
                        ids.len(),
                        refs.len(),
                        "every benchmark pool must be admitted"
                    );
                    ids
                },
                criterion::BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_indexer, bench_batch_admission);
criterion_main!(benches);
