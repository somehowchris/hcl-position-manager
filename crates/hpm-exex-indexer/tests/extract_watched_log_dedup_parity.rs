//! Regression & BLAKE3 parity tests for watched-only log tx deduplication with O(1) monotonic fast
//! path and lazy unwatched proxy-slot log check in `ThreeChannelExtractor::extract_block_with_overlay`.

#![expect(
    clippy::too_many_lines,
    reason = "integration test harness constructing deterministic Channel-1/2/3 extraction blocks"
)]

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, CommittedReceiptLog, RawCommittedTx, StorageSlotDiff,
    TxExecutionStatus,
};
use hpm_exex_indexer::{
    BlockExtractionResult, Channel3TriggerReason, ExtractionWatchSets, ProxySlotMutationKind,
    ThreeChannelExtractor,
};
use hpm_registry::EIP1967_IMPLEMENTATION_SLOT;
use smallvec::SmallVec;

fn synth_addr(tag: u8, id: u32) -> Address {
    let mut raw = [0u8; 20];
    raw[0] = tag;
    raw[16..20].copy_from_slice(&id.to_be_bytes());
    Address::from(raw)
}

fn synth_b256(tag: u8, id: u64) -> B256 {
    let mut raw = [0u8; 32];
    raw[0] = tag;
    raw[24..32].copy_from_slice(&id.to_be_bytes());
    B256::from(raw)
}

fn digest_extraction_result(res: &BlockExtractionResult) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ch1:");
    hasher.update(
        &u64::try_from(res.ch1_signals.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    for sig in &res.ch1_signals {
        hasher.update(
            &u64::try_from(sig.receipt_log_idx)
                .unwrap_or(0)
                .to_le_bytes(),
        );
        hasher.update(&sig.block_number.to_le_bytes());
        hasher.update(&sig.tx_index.to_le_bytes());
        hasher.update(sig.tx_hash.as_slice());
        hasher.update(&sig.log_index.to_le_bytes());
        hasher.update(sig.address.as_slice());
        hasher.update(sig.topic0.as_slice());
    }
    hasher.update(b"silent:");
    hasher.update(
        &u64::try_from(res.ch2.silent_watched_mutations.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    for addr in &res.ch2.silent_watched_mutations {
        hasher.update(addr.as_slice());
    }
    hasher.update(b"proxy:");
    hasher.update(
        &u64::try_from(res.ch2.proxy_slot_mutations.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    for m in &res.ch2.proxy_slot_mutations {
        hasher.update(m.address.as_slice());
        hasher.update(&[m.kind.as_u8(), u8::from(m.silent_without_logs)]);
        hasher.update(&m.slot.to_be_bytes::<32>());
        hasher.update(m.old_target.as_slice());
        hasher.update(m.new_target.as_slice());
    }
    hasher.update(b"ch3:");
    hasher.update(
        &u64::try_from(res.ch3_admitted.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    hasher.update(
        &u64::try_from(res.ch3_trimmed_count)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    for c in &res.ch3_admitted {
        hasher.update(&c.tx_index.to_le_bytes());
        hasher.update(c.tx_hash.as_slice());
        let reason_tag: u8 = match c.reason {
            Channel3TriggerReason::SilentWatchedStorageMutation => 0,
            Channel3TriggerReason::CustodyOrBridgeDeepWrapper => 1,
            Channel3TriggerReason::IntraBlockWatchlistContention => 2,
            Channel3TriggerReason::TransientFlashAccounting => 3,
            Channel3TriggerReason::UnknownDeepFactoryCreate => 4,
        };
        hasher.update(&[reason_tag]);
        if let Some(t) = c.target {
            hasher.update(t.as_slice());
        }
    }
    hasher.update(b"risk:");
    hasher.update(
        &u64::try_from(res.risk_signals.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    for r in &res.risk_signals {
        hasher.update(&r.block_number.to_le_bytes());
        hasher.update(&r.tx_index.to_le_bytes());
        hasher.update(r.tx_hash.0.as_slice());
    }
    hasher.finalize()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TxOrder {
    Monotonic,
    Scrambled,
}

fn build_synthetic_block(
    chain: Chain,
    block_number: u64,
    num_txs: u32,
    logs_per_tx: u32,
    tx_order: TxOrder,
) -> (CanonicalBlockFrame, BundleDiffView, ExtractionWatchSets) {
    let mut watch = ExtractionWatchSets::for_chain(chain);
    let watched_contended = synth_addr(0xAA, 1);
    let watched_silent = synth_addr(0xAA, 2);
    let watched_mono_hot = synth_addr(0xAA, 3);
    watch.watch_pool(watched_contended);
    watch.watch_pool(watched_silent);
    watch.watch_pool(watched_mono_hot);
    watch.rebuild_addr_flags();

    let hot_unwatched = [
        synth_addr(0x10, 1),
        synth_addr(0x10, 2),
        synth_addr(0x10, 3),
        synth_addr(0x10, 4),
    ];

    let mut txs = Vec::with_capacity(usize::try_from(num_txs).unwrap_or(0));
    for tx_idx in 0..num_txs {
        txs.push(RawCommittedTx {
            tx_index: tx_idx,
            tx_hash: synth_b256(0x55, u64::from(tx_idx)),
            sender: synth_addr(0x20, tx_idx),
            to: hot_unwatched
                .get(usize::try_from(tx_idx % 4).unwrap_or(0))
                .copied(),
            raw_eip2718: Bytes::new(),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 50_000,
        });
    }

    let total_logs = usize::try_from(num_txs.saturating_mul(logs_per_tx)).unwrap_or(0);
    let mut logs = Vec::with_capacity(total_logs);
    let transfer_topic = synth_b256(0x99, 1);
    let mut log_idx: u32 = 0;

    for step in 0..num_txs {
        // When scrambling out-of-order, permute tx_index bijectively across all txs so `tx_index`
        // frequently drops below `max_tx` AND repeats occur after the 8-entry HashSet upgrade.
        let tx_idx = if tx_order == TxOrder::Scrambled {
            let half = num_txs / 2;
            if step % 2 == 0 {
                num_txs.saturating_sub(1).saturating_sub(step / 2)
            } else {
                (step / 2) % half.max(1)
            }
        } else {
            step
        };

        for k in 0..logs_per_tx {
            let addr = if k == 0 && tx_idx < 24 {
                watched_contended
            } else if k == 1 && tx_idx % 17 == 0 {
                watched_mono_hot
            } else {
                hot_unwatched
                    .get(usize::try_from(k % 4).unwrap_or(0))
                    .copied()
                    .unwrap_or(hot_unwatched[0])
            };
            let mut topics = SmallVec::new();
            topics.push(transfer_topic);
            logs.push(CommittedReceiptLog {
                block_number,
                tx_index: tx_idx,
                tx_hash: synth_b256(0x55, u64::from(tx_idx)),
                log_index: log_idx,
                address: addr,
                topics,
                data: Bytes::new(),
            });
            log_idx = log_idx.saturating_add(1);
        }
    }

    // Add a silent storage mutation on `watched_silent` + a logged mutation on `watched_contended`
    // + an unwatched EIP-1967 proxy slot mutation with a log and one without a log.
    let unwatched_proxy_logged = hot_unwatched[0];
    let unwatched_proxy_silent = synth_addr(0xEE, 77);
    let eip1967_slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    let storage_diffs = vec![
        StorageSlotDiff {
            address: watched_silent,
            slot: U256::from(8u64),
            prev_value: U256::from(1u64),
            next_value: U256::from(2u64),
        },
        StorageSlotDiff {
            address: watched_contended,
            slot: U256::from(8u64),
            prev_value: U256::from(10u64),
            next_value: U256::from(20u64),
        },
        StorageSlotDiff {
            address: unwatched_proxy_logged,
            slot: eip1967_slot,
            prev_value: U256::from(0x1111u64),
            next_value: U256::from(0x2222u64),
        },
        StorageSlotDiff {
            address: unwatched_proxy_silent,
            slot: eip1967_slot,
            prev_value: U256::from(0x3333u64),
            next_value: U256::from(0x4444u64),
        },
    ];

    let frame = CanonicalBlockFrame {
        header: BlockRef {
            chain,
            number: block_number,
            hash: synth_b256(0x77, block_number),
            parent_hash: synth_b256(0x77, block_number.saturating_sub(1)),
            state_root: synth_b256(0x88, block_number),
            timestamp: 1_750_000_000,
        },
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: Some(0),
        prevrandao: B256::ZERO,
        timestamp_ms: None,
        transactions: txs,
    };
    let diff = BundleDiffView {
        first_block: block_number,
        receipt_logs: logs,
        storage_diffs,
        ..BundleDiffView::default()
    };

    (frame, diff, watch)
}

#[test]
fn unwatched_proxy_slot_mutation_detects_silent_vs_logged_and_wrong_block_accurately() {
    let chain = Chain::Base;
    let block_number = 25_000_001u64;
    let extractor = ThreeChannelExtractor::new(chain);
    let mut watch = ExtractionWatchSets::for_chain(chain);
    watch.rebuild_addr_flags();

    let proxy_with_log = synth_addr(0xCC, 1);
    let proxy_with_log0 = synth_addr(0xCC, 2);
    let proxy_wrong_block_log = synth_addr(0xCC, 3);
    let proxy_truly_silent = synth_addr(0xCC, 4);

    let eip1967_slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    let mut t1 = SmallVec::new();
    t1.push(synth_b256(0x42, 1));

    let frame = CanonicalBlockFrame {
        header: BlockRef {
            chain,
            number: block_number,
            hash: synth_b256(0x77, block_number),
            parent_hash: synth_b256(0x77, block_number.saturating_sub(1)),
            state_root: synth_b256(0x88, block_number),
            timestamp: 1_750_000_000,
        },
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: Some(0),
        prevrandao: B256::ZERO,
        timestamp_ms: None,
        transactions: Vec::new(),
    };
    let diff = BundleDiffView {
        first_block: block_number,
        receipt_logs: vec![
            CommittedReceiptLog {
                block_number,
                tx_index: 0,
                tx_hash: synth_b256(0x55, 0),
                log_index: 0,
                address: proxy_with_log,
                topics: t1.clone(),
                data: Bytes::new(),
            },
            // Topicless LOG0 still counts as non-silent!
            CommittedReceiptLog {
                block_number,
                tx_index: 1,
                tx_hash: synth_b256(0x55, 1),
                log_index: 1,
                address: proxy_with_log0,
                topics: SmallVec::new(),
                data: Bytes::new(),
            },
            // Log at a DIFFERENT block number must NOT suppress silent_without_logs!
            CommittedReceiptLog {
                block_number: block_number.saturating_sub(1),
                tx_index: 2,
                tx_hash: synth_b256(0x55, 2),
                log_index: 2,
                address: proxy_wrong_block_log,
                topics: t1,
                data: Bytes::new(),
            },
        ],
        storage_diffs: vec![
            StorageSlotDiff {
                address: proxy_with_log,
                slot: eip1967_slot,
                prev_value: U256::from(1u64),
                next_value: U256::from(2u64),
            },
            StorageSlotDiff {
                address: proxy_with_log0,
                slot: eip1967_slot,
                prev_value: U256::from(3u64),
                next_value: U256::from(4u64),
            },
            StorageSlotDiff {
                address: proxy_wrong_block_log,
                slot: eip1967_slot,
                prev_value: U256::from(5u64),
                next_value: U256::from(6u64),
            },
            StorageSlotDiff {
                address: proxy_truly_silent,
                slot: eip1967_slot,
                prev_value: U256::from(7u64),
                next_value: U256::from(8u64),
            },
        ],
        ..BundleDiffView::default()
    };

    let res = extractor
        .extract_block_with_overlay(&frame, &diff, &watch, None, None)
        .expect("extract");
    assert_eq!(res.ch2.proxy_slot_mutations.len(), 4);
    assert_eq!(
        res.ch2.proxy_slot_mutations.first().map(|m| m.kind),
        Some(ProxySlotMutationKind::Eip1967Impl)
    );
    let silent_flags: Vec<bool> = res
        .ch2
        .proxy_slot_mutations
        .iter()
        .map(|m| m.silent_without_logs)
        .collect();
    assert_eq!(silent_flags, vec![false, false, true, true]);
}

#[test]
fn watched_out_of_order_overflow_dedup_and_log0_preserve_exact_trigger2_and_silent_semantics() {
    let chain = Chain::Base;
    let block_number = 25_000_002u64;
    let extractor = ThreeChannelExtractor::new(chain);

    let watched_ooo = synth_addr(0xDD, 1);
    let watched_log0 = synth_addr(0xDD, 2);
    let mut watch = ExtractionWatchSets::for_chain(chain);
    watch.watch_pool(watched_ooo);
    watch.watch_pool(watched_log0);
    watch.rebuild_addr_flags();

    // 20 transactions; watched_ooo sees scrambled tx_indices (> 8 unique, includes tx 0, duplicates,
    // monotonic jump to 19 after HashSet upgrade, then another duplicate of 19 and 15).
    let txs: Vec<RawCommittedTx> = (0u32..20)
        .map(|i| RawCommittedTx {
            tx_index: i,
            tx_hash: synth_b256(0x61, u64::from(i)),
            sender: synth_addr(0x30, i),
            to: Some(synth_addr(0x40, i)),
            raw_eip2718: Bytes::new(),
            status_code: TxExecutionStatus::Succeeded,
            gas_used: 40_000,
        })
        .collect();

    let ooo_seq: [u32; 22] = [
        0, 0, 12, 5, 11, 4, 10, 3, 9, 2, 8, 1, 7, 12, 5, 15, 19, 15, 19, 6, 0, 14,
    ];
    let mut logs = Vec::new();
    let mut log_idx: u32 = 0;
    for &tx_idx in &ooo_seq {
        let mut topics = SmallVec::new();
        topics.push(synth_b256(0x71, 1));
        logs.push(CommittedReceiptLog {
            block_number,
            tx_index: tx_idx,
            tx_hash: synth_b256(0x61, u64::from(tx_idx)),
            log_index: log_idx,
            address: watched_ooo,
            topics,
            data: Bytes::new(),
        });
        log_idx = log_idx.saturating_add(1);
    }
    // Watched contract emitting ONLY a topicless LOG0 in tx 18 must NOT be marked silent.
    logs.push(CommittedReceiptLog {
        block_number,
        tx_index: 18,
        tx_hash: synth_b256(0x61, 18),
        log_index: log_idx,
        address: watched_log0,
        topics: SmallVec::new(),
        data: Bytes::new(),
    });

    let frame = CanonicalBlockFrame {
        header: BlockRef {
            chain,
            number: block_number,
            hash: synth_b256(0x77, block_number),
            parent_hash: synth_b256(0x77, block_number.saturating_sub(1)),
            state_root: synth_b256(0x88, block_number),
            timestamp: 1_750_000_000,
        },
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: Some(0),
        prevrandao: B256::ZERO,
        timestamp_ms: None,
        transactions: txs,
    };
    let diff = BundleDiffView {
        first_block: block_number,
        receipt_logs: logs,
        storage_diffs: vec![StorageSlotDiff {
            address: watched_log0,
            slot: U256::from(8u64),
            prev_value: U256::from(1u64),
            next_value: U256::from(2u64),
        }],
        ..BundleDiffView::default()
    };

    let res = extractor
        .extract_block_with_overlay(&frame, &diff, &watch, None, None)
        .expect("extract");
    assert!(
        res.ch2.silent_watched_mutations.is_empty(),
        "LOG0 on watched contract must prevent silent_watched_mutations"
    );
    // 16 distinct tx_indices in ooo_seq (0..=12, 14, 15, 19); Trigger 2 sorts by tx_index and
    // truncates to MAX_CH3_PER_BUCKET (8) -> exact tx_indices 0..=7, trimmed = 8.
    let admitted_txs: Vec<u32> = res.ch3_admitted.iter().map(|c| c.tx_index).collect();
    assert_eq!(admitted_txs, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(res.ch3_trimmed_count, 8);
    assert!(
        res.ch3_admitted
            .iter()
            .all(|c| c.reason == Channel3TriggerReason::IntraBlockWatchlistContention)
    );
}

#[test]
fn extraction_parity_across_normal_monotonic_and_ooo_workloads() {
    let chain = Chain::Base;
    let extractor = ThreeChannelExtractor::new(chain);
    for (block_num, n_tx, lpt, tx_order, expected_blake3) in [
        (
            25_000_100u64,
            200u32,
            9u32,
            TxOrder::Monotonic,
            "9f966b223ec5f42d03e6f9d21dff4d3f01f99a3f3fe1edc691dc76073aafe3d3",
        ),
        (
            25_000_101u64,
            1_500u32,
            11u32,
            TxOrder::Monotonic,
            "21a629e2886c3fbe2395f8686afdab5dc4f5cd755d022bd5c3fe995f6998059b",
        ),
        (
            25_000_102u64,
            1_000u32,
            9u32,
            TxOrder::Scrambled,
            "07e91f0c433f38b724ce2d1207eaea1c110f1c3e50b2cc5fe71e7103826703c1",
        ),
    ] {
        let (frame, diff, watch) = build_synthetic_block(chain, block_num, n_tx, lpt, tx_order);
        let res = extractor
            .extract_block_with_overlay(&frame, &diff, &watch, None, None)
            .expect("extract");
        assert_eq!(res.ch2.silent_watched_mutations, vec![synth_addr(0xAA, 2)]);
        let silent_flags: Vec<bool> = res
            .ch2
            .proxy_slot_mutations
            .iter()
            .map(|m| m.silent_without_logs)
            .collect();
        assert_eq!(silent_flags, vec![false, true]);
        assert_eq!(
            digest_extraction_result(&res).to_hex().as_str(),
            expected_blake3,
            "BLAKE3 parity digest must match unmodified 453dc588 baseline bit-for-bit"
        );
    }
}
