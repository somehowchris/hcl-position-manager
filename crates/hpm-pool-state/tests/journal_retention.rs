//! `RedbJournal` retention: what an append may delete, what it must keep, and that the kept rows
//! answer every query exactly as an unpruned journal does.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use alloy_primitives::{Address, B256, keccak256};
use hpm_domain::{BlockRef, Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::{
    AddressBytes, AuxDeltaPresencePolicy, B256Bytes, BlockHeaderRecord, CustodyKind,
    JournalRetention, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator,
    PoolSnapshot, PoolSnapshotHeader, PoolStateError, PoolVenueMeta, RedbJournal,
    ReversibleBlockDelta, TokenFlags, TokenId, TokenMeta, UniV2Delta,
};
use proptest::prelude::*;
use tempfile::tempdir;

const START: u64 = 1_000;
/// Tables of `index.redb` that hold one row per block, opened directly where no getter exists.
type BlockRows = redb::TableDefinition<'static, (u64, u64), &'static [u8]>;
const BLOCKS: BlockRows = redb::TableDefinition::new("blocks");
const DELTAS: BlockRows = redb::TableDefinition::new("block_deltas");
const AUX_DELTAS: BlockRows = redb::TableDefinition::new("aux_deltas");
const CRASH_JOURNAL: &str = "HPM_TEST_RETENTION_CRASH_JOURNAL";

fn hash(fork: u8, block: u64) -> B256Bytes {
    let mut raw = [fork; 9];
    for (dst, src) in raw.iter_mut().zip(block.to_be_bytes()) {
        *dst = src;
    }
    B256Bytes::from(keccak256(raw))
}

/// Block `block`; its delta moves the only pool's `reserve0` from `block - 1` to `block`.
fn row(block: u64, own: B256Bytes, parent: B256Bytes, timestamp: u64) -> Row {
    let header = BlockHeaderRecord {
        block_number: block,
        block_hash: own,
        parent_hash: parent,
        state_root: B256Bytes::from(B256::ZERO),
        timestamp,
        base_fee_per_gas: 1,
    };
    let delta = ReversibleBlockDelta {
        block_number: block,
        block_hash: own,
        parent_hash: parent,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: u128::from(block - 1),
            prev_reserve1: 7,
            next_reserve0: u128::from(block),
            next_reserve1: 7,
        }],
        clmm_deltas: Vec::new(),
    };
    (header, delta, block.to_be_bytes().to_vec())
}

type Row = (BlockHeaderRecord, ReversibleBlockDelta, Vec<u8>);

fn rows(from: u64, to: u64) -> Vec<Row> {
    (from..=to)
        .map(|b| row(b, hash(0, b), hash(0, b - 1), b * 2))
        .collect()
}

fn append(
    journal: &RedbJournal,
    chain: Chain,
    rows: &[Row],
    retention: impl Into<Option<JournalRetention>>,
) -> Result<(), PoolStateError> {
    let retention = retention.into();
    let entries: Vec<_> = rows.iter().map(|(h, d, a)| (*h, d, a.as_slice())).collect();
    journal.append_block_deltas_batch_with_aux_retaining(chain, &entries, retention.as_ref())
}

/// Keeps `window` blocks, with the on-disk snapshot at canonical block `snapshot`.
fn keep(window: u64, snapshot: u64) -> JournalRetention {
    JournalRetention::new(window, snapshot, hash(0, snapshot))
}

/// Oldest surviving block, after checking that headers and auxiliary rows are both absent below
/// it and that the whole chain above it still unwinds.
fn oldest(journal: &RedbJournal, chain: Chain, from: u64) -> Result<u64, PoolStateError> {
    let broken = |what: &str, block| {
        PoolStateError::JournalIntegrity(format!("{what} at block {block} of {chain}"))
    };
    let tip = journal.latest_block(chain)?.map_or(0, |h| h.block_number);
    let mut first = None;
    for block in from..=tip {
        let header = journal.block_header(chain, block)?;
        if header.is_some() != journal.aux_delta_bytes(chain, block)?.is_some() {
            return Err(broken("header and auxiliary row disagree", block));
        }
        if header.is_none() && first.is_some() {
            return Err(broken("hole", block));
        }
        first = first.or(header);
    }
    let first = first.ok_or_else(|| broken("no rows", tip))?;
    let plan = journal.plan_rollback_to_block_with_aux(
        chain,
        first.block_number,
        first.block_hash,
        AuxDeltaPresencePolicy::RequirePresent,
    )?;
    if u64::try_from(plan.len()).ok() != Some(tip - first.block_number) {
        return Err(broken("short unwind plan", first.block_number));
    }
    Ok(first.block_number)
}

fn snapshot_at(header: &BlockHeaderRecord) -> Result<PoolSnapshot, PoolStateError> {
    let token = |byte| TokenMeta {
        address: AddressBytes::from(Address::repeat_byte(byte)),
        decimals: 18,
        flags: TokenFlags::NONE,
        custody_kind: CustodyKind::FungibleErc20,
        base_price_hint_e18: 1,
    };
    let locator = PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    };
    let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], vec![locator])?;
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let pin = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: header.block_number,
        hash: header.block_hash.to_b256(),
        parent_hash: header.parent_hash.to_b256(),
        state_root: header.state_root.to_b256(),
        timestamp: header.timestamp,
    });
    let mut snapshot = PoolSnapshot::new(pin, vec![token(1), token(2)], csr, bitmaps);
    snapshot.uni_v2.pool_ids.push(PoolId(0));
    snapshot
        .uni_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(3)));
    snapshot
        .uni_v2
        .reserve0
        .push(u128::from(header.block_number));
    snapshot.uni_v2.reserve1.push(7);
    snapshot.uni_v2.fee_bps.push(30);
    snapshot.uni_v2.gas_overhead.push(95_000);
    snapshot.set_venue_meta(vec![PoolVenueMeta {
        protocol_id: ProtocolId::UniswapV2,
        version: ProtocolVersion::V2,
        wire_abi: SwapWireAbi::UniV2,
        venue_anchor: AddressBytes::from(Address::repeat_byte(4)),
        base_gas_units: 100_000,
        per_step_gas_units: 0,
        singleton_group: 0,
    }])?;
    snapshot.validate_invariants()?;
    Ok(snapshot)
}

#[test]
fn retention_boundary_is_exact_in_every_table() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("j.redb")).unwrap();
    let chain = Chain::Base;
    append(&journal, chain, &rows(START, START + 9), None).unwrap();

    // Tip 1010 with a 10-block window reaches back exactly to the first row: nothing goes.
    let at = |b| rows(b, b);
    append(&journal, chain, &at(START + 10), keep(10, START + 9)).unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START);

    // One more block expires exactly one row, in the single-block append as well.
    let (header, delta, aux) = row(
        START + 11,
        hash(0, START + 11),
        hash(0, START + 10),
        2 * START + 22,
    );
    let retention = keep(10, START + 10);
    journal
        .append_block_delta_with_aux_retaining(chain, header, &delta, &aux, Some(&retention))
        .unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 1);
    let by_time = |ts| journal.block_at_or_before_timestamp(chain, ts).unwrap();
    assert_eq!(by_time(2 * START + 1), None, "expired time has no answer");
    assert_eq!(by_time(2 * START + 2), Some(START + 1));

    // The plain appends keep their old meaning: they never delete.
    append(&journal, chain, &rows(START + 12, START + 60), None).unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 1);
}

#[test]
fn reorg_depth_boundary_restores_state_inside_the_window_and_fails_closed_past_it() {
    let (window, tip) = (20, START + 100);
    for (depth, inside) in [(window - 1, true), (window, true), (window + 1, false)] {
        let dir = tempdir().unwrap();
        let journal = RedbJournal::open(&dir.path().join("j.redb")).unwrap();
        append(&journal, Chain::Base, &rows(START, tip - 1), None).unwrap();
        append(
            &journal,
            Chain::Base,
            &rows(tip, tip),
            keep(window, tip - 1),
        )
        .unwrap();

        let tip_header = journal.latest_block(Chain::Base).unwrap().unwrap();
        let mut snapshot = snapshot_at(&tip_header).unwrap();
        let before = snapshot.to_rkyv_bytes().unwrap().into_vec();
        let ancestor = tip - depth;
        let result = journal.rollback_snapshot_to_block_per_block_with_aux(
            Chain::Base,
            &mut snapshot,
            ancestor,
            hash(0, ancestor),
            dir.path(),
            |_, block, aux| {
                assert_eq!(aux, block.to_be_bytes());
                Ok(())
            },
        );
        let latest = journal.latest_block(Chain::Base).unwrap().unwrap();
        if inside {
            assert_eq!(result.unwrap().0.tip_block_number, ancestor);
            assert_eq!(latest.block_number, ancestor);
            assert_eq!(
                snapshot.uni_v2.reserve0.first(),
                Some(&u128::from(ancestor))
            );
        } else {
            assert!(matches!(result, Err(PoolStateError::JournalIntegrity(_))));
            assert_eq!(latest, tip_header, "a refused rollback changes nothing");
            assert_eq!(snapshot.to_rkyv_bytes().unwrap().into_vec(), before);
        }
    }
}

/// A sync that reads pool state only every 64 blocks can stop a rollback only at such a block, up
/// to 63 below the common ancestor. Two deepest reorgs in a row must still find their rows.
#[test]
fn two_deepest_reorgs_recover_when_each_stops_at_a_window_end_below_the_common_ancestor() {
    let (tip, chain) = (530, Chain::Base);
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("j.redb")).unwrap();
    let window = JournalRetention::window_for_reorg_depth(128);
    append(&journal, chain, &rows(1, tip - 1), None).unwrap();
    append(&journal, chain, &rows(tip, tip), keep(window, 512)).unwrap();
    assert_eq!(oldest(&journal, chain, 1).unwrap(), tip - 2 * (128 + 63));

    let tip_header = journal.latest_block(chain).unwrap().unwrap();
    let mut snapshot = snapshot_at(&tip_header).unwrap();
    // Common ancestors 402 and 275; state was read at 256, 320, 384, 448 and 512.
    for window_end in [384, 256] {
        let (generation, _) = journal
            .rollback_snapshot_to_block_per_block_with_aux(
                chain,
                &mut snapshot,
                window_end,
                hash(0, window_end),
                dir.path(),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(generation.tip_block_number, window_end);
        assert_eq!(
            snapshot.uni_v2.reserve0.first(),
            Some(&u128::from(window_end))
        );
    }
}

#[test]
fn rows_the_disk_snapshot_needs_outlive_the_window() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("j.redb")).unwrap();
    let chain = Chain::Base;
    append(&journal, chain, &rows(START, START + 99), None).unwrap();

    // The snapshot is 70 blocks behind a 10-block window: its own row must survive.
    let next = |b| rows(b, b);
    append(&journal, chain, &next(START + 100), keep(10, START + 30)).unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 30);

    // A snapshot from another fork, or ahead of the journal, protects nothing we can name, so
    // nothing may go.
    let orphan = JournalRetention::new(10, START + 90, hash(9, START + 90));
    append(&journal, chain, &next(START + 101), orphan).unwrap();
    append(&journal, chain, &next(START + 102), keep(10, START + 500)).unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 30);

    append(&journal, chain, &next(START + 103), keep(10, START + 102)).unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 93);
}

#[test]
fn pruning_one_chain_leaves_the_others_alone() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("j.redb")).unwrap();
    // Chain ids on both sides of Base in key order, one of them far behind.
    let others = [
        (Chain::EthereumMainnet, START + 40),
        (Chain::Optimism, START + 3),
        (Chain::ArbitrumOne, START + 40),
    ];
    for (chain, tip) in others {
        append(&journal, chain, &rows(START, tip), None).unwrap();
    }
    append(&journal, Chain::Base, &rows(START, START + 4_000), None).unwrap();
    for tip in (START + 4_001)..=(START + 4_010) {
        append(&journal, Chain::Base, &rows(tip, tip), keep(5, tip - 1)).unwrap();
    }
    assert_eq!(oldest(&journal, Chain::Base, START).unwrap(), START + 4_005);
    for (chain, tip) in others {
        assert_eq!(oldest(&journal, chain, START).unwrap(), START);
        assert_eq!(
            journal
                .block_at_or_before_timestamp(chain, u64::MAX)
                .unwrap(),
            Some(tip)
        );
        assert_eq!(
            journal
                .block_at_or_before_timestamp(chain, 2 * START)
                .unwrap(),
            Some(START)
        );
    }
}

#[test]
fn an_old_large_journal_drains_in_bounded_steps_and_stays_usable() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("j.redb");
    let chain = Chain::Base;
    let tip = START + 5_000;
    append(
        &RedbJournal::open(&path).unwrap(),
        chain,
        &rows(START, tip),
        None,
    )
    .unwrap();

    let journal = RedbJournal::open(&path).unwrap();
    let mut first = START;
    for block in (tip + 1)..=(tip + 6) {
        append(&journal, chain, &rows(block, block), keep(256, block - 1)).unwrap();
        let now = oldest(&journal, chain, START).unwrap();
        assert_eq!(now, (first + 1_025).min(block - 256));
        first = now;
    }
    assert_eq!(first, tip + 6 - 256, "the backlog is gone");

    // An append deletes as many rows as it adds, plus 8 MiB of backlog: here 8 megabyte rows.
    let chain = Chain::ArbitrumOne;
    let mut large = rows(START, START + 99);
    for (_, _, aux) in &mut large {
        aux.resize(1024 * 1024, 1);
    }
    append(&journal, chain, &large, None).unwrap();
    append(
        &journal,
        chain,
        &rows(START + 100, START + 100),
        keep(10, START + 99),
    )
    .unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 1 + 8);
    append(
        &journal,
        chain,
        &rows(START + 101, START + 130),
        keep(10, START + 100),
    )
    .unwrap();
    assert_eq!(oldest(&journal, chain, START).unwrap(), START + 9 + 30 + 8);
}

#[test]
fn expired_rows_leave_every_table() {
    use redb::{ReadableDatabase, ReadableTable};
    let dir = tempdir().unwrap();
    let path = dir.path().join("j.redb");
    let chain = Chain::Base;
    {
        let journal = RedbJournal::open(&path).unwrap();
        append(&journal, chain, &rows(START, START + 40), None).unwrap();
        let next = rows(START + 41, START + 41);
        append(&journal, chain, &next, keep(10, START + 40)).unwrap();
    }
    let kept: Vec<u64> = (START + 31..=START + 41).collect();
    let db = redb::Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    for table in [BLOCKS, DELTAS, AUX_DELTAS] {
        let blocks: Vec<u64> = txn
            .open_table(table)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| row.unwrap().0.value().1)
            .collect();
        assert_eq!(blocks, kept, "{table}");
    }
    let times: Vec<u64> = txn
        .open_table(redb::TableDefinition::<(u64, u64), u64>::new("ts_to_block"))
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| row.unwrap().1.value())
        .collect();
    assert_eq!(times, kept);
}

#[test]
fn a_backlog_of_large_rows_drains_although_each_append_expires_a_full_byte_budget() {
    let dir = tempdir().unwrap();
    let journal = RedbJournal::open(&dir.path().join("j.redb")).unwrap();
    let chain = Chain::Base;
    let large = |from: u64| -> Vec<Row> {
        let mut batch = rows(from, from + 31);
        for (_, _, aux) in &mut batch {
            aux.resize(256 * 1024, 0);
        }
        batch
    };
    for batch in 0..3 {
        append(&journal, chain, &large(START + batch * 32), None).unwrap();
    }
    for batch in 3..7 {
        let from = START + batch * 32;
        append(&journal, chain, &large(from), keep(32, from - 1)).unwrap();
    }
    let tip = START + 7 * 32 - 1;
    assert_eq!(oldest(&journal, chain, START).unwrap(), tip - 32);
}

#[test]
fn a_timestamp_lookup_never_returns_an_expired_block() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("j.redb");
    let chain = Chain::Base;
    append(
        &RedbJournal::open(&path).unwrap(),
        chain,
        &rows(START, START + 20),
        None,
    )
    .unwrap();
    {
        let txn = redb::Database::open(&path).unwrap().begin_write().unwrap();
        for block in [START + 2, START + 3] {
            let key = (chain.chain_id().0, block);
            let garbage: &[u8] = b"not a header";
            let _ = txn
                .open_table(BLOCKS)
                .unwrap()
                .insert(key, garbage)
                .unwrap();
        }
        txn.commit().unwrap();
    }
    let journal = RedbJournal::open(&path).unwrap();
    let next = rows(START + 21, START + 21);
    append(&journal, chain, &next, keep(10, START + 20)).unwrap();
    let at = |block: u64| journal.block_at_or_before_timestamp(chain, block * 2);
    assert_eq!(at(START + 5).unwrap(), None);
    assert_eq!(at(START + 11).unwrap(), Some(START + 11));
}

/// The process killed by [`kill_9_between_append_and_open_keeps_a_whole_journal`]; a no-op in the
/// suite itself.
#[test]
fn retention_crash_child() {
    let Some(path) = std::env::var_os(CRASH_JOURNAL) else {
        return;
    };
    let journal = RedbJournal::open(Path::new(&path)).unwrap();
    let mut tip = journal
        .latest_block(Chain::Base)
        .unwrap()
        .map_or(START, |h| h.block_number);
    loop {
        append(
            &journal,
            Chain::Base,
            &rows(tip + 1, tip + 3),
            keep(20, tip),
        )
        .unwrap();
        tip += 3;
        println!("tip {tip}");
    }
}

#[test]
fn kill_9_between_append_and_open_keeps_a_whole_journal() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("j.redb");
    {
        let journal = RedbJournal::open(&path).unwrap();
        append(&journal, Chain::Base, &rows(START, START + 3_000), None).unwrap();
    }
    let mut floor = START;
    for round in 0..6 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "retention_crash_child", "--nocapture"])
            .env(CRASH_JOURNAL, &path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let acknowledged = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| line.rsplit_once("tip ")?.1.parse::<u64>().ok())
            .nth(1 + 3 * round)
            .unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success(), "the child must be killed");

        let journal = RedbJournal::open(&path).unwrap();
        let tip = journal.latest_block(Chain::Base).unwrap().unwrap();
        assert!(
            tip.block_number >= acknowledged,
            "a committed append is lost"
        );
        let first = oldest(&journal, Chain::Base, START).unwrap();
        assert!(first >= floor && first <= tip.block_number - 20);
        floor = first;
    }
    assert!(floor > START + 3_000, "the backlog drained across crashes");
}

#[derive(Clone, Debug)]
enum Step {
    /// Appends blocks with these timestamp increments, the snapshot `lag` blocks behind the tip.
    Append { gaps: Vec<u64>, lag: u64 },
    /// Rolls back this many blocks (bounded by the surviving rows) and continues on a new fork.
    Reorg { depth: u64 },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (prop::collection::vec(0u64..3, 1..12), 0u64..25)
            .prop_map(|(gaps, lag)| Step::Append { gaps, lag }),
        1 => (1u64..12).prop_map(|depth| Step::Reorg { depth }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Whatever the history of appends, reorgs and lagging snapshots, a pruned journal and one
    /// that kept everything agree on every query at or above the oldest retained block, and the
    /// pruned one admits to knowing nothing below it.
    #[test]
    fn pruned_and_full_journals_agree_on_everything_retained(
        window in 0u64..16,
        steps in prop::collection::vec(step(), 1..14),
    ) {
        let dir = tempdir().unwrap();
        let chain = Chain::Base;
        let full = RedbJournal::open(&dir.path().join("full.redb")).unwrap();
        let pruned = RedbJournal::open(&dir.path().join("pruned.redb")).unwrap();
        let genesis = rows(START, START);
        append(&full, chain, &genesis, None).unwrap();
        append(&pruned, chain, &genesis, None).unwrap();
        let mut canonical: Vec<BlockHeaderRecord> = genesis.iter().map(|r| r.0).collect();
        let mut floor = START;

        for (fork, step) in (1u8..).zip(steps) {
            let tip = *canonical.last().unwrap();
            match step {
                Step::Append { gaps, lag } => {
                    let snapshot = *canonical
                        .get(canonical.len().saturating_sub(1 + usize::try_from(lag).unwrap()))
                        .unwrap();
                    // A real snapshot is never older than the rows retained for it.
                    let snapshot = if snapshot.block_number < floor { tip } else { snapshot };
                    let mut batch: Vec<Row> = Vec::new();
                    let mut parent = tip;
                    for gap in gaps {
                        let block = parent.block_number + 1;
                        batch.push(row(block, hash(fork, block), parent.block_hash, parent.timestamp + gap));
                        parent = batch.last().unwrap().0;
                    }
                    let retention =
                        JournalRetention::new(window, snapshot.block_number, snapshot.block_hash);
                    append(&full, chain, &batch, None).unwrap();
                    append(&pruned, chain, &batch, retention).unwrap();
                    canonical.extend(batch.iter().map(|r| r.0));
                    floor = floor
                        .max(parent.block_number.saturating_sub(window).min(snapshot.block_number));
                }
                Step::Reorg { depth } => {
                    let ancestor = tip.block_number.saturating_sub(depth).max(floor);
                    canonical.retain(|h| h.block_number <= ancestor);
                    let ancestor_hash = canonical.last().unwrap().block_hash;
                    let mut states = Vec::new();
                    for (name, journal) in [("full", &full), ("pruned", &pruned)] {
                        let out = dir.path().join(name);
                        std::fs::create_dir_all(&out).unwrap();
                        let mut snapshot = snapshot_at(&tip).unwrap();
                        let undone = journal
                            .rollback_snapshot_to_block(chain, &mut snapshot, ancestor, ancestor_hash, &out)
                            .unwrap();
                        states.push((snapshot.to_rkyv_bytes().unwrap().into_vec(), undone));
                    }
                    prop_assert_eq!(states.first(), states.last());
                }
            }

            prop_assert_eq!(full.latest_block(chain).unwrap(), pruned.latest_block(chain).unwrap());
            prop_assert_eq!(
                full.current_generation(chain).unwrap(),
                pruned.current_generation(chain).unwrap()
            );
            let mut floor_time = 0;
            for header in &canonical {
                let block = header.block_number;
                let kept = pruned.block_header(chain, block).unwrap();
                let plan = pruned.plan_rollback_to_block_with_aux(
                    chain, block, header.block_hash, AuxDeltaPresencePolicy::RequirePresent,
                );
                if block < floor {
                    prop_assert_eq!(kept, None);
                    prop_assert_eq!(pruned.aux_delta_bytes(chain, block).unwrap(), None);
                    prop_assert!(plan.is_err());
                    continue;
                }
                if block == floor {
                    floor_time = header.timestamp;
                }
                prop_assert_eq!(kept, full.block_header(chain, block).unwrap());
                prop_assert_eq!(
                    pruned.aux_delta_bytes(chain, block).unwrap(),
                    full.aux_delta_bytes(chain, block).unwrap()
                );
                prop_assert_eq!(
                    plan.unwrap(),
                    full.plan_rollback_to_block_with_aux(
                        chain, block, header.block_hash, AuxDeltaPresencePolicy::RequirePresent,
                    ).unwrap()
                );
            }
            let newest = canonical.last().unwrap().timestamp;
            for ts in floor_time..=newest + 1 {
                prop_assert_eq!(
                    pruned.block_at_or_before_timestamp(chain, ts).unwrap(),
                    full.block_at_or_before_timestamp(chain, ts).unwrap()
                );
            }
            if let Some(before) = floor_time.checked_sub(1) {
                prop_assert_eq!(pruned.block_at_or_before_timestamp(chain, before).unwrap(), None);
            }
        }
    }
}
