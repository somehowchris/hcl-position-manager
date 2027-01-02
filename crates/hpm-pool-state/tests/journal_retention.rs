//! `RedbJournal` retention: what an append may delete, what it must keep, and that the kept rows
//! answer every query exactly as an unpruned journal does.

use std::io::{BufRead, BufReader};
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;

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
    let cap = usize::try_from(to.saturating_sub(from).saturating_add(1)).unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    let mut parent = hash(0, from - 1);
    for b in from..=to {
        let own = hash(0, b);
        out.push(row(b, own, parent, b * 2));
        parent = own;
    }
    out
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

fn canonical_rows_range(
    start_idx: usize,
    end_exclusive: usize,
) -> Result<&'static [Row], PoolStateError> {
    static CANONICAL: OnceLock<Vec<Row>> = OnceLock::new();
    let all = CANONICAL.get_or_init(|| rows(START, START + 5_010));
    all.get(start_idx..end_exclusive).ok_or_else(|| {
        PoolStateError::JournalIntegrity(format!(
            "canonical row slice {start_idx}..{end_exclusive} out of bounds"
        ))
    })
}

fn base_seed_3000_redb_bytes() -> Result<&'static [u8], PoolStateError> {
    static SEED_BYTES: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    let res = SEED_BYTES.get_or_init(|| {
        let dir = tempdir().map_err(|e| e.to_string())?;
        let path = dir.path().join("seed_3000.redb");
        {
            let journal = RedbJournal::open(&path).map_err(|e| e.to_string())?;
            let seed = canonical_rows_range(0, 3_001).map_err(|e| e.to_string())?;
            append(&journal, Chain::Base, seed, None).map_err(|e| e.to_string())?;
        }
        std::fs::read(&path).map_err(|e| e.to_string())
    });
    match res {
        Ok(bytes) => Ok(bytes.as_slice()),
        Err(msg) => Err(PoolStateError::Journal(msg.clone())),
    }
}

fn open_seeded_base_3000(path: &Path) -> Result<RedbJournal, PoolStateError> {
    let bytes = base_seed_3000_redb_bytes()?;
    std::fs::write(path, bytes).map_err(|e| PoolStateError::Journal(e.to_string()))?;
    RedbJournal::open(path)
}

fn append_with_shared_aux(
    journal: &RedbJournal,
    chain: Chain,
    rows: &[Row],
    aux: &[u8],
    retention: impl Into<Option<JournalRetention>>,
) -> Result<(), PoolStateError> {
    let retention = retention.into();
    let entries: Vec<_> = rows.iter().map(|(h, d, _)| (*h, d, aux)).collect();
    journal.append_block_deltas_batch_with_aux_retaining(chain, &entries, retention.as_ref())
}

/// Keeps `window` blocks, with the on-disk snapshot at canonical block `snapshot`.
fn keep(window: u64, snapshot: u64) -> JournalRetention {
    JournalRetention::new(window, snapshot, hash(0, snapshot))
}

/// Verifies surviving continuity, ancestor auxiliary presence, and full unwind validity in
/// `O(1)` read transactions, returning the oldest surviving block number.
fn oldest_surviving(journal: &RedbJournal, chain: Chain, from: u64) -> Result<u64, PoolStateError> {
    let broken = |what: &str, block| {
        PoolStateError::JournalIntegrity(format!("{what} at block {block} of {chain}"))
    };
    let tip = journal.latest_block(chain)?.map_or(0, |h| h.block_number);
    let headers = journal.block_headers_range(chain, from, tip)?;
    let Some(first) = headers.first().copied() else {
        return Err(broken("no rows", tip));
    };
    let expected_len = tip
        .checked_sub(first.block_number)
        .and_then(|d| d.checked_add(1))
        .and_then(|n| usize::try_from(n).ok());
    if expected_len != Some(headers.len()) || headers.last().map(|h| h.block_number) != Some(tip) {
        for (offset, expected_block) in (first.block_number..=tip).enumerate() {
            if headers.get(offset).map(|h| h.block_number) != Some(expected_block) {
                return Err(broken("hole", expected_block));
            }
        }
        return Err(broken("hole", tip));
    }
    if !journal.aux_delta_starts_with_any(chain, first.block_number, &[&[]])? {
        return Err(broken(
            "header and auxiliary row disagree",
            first.block_number,
        ));
    }
    let unwound =
        journal.validate_rollback_to_block_with_aux(chain, first.block_number, first.block_hash)?;
    if u64::try_from(unwound).ok() != Some(tip - first.block_number) {
        return Err(broken("short unwind plan", first.block_number));
    }
    Ok(first.block_number)
}

/// Oldest surviving block, after checking that headers and auxiliary rows are both absent below
/// it and that the whole chain above it still unwinds.
fn oldest(journal: &RedbJournal, chain: Chain, from: u64) -> Result<u64, PoolStateError> {
    let broken = |what: &str, block| {
        PoolStateError::JournalIntegrity(format!("{what} at block {block} of {chain}"))
    };
    let first = match oldest_surviving(journal, chain, from) {
        Ok(first) => first,
        Err(err) => {
            let tip = journal.latest_block(chain)?.map_or(0, |h| h.block_number);
            for block in from..=tip {
                if journal.aux_delta_starts_with_any(chain, block, &[&[]])? {
                    return Err(broken("header and auxiliary row disagree", block));
                }
            }
            return Err(err);
        }
    };
    for block in from..first {
        if journal.aux_delta_starts_with_any(chain, block, &[&[]])? {
            return Err(broken("header and auxiliary row disagree", block));
        }
    }
    Ok(first)
}

/// Verifies in one `redb` read transaction that no expired rows remain in `from..below` across
/// `BLOCKS`, `DELTAS`, or `AUX_DELTAS` for `chain`.
fn assert_no_expired_rows_on_disk(
    path: &Path,
    chain: Chain,
    from: u64,
    below: u64,
) -> Result<(), PoolStateError> {
    use redb::{ReadableDatabase, ReadableTable};
    if from >= below {
        return Ok(());
    }
    let cid = chain.chain_id().0;
    let db = redb::Database::open(path).map_err(|e| PoolStateError::Journal(e.to_string()))?;
    let txn = db
        .begin_read()
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    for table in [BLOCKS, DELTAS, AUX_DELTAS] {
        let opened = txn
            .open_table(table)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let mut range = opened
            .range((cid, from)..(cid, below))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        if range.next().is_some() {
            return Err(PoolStateError::JournalIntegrity(format!(
                "expired row remained in {table} below block {below} of {chain}"
            )));
        }
    }
    Ok(())
}

fn snapshot_template() -> Result<&'static PoolSnapshot, PoolStateError> {
    static TEMPLATE: OnceLock<Result<PoolSnapshot, String>> = OnceLock::new();
    let res = TEMPLATE.get_or_init(|| {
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
        let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], vec![locator])
            .map_err(|e| e.to_string())?;
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let pin = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 0,
            hash: B256::ZERO,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 0,
        });
        let mut snapshot = PoolSnapshot::new(pin, vec![token(1), token(2)], csr, bitmaps);
        snapshot.uni_v2.pool_ids.push(PoolId(0));
        snapshot
            .uni_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(3)));
        snapshot.uni_v2.reserve0.push(0);
        snapshot.uni_v2.reserve1.push(7);
        snapshot.uni_v2.fee_bps.push(30);
        snapshot.uni_v2.gas_overhead.push(95_000);
        snapshot
            .set_venue_meta(vec![PoolVenueMeta {
                protocol_id: ProtocolId::UniswapV2,
                version: ProtocolVersion::V2,
                wire_abi: SwapWireAbi::UniV2,
                venue_anchor: AddressBytes::from(Address::repeat_byte(4)),
                base_gas_units: 100_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            }])
            .map_err(|e| e.to_string())?;
        snapshot.validate_invariants().map_err(|e| e.to_string())?;
        Ok(snapshot)
    });
    match res {
        Ok(snapshot) => Ok(snapshot),
        Err(msg) => Err(PoolStateError::JournalIntegrity(msg.clone())),
    }
}

fn snapshot_at(header: &BlockHeaderRecord) -> Result<PoolSnapshot, PoolStateError> {
    let mut snapshot = snapshot_template()?.clone();
    snapshot.header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain: Chain::Base,
        number: header.block_number,
        hash: header.block_hash.to_b256(),
        parent_hash: header.parent_hash.to_b256(),
        state_root: header.state_root.to_b256(),
        timestamp: header.timestamp,
    });
    if let Some(reserve0) = snapshot.uni_v2.reserve0.first_mut() {
        *reserve0 = u128::from(header.block_number);
    }
    Ok(snapshot)
}

#[test]
fn retention_boundary_is_exact_in_every_table() {
    let journal = RedbJournal::open_in_memory().unwrap();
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
    let dir = tempdir().unwrap();
    for (depth, inside) in [(window - 1, true), (window, true), (window + 1, false)] {
        let journal = RedbJournal::open_in_memory().unwrap();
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
    let journal = RedbJournal::open_in_memory().unwrap();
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
    let journal = RedbJournal::open_in_memory().unwrap();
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
    let path = dir.path().join("j.redb");
    {
        let journal = open_seeded_base_3000(&path).unwrap();
        // Chain ids on both sides of Base in key order, one of them far behind.
        let others = [
            (Chain::EthereumMainnet, START + 40),
            (Chain::Optimism, START + 3),
            (Chain::ArbitrumOne, START + 40),
        ];
        for (chain, tip) in others {
            let count = usize::try_from(tip - START + 1).unwrap();
            append(
                &journal,
                chain,
                canonical_rows_range(0, count).unwrap(),
                None,
            )
            .unwrap();
        }
        append(
            &journal,
            Chain::Base,
            canonical_rows_range(3_001, 4_001).unwrap(),
            None,
        )
        .unwrap();
        for tip in (START + 4_001)..=(START + 4_010) {
            let idx = usize::try_from(tip - START).unwrap();
            append(
                &journal,
                Chain::Base,
                canonical_rows_range(idx, idx + 1).unwrap(),
                keep(5, tip - 1),
            )
            .unwrap();
        }
        assert_eq!(
            oldest_surviving(&journal, Chain::Base, START).unwrap(),
            START + 4_005
        );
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
    assert_no_expired_rows_on_disk(&path, Chain::Base, START, START + 4_005).unwrap();
}

#[test]
fn an_old_large_journal_drains_in_bounded_steps_and_stays_usable() {
    let dir = tempdir().unwrap();
    let row_budget_path = dir.path().join("row_budget.redb");
    let byte_budget_path = dir.path().join("byte_budget.redb");

    thread::scope(|scope| {
        let byte_handle = thread::Builder::new()
            .name("journal-byte-budget".to_owned())
            .spawn_scoped(scope, || {
                // An append deletes as many rows as it adds, plus 8 MiB of backlog: here 8 megabyte rows.
                let journal = RedbJournal::open(&byte_budget_path).unwrap();
                let chain = Chain::ArbitrumOne;
                let large = canonical_rows_range(0, 100).unwrap();
                let one_mib_aux = vec![1u8; 1024 * 1024];
                append_with_shared_aux(&journal, chain, large, &one_mib_aux, None).unwrap();
                append(
                    &journal,
                    chain,
                    canonical_rows_range(100, 101).unwrap(),
                    keep(10, START + 99),
                )
                .unwrap();
                assert_eq!(oldest(&journal, chain, START).unwrap(), START + 1 + 8);
                append(
                    &journal,
                    chain,
                    canonical_rows_range(101, 131).unwrap(),
                    keep(10, START + 100),
                )
                .unwrap();
                assert_eq!(oldest(&journal, chain, START).unwrap(), START + 9 + 30 + 8);
            })
            .unwrap();

        let chain = Chain::Base;
        let tip = START + 5_000;
        {
            let seeded = open_seeded_base_3000(&row_budget_path).unwrap();
            append(
                &seeded,
                chain,
                canonical_rows_range(3_001, 5_001).unwrap(),
                None,
            )
            .unwrap();
        }

        let mut first = START;
        {
            let journal = RedbJournal::open(&row_budget_path).unwrap();
            for block in (tip + 1)..=(tip + 6) {
                let idx = usize::try_from(block - START).unwrap();
                append(
                    &journal,
                    chain,
                    canonical_rows_range(idx, idx + 1).unwrap(),
                    keep(256, block - 1),
                )
                .unwrap();
                let now = oldest_surviving(&journal, chain, START).unwrap();
                assert_eq!(now, (first + 1_025).min(block - 256));
                first = now;
            }
            assert_eq!(first, tip + 6 - 256, "the backlog is gone");
        }
        assert_no_expired_rows_on_disk(&row_budget_path, chain, START, first).unwrap();

        byte_handle.join().unwrap();
    });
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
    let journal = RedbJournal::open_in_memory().unwrap();
    let chain = Chain::Base;
    let aux_256k = vec![0u8; 256 * 1024];
    for batch in 0..3 {
        let start_idx = batch * 32;
        append_with_shared_aux(
            &journal,
            chain,
            canonical_rows_range(start_idx, start_idx + 32).unwrap(),
            &aux_256k,
            None,
        )
        .unwrap();
    }
    for batch in 3..7 {
        let start_idx = batch * 32;
        let from = START + u64::try_from(start_idx).unwrap();
        append_with_shared_aux(
            &journal,
            chain,
            canonical_rows_range(start_idx, start_idx + 32).unwrap(),
            &aux_256k,
            keep(32, from - 1),
        )
        .unwrap();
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
    std::fs::write(&path, base_seed_3000_redb_bytes().unwrap()).unwrap();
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

        let first = {
            let journal = RedbJournal::open(&path).unwrap();
            let tip = journal.latest_block(Chain::Base).unwrap().unwrap();
            assert!(
                tip.block_number >= acknowledged,
                "a committed append is lost"
            );
            let first = oldest_surviving(&journal, Chain::Base, START).unwrap();
            assert!(first >= floor && first <= tip.block_number - 20);
            first
        };
        assert_no_expired_rows_on_disk(&path, Chain::Base, START, first).unwrap();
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

fn fail_tc(err: impl std::fmt::Display) -> TestCaseError {
    TestCaseError::fail(err.to_string())
}

fn assert_step_agreement(
    full: &RedbJournal,
    pruned: &RedbJournal,
    chain: Chain,
    canonical: &[BlockHeaderRecord],
    floor: u64,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        full.latest_block(chain).map_err(fail_tc)?,
        pruned.latest_block(chain).map_err(fail_tc)?
    );
    prop_assert_eq!(
        full.current_generation(chain).map_err(fail_tc)?,
        pruned.current_generation(chain).map_err(fail_tc)?
    );
    let mut floor_time = 0;
    for header in canonical {
        let block = header.block_number;
        let kept = pruned.block_header(chain, block).map_err(fail_tc)?;
        let plan = pruned.plan_rollback_to_block_with_aux(
            chain,
            block,
            header.block_hash,
            AuxDeltaPresencePolicy::RequirePresent,
        );
        if block < floor {
            prop_assert_eq!(kept, None);
            prop_assert_eq!(pruned.aux_delta_bytes(chain, block).map_err(fail_tc)?, None);
            prop_assert!(plan.is_err());
            continue;
        }
        if block == floor {
            floor_time = header.timestamp;
        }
        prop_assert_eq!(kept, full.block_header(chain, block).map_err(fail_tc)?);
        prop_assert_eq!(
            pruned.aux_delta_bytes(chain, block).map_err(fail_tc)?,
            full.aux_delta_bytes(chain, block).map_err(fail_tc)?
        );
        let full_plan = full
            .plan_rollback_to_block_with_aux(
                chain,
                block,
                header.block_hash,
                AuxDeltaPresencePolicy::RequirePresent,
            )
            .map_err(fail_tc)?;
        prop_assert_eq!(plan.map_err(fail_tc)?, full_plan);
    }
    let newest = canonical
        .last()
        .ok_or_else(|| TestCaseError::fail("empty canonical history"))?
        .timestamp;
    for ts in floor_time..=newest + 1 {
        prop_assert_eq!(
            pruned
                .block_at_or_before_timestamp(chain, ts)
                .map_err(fail_tc)?,
            full.block_at_or_before_timestamp(chain, ts)
                .map_err(fail_tc)?
        );
    }
    if let Some(before) = floor_time.checked_sub(1) {
        prop_assert_eq!(
            pruned
                .block_at_or_before_timestamp(chain, before)
                .map_err(fail_tc)?,
            None
        );
    }
    Ok(())
}

fn verify_pruned_and_full_agree(window: u64, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let mut dir = None;
    let chain = Chain::Base;
    let full = RedbJournal::open_in_memory().map_err(fail_tc)?;
    let pruned = RedbJournal::open_in_memory().map_err(fail_tc)?;
    let genesis = rows(START, START);
    append(&full, chain, &genesis, None).map_err(fail_tc)?;
    append(&pruned, chain, &genesis, None).map_err(fail_tc)?;
    let mut canonical: Vec<BlockHeaderRecord> = genesis.iter().map(|r| r.0).collect();
    let mut floor = START;

    for (fork, step) in (1u8..).zip(steps) {
        let tip = *canonical
            .last()
            .ok_or_else(|| TestCaseError::fail("empty canonical history"))?;
        match step {
            Step::Append { gaps, lag } => {
                let lag_usize = usize::try_from(lag).map_err(fail_tc)?;
                let snapshot = *canonical
                    .get(canonical.len().saturating_sub(1 + lag_usize))
                    .ok_or_else(|| TestCaseError::fail("missing snapshot anchor"))?;
                // A real snapshot is never older than the rows retained for it.
                let snapshot = if snapshot.block_number < floor {
                    tip
                } else {
                    snapshot
                };
                let mut batch: Vec<Row> = Vec::with_capacity(gaps.len());
                let mut parent = tip;
                for gap in gaps {
                    let block = parent.block_number + 1;
                    let next_row = row(
                        block,
                        hash(fork, block),
                        parent.block_hash,
                        parent.timestamp + gap,
                    );
                    parent = next_row.0;
                    batch.push(next_row);
                }
                let retention =
                    JournalRetention::new(window, snapshot.block_number, snapshot.block_hash);
                append(&full, chain, &batch, None).map_err(fail_tc)?;
                append(&pruned, chain, &batch, retention).map_err(fail_tc)?;
                canonical.extend(batch.iter().map(|r| r.0));
                floor = floor.max(
                    parent
                        .block_number
                        .saturating_sub(window)
                        .min(snapshot.block_number),
                );
            }
            Step::Reorg { depth } => {
                let ancestor = tip.block_number.saturating_sub(depth).max(floor);
                canonical.retain(|h| h.block_number <= ancestor);
                let ancestor_hash = canonical
                    .last()
                    .ok_or_else(|| TestCaseError::fail("empty canonical history after reorg"))?
                    .block_hash;
                let reorg_dir = match dir.as_ref() {
                    Some(existing) => existing,
                    None => dir.insert(tempdir().map_err(fail_tc)?),
                };
                let mut states = Vec::with_capacity(2);
                for (name, journal) in [("full", &full), ("pruned", &pruned)] {
                    let out = reorg_dir.path().join(name);
                    std::fs::create_dir_all(&out).map_err(fail_tc)?;
                    let mut snapshot = snapshot_at(&tip).map_err(fail_tc)?;
                    let undone = journal
                        .rollback_snapshot_to_block(
                            chain,
                            &mut snapshot,
                            ancestor,
                            ancestor_hash,
                            &out,
                        )
                        .map_err(fail_tc)?;
                    let bytes = snapshot.to_rkyv_bytes().map_err(fail_tc)?.into_vec();
                    states.push((bytes, undone));
                }
                prop_assert_eq!(states.first(), states.last());
            }
        }
        assert_step_agreement(&full, &pruned, chain, &canonical, floor)?;
    }
    Ok(())
}

/// Whatever the history of appends, reorgs and lagging snapshots, a pruned journal and one
/// that kept everything agree on every query at or above the oldest retained block, and the
/// pruned one admits to knowing nothing below it.
#[test]
fn pruned_and_full_journals_agree_on_everything_retained() {
    const TOTAL_CASES: u32 = 48;
    let workers = thread::available_parallelism()
        .map_or(4, NonZeroUsize::get)
        .clamp(1, 16);
    let workers_u32 = u32::try_from(workers).unwrap_or(4);
    let base_cases = TOTAL_CASES / workers_u32;
    let extra_cases = TOTAL_CASES % workers_u32;

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for idx in 0..workers_u32 {
            let cases = base_cases + u32::from(idx < extra_cases);
            if cases == 0 {
                continue;
            }
            let handle = thread::Builder::new()
                .name(format!("journal-retention-prop-{idx}"))
                .spawn_scoped(scope, move || {
                    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
                        cases,
                        ..ProptestConfig::default()
                    });
                    runner.run(
                        &(0u64..16, prop::collection::vec(step(), 1..14)),
                        |(window, steps)| verify_pruned_and_full_agree(window, steps),
                    )
                })
                .unwrap();
            handles.push(handle);
        }
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
    });
}
