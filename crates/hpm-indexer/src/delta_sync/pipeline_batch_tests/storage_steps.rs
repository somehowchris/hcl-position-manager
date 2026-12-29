//! Stops a sync after every single write to disk, as a crash and as an error the process survives.
//!
//! Whatever the stop left behind, the next sync must end where an undisturbed one ends: on the same
//! branch and on one that replaced it, with every pool it created readable by later refreshes.

use super::*;
use alloy_primitives::I256;
use hpm_protocols::abi::pendle as pendle_abi;
use std::path::Path;
use tempfile::TempDir;

const FACTORY_PENDLE: Address = address!("81E80A50E56d10C501fF17B5Fe2F662bd9EA4590");
const ROUTER: Address = address!("9B0000000000000000000000000000000000000B");
/// Deployed on the old branch only, and on the new branch only. A market is refreshed through the
/// router its refresh binding names, and no pool of the base snapshot has such a binding.
const OLD_MARKET: Address = address!("9C00000000000000000000000000000000000001");
const NEW_MARKET: Address = address!("9C00000000000000000000000000000000000002");
const WAD: u128 = 1_000_000_000_000_000_000;

type Branch = Vec<TestBlock>;

struct World {
    rpc: Arc<RwLock<TestRpc>>,
    client: ErpcClient,
    /// Blocks 1000 to 1007, and the branch that leaves them after block 1002.
    old: Branch,
    new: Branch,
    base: PoolSnapshot,
}

fn market_answers(rpc: &mut TestRpc, block: B256, market: Address, step: u64) {
    let answer = [
        (
            market,
            pendle_abi::readTokensCall {}.abi_encode(),
            (T0, T1, T_SHARE).abi_encode(),
        ),
        (
            market,
            pendle_ext::readStateCall { router: ROUTER }.abi_encode(),
            pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
                totalPt: I256::try_from(WAD * u128::from(step)).unwrap(),
                totalSy: I256::try_from(WAD * 3).unwrap(),
                totalLp: I256::try_from(WAD).unwrap(),
                treasury: Address::repeat_byte(0xFE),
                scalarRoot: I256::try_from(50 * WAD).unwrap(),
                expiry: U256::from(1_790_000_000u64),
                lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
                reserveFeePercent: U256::from(80u64),
                lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
            }),
        ),
        (
            T0,
            pendle_abi::exchangeRateCall {}.abi_encode(),
            WAD.abi_encode(),
        ),
    ];
    for (target, call, output) in answer {
        rpc.answer(block, target, call, output);
    }
}

impl World {
    async fn new() -> Self {
        let genesis = TestBlock {
            number: 1_000,
            hash: keccak256(b"steps_1000"),
            parent_hash: keccak256(b"steps_999"),
            timestamp: 1_750_000_000,
        };
        let (base, v4_key) = build_five_family_snapshot(&genesis);
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        let mut rpc = TestRpc::default();
        for market in [OLD_MARKET, NEW_MARKET] {
            rpc.set_code(market);
        }
        let mut extend = |branch: &mut Branch, name: &str, market: Address, deployed_at: u64| {
            for number in branch.last().unwrap().number + 1..=1_007 {
                let parent = branch.last().unwrap();
                let block = TestBlock {
                    number,
                    hash: keccak256(format!("{name}_{number}")),
                    parent_hash: parent.hash,
                    timestamp: parent.timestamp + 2,
                };
                let step = number - 1_000 + u64::from(name == "new") * 10;
                seed_five_family_block(&mut rpc, &block, step, v4_id);
                if number >= deployed_at {
                    market_answers(&mut rpc, block.hash, market, step);
                }
                if number == deployed_at {
                    rpc.logs.push(TestLog {
                        block_number: number,
                        block_hash: block.hash,
                        tx_index: 1,
                        log_index: 1,
                        address: FACTORY_PENDLE,
                        topics: vec![
                            pendle_abi::CreateNewMarket::SIGNATURE_HASH,
                            B256::left_padding_from(market.as_slice()),
                            B256::left_padding_from(T1.as_slice()),
                        ],
                        data: [50 * WAD, WAD, 1_000_000_000_000_000].abi_encode(),
                    });
                }
                branch.push(block);
            }
        };
        let mut old = vec![genesis];
        extend(&mut old, "old", OLD_MARKET, 1_005);
        let mut new = old[..3].to_vec();
        extend(&mut new, "new", NEW_MARKET, 1_004);
        for block in old.iter().chain(&new) {
            rpc.put_block(block.clone());
        }
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        Self {
            rpc,
            client,
            old,
            new,
            base,
        }
    }

    fn set_canonical(&self, branch: &Branch) {
        let mut rpc = self.rpc.write();
        for block in branch {
            rpc.put_block(block.clone());
        }
    }

    async fn sync(
        &self,
        store: &IndexerStore,
        mode: NonLogRefreshMode,
        target: u64,
    ) -> Result<DeltaSyncReport, IndexerError> {
        let mut engine = DeltaSyncEngine::new(&self.client, store, DeltaSyncConfig::default())
            .with_non_log_refresh_mode(mode)
            .with_watched_factories(vec![WatchedFactory {
                address: FACTORY_PENDLE,
                pool_kind: PoolKindTag::Pendle,
            }]);
        engine.pendle_router_addr = Some(ROUTER);
        engine.sync_to_block(Chain::Base, target).await
    }

    /// Syncs to where the stopped sync was going and then one block more, which also catches up on
    /// watermarks that a stop left behind.
    async fn recovers(
        &self,
        store: &IndexerStore,
        mode: NonLogRefreshMode,
        expected: &(Vec<u8>, String),
        context: &str,
    ) {
        for target in [1_006, 1_007] {
            let report = self.sync(store, mode, target).await;
            assert!(report.is_ok(), "{context}, to {target}: {report:?}");
        }
        let (snapshot, records) = durable_state(store);
        assert_eq!(records, expected.1, "{context}");
        assert!(snapshot == expected.0, "{context}: another snapshot");
    }
}

fn copy_files(from: &Path) -> TempDir {
    let to = TempDir::new().unwrap();
    std::fs::create_dir_all(to.path().join("snapshots")).unwrap();
    for folder in ["", "snapshots"] {
        for entry in std::fs::read_dir(from.join(folder)).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let name = path.file_name().unwrap();
                std::fs::copy(&path, to.path().join(folder).join(name)).unwrap();
            }
        }
    }
    to
}

/// Everything a sync leaves that later syncs build on.
fn durable_state(store: &IndexerStore) -> (Vec<u8>, String) {
    let chain = Chain::Base;
    let snapshot = store.active_snapshot(chain).unwrap();
    let journal_tip = store.journal().latest_block(chain).unwrap().unwrap();
    assert_eq!(journal_tip.block_hash, snapshot.header.block_hash);
    let bindings = store.load_all_refresh_meta(chain).unwrap();
    let markets: Vec<_> = snapshot
        .pendle
        .addresses
        .iter()
        .map(|market| (*market, bindings.get(&market.to_address()).copied()))
        .collect();
    let mut pools: Vec<_> = store
        .load_discovered_pools(chain)
        .unwrap()
        .iter()
        .map(|pool| format!("{pool:?}"))
        .collect();
    pools.sort();
    let records = format!(
        "{markets:?}\n{pools:#?}\n{:#?}\n{:?}",
        store.load_factory_creations(chain).unwrap(),
        store.get_factory_watermark(chain, FACTORY_PENDLE).unwrap(),
    );
    (snapshot.to_rkyv_bytes().unwrap().into_vec(), records)
}

/// No record may describe a block above the journal tip once a store is opened again.
fn assert_no_orphans(store: &IndexerStore, context: &str) {
    let chain = Chain::Base;
    let tip = store.journal().latest_block(chain).unwrap().unwrap();
    let watermark = store.get_factory_watermark(chain, FACTORY_PENDLE).unwrap();
    assert!(
        watermark.is_none_or(|block| block <= tip.block_number),
        "{context}: watermark {watermark:?} above {}",
        tip.block_number
    );
    for creation in store.load_factory_creations(chain).unwrap() {
        assert!(creation.block_number <= tip.block_number, "{context}");
    }
    let known = store.active_snapshot(chain).unwrap();
    for pool in store.load_discovered_pools(chain).unwrap() {
        let is_known = matches!(
            pool.seed,
            crate::ArchivedPoolSeedPayload::Pendle { market, .. }
                if known.pendle.addresses.contains(&market)
        );
        assert!(is_known, "{context}: {pool:?}");
    }
}

/// Starts from `files`, syncs along `first` and stops after every write in turn. Then syncs along
/// each branch, with the same process and from the files of a crash.
async fn stop_after_every_write(
    world: &World,
    mode: NonLogRefreshMode,
    files: &Path,
    first: &Branch,
) -> usize {
    let mut expected = Vec::new();
    for branch in [&world.old, &world.new] {
        world.set_canonical(branch);
        let clean = copy_files(files);
        let store = IndexerStore::open(clean.path()).unwrap();
        for target in [1_006, 1_007] {
            world.sync(&store, mode, target).await.unwrap();
        }
        expected.push((branch, durable_state(&store)));
    }
    let mut writes = 0;
    loop {
        for (branch, expected) in &expected {
            let context = format!("{mode:?}, stopped after write {}", writes + 1);
            let running = copy_files(files);
            let crashed = TempDir::new().unwrap();
            let store = IndexerStore::open(running.path()).unwrap();
            *store.stop_after_writes.lock() = Some((writes + 1, crashed.path().to_path_buf()));
            world.set_canonical(first);
            let _ = world.sync(&store, mode, 1_006).await;
            if store.stop_after_writes.lock().take().is_some() {
                return writes;
            }

            world.set_canonical(branch);
            world.recovers(&store, mode, expected, &context).await;

            // A snapshot is two files. The second one may still be the one from before.
            let half_written = copy_files(crashed.path());
            let latest = Path::new("snapshots/latest-chain-8453.rkyv");
            std::fs::copy(files.join(latest), half_written.path().join(latest)).unwrap();
            for (crashed, when) in [(crashed, "after"), (half_written, "inside")] {
                let context = format!("{context}, crash {when} the write");
                let store = IndexerStore::open(crashed.path()).unwrap();
                assert_no_orphans(&store, &context);
                world.recovers(&store, mode, expected, &context).await;
                assert_no_orphans(&store, &context);
            }
        }
        writes += 1;
    }
}

#[tokio::test]
async fn a_stop_between_any_two_writes_is_harmless_with_windows() {
    a_stop_between_any_two_writes_is_harmless(NonLogRefreshMode::PublishedBlockOnly).await;
}

#[tokio::test]
async fn a_stop_between_any_two_writes_is_harmless_per_block() {
    a_stop_between_any_two_writes_is_harmless(NonLogRefreshMode::EveryBlock).await;
}

async fn a_stop_between_any_two_writes_is_harmless(mode: NonLogRefreshMode) {
    let world = World::new().await;
    world.set_canonical(&world.old);
    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    store
        .publish_snapshot(Chain::Base, world.base.clone())
        .unwrap();
    world.sync(&store, mode, 1_003).await.unwrap();
    drop(store);
    // A window or a run of blocks that creates a pool: records, journal, watermarks, files.
    let commit = stop_after_every_write(&world, mode, dir.path(), &world.old).await;
    assert!(commit >= 5, "{mode:?}: only {commit} writes");

    world.set_canonical(&world.old);
    let store = IndexerStore::open(dir.path()).unwrap();
    world.sync(&store, mode, 1_006).await.unwrap();
    drop(store);
    // A rollback, then the same on the new branch.
    let rollback = stop_after_every_write(&world, mode, dir.path(), &world.new).await;
    assert!(rollback >= commit + 4, "{mode:?}: only {rollback} writes");
}

/// A crash right after the journal commit restores the new pool from the journal alone. Its router
/// must already be on disk then, or no later refresh can read the pool and every sync fails.
#[tokio::test]
async fn a_pool_restored_from_the_journal_after_a_crash_can_be_refreshed() {
    let world = World::new().await;
    for mode in [
        NonLogRefreshMode::PublishedBlockOnly,
        NonLogRefreshMode::EveryBlock,
    ] {
        let mut restored = 0;
        for stop in 1.. {
            let running = TempDir::new().unwrap();
            let crashed = TempDir::new().unwrap();
            let store = IndexerStore::open(running.path()).unwrap();
            store
                .publish_snapshot(Chain::Base, world.base.clone())
                .unwrap();
            world.set_canonical(&world.old);
            world.sync(&store, mode, 1_003).await.unwrap();
            *store.stop_after_writes.lock() = Some((stop, crashed.path().to_path_buf()));
            let _ = world.sync(&store, mode, 1_006).await;
            if store.stop_after_writes.lock().take().is_some() {
                break;
            }

            let store = IndexerStore::open(crashed.path()).unwrap();
            let snapshot = store.active_snapshot(Chain::Base).unwrap();
            let market = AddressBytes::from(OLD_MARKET);
            if !snapshot.pendle.addresses.contains(&market) {
                continue;
            }
            restored += 1;
            let context = format!("{mode:?}, crash after write {stop}");
            let next = world.sync(&store, mode, 1_007).await;
            assert!(next.is_ok(), "{context}: {next:?}");
            let bindings = store.load_all_refresh_meta(Chain::Base).unwrap();
            assert!(bindings.contains_key(&OLD_MARKET), "{context}");
        }
        assert!(restored > 0, "{mode:?}: no crash restored the pool");
    }
}
