//! Differential tests of [`NonLogRefreshMode::PublishedBlockOnly`] against
//! [`NonLogRefreshMode::EveryBlock`].
//!
//! The per-block mode, stepped one block at a time, gives the reference snapshot of every block. The
//! mode under test may publish, archive or recover a snapshot only if it equals the reference of the
//! very block named in its header.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::large_futures,
    clippy::missing_assert_message,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration test harness over a deterministic mock chain"
)]

mod published_window;

mod support;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{Chain, ProtocolId};
use hpm_indexer::{
    BalancerVaultBinding, DeltaSyncConfig, DeltaSyncEngine, DeltaSyncReport, HubTokenClass,
    HydrationConfig, HydrationRequest, HydrationStrictness, IndexerError, IndexerStore,
    NonLogRefreshMode, PoolSeed, TickHydrationMode, TokenSeed, WatchedFactory,
    compute_univ4_pool_id, hydrate_pool_snapshot_with_store,
};
use hpm_pool_state::{
    AddressBytes, CustodyKind, HookPolicy, PoolFlags, PoolId, PoolKindTag, PoolSnapshot,
    PoolVenueMeta, ShiftedFlavor, SolidlyCurveKind, SubgraphFilterFlags, TokenFlags,
    VaultPauseState,
};
use hpm_protocols::amm_registry::venues_for_pool_kind;
use hpm_registry::ContractRegistry;
use hpm_rpc::ErpcClient;
use published_window::{self as world, BASE_BLOCK, ClientHandle, Faults, Net, Rng, State};
use tempfile::TempDir;

const CHAIN: Chain = Chain::Base;
const LOG_ONLY_PREFIX: &[u8] = b"HPM-AUX-8L\0";
use NonLogRefreshMode::{EveryBlock, PublishedBlockOnly, TouchedByLogsOnly};

fn test_concurrency() -> usize {
    std::thread::available_parallelism()
        .map_or(4, usize::from)
        .clamp(2, 8)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AncestorCache {
    Skip,
    Record,
}

fn block_on_local<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

/// Runs `worker` concurrently across `count` OS threads, each with a local `current_thread` Tokio
/// runtime so client and loopback server share one reactor without cross-thread wakeups or `Send`
/// HRTB bounds on borrowed async sync futures.
fn run_scoped_workers<T, W, Fut>(count: usize, worker: W) -> Vec<T>
where
    T: Send,
    W: Fn() -> Fut + Sync,
    Fut: Future<Output = T>,
{
    let count = count.max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..count)
            .map(|_| scope.spawn(|| block_on_local(worker())))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    })
}

/// One indexer data directory driven in one mode.
struct Node {
    dir: TempDir,
    store: IndexerStore,
    mode: NonLogRefreshMode,
    cadence: u64,
}

impl Node {
    fn new(fixture: &Fixture, mode: NonLogRefreshMode, cadence: u64) -> Self {
        let dir = TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        store
            .register_refresh_metadata_from_seeds(CHAIN, &fixture.seeds)
            .unwrap();
        store
            .publish_snapshot(CHAIN, fixture.initial.clone())
            .unwrap();
        Self {
            dir,
            store,
            mode,
            cadence,
        }
    }

    async fn sync(
        &self,
        client: &ErpcClient,
        target: u64,
    ) -> Result<DeltaSyncReport, IndexerError> {
        self.engine(client).sync_to_block(CHAIN, target).await
    }

    fn engine<'a>(&'a self, client: &'a ErpcClient) -> DeltaSyncEngine<'a> {
        let watch = |address, pool_kind| WatchedFactory { address, pool_kind };
        DeltaSyncEngine::new(client, &self.store, DeltaSyncConfig::default())
            .with_non_log_refresh_mode(self.mode)
            .with_snapshot_checkpoint_cadence_blocks(self.cadence)
            .with_watched_factories(vec![
                watch(world::FACTORY_V2, PoolKindTag::UniV2),
                watch(world::FACTORY_V3, PoolKindTag::UniV3),
                watch(world::FACTORY_AERO, PoolKindTag::AeroV2),
                watch(world::FACTORY_CURVE, PoolKindTag::CurveNg),
                watch(world::FACTORY_PENDLE, PoolKindTag::Pendle),
            ])
    }

    /// An independent node that starts from this one's files.
    fn copy(self) -> Copies {
        drop(self.store);
        Copies {
            dir: self.dir,
            cadence: self.cadence,
        }
    }

    fn active(&self) -> Arc<PoolSnapshot> {
        self.store.active_snapshot(CHAIN).unwrap()
    }

    /// Restarts the process: only what is on disk survives.
    fn reopen(self) -> Self {
        let Self {
            dir,
            store,
            mode,
            cadence,
        } = self;
        drop(store);
        let store = IndexerStore::open(dir.path()).unwrap();
        Self {
            dir,
            store,
            mode,
            cadence,
        }
    }

    /// Discovery state that decides which blocks a later run scans again.
    fn discovery(&self) -> String {
        let watermarks: Vec<_> = [
            world::FACTORY_V2,
            world::FACTORY_V3,
            world::FACTORY_AERO,
            world::FACTORY_CURVE,
            world::FACTORY_PENDLE,
        ]
        .map(|factory| self.store.get_factory_watermark(CHAIN, factory).unwrap())
        .into();
        let mut pools: Vec<_> = self
            .store
            .load_discovered_pools(CHAIN)
            .unwrap()
            .iter()
            .map(|pool| format!("{pool:?}"))
            .collect();
        pools.sort();
        let mut creations: Vec<_> = self
            .store
            .load_factory_creations(CHAIN)
            .unwrap()
            .iter()
            .map(|creation| format!("{creation:?}"))
            .collect();
        creations.sort();
        let mut meta: Vec<_> = self
            .store
            .load_all_refresh_meta(CHAIN)
            .unwrap()
            .into_iter()
            .map(|entry| format!("{entry:?}"))
            .collect();
        meta.sort();
        format!("{watermarks:?}\n{pools:#?}\n{creations:#?}\n{meta:#?}")
    }
}

/// Data directory of a stopped node, to start any number of identical nodes from.
struct Copies {
    dir: TempDir,
    cadence: u64,
}

impl Copies {
    fn start(&self, mode: NonLogRefreshMode) -> Node {
        let dir = TempDir::new().unwrap();
        copy_tree(self.dir.path(), dir.path());
        let store = IndexerStore::open(dir.path()).unwrap();
        Node {
            dir,
            store,
            mode,
            cadence: self.cadence,
        }
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Seeds to run: `default` of them, or as many as `HPM_DIFFERENTIAL_CASES` asks for.
fn cases(default: u64) -> std::ops::Range<u64> {
    0..std::env::var("HPM_DIFFERENTIAL_CASES")
        .ok()
        .and_then(|cases| cases.parse().ok())
        .unwrap_or(default)
}

/// The snapshot as bytes. A column that is absent and one that is all zero mean the same; which of
/// the two is stored depends on whether a value was ever nonzero, not on the current state.
fn canonical(snapshot: &PoolSnapshot) -> Vec<u8> {
    let clear_01 = !snapshot.uni_v4.protocol_fee_01_ppm.is_empty()
        && snapshot
            .uni_v4
            .protocol_fee_01_ppm
            .iter()
            .all(|fee| *fee == 0);
    let clear_10 = !snapshot.uni_v4.protocol_fee_10_ppm.is_empty()
        && snapshot
            .uni_v4
            .protocol_fee_10_ppm
            .iter()
            .all(|fee| *fee == 0);
    if !clear_01 && !clear_10 {
        return snapshot.to_rkyv_bytes().unwrap().into_vec();
    }
    let mut snapshot = snapshot.clone();
    if clear_01 {
        snapshot.uni_v4.protocol_fee_01_ppm.clear();
    }
    if clear_10 {
        snapshot.uni_v4.protocol_fee_10_ppm.clear();
    }
    snapshot.to_rkyv_bytes().unwrap().into_vec()
}

/// What a new data directory reads at `block`: every pool, from its contracts.
async fn hydrate(net: &Net, client: &ErpcClient, block: B256) -> PoolSnapshot {
    let mut state = net.state(block);
    // An empty Pendle market is rejected.
    state.pendle.retain(|market| market.total_pt > 0);
    let (seeds, metas) = seeds(&state);
    let fee_caps = seeds
        .iter()
        .map(|seed| (seed.fee_cap_address().unwrap(), 20_000))
        .collect();
    let tokens = [
        (world::T0, CustodyKind::FungibleErc20),
        (world::T1, CustodyKind::FungibleErc20),
        (world::SHARE, CustodyKind::VaultShare),
    ]
    .map(|(address, custody_kind)| TokenSeed {
        address,
        decimals: 18,
        flags: TokenFlags::NONE,
        custody_kind,
        base_price_hint_e18: 1_000_000_000_000_000_000,
        hub_class: HubTokenClass::Hub,
    });
    let request = HydrationRequest {
        config: HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..HydrationConfig::new(CHAIN)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let header = net.header(block);
    let report = hydrate_pool_snapshot_with_store(client, &header, &request, None, Some(&metas))
        .await
        .unwrap();
    assert_eq!(
        report.hydrated_pools,
        seeds.len(),
        "{:?}",
        report.rejected_pools
    );
    Arc::unwrap_or_clone(report.snapshot)
}

struct Fixture {
    net: Arc<Net>,
    client: ClientHandle,
    genesis: B256,
    seeds: Vec<PoolSeed>,
    initial: PoolSnapshot,
    /// Reference snapshot of every block mined so far.
    reference: HashMap<B256, Vec<u8>>,
    /// Cached `EveryBlock(1)` copies at ancestor block hashes so forked branches skip re-syncing
    /// already-verified prefixes.
    ref_copies: HashMap<B256, Copies>,
}

impl Fixture {
    async fn new(seed: u64, logged: u64, pinned: u64) -> Self {
        let mut state = State::genesis(&mut Rng::new(seed), logged, pinned);
        // In every other history, pools are emptied, refilled and created empty.
        state.drain_percent = seed % 2 * 15;
        Self::with_state(state).await
    }

    async fn with_state(state: State) -> Self {
        let (net, genesis) = Net::new(state);
        net.set_head(genesis);
        let client = net.client().await;
        let (seeds, _) = seeds(&net.state(genesis));
        let initial = hydrate(&net, &client, genesis).await;
        let reference = HashMap::from([(genesis, canonical(&initial))]);
        Self {
            net,
            client,
            genesis,
            seeds,
            initial,
            reference,
            ref_copies: HashMap::new(),
        }
    }

    /// Mines `count` blocks on `parent`, makes them canonical and records their references.
    async fn extend(&mut self, parent: B256, count: u64, fork: u64, creations: u64) -> Vec<B256> {
        self.extend_inner(parent, count, fork, creations, AncestorCache::Skip)
            .await
    }

    /// Like [`Self::extend`], and also snapshots the `EveryBlock(1)` reference node at `parent`
    /// and every mined block so subsequent sibling branches start directly at their fork parent.
    async fn extend_recording_ancestors(
        &mut self,
        parent: B256,
        count: u64,
        fork: u64,
        creations: u64,
    ) -> Vec<B256> {
        self.extend_inner(parent, count, fork, creations, AncestorCache::Record)
            .await
    }

    async fn extend_inner(
        &mut self,
        parent: B256,
        count: u64,
        fork: u64,
        creations: u64,
        ancestors: AncestorCache,
    ) -> Vec<B256> {
        let mined = self.net.mine(parent, count, fork, creations);
        let Some(&tip) = mined.last() else {
            self.net.set_head(parent);
            return mined;
        };
        self.net.set_head(tip);
        self.net.arm(Faults::default());

        let record_ancestors = ancestors == AncestorCache::Record;
        let (mut node, hashes): (Node, Vec<B256>) =
            if let Some(copies) = self.ref_copies.get(&parent) {
                (copies.start(EveryBlock), mined.clone())
            } else {
                let node = Node::new(self, EveryBlock, 1);
                if record_ancestors && !self.ref_copies.contains_key(&self.genesis) {
                    let copies = node.copy();
                    let next = copies.start(EveryBlock);
                    self.ref_copies.insert(self.genesis, copies);
                    (next, self.net.path_to(tip).into_iter().skip(1).collect())
                } else {
                    (node, self.net.path_to(tip).into_iter().skip(1).collect())
                }
            };

        let last_idx = hashes.len().saturating_sub(1);
        for (idx, hash) in hashes.into_iter().enumerate() {
            let header = self.net.header(hash);
            let report = node.sync(&self.client, header.block_number).await.unwrap();
            let state = self.net.state(hash);
            assert_matches_chain(&report.snapshot, &state);
            assert_eq!(switches(&report.snapshot, &state), state.liquid_pools());
            let bytes = canonical(&report.snapshot);
            assert_eq!(
                *self.reference.entry(hash).or_insert_with(|| bytes.clone()),
                bytes
            );
            if record_ancestors && !self.ref_copies.contains_key(&hash) {
                let copies = node.copy();
                if idx < last_idx {
                    node = copies.start(EveryBlock);
                    self.ref_copies.insert(hash, copies);
                } else {
                    self.ref_copies.insert(hash, copies);
                    break;
                }
            }
        }
        mined
    }

    /// Computes and verifies `EveryBlock(1)` reference snapshots for multiple already-mined
    /// branches in parallel, starting each branch from its cached parent copy.
    fn verify_branches_parallel(&mut self, branches: &[(B256, Vec<B256>)]) {
        if branches.is_empty() {
            return;
        }
        let workers = test_concurrency().min(branches.len());
        let cursor = AtomicUsize::new(0);
        let net_base = &self.net;
        let ref_copies = &self.ref_copies;
        let batches = run_scoped_workers(workers, || async {
            let net = net_base.fork_view();
            let client = net.client().await;
            let mut results = Vec::new();
            loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                let Some((parent, branch)) = branches.get(idx) else {
                    break;
                };
                let Some(&tip) = branch.last() else {
                    continue;
                };
                net.set_head(tip);
                net.arm(Faults::default());
                let node = ref_copies[parent].start(EveryBlock);
                for &hash in branch {
                    let header = net.header(hash);
                    let report = node.sync(&client, header.block_number).await.unwrap();
                    assert_matches_chain(&report.snapshot, &net.state(hash));
                    results.push((hash, canonical(&report.snapshot)));
                }
            }
            results
        });
        for batch in batches {
            for (hash, bytes) in batch {
                assert_eq!(
                    *self.reference.entry(hash).or_insert_with(|| bytes.clone()),
                    bytes
                );
            }
        }
    }

    fn number(&self, hash: B256) -> u64 {
        self.net.header(hash).block_number
    }

    fn assert_reference(&self, snapshot: &PoolSnapshot, context: &str) {
        let hash = snapshot.header.block_hash.to_b256();
        let expected = &self.reference[&hash];
        assert!(
            *expected == canonical(snapshot),
            "{context}: snapshot of block {} is not that block's state",
            snapshot.header.block_number
        );
    }

    /// Asserts that everything `node` would publish, now or after a restart, is a reference snapshot,
    /// and that every archive it keeps for a rollback is one too. Returns the restarted node.
    fn assert_durable(&self, node: Node, context: &str) -> Node {
        self.assert_reference(&node.active(), context);
        self.assert_archives(&node, context);
        let node = node.reopen();
        self.assert_reference(&node.active(), &format!("{context}, reopened"));
        self.assert_archives(&node, context);
        node
    }

    fn assert_archives(&self, node: &Node, context: &str) {
        for entry in std::fs::read_dir(node.store.snapshot_dir()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|kind| kind == "rkyv") {
                let snapshot = IndexerStore::load_snapshot_file(&path).unwrap();
                self.assert_reference(&snapshot, &format!("{context}, {}", path.display()));
            }
        }
        let journal = node.store.journal();
        let Some(tip) = journal.latest_block(CHAIN).unwrap() else {
            return;
        };
        for number in BASE_BLOCK..=tip.block_number {
            let Some(row) = journal.aux_delta_bytes(CHAIN, number).unwrap() else {
                continue;
            };
            assert!(
                number < tip.block_number || !row.starts_with(LOG_ONLY_PREFIX),
                "{context}: journal tip {number} was never refreshed"
            );
            let aux = IndexerStore::decode_auxiliary_delta_bytes(&row).unwrap();
            if let Some(swap) = aux.structural_swap {
                for archive in [swap.pre_block_snapshot_rkyv, swap.post_block_snapshot_rkyv] {
                    let snapshot = PoolSnapshot::from_rkyv_bytes(&archive).unwrap();
                    self.assert_reference(&snapshot, &format!("{context}, swap at {number}"));
                }
            }
        }
    }
}

fn seeds(state: &State) -> (Vec<PoolSeed>, BTreeMap<Address, PoolVenueMeta>) {
    let mut seeds = Vec::new();
    for pool in &state.uni_v2 {
        seeds.push(PoolSeed::UniV2 {
            address: pool.address,
            token0: world::T0,
            token1: world::T1,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        });
    }
    for pool in &state.uni_v3 {
        seeds.push(PoolSeed::UniV3 {
            address: pool.address,
            token0: world::T0,
            token1: world::T1,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: 0,
            expected_codehash: None,
        });
    }
    for pool in &state.aero_v2 {
        seeds.push(PoolSeed::AeroV2 {
            address: pool.address,
            token0: world::T0,
            token1: world::T1,
            curve_kind: SolidlyCurveKind::Volatile,
            fee_ppm: 3_000,
            expected_codehash: None,
        });
    }
    for pool in &state.aero_cl {
        seeds.push(PoolSeed::AeroCl {
            address: pool.address,
            token0: world::T0,
            token1: world::T1,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: 0,
            expected_codehash: None,
        });
    }
    for pool in &state.uni_v4 {
        seeds.push(PoolSeed::UniV4 {
            state_view: world::V4_VIEW,
            pool_manager: world::V4_MANAGER,
            pool_key: pool.key,
            hook_policy: HookPolicy::AllowlistedDeterministic(1),
            tick_window_words: 0,
            expected_codehash: None,
        });
    }
    for pool in &state.curve {
        seeds.push(PoolSeed::CurveNg {
            address: pool.address,
            coins: vec![world::T0, world::T1],
            expected_codehash: None,
        });
    }
    for pool in &state.balancer {
        seeds.push(PoolSeed::Balancer {
            address: pool.address,
            vault_binding: BalancerVaultBinding::V3 {
                vault: world::BALANCER_VAULT,
            },
            tokens: vec![world::T0, world::T1],
            expected_codehash: None,
        });
    }
    for market in &state.pendle {
        seeds.push(PoolSeed::Pendle {
            market: market.address,
            sy: world::T0,
            pt: world::T1,
            router: world::PENDLE_ROUTER,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        });
    }
    for vault in &state.vaults {
        seeds.push(PoolSeed::Erc4626 {
            vault: vault.address,
            asset: world::T0,
            share: world::SHARE,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        });
    }
    for pool in &state.smardex {
        seeds.push(PoolSeed::ShiftedCp {
            address: pool.address,
            token0: world::T0,
            token1: world::T1,
            flavor: ShiftedFlavor::SmardexFictitious,
            fee_ppm_01: 700,
            fee_ppm_10: 700,
            expected_codehash: None,
        });
    }
    let dynamic: BTreeSet<_> = state
        .aero_cl
        .iter()
        .filter(|pool| pool.dynamic)
        .map(|pool| pool.address)
        .collect();
    let metas = seeds
        .iter()
        .map(|seed| {
            let hooked = dynamic.contains(&seed.verification_address());
            let meta = venues_for_pool_kind(CHAIN, seed.kind_tag())
                .map(hpm_protocols::amm_registry::AmmVenueDescriptor::to_pool_venue_meta)
                .find(|meta| match seed.kind_tag() {
                    PoolKindTag::AeroCl => (meta.protocol_id == ProtocolId::AeroMetaDex) == hooked,
                    PoolKindTag::AeroV2 => meta.venue_anchor.to_address() == world::FACTORY_AERO,
                    _ => true,
                })
                .unwrap();
            (seed.fee_cap_address().unwrap(), meta)
        })
        .collect();
    (seeds, metas)
}

/// Checks the snapshot against the mock contracts themselves, so that both modes sharing a mistake
/// would still be caught.
fn assert_matches_chain(snapshot: &PoolSnapshot, state: &State) {
    let row = |addresses: &[AddressBytes], address: Address| {
        addresses
            .iter()
            .position(|known| known.to_address() == address)
            .unwrap()
    };
    let wide = |value: u128| U256::from(value);
    for pool in &state.uni_v2 {
        let at = row(&snapshot.uni_v2.addresses, pool.address);
        let stored = [snapshot.uni_v2.reserve0[at], snapshot.uni_v2.reserve1[at]];
        assert_eq!(stored, pool.reserves);
    }
    for pool in &state.uni_v3 {
        let at = row(&snapshot.uni_v3.addresses, pool.address);
        assert_eq!(snapshot.uni_v3.liquidity[at], pool.liquidity);
        assert_eq!(snapshot.uni_v3.tick[at], pool.tick);
    }
    for pool in &state.aero_v2 {
        let table = &snapshot.aero_v2;
        let at = row(&table.addresses, pool.address);
        assert_eq!(table.reserve0[at].to_u256(), wide(pool.reserves[0]));
        assert_eq!(table.fee_ppm[at], pool.fee_bps * 100);
    }
    for pool in &state.aero_cl {
        let table = &snapshot.aero_cl;
        let at = row(&table.addresses, pool.address);
        assert_eq!(table.sqrt_price_x96[at].to_u256(), wide(pool.sqrt_price));
        assert_eq!(table.fee_ppm[at], pool.fee_ppm);
        if pool.dynamic {
            assert_eq!(table.fee_cap_ppm[at], pool.cap_ppm);
        }
    }
    for pool in &state.uni_v4 {
        let table = &snapshot.uni_v4;
        let at = table.pool_keys.iter().position(|key| *key == pool.key);
        let at = at.unwrap();
        assert_eq!(table.clmm.liquidity[at], pool.liquidity);
        assert_eq!(table.dynamic_lp_fee_ppm[at], pool.lp_fee);
        let stored = table.protocol_fee_01_ppm.get(at).copied();
        assert_eq!(stored.unwrap_or_default(), pool.protocol_fee);
    }
    for pool in &state.curve {
        let table = &snapshot.curve_ng;
        let at = row(&table.addresses, pool.address);
        let start = usize::try_from(table.coin_range[at].start).unwrap();
        assert_eq!(table.balances[start].to_u256(), wide(pool.balances[0]));
        assert_eq!(table.stored_rates[start + 1].to_u256(), wide(pool.rates[1]));
        assert_eq!(table.fee[at], pool.fee);
    }
    for pool in &state.balancer {
        let table = &snapshot.balancer;
        let at = row(&table.addresses, pool.address);
        let start = usize::try_from(table.token_range[at].start).unwrap();
        assert_eq!(table.balances[start].to_u256(), wide(pool.balances[0]));
        assert_eq!(table.swap_fee_wad[at], pool.swap_fee);
    }
    for market in &state.pendle {
        let at = row(&snapshot.pendle.addresses, market.address);
        let stored = snapshot.pendle.total_pt[at];
        assert_eq!(u128::try_from(stored).unwrap(), market.total_pt);
    }
    for vault in &state.vaults {
        let table = &snapshot.erc4626;
        let at = row(&table.vault_addresses, vault.address);
        assert_eq!(table.total_assets[at].to_u256(), wide(vault.assets));
        assert_eq!(table.total_supply[at].to_u256(), wide(vault.supply));
        let stored = [table.entry_fee_bps[at], table.exit_fee_bps[at]];
        assert_eq!(stored, vault.spreads);
    }
    for pool in &state.smardex {
        let table = &snapshot.shifted_cp;
        let at = row(&table.addresses, pool.address);
        assert_eq!(table.real_r0[at].to_u256(), wide(pool.real[0]));
        let fictive = table.smardex_fictitious[at].unwrap();
        assert_eq!(fictive[1].to_u256(), wide(pool.fictive[1]));
        assert_eq!(u128::from(table.fee_ppm_01[at]), pool.fee + 200);
    }
}

fn pool_ids(snapshot: &PoolSnapshot) -> HashMap<Address, PoolId> {
    let mut ids = HashMap::new();
    for (addresses, pools) in [
        (&snapshot.uni_v2.addresses, &snapshot.uni_v2.pool_ids),
        (&snapshot.uni_v3.addresses, &snapshot.uni_v3.pool_ids),
        (&snapshot.pendle.addresses, &snapshot.pendle.pool_ids),
        (&snapshot.aero_v2.addresses, &snapshot.aero_v2.pool_ids),
        (&snapshot.aero_cl.addresses, &snapshot.aero_cl.pool_ids),
        (&snapshot.curve_ng.addresses, &snapshot.curve_ng.pool_ids),
        (&snapshot.balancer.addresses, &snapshot.balancer.pool_ids),
        (
            &snapshot.erc4626.vault_addresses,
            &snapshot.erc4626.pool_ids,
        ),
        (
            &snapshot.shifted_cp.addresses,
            &snapshot.shifted_cp.pool_ids,
        ),
    ] {
        let addresses = addresses.iter().map(|address| address.to_address());
        ids.extend(addresses.zip(pools.iter().copied()));
    }
    let v4 = &snapshot.uni_v4;
    let keys = v4.pool_keys.iter();
    ids.extend(
        keys.map(|key| world::v4_key(compute_univ4_pool_id(key).unwrap()))
            .zip(v4.clmm.pool_ids.iter().copied()),
    );
    ids
}

/// Whether each pool of [`State::liquid_pools`] is switched on in `snapshot`.
fn switches(snapshot: &PoolSnapshot, state: &State) -> BTreeMap<Address, bool> {
    let ids = pool_ids(snapshot);
    let is_on = |pool: &Address| snapshot.bitmaps.active_pools.contains(ids[pool].0);
    state
        .liquid_pools()
        .into_keys()
        .map(|pool| (pool, is_on(&pool)))
        .collect()
}

/// Random pools, logs, creations, tick lengths and window lengths, with restarts in between.
#[test]
fn random_histories_end_on_the_per_block_snapshot_at_every_tick() {
    let seeds: Vec<u64> = cases(8).collect();
    if seeds.is_empty() {
        return;
    }
    let workers = test_concurrency().min(seeds.len());
    let cursor = AtomicUsize::new(0);
    let _ = run_scoped_workers(workers, || async {
        loop {
            let idx = cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&seed) = seeds.get(idx) else {
                break;
            };
            let mut rng = Rng::new(seed);
            let mut fixture = Fixture::new(seed, rng.range(0, 2), rng.range(1, 2)).await;
            let blocks = rng.range(1, 45);
            let creations = [0, 5, 30][usize::try_from(rng.range(0, 2)).unwrap()];
            let chain = fixture.extend(fixture.genesis, blocks, 0, creations).await;
            let cadence = rng.range(1, 64);
            let mut node = Node::new(&fixture, PublishedBlockOnly, cadence);
            let mut per_block = Node::new(&fixture, EveryBlock, rng.range(1, 64));
            let mut tip = BASE_BLOCK;
            while tip < fixture.number(*chain.last().unwrap()) {
                tip = (tip + rng.range(1, 33)).min(BASE_BLOCK + blocks);
                let context = format!("seed {seed}, cadence {cadence}, tick to {tip}");
                let report = node.sync(&fixture.client, tip).await.unwrap();
                let expected = per_block.sync(&fixture.client, tip).await.unwrap();
                assert_eq!(report.synced_to_block, tip, "{context}");
                assert_eq!(report.blocks_applied, expected.blocks_applied, "{context}");
                assert_eq!(report.logs_processed, expected.logs_processed, "{context}");
                assert_eq!(report.uni_v2_updates, expected.uni_v2_updates, "{context}");
                assert_eq!(
                    format!("{:?}", report.factory_pool_creations),
                    format!("{:?}", expected.factory_pool_creations),
                    "{context}"
                );
                fixture.assert_reference(&report.snapshot, &context);
                fixture.assert_reference(&expected.snapshot, &context);
                let fresh = hydrate(
                    &fixture.net,
                    &fixture.client,
                    chain[usize::try_from(tip - BASE_BLOCK - 1).unwrap()],
                )
                .await;
                assert_eq!(
                    eligibility(&report.snapshot),
                    eligibility(&fresh),
                    "{context}"
                );
                assert_eq!(node.discovery(), per_block.discovery(), "{context}");
                node = fixture.assert_durable(node, &context);
                per_block = per_block.reopen();
            }
        }
    });
}

/// A node that has published `before` blocks and is about to sync `ahead` more.
struct Tick {
    fixture: Fixture,
    copies: Copies,
    tip: B256,
    /// Discovery state the per-block mode reaches at `tip`.
    discovery: String,
}

impl Tick {
    async fn new(seed: u64, before: u64, ahead: u64, cadence: u64) -> Self {
        Self::new_inner(seed, before, ahead, cadence, AncestorCache::Skip).await
    }

    async fn new_recording_ancestors(seed: u64, before: u64, ahead: u64, cadence: u64) -> Self {
        Self::new_inner(seed, before, ahead, cadence, AncestorCache::Record).await
    }

    async fn new_inner(
        seed: u64,
        before: u64,
        ahead: u64,
        cadence: u64,
        ancestors: AncestorCache,
    ) -> Self {
        let mut fixture = Fixture::new(seed, 1, 1).await;
        let chain = if ancestors == AncestorCache::Record {
            fixture
                .extend_recording_ancestors(fixture.genesis, before + ahead, 0, 25)
                .await
        } else {
            fixture.extend(fixture.genesis, before + ahead, 0, 25).await
        };
        let base = chain[usize::try_from(before).unwrap() - 1];
        let tip = *chain.last().unwrap();
        let node = Node::new(&fixture, PublishedBlockOnly, cadence);
        node.sync(&fixture.client, BASE_BLOCK + before)
            .await
            .unwrap();
        let per_block = Node::new(&fixture, EveryBlock, cadence);
        for target in [base, tip] {
            let target = fixture.number(target);
            per_block.sync(&fixture.client, target).await.unwrap();
        }
        let discovery = per_block.discovery();
        Self {
            fixture,
            copies: node.copy(),
            tip,
            discovery,
        }
    }

    fn target(&self) -> u64 {
        self.fixture.number(self.tip)
    }

    /// Number of requests an undisturbed sync makes.
    async fn requests(&self) -> u64 {
        self.fixture.net.arm(Faults::default());
        let node = self.copies.start(PublishedBlockOnly);
        self.finish_with(&self.fixture.net, &self.fixture.client, node, "undisturbed")
            .await;
        self.fixture.net.requests()
    }

    /// Syncs to the tip without faults on an isolated `(net, client)` pair and checks final state.
    async fn finish_with(&self, net: &Net, client: &ErpcClient, node: Node, context: &str) {
        net.arm(Faults::default());
        let report = node.sync(client, self.target()).await.unwrap();
        assert_eq!(report.snapshot.header.block_hash.to_b256(), self.tip);
        self.fixture.assert_reference(&report.snapshot, context);
        // After a failed read, a new pool may start from a later block than it did in the reference.
        assert_eq!(
            without_first_fee(&node.discovery()),
            without_first_fee(&self.discovery),
            "{context}"
        );
        self.fixture.assert_durable(node, context);
    }

    /// Creates a worker-local `(Net, ClientHandle)` forked from this tick and warms its
    /// `code_cache` to match `self.fixture.client` identically.
    async fn warmed_worker_client(&self) -> (Arc<Net>, ClientHandle) {
        let net = self.fixture.net.fork_view();
        net.set_head(self.tip);
        let client = net.client().await;
        net.arm(Faults::default());
        let warm = self.copies.start(PublishedBlockOnly);
        let _ = warm.sync(&client, self.target()).await.unwrap();
        (net, client)
    }
}

/// Window lengths that split a 7-block tick into one, two, three and seven windows.
const CADENCES: [u64; 4] = [64, 5, 3, 1];

#[test]
fn an_error_at_any_request_publishes_nothing_stale_and_the_next_tick_recovers() {
    let pairs: Vec<(u64, u64)> = cases(2)
        .flat_map(|seed| CADENCES.map(|cadence| (seed, cadence)))
        .collect();
    if pairs.is_empty() {
        return;
    }

    // Build all (seed, cadence) ticks concurrently.
    let setup_cursor = AtomicUsize::new(0);
    let setup_workers = test_concurrency().min(pairs.len());
    let mut built: Vec<_> = run_scoped_workers(setup_workers, || async {
        let mut local = Vec::new();
        loop {
            let idx = setup_cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(seed, cadence)) = pairs.get(idx) else {
                break;
            };
            let tick = Tick::new(100 + seed, 4, 7, cadence).await;
            let requests = tick.requests().await;
            local.push((idx, seed, cadence, tick, requests));
        }
        local
    })
    .into_iter()
    .flatten()
    .collect();
    built.sort_by_key(|(idx, _, _, _, _)| *idx);

    let mut work = Vec::new();
    let mut ticks = Vec::with_capacity(built.len());
    for (tick_idx, (_, seed, cadence, tick, requests)) in built.into_iter().enumerate() {
        ticks.push((seed, cadence, tick));
        for request in 0..requests {
            work.push((tick_idx, request));
        }
    }

    let failures: Vec<_> = ticks.iter().map(|_| AtomicUsize::new(0)).collect();
    let cursor = AtomicUsize::new(0);
    let workers = test_concurrency().min(work.len().max(1));
    let _ = run_scoped_workers(workers, || async {
        let mut cached: Option<(usize, Arc<Net>, ClientHandle)> = None;
        loop {
            let idx = cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(tick_idx, request)) = work.get(idx) else {
                break;
            };
            let (seed, cadence, tick) = &ticks[tick_idx];
            if cached.as_ref().is_none_or(|(id, _, _)| *id != tick_idx) {
                drop(cached.take());
                let (net, client) = tick.warmed_worker_client().await;
                cached = Some((tick_idx, net, client));
            }
            let (_, net, client) = cached.as_ref().unwrap();
            let context = format!("seed {seed}, cadence {cadence}, error at request {request}");
            let node = tick.copies.start(PublishedBlockOnly);
            net.arm(Faults {
                fail_request: Some(request),
                ..Faults::default()
            });
            match node.sync(client, tick.target()).await {
                // Only a block before the target may be unreadable: the window ended at another one,
                // or new pools were read at another one.
                Ok(report) => {
                    let unread = net.failed_block();
                    assert!(
                        unread.is_some_and(|block| block < tick.target()),
                        "{context}: the error was swallowed, at {unread:?}"
                    );
                    assert_eq!(report.snapshot.header.block_hash.to_b256(), tick.tip);
                    tick.fixture.assert_reference(&report.snapshot, &context);
                }
                Err(_) => {
                    let _ = failures[tick_idx].fetch_add(1, Ordering::Relaxed);
                }
            }
            let node = tick.fixture.assert_durable(node, &context);
            tick.finish_with(net, client, node, &context).await;
        }
    });
    for ((seed, cadence, _), failures) in ticks.iter().zip(&failures) {
        let failures = failures.load(Ordering::Relaxed);
        assert!(failures > 0, "seed {seed}, cadence {cadence}");
    }
}

#[test]
fn cancelling_at_any_request_publishes_nothing_stale_and_the_next_tick_recovers() {
    let pairs: Vec<(u64, u64)> = cases(1)
        .flat_map(|seed| CADENCES.map(|cadence| (seed, cadence)))
        .collect();
    if pairs.is_empty() {
        return;
    }

    let setup_cursor = AtomicUsize::new(0);
    let setup_workers = test_concurrency().min(pairs.len());
    let mut built: Vec<_> = run_scoped_workers(setup_workers, || async {
        let mut local = Vec::new();
        loop {
            let idx = setup_cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(seed, cadence)) = pairs.get(idx) else {
                break;
            };
            let tick = Tick::new(200 + seed, 4, 7, cadence).await;
            let requests = tick.requests().await;
            local.push((idx, seed, cadence, tick, requests));
        }
        local
    })
    .into_iter()
    .flatten()
    .collect();
    built.sort_by_key(|(idx, _, _, _, _)| *idx);

    let mut work = Vec::new();
    let mut ticks = Vec::with_capacity(built.len());
    for (tick_idx, (_, seed, cadence, tick, requests)) in built.into_iter().enumerate() {
        ticks.push((seed, cadence, tick));
        for request in 0..requests {
            work.push((tick_idx, request));
        }
    }

    let cursor = AtomicUsize::new(0);
    let workers = test_concurrency().min(work.len().max(1));
    let _ = run_scoped_workers(workers, || async {
        let mut cached: Option<(usize, Arc<Net>, ClientHandle)> = None;
        loop {
            let idx = cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(tick_idx, request)) = work.get(idx) else {
                break;
            };
            let (seed, cadence, tick) = &ticks[tick_idx];
            if cached.as_ref().is_none_or(|(id, _, _)| *id != tick_idx) {
                drop(cached.take());
                let (net, client) = tick.warmed_worker_client().await;
                cached = Some((tick_idx, net, client));
            }
            let (_, net, client) = cached.as_ref().unwrap();
            let context = format!("seed {seed}, cadence {cadence}, cancelled at {request}");
            let node = tick.copies.start(PublishedBlockOnly);
            net.arm(Faults {
                hang_request: Some(request),
                ..Faults::default()
            });
            tokio::select! {
                report = node.sync(client, tick.target()) => {
                    panic!("{context}: finished without the hung response: {report:?}")
                }
                () = net.hung.notified() => {}
            }
            // The same process goes on: nothing half-applied may be left in memory either.
            tick.fixture.assert_reference(&node.active(), &context);
            if request % 2 == 0 {
                tick.finish_with(net, client, node, &context).await;
            } else {
                let node = tick.fixture.assert_durable(node, &context);
                tick.finish_with(net, client, node, &context).await;
            }
        }
    });
}

/// The published chain is replaced from every possible fork point: inside a window, at its edges and
/// below it, by a shorter, an equal and a longer branch.
#[test]
fn a_reorg_at_any_offset_ends_on_the_per_block_snapshot() {
    for seed in cases(1) {
        let (mut fixture, genesis, old) = block_on_local(async {
            // An odd seed, so that pools are drained and funded below, at and above the fork.
            let mut fixture = Fixture::new(301 + 2 * seed, 1, 1).await;
            let genesis = fixture.genesis;
            let old = fixture.extend_recording_ancestors(genesis, 11, 0, 20).await;
            (fixture, genesis, old)
        });

        // Sync the 4 cadences x 2 modes on the initial chain concurrently.
        let pub_jobs: Vec<(usize, usize, u64, NonLogRefreshMode)> = CADENCES
            .into_iter()
            .enumerate()
            .flat_map(|(cadence_idx, cadence)| {
                [PublishedBlockOnly, EveryBlock]
                    .into_iter()
                    .enumerate()
                    .map(move |(mode_idx, mode)| (cadence_idx, mode_idx, cadence, mode))
            })
            .collect();
        let pub_cursor = AtomicUsize::new(0);
        let pub_workers = test_concurrency().min(pub_jobs.len());
        let mut pub_results: Vec<_> = run_scoped_workers(pub_workers, || async {
            let net = fixture.net.fork_view();
            let client = net.client().await;
            let mut local = Vec::new();
            loop {
                let idx = pub_cursor.fetch_add(1, Ordering::Relaxed);
                let Some(&(cadence_idx, mode_idx, cadence, mode)) = pub_jobs.get(idx) else {
                    break;
                };
                let node = Node::new(&fixture, mode, cadence);
                for target in [BASE_BLOCK + 4, BASE_BLOCK + 11] {
                    node.sync(&client, target).await.unwrap();
                }
                local.push((cadence_idx, mode_idx, cadence, node.copy()));
            }
            local
        })
        .into_iter()
        .flatten()
        .collect();
        pub_results.sort_by_key(|(c, m, _, _)| (*c, *m));
        let mut published: Vec<(u64, Vec<Copies>)> = CADENCES
            .into_iter()
            .map(|cadence| (cadence, Vec::with_capacity(2)))
            .collect();
        for (cadence_idx, _, _, copy) in pub_results {
            published[cadence_idx].1.push(copy);
        }

        // For each offset, all 3 tested lengths share the same `(parent, fork = 1 + offset)` so
        // the shorter branches are exact prefixes of the longest (`14 - offset`) branch. Mine the
        // longest branch once per offset and compute all references in parallel from cached
        // ancestor copies.
        let parents: Vec<B256> = std::iter::once(genesis).chain(old).collect();
        let mut branch_specs = Vec::with_capacity(11);
        let mut reorg_cases = Vec::with_capacity(33 * CADENCES.len());
        for (offset, parent) in (0u64..11).zip(parents) {
            let max_len = 14 - offset;
            let full_branch = fixture.net.mine(parent, max_len, 1 + offset, 20);
            for length in [11 - offset, 14 - offset, (11 - offset).div_ceil(2)] {
                let tip = full_branch[usize::try_from(length).unwrap() - 1];
                for cadence_idx in 0..published.len() {
                    reorg_cases.push((offset, parent, length, tip, cadence_idx));
                }
            }
            branch_specs.push((parent, full_branch));
        }
        fixture.verify_branches_parallel(&branch_specs);

        let cursor = AtomicUsize::new(0);
        let workers = test_concurrency().min(reorg_cases.len().max(1));
        let _ = run_scoped_workers(workers, || async {
            let net = fixture.net.fork_view();
            let client = net.client().await;
            loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(&(offset, parent, length, tip, cadence_idx)) = reorg_cases.get(idx) else {
                    break;
                };
                let (cadence, copies) = &published[cadence_idx];
                let context = format!(
                    "seed {seed}, cadence {cadence}, fork at {offset}, {length} new blocks"
                );
                replace_branch_with(&fixture, &net, &client, copies, parent, tip, &context).await;
            }
        });
    }
}

async fn replace_branch_with(
    fixture: &Fixture,
    net: &Net,
    client: &ErpcClient,
    published: &[Copies],
    parent: B256,
    tip: B256,
    context: &str,
) {
    net.set_head(tip);
    net.arm(Faults::default());
    let target = fixture.number(tip);
    let node = published[0].start(PublishedBlockOnly);
    let report = node.sync(client, target).await.unwrap();
    assert_eq!(report.snapshot.header.block_hash.to_b256(), tip);
    fixture.assert_reference(&report.snapshot, context);
    let recovery = report.reorg_recovery.as_ref().unwrap();
    assert!(recovery.common_ancestor_block <= fixture.number(parent));
    let row = node
        .store
        .journal()
        .aux_delta_bytes(CHAIN, recovery.common_ancestor_block)
        .unwrap()
        .unwrap();
    assert!(!row.starts_with(LOG_ONLY_PREFIX), "{context}");

    let per_block = published[1].start(EveryBlock);
    per_block.sync(client, target).await.unwrap();
    assert_eq!(node.discovery(), per_block.discovery(), "{context}");
    fixture.assert_durable(node, context);

    // The rollback is durable before the new branch is read: fail right after it.
    let node = published[0].start(PublishedBlockOnly);
    net.arm(Faults {
        fail_request: Some(9),
        ..Faults::default()
    });
    let _ = node.sync(client, target).await;
    let node = fixture.assert_durable(node, context);
    net.arm(Faults::default());
    let report = node.sync(client, target).await.unwrap();
    fixture.assert_reference(&report.snapshot, context);
}

/// The chain switches while a tick is being read, before any of its requests.
#[test]
fn a_reorg_landing_at_any_request_publishes_nothing_stale() {
    let pairs: Vec<(u64, u64)> = cases(1)
        .flat_map(|seed| [64, 3].map(|cadence| (seed, cadence)))
        .collect();
    if pairs.is_empty() {
        return;
    }

    let setup_cursor = AtomicUsize::new(0);
    let setup_workers = test_concurrency().min(pairs.len());
    let mut built: Vec<_> = run_scoped_workers(setup_workers, || async {
        let mut local = Vec::new();
        loop {
            let idx = setup_cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(seed, cadence)) = pairs.get(idx) else {
                break;
            };
            let tick = Tick::new_recording_ancestors(400 + seed, 4, 7, cadence).await;
            let requests = tick.requests().await;
            local.push((idx, seed, cadence, tick, requests));
        }
        local
    })
    .into_iter()
    .flatten()
    .collect();
    built.sort_by_key(|(idx, _, _, _, _)| *idx);

    let mut work = Vec::new();
    let mut ticks = Vec::with_capacity(built.len());
    for (tick_idx, (_, seed, cadence, mut tick, requests)) in built.into_iter().enumerate() {
        let old = tick.fixture.net.path_to(tick.tip);
        // Fork points: below the published tip, at it, and inside the tick being read.
        let mut branch_specs = Vec::with_capacity(4);
        let mut depths = Vec::with_capacity(4);
        for depth in [9usize, 7, 4, 1] {
            let parent = old[old.len() - 1 - depth];
            let branch = tick
                .fixture
                .net
                .mine(parent, u64::try_from(depth).unwrap(), 1, 20);
            let new_tip = *branch.last().unwrap();
            let path = tick.fixture.net.path_to(new_tip);
            branch_specs.push((parent, branch));
            depths.push((depth, new_tip, path));
        }
        tick.fixture.verify_branches_parallel(&branch_specs);
        for depth_idx in 0..depths.len() {
            for request in 0..requests {
                work.push((tick_idx, depth_idx, request));
            }
        }
        ticks.push((seed, cadence, tick, depths));
    }

    let cursor = AtomicUsize::new(0);
    let workers = test_concurrency().min(work.len().max(1));
    let _ = run_scoped_workers(workers, || async {
        let mut cached: Option<(usize, Arc<Net>, ClientHandle)> = None;
        loop {
            let idx = cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(tick_idx, depth_idx, request)) = work.get(idx) else {
                break;
            };
            let (seed, cadence, tick, depths) = &ticks[tick_idx];
            let (depth, new_tip, path) = &depths[depth_idx];
            if cached.as_ref().is_none_or(|(id, _, _)| *id != tick_idx) {
                drop(cached.take());
                let (net, client) = tick.warmed_worker_client().await;
                cached = Some((tick_idx, net, client));
            }
            let (_, net, client) = cached.as_ref().unwrap();
            let context = format!(
                "seed {seed}, cadence {cadence}, depth {depth}, reorg at request {request}"
            );
            net.set_head(tick.tip);
            let node = tick.copies.start(PublishedBlockOnly);
            net.arm(Faults {
                reorg_at: Some((request, path.clone())),
                serves_orphans: request % 2 == 0,
                ..Faults::default()
            });
            if let Ok(report) = node.sync(client, tick.target()).await {
                tick.fixture.assert_reference(&report.snapshot, &context);
            }
            let node = tick.fixture.assert_durable(node, &context);
            net.set_head(*new_tip);
            net.arm(Faults::default());
            let report = node.sync(client, tick.target()).await;
            let report = report.unwrap();
            assert_eq!(report.snapshot.header.block_hash.to_b256(), *new_tip);
            tick.fixture.assert_reference(&report.snapshot, &context);
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tick_reads_pinned_state_only_at_the_blocks_it_publishes() {
    let mut fixture = Fixture::new(500, 1, 2).await;
    fixture.extend(fixture.genesis, 130, 0, 0).await;
    let node = Node::new(&fixture, PublishedBlockOnly, 64);
    let mut requests = Vec::new();
    for (target, windows) in [
        (1_001, vec![1_001]),
        (1_031, vec![1_031]),
        // Behind by more than one window: the short one comes first. A planned window is 56 blocks at
        // most, so that one ending later still has no more than 64.
        (1_130, vec![1_074, 1_130]),
    ] {
        fixture.net.arm(Faults::default());
        let report = node.sync(&fixture.client, target).await.unwrap();
        fixture.assert_reference(&report.snapshot, "tick");
        let pinned: Vec<_> = fixture.net.pinned_blocks().into_iter().collect();
        assert_eq!(pinned, windows);
        requests.push(fixture.net.requests());
    }
    // Headers aside, thirty blocks cost what one block costs.
    assert_eq!(requests[1] - 29, requests[0]);
}

/// A block whose pinned state can never be read stops the per-block mode for good. Here it only
/// matters while it is the target itself, wherever it sits in the backlog.
#[test]
fn repeated_failures_do_not_stall_progress() {
    let (fixture, chain) = block_on_local(async {
        let mut fixture = Fixture::new(600, 1, 1).await;
        let chain = fixture.extend(fixture.genesis, 24, 0, 0).await;
        (fixture, chain)
    });
    let mut jobs = Vec::with_capacity(4 * 20);
    for cadence in [64u64, 8, 3, 1] {
        for (bad, &unreadable) in chain[..20].iter().enumerate() {
            jobs.push((cadence, bad, unreadable));
        }
    }
    let cursor = AtomicUsize::new(0);
    let workers = test_concurrency().min(jobs.len().max(1));
    let _ = run_scoped_workers(workers, || async {
        let net = fixture.net.fork_view();
        let client = net.client().await;
        loop {
            let idx = cursor.fetch_add(1, Ordering::Relaxed);
            let Some(&(cadence, bad, unreadable)) = jobs.get(idx) else {
                break;
            };
            let context = format!("cadence {cadence}, block {bad} unreadable");
            let faults = || Faults {
                unreadable_blocks: BTreeSet::from([unreadable]),
                ..Faults::default()
            };
            let node = Node::new(&fixture, PublishedBlockOnly, cadence);
            // The worker was down while `chain[..20]` was mined, then ticks once per new block.
            let mut failures = 0u64;
            for target in BASE_BLOCK + 20..=BASE_BLOCK + 24 {
                net.arm(faults());
                match node.sync(&client, target).await {
                    Ok(report) => {
                        assert_eq!(report.synced_to_block, target, "{context}");
                        fixture.assert_reference(&report.snapshot, &context);
                    }
                    Err(_) => failures += 1,
                }
            }
            assert_eq!(
                node.active().header.block_number,
                BASE_BLOCK + 24,
                "{context}"
            );
            // Only the first target is ever that block.
            assert_eq!(failures, u64::from(bad == 19), "{context}");
            fixture.assert_durable(node, &context);
        }
    });

    // Every tick of an outage fails; the first good one publishes the whole backlog.
    block_on_local(async {
        let net = fixture.net.fork_view();
        let client = net.client().await;
        let node = Node::new(&fixture, PublishedBlockOnly, 64);
        for target in BASE_BLOCK + 1..BASE_BLOCK + 24 {
            net.arm(Faults {
                unreadable_blocks: chain.iter().copied().collect(),
                ..Faults::default()
            });
            node.sync(&client, target).await.unwrap_err();
            assert_eq!(node.active().header.block_number, BASE_BLOCK);
        }
        net.arm(Faults::default());
        let report = node.sync(&client, BASE_BLOCK + 24).await.unwrap();
        assert_eq!(report.blocks_applied, 24);
        fixture.assert_reference(&report.snapshot, "after the outage");
    });
}

/// Single reads that revert inside a good response, at random blocks and contracts. Such a pool
/// keeps its last values but is switched off, so the comparison is: the same pools are switched off
/// in both modes, and every pool still switched on holds the state of the block.
#[test]
fn reverting_reads_switch_off_the_same_pools_and_leave_no_stale_pool_on() {
    let seeds: Vec<u64> = cases(6).collect();
    let switched_off: usize = if seeds.is_empty() {
        0
    } else {
        let workers = test_concurrency().min(seeds.len());
        let cursor = AtomicUsize::new(0);
        run_scoped_workers(workers, || async {
            let mut local_switched_off = 0usize;
            loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(&seed) = seeds.get(idx) else {
                    break;
                };
                let mut rng = Rng::new(700 + seed);
                let mut fixture = Fixture::new(700 + seed, 1, 3).await;
                let chain = fixture.extend(fixture.genesis, 24, 0, 0).await;
                // An ERC-4626 vault, Curve or Balancer pool that fails its required reads fails the
                // sync, in both modes; the other families switch the pool off.
                let state = fixture.net.state(fixture.genesis);
                let targets: Vec<_> = (state.aero_cl.iter().map(|pool| pool.address))
                    .chain(state.smardex.iter().map(|pool| pool.address))
                    .chain([world::V4_VIEW, world::FACTORY_AERO])
                    .collect();
                let mut reverting = BTreeSet::new();
                for hash in &chain {
                    for target in &targets {
                        if rng.chance(30) {
                            reverting.insert((*hash, *target));
                        }
                    }
                }
                fixture.net.arm(Faults {
                    reverting,
                    ..Faults::default()
                });
                let cadence = rng.range(2, 12);
                let node = Node::new(&fixture, PublishedBlockOnly, cadence);
                let per_block = Node::new(&fixture, EveryBlock, cadence);
                let mut tip = BASE_BLOCK;
                while tip < BASE_BLOCK + 24 {
                    tip = (tip + rng.range(1, 9)).min(BASE_BLOCK + 24);
                    node.sync(&fixture.client, tip).await.unwrap();
                    per_block.sync(&fixture.client, tip).await.unwrap();
                    let (snapshot, expected) = (node.active(), per_block.active());
                    let context = format!("seed {seed}, cadence {cadence}, block {tip}");
                    let active = |snapshot: &PoolSnapshot| snapshot.bitmaps.active_pools.clone();
                    assert_eq!(active(&snapshot), active(&expected), "{context}");
                    let mut state = fixture.net.state(snapshot.header.block_hash.to_b256());
                    let on = switches(&snapshot, &state);
                    local_switched_off += on.values().filter(|on| !**on).count();
                    state.retain_pools(|pool| on[&pool]);
                    assert_matches_chain(&snapshot, &state);
                }
            }
            local_switched_off
        })
        .into_iter()
        .sum()
    };
    assert!(switched_off > 20, "only {switched_off} pools were off");
}

/// Pools that lose all their liquidity and get it back, and single optional reads that fail once or
/// for good, in both modes. The mock contracts are the reference: at every published block a pool is
/// switched on exactly when it holds liquidity and could be read, and then it holds the state of that
/// very block.
#[test]
fn a_pool_is_on_exactly_when_the_published_block_has_it_liquid_and_readable() {
    let seeds: Vec<u64> = cases(12).collect();
    let cursor = AtomicUsize::new(0);
    let workers = test_concurrency().min(seeds.len());
    let counts = run_scoped_workers(workers, || async {
        let mut counts = [0u32; 3];
        while let Some(&seed) = seeds.get(cursor.fetch_add(1, Ordering::Relaxed)) {
            let seen = check_drained_and_unreadable_pools(seed).await;
            for (count, seen) in counts.iter_mut().zip(seen) {
                *count += seen;
            }
        }
        counts
    });
    for (index, what) in ["empty", "unreadable", "read again"].iter().enumerate() {
        let count: u32 = counts.iter().map(|counts| counts[index]).sum();
        assert!(count > 100, "only {count} pools were {what}");
    }
}

/// Returns how many pools were empty, stayed unreadable, and were read again.
async fn check_drained_and_unreadable_pools(seed: u64) -> [u32; 3] {
    let (mut empty, mut unreadable, mut read_again) = (0u32, 0u32, 0u32);
    let mut rng = Rng::new(800 + seed);
    let mut state = State::genesis(&mut rng, 1, 2);
    state.drain_percent = 15;
    let mut fixture = Fixture::with_state(state).await;
    let chain = fixture.extend(fixture.genesis, 40, 0, 0).await;
    let mut failing = BTreeMap::new();
    for hash in chain {
        if rng.chance(30) {
            continue;
        }
        for read in fixture.net.state(hash).optional_reads() {
            if rng.chance(8) {
                let times = if rng.chance(50) { 1 } else { u32::MAX };
                failing.insert((hash, read.target, read.call), times);
            }
        }
    }
    let cadence = rng.range(1, 12);
    for mode in [PublishedBlockOnly, EveryBlock] {
        let mut node = Node::new(&fixture, mode, cadence);
        let mut before = switches(&node.active(), &fixture.net.state(fixture.genesis));
        let mut tip = BASE_BLOCK;
        let step = if mode == EveryBlock { 1 } else { 9 };
        // Whether each refresh is seen, so that `before` is what the next one starts from.
        let sees_all = mode == EveryBlock || cadence >= step;
        while tip < BASE_BLOCK + 40 {
            tip = (tip + rng.range(1, step)).min(BASE_BLOCK + 40);
            let context = format!("seed {seed}, {mode:?}, cadence {cadence}, block {tip}");
            fixture.net.arm(Faults {
                failing_reads: failing.clone(),
                ..Faults::default()
            });
            let report = node.sync(&fixture.client, tip).await.unwrap();
            let hash = report.snapshot.header.block_hash.to_b256();
            let mut state = fixture.net.state(hash);
            let mut failures = BTreeMap::new();
            for read in state.optional_reads() {
                if let Some(&times) = failing.get(&(hash, read.target, read.call)) {
                    let known = failures.entry(read.pool).or_insert(times);
                    *known = times.max(*known);
                }
            }
            if failures.is_empty() {
                fixture.assert_reference(&report.snapshot, &context);
            }
            let on = switches(&report.snapshot, &state);
            for (pool, liquid) in state.liquid_pools() {
                let context = format!("{context}, pool {pool}");
                match failures.get(&pool) {
                    None => assert_eq!(on[&pool], liquid, "{context}"),
                    Some(&u32::MAX) => {
                        assert!(!on[&pool], "{context}: on without a read");
                        unreadable += 1;
                    }
                    // Only a pool that is on is worth reading again.
                    Some(_) if !liquid || (sees_all && before[&pool]) => {
                        assert_eq!(on[&pool], liquid, "{context}: not read again");
                        read_again += 1;
                    }
                    Some(_) => {}
                }
                empty += u32::from(!liquid);
            }
            state.retain_pools(|pool| on[&pool]);
            assert_matches_chain(&report.snapshot, &state);
            before = on;
            node = node.reopen();
        }
    }
    [empty, unreadable, read_again]
}

/// Per pool: whether a default route request may use it, and whether its `ACTIVE` flag is set. Pools
/// that are out by both are left out, because a new data directory does not read all of them.
fn eligibility(snapshot: &PoolSnapshot) -> BTreeMap<Address, (PoolKindTag, bool, bool)> {
    let on = (snapshot.bitmaps).eligible_pools(u16::MAX, SubgraphFilterFlags::DEFAULT_ROUTING);
    pool_ids(snapshot)
        .into_iter()
        .map(|(address, pool)| {
            let locator = snapshot.csr.locator(pool).unwrap();
            let flag = locator.flags.contains(PoolFlags::ACTIVE);
            (address, (locator.protocol_tag, on.contains(pool.0), flag))
        })
        .filter(|(_, (_, is_routed, flag))| *is_routed || *flag)
        .collect()
}

/// Pools that were empty when they were first read are routed once they are funded, and no longer
/// once they are empty again, exactly like in a data directory that starts at that block.
#[tokio::test]
async fn a_pool_that_is_funded_after_its_first_read_is_routed() {
    for (mode, cadence) in [
        (EveryBlock, 32),
        (PublishedBlockOnly, 32),
        (PublishedBlockOnly, 64),
    ] {
        let mut state = State::genesis(&mut Rng::new(1), 1, 1);
        state.empty_pools();
        // Every block funds all empty pools and empties all others.
        state.drain_percent = 100;
        let fixture = Fixture::with_state(state).await;
        let mut node = Node::new(&fixture, mode, cadence);
        assert_eq!(eligibility(&node.active()), BTreeMap::new());
        let chain = fixture.net.mine(fixture.genesis, 8, 0, 0);
        fixture.net.set_head(*chain.last().unwrap());
        for (index, on) in [(0, true), (3, false), (6, true), (7, false)] {
            let expected = hydrate(&fixture.net, &fixture.client, chain[index]).await;
            let target = fixture.number(chain[index]);
            let report = node.sync(&fixture.client, target).await.unwrap();
            let expected = eligibility(&expected);
            assert!((expected.values()).all(|pool| pool.1 == on), "{expected:?}");
            let context = format!("{mode:?}, block {target}");
            assert_eq!(eligibility(&report.snapshot), expected, "{context}");
            node = node.reopen();
            let context = format!("{context}, reopened");
            assert_eq!(eligibility(&node.active()), expected, "{context}");
        }
    }
}

/// Older versions only set the `ACTIVE` flag and the liquid tier at the first read. Opening such a
/// data directory puts them right, without a request.
#[tokio::test]
async fn marks_that_an_older_version_left_are_put_right() {
    let mut fixture = Fixture::new(2, 1, 1).await;
    let expected = eligibility(&fixture.initial);
    let routed = fixture.initial.bitmaps.liquid_tier_pools.clone();
    for pool in &routed {
        let index = usize::try_from(pool).unwrap();
        let flags = &mut fixture.initial.csr.pool_locator[index].flags;
        *flags = PoolFlags::new(flags.bits() & !PoolFlags::ACTIVE);
    }
    fixture.initial.bitmaps.liquid_tier_pools.clear();
    let log_only = [
        &fixture.initial.uni_v2.pool_ids,
        &fixture.initial.uni_v3.pool_ids,
        &fixture.initial.pendle.pool_ids,
    ];
    for pool in log_only.into_iter().flatten() {
        fixture.initial.bitmaps.active_pools.remove(pool.0);
    }
    let node = Node::new(&fixture, PublishedBlockOnly, 64);
    assert_eq!(eligibility(&node.active()), BTreeMap::new());
    let before = node.active();
    let requests = fixture.net.requests();
    let node = node.reopen();
    let opened = node.active();
    assert_eq!(eligibility(&opened), expected);
    assert_eq!(fixture.net.requests(), requests);

    // Nothing but the marks changed, and opening once more changes nothing.
    let bytes = |snapshot: &PoolSnapshot| snapshot.to_rkyv_bytes().unwrap().into_vec();
    let without_marks = |snapshot: &PoolSnapshot| {
        let mut snapshot = snapshot.clone();
        snapshot.bitmaps.active_pools.clear();
        snapshot.bitmaps.liquid_tier_pools.clear();
        for locator in &mut snapshot.csr.pool_locator {
            locator.flags = PoolFlags::new(locator.flags.bits() & !PoolFlags::ACTIVE);
        }
        bytes(&snapshot)
    };
    assert_ne!(bytes(&opened), bytes(&before));
    assert_eq!(without_marks(&opened), without_marks(&before));
    assert_eq!(bytes(&node.reopen().active()), bytes(&opened));
}

/// One unreadable block must not hold up a worker that is far behind while the target moves on,
/// even if the plan ends the first window at that block every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_block_does_not_stall_a_long_catch_up() {
    let mut fixture = Fixture::new(900, 1, 1).await;
    let chain = fixture.extend(fixture.genesis, 200, 0, 0).await;
    let unreadable = |blocks: std::ops::RangeInclusive<usize>| Faults {
        unreadable_blocks: blocks.map(|at| chain[at - 1]).collect(),
        ..Faults::default()
    };
    // Windows of 64 and of 56 blocks: either way one of the two leaves one block for the first.
    for targets in [[1_065, 1_129, 1_193], [1_057, 1_113, 1_169]] {
        let node = Node::new(&fixture, PublishedBlockOnly, 64);
        for target in targets {
            fixture.net.arm(unreadable(1..=1));
            let report = node.sync(&fixture.client, target).await.unwrap();
            assert_eq!(report.synced_to_block, target);
            fixture.assert_reference(&report.snapshot, "one unreadable block");
        }
        fixture.assert_durable(node, "one unreadable block");
    }

    // The search for another block is bounded, and the target itself is never replaced.
    let node = Node::new(&fixture, PublishedBlockOnly, 64);
    fixture.net.arm(unreadable(1..=20));
    node.sync(&fixture.client, 1_057).await.unwrap_err();
    let tried: Vec<_> = fixture.net.pinned_blocks().into_iter().collect();
    assert_eq!(tried, [1_001, 1_002, 1_003, 1_005, 1_009]);
    fixture.net.arm(unreadable(30..=30));
    node.sync(&fixture.client, 1_030).await.unwrap_err();
    assert_eq!(node.active().header.block_number, BASE_BLOCK);
    let node = fixture.assert_durable(node, "every end unreadable");
    fixture.net.arm(unreadable(1..=20));
    let report = node.sync(&fixture.client, 1_077).await.unwrap();
    fixture.assert_reference(&report.snapshot, "after moving past the outage");
}

/// A reorg that lands while headers and logs are fetched also changes which factories a registry
/// names. A pool that such a factory deploys on the new branch must not be missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reorg_during_the_fetch_also_changes_the_watched_factories() {
    let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let registry = ContractRegistry::load_from_dir(&contracts).unwrap();
    let created = Address::repeat_byte(0xD7);
    let mut state = State::genesis(&mut Rng::new(950), 1, 1);
    state.factory_registered = true;
    let fixture = Fixture::with_state(state).await;
    let net = Arc::clone(&fixture.net);
    let removed = net.mine_registry_change(fixture.genesis, 0, false, None);
    let old = net.mine(removed, 6, 0, 0);
    let kept = net.mine_registry_change(fixture.genesis, 1, true, None);
    let deployed = net.mine_registry_change(kept, 1, true, Some(created));
    let new_tip = *net.mine(deployed, 5, 1, 0).last().unwrap();
    let client = &fixture.client;
    let sync = async |node: &Node, target| {
        DeltaSyncEngine::new(client, &node.store, DeltaSyncConfig::default())
            .with_non_log_refresh_mode(node.mode)
            .with_registry_factories(&registry, CHAIN)
            .sync_to_block(CHAIN, target)
            .await
    };
    let watermark = |node: &Node| {
        let factory = world::REGISTERED_FACTORY;
        node.store.get_factory_watermark(CHAIN, factory).unwrap()
    };
    for mode in [PublishedBlockOnly, EveryBlock] {
        net.set_head(new_tip);
        let clean = Node::new(&fixture, mode, 64);
        sync(&clean, BASE_BLOCK + 7).await.unwrap();
        let expected = clean.active();
        let is_known = |known: &AddressBytes| known.to_address() == created;
        assert!(expected.aero_v2.addresses.iter().any(is_known));

        net.set_head(old[5]);
        let node = Node::new(&fixture, mode, 64);
        sync(&node, BASE_BLOCK + 4).await.unwrap();
        let copies = node.copy();
        net.arm(Faults::default());
        sync(&copies.start(mode), BASE_BLOCK + 7).await.unwrap();
        for request in 0..net.requests() {
            let context = format!("{mode:?}, reorg at request {request}");
            net.set_head(old[5]);
            net.arm(Faults {
                reorg_at: Some((request, net.path_to(new_tip))),
                serves_orphans: request % 2 == 0,
                ..Faults::default()
            });
            let node = copies.start(mode);
            let _ = sync(&node, BASE_BLOCK + 7).await;
            net.set_head(new_tip);
            net.arm(Faults::default());
            let report = sync(&node, BASE_BLOCK + 7).await.unwrap();
            assert!(
                canonical(&report.snapshot) == canonical(&expected),
                "{context}"
            );
            assert_eq!(node.discovery(), clean.discovery(), "{context}");
            assert_eq!(watermark(&node), watermark(&clean), "{context}");
        }
    }
}

/// The first block after which two in a row both deploy a Curve pool. Their events leave out the pool's
/// address, so it has to be found by its place in the factory's list.
fn before_two_curve_blocks(fixture: &Fixture) -> u64 {
    let mined = fixture.net.mine(fixture.genesis, 60, 0, 100);
    let pools: Vec<_> = std::iter::once(fixture.genesis)
        .chain(mined)
        .map(|hash| fixture.net.state(hash).curve.len())
        .collect();
    let at = pools
        .windows(3)
        .position(|pools| pools[0] < pools[1] && pools[1] < pools[2]);
    u64::try_from(at.unwrap()).unwrap()
}

/// A block that creates a pool may be unreadable too. The pool then starts from a later block of the
/// same window. What is published and recorded is the same, except for what is only ever set at a
/// pool's first read: the first `AeroV2` fee in the discovery records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_block_that_creates_pools_does_not_stall_a_catch_up() {
    let mut kinds = BTreeSet::new();
    for seed in 0..6 {
        let mut fixture = Fixture::new(1_000 + seed, 1, 1).await;
        // The number of a block decides which pools it creates.
        let count = if seed == 0 {
            before_two_curve_blocks(&fixture)
        } else {
            2 + seed
        };
        let mut chain = vec![fixture.genesis];
        chain.extend(fixture.extend(fixture.genesis, count, 0, 0).await);
        // Two blocks that create pools, and a last one that every tick has to publish.
        let first = chain.len();
        for (count, creations) in [(2, 100), (70, 0)] {
            let parent = chain[chain.len() - 1];
            chain.extend(fixture.extend(parent, count, seed, creations).await);
        }
        let end = fixture.number(chain[chain.len() - 1]);
        let clean = Node::new(&fixture, PublishedBlockOnly, 64);
        clean.sync(&fixture.client, end).await.unwrap();
        let expected = without_first_fee(&clean.discovery());
        for creation in clean.store.load_factory_creations(CHAIN).unwrap() {
            kinds.insert(format!("{:?}", creation.pool_kind));
        }
        // The first of the two, both, or both and the next tries. A window that ends at the first
        // one, or at the second, or later.
        for unreadable in [1, 2, 4] {
            for first_tick in [1, 2, 26, 56, 57] {
                let context = format!("seed {seed}, {unreadable} blocks, first tick {first_tick}");
                fixture.net.arm(Faults {
                    unreadable_blocks: chain[first..first + unreadable].iter().copied().collect(),
                    ..Faults::default()
                });
                let node = Node::new(&fixture, PublishedBlockOnly, 64);
                let target = fixture.number(chain[first + first_tick]);
                let tick = node.sync(&fixture.client, target).await;
                assert_eq!(
                    tick.is_ok(),
                    first_tick >= unreadable,
                    "{context}: {tick:?}"
                );
                if let Ok(report) = tick {
                    fixture.assert_reference(&report.snapshot, &context);
                }
                let node = fixture.assert_durable(node, &context);
                let report = node.sync(&fixture.client, end).await.unwrap();
                fixture.assert_reference(&report.snapshot, &context);
                let same = without_first_fee(&node.discovery()) == expected;
                assert!(same, "{context}: other records");
                fixture.assert_durable(node, &context);
            }
        }
    }
    for kind in ["UniV2", "UniV3", "AeroV2", "CurveNg", "Pendle"] {
        assert!(kinds.contains(kind), "no {kind} in {kinds:?}");
    }
}

/// Discovery records without the fee a pool had when it was first read, which depends on the block.
fn without_first_fee(records: &str) -> String {
    let (first, rest) = records.split_once(" fee_ppm: ").unwrap_or((records, ""));
    let rest = rest
        .split(" fee_ppm: ")
        .map(|part| part.trim_start_matches(|digit: char| digit.is_ascii_digit()));
    std::iter::once(first).chain(rest).collect()
}

/// A node that serves no state at all must not be asked for the new pools at every block.
#[tokio::test]
async fn the_search_for_a_block_that_can_read_new_pools_is_bounded() {
    let mut state = State::genesis(&mut Rng::new(1_050), 1, 0);
    state.drain_percent = 0;
    let mut fixture = Fixture::with_state(state).await;
    let creating = fixture.extend(fixture.genesis, 1, 5, 100).await;
    let chain = fixture.extend(creating[0], 59, 0, 0).await;
    let node = Node::new(&fixture, PublishedBlockOnly, 64);
    fixture.net.arm(Faults {
        unreadable_blocks: creating.iter().chain(&chain).copied().collect(),
        ..Faults::default()
    });
    node.sync(&fixture.client, 1_060).await.unwrap_err();
    let tried = fixture.net.pinned_blocks();
    assert!(tried.len() <= 10, "{tried:?}");
    let node = fixture.assert_durable(node, "nothing is readable");
    fixture.net.arm(Faults::default());
    let report = node.sync(&fixture.client, 1_060).await.unwrap();
    fixture.assert_reference(&report.snapshot, "readable again");
}

/// Changes the discovery database of a stopped node, to leave it as an older version could.
fn damage(node: Node, change: impl FnOnce(&redb::WriteTransaction)) -> Node {
    let mode = node.mode;
    let copies = node.copy();
    let db = redb::Database::open(copies.dir.path().join("history_cache.redb")).unwrap();
    let write = db.begin_write().unwrap();
    change(&write);
    write.commit().unwrap();
    drop(db);
    copies.start(mode)
}

fn lose_pendle_router(node: Node, market: Address) -> Node {
    const BINDINGS: redb::TableDefinition<'_, (u64, [u8; 20]), &[u8]> =
        redb::TableDefinition::new("pool_refresh_meta");
    let node = damage(node, |write| {
        let mut table = write.open_table(BINDINGS).unwrap();
        let key = (CHAIN.chain_id().0, market.into_array());
        assert!(table.remove(key).unwrap().is_some());
    });
    assert_eq!(pendle_router(&node, market), None);
    node
}

fn pendle_router(node: &Node, market: Address) -> Option<Address> {
    node.store.get_pendle_router(CHAIN, market).unwrap()
}

fn pendle_fee(snapshot: &PoolSnapshot, market: Address) -> u64 {
    let known = |address: &AddressBytes| address.to_address() == market;
    let row = snapshot.pendle.addresses.iter().position(known).unwrap();
    snapshot.pendle.ln_fee_rate_root[row]
}

/// Older versions could lose the router of a pool that only the journal brought back. A market
/// answers for any address, so reading it without the router gives a wrong fee and no error.
#[tokio::test]
async fn a_lost_pendle_router_is_restored_for_good() {
    for mode in [PublishedBlockOnly, EveryBlock, TouchedByLogsOnly] {
        let mut fixture = Fixture::new(1, 1, 2).await;
        let chain = fixture.extend(fixture.genesis, 9, 0, 0).await;
        let mut node = Node::new(&fixture, EveryBlock, 64);
        node.sync(&fixture.client, 1_002).await.unwrap();
        let lost = fixture.net.state(chain[0]).pendle[1].address;
        node.mode = mode;
        let node = lose_pendle_router(node, lost);

        let report = node.sync(&fixture.client, 1_008).await.unwrap();
        assert_eq!(pendle_fee(&report.snapshot, lost), world::PENDLE_FEES[0].1);
        if mode == TouchedByLogsOnly {
            // No log names the market, and it is read all the same.
            let state = fixture.net.state(chain[7]);
            let known = |address: &AddressBytes| address.to_address() == lost;
            let table = &report.snapshot.pendle;
            let row = table.addresses.iter().position(known).unwrap();
            let stored = u128::try_from(table.total_pt[row]).unwrap();
            assert_eq!(stored, state.pendle[1].total_pt);
        } else {
            fixture.assert_reference(&report.snapshot, "lost router");
        }
        let node = node.reopen();
        assert_eq!(pendle_router(&node, lost), Some(world::PENDLE_ROUTER));
        node.sync(&fixture.client, 1_009).await.unwrap();
    }
}

/// If the other markets of the chain do not agree on a router, only the manifest can name the lost
/// one. Without it the sync fails instead of publishing a fee that may be wrong.
#[tokio::test]
async fn a_lost_pendle_router_is_never_guessed() {
    let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let registry = ContractRegistry::load_from_dir(&contracts).unwrap();
    let mut fixture = Fixture::new(2, 1, 3).await;
    let chain = fixture.extend(fixture.genesis, 4, 0, 0).await;
    let markets: Vec<_> = fixture.net.state(chain[0]).pendle;
    let [_, other, lost] = [0, 1, 2].map(|at: usize| markets[at].address);
    let mut seeds = fixture.seeds.clone();
    for seed in &mut seeds {
        if let PoolSeed::Pendle { market, router, .. } = seed
            && *market == other
        {
            *router = world::OTHER_PENDLE_ROUTER;
        }
    }
    let node = Node::new(&fixture, PublishedBlockOnly, 64);
    node.store
        .register_refresh_metadata_from_seeds(CHAIN, &seeds)
        .unwrap();
    node.sync(&fixture.client, 1_002).await.unwrap();
    let node = lose_pendle_router(node, lost);

    let error = node.sync(&fixture.client, 1_004).await.unwrap_err();
    assert!(error.to_string().contains(&lost.to_string()), "{error}");
    assert_eq!(node.active().header.block_number, 1_002);
    assert_eq!(pendle_router(&node, lost), None);

    let report = node
        .engine(&fixture.client)
        .with_registry_pendle_router(&registry, CHAIN)
        .sync_to_block(CHAIN, 1_004)
        .await
        .unwrap();
    assert_eq!(pendle_fee(&report.snapshot, lost), world::PENDLE_FEES[0].1);
    assert_eq!(pendle_fee(&report.snapshot, other), world::PENDLE_FEES[1].1);
    assert_eq!(pendle_router(&node, lost), Some(world::PENDLE_ROUTER));
    assert_eq!(
        pendle_router(&node, other),
        Some(world::OTHER_PENDLE_ROUTER)
    );
}

/// Older versions could stop between cutting the journal and purging the records of the cut blocks,
/// and left no marker. Each chain of such a store is cleaned once, whether or not another one was.
#[tokio::test]
async fn records_an_older_version_left_above_the_journal_are_dropped() {
    const MARKERS: redb::TableDefinition<'_, u64, u8> =
        redb::TableDefinition::new("unjournaled_records");
    let mut fixture = Fixture::new(2, 1, 1).await;
    fixture.extend(fixture.genesis, 4, 0, 0).await;
    let watermark = |node: &Node| {
        let factory = world::FACTORY_V2;
        node.store.get_factory_watermark(CHAIN, factory).unwrap()
    };
    for is_other_chain_clean in [false, true] {
        let node = Node::new(&fixture, PublishedBlockOnly, 64);
        node.sync(&fixture.client, 1_004).await.unwrap();
        let ahead = |node: &Node| {
            node.store
                .set_factory_watermark(CHAIN, world::FACTORY_V2, 1_009)
                .unwrap();
        };
        ahead(&node);
        let node = damage(node, |write| {
            assert!(write.delete_table(MARKERS).unwrap());
            if is_other_chain_clean {
                let mut table = write.open_table(MARKERS).unwrap();
                table.insert(Chain::Optimism.chain_id().0, 0).unwrap();
            }
        });
        assert_eq!(watermark(&node), Some(1_004));
        // Once only: a clean store is not searched again.
        ahead(&node);
        assert_eq!(watermark(&node.reopen()), Some(1_009));
    }
}
