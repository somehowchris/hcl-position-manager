//! Non-genesis cold-start bootstrap for `"hpm-indexer"` on Base (`W2-05b`, `SPEC-15`, `ADR-030`).
//!
//! Enforces that opening a fresh HPM data directory at a non-genesis Base head (`block_number > 0`)
//! **NEVER** silently writes an empty `PoolSnapshot` checkpoint. Instead, callers must either:
//! 1. Supply a verified crash-atomic `.rkyv` seed snapshot via `--hpm.seed-snapshot <PATH>`
//!    ([`load_and_verify_seed_snapshot`]), OR
//! 2. Hydrate existing Base AMM pools directly from live local MDBX state at `anchor` using
//!    manifest-pinned Base factories (`UniversalDiscoveryEngine::for_chain(Chain::Base)`) and/or
//!    configured [`BaseBootstrapPoolSeed`] entries ([`hydrate_base_bootstrap_snapshot_from_mdbx`]).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use alloy_consensus::{BlockHeader, Header};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, address};
use hpm_domain::{BlockRef, SwapWireAbi};
use hpm_exex_core::{CanonicalStateReader, DiscoveredEntityKind, DiscoveryTrustTier};
use hpm_exex_indexer::discovery::SAFETY_FLAGS_ALL_CLEAN;
use hpm_exex_indexer::{
    DiscoveredEntityRecord, DiscoveredPoolParams, FactoryWatchRecord, InitialLiquidity,
    PoolSnapshotMutator, UniversalDiscoveryEngine, build_pool_addr_index,
};
use hpm_pool_state::soa::PPM_DENOMINATOR;
use hpm_pool_state::{
    AddressBytes, B256Bytes, PoolBitmaps, PoolGraphCsr, PoolKindTag, PoolSnapshot,
    PoolSnapshotHeader, PoolVenueMeta, U256Bytes,
};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, Evm2ReplaySession, SimStateRead, SimulationBlockMode,
};
use parking_lot::{Condvar, Mutex, RwLock};
use reth_storage_api::HeaderProvider;
use revm::primitives::{HashMap as FastHashMap, HashSet as FastHashSet};

use crate::exex::{BASE_CHAIN, BaseExExError, HpmBaseHostConfig};

/// Default upper bound on pools enumerated per Base factory during cold-start MDBX hydration.
pub const DEFAULT_MAX_BOOTSTRAP_POOLS_PER_FACTORY: usize = 256;

/// Upper bound on scoped parallel worker threads used during cold-start bootstrap hydration.
const MAX_BOOTSTRAP_WORKERS: usize = 8;
/// Minimum work items required before spawning scoped parallel bootstrap workers.
const PARALLEL_WORK_THRESHOLD: usize = 16;
/// Minimum items assigned per worker to amortize thread/session setup overhead.
const MIN_ITEMS_PER_WORKER: usize = 16;
/// Dynamic work-stealing chunk size for factory probes and pool hydration.
const WORK_STEAL_CHUNK: usize = 4;
/// Static thread names avoiding per-spawn `String` formatting allocations.
const WORKER_NAMES: [&str; MAX_BOOTSTRAP_WORKERS] = [
    "hpm-boot-0",
    "hpm-boot-1",
    "hpm-boot-2",
    "hpm-boot-3",
    "hpm-boot-4",
    "hpm-boot-5",
    "hpm-boot-6",
    "hpm-boot-7",
];

// Factory enumeration ABI selectors (Solidly/Aerodrome, UniV2, UniV3, Slipstream CL).
const SELECTOR_ALL_POOLS_LENGTH: [u8; 4] = [0xef, 0xde, 0x4e, 0x64]; // allPoolsLength()
const SELECTOR_ALL_POOLS: [u8; 4] = [0x41, 0xd1, 0xde, 0x97]; // allPools(uint256)
const SELECTOR_ALL_PAIRS_LENGTH: [u8; 4] = [0x57, 0x4f, 0x2b, 0xa3]; // allPairsLength()
const SELECTOR_ALL_PAIRS: [u8; 4] = [0x1e, 0x3d, 0xd1, 0x8b]; // allPairs(uint256)
const SELECTOR_UNIV3_GET_POOL: [u8; 4] = [0x16, 0x98, 0xee, 0x82]; // getPool(address,address,uint24)
const SELECTOR_SLIPSTREAM_GET_POOL: [u8; 4] = [0x28, 0xaf, 0x8d, 0x0b]; // getPool(address,address,int24)
// Pool/ERC-20 metadata & live-state ABI selectors.
const SELECTOR_TOKEN0: [u8; 4] = [0x0d, 0xfe, 0x16, 0x81]; // token0()
const SELECTOR_TOKEN1: [u8; 4] = [0xd2, 0x12, 0x20, 0xa7]; // token1()
const SELECTOR_DECIMALS: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67]; // decimals()
const SELECTOR_FEE: [u8; 4] = [0xdd, 0xca, 0x3f, 0x43]; // fee()
const SELECTOR_TICK_SPACING: [u8; 4] = [0xd0, 0xc9, 0x3a, 0x7c]; // tickSpacing()
const SELECTOR_STABLE: [u8; 4] = [0x22, 0xbe, 0x3d, 0xe1]; // stable()
const SELECTOR_METADATA: [u8; 4] = [0x39, 0x2f, 0x37, 0xe9]; // metadata()
const SELECTOR_GET_FEE_PAIR: [u8; 4] = [0xcc, 0x56, 0xb2, 0xc5]; // getFee(address,bool)
const SELECTOR_GET_FEE_SINGLE: [u8; 4] = [0xb8, 0x8c, 0x91, 0x48]; // getFee(address)
const SELECTOR_GET_RESERVES: [u8; 4] = [0x09, 0x02, 0xf1, 0xac]; // getReserves()
const SELECTOR_SLOT0: [u8; 4] = [0x38, 0x50, 0xc7, 0xbd]; // slot0()
const SELECTOR_LIQUIDITY: [u8; 4] = [0x1a, 0x68, 0x65, 0x02]; // liquidity()

/// Canonical Base Mainnet hub tokens probed against manifest CLMM factories (`WETH`, `USDC`,
/// `USDbC`, `cbBTC`, `cbETH`, `AERO`).
const BASE_HUB_TOKENS: [Address; 6] = [
    address!("0x4200000000000000000000000000000000000006"), // WETH
    address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"), // USDC
    address!("0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA"), // USDbC
    address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"), // cbBTC
    address!("0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22"), // cbETH
    address!("0x940181a94A35A4569E4529A3CDfB74e38FD98631"), // AERO
];

/// Standard Uniswap v3 fee tiers probed on Base Mainnet.
const UNIV3_FEE_TIERS: [u32; 4] = [100, 500, 3_000, 10_000];

/// Standard Aerodrome Slipstream tick spacings probed on Base Mainnet (strictly positive `int24`).
const SLIPSTREAM_TICK_SPACINGS: [u32; 5] = [1, 50, 100, 200, 2_000];

/// Explicit or manifest-derived Base pool seed hydrated from live MDBX state during cold-start
/// bootstrap at a non-genesis head (`W2-05b`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseBootstrapPoolSeed {
    /// Pool contract address on Base Mainnet (`chain_id = 8453`).
    pub address: Address,
    /// AMM pool kind (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`).
    pub pool_kind: PoolKindTag,
    /// Swap wire ABI tag.
    pub wire_abi: SwapWireAbi,
    /// Encoded `hpm_domain::ProtocolId` tag.
    pub protocol_id: u8,
    /// Protocol version tag.
    pub version: u8,
    /// Optional factory address that deployed this pool (used for Solidly `getFee` lookup).
    pub factory_address: Option<Address>,
    /// Optional `token0` address override (queried via `token0()` if `None`).
    pub token0: Option<Address>,
    /// Optional `token1` address override (queried via `token1()` if `None`).
    pub token1: Option<Address>,
    /// Optional fee in ppm (queried from pool/factory if `None`).
    pub fee_ppm: Option<u32>,
    /// Optional CLMM tick spacing (queried via `tickSpacing()` if `None`).
    pub tick_spacing: Option<i32>,
    /// Optional Solidly v2 `stable` flag (queried via `stable()` / `metadata()` if `None`).
    pub is_stable: Option<bool>,
    /// Optional `token0` ERC-20 decimals (queried via `decimals()` if `None`).
    pub token0_decimals: Option<u8>,
    /// Optional `token1` ERC-20 decimals (queried via `decimals()` if `None`).
    pub token1_decimals: Option<u8>,
}

/// Builds an invariant-valid empty `PoolSnapshot` v8 anchored at `anchor` for genesis bootstrap
/// (`block_number == 0`) or as an empty staging base prior to MDBX hydration.
pub fn build_empty_base_snapshot(anchor: BlockRef) -> PoolSnapshot {
    let empty_csr = PoolGraphCsr {
        num_tokens: 0,
        num_pools: 0,
        token_offsets: vec![0],
        token_pool_indices: Vec::new(),
        pool_offsets: vec![0],
        pool_token_indices: Vec::new(),
        pool_locator: Vec::new(),
    };
    PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(anchor),
        Vec::new(),
        empty_csr,
        PoolBitmaps::default(),
    )
}

/// Loads and validates a seed [`PoolSnapshot`] whose header must exactly match `anchor`
/// (used when no Reth [`HeaderProvider`] is available to verify earlier ancestor lineage).
///
/// # Errors
///
/// Returns [`BaseExExError::BootstrapMismatch`] on file, decode, invariant, chain-ID, or
/// block/hash/state-root mismatch.
pub fn load_and_verify_seed_snapshot_at_anchor(
    path: &Path,
    anchor: BlockRef,
) -> Result<PoolSnapshot, BaseExExError> {
    let snapshot = decode_and_validate_base_seed_snapshot(path, anchor.number)?;
    let seed_num = snapshot.header.block_number;
    let seed_hash = snapshot.header.block_hash.to_b256();
    let seed_root = snapshot.header.state_root.to_b256();
    if seed_num != anchor.number || seed_hash != anchor.hash || seed_root != anchor.state_root {
        return Err(BaseExExError::BootstrapMismatch(format!(
            "seed snapshot {} at block {seed_num} ({seed_hash}, {seed_root}) != anchor block {} ({}, {})",
            path.display(),
            anchor.number,
            anchor.hash,
            anchor.state_root
        )));
    }
    Ok(snapshot)
}

/// Loads and cryptographically/structurally validates a cold-start `.rkyv` seed [`PoolSnapshot`]
/// from `path` (`--hpm.seed-snapshot`, `W2-05b`).
///
/// Enforces:
/// 1. `PoolSnapshot::validate_invariants()` passes (`E9205`),
/// 2. `snapshot.header.chain_id == BASE_CHAIN.chain_id().0` (`8453`),
/// 3. `snapshot.header.block_number <= anchor.number`,
/// 4. If `snapshot.header.block_number == anchor.number`, `block_hash` and `state_root` match
///    `anchor` exactly,
/// 5. If `snapshot.header.block_number < anchor.number`, `provider`'s canonical header for
///    `snapshot.header.block_hash` MUST match `(block_number, parent_hash, state_root)` (allowing
///    Reth's `ExExHead` to replay `seed_block + 1 ..= anchor.number`).
///
/// # Errors
///
/// Returns [`BaseExExError::BootstrapMismatch`] or [`BaseExExError::Provider`] if the file cannot
/// be read/decoded, violates `PoolSnapshot` v8 invariants, targets another chain, or disagrees
/// with canonical headers.
pub fn load_and_verify_seed_snapshot<P>(
    path: &Path,
    anchor: BlockRef,
    provider: &P,
) -> Result<PoolSnapshot, BaseExExError>
where
    P: HeaderProvider<Header = Header>,
{
    let snapshot = decode_and_validate_base_seed_snapshot(path, anchor.number)?;
    let seed_num = snapshot.header.block_number;
    let seed_hash = snapshot.header.block_hash.to_b256();
    let seed_root = snapshot.header.state_root.to_b256();

    if seed_num == anchor.number {
        if seed_hash != anchor.hash || seed_root != anchor.state_root {
            return Err(BaseExExError::BootstrapMismatch(format!(
                "seed snapshot {} at block {seed_num} hash/state_root ({seed_hash}, {seed_root}) != anchor ({}, {})",
                path.display(),
                anchor.hash,
                anchor.state_root
            )));
        }
    } else {
        let hdr = provider
            .header(seed_hash)
            .map_err(|err| {
                BaseExExError::Provider(format!("seed snapshot header({seed_hash}): {err}"))
            })?
            .ok_or_else(|| {
                BaseExExError::BootstrapMismatch(format!(
                    "seed snapshot {} references block {seed_num} ({seed_hash}) absent from Reth header provider",
                    path.display()
                ))
            })?;
        if hdr.number() != seed_num
            || hdr.parent_hash() != snapshot.header.parent_hash.to_b256()
            || hdr.state_root() != seed_root
        {
            return Err(BaseExExError::BootstrapMismatch(format!(
                "seed snapshot {} ancestor header mismatch at block {seed_num} ({seed_hash})",
                path.display()
            )));
        }
    }

    Ok(snapshot)
}

fn decode_and_validate_base_seed_snapshot(
    path: &Path,
    max_block_number: u64,
) -> Result<PoolSnapshot, BaseExExError> {
    let aligned = PoolSnapshot::read_aligned_file(path).map_err(|err| {
        BaseExExError::BootstrapMismatch(format!(
            "failed to read seed snapshot {}: {err}",
            path.display()
        ))
    })?;
    let snapshot = PoolSnapshot::from_rkyv_bytes(aligned.as_slice()).map_err(|err| {
        BaseExExError::BootstrapMismatch(format!(
            "failed to decode seed snapshot {}: {err}",
            path.display()
        ))
    })?;
    snapshot.validate_invariants().map_err(|err| {
        BaseExExError::BootstrapMismatch(format!(
            "seed snapshot {} failed PoolSnapshot v8 invariants: {err}",
            path.display()
        ))
    })?;

    let expected_chain_id = BASE_CHAIN.chain_id().0;
    if snapshot.header.chain_id != expected_chain_id {
        return Err(BaseExExError::BootstrapMismatch(format!(
            "seed snapshot {} chain_id {} != Base Mainnet ({expected_chain_id})",
            path.display(),
            snapshot.header.chain_id
        )));
    }
    if snapshot.header.block_number > max_block_number {
        return Err(BaseExExError::BootstrapMismatch(format!(
            "seed snapshot {} block {} is ahead of node head {max_block_number}",
            path.display(),
            snapshot.header.block_number
        )));
    }
    Ok(snapshot)
}

/// Maximum ERC-20 decimals accepted by `PoolSnapshotMutator::admit_discovered_amm_pools_batch`.
const MAX_SUPPORTED_BOOTSTRAP_DECIMALS: u8 = 36;

enum MaterializedPoolState {
    UniV2(u128, u128),
    AeroV2(U256, U256),
    Clmm(U256, i32, u128),
}

struct PreparedBootstrapPool {
    record: DiscoveredEntityRecord,
    venue_meta: PoolVenueMeta,
    address: Address,
    pool_kind: PoolKindTag,
    live_state: Option<MaterializedPoolState>,
}

enum BootstrapSeedRef<'a> {
    Borrowed(&'a BaseBootstrapPoolSeed),
    Owned(BaseBootstrapPoolSeed),
}

impl BootstrapSeedRef<'_> {
    const fn as_seed(&self) -> &BaseBootstrapPoolSeed {
        match self {
            Self::Borrowed(seed) => seed,
            Self::Owned(seed) => seed,
        }
    }
}

struct SolidlyMetadata {
    dec0: U256,
    dec1: U256,
    r0: U256,
    r1: U256,
    is_stable: bool,
    t0: Address,
    t1: Address,
}

struct ActiveFactorySpec {
    factory: &'static FactoryWatchRecord,
    factory_addr: Address,
    pool_kind: PoolKindTag,
    wire_abi: SwapWireAbi,
}

#[derive(Clone, Copy)]
enum ProbeTaskKind {
    Indexed(usize),
    HubPair(Address, Address, u32),
}

#[derive(Clone, Copy)]
struct FactoryProbeTask {
    active_idx: usize,
    seq: usize,
    factory_addr: Address,
    selector: [u8; 4],
    kind: ProbeTaskKind,
}

enum Phase2Gate<'a> {
    Waiting,
    Ready(Arc<Vec<BootstrapSeedRef<'a>>>),
    Done,
}

struct Phase1DoneGuard<'a> {
    done: &'a Mutex<usize>,
    cv: &'a Condvar,
}

impl Drop for Phase1DoneGuard<'_> {
    fn drop(&mut self) {
        let mut count = self.done.lock();
        *count = count.saturating_add(1);
        self.cv.notify_all();
    }
}

fn base_manifest_factories() -> &'static [FactoryWatchRecord] {
    static FACTORIES: OnceLock<Vec<FactoryWatchRecord>> = OnceLock::new();
    FACTORIES.get_or_init(|| {
        UniversalDiscoveryEngine::for_chain(BASE_CHAIN)
            .state_snapshot()
            .factories
    })
}

fn bootstrap_worker_count(work_items: usize) -> usize {
    if work_items < PARALLEL_WORK_THRESHOLD {
        return 1;
    }
    let max_workers = thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_BOOTSTRAP_WORKERS);
    work_items
        .checked_div(MIN_ITEMS_PER_WORKER)
        .unwrap_or(1)
        .clamp(1, max_workers)
}

fn drain_work_chunks<T, R>(
    cursor: &AtomicUsize,
    items: &[T],
    mut f: impl FnMut(usize, &T) -> Option<R>,
) -> Vec<R> {
    let total = items.len();
    let mut out = Vec::new();
    loop {
        let start = cursor.fetch_add(WORK_STEAL_CHUNK, Ordering::Relaxed);
        if start >= total {
            break;
        }
        let end = start.saturating_add(WORK_STEAL_CHUNK).min(total);
        for (offset, item) in items.get(start..end).unwrap_or(&[]).iter().enumerate() {
            if let Some(res) = f(start.saturating_add(offset), item) {
                out.push(res);
            }
        }
    }
    out
}

fn drain_pool_prep_tasks<B: SimStateRead>(
    anchor: BlockRef,
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    shared_decimals: &RwLock<FastHashMap<Address, u8>>,
    cursor: &AtomicUsize,
    seeds: &[BootstrapSeedRef<'_>],
) -> Vec<(usize, PreparedBootstrapPool)> {
    let mut local_decimals: FastHashMap<Address, u8> = FastHashMap::default();
    drain_work_chunks(cursor, seeds, |idx, seed_ref| {
        prepare_and_materialize_pool_seed(
            anchor,
            reader,
            session,
            &mut local_decimals,
            shared_decimals,
            seed_ref.as_seed(),
        )
        .map(|entry| (idx, entry))
    })
}

const fn is_admissible_bootstrap_record(
    kind: PoolKindTag,
    params: &DiscoveredPoolParams,
) -> Option<(u8, u8)> {
    let (Some(dec0), Some(dec1)) = (params.token0_decimals, params.token1_decimals) else {
        return None;
    };
    if dec0 > MAX_SUPPORTED_BOOTSTRAP_DECIMALS || dec1 > MAX_SUPPORTED_BOOTSTRAP_DECIMALS {
        return None;
    }
    let valid_kind = match kind {
        PoolKindTag::UniV2 => matches!(params.fee_ppm, Some(f) if f < PPM_DENOMINATOR),
        PoolKindTag::AeroV2 => {
            params.is_stable.is_some() && matches!(params.fee_ppm, Some(f) if f < PPM_DENOMINATOR)
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            matches!(params.fee_ppm, Some(f) if f < PPM_DENOMINATOR)
                && matches!(params.tick_spacing, Some(ts) if ts > 0)
        }
        _ => false,
    };
    if valid_kind { Some((dec0, dec1)) } else { None }
}

/// Hydrates existing Base AMM pools directly from live local MDBX state pinned at `anchor`
/// (`W2-05b`) using manifest-pinned Base factories (`UniversalDiscoveryEngine::for_chain(Chain::Base)`)
/// plus any explicit [`HpmBaseHostConfig::bootstrap_seed_pools`].
///
/// Executes 100% locally via `evm2` `Evm2ReplaySession::static_view_call` over `reader` (zero RPC,
/// zero external APIs, zero `dyn`), hydrates venue parameters (`decimals`, `fee`, `tickSpacing`,
/// `stable`), admits valid pools in one batched CSR/bitmap/invariant build, and materializes live
/// reserves / CLMM `slot0` + `liquidity`.
///
/// # Errors
///
/// Returns [`BaseExExError::BootstrapMismatch`] if `ChainSimulator` construction or final
/// `PoolSnapshot` v8 invariant validation fails.
pub fn hydrate_base_bootstrap_snapshot_from_mdbx(
    anchor: BlockRef,
    base_fee_wei: u128,
    prevrandao: B256,
    reader: &CanonicalStateReader,
    config: &HpmBaseHostConfig,
) -> Result<PoolSnapshot, BaseExExError> {
    let snap_header = SnapshotHeader {
        chain: BASE_CHAIN,
        block_number: anchor.number,
        block_hash: anchor.hash,
        parent_hash: anchor.parent_hash,
        state_root: anchor.state_root,
        timestamp: anchor.timestamp,
        base_fee_per_gas: base_fee_wei,
        excess_blob_gas: None,
        prevrandao: Some(prevrandao),
    };
    let chain_sim = ChainSimulator::for_header(
        snap_header,
        SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        BaseL1FeeConfig::zero(anchor.number),
    )
    .map_err(|err| {
        BaseExExError::BootstrapMismatch(format!(
            "failed to build Base ChainSimulator at block {}: {err}",
            anchor.number
        ))
    })?
    .with_prevrandao(prevrandao);

    let mut snapshot = build_empty_base_snapshot(anchor);
    if config.max_bootstrap_pools_per_factory == 0 && config.bootstrap_seed_pools.is_empty() {
        PoolSnapshotMutator::finalize_and_validate(
            &mut snapshot,
            PoolSnapshotHeader::from_block_ref(anchor),
        )?;
        return Ok(snapshot);
    }

    let mut session = Evm2ReplaySession::new(chain_sim, reader);
    let (active_factories, primary_tasks, aerocl_active_indices) =
        plan_manifest_factory_probes(reader, &mut session, config.max_bootstrap_pools_per_factory);

    if primary_tasks.is_empty() {
        let mut seen: FastHashSet<Address> = FastHashSet::default();
        seen.reserve(config.bootstrap_seed_pools.len());
        let mut seeds: Vec<BootstrapSeedRef<'_>> =
            Vec::with_capacity(config.bootstrap_seed_pools.len());
        for seed in &config.bootstrap_seed_pools {
            if seen.insert(seed.address) {
                seeds.push(BootstrapSeedRef::Borrowed(seed));
            }
        }
        seeds.sort_unstable_by_key(|s| s.as_seed().address);
        if !seeds.is_empty() {
            hydrate_bootstrap_pipeline(anchor, reader, &mut session, &mut snapshot, None, seeds)?;
        }
    } else {
        hydrate_bootstrap_pipeline(
            anchor,
            reader,
            &mut session,
            &mut snapshot,
            Some((
                config,
                active_factories,
                &primary_tasks,
                &aerocl_active_indices,
            )),
            Vec::new(),
        )?;
    }

    PoolSnapshotMutator::finalize_and_validate(
        &mut snapshot,
        PoolSnapshotHeader::from_block_ref(anchor),
    )?;
    Ok(snapshot)
}

type ManifestProbePlan<'a> = (
    &'a HpmBaseHostConfig,
    Vec<ActiveFactorySpec>,
    &'a [FactoryProbeTask],
    &'a [usize],
);

#[expect(
    clippy::too_many_lines,
    reason = "single-scope coordinator reusing worker threads and warm Evm2ReplaySessions across factory probing and pool hydration"
)]
fn hydrate_bootstrap_pipeline<'a, B: SimStateRead + Sync>(
    anchor: BlockRef,
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    snapshot: &mut PoolSnapshot,
    manifest_plan: Option<ManifestProbePlan<'a>>,
    direct_seeds: Vec<BootstrapSeedRef<'a>>,
) -> Result<(), BaseExExError> {
    let work_estimate = match &manifest_plan {
        Some((cfg, _, tasks, _)) => tasks.len().saturating_add(cfg.bootstrap_seed_pools.len()),
        None => direct_seeds.len(),
    };
    let workers = bootstrap_worker_count(work_estimate);

    let mut initial_decimals: FastHashMap<Address, u8> = FastHashMap::default();
    initial_decimals.reserve(snapshot.tokens.len());
    for tok in &snapshot.tokens {
        if tok.decimals <= MAX_SUPPORTED_BOOTSTRAP_DECIMALS {
            initial_decimals.insert(tok.address.to_address(), tok.decimals);
        }
    }
    let shared_decimals = RwLock::new(initial_decimals);

    if workers <= 1 {
        let seeds = match manifest_plan {
            Some((cfg, active_factories, primary_tasks, aerocl_indices)) => {
                let cursor = AtomicUsize::new(0);
                let hits = drain_work_chunks(&cursor, primary_tasks, |_, &task| {
                    run_factory_probe_task(session, task)
                });
                finalize_manifest_candidates(
                    session,
                    cfg,
                    active_factories,
                    aerocl_indices,
                    vec![hits],
                )
            }
            None => direct_seeds,
        };
        if seeds.is_empty() {
            return Ok(());
        }
        let cursor = AtomicUsize::new(0);
        let batch =
            drain_pool_prep_tasks(anchor, reader, session, &shared_decimals, &cursor, &seeds);
        return commit_prepared_bootstrap_batches(snapshot, vec![batch]);
    }

    let primary_tasks: &[FactoryProbeTask] = manifest_plan.as_ref().map_or(&[], |p| p.2);
    let has_phase1 = !primary_tasks.is_empty();
    let phase1_cursor = AtomicUsize::new(0);
    let phase1_batches: Mutex<Vec<Vec<(usize, usize, Address)>>> =
        Mutex::new(Vec::with_capacity(workers));
    let phase1_done_count = Mutex::new(0usize);
    let phase1_done_cv = Condvar::new();
    let phase2_gate = Mutex::new(if has_phase1 {
        Phase2Gate::<'a>::Waiting
    } else {
        Phase2Gate::Ready(Arc::new(direct_seeds))
    });
    let phase2_cv = Condvar::new();
    let phase2_cursor = AtomicUsize::new(0);
    let chain_sim = session.chain_sim().share();
    let spawn_count = workers.saturating_sub(1);
    let mut prepared_batches: Vec<Vec<(usize, PreparedBootstrapPool)>> =
        Vec::with_capacity(workers);

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(spawn_count);
        for worker_idx in 0..spawn_count {
            let worker_sim = chain_sim.share();
            let (p1_cursor, p1_batches, p1_done, p1_cv) = (
                &phase1_cursor,
                &phase1_batches,
                &phase1_done_count,
                &phase1_done_cv,
            );
            let (p2_gate, p2_cv, p2_cursor, decimals_ref) =
                (&phase2_gate, &phase2_cv, &phase2_cursor, &shared_decimals);
            let name = WORKER_NAMES
                .get(worker_idx)
                .copied()
                .unwrap_or("hpm-base-boot");
            if let Ok(handle) =
                thread::Builder::new()
                    .name(name.to_owned())
                    .spawn_scoped(scope, move || {
                        let mut worker_session = Evm2ReplaySession::new(worker_sim, reader);
                        if has_phase1 {
                            let _done_guard = Phase1DoneGuard {
                                done: p1_done,
                                cv: p1_cv,
                            };
                            let hits = drain_work_chunks(p1_cursor, primary_tasks, |_, &task| {
                                run_factory_probe_task(&mut worker_session, task)
                            });
                            p1_batches.lock().push(hits);
                        }
                        let seeds_arc = {
                            let mut gate = p2_gate.lock();
                            loop {
                                match &*gate {
                                    Phase2Gate::Waiting => p2_cv.wait(&mut gate),
                                    Phase2Gate::Ready(arc) => break Some(Arc::clone(arc)),
                                    Phase2Gate::Done => break None,
                                }
                            }
                        };
                        seeds_arc.map_or_else(Vec::new, |seeds| {
                            drain_pool_prep_tasks(
                                anchor,
                                reader,
                                &mut worker_session,
                                decimals_ref,
                                p2_cursor,
                                &seeds,
                            )
                        })
                    })
            {
                handles.push(handle);
            }
        }

        let seeds_opt = if let Some((cfg, active_factories, tasks, aerocl_indices)) = manifest_plan
        {
            phase1_batches
                .lock()
                .push(drain_work_chunks(&phase1_cursor, tasks, |_, &task| {
                    run_factory_probe_task(session, task)
                }));
            let expected_workers = handles.len();
            {
                let mut done = phase1_done_count.lock();
                while *done < expected_workers {
                    phase1_done_cv.wait(&mut done);
                }
            }
            let raw_batches = core::mem::take(&mut *phase1_batches.lock());
            let seeds = finalize_manifest_candidates(
                session,
                cfg,
                active_factories,
                aerocl_indices,
                raw_batches,
            );
            let next_opt = (!seeds.is_empty()).then(|| Arc::new(seeds));
            *phase2_gate.lock() = next_opt
                .as_ref()
                .map_or(Phase2Gate::Done, |arc| Phase2Gate::Ready(Arc::clone(arc)));
            phase2_cv.notify_all();
            next_opt
        } else {
            match &*phase2_gate.lock() {
                Phase2Gate::Ready(arc) => Some(Arc::clone(arc)),
                Phase2Gate::Waiting | Phase2Gate::Done => None,
            }
        };

        if let Some(seeds_arc) = seeds_opt {
            prepared_batches.push(drain_pool_prep_tasks(
                anchor,
                reader,
                session,
                &shared_decimals,
                &phase2_cursor,
                &seeds_arc,
            ));
        }

        for handle in handles {
            if let Ok(batch) = handle.join() {
                prepared_batches.push(batch);
            }
        }
    });

    commit_prepared_bootstrap_batches(snapshot, prepared_batches)
}

fn finalize_manifest_candidates<'a, B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    config: &'a HpmBaseHostConfig,
    active_factories: Vec<ActiveFactorySpec>,
    aerocl_active_indices: &[usize],
    hit_batches: Vec<Vec<(usize, usize, Address)>>,
) -> Vec<BootstrapSeedRef<'a>> {
    let mut per_factory: Vec<Vec<(usize, Address)>> = vec![Vec::new(); active_factories.len()];
    for batch in hit_batches {
        for (active_idx, seq, addr) in batch {
            if let Some(bucket) = per_factory.get_mut(active_idx) {
                bucket.push((seq, addr));
            }
        }
    }
    let mut fallback_tasks: Vec<FactoryProbeTask> = Vec::new();
    for &active_idx in aerocl_active_indices {
        let is_empty = per_factory.get(active_idx).is_none_or(Vec::is_empty);
        if is_empty && let Some(spec) = active_factories.get(active_idx) {
            push_hub_pair_tasks(
                active_idx,
                spec.factory_addr,
                SELECTOR_SLIPSTREAM_GET_POOL,
                &SLIPSTREAM_TICK_SPACINGS,
                &mut fallback_tasks,
            );
        }
    }
    for task in fallback_tasks {
        if let Some((active_idx, seq, addr)) = run_factory_probe_task(session, task)
            && let Some(bucket) = per_factory.get_mut(active_idx)
        {
            bucket.push((seq, addr));
        }
    }

    let cap = config.max_bootstrap_pools_per_factory;
    let est = config.bootstrap_seed_pools.len().saturating_add(
        per_factory
            .iter()
            .map(|b| b.len().min(cap))
            .fold(0usize, usize::saturating_add),
    );
    let mut seen: FastHashSet<Address> = FastHashSet::default();
    seen.reserve(est);
    let mut out: Vec<BootstrapSeedRef<'a>> = Vec::with_capacity(est);
    for seed in &config.bootstrap_seed_pools {
        if seen.insert(seed.address) {
            out.push(BootstrapSeedRef::Borrowed(seed));
        }
    }
    for (spec, mut hits) in active_factories.into_iter().zip(per_factory) {
        hits.sort_unstable_by_key(|&(seq, _)| seq);
        for (_seq, pool_addr) in hits.into_iter().take(cap) {
            if !pool_addr.is_zero() && seen.insert(pool_addr) {
                out.push(BootstrapSeedRef::Owned(BaseBootstrapPoolSeed {
                    address: pool_addr,
                    pool_kind: spec.pool_kind,
                    wire_abi: spec.wire_abi,
                    protocol_id: spec.factory.protocol_id,
                    version: spec.factory.version,
                    factory_address: Some(spec.factory_addr),
                    token0: None,
                    token1: None,
                    fee_ppm: None,
                    tick_spacing: None,
                    is_stable: None,
                    token0_decimals: None,
                    token1_decimals: None,
                }));
            }
        }
    }
    out.sort_unstable_by_key(|s| s.as_seed().address);
    out
}

fn commit_prepared_bootstrap_batches(
    snapshot: &mut PoolSnapshot,
    batches: Vec<Vec<(usize, PreparedBootstrapPool)>>,
) -> Result<(), BaseExExError> {
    let total_prepared = batches
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    if total_prepared == 0 {
        return Ok(());
    }
    let mut prepared: Vec<(usize, PreparedBootstrapPool)> = Vec::with_capacity(total_prepared);
    for batch in batches {
        prepared.extend(batch);
    }
    prepared.sort_unstable_by_key(|(idx, _)| *idx);

    let mut pool_addr_index = build_pool_addr_index(snapshot);
    pool_addr_index.reserve(prepared.len());
    let admitted_ids = {
        let batch_refs: Vec<(&DiscoveredEntityRecord, Option<PoolVenueMeta>)> = prepared
            .iter()
            .map(|(_, entry)| (&entry.record, Some(entry.venue_meta)))
            .collect();
        PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            snapshot,
            &batch_refs,
            InitialLiquidity::NonZero,
            &mut pool_addr_index,
        )?
    };
    if admitted_ids.is_empty() {
        return Ok(());
    }

    for (_, entry) in prepared {
        if let Some(live_state) = entry.live_state
            && let Some(&(_tag, row_index, _pool_id)) =
                pool_addr_index.get(&AddressBytes::from(entry.address))
        {
            apply_materialized_pool_state(snapshot, entry.pool_kind, row_index, live_state);
        }
    }
    Ok(())
}

fn resolve_token_decimals<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    addr: Address,
    override_dec: Option<u8>,
    pow10_fallback: Option<U256>,
    local_cache: &mut FastHashMap<Address, u8>,
    shared_cache: &RwLock<FastHashMap<Address, u8>>,
) -> Option<u8> {
    if let Some(dec) = override_dec {
        return Some(dec);
    }
    if let Some(&dec) = local_cache.get(&addr) {
        return Some(dec);
    }
    if let Some(&dec) = shared_cache.read().get(&addr) {
        local_cache.insert(addr, dec);
        return Some(dec);
    }
    if addr.is_zero() {
        return Some(18);
    }
    if let Some(dec) = pow10_fallback.and_then(decimals_from_pow10) {
        return Some(dec);
    }
    query_token_decimals(session, addr)
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass pool parameter hydration and live reserve/CLMM materialization avoiding redundant EVM view calls"
)]
fn prepare_and_materialize_pool_seed<B: SimStateRead>(
    anchor: BlockRef,
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    local_decimals: &mut FastHashMap<Address, u8>,
    shared_decimals: &RwLock<FastHashMap<Address, u8>>,
    seed: &BaseBootstrapPoolSeed,
) -> Option<PreparedBootstrapPool> {
    let acct = reader.basic_account(seed.address).ok()??;
    let codehash = acct.normalized_code_hash();
    if codehash == KECCAK256_EMPTY || codehash.is_zero() {
        return None;
    }

    let aero_meta = if matches!(seed.pool_kind, PoolKindTag::AeroV2)
        && (seed.token0.is_none()
            || seed.token1.is_none()
            || seed.is_stable.is_none()
            || seed.token0_decimals.is_none()
            || seed.token1_decimals.is_none())
    {
        query_aerov2_metadata(session, seed.address)
    } else {
        None
    };

    let tok0 = seed
        .token0
        .or_else(|| aero_meta.as_ref().map(|m| m.t0).filter(|a| !a.is_zero()))
        .or_else(|| query_address_view(session, seed.address, &SELECTOR_TOKEN0))?;
    let tok1 = seed
        .token1
        .or_else(|| aero_meta.as_ref().map(|m| m.t1).filter(|a| !a.is_zero()))
        .or_else(|| query_address_view(session, seed.address, &SELECTOR_TOKEN1))?;
    if tok0.is_zero() || tok1.is_zero() || tok0 == tok1 {
        return None;
    }

    let token0_decimals = resolve_token_decimals(
        session,
        tok0,
        seed.token0_decimals,
        aero_meta.as_ref().map(|m| m.dec0),
        local_decimals,
        shared_decimals,
    );
    let token1_decimals = resolve_token_decimals(
        session,
        tok1,
        seed.token1_decimals,
        aero_meta.as_ref().map(|m| m.dec1),
        local_decimals,
        shared_decimals,
    );

    let (mut fee_ppm, mut tick_spacing, mut is_stable) =
        (seed.fee_ppm, seed.tick_spacing, seed.is_stable);
    match seed.pool_kind {
        PoolKindTag::UniV2 => {
            fee_ppm = fee_ppm.or_else(|| query_pool_fee_ppm(session, seed.address));
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            fee_ppm = fee_ppm.or_else(|| query_pool_fee_ppm(session, seed.address));
            tick_spacing = tick_spacing.or_else(|| query_tick_spacing(session, seed.address));
        }
        PoolKindTag::AeroV2 => {
            is_stable = is_stable
                .or_else(|| aero_meta.as_ref().map(|m| m.is_stable))
                .or_else(|| query_bool_view(session, seed.address, &SELECTOR_STABLE));
            if fee_ppm.is_none() {
                if let (Some(factory_addr), Some(stable)) = (
                    seed.factory_address.filter(|addr| !addr.is_zero()),
                    is_stable,
                ) {
                    fee_ppm = query_solidly_factory_fee_ppm(
                        session,
                        factory_addr,
                        seed.address,
                        u8::from(stable),
                    );
                }
                fee_ppm = fee_ppm.or_else(|| query_pool_fee_ppm(session, seed.address));
            }
        }
        _ => {}
    }

    let params = DiscoveredPoolParams {
        fee_ppm,
        tick_spacing,
        is_stable,
        token0_decimals,
        token1_decimals,
        factory_address: seed.factory_address.map(AddressBytes::from),
    };
    let Some((dec0, dec1)) = is_admissible_bootstrap_record(seed.pool_kind, &params) else {
        tracing::debug!(
            target: "hpm::reth_base::bootstrap",
            pool = %seed.address,
            "skipping incomplete Base bootstrap pool candidate"
        );
        return None;
    };
    for (addr, dec) in [(tok0, dec0), (tok1, dec1)] {
        if local_decimals.insert(addr, dec).is_none() {
            shared_decimals.write().entry(addr).or_insert(dec);
        }
    }

    let live_state = match seed.pool_kind {
        PoolKindTag::UniV2 => query_univ2_reserves(session, seed.address)
            .map(|(r0, r1)| MaterializedPoolState::UniV2(r0, r1)),
        PoolKindTag::AeroV2 => aero_meta
            .as_ref()
            .map(|m| (m.r0, m.r1))
            .or_else(|| query_solidly_v2_reserves(session, seed.address))
            .map(|(r0, r1)| MaterializedPoolState::AeroV2(r0, r1)),
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => query_clmm_state(session, seed.address)
            .map(|(sp, tick, liq)| MaterializedPoolState::Clmm(sp, tick, liq)),
        _ => None,
    };

    let record = DiscoveredEntityRecord {
        chain_id: BASE_CHAIN.chain_id().0,
        block_number: anchor.number,
        block_hash: B256Bytes::from(anchor.hash),
        tx_hash: B256Bytes::default(),
        codehash: B256Bytes::from(codehash),
        impl_address: None,
        impl_codehash: None,
        safety_flags: SAFETY_FLAGS_ALL_CLEAN,
        entity: DiscoveredEntityKind::AmmPool {
            address: AddressBytes::from(seed.address),
            pool_kind_tag: seed.pool_kind as u8,
            wire_abi: seed.wire_abi as u8,
            tokens: vec![AddressBytes::from(tok0), AddressBytes::from(tok1)],
            singleton_pool_id: None,
            trust_tier: DiscoveryTrustTier::RegistryVerified,
        },
        pool_params: params,
    };

    let venue_meta = FactoryWatchRecord {
        address: AddressBytes::from(seed.factory_address.unwrap_or(seed.address)),
        pool_kind_tag: seed.pool_kind as u8,
        wire_abi: seed.wire_abi as u8,
        protocol_id: seed.protocol_id,
        version: seed.version,
        singleton_group: 0,
        trust_tier: DiscoveryTrustTier::RegistryVerified,
    }
    .to_pool_venue_meta();

    Some(PreparedBootstrapPool {
        record,
        venue_meta,
        address: seed.address,
        pool_kind: seed.pool_kind,
        live_state,
    })
}

fn apply_materialized_pool_state(
    snapshot: &mut PoolSnapshot,
    kind: PoolKindTag,
    row_index: u32,
    live_state: MaterializedPoolState,
) {
    let Ok(row) = usize::try_from(row_index) else {
        return;
    };
    match (kind, live_state) {
        (PoolKindTag::UniV2, MaterializedPoolState::UniV2(r0, r1)) => {
            if let Some(s) = snapshot.uni_v2.reserve0.get_mut(row) {
                *s = r0;
            }
            if let Some(s) = snapshot.uni_v2.reserve1.get_mut(row) {
                *s = r1;
            }
        }
        (PoolKindTag::AeroV2, MaterializedPoolState::AeroV2(r0, r1)) => {
            if let Some(s) = snapshot.aero_v2.reserve0.get_mut(row) {
                *s = U256Bytes::from(r0);
            }
            if let Some(s) = snapshot.aero_v2.reserve1.get_mut(row) {
                *s = U256Bytes::from(r1);
            }
        }
        (PoolKindTag::UniV3 | PoolKindTag::AeroCl, MaterializedPoolState::Clmm(sp, tick, liq)) => {
            let clmm = if matches!(kind, PoolKindTag::AeroCl) {
                &mut snapshot.aero_cl
            } else {
                &mut snapshot.uni_v3
            };
            if let Some(s) = clmm.sqrt_price_x96.get_mut(row) {
                *s = U256Bytes::from(sp);
            }
            if let Some(s) = clmm.tick.get_mut(row) {
                *s = tick;
            }
            if let Some(s) = clmm.liquidity.get_mut(row) {
                *s = liq;
            }
        }
        _ => {}
    }
}

fn plan_manifest_factory_probes<B: SimStateRead>(
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    cap: usize,
) -> (Vec<ActiveFactorySpec>, Vec<FactoryProbeTask>, Vec<usize>) {
    if cap == 0 {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let mut active_factories = Vec::new();
    let mut primary_tasks = Vec::new();
    let mut aerocl_indexed_indices = Vec::new();
    for factory in base_manifest_factories() {
        let (Some(pool_kind), Some(wire_abi)) = (
            pool_kind_from_u8(factory.pool_kind_tag),
            swap_wire_abi_from_u8(factory.wire_abi),
        ) else {
            continue;
        };
        let factory_addr = factory.address.to_address();
        let has_code = reader
            .basic_account(factory_addr)
            .ok()
            .flatten()
            .is_some_and(|acct| {
                let ch = acct.normalized_code_hash();
                ch != KECCAK256_EMPTY && !ch.is_zero()
            });
        if !has_code {
            continue;
        }
        let active_idx = active_factories.len();
        active_factories.push(ActiveFactorySpec {
            factory,
            factory_addr,
            pool_kind,
            wire_abi,
        });
        match pool_kind {
            PoolKindTag::AeroV2 => {
                let _ = push_indexed_factory_tasks(
                    session,
                    active_idx,
                    factory_addr,
                    &SELECTOR_ALL_POOLS_LENGTH,
                    SELECTOR_ALL_POOLS,
                    cap,
                    &mut primary_tasks,
                );
            }
            PoolKindTag::UniV2 => {
                let _ = push_indexed_factory_tasks(
                    session,
                    active_idx,
                    factory_addr,
                    &SELECTOR_ALL_PAIRS_LENGTH,
                    SELECTOR_ALL_PAIRS,
                    cap,
                    &mut primary_tasks,
                );
            }
            PoolKindTag::AeroCl => {
                if push_indexed_factory_tasks(
                    session,
                    active_idx,
                    factory_addr,
                    &SELECTOR_ALL_POOLS_LENGTH,
                    SELECTOR_ALL_POOLS,
                    cap,
                    &mut primary_tasks,
                ) {
                    aerocl_indexed_indices.push(active_idx);
                } else {
                    push_hub_pair_tasks(
                        active_idx,
                        factory_addr,
                        SELECTOR_SLIPSTREAM_GET_POOL,
                        &SLIPSTREAM_TICK_SPACINGS,
                        &mut primary_tasks,
                    );
                }
            }
            PoolKindTag::UniV3 => push_hub_pair_tasks(
                active_idx,
                factory_addr,
                SELECTOR_UNIV3_GET_POOL,
                &UNIV3_FEE_TIERS,
                &mut primary_tasks,
            ),
            _ => {}
        }
    }
    (active_factories, primary_tasks, aerocl_indexed_indices)
}

fn push_indexed_factory_tasks<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    active_idx: usize,
    factory_addr: Address,
    len_selector: &'static [u8],
    selector: [u8; 4],
    cap: usize,
    tasks: &mut Vec<FactoryProbeTask>,
) -> bool {
    let Some(total) = query_u64_view(session, factory_addr, len_selector) else {
        return false;
    };
    let limit = usize::try_from(total).unwrap_or(cap).min(cap);
    tasks.reserve(limit);
    for seq in 0..limit {
        tasks.push(FactoryProbeTask {
            active_idx,
            seq,
            factory_addr,
            selector,
            kind: ProbeTaskKind::Indexed(seq),
        });
    }
    limit > 0
}

fn push_hub_pair_tasks(
    active_idx: usize,
    factory_addr: Address,
    selector: [u8; 4],
    thirds: &[u32],
    tasks: &mut Vec<FactoryProbeTask>,
) {
    let mut seq: usize = 0;
    for (i, &tok_a) in BASE_HUB_TOKENS.iter().enumerate() {
        for &tok_b in BASE_HUB_TOKENS.iter().skip(i.saturating_add(1)) {
            for &third in thirds {
                tasks.push(FactoryProbeTask {
                    active_idx,
                    seq,
                    factory_addr,
                    selector,
                    kind: ProbeTaskKind::HubPair(tok_a, tok_b, third),
                });
                seq = seq.saturating_add(1);
            }
        }
    }
}

fn run_factory_probe_task<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    task: FactoryProbeTask,
) -> Option<(usize, usize, Address)> {
    let calldata = match task.kind {
        ProbeTaskKind::Indexed(pool_idx) => {
            let mut call = [0u8; 36];
            copy_slice(&mut call, 0..4, &task.selector);
            copy_slice(&mut call, 4..36, &U256::from(pool_idx).to_be_bytes::<32>());
            Bytes::copy_from_slice(&call)
        }
        ProbeTaskKind::HubPair(tok_a, tok_b, third) => {
            let mut call = [0u8; 100];
            copy_slice(&mut call, 0..4, &task.selector);
            copy_slice(&mut call, 16..36, tok_a.as_slice());
            copy_slice(&mut call, 48..68, tok_b.as_slice());
            copy_slice(&mut call, 68..100, &U256::from(third).to_be_bytes::<32>());
            Bytes::copy_from_slice(&call)
        }
    };
    query_address_calldata(session, task.factory_addr, calldata)
        .map(|addr| (task.active_idx, task.seq, addr))
}

fn copy_slice(dst: &mut [u8], range: core::ops::Range<usize>, src: &[u8]) {
    if let Some(slot) = dst.get_mut(range) {
        slot.copy_from_slice(src);
    }
}

fn is_zero_slice(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn decode_abi_bool(word: &[u8]) -> Option<bool> {
    let last = *word.get(31)?;
    (is_zero_slice(word.get(..31)?) && last <= 1).then_some(last == 1)
}

fn decode_abi_i24(word: &[u8]) -> Option<i32> {
    let b0 = *word.get(29)?;
    let fill = if (b0 & 0x80) != 0 { 0xff } else { 0x00 };
    word.get(..29)?
        .iter()
        .all(|&b| b == fill)
        .then_some(i32::from_be_bytes([
            fill,
            b0,
            *word.get(30)?,
            *word.get(31)?,
        ]))
}

fn decode_abi_uint_u128(word: &[u8], zero_prefix: usize) -> Option<u128> {
    is_zero_slice(word.get(..zero_prefix)?)
        .then(|| word.get(16..32)?.try_into().ok().map(u128::from_be_bytes))
        .flatten()
}

fn decimals_from_pow10(scale: U256) -> Option<u8> {
    let mut cur = U256::from(1u64);
    for dec in 0..=MAX_SUPPORTED_BOOTSTRAP_DECIMALS {
        if cur == scale {
            return Some(dec);
        }
        cur = cur.checked_mul(U256::from(10u64))?;
    }
    None
}

fn query_word_view<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    selector: &'static [u8],
) -> Option<[u8; 32]> {
    let res = session
        .static_view_call(target, Bytes::from_static(selector))
        .ok()?;
    res.output.get(..32)?.try_into().ok()
}

fn query_token_decimals<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    token: Address,
) -> Option<u8> {
    let word = query_word_view(session, token, &SELECTOR_DECIMALS)?;
    let dec = is_zero_slice(word.get(..31)?).then_some(*word.get(31)?)?;
    (dec <= MAX_SUPPORTED_BOOTSTRAP_DECIMALS).then_some(dec)
}

fn query_pool_fee_ppm<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<u32> {
    let word = query_word_view(session, pool, &SELECTOR_FEE)?;
    let fee = is_zero_slice(word.get(..29)?).then_some(u32::from_be_bytes([
        0,
        *word.get(29)?,
        *word.get(30)?,
        *word.get(31)?,
    ]))?;
    (fee < PPM_DENOMINATOR).then_some(fee)
}

fn query_tick_spacing<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<i32> {
    let ts = decode_abi_i24(&query_word_view(session, pool, &SELECTOR_TICK_SPACING)?)?;
    (ts > 0).then_some(ts)
}

fn query_bool_view<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    selector: &'static [u8],
) -> Option<bool> {
    decode_abi_bool(&query_word_view(session, target, selector)?)
}

fn query_aerov2_metadata<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<SolidlyMetadata> {
    let res = session
        .static_view_call(pool, Bytes::from_static(&SELECTOR_METADATA))
        .ok()?;
    let out = res.output.as_ref();
    let (w5, w6) = (out.get(160..192)?, out.get(192..224)?);
    if !is_zero_slice(w5.get(..12)?) || !is_zero_slice(w6.get(..12)?) {
        return None;
    }
    Some(SolidlyMetadata {
        dec0: U256::from_be_slice(out.get(0..32)?),
        dec1: U256::from_be_slice(out.get(32..64)?),
        r0: U256::from_be_slice(out.get(64..96)?),
        r1: U256::from_be_slice(out.get(96..128)?),
        is_stable: decode_abi_bool(out.get(128..160)?)?,
        t0: Address::from_slice(w5.get(12..32)?),
        t1: Address::from_slice(w6.get(12..32)?),
    })
}

fn decode_solidly_bps_to_ppm(output: &[u8]) -> Option<u32> {
    let bps = u32::try_from(U256::from_be_slice(output.get(..32)?)).ok()?;
    let ppm = bps.checked_mul(100)?;
    (ppm < PPM_DENOMINATOR).then_some(ppm)
}

fn query_solidly_factory_fee_ppm<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    factory: Address,
    pool: Address,
    stable_flag: u8,
) -> Option<u32> {
    let mut call_pair = [0u8; 68];
    copy_slice(&mut call_pair, 0..4, &SELECTOR_GET_FEE_PAIR);
    copy_slice(&mut call_pair, 16..36, pool.as_slice());
    if let Some(slot) = call_pair.get_mut(67) {
        *slot = stable_flag;
    }
    if let Ok(res) = session.static_view_call(factory, Bytes::copy_from_slice(&call_pair))
        && let Some(ppm) = decode_solidly_bps_to_ppm(res.output.as_ref())
    {
        return Some(ppm);
    }
    let mut call_single = [0u8; 36];
    copy_slice(&mut call_single, 0..4, &SELECTOR_GET_FEE_SINGLE);
    copy_slice(&mut call_single, 16..36, pool.as_slice());
    session
        .static_view_call(factory, Bytes::copy_from_slice(&call_single))
        .ok()
        .and_then(|res| decode_solidly_bps_to_ppm(res.output.as_ref()))
}

fn query_univ2_reserves<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<(u128, u128)> {
    let res = session
        .static_view_call(pool, Bytes::from_static(&SELECTOR_GET_RESERVES))
        .ok()?;
    let out = res.output.as_ref();
    let r0 = decode_abi_uint_u128(out.get(0..32)?, 18)?;
    let r1 = decode_abi_uint_u128(out.get(32..64)?, 18)?;
    is_zero_slice(out.get(64..92)?).then_some((r0, r1))
}

fn query_solidly_v2_reserves<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<(U256, U256)> {
    let res = session
        .static_view_call(pool, Bytes::from_static(&SELECTOR_GET_RESERVES))
        .ok()?;
    let out = res.output.as_ref();
    (out.len() >= 96).then(|| {
        Some((
            U256::from_be_slice(out.get(0..32)?),
            U256::from_be_slice(out.get(32..64)?),
        ))
    })?
}

fn query_clmm_state<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<(U256, i32, u128)> {
    let res = session
        .static_view_call(pool, Bytes::from_static(&SELECTOR_SLOT0))
        .ok()?;
    let out = res.output.as_ref();
    let w0 = out.get(0..32)?;
    if !is_zero_slice(w0.get(..12)?)
        || !is_zero_slice(out.get(64..94)?)
        || !is_zero_slice(out.get(96..126)?)
        || !is_zero_slice(out.get(128..158)?)
        || !is_zero_slice(out.get(160..191)?)
    {
        return None;
    }
    let tick = decode_abi_i24(out.get(32..64)?)?;
    let _unlocked = decode_abi_bool(out.get(192..224)?)?;
    let liq = decode_abi_uint_u128(&query_word_view(session, pool, &SELECTOR_LIQUIDITY)?, 16)?;
    Some((U256::from_be_slice(w0), tick, liq))
}

fn query_u64_view<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    selector: &'static [u8],
) -> Option<u64> {
    u64::try_from(U256::from_be_bytes(query_word_view(
        session, target, selector,
    )?))
    .ok()
}

fn query_address_view<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    selector: &'static [u8],
) -> Option<Address> {
    query_address_calldata(session, target, Bytes::from_static(selector))
}

fn query_address_calldata<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    calldata: Bytes,
) -> Option<Address> {
    let res = session.static_view_call(target, calldata).ok()?;
    let addr = Address::from_slice(res.output.get(12..32)?);
    (!addr.is_zero()).then_some(addr)
}

const fn pool_kind_from_u8(tag: u8) -> Option<PoolKindTag> {
    match tag {
        0 => Some(PoolKindTag::UniV2),
        1 => Some(PoolKindTag::AeroV2),
        2 => Some(PoolKindTag::UniV3),
        3 => Some(PoolKindTag::AeroCl),
        _ => None,
    }
}

fn swap_wire_abi_from_u8(tag: u8) -> Option<SwapWireAbi> {
    SwapWireAbi::ALL.get(usize::from(tag)).copied()
}

#[cfg(test)]
mod tests {
    use alloy_primitives::keccak256;
    use hpm_exex_indexer::SlotDecoderRegistry;
    use hpm_indexer::ReversibleAuxiliaryDelta;
    use hpm_pool_state::ReversibleBlockDelta;
    use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

    use super::*;

    fn admit_and_materialize_bootstrap_candidates<B: SimStateRead + Sync>(
        anchor: BlockRef,
        reader: &B,
        session: &mut Evm2ReplaySession<'_, B>,
        snapshot: &mut PoolSnapshot,
        candidates: impl IntoIterator<Item = BaseBootstrapPoolSeed>,
    ) -> Result<(), BaseExExError> {
        let seeds: Vec<BootstrapSeedRef<'_>> = candidates
            .into_iter()
            .map(BootstrapSeedRef::Owned)
            .collect();
        if seeds.is_empty() {
            return Ok(());
        }
        hydrate_bootstrap_pipeline(anchor, reader, session, snapshot, None, seeds)
    }

    fn materialize_admitted_bootstrap_pools<B, F>(
        anchor: BlockRef,
        reader: &B,
        session: &mut Evm2ReplaySession<'_, B>,
        snapshot: &mut PoolSnapshot,
        admitted_meta: &[(Address, PoolKindTag, B256)],
        lookup_row: F,
    ) where
        B: SimStateRead,
        F: Fn(AddressBytes) -> Option<u32>,
    {
        let mut decoders = SlotDecoderRegistry::new();
        let mut dummy_block_delta = ReversibleBlockDelta {
            block_number: anchor.number,
            block_hash: B256Bytes::from(anchor.hash),
            parent_hash: B256Bytes::from(anchor.parent_hash),
            uni_v2_deltas: Vec::new(),
            clmm_deltas: Vec::new(),
        };
        let mut dummy_aux_delta = ReversibleAuxiliaryDelta {
            block_number: anchor.number,
            block_hash: B256Bytes::from(anchor.hash),
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };
        let mut dummy_touched = Vec::new();

        for &(pool_addr, kind, codehash) in admitted_meta {
            let Some(row_index) = lookup_row(AddressBytes::from(pool_addr)) else {
                continue;
            };
            match kind {
                PoolKindTag::UniV2 => {
                    if let Ok(mat) = decoders.materialize_univ2_reserves(
                        pool_addr,
                        codehash,
                        anchor.number,
                        reader,
                        Some(session),
                    ) {
                        let _ = PoolSnapshotMutator::apply_univ2_reserves(
                            snapshot,
                            row_index,
                            mat.value.reserve0,
                            mat.value.reserve1,
                            &mut dummy_block_delta,
                            &mut dummy_touched,
                        );
                    }
                }
                PoolKindTag::AeroV2 => {
                    if let Ok(mat) = decoders.materialize_solidly_v2_reserves(
                        pool_addr,
                        codehash,
                        anchor.number,
                        reader,
                        Some(session),
                    ) {
                        let _ = PoolSnapshotMutator::apply_aero_v2_reserves(
                            snapshot,
                            row_index,
                            U256::from(mat.value.reserve0),
                            U256::from(mat.value.reserve1),
                            &mut dummy_aux_delta,
                            &mut dummy_touched,
                        );
                    }
                }
                PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                    if let Ok(mat) = decoders.materialize_clmm_state(
                        pool_addr,
                        codehash,
                        anchor.number,
                        reader,
                        Some(session),
                    ) {
                        let (slot0, liquidity) = mat.value;
                        let _ = PoolSnapshotMutator::apply_clmm_state(
                            snapshot,
                            kind,
                            row_index,
                            slot0.sqrt_price_x96,
                            slot0.tick,
                            liquidity,
                            &mut dummy_block_delta,
                            &mut dummy_touched,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn build_selector_router_bytecode(entries: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut code = Vec::new();
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);
        let dispatch_len = entries.len().saturating_mul(11);
        let header_len = 6usize.saturating_add(dispatch_len).saturating_add(5);
        let mut handler_offsets = Vec::with_capacity(entries.len());
        let mut cursor = header_len;
        for (_, ret) in entries {
            handler_offsets.push(cursor);
            let words = ret.len().div_ceil(32);
            cursor = cursor.saturating_add(
                1usize
                    .saturating_add(words.saturating_mul(36))
                    .saturating_add(6),
            );
        }
        for ((sel, _), &offset) in entries.iter().zip(&handler_offsets) {
            let pc = u16::try_from(offset).unwrap_or(u16::MAX);
            code.push(0x80);
            code.push(0x63);
            code.extend_from_slice(sel);
            code.push(0x14);
            code.push(0x61);
            code.extend_from_slice(&pc.to_be_bytes());
            code.push(0x57);
        }
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
        for (_, ret) in entries {
            code.push(0x5b);
            let words = ret.len().div_ceil(32);
            for w in 0..words {
                let start = w.saturating_mul(32);
                let mut word = [0u8; 32];
                if let Some(src) = ret.get(start..) {
                    let copy_len = src.len().min(32);
                    if let (Some(dst), Some(slice)) =
                        (word.get_mut(..copy_len), src.get(..copy_len))
                    {
                        dst.copy_from_slice(slice);
                    }
                }
                code.push(0x7f);
                code.extend_from_slice(&word);
                code.push(0x60);
                code.push(u8::try_from(start).unwrap_or(0));
                code.push(0x52);
            }
            let ret_len = u16::try_from(ret.len()).unwrap_or(u16::MAX);
            code.push(0x61);
            code.extend_from_slice(&ret_len.to_be_bytes());
            code.extend_from_slice(&[0x60, 0x00, 0xf3]);
        }
        code
    }

    fn abi_word_u256(val: U256) -> Vec<u8> {
        val.to_be_bytes::<32>().to_vec()
    }

    fn abi_word_address(addr: Address) -> Vec<u8> {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(12..32) {
            dst.copy_from_slice(addr.as_slice());
        }
        word.to_vec()
    }

    fn sequential_reference_admit_and_materialize<B: SimStateRead>(
        anchor: BlockRef,
        reader: &B,
        session: &mut Evm2ReplaySession<'_, B>,
        candidates: &[BaseBootstrapPoolSeed],
    ) -> PoolSnapshot {
        let mut snapshot = build_empty_base_snapshot(anchor);
        let mut admitted_meta: Vec<(Address, PoolKindTag, B256)> = Vec::new();
        for seed in candidates {
            let Some(acct) = reader.basic_account(seed.address).ok().flatten() else {
                continue;
            };
            let codehash = acct.normalized_code_hash();
            if codehash == KECCAK256_EMPTY || codehash.is_zero() {
                continue;
            }
            let Some(tok0) = seed
                .token0
                .or_else(|| query_address_view(session, seed.address, &SELECTOR_TOKEN0))
            else {
                continue;
            };
            let Some(tok1) = seed
                .token1
                .or_else(|| query_address_view(session, seed.address, &SELECTOR_TOKEN1))
            else {
                continue;
            };
            if tok0.is_zero() || tok1.is_zero() || tok0 == tok1 {
                continue;
            }
            let mut record = DiscoveredEntityRecord {
                chain_id: BASE_CHAIN.chain_id().0,
                block_number: anchor.number,
                block_hash: B256Bytes::from(anchor.hash),
                tx_hash: B256Bytes::default(),
                codehash: B256Bytes::from(codehash),
                impl_address: None,
                impl_codehash: None,
                safety_flags: SAFETY_FLAGS_ALL_CLEAN,
                entity: DiscoveredEntityKind::AmmPool {
                    address: AddressBytes::from(seed.address),
                    pool_kind_tag: seed.pool_kind as u8,
                    wire_abi: seed.wire_abi as u8,
                    tokens: vec![AddressBytes::from(tok0), AddressBytes::from(tok1)],
                    singleton_pool_id: None,
                    trust_tier: DiscoveryTrustTier::RegistryVerified,
                },
                pool_params: DiscoveredPoolParams {
                    fee_ppm: seed.fee_ppm,
                    tick_spacing: seed.tick_spacing,
                    is_stable: seed.is_stable,
                    token0_decimals: seed.token0_decimals,
                    token1_decimals: seed.token1_decimals,
                    factory_address: seed.factory_address.map(AddressBytes::from),
                },
            };
            PoolSnapshotMutator::hydrate_discovered_pool_params(&snapshot, &mut record, session);
            let venue_meta = FactoryWatchRecord {
                address: AddressBytes::from(seed.factory_address.unwrap_or(seed.address)),
                pool_kind_tag: seed.pool_kind as u8,
                wire_abi: seed.wire_abi as u8,
                protocol_id: seed.protocol_id,
                version: seed.version,
                singleton_group: 0,
                trust_tier: DiscoveryTrustTier::RegistryVerified,
            }
            .to_pool_venue_meta();
            if let Ok(Some(_)) = PoolSnapshotMutator::admit_discovered_amm_pool(
                &mut snapshot,
                &record,
                Some(venue_meta),
                InitialLiquidity::NonZero,
            ) {
                admitted_meta.push((seed.address, seed.pool_kind, codehash));
            }
        }
        let addr_index = build_pool_addr_index(&snapshot);
        materialize_admitted_bootstrap_pools(
            anchor,
            reader,
            session,
            &mut snapshot,
            &admitted_meta,
            |addr| {
                addr_index
                    .get(&addr)
                    .map(|&(_tag, row_index, _pool_id)| row_index)
            },
        );
        PoolSnapshotMutator::finalize_and_validate(
            &mut snapshot,
            PoolSnapshotHeader::from_block_ref(anchor),
        )
        .ok();
        snapshot
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "multi-family parity test comparing batched vs sequential admission across edge cases"
    )]
    fn batched_bootstrap_admission_is_bit_exact_with_sequential_across_mixed_and_invalid_seeds()
    -> eyre::Result<()> {
        let anchor = BlockRef {
            chain: BASE_CHAIN,
            number: 25_000_000,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_780_000_000,
        };
        let header = SnapshotHeader {
            chain: BASE_CHAIN,
            block_number: anchor.number,
            block_hash: anchor.hash,
            parent_hash: anchor.parent_hash,
            state_root: anchor.state_root,
            timestamp: anchor.timestamp,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::ZERO),
        };
        let mut witness = OfflineWitnessSnapshot::pinned_to(header);

        let [weth, usdc, _, cbbtc, ..] = BASE_HUB_TOKENS;
        let bad_dec_tok = Address::repeat_byte(0xee);
        let shared_only_on_bad = Address::repeat_byte(0xed);

        for (tok, dec) in [
            (weth, 18u8),
            (usdc, 6u8),
            (cbbtc, 8u8),
            (bad_dec_tok, 40u8),
            (shared_only_on_bad, 12u8),
        ] {
            let code = build_selector_router_bytecode(&[(
                [0x31, 0x3c, 0xe5, 0x67],
                abi_word_u256(U256::from(dec)),
            )]);
            witness.insert_contract(tok, &code, U256::ZERO, 1);
        }

        let factory = address!("0x420DD381b31aEf6683db6B902084cB0FFECe40Da");
        let factory_code = build_selector_router_bytecode(&[(
            [0xcc, 0x56, 0xb2, 0xc5],
            abi_word_u256(U256::from(30u64)),
        )]);
        witness.insert_contract(factory, &factory_code, U256::ZERO, 1);

        let mut seeds: Vec<BaseBootstrapPoolSeed> = Vec::new();

        // 1. Valid AeroV2 volatile pool (WETH/USDC).
        let p_aero_vol = Address::repeat_byte(0x11);
        let mut reserves_ret = Vec::with_capacity(96);
        reserves_ret.extend_from_slice(&abi_word_u256(U256::from(500_000_000_000u64)));
        reserves_ret.extend_from_slice(&abi_word_u256(U256::from(200_000_000_000_000_000_000u128)));
        reserves_ret.extend_from_slice(&abi_word_u256(U256::from(anchor.timestamp)));
        let aero_vol_code = build_selector_router_bytecode(&[
            (SELECTOR_TOKEN0, abi_word_address(usdc)),
            (SELECTOR_TOKEN1, abi_word_address(weth)),
            ([0x22, 0xbe, 0x3d, 0xe1], abi_word_u256(U256::ZERO)),
            (
                [0xdd, 0xca, 0x3f, 0x43],
                abi_word_u256(U256::from(3_000u64)),
            ),
            ([0x09, 0x02, 0xf1, 0xac], reserves_ret.clone()),
        ]);
        witness.insert_contract(p_aero_vol, &aero_vol_code, U256::ZERO, 1);
        seeds.push(BaseBootstrapPoolSeed {
            address: p_aero_vol,
            pool_kind: PoolKindTag::AeroV2,
            wire_abi: SwapWireAbi::SolidlyV2,
            protocol_id: 2,
            version: 2,
            factory_address: Some(factory),
            token0: None,
            token1: None,
            fee_ppm: None,
            tick_spacing: None,
            is_stable: None,
            token0_decimals: None,
            token1_decimals: None,
        });

        // 2. Duplicate of p_aero_vol (must be skipped cleanly by pool_addr_index!).
        seeds.push(BaseBootstrapPoolSeed {
            address: p_aero_vol,
            pool_kind: PoolKindTag::AeroV2,
            wire_abi: SwapWireAbi::SolidlyV2,
            protocol_id: 2,
            version: 2,
            factory_address: Some(factory),
            token0: Some(usdc),
            token1: Some(weth),
            fee_ppm: Some(3_000),
            tick_spacing: None,
            is_stable: Some(false),
            token0_decimals: None,
            token1_decimals: None,
        });

        // 3. Unadmissible seed (missing fee on UniV3 + excessive decimals > 36) must NOT pollute
        //    token_decimals_cache or snapshot.tokens!
        let p_bad = Address::repeat_byte(0x22);
        let bad_code = build_selector_router_bytecode(&[
            (SELECTOR_TOKEN0, abi_word_address(bad_dec_tok)),
            (SELECTOR_TOKEN1, abi_word_address(shared_only_on_bad)),
        ]);
        witness.insert_contract(p_bad, &bad_code, U256::ZERO, 1);
        seeds.push(BaseBootstrapPoolSeed {
            address: p_bad,
            pool_kind: PoolKindTag::UniV3,
            wire_abi: SwapWireAbi::UniV3Router02,
            protocol_id: 1,
            version: 3,
            factory_address: None,
            token0: None,
            token1: None,
            fee_ppm: None,
            tick_spacing: None,
            is_stable: None,
            token0_decimals: None,
            token1_decimals: None,
        });

        // 4. EOA without code (must be skipped before admission).
        let p_eoa = Address::repeat_byte(0x33);
        witness.insert_eoa(p_eoa, U256::ZERO, 0);
        seeds.push(BaseBootstrapPoolSeed {
            address: p_eoa,
            pool_kind: PoolKindTag::UniV2,
            wire_abi: SwapWireAbi::UniV2,
            protocol_id: 0,
            version: 2,
            factory_address: None,
            token0: Some(usdc),
            token1: Some(weth),
            fee_ppm: Some(3_000),
            tick_spacing: None,
            is_stable: None,
            token0_decimals: Some(6),
            token1_decimals: Some(18),
        });

        // 5. Valid UniV2 pool reusing cached WETH + new cbBTC.
        let p_uni2 = Address::repeat_byte(0x44);
        let uni2_code = build_selector_router_bytecode(&[
            (SELECTOR_TOKEN0, abi_word_address(weth)),
            (SELECTOR_TOKEN1, abi_word_address(cbbtc)),
            ([0x09, 0x02, 0xf1, 0xac], reserves_ret),
        ]);
        witness.insert_contract(p_uni2, &uni2_code, U256::ZERO, 1);
        seeds.push(BaseBootstrapPoolSeed {
            address: p_uni2,
            pool_kind: PoolKindTag::UniV2,
            wire_abi: SwapWireAbi::UniV2,
            protocol_id: 0,
            version: 2,
            factory_address: None,
            token0: None,
            token1: None,
            fee_ppm: Some(3_000),
            tick_spacing: None,
            is_stable: None,
            token0_decimals: None,
            token1_decimals: None,
        });

        // 6. Valid UniV3 CLMM pool reusing cached USDC + cbBTC.
        let p_uni3 = Address::repeat_byte(0x55);
        let sqrt_p = U256::from(1u128 << 96);
        let mut slot0_ret = Vec::with_capacity(224);
        slot0_ret.extend_from_slice(&abi_word_u256(sqrt_p));
        for _ in 0..6 {
            slot0_ret.extend_from_slice(&abi_word_u256(U256::ZERO));
        }
        let uni3_code = build_selector_router_bytecode(&[
            (SELECTOR_TOKEN0, abi_word_address(usdc)),
            (SELECTOR_TOKEN1, abi_word_address(cbbtc)),
            ([0xdd, 0xca, 0x3f, 0x43], abi_word_u256(U256::from(500u64))),
            ([0xd0, 0xc9, 0x3a, 0x7c], abi_word_u256(U256::from(10u64))),
            ([0x38, 0x50, 0xc7, 0xbd], slot0_ret),
            (
                [0x1a, 0x68, 0x65, 0x02],
                abi_word_u256(U256::from(9_000_000u64)),
            ),
        ]);
        witness.insert_contract(p_uni3, &uni3_code, U256::ZERO, 1);
        seeds.push(BaseBootstrapPoolSeed {
            address: p_uni3,
            pool_kind: PoolKindTag::UniV3,
            wire_abi: SwapWireAbi::UniV3Router02,
            protocol_id: 1,
            version: 3,
            factory_address: None,
            token0: None,
            token1: None,
            fee_ppm: None,
            tick_spacing: None,
            is_stable: None,
            token0_decimals: None,
            token1_decimals: None,
        });

        let db = OfflineWitnessDb::new(witness, WitnessMissPolicy::AllowEmptyAccountLookup);

        let mut ref_session = Evm2ReplaySession::new(
            ChainSimulator::for_header(
                header,
                SimulationBlockMode::HistoricalReplay,
                Address::ZERO,
                BaseL1FeeConfig::zero(anchor.number),
            )?
            .with_prevrandao(B256::ZERO),
            &db,
        );
        let expected_snap =
            sequential_reference_admit_and_materialize(anchor, &db, &mut ref_session, &seeds);

        let mut batched_session = Evm2ReplaySession::new(
            ChainSimulator::for_header(
                header,
                SimulationBlockMode::HistoricalReplay,
                Address::ZERO,
                BaseL1FeeConfig::zero(anchor.number),
            )?
            .with_prevrandao(B256::ZERO),
            &db,
        );
        let mut batched_snap = build_empty_base_snapshot(anchor);
        admit_and_materialize_bootstrap_candidates(
            anchor,
            &db,
            &mut batched_session,
            &mut batched_snap,
            seeds,
        )?;
        PoolSnapshotMutator::finalize_and_validate(
            &mut batched_snap,
            PoolSnapshotHeader::from_block_ref(anchor),
        )?;

        assert_eq!(batched_snap.csr.num_pools, 3);
        assert_eq!(batched_snap.tokens.len(), 3);
        let expected_rkyv = expected_snap.to_rkyv_bytes()?;
        let batched_rkyv = batched_snap.to_rkyv_bytes()?;
        assert_eq!(
            batched_rkyv.as_slice(),
            expected_rkyv.as_slice(),
            "batched bootstrap PoolSnapshot rkyv bytes must match sequential admission bit-for-bit"
        );
        assert_eq!(
            keccak256(batched_rkyv.as_slice()),
            keccak256(expected_rkyv.as_slice()),
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies parallel multi-worker bootstrap parity across all four AMM families, AeroV2 metadata fusion, EOAs, duplicates, and >36 decimals"
    )]
    fn parallel_bootstrap_hydration_is_bit_exact_with_sequential_across_all_families_and_metadata()
    -> eyre::Result<()> {
        let anchor = BlockRef {
            chain: BASE_CHAIN,
            number: 25_100_000,
            hash: B256::repeat_byte(0x21),
            parent_hash: B256::repeat_byte(0x20),
            state_root: B256::repeat_byte(0x32),
            timestamp: 1_780_100_000,
        };
        let header = SnapshotHeader {
            chain: BASE_CHAIN,
            block_number: anchor.number,
            block_hash: anchor.hash,
            parent_hash: anchor.parent_hash,
            state_root: anchor.state_root,
            timestamp: anchor.timestamp,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x09)),
        };
        let mut witness = OfflineWitnessSnapshot::pinned_to(header);

        let [weth, usdc, bridged_usdc, cbbtc, cbeth, aero] = BASE_HUB_TOKENS;
        let tokens = [
            (weth, 18u8, U256::from(1_000_000_000_000_000_000u64)),
            (usdc, 6u8, U256::from(1_000_000u64)),
            (bridged_usdc, 6u8, U256::from(1_000_000u64)),
            (cbbtc, 8u8, U256::from(100_000_000u64)),
            (cbeth, 18u8, U256::from(1_000_000_000_000_000_000u64)),
            (aero, 18u8, U256::from(1_000_000_000_000_000_000u64)),
        ];
        for &(tok, dec, _) in &tokens {
            let code = build_selector_router_bytecode(&[(
                SELECTOR_DECIMALS,
                abi_word_u256(U256::from(dec)),
            )]);
            witness.insert_contract(tok, &code, U256::ZERO, 1);
        }
        let bad_tok = Address::repeat_byte(0xfa);
        let bad_tok_code = build_selector_router_bytecode(&[(
            SELECTOR_DECIMALS,
            abi_word_u256(U256::from(37u64)),
        )]);
        witness.insert_contract(bad_tok, &bad_tok_code, U256::ZERO, 1);

        let aero_factory = address!("0x420DD381b31aEf6683db6B902084cB0FFECe40Da");
        let factory_code = build_selector_router_bytecode(&[(
            SELECTOR_GET_FEE_PAIR,
            abi_word_u256(U256::from(25u64)),
        )]);
        witness.insert_contract(aero_factory, &factory_code, U256::ZERO, 1);

        let mut seeds = Vec::with_capacity(48);
        let sqrt_p = U256::from(1u128 << 96);
        for i in 0u8..40 {
            let mut addr_bytes = [0u8; 20];
            if let Some(first) = addr_bytes.first_mut() {
                *first = 0x77;
            }
            if let Some(last) = addr_bytes.last_mut() {
                *last = i.saturating_add(1);
            }
            let pool_addr = Address::from(addr_bytes);
            let idx0 = usize::from(i).checked_rem(tokens.len()).unwrap_or(0);
            let idx1 = usize::from(i)
                .saturating_add(1)
                .checked_rem(tokens.len())
                .unwrap_or(1);
            let &(t0, _, d0_scale) = tokens.get(idx0).ok_or_else(|| eyre::eyre!("tok0"))?;
            let &(t1, _, d1_scale) = tokens.get(idx1).ok_or_else(|| eyre::eyre!("tok1"))?;
            let r0 = U256::from(1_000_000u64.saturating_add(u64::from(i).saturating_mul(17)));
            let r1 = U256::from(2_000_000u64.saturating_add(u64::from(i).saturating_mul(29)));
            let mut reserves_ret = Vec::with_capacity(96);
            reserves_ret.extend_from_slice(&abi_word_u256(r0));
            reserves_ret.extend_from_slice(&abi_word_u256(r1));
            reserves_ret.extend_from_slice(&abi_word_u256(U256::from(anchor.timestamp)));

            match i.checked_rem(5).unwrap_or(0) {
                0 => {
                    // AeroV2 WITH `metadata()` returning all 7 fields.
                    let is_stable = i.checked_rem(2) == Some(0);
                    let mut meta_ret = Vec::with_capacity(224);
                    meta_ret.extend_from_slice(&abi_word_u256(d0_scale));
                    meta_ret.extend_from_slice(&abi_word_u256(d1_scale));
                    meta_ret.extend_from_slice(&abi_word_u256(r0));
                    meta_ret.extend_from_slice(&abi_word_u256(r1));
                    meta_ret.extend_from_slice(&abi_word_u256(U256::from(u64::from(is_stable))));
                    meta_ret.extend_from_slice(&abi_word_address(t0));
                    meta_ret.extend_from_slice(&abi_word_address(t1));
                    let code = build_selector_router_bytecode(&[
                        (SELECTOR_METADATA, meta_ret),
                        (SELECTOR_TOKEN0, abi_word_address(t0)),
                        (SELECTOR_TOKEN1, abi_word_address(t1)),
                        (
                            SELECTOR_STABLE,
                            abi_word_u256(U256::from(u64::from(is_stable))),
                        ),
                        (SELECTOR_GET_RESERVES, reserves_ret),
                    ]);
                    witness.insert_contract(pool_addr, &code, U256::ZERO, 1);
                    seeds.push(BaseBootstrapPoolSeed {
                        address: pool_addr,
                        pool_kind: PoolKindTag::AeroV2,
                        wire_abi: SwapWireAbi::SolidlyV2,
                        protocol_id: 2,
                        version: 2,
                        factory_address: Some(aero_factory),
                        token0: None,
                        token1: None,
                        fee_ppm: None,
                        tick_spacing: None,
                        is_stable: None,
                        token0_decimals: None,
                        token1_decimals: None,
                    });
                }
                1 => {
                    // AeroV2 WITHOUT `metadata()` (fallback to token0/token1/stable/getReserves).
                    let code = build_selector_router_bytecode(&[
                        (SELECTOR_TOKEN0, abi_word_address(t0)),
                        (SELECTOR_TOKEN1, abi_word_address(t1)),
                        (SELECTOR_STABLE, abi_word_u256(U256::ZERO)),
                        (SELECTOR_GET_RESERVES, reserves_ret),
                    ]);
                    witness.insert_contract(pool_addr, &code, U256::ZERO, 1);
                    seeds.push(BaseBootstrapPoolSeed {
                        address: pool_addr,
                        pool_kind: PoolKindTag::AeroV2,
                        wire_abi: SwapWireAbi::SolidlyV2,
                        protocol_id: 2,
                        version: 2,
                        factory_address: Some(aero_factory),
                        token0: None,
                        token1: None,
                        fee_ppm: None,
                        tick_spacing: None,
                        is_stable: None,
                        token0_decimals: None,
                        token1_decimals: None,
                    });
                }
                2 => {
                    // UniV2 pool.
                    let code = build_selector_router_bytecode(&[
                        (SELECTOR_TOKEN0, abi_word_address(t0)),
                        (SELECTOR_TOKEN1, abi_word_address(t1)),
                        (SELECTOR_FEE, abi_word_u256(U256::from(3_000u64))),
                        (SELECTOR_GET_RESERVES, reserves_ret),
                    ]);
                    witness.insert_contract(pool_addr, &code, U256::ZERO, 1);
                    seeds.push(BaseBootstrapPoolSeed {
                        address: pool_addr,
                        pool_kind: PoolKindTag::UniV2,
                        wire_abi: SwapWireAbi::UniV2,
                        protocol_id: 0,
                        version: 2,
                        factory_address: None,
                        token0: None,
                        token1: None,
                        fee_ppm: None,
                        tick_spacing: None,
                        is_stable: None,
                        token0_decimals: None,
                        token1_decimals: None,
                    });
                }
                3 => {
                    // UniV3 / AeroCl CLMM with negative two's-complement `int24` tick.
                    let [_, n1, n2, n3] = (-120i32).to_be_bytes();
                    let mut neg_tick_word = [0xffu8; 32];
                    if let Some(tail) = neg_tick_word.get_mut(29..32) {
                        tail.copy_from_slice(&[n1, n2, n3]);
                    }
                    let mut slot0_ret = Vec::with_capacity(224);
                    slot0_ret.extend_from_slice(&abi_word_u256(sqrt_p));
                    slot0_ret.extend_from_slice(&neg_tick_word);
                    for _ in 0..4 {
                        slot0_ret.extend_from_slice(&abi_word_u256(U256::ZERO));
                    }
                    slot0_ret.extend_from_slice(&abi_word_u256(U256::from(1u64)));
                    let code = build_selector_router_bytecode(&[
                        (SELECTOR_TOKEN0, abi_word_address(t0)),
                        (SELECTOR_TOKEN1, abi_word_address(t1)),
                        (SELECTOR_FEE, abi_word_u256(U256::from(500u64))),
                        (SELECTOR_TICK_SPACING, abi_word_u256(U256::from(10u64))),
                        (SELECTOR_SLOT0, slot0_ret),
                        (
                            SELECTOR_LIQUIDITY,
                            abi_word_u256(U256::from(4_000_000u64.saturating_add(u64::from(i)))),
                        ),
                    ]);
                    witness.insert_contract(pool_addr, &code, U256::ZERO, 1);
                    let is_aero_cl = i.checked_rem(2) == Some(1);
                    seeds.push(BaseBootstrapPoolSeed {
                        address: pool_addr,
                        pool_kind: if is_aero_cl {
                            PoolKindTag::AeroCl
                        } else {
                            PoolKindTag::UniV3
                        },
                        wire_abi: if is_aero_cl {
                            SwapWireAbi::SlipstreamCl
                        } else {
                            SwapWireAbi::UniV3Router02
                        },
                        protocol_id: if is_aero_cl { 2 } else { 1 },
                        version: 3,
                        factory_address: None,
                        token0: None,
                        token1: None,
                        fee_ppm: None,
                        tick_spacing: None,
                        is_stable: None,
                        token0_decimals: None,
                        token1_decimals: None,
                    });
                }
                _ => {
                    // Mix of EOAs and invalid >36-decimal pools.
                    if i.checked_rem(2) == Some(0) {
                        witness.insert_eoa(pool_addr, U256::ZERO, 0);
                    } else {
                        let code = build_selector_router_bytecode(&[
                            (SELECTOR_TOKEN0, abi_word_address(bad_tok)),
                            (SELECTOR_TOKEN1, abi_word_address(t1)),
                            (SELECTOR_FEE, abi_word_u256(U256::from(3_000u64))),
                        ]);
                        witness.insert_contract(pool_addr, &code, U256::ZERO, 1);
                    }
                    seeds.push(BaseBootstrapPoolSeed {
                        address: pool_addr,
                        pool_kind: PoolKindTag::UniV2,
                        wire_abi: SwapWireAbi::UniV2,
                        protocol_id: 0,
                        version: 2,
                        factory_address: None,
                        token0: None,
                        token1: None,
                        fee_ppm: None,
                        tick_spacing: None,
                        is_stable: None,
                        token0_decimals: None,
                        token1_decimals: None,
                    });
                }
            }
        }
        // Append duplicate of the first pool to ensure parallel deduplication parity.
        if let Some(first) = seeds.first().cloned() {
            seeds.push(first);
        }

        let db = OfflineWitnessDb::new(witness, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mk_session = || -> eyre::Result<Evm2ReplaySession<'_, OfflineWitnessDb>> {
            Ok(Evm2ReplaySession::new(
                ChainSimulator::for_header(
                    header,
                    SimulationBlockMode::HistoricalReplay,
                    Address::ZERO,
                    BaseL1FeeConfig::zero(anchor.number),
                )?
                .with_prevrandao(B256::repeat_byte(0x09)),
                &db,
            ))
        };

        let mut seq_sess = mk_session()?;
        let expected =
            sequential_reference_admit_and_materialize(anchor, &db, &mut seq_sess, &seeds);

        let mut par_sess = mk_session()?;
        let mut actual = build_empty_base_snapshot(anchor);
        admit_and_materialize_bootstrap_candidates(anchor, &db, &mut par_sess, &mut actual, seeds)?;
        PoolSnapshotMutator::finalize_and_validate(
            &mut actual,
            PoolSnapshotHeader::from_block_ref(anchor),
        )?;

        assert_eq!(actual.csr.num_pools, 32);
        let exp_bytes = expected.to_rkyv_bytes()?;
        let act_bytes = actual.to_rkyv_bytes()?;
        assert_eq!(act_bytes.as_slice(), exp_bytes.as_slice());
        assert_eq!(
            keccak256(act_bytes.as_slice()),
            keccak256(exp_bytes.as_slice())
        );
        Ok(())
    }
}
