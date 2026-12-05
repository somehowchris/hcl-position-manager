//! Non-genesis cold-start bootstrap for `"hpm-indexer"` on Base (`W2-05b`, `SPEC-15`, `ADR-030`).
//!
//! Enforces that opening a fresh HPM data directory at a non-genesis Base head (`block_number > 0`)
//! **NEVER** silently writes an empty `PoolSnapshot` checkpoint. Instead, callers must either:
//! 1. Supply a verified crash-atomic `.rkyv` seed snapshot via `--hpm.seed-snapshot <PATH>`
//!    ([`load_and_verify_seed_snapshot`]), OR
//! 2. Hydrate existing Base AMM pools directly from live local MDBX state at `anchor` using
//!    manifest-pinned Base factories (`UniversalDiscoveryEngine::for_chain(Chain::Base)`) and/or
//!    configured [`BaseBootstrapPoolSeed`] entries ([`hydrate_base_bootstrap_snapshot_from_mdbx`]).

use std::collections::BTreeMap;
use std::path::Path;

use alloy_consensus::{BlockHeader, Header};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, address};
use hpm_domain::{BlockRef, SwapWireAbi};
use hpm_exex_core::{CanonicalStateReader, DiscoveredEntityKind, DiscoveryTrustTier};
use hpm_exex_indexer::discovery::SAFETY_FLAGS_ALL_CLEAN;
use hpm_exex_indexer::{
    DiscoveredEntityRecord, DiscoveredPoolParams, FactoryWatchRecord, InitialLiquidity,
    PoolSnapshotMutator, SlotDecoderRegistry, UniversalDiscoveryEngine, build_pool_addr_index,
};
use hpm_indexer::ReversibleAuxiliaryDelta;
use hpm_pool_state::{
    AddressBytes, B256Bytes, PoolBitmaps, PoolGraphCsr, PoolKindTag, PoolSnapshot,
    PoolSnapshotHeader, ReversibleBlockDelta,
};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, Evm2ReplaySession, SimStateRead, SimulationBlockMode,
};
use reth_storage_api::HeaderProvider;

use crate::exex::{BASE_CHAIN, BaseExExError, HpmBaseHostConfig};

/// Default upper bound on pools enumerated per Base factory during cold-start MDBX hydration.
pub const DEFAULT_MAX_BOOTSTRAP_POOLS_PER_FACTORY: usize = 256;

/// `allPoolsLength()` (`0xefde4e64`) — Solidly / Aerodrome v2 & Slipstream factories.
const SELECTOR_ALL_POOLS_LENGTH: [u8; 4] = [0xef, 0xde, 0x4e, 0x64];
/// `allPools(uint256)` (`0x41d1de97`) — Solidly / Aerodrome v2 & Slipstream factories.
const SELECTOR_ALL_POOLS: [u8; 4] = [0x41, 0xd1, 0xde, 0x97];
/// `allPairsLength()` (`0x574f2ba3`) — Uniswap v2 / `BaseSwap` / `SushiSwap` v2 factories.
const SELECTOR_ALL_PAIRS_LENGTH: [u8; 4] = [0x57, 0x4f, 0x2b, 0xa3];
/// `allPairs(uint256)` (`0x1e3dd18b`) — Uniswap v2 / `BaseSwap` / `SushiSwap` v2 factories.
const SELECTOR_ALL_PAIRS: [u8; 4] = [0x1e, 0x3d, 0xd1, 0x8b];
/// `getPool(address,address,uint24)` (`0x1698ee82`) — Uniswap v3 factories.
const SELECTOR_UNIV3_GET_POOL: [u8; 4] = [0x16, 0x98, 0xee, 0x82];
/// `getPool(address,address,int24)` (`0x28af8d0b`) — Aerodrome Slipstream CL factories.
const SELECTOR_SLIPSTREAM_GET_POOL: [u8; 4] = [0x28, 0xaf, 0x8d, 0x0b];
/// `token0()` (`0x0dfe1681`).
const SELECTOR_TOKEN0: [u8; 4] = [0x0d, 0xfe, 0x16, 0x81];
/// `token1()` (`0xd21220a7`).
const SELECTOR_TOKEN1: [u8; 4] = [0xd2, 0x12, 0x20, 0xa7];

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

/// Standard Aerodrome Slipstream tick spacings probed on Base Mainnet.
const SLIPSTREAM_TICK_SPACINGS: [i32; 5] = [1, 50, 100, 200, 2_000];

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

/// Hydrates existing Base AMM pools directly from live local MDBX state pinned at `anchor`
/// (`W2-05b`) using manifest-pinned Base factories (`UniversalDiscoveryEngine::for_chain(Chain::Base)`)
/// plus any explicit [`HpmBaseHostConfig::bootstrap_seed_pools`].
///
/// Executes 100% locally via `evm2` `Evm2ReplaySession::static_view_call` over `reader` (zero RPC,
/// zero external APIs, zero `dyn`), hydrates venue parameters (`decimals`, `fee`, `tickSpacing`,
/// `stable`), admits valid pools, and materializes live reserves / CLMM `slot0` + `liquidity`.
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

    let mut session = Evm2ReplaySession::new(chain_sim, reader);
    let mut snapshot = build_empty_base_snapshot(anchor);

    let candidates = collect_bootstrap_pool_candidates(reader, &mut session, config);
    if candidates.is_empty() {
        return Ok(snapshot);
    }

    let mut admitted_meta: Vec<(Address, PoolKindTag, B256)> = Vec::new();
    for seed in candidates.into_values() {
        if let Some(meta) =
            admit_bootstrap_pool_seed(anchor, reader, &mut session, &mut snapshot, &seed)
        {
            admitted_meta.push(meta);
        }
    }

    if admitted_meta.is_empty() {
        return Ok(snapshot);
    }

    materialize_admitted_bootstrap_pools(
        anchor,
        reader,
        &mut session,
        &mut snapshot,
        &admitted_meta,
    );

    PoolSnapshotMutator::finalize_and_validate(
        &mut snapshot,
        PoolSnapshotHeader::from_block_ref(anchor),
    )?;
    Ok(snapshot)
}

fn admit_bootstrap_pool_seed<B: SimStateRead>(
    anchor: BlockRef,
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    snapshot: &mut PoolSnapshot,
    seed: &BaseBootstrapPoolSeed,
) -> Option<(Address, PoolKindTag, B256)> {
    let acct = reader.basic_account(seed.address).ok()??;
    let codehash = acct.normalized_code_hash();
    if codehash == KECCAK256_EMPTY || codehash.is_zero() {
        return None;
    }

    let tok0 = seed
        .token0
        .or_else(|| query_address_view(session, seed.address, SELECTOR_TOKEN0))?;
    let tok1 = seed
        .token1
        .or_else(|| query_address_view(session, seed.address, SELECTOR_TOKEN1))?;
    if tok0.is_zero() || tok1.is_zero() || tok0 == tok1 {
        return None;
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

    PoolSnapshotMutator::hydrate_discovered_pool_params(snapshot, &mut record, session);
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

    match PoolSnapshotMutator::admit_discovered_amm_pool(
        snapshot,
        &record,
        Some(venue_meta),
        InitialLiquidity::NonZero,
    ) {
        Ok(Some(_pool_id)) => Some((seed.address, seed.pool_kind, codehash)),
        Ok(None) => None,
        Err(err) => {
            tracing::debug!(
                target: "hpm::reth_base::bootstrap",
                pool = %seed.address,
                error = %err,
                "skipping incomplete Base bootstrap pool candidate"
            );
            None
        }
    }
}

fn materialize_admitted_bootstrap_pools<B: SimStateRead>(
    anchor: BlockRef,
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    snapshot: &mut PoolSnapshot,
    admitted_meta: &[(Address, PoolKindTag, B256)],
) {
    let addr_index = build_pool_addr_index(snapshot);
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
        let Some(&(_tag, row_index, _pool_id)) = addr_index.get(&AddressBytes::from(pool_addr))
        else {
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

fn collect_bootstrap_pool_candidates<B: SimStateRead>(
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    config: &HpmBaseHostConfig,
) -> BTreeMap<Address, BaseBootstrapPoolSeed> {
    let mut out: BTreeMap<Address, BaseBootstrapPoolSeed> = BTreeMap::new();
    for seed in &config.bootstrap_seed_pools {
        out.entry(seed.address).or_insert_with(|| seed.clone());
    }

    let cap = config.max_bootstrap_pools_per_factory;
    if cap == 0 {
        return out;
    }

    let manifest_factories = UniversalDiscoveryEngine::for_chain(BASE_CHAIN)
        .state_snapshot()
        .factories;
    for factory in manifest_factories {
        collect_factory_pool_candidates(reader, session, &factory, cap, &mut out);
    }

    out
}

fn collect_factory_pool_candidates<B: SimStateRead>(
    reader: &B,
    session: &mut Evm2ReplaySession<'_, B>,
    factory: &FactoryWatchRecord,
    cap: usize,
    out: &mut BTreeMap<Address, BaseBootstrapPoolSeed>,
) {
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
        return;
    }
    let Some(pool_kind) = pool_kind_from_u8(factory.pool_kind_tag) else {
        return;
    };
    let Some(wire_abi) = swap_wire_abi_from_u8(factory.wire_abi) else {
        return;
    };

    let mut discovered_addrs: Vec<Address> = Vec::new();
    match pool_kind {
        PoolKindTag::AeroV2 => {
            enumerate_indexed_factory(
                session,
                factory_addr,
                SELECTOR_ALL_POOLS_LENGTH,
                SELECTOR_ALL_POOLS,
                cap,
                &mut discovered_addrs,
            );
        }
        PoolKindTag::UniV2 => {
            enumerate_indexed_factory(
                session,
                factory_addr,
                SELECTOR_ALL_PAIRS_LENGTH,
                SELECTOR_ALL_PAIRS,
                cap,
                &mut discovered_addrs,
            );
        }
        PoolKindTag::AeroCl => {
            enumerate_indexed_factory(
                session,
                factory_addr,
                SELECTOR_ALL_POOLS_LENGTH,
                SELECTOR_ALL_POOLS,
                cap,
                &mut discovered_addrs,
            );
            if discovered_addrs.is_empty() {
                probe_hub_pairs_i24(
                    session,
                    factory_addr,
                    SELECTOR_SLIPSTREAM_GET_POOL,
                    &SLIPSTREAM_TICK_SPACINGS,
                    cap,
                    &mut discovered_addrs,
                );
            }
        }
        PoolKindTag::UniV3 => {
            probe_hub_pairs_u24(
                session,
                factory_addr,
                SELECTOR_UNIV3_GET_POOL,
                &UNIV3_FEE_TIERS,
                cap,
                &mut discovered_addrs,
            );
        }
        _ => {}
    }

    for pool_addr in discovered_addrs {
        if pool_addr.is_zero() {
            continue;
        }
        out.entry(pool_addr)
            .or_insert_with(|| BaseBootstrapPoolSeed {
                address: pool_addr,
                pool_kind,
                wire_abi,
                protocol_id: factory.protocol_id,
                version: factory.version,
                factory_address: Some(factory_addr),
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

fn enumerate_indexed_factory<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    factory: Address,
    len_selector: [u8; 4],
    item_selector: [u8; 4],
    cap: usize,
    out: &mut Vec<Address>,
) {
    let Some(total) = query_u64_view(session, factory, len_selector) else {
        return;
    };
    let limit = usize::try_from(total).unwrap_or(cap).min(cap);
    for idx in 0..limit {
        let mut call = [0u8; 36];
        if let Some(dst) = call.get_mut(..4) {
            dst.copy_from_slice(&item_selector);
        }
        if let Some(dst) = call.get_mut(4..36) {
            dst.copy_from_slice(&U256::from(idx).to_be_bytes::<32>());
        }
        if let Some(addr) = query_address_calldata(session, factory, Bytes::copy_from_slice(&call))
        {
            out.push(addr);
        }
    }
}

fn probe_hub_pairs_u24<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    factory: Address,
    selector: [u8; 4],
    fees: &[u32],
    cap: usize,
    out: &mut Vec<Address>,
) {
    for (i, &tok_a) in BASE_HUB_TOKENS.iter().enumerate() {
        for &tok_b in BASE_HUB_TOKENS.iter().skip(i.saturating_add(1)) {
            for &fee in fees {
                if out.len() >= cap {
                    return;
                }
                let call = encode_pair_u32_call(selector, tok_a, tok_b, fee);
                if let Some(addr) = query_address_calldata(session, factory, call) {
                    out.push(addr);
                }
            }
        }
    }
}

fn probe_hub_pairs_i24<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    factory: Address,
    selector: [u8; 4],
    spacings: &[i32],
    cap: usize,
    out: &mut Vec<Address>,
) {
    for (i, &tok_a) in BASE_HUB_TOKENS.iter().enumerate() {
        for &tok_b in BASE_HUB_TOKENS.iter().skip(i.saturating_add(1)) {
            for &spacing in spacings {
                if out.len() >= cap {
                    return;
                }
                let Ok(spacing_u32) = u32::try_from(spacing) else {
                    continue;
                };
                let call = encode_pair_u32_call(selector, tok_a, tok_b, spacing_u32);
                if let Some(addr) = query_address_calldata(session, factory, call) {
                    out.push(addr);
                }
            }
        }
    }
}

fn encode_pair_u32_call(selector: [u8; 4], tok_a: Address, tok_b: Address, third: u32) -> Bytes {
    let mut call = [0u8; 100];
    if let Some(dst) = call.get_mut(..4) {
        dst.copy_from_slice(&selector);
    }
    if let Some(dst) = call.get_mut(16..36) {
        dst.copy_from_slice(tok_a.as_slice());
    }
    if let Some(dst) = call.get_mut(48..68) {
        dst.copy_from_slice(tok_b.as_slice());
    }
    if let Some(dst) = call.get_mut(68..100) {
        dst.copy_from_slice(&U256::from(third).to_be_bytes::<32>());
    }
    Bytes::copy_from_slice(&call)
}

fn query_u64_view<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    selector: [u8; 4],
) -> Option<u64> {
    let res = session
        .static_view_call(target, Bytes::copy_from_slice(&selector))
        .ok()?;
    let slice = res.output.get(..32)?;
    let word = U256::from_be_slice(slice);
    u64::try_from(word).ok()
}

fn query_address_view<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    selector: [u8; 4],
) -> Option<Address> {
    query_address_calldata(session, target, Bytes::copy_from_slice(&selector))
}

fn query_address_calldata<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    target: Address,
    calldata: Bytes,
) -> Option<Address> {
    let res = session.static_view_call(target, calldata).ok()?;
    let slice = res.output.get(12..32)?;
    let addr = Address::from_slice(slice);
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
