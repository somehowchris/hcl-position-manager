#![doc = include_str!("../README.md")]

//! High-performance, zero-RPC pool state snapshots: dense `TokenId`/`PoolId` interning,
//! Compressed Sparse Row (CSR) token-pool incidence hypergraph, protocol-partitioned
//! Structure-of-Arrays (`SoA`) buffers for 9 `DeFi` pool families, sparse initialized-tick pages,
//! Roaring bitmaps, `rkyv` zero-copy persistence, and `redb` ACID reorg-reversible journals.
//!
//! Strictly ZERO RPC or async runtime dependency (`hpm-pool-state -> hpm-domain`).

pub mod csr;
pub mod ids;
pub mod journal;
pub mod snapshot;
pub mod soa;

pub use csr::PoolGraphCsr;
pub use ids::{
    AddressBytes, B256Bytes, CustodyKind, HookPolicy, PoolFlags, PoolId, PoolKindTag, PoolLocator,
    PoolStateError, RangeU32, TokenFlags, TokenId, TokenMeta, U256Bytes,
};
pub use journal::{
    AuxDeltaPresencePolicy, BlockHeaderRecord, ClmmDelta, JournalGeneration, PlannedBlockUnwind,
    RedbJournal, ReversibleBlockDelta, UniV2Delta, apply_forward_delta, apply_reverse_deltas,
};
pub use snapshot::{
    ArchivedPoolSnapshotArchive, PoolBitmaps, PoolSnapshot, PoolSnapshotArchive,
    PoolSnapshotHeader, SubgraphFilterFlags,
};
pub use soa::{
    AeroV2SoA, BalancerSoA, ClmmSoA, CurveNgSoA, Erc4626EdgeSoA, PendleLogitSoA, SolidlyCurveKind,
    TickPageStore, TickWordCoverage, UniV2SoA, UniV4PoolKey, UniV4SoA, VaultPauseState,
};
