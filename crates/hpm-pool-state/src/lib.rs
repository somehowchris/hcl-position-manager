#![doc = include_str!("../README.md")]

//! High-performance, zero-RPC pool state snapshots: dense `TokenId`/`PoolId` interning,
//! Compressed Sparse Row (CSR) token-pool incidence hypergraph, orthogonal `PoolVenueMeta`,
//! protocol-partitioned Structure-of-Arrays (`SoA`) buffers for 14 `DeFi` pool families, sparse
//! initialized-tick and discrete-bin pages, Roaring bitmaps, `rkyv` zero-copy persistence, and
//! `redb` ACID reorg-reversible journals.
//!
//! Strictly ZERO RPC or async runtime dependency (`hpm-pool-state -> hpm-domain`).

pub mod csr;
pub mod ids;
pub mod journal;
pub mod snapshot;
pub mod soa;

pub use csr::PoolGraphCsr;
pub use ids::{
    AddressBytes, ArchivedPoolVenueMeta, B256Bytes, CustodyKind, HookPolicy, I256Bytes, PoolFlags,
    PoolId, PoolKindTag, PoolLocator, PoolStateError, PoolVenueMeta, ProtocolIdRkyv,
    ProtocolVersionRkyv, RangeU32, SwapWireAbiRkyv, TokenFlags, TokenId, TokenMeta, U256Bytes,
};
pub use journal::{
    AuxDeltaPresencePolicy, BlockHeaderRecord, ClmmDelta, JournalGeneration, JournalRetention,
    PlannedBlockUnwind, RedbJournal, ReversibleBlockDelta, UniV2Delta, apply_forward_delta,
    apply_reverse_deltas,
};
pub use snapshot::{
    ArchivedPoolSnapshotArchive, PoolBitmaps, PoolSnapshot, PoolSnapshotArchive,
    PoolSnapshotArchiveRef, PoolSnapshotHeader, SubgraphFilterFlags,
};
pub use soa::{
    AeroV2SoA, BalancerFlavor, BalancerSoA, BinFlavor, BinPageStore, CarbonOrder, ClmmFlavor,
    ClmmSoA, CurveCryptoSoA, CurveNgSoA, CurveStableFlavor, DiscreteBinSoA, Erc4626EdgeSoA,
    FluidDualCurve, GyroFlavor, GyroSoA, NO_LINKED_POOL, PancakeInfinityPoolKey, PendleLogitSoA,
    PmmFlavor, ProactivePmmSoA, ShiftedCpSoA, ShiftedFlavor, SingletonVariant, SolidlyCurveKind,
    TickPageStore, TickWordCoverage, UniV2Flavor, UniV2SoA, UniV4PoolKey, UniV4SoA,
    VaultPauseState, WooFiSecondBase, WrapperMode,
};
