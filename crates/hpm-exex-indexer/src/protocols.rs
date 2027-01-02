//! Extended Protocol State Indexer (`ProtocolStateSnapshot`) & Governance/Timelock/Oracle/Vault
//! Risk Detectors (`SPEC-15 §3.3`, `ADR-030`).
//!
//! Indexes all five extended protocol verticals into a reorg-reversible [`ProtocolStateSnapshot`]:
//! 1. **Lending Markets (`LendingMarketState`):** Aave v3/v4 (`ReserveDataUpdated` +
//!    `ReserveConfigurationMap` bitfields), Morpho Blue (direct slot `3` decoding), Compound v3
//!    `Comet` (5 pause bits), Euler v2 `EVault`, and Moonwell.
//! 2. **Vaults (`VaultProtocolState`):** ERC-4626, Convex, and Makina vaults with exact zero-float
//!    `U256` share-price computation and sudden single-block share-price drop alerts.
//! 3. **Staking & Gauges (`StakingGaugeState`):** `sAERO` / `veAERO` / `Voter` / `LeafVoter`
//!    (`GaugeCreated` / `GaugeKilled`) and Convex/LST staking metrics.
//! 4. **Price Oracles (`OracleFeedState`):** Chainlink (`AnswerUpdated`), Pyth (`PriceFeedUpdate`
//!    with exact `hpm_kernel::mul_div_ceil_u128` confidence bps), Chronicle (`OpPoked`), and CLMM
//!    TWAPs — emitting `ProtocolRiskKind::OracleAnomaly` on deviation, staleness, or circuit
//!    breaker bounds.
//! 5. **Governance, Timelock & Diamond Detectors:** `OpenZeppelin` `TimelockController`, Compound
//!    `Timelock`, `AccessControl`, `Paused`/`Unpaused`, and EIP-2535 `DiamondCut` — emitting
//!    high-priority `lane_id = 0` [`ProtocolRiskSignal`] alerts for `ExEx` #1 (`hpm-exex-sentinel`).

use std::collections::BTreeMap;
use std::path::Path;

use alloy_primitives::{Address, B256, I256, U256};
use alloy_sol_types::{SolEvent, sol};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{Chain, ProtocolId};
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, ProtocolRiskKind, ProtocolRiskSignal, RiskSeverity,
    TimelockStage,
};
use hpm_kernel::{BPS_DENOMINATOR, mul_div_ceil_u128};
use hpm_pool_state::{AddressBytes, B256Bytes, I256Bytes, U256Bytes};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use smallvec::SmallVec;

use crate::bridges::write_bytes_crash_atomic;
use crate::error::ExExIndexerError;
use crate::extract::{BlockExtractionResult, Channel1LogKind};
use crate::materialize::{decode_morpho_blue_market, morpho_blue_market_slots};

/// WAD scaling constant (`1e18`).
pub const WAD_SCALE: u128 = 1_000_000_000_000_000_000;

/// Lending status flag bit 0: market active.
pub const LENDING_FLAG_ACTIVE: u16 = 1 << 0;
/// Lending status flag bit 1: market paused.
pub const LENDING_FLAG_PAUSED: u16 = 1 << 1;
/// Lending status flag bit 2: market frozen.
pub const LENDING_FLAG_FROZEN: u16 = 1 << 2;
/// Lending status flag bit 3: borrowing enabled.
pub const LENDING_FLAG_BORROWING_ENABLED: u16 = 1 << 3;

/// Staking gauge status flag bit 0: alive.
pub const GAUGE_FLAG_ALIVE: u8 = 1 << 0;
/// Staking gauge status flag bit 1: killed.
pub const GAUGE_FLAG_KILLED: u8 = 1 << 1;
/// Staking gauge status flag bit 2: chain active.
pub const GAUGE_FLAG_CHAIN_ACTIVE: u8 = 1 << 2;

/// Oracle kind tag: Chainlink `AggregatorV3Interface` / OCR2.
pub const ORACLE_KIND_CHAINLINK: u8 = 0;
/// Oracle kind tag: Pyth `IPyth`.
pub const ORACLE_KIND_PYTH: u8 = 1;
/// Oracle kind tag: Chronicle `IChronicle`.
pub const ORACLE_KIND_CHRONICLE: u8 = 2;
/// Oracle kind tag: CLMM TWAP observation ring.
pub const ORACLE_KIND_CLMM_TWAP: u8 = 3;

mod proto_sol {
    use super::sol;

    sol! {
        // Aave v3/v4 reserve updates & pause
        event ReserveDataUpdated(
            address indexed reserve,
            uint256 liquidityRate,
            uint256 stableBorrowRate,
            uint256 variableBorrowRate,
            uint256 liquidityIndex,
            uint256 variableBorrowIndex
        );
        event Paused(address account);
        event Unpaused(address account);

        // Aero / Velodrome Gauge lifecycle
        event GaugeCreated(
            address indexed poolFactory,
            address indexed votingRewardsFactory,
            address indexed gaugeFactory,
            address pool,
            address bribeVotingReward,
            address feeVotingReward,
            address gauge,
            address creator
        );
        event GaugeKilled(address indexed gauge);

        // Price oracles
        event AnswerUpdated(int256 indexed current, uint256 indexed roundId, uint256 updatedAt);
        event PriceFeedUpdate(bytes32 indexed id, uint64 publishTime, int64 price, uint64 conf);
        event OpPoked(address indexed caller, uint256 val, uint256 age);

        // OpenZeppelin TimelockController
        event CallScheduled(
            bytes32 indexed id,
            uint256 indexed index,
            address target,
            uint256 value,
            bytes data,
            bytes32 predecessor,
            uint256 delay
        );
        event CallExecuted(
            bytes32 indexed id,
            uint256 indexed index,
            address target,
            uint256 value,
            bytes data
        );
        event Cancelled(bytes32 indexed id);
        event MinDelayChange(uint256 oldDuration, uint256 newDuration);

        // Compound Timelock
        event QueueTransaction(
            bytes32 indexed txHash,
            address indexed target,
            uint256 value,
            string signature,
            bytes data,
            uint256 eta
        );
        event ExecuteTransaction(
            bytes32 indexed txHash,
            address indexed target,
            uint256 value,
            string signature,
            bytes data,
            uint256 eta
        );
        event CancelTransaction(
            bytes32 indexed txHash,
            address indexed target,
            uint256 value,
            string signature,
            bytes data,
            uint256 eta
        );

        // EIP-2535 DiamondCut
        struct FacetCut {
            address facetAddress;
            uint8 action;
            bytes4[] functionSelectors;
        }
        event DiamondCut(FacetCut[] _diamondCut, address _init, bytes _calldata);
    }
}

#[expect(
    missing_debug_implementations,
    reason = "rkyv Archive derive generates internal unit Resolver structs for POD mirrors"
)]
mod pod_rkyv {
    use core::marker::PhantomData;

    use hpm_exex_core::TimelockStage;
    use hpm_pool_state::{AddressBytes, B256Bytes, I256Bytes, U256Bytes};
    use rkyv::rancor::Fallible;
    use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
    use rkyv::{Archive, Deserialize as RkyvDeserialize, Place, Serialize as RkyvSerialize};

    use super::{
        LendingMarketState, OracleFeedState, StakingGaugeState, TimelockOperationState,
        VaultProtocolState,
    };

    /// Binary-tree `#[repr(C)]` POD building blocks (`align = 1`, zero array loops).
    ///
    /// `bytecheck`'s blanket `CheckBytes` for `[T; N]` loops `0..N`, overflowing LLVM's inline
    /// budget across `ProtocolStateSnapshot`'s 31 fixed-byte fields and leaving `O(N)` non-inlined
    /// calls on every archived protocol slice. Nested 2-field `#[repr(C)]` tuples preserve
    /// bit-for-bit identical `rkyv` wire layout while folding every level bottom-up to `Ok(())`.
    macro_rules! def_pod_pair {
        ($name:ident, $inner:ty) => {
            #[repr(C)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
            #[rkyv(derive(Clone, Copy, Debug, PartialEq, Eq))]
            pub struct $name($inner, $inner);
        };
    }

    def_pod_pair!(Bytes2, u8);
    def_pod_pair!(Bytes4, Bytes2);
    def_pod_pair!(Bytes8, Bytes4);
    def_pod_pair!(Bytes16, Bytes8);

    /// Wire-identical `#[repr(C)]` 4-byte (`align = 1`) POD archived representation for `[u8; 4]`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes4, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes4(Bytes2, Bytes2);

    /// Wire-identical `#[repr(C)]` 20-byte (`align = 1`) POD archived representation for
    /// [`AddressBytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes20, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes20(Bytes16, Bytes4);

    /// Wire-identical `#[repr(C)]` 32-byte (`align = 1`) POD archived representation for
    /// [`B256Bytes`], [`U256Bytes`], and [`I256Bytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes32, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes32(Bytes16, Bytes16);

    /// Wire-identical `#[repr(C)]` 2-tuple POD wrapper matching `rkyv::tuple::ArchivedTuple2`.
    #[repr(C)]
    #[expect(
        dead_code,
        unreachable_pub,
        reason = "rkyv Archive schema carrier; only generated ArchivedPodPair is publicly exported"
    )]
    #[derive(Clone, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodPair)]
    pub struct RawPair<L, R>(pub L, pub R);

    /// Wire-identical archived POD mirror of [`LendingMarketState`] (zero `[u8; N]` array loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodLending)]
    pub struct PodLending {
        pub protocol_id: u8,
        pub market_address: RawBytes20,
        pub market_id: Option<RawBytes32>,
        pub asset: RawBytes20,
        pub total_supply_assets: RawBytes32,
        pub total_borrow_assets: RawBytes32,
        pub liquidity_index_ray: RawBytes32,
        pub borrow_index_ray: RawBytes32,
        pub supply_rate_ray: RawBytes32,
        pub borrow_rate_ray: RawBytes32,
        pub supply_cap: RawBytes32,
        pub borrow_cap: RawBytes32,
        pub ltv_bps: u16,
        pub liquidation_threshold_bps: u16,
        pub status_flags: u16,
        pub last_update_ts: u64,
    }

    /// Wire-identical archived POD mirror of [`VaultProtocolState`] (zero `[u8; N]` array loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodVault)]
    pub struct PodVault {
        pub protocol_id: u8,
        pub vault: RawBytes20,
        pub underlying_asset: RawBytes20,
        pub total_assets: RawBytes32,
        pub total_supply: RawBytes32,
        pub share_price_wad: RawBytes32,
        pub max_deposit: RawBytes32,
        pub max_redeem: RawBytes32,
        pub queued_exit_delay_secs: u64,
        pub pause_flags: u8,
    }

    /// Wire-identical archived POD mirror of [`StakingGaugeState`] (zero `[u8; N]` array loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodGauge)]
    pub struct PodGauge {
        pub protocol_id: u8,
        pub gauge_or_escrow: RawBytes20,
        pub pool_or_token: RawBytes20,
        pub total_staked_or_locked: RawBytes32,
        pub reward_rate_per_sec: RawBytes32,
        pub emission_cap: RawBytes32,
        pub cooldown_secs: u64,
        pub status_flags: u8,
    }

    /// Wire-identical archived POD mirror of [`OracleFeedState`] (zero `[u8; N]` array loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodOracle)]
    pub struct PodOracle {
        pub oracle_kind: u8,
        pub contract: RawBytes20,
        pub feed_id: Option<RawBytes32>,
        pub answer: RawBytes32,
        pub decimals: u8,
        pub confidence_bps: u16,
        pub updated_at_secs: u64,
        pub heartbeat_secs: u64,
        pub min_answer: RawBytes32,
        pub max_answer: RawBytes32,
    }

    /// Wire-identical archived POD mirror of [`TimelockOperationState`] (zero `[u8; N]` loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodTimelock)]
    pub struct PodTimelock {
        pub timelock: RawBytes20,
        pub op_id: RawBytes32,
        pub stage: TimelockStage,
        pub eta_unix_secs: u64,
        pub target: RawBytes20,
        pub selector: RawBytes4,
        pub observed_block: u64,
    }

    #[inline]
    const fn write_a4(v: ArchivedBytes4, dst: &mut [u8]) {
        let ArchivedBytes4(ArchivedBytes2(b0, b1), ArchivedBytes2(b2, b3)) = v;
        if let [d0, d1, d2, d3, ..] = dst {
            *d0 = b0;
            *d1 = b1;
            *d2 = b2;
            *d3 = b3;
        }
    }

    #[inline]
    const fn write_a8(v: ArchivedBytes8, dst: &mut [u8]) {
        let (l, r) = dst.split_at_mut(4);
        write_a4(v.0, l);
        write_a4(v.1, r);
    }

    #[inline]
    const fn write_a16(v: ArchivedBytes16, dst: &mut [u8]) {
        let (l, r) = dst.split_at_mut(8);
        write_a8(v.0, l);
        write_a8(v.1, r);
    }

    impl ArchivedPodBytes4 {
        /// Reads the archived 4-byte selector array in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 4] {
            let Self(ArchivedBytes2(b0, b1), ArchivedBytes2(b2, b3)) = self;
            [b0, b1, b2, b3]
        }
    }

    impl ArchivedPodBytes20 {
        /// Reads the archived 20-byte array in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 20] {
            let mut out = [0u8; 20];
            let (lo, hi) = out.split_at_mut(16);
            write_a16(self.0, lo);
            write_a4(self.1, hi);
            out
        }
    }

    impl ArchivedPodBytes32 {
        /// Reads the archived 32-byte array in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let (lo, hi) = out.split_at_mut(16);
            write_a16(self.0, lo);
            write_a16(self.1, hi);
            out
        }
    }

    /// Element decoding trait for zero-`unsafe` wire-identical POD slice and tuple adapters.
    pub trait PodElem<O>: Archive + Sized {
        fn from_archived<D: Fallible + ?Sized>(
            archived: &Self::Archived,
            deserializer: &mut D,
        ) -> Result<O, D::Error>;
    }

    impl PodElem<AddressBytes> for RawBytes20 {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            _d: &mut D,
        ) -> Result<AddressBytes, D::Error> {
            Ok(AddressBytes(a.to_bytes()))
        }
    }

    impl PodElem<B256Bytes> for RawBytes32 {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            _d: &mut D,
        ) -> Result<B256Bytes, D::Error> {
            Ok(B256Bytes(a.to_bytes()))
        }
    }

    impl PodElem<LendingMarketState> for PodLending {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            _d: &mut D,
        ) -> Result<LendingMarketState, D::Error> {
            Ok(LendingMarketState {
                protocol_id: a.protocol_id,
                market_address: AddressBytes(a.market_address.to_bytes()),
                market_id: a.market_id.as_ref().map(|m| B256Bytes(m.to_bytes())),
                asset: AddressBytes(a.asset.to_bytes()),
                total_supply_assets: U256Bytes(a.total_supply_assets.to_bytes()),
                total_borrow_assets: U256Bytes(a.total_borrow_assets.to_bytes()),
                liquidity_index_ray: U256Bytes(a.liquidity_index_ray.to_bytes()),
                borrow_index_ray: U256Bytes(a.borrow_index_ray.to_bytes()),
                supply_rate_ray: U256Bytes(a.supply_rate_ray.to_bytes()),
                borrow_rate_ray: U256Bytes(a.borrow_rate_ray.to_bytes()),
                supply_cap: U256Bytes(a.supply_cap.to_bytes()),
                borrow_cap: U256Bytes(a.borrow_cap.to_bytes()),
                ltv_bps: a.ltv_bps.to_native(),
                liquidation_threshold_bps: a.liquidation_threshold_bps.to_native(),
                status_flags: a.status_flags.to_native(),
                last_update_ts: a.last_update_ts.to_native(),
            })
        }
    }

    impl PodElem<VaultProtocolState> for PodVault {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            _d: &mut D,
        ) -> Result<VaultProtocolState, D::Error> {
            Ok(VaultProtocolState {
                protocol_id: a.protocol_id,
                vault: AddressBytes(a.vault.to_bytes()),
                underlying_asset: AddressBytes(a.underlying_asset.to_bytes()),
                total_assets: U256Bytes(a.total_assets.to_bytes()),
                total_supply: U256Bytes(a.total_supply.to_bytes()),
                share_price_wad: U256Bytes(a.share_price_wad.to_bytes()),
                max_deposit: U256Bytes(a.max_deposit.to_bytes()),
                max_redeem: U256Bytes(a.max_redeem.to_bytes()),
                queued_exit_delay_secs: a.queued_exit_delay_secs.to_native(),
                pause_flags: a.pause_flags,
            })
        }
    }

    impl PodElem<StakingGaugeState> for PodGauge {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            _d: &mut D,
        ) -> Result<StakingGaugeState, D::Error> {
            Ok(StakingGaugeState {
                protocol_id: a.protocol_id,
                gauge_or_escrow: AddressBytes(a.gauge_or_escrow.to_bytes()),
                pool_or_token: AddressBytes(a.pool_or_token.to_bytes()),
                total_staked_or_locked: U256Bytes(a.total_staked_or_locked.to_bytes()),
                reward_rate_per_sec: U256Bytes(a.reward_rate_per_sec.to_bytes()),
                emission_cap: U256Bytes(a.emission_cap.to_bytes()),
                cooldown_secs: a.cooldown_secs.to_native(),
                status_flags: a.status_flags,
            })
        }
    }

    impl PodElem<OracleFeedState> for PodOracle {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            _d: &mut D,
        ) -> Result<OracleFeedState, D::Error> {
            Ok(OracleFeedState {
                oracle_kind: a.oracle_kind,
                contract: AddressBytes(a.contract.to_bytes()),
                feed_id: a.feed_id.as_ref().map(|m| B256Bytes(m.to_bytes())),
                answer: I256Bytes(a.answer.to_bytes()),
                decimals: a.decimals,
                confidence_bps: a.confidence_bps.to_native(),
                updated_at_secs: a.updated_at_secs.to_native(),
                heartbeat_secs: a.heartbeat_secs.to_native(),
                min_answer: I256Bytes(a.min_answer.to_bytes()),
                max_answer: I256Bytes(a.max_answer.to_bytes()),
            })
        }
    }

    impl PodElem<TimelockOperationState> for PodTimelock {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            d: &mut D,
        ) -> Result<TimelockOperationState, D::Error> {
            Ok(TimelockOperationState {
                timelock: AddressBytes(a.timelock.to_bytes()),
                op_id: B256Bytes(a.op_id.to_bytes()),
                stage: RkyvDeserialize::deserialize(&a.stage, d)?,
                eta_unix_secs: a.eta_unix_secs.to_native(),
                target: AddressBytes(a.target.to_bytes()),
                selector: a.selector.to_bytes(),
                observed_block: a.observed_block.to_native(),
            })
        }
    }

    impl<P: PodElem<O>, O> PodElem<Option<O>> for Option<P> {
        #[inline]
        fn from_archived<D: Fallible + ?Sized>(
            a: &Self::Archived,
            d: &mut D,
        ) -> Result<Option<O>, D::Error> {
            a.as_ref().map(|v| P::from_archived(v, d)).transpose()
        }
    }

    /// Zero-`unsafe` element adapter used exclusively inside [`VecPodMap`].
    #[derive(Debug)]
    pub struct PodElemRkyv<P>(PhantomData<P>);

    impl<P: PodElem<O>, O> ArchiveWith<O> for PodElemRkyv<P> {
        type Archived = P::Archived;
        type Resolver = ();

        #[inline]
        fn resolve_with(_field: &O, (): Self::Resolver, _out: Place<Self::Archived>) {}
    }

    impl<P: PodElem<O>, O, D: Fallible + ?Sized> DeserializeWith<P::Archived, O, D> for PodElemRkyv<P> {
        #[inline]
        fn deserialize_with(field: &P::Archived, deserializer: &mut D) -> Result<O, D::Error> {
            P::from_archived(field, deserializer)
        }
    }

    /// Zero-`unsafe` 2-tuple element adapter used exclusively inside [`VecPodMap`].
    #[derive(Debug)]
    pub struct PairPodRkyv<L, R>(PhantomData<(L, R)>);

    impl<L: PodElem<LO>, R: PodElem<RO>, LO, RO> ArchiveWith<(LO, RO)> for PairPodRkyv<L, R> {
        type Archived = ArchivedPodPair<L, R>;
        type Resolver = ();

        #[inline]
        fn resolve_with(_field: &(LO, RO), (): Self::Resolver, _out: Place<Self::Archived>) {}
    }

    impl<L: PodElem<LO>, R: PodElem<RO>, LO, RO, D: Fallible + ?Sized>
        DeserializeWith<ArchivedPodPair<L, R>, (LO, RO), D> for PairPodRkyv<L, R>
    {
        #[inline]
        fn deserialize_with(
            field: &ArchivedPodPair<L, R>,
            deserializer: &mut D,
        ) -> Result<(LO, RO), D::Error> {
            Ok((
                L::from_archived(&field.0, deserializer)?,
                R::from_archived(&field.1, deserializer)?,
            ))
        }
    }

    /// Marker trait for adapters whose `Archived` wire layout is bit-for-bit identical to
    /// `<O as Archive>::Archived`, letting [`VecPodMap`] delegate serialization to
    /// `ArchivedVec::serialize_from_slice` with zero `unsafe`, zero serialization regression, and
    /// zero scratch allocations.
    pub trait WireIdenticalPod<O: Archive>: ArchiveWith<O> {
        const LAYOUT_ASSERT: () = {
            assert!(
                size_of::<Self::Archived>() == size_of::<O::Archived>(),
                "POD adapter archived size must match legacy archived size",
            );
            assert!(
                align_of::<Self::Archived>() == align_of::<O::Archived>(),
                "POD adapter archived alignment must match legacy archived alignment",
            );
        };
    }

    impl<P: PodElem<O>, O: Archive> WireIdenticalPod<O> for PodElemRkyv<P> {}
    impl<L: PodElem<LO>, R: PodElem<RO>, LO: Archive, RO: Archive> WireIdenticalPod<(LO, RO)>
        for PairPodRkyv<L, R>
    {
    }

    /// Zero-scratch, serialization-preserving `rkyv::with` adapter for `Vec<O>`.
    #[derive(Debug)]
    pub struct VecPodMap<A>(PhantomData<A>);

    impl<A: ArchiveWith<O>, O> ArchiveWith<Vec<O>> for VecPodMap<A> {
        type Archived = rkyv::vec::ArchivedVec<A::Archived>;
        type Resolver = rkyv::vec::VecResolver;

        #[inline]
        fn resolve_with(field: &Vec<O>, resolver: Self::Resolver, out: Place<Self::Archived>) {
            rkyv::vec::ArchivedVec::resolve_from_len(field.len(), resolver, out);
        }
    }

    impl<A, O, S> SerializeWith<Vec<O>, S> for VecPodMap<A>
    where
        O: RkyvSerialize<S>,
        A: WireIdenticalPod<O>,
        S: Fallible + rkyv::ser::Allocator + rkyv::ser::Writer + ?Sized,
    {
        #[inline]
        fn serialize_with(field: &Vec<O>, serializer: &mut S) -> Result<Self::Resolver, S::Error> {
            let () = A::LAYOUT_ASSERT;
            rkyv::vec::ArchivedVec::serialize_from_slice(field.as_slice(), serializer)
        }
    }

    impl<A, O, D> DeserializeWith<rkyv::vec::ArchivedVec<A::Archived>, Vec<O>, D> for VecPodMap<A>
    where
        A: ArchiveWith<O> + DeserializeWith<A::Archived, O, D>,
        D: Fallible + ?Sized,
    {
        #[inline]
        fn deserialize_with(
            field: &rkyv::vec::ArchivedVec<A::Archived>,
            deserializer: &mut D,
        ) -> Result<Vec<O>, D::Error> {
            let mut out = Vec::with_capacity(field.len());
            for item in field.as_slice() {
                out.push(A::deserialize_with(item, deserializer)?);
            }
            Ok(out)
        }
    }
}

pub use pod_rkyv::{
    ArchivedPodBytes4, ArchivedPodBytes20, ArchivedPodBytes32, ArchivedPodGauge,
    ArchivedPodLending, ArchivedPodOracle, ArchivedPodPair, ArchivedPodTimelock, ArchivedPodVault,
};
use pod_rkyv::{
    PairPodRkyv, PodElemRkyv, PodGauge, PodLending, PodOracle, PodTimelock, PodVault, RawBytes20,
    RawBytes32, VecPodMap,
};

/// Lending market state tracked across Aave v3/v4, Morpho Blue, Compound v3, Euler v2, and
/// Moonwell (`SPEC-15 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct LendingMarketState {
    /// Encoded `hpm_domain::ProtocolId` tag.
    pub protocol_id: u8,
    /// Pool, Comet, `EVault`, or Morpho contract address.
    pub market_address: AddressBytes,
    /// Optional isolated market ID (e.g., Morpho Blue `Id`).
    pub market_id: Option<B256Bytes>,
    /// Underlying reserve asset address.
    pub asset: AddressBytes,
    /// Total supplied underlying assets.
    pub total_supply_assets: U256Bytes,
    /// Total borrowed underlying assets.
    pub total_borrow_assets: U256Bytes,
    /// Supply liquidity index in RAY (`1e27`).
    pub liquidity_index_ray: U256Bytes,
    /// Variable borrow index in RAY (`1e27`).
    pub borrow_index_ray: U256Bytes,
    /// Current supply rate in RAY (`1e27`).
    pub supply_rate_ray: U256Bytes,
    /// Current borrow rate in RAY (`1e27`).
    pub borrow_rate_ray: U256Bytes,
    /// Reserve supply cap.
    pub supply_cap: U256Bytes,
    /// Reserve borrow cap.
    pub borrow_cap: U256Bytes,
    /// Loan-to-value ratio in basis points (`0..=10_000`).
    pub ltv_bps: u16,
    /// Liquidation threshold in basis points (`0..=10_000`).
    pub liquidation_threshold_bps: u16,
    /// Status bitflags (`LENDING_FLAG_*`).
    pub status_flags: u16,
    /// Last reserve update Unix timestamp in seconds.
    pub last_update_ts: u64,
}

/// ERC-4626, Convex, or Makina vault telemetry (`SPEC-15 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct VaultProtocolState {
    /// Encoded `hpm_domain::ProtocolId` tag.
    pub protocol_id: u8,
    /// Vault contract address.
    pub vault: AddressBytes,
    /// Underlying asset address.
    pub underlying_asset: AddressBytes,
    /// Live `totalAssets()`.
    pub total_assets: U256Bytes,
    /// Live `totalSupply()`.
    pub total_supply: U256Bytes,
    /// Exact integer share price (`floor(total_assets * 1e18 / total_supply)`).
    pub share_price_wad: U256Bytes,
    /// Live `maxDeposit()`.
    pub max_deposit: U256Bytes,
    /// Live `maxRedeem()`.
    pub max_redeem: U256Bytes,
    /// Queued redemption finalization delay in seconds (Makina `Redeemer` / `MetaMorpho`).
    pub queued_exit_delay_secs: u64,
    /// Vault pause / recovery bitflags.
    pub pause_flags: u8,
}

/// Staking, vote-escrow (`sAERO`/`veAERO`), and reward gauge telemetry (`SPEC-15 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct StakingGaugeState {
    /// Encoded `hpm_domain::ProtocolId` tag.
    pub protocol_id: u8,
    /// Gauge or vote-escrow contract address.
    pub gauge_or_escrow: AddressBytes,
    /// Backing LP pool or staked token address.
    pub pool_or_token: AddressBytes,
    /// Total staked liquidity or locked vote-escrow balance.
    pub total_staked_or_locked: U256Bytes,
    /// Current reward rate per second.
    pub reward_rate_per_sec: U256Bytes,
    /// Current epoch emission cap.
    pub emission_cap: U256Bytes,
    /// Allocation or unlock cooldown duration in seconds.
    pub cooldown_secs: u64,
    /// Status flags (`GAUGE_FLAG_*`).
    pub status_flags: u8,
}

/// Price oracle feed telemetry (`SPEC-15 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct OracleFeedState {
    /// Oracle kind (`0 = Chainlink`, `1 = Pyth`, `2 = Chronicle`, `3 = ClmmTwap`).
    pub oracle_kind: u8,
    /// Oracle contract address.
    pub contract: AddressBytes,
    /// Optional feed identifier (e.g. Pyth `bytes32` feed ID).
    pub feed_id: Option<B256Bytes>,
    /// Latest signed oracle answer.
    pub answer: I256Bytes,
    /// Answer decimal precision.
    pub decimals: u8,
    /// Confidence interval ratio in basis points (Pyth `ceil(conf * 10_000 / |price|)`).
    pub confidence_bps: u16,
    /// Timestamp of latest oracle publication in Unix seconds.
    pub updated_at_secs: u64,
    /// Expected maximum heartbeat interval in seconds.
    pub heartbeat_secs: u64,
    /// Lower circuit-breaker answer bound (`I256::MIN` if unbounded).
    pub min_answer: I256Bytes,
    /// Upper circuit-breaker answer bound (`I256::MAX` if unbounded).
    pub max_answer: I256Bytes,
}

/// Tracked governance timelock operation persisted inside [`ProtocolStateSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TimelockOperationState {
    /// Timelock controller address.
    pub timelock: AddressBytes,
    /// Operation identifier hash.
    pub op_id: B256Bytes,
    /// Latest lifecycle stage (`Queued`, `Executed`, `Cancelled`, `MinDelayChanged`).
    pub stage: TimelockStage,
    /// Earliest execution Unix timestamp in seconds.
    pub eta_unix_secs: u64,
    /// Target contract of the queued call.
    pub target: AddressBytes,
    /// 4-byte function selector of the queued call.
    pub selector: [u8; 4],
    /// Block height where this stage transition was observed.
    pub observed_block: u64,
}

/// Immutable, `rkyv`-archivable extended protocol state snapshot published alongside
/// `PoolSnapshot` v8 (`SPEC-15 §5.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolStateSnapshot {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Lending markets across Aave, Morpho, Compound, Euler, and Moonwell.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodLending>>)]
    pub lending_markets: Vec<LendingMarketState>,
    /// ERC-4626, Convex, and Makina vault states.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodVault>>)]
    pub vaults: Vec<VaultProtocolState>,
    /// Staking and vote-escrow gauges.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodGauge>>)]
    pub staking_gauges: Vec<StakingGaugeState>,
    /// Price oracle feeds.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodOracle>>)]
    pub oracles: Vec<OracleFeedState>,
    /// Observed governance timelock operations.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodTimelock>>)]
    pub timelock_ops: Vec<TimelockOperationState>,
}

impl ProtocolStateSnapshot {
    /// Creates an empty [`ProtocolStateSnapshot`] pinned to `(chain, block_number, block_hash)`.
    #[must_use]
    pub const fn empty(chain: Chain, block_number: u64, block_hash: B256Bytes) -> Self {
        Self {
            chain_id: chain.chain_id().0,
            block_number,
            block_hash,
            lending_markets: Vec::new(),
            vaults: Vec::new(),
            staking_gauges: Vec::new(),
            oracles: Vec::new(),
            timelock_ops: Vec::new(),
        }
    }

    /// Serializes this snapshot into aligned `rkyv 0.8.18` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] on serialization failure.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExIndexerError> {
        let cap = self
            .lending_markets
            .len()
            .saturating_mul(size_of::<ArchivedPodLending>())
            .saturating_add(
                self.vaults
                    .len()
                    .saturating_mul(size_of::<ArchivedPodVault>()),
            )
            .saturating_add(
                self.staking_gauges
                    .len()
                    .saturating_mul(size_of::<ArchivedPodGauge>()),
            )
            .saturating_add(
                self.oracles
                    .len()
                    .saturating_mul(size_of::<ArchivedPodOracle>()),
            )
            .saturating_add(
                self.timelock_ops
                    .len()
                    .saturating_mul(size_of::<ArchivedPodTimelock>()),
            )
            .saturating_add(size_of::<ArchivedProtocolStateSnapshot>())
            .saturating_add(128);
        rkyv::api::high::to_bytes_in::<_, RkyvError>(self, AlignedVec::<16>::with_capacity(cap))
            .map_err(|e| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "serialize protocol snapshot: {e}"
                ))
            })
    }

    /// Validates (`bytecheck`) and borrows a zero-copy [`ArchivedProtocolStateSnapshot`] from
    /// 16-byte aligned `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] on validation failure.
    pub fn access_archived(
        bytes: &[u8],
    ) -> Result<&ArchivedProtocolStateSnapshot, ExExIndexerError> {
        rkyv::access::<ArchivedProtocolStateSnapshot, RkyvError>(bytes).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("protocol snapshot bytecheck: {e}"))
        })
    }

    /// Validates (`bytecheck`) and deserializes a [`ProtocolStateSnapshot`] from raw `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] on validation failure.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExIndexerError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExIndexerError> {
        let archived = Self::access_archived(bytes)?;
        rkyv::deserialize::<Self, RkyvError>(archived).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("protocol snapshot deserialize: {e}"))
        })
    }

    /// Persists this snapshot crash-atomically (`tmp -> sync_all -> rename -> parent dir sync_all`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Io`] or [`ExExIndexerError::WalOrCheckpointCorrupt`] on failure.
    pub fn write_rkyv_file(&self, path: &Path) -> Result<(), ExExIndexerError> {
        let bytes = self.to_rkyv_bytes()?;
        write_bytes_crash_atomic(path, bytes.as_slice())
    }
}

/// Integer risk thresholds governing automatic [`ProtocolRiskSignal`] generation (zero floats).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolRiskThresholds {
    /// Single-update oracle price jump threshold in basis points (default `500` = `5.00%`).
    pub oracle_jump_alert_bps: u32,
    /// Single-block vault share-price drop threshold in basis points (default `100` = `1.00%`).
    pub vault_share_drop_bps: u32,
    /// Default oracle heartbeat staleness bound in seconds (default `3_600` = 1 hour).
    pub default_oracle_heartbeat_secs: u64,
}

impl Default for ProtocolRiskThresholds {
    fn default() -> Self {
        Self {
            oracle_jump_alert_bps: 500,
            vault_share_drop_bps: 100,
            default_oracle_heartbeat_secs: 3_600,
        }
    }
}

/// Reversible per-block extended protocol undo record stored inside `exex_protocol_undo`
/// (`SPEC-15 §4.3.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolBlockUndo {
    /// Block height being reversed.
    pub block_number: u64,
    /// Previous snapshot block number.
    pub prev_block_number: u64,
    /// Previous snapshot block hash.
    pub prev_block_hash: B256Bytes,
    /// Reversed lending market diffs `(key, prev_state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, Option<PodLending>>>)]
    pub lending_diffs: Vec<(B256Bytes, Option<LendingMarketState>)>,
    /// Reversed vault diffs `(vault_address, prev_state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes20, Option<PodVault>>>)]
    pub vault_diffs: Vec<(AddressBytes, Option<VaultProtocolState>)>,
    /// Reversed staking gauge diffs `(gauge_address, prev_state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes20, Option<PodGauge>>>)]
    pub gauge_diffs: Vec<(AddressBytes, Option<StakingGaugeState>)>,
    /// Reversed oracle diffs `(oracle_key, prev_state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, Option<PodOracle>>>)]
    pub oracle_diffs: Vec<(B256Bytes, Option<OracleFeedState>)>,
    /// Reversed timelock op diffs `(op_key, prev_state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, Option<PodTimelock>>>)]
    pub timelock_diffs: Vec<(B256Bytes, Option<TimelockOperationState>)>,
}

/// Output of one block's extended protocol indexing pass.
#[derive(Clone, Debug, Default)]
pub struct ProtocolBlockOutcome {
    /// High-priority `lane_id = 0` risk signals (pauses, timelocks, diamond cuts, oracle anomalies,
    /// vault share-price drops).
    pub risk_signals: Vec<ProtocolRiskSignal>,
    /// Reversible undo record for `exex_protocol_undo`.
    pub undo: ProtocolBlockUndo,
}

/// Full serializable internal state of [`ProtocolStateIndexer`] (`D1-05`).
///
/// Persisted alongside the WAL checkpoint so warm restarts restore oracle baselines, lending
/// markets, vaults, staking gauges, timelock operations, and Channel-2 Morpho Blue market
/// subscriptions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolIndexerStateSnapshot {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Lending markets across Aave, Morpho, Compound, Euler, and Moonwell.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodLending>>)]
    pub lending_markets: Vec<LendingMarketState>,
    /// ERC-4626, Convex, and Makina vault states.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodVault>>)]
    pub vaults: Vec<VaultProtocolState>,
    /// Staking and vote-escrow gauges.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodGauge>>)]
    pub staking_gauges: Vec<StakingGaugeState>,
    /// Price oracle feeds including baselines and circuit-breaker bounds.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodOracle>>)]
    pub oracles: Vec<OracleFeedState>,
    /// Observed governance timelock operations.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodTimelock>>)]
    pub timelock_ops: Vec<TimelockOperationState>,
    /// Registered Morpho Blue `(morpho_contract, market_id)` pairs watched in Channel 2.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes20, RawBytes32>>)]
    pub morpho_watched_markets: Vec<(AddressBytes, B256Bytes)>,
}

impl ProtocolIndexerStateSnapshot {
    /// Validates (`bytecheck`) and borrows a zero-copy [`ArchivedProtocolIndexerStateSnapshot`]
    /// from 16-byte aligned `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] on validation failure.
    pub fn access_archived(
        bytes: &[u8],
    ) -> Result<&ArchivedProtocolIndexerStateSnapshot, ExExIndexerError> {
        rkyv::access::<ArchivedProtocolIndexerStateSnapshot, RkyvError>(bytes).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "protocol indexer state bytecheck: {e}"
            ))
        })
    }
}

/// Lazy O(1) lookup index over watched Morpho Blue `(morpho_contract, market_id)` pairs and
/// their precomputed storage slots (`[slot0, slot1, slot2]`).
///
/// Stored behind `Option<MorphoWatchIndex>` so [`ProtocolStateIndexer::new`] remains `const fn`
/// with zero heap allocation when no Morpho Blue markets are watched.
#[derive(Clone, Debug, Default)]
struct MorphoWatchIndex {
    /// O(1) deduplication set over `(morpho_contract, market_id)`.
    watched_set: HashSet<(Address, B256)>,
    /// Distinct watched Morpho Blue singleton contract addresses in registration order.
    watched_addrs: SmallVec<[Address; 2]>,
    /// Per-Morpho-contract slot lookup mapping `slot -> (market_idx, slot_kind)` where
    /// `slot_kind` is `0`, `1`, or `2` corresponding to `morpho_blue_market_slots`.
    slots_by_addr: HashMap<Address, HashMap<U256, (usize, u8)>>,
}

impl MorphoWatchIndex {
    fn with_capacity(expected_markets: usize) -> Self {
        Self {
            watched_set: HashSet::with_capacity(expected_markets),
            watched_addrs: SmallVec::new(),
            slots_by_addr: HashMap::with_capacity(1),
        }
    }

    fn insert_slots(
        &mut self,
        morpho_addr: Address,
        market_idx: usize,
        slots: [U256; 3],
        expected_markets_for_first_addr: usize,
    ) {
        let [s0, s1, s2] = slots;
        let is_first_addr = self.watched_addrs.is_empty();
        let slot_map = self.slots_by_addr.entry(morpho_addr).or_insert_with(|| {
            self.watched_addrs.push(morpho_addr);
            if is_first_addr && expected_markets_for_first_addr > 0 {
                HashMap::with_capacity(expected_markets_for_first_addr.saturating_mul(3))
            } else {
                HashMap::new()
            }
        });
        slot_map.insert(s0, (market_idx, 0));
        slot_map.insert(s1, (market_idx, 1));
        slot_map.insert(s2, (market_idx, 2));
    }
}

/// Maximum cached `(address, id)` -> `B256` key mappings per protocol vertical to bound memory
/// on blocks with arbitrary unregistered emitter addresses.
const PROTOCOL_KEY_CACHE_LIMIT: usize = 4_096;

/// Cache insertion policy for [`ProtocolKeyCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyCachePolicy {
    /// Always cache (used for explicitly registered or snapshot-restored entities).
    Always,
    /// Cache up to [`PROTOCOL_KEY_CACHE_LIMIT`] (used for arbitrary incoming block logs).
    Bounded,
}

/// Lazy O(1) cache of deterministic `blake3` map keys for tracked oracle feeds and lending markets.
///
/// Stored behind `Option<ProtocolKeyCache>` so [`ProtocolStateIndexer::new`] remains `const fn`
/// with zero heap allocation until first registration or block ingestion.
#[derive(Clone, Debug, Default)]
struct ProtocolKeyCache {
    oracle_keys: HashMap<(Address, Option<B256>), B256>,
    lending_keys: HashMap<(Address, Option<B256>, Address), B256>,
}

/// Extended protocol state indexer maintaining lending markets, vaults, staking gauges, oracles,
/// and governance timelocks with exact reorg unwind and `lane_id = 0` risk alert generation.
#[derive(Clone, Debug)]
pub struct ProtocolStateIndexer {
    chain: Chain,
    block_number: u64,
    block_hash: B256Bytes,
    thresholds: ProtocolRiskThresholds,
    lending_markets: BTreeMap<B256, LendingMarketState>,
    vaults: BTreeMap<Address, VaultProtocolState>,
    staking_gauges: BTreeMap<Address, StakingGaugeState>,
    oracles: BTreeMap<B256, OracleFeedState>,
    timelock_ops: BTreeMap<B256, TimelockOperationState>,
    /// Tracked Morpho Blue `(morpho_contract, market_id, [slot0, slot1, slot2], lending_key)`
    /// tuples watched directly in Channel 2 (slots and lending key precomputed once at registration).
    morpho_watched_markets: Vec<(Address, B256, [U256; 3], B256)>,
    /// Lazy O(1) Morpho watch index synchronized with `morpho_watched_markets`.
    morpho_watch_index: Option<MorphoWatchIndex>,
    /// Lazy O(1) key cache avoiding repeated `blake3` hashing on steady-state oracle/lending logs.
    protocol_key_cache: Option<ProtocolKeyCache>,
    /// Monotonic mutation epoch incremented whenever tracked protocol state changes.
    state_epoch: u64,
}

impl ProtocolStateIndexer {
    /// Creates a new [`ProtocolStateIndexer`] for `chain` with `thresholds`.
    #[must_use]
    pub const fn new(chain: Chain, thresholds: ProtocolRiskThresholds) -> Self {
        Self {
            chain,
            block_number: 0,
            block_hash: B256Bytes([0u8; 32]),
            thresholds,
            lending_markets: BTreeMap::new(),
            vaults: BTreeMap::new(),
            staking_gauges: BTreeMap::new(),
            oracles: BTreeMap::new(),
            timelock_ops: BTreeMap::new(),
            morpho_watched_markets: Vec::new(),
            morpho_watch_index: None,
            protocol_key_cache: None,
            state_epoch: 0,
        }
    }

    fn cached_oracle_key(
        &mut self,
        contract: Address,
        feed_id: Option<B256>,
        policy: KeyCachePolicy,
    ) -> B256 {
        let lookup = (contract, feed_id);
        if let Some(cache) = self.protocol_key_cache.as_ref()
            && let Some(&key) = cache.oracle_keys.get(&lookup)
        {
            return key;
        }
        let key = oracle_key(contract, feed_id);
        let should_cache = policy == KeyCachePolicy::Always
            || self
                .protocol_key_cache
                .as_ref()
                .is_none_or(|cache| cache.oracle_keys.len() < PROTOCOL_KEY_CACHE_LIMIT);
        if should_cache {
            self.protocol_key_cache
                .get_or_insert_with(ProtocolKeyCache::default)
                .oracle_keys
                .insert(lookup, key);
        }
        key
    }

    fn cached_lending_key(
        &mut self,
        market: Address,
        market_id: Option<B256>,
        asset: Address,
        policy: KeyCachePolicy,
    ) -> B256 {
        let lookup = (market, market_id, asset);
        if let Some(cache) = self.protocol_key_cache.as_ref()
            && let Some(&key) = cache.lending_keys.get(&lookup)
        {
            return key;
        }
        let key = lending_key(market, market_id, asset);
        let should_cache = policy == KeyCachePolicy::Always
            || self
                .protocol_key_cache
                .as_ref()
                .is_none_or(|cache| cache.lending_keys.len() < PROTOCOL_KEY_CACHE_LIMIT);
        if should_cache {
            self.protocol_key_cache
                .get_or_insert_with(ProtocolKeyCache::default)
                .lending_keys
                .insert(lookup, key);
        }
        key
    }

    /// Returns the monotonic state-mutation epoch used to skip redundant WAL subsystem writes.
    #[must_use]
    pub const fn state_epoch(&self) -> u64 {
        self.state_epoch
    }

    /// Synchronizes the indexer's head `(block_number, block_hash)` without mutating records.
    pub const fn set_head(&mut self, block_number: u64, block_hash: B256Bytes) {
        self.block_number = block_number;
        self.block_hash = block_hash;
    }

    /// Looks up the latest tracked [`VaultProtocolState`] for `vault`.
    #[must_use]
    pub fn vault_state(&self, vault: Address) -> Option<VaultProtocolState> {
        self.vaults.get(&vault).copied()
    }

    /// Iterates over all tracked oracle feed contract addresses (for warm-restart watch-set seeding).
    pub fn watched_oracle_addresses(&self) -> impl Iterator<Item = Address> + '_ {
        self.oracles.values().map(|o| o.contract.to_address())
    }

    /// Iterates over all tracked Morpho Blue singleton contract addresses.
    pub fn watched_morpho_singletons(&self) -> impl Iterator<Item = Address> + '_ {
        self.morpho_watch_index
            .as_ref()
            .map_or(&[][..], |idx| idx.watched_addrs.as_slice())
            .iter()
            .copied()
    }

    /// Iterates over all tracked lending, vault, gauge, and timelock contract addresses.
    pub fn watched_protocol_addresses(&self) -> impl Iterator<Item = Address> + '_ {
        self.lending_markets
            .values()
            .map(|m| m.market_address.to_address())
            .chain(self.vaults.keys().copied())
            .chain(self.staking_gauges.keys().copied())
            .chain(self.timelock_ops.values().map(|t| t.timelock.to_address()))
    }

    /// Exports the complete internal state (including Morpho watched markets and oracle baselines)
    /// for atomic WAL persistence alongside the checkpoint (`D1-05`).
    #[must_use]
    pub fn full_state_snapshot(&self) -> ProtocolIndexerStateSnapshot {
        ProtocolIndexerStateSnapshot {
            chain_id: self.chain.chain_id().0,
            block_number: self.block_number,
            block_hash: self.block_hash,
            lending_markets: self.lending_markets.values().copied().collect(),
            vaults: self.vaults.values().copied().collect(),
            staking_gauges: self.staking_gauges.values().copied().collect(),
            oracles: self.oracles.values().copied().collect(),
            timelock_ops: self.timelock_ops.values().copied().collect(),
            morpho_watched_markets: self
                .morpho_watched_markets
                .iter()
                .map(|(addr, id, _, _)| (AddressBytes::from(*addr), B256Bytes::from(*id)))
                .collect(),
        }
    }

    /// Restores the complete internal state from a persisted [`ProtocolIndexerStateSnapshot`]
    /// during warm restart or atomic unwind (`D1-05`).
    pub fn restore_from_full_state(&mut self, snap: &ProtocolIndexerStateSnapshot) {
        self.block_number = snap.block_number;
        self.block_hash = snap.block_hash;
        self.protocol_key_cache = None;
        self.lending_markets.clear();
        for market in &snap.lending_markets {
            let key = self.cached_lending_key(
                market.market_address.to_address(),
                market.market_id.map(B256Bytes::to_b256),
                market.asset.to_address(),
                KeyCachePolicy::Always,
            );
            self.lending_markets.insert(key, *market);
        }
        self.vaults.clear();
        for vault in &snap.vaults {
            self.vaults.insert(vault.vault.to_address(), *vault);
        }
        self.staking_gauges.clear();
        for gauge in &snap.staking_gauges {
            self.staking_gauges
                .insert(gauge.gauge_or_escrow.to_address(), *gauge);
        }
        self.oracles.clear();
        for feed in &snap.oracles {
            let key = self.cached_oracle_key(
                feed.contract.to_address(),
                feed.feed_id.map(B256Bytes::to_b256),
                KeyCachePolicy::Always,
            );
            self.oracles.insert(key, *feed);
        }
        self.timelock_ops.clear();
        for op in &snap.timelock_ops {
            let key = timelock_key(op.timelock.to_address(), op.op_id.to_b256());
            self.timelock_ops.insert(key, *op);
        }
        self.morpho_watched_markets.clear();
        if snap.morpho_watched_markets.is_empty() {
            self.morpho_watch_index = None;
        } else {
            let expected = snap.morpho_watched_markets.len();
            self.morpho_watched_markets.reserve(expected);
            let mut index = MorphoWatchIndex::with_capacity(expected);
            let single_morpho_addr =
                snap.morpho_watched_markets
                    .first()
                    .and_then(|&(first_addr, _)| {
                        snap.morpho_watched_markets
                            .iter()
                            .all(|&(a, _)| a == first_addr)
                            .then(|| first_addr.to_address())
                    });
            if let Some(morpho_addr) = single_morpho_addr {
                index.watched_addrs.push(morpho_addr);
                let mut slot_map = HashMap::with_capacity(expected.saturating_mul(3));
                for &(_, id) in &snap.morpho_watched_markets {
                    let market_id = id.to_b256();
                    if index.watched_set.insert((morpho_addr, market_id)) {
                        let slots = morpho_blue_market_slots(market_id);
                        let [s0, s1, s2] = slots;
                        let key = lending_key(morpho_addr, Some(market_id), Address::ZERO);
                        let market_idx = self.morpho_watched_markets.len();
                        self.morpho_watched_markets
                            .push((morpho_addr, market_id, slots, key));
                        slot_map.insert(s0, (market_idx, 0));
                        slot_map.insert(s1, (market_idx, 1));
                        slot_map.insert(s2, (market_idx, 2));
                    }
                }
                index.slots_by_addr.insert(morpho_addr, slot_map);
            } else {
                for &(addr, id) in &snap.morpho_watched_markets {
                    let morpho_addr = addr.to_address();
                    let market_id = id.to_b256();
                    if index.watched_set.insert((morpho_addr, market_id)) {
                        let slots = morpho_blue_market_slots(market_id);
                        let key = lending_key(morpho_addr, Some(market_id), Address::ZERO);
                        let market_idx = self.morpho_watched_markets.len();
                        self.morpho_watched_markets
                            .push((morpho_addr, market_id, slots, key));
                        index.insert_slots(morpho_addr, market_idx, slots, expected);
                    }
                }
            }
            self.morpho_watch_index = Some(index);
        }
        self.state_epoch = self.state_epoch.wrapping_add(1);
    }

    /// Registers an initial oracle baseline (decimals, heartbeat, circuit-breaker min/max bounds).
    pub fn register_oracle(&mut self, feed: OracleFeedState) {
        let key = self.cached_oracle_key(
            feed.contract.to_address(),
            feed.feed_id.map(B256Bytes::to_b256),
            KeyCachePolicy::Always,
        );
        self.oracles.insert(key, feed);
        self.state_epoch = self.state_epoch.wrapping_add(1);
    }

    /// Registers a Morpho Blue `(morpho_contract, market_id)` for direct Channel-2 slot `3`
    /// tracking, precomputing its three `keccak256(id, 3) + {0, 1, 2}` storage slots once.
    pub fn register_morpho_market(&mut self, morpho_contract: Address, market_id: B256) {
        let index = self
            .morpho_watch_index
            .get_or_insert_with(MorphoWatchIndex::default);
        if index.watched_set.insert((morpho_contract, market_id)) {
            let slots = morpho_blue_market_slots(market_id);
            let key = lending_key(morpho_contract, Some(market_id), Address::ZERO);
            let market_idx = self.morpho_watched_markets.len();
            self.morpho_watched_markets
                .push((morpho_contract, market_id, slots, key));
            index.insert_slots(morpho_contract, market_idx, slots, 0);
            self.state_epoch = self.state_epoch.wrapping_add(1);
        }
    }

    /// Seeds a baseline vault state so single-block share-price drops can be detected immediately.
    pub fn register_vault(&mut self, vault: VaultProtocolState) {
        self.vaults.insert(vault.vault.to_address(), vault);
        self.state_epoch = self.state_epoch.wrapping_add(1);
    }

    /// Seeds a baseline lending market state.
    pub fn register_lending_market(&mut self, market: LendingMarketState) {
        let key = self.cached_lending_key(
            market.market_address.to_address(),
            market.market_id.map(B256Bytes::to_b256),
            market.asset.to_address(),
            KeyCachePolicy::Always,
        );
        self.lending_markets.insert(key, market);
        self.state_epoch = self.state_epoch.wrapping_add(1);
    }

    /// Updates a vault's `(total_assets, total_supply, max_deposit, max_redeem)` reversibly and
    /// emits `ProtocolRiskKind::ProtocolPausedOrCapChanged` if the single-block share price drops
    /// by more than `thresholds.vault_share_drop_bps`.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit integer vault metrics avoiding float share-price calculation"
    )]
    pub fn record_vault_update(
        &mut self,
        vault_addr: Address,
        underlying_asset: Address,
        total_assets: U256,
        total_supply: U256,
        max_deposit: U256,
        max_redeem: U256,
        block_number: u64,
        block_hash: B256Bytes,
        tx_hash: B256,
        tx_index: u32,
        outcome: &mut ProtocolBlockOutcome,
    ) {
        let share_price = compute_share_price_wad(total_assets, total_supply);
        let (prev, next_protocol_id) = match self.vaults.entry(vault_addr) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let old = *entry.get();
                let next = VaultProtocolState {
                    protocol_id: old.protocol_id,
                    vault: AddressBytes::from(vault_addr),
                    underlying_asset: AddressBytes::from(underlying_asset),
                    total_assets: U256Bytes::from(total_assets),
                    total_supply: U256Bytes::from(total_supply),
                    share_price_wad: U256Bytes::from(share_price),
                    max_deposit: U256Bytes::from(max_deposit),
                    max_redeem: U256Bytes::from(max_redeem),
                    queued_exit_delay_secs: old.queued_exit_delay_secs,
                    pause_flags: old.pause_flags,
                };
                entry.insert(next);
                (Some(old), next.protocol_id)
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                let next = VaultProtocolState {
                    protocol_id: ProtocolId::MetaMorpho.as_u8(),
                    vault: AddressBytes::from(vault_addr),
                    underlying_asset: AddressBytes::from(underlying_asset),
                    total_assets: U256Bytes::from(total_assets),
                    total_supply: U256Bytes::from(total_supply),
                    share_price_wad: U256Bytes::from(share_price),
                    max_deposit: U256Bytes::from(max_deposit),
                    max_redeem: U256Bytes::from(max_redeem),
                    queued_exit_delay_secs: 0,
                    pause_flags: 0,
                };
                entry.insert(next);
                (None, next.protocol_id)
            }
        };
        self.state_epoch = self.state_epoch.wrapping_add(1);
        outcome
            .undo
            .vault_diffs
            .push((AddressBytes::from(vault_addr), prev));

        if let Some(old) = prev {
            let old_price = old.share_price_wad.to_u256();
            if old_price > share_price {
                let drop_bps = compute_deviation_bps_u256(old_price, share_price);
                if drop_bps > self.thresholds.vault_share_drop_bps {
                    outcome.risk_signals.push(ProtocolRiskSignal {
                        chain_id: self.chain.chain_id().0,
                        block_number,
                        block_hash,
                        tx_hash: B256Bytes::from(tx_hash),
                        tx_index,
                        severity: RiskSeverity::Critical,
                        kind: ProtocolRiskKind::ProtocolPausedOrCapChanged {
                            protocol_id: next_protocol_id,
                            target: AddressBytes::from(vault_addr),
                            pause_mask: 0x0100, // sudden share-price drop alert bit
                            new_supply_cap: Some(U256Bytes::from(max_deposit)),
                            new_borrow_cap: Some(U256Bytes::from(max_redeem)),
                        },
                    });
                }
            }
        }
    }

    /// Builds an immutable [`ProtocolStateSnapshot`] of the current indexed state.
    #[must_use]
    pub fn snapshot(&self) -> ProtocolStateSnapshot {
        ProtocolStateSnapshot {
            chain_id: self.chain.chain_id().0,
            block_number: self.block_number,
            block_hash: self.block_hash,
            lending_markets: self.lending_markets.values().copied().collect(),
            vaults: self.vaults.values().copied().collect(),
            staking_gauges: self.staking_gauges.values().copied().collect(),
            oracles: self.oracles.values().copied().collect(),
            timelock_ops: self.timelock_ops.values().copied().collect(),
        }
    }

    /// Processes all lending, vault, staking, oracle, timelock, and diamond events + Morpho Blue
    /// Channel-2 slot diffs for one canonical block.
    #[expect(
        clippy::too_many_lines,
        reason = "closed multi-vertical extended protocol indexer handling all 5 SPEC-15 §3.3 verticals"
    )]
    pub fn process_block(
        &mut self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        extracted: &BlockExtractionResult,
    ) -> ProtocolBlockOutcome {
        let prev_block_number = self.block_number;
        let prev_block_hash = self.block_hash;
        let block_number = frame.header.number;
        let block_hash = B256Bytes::from(frame.header.hash);
        let chain_id = self.chain.chain_id().0;

        self.block_number = block_number;
        self.block_hash = block_hash;

        // 1. Direct Channel-2 Morpho Blue slot-3 updates (zero logs needed!)
        let mut touched_morpho = self.collect_touched_morpho_writes(diff, extracted);
        let mut oracle_cap = 0usize;
        let mut lending_cap = touched_morpho.len();
        let mut gauge_cap = 0usize;
        let mut timelock_cap = 0usize;
        let mut risk_cap = 0usize;
        for sig in &extracted.ch1_signals {
            match sig.kind {
                Channel1LogKind::OracleUpdate => oracle_cap = oracle_cap.saturating_add(1),
                Channel1LogKind::LendingOrVaultOrStaking => {
                    if sig.topic0 == proto_sol::ReserveDataUpdated::SIGNATURE_HASH {
                        lending_cap = lending_cap.saturating_add(1);
                    } else if sig.topic0 == proto_sol::GaugeCreated::SIGNATURE_HASH
                        || sig.topic0 == proto_sol::GaugeKilled::SIGNATURE_HASH
                    {
                        gauge_cap = gauge_cap.saturating_add(1);
                    }
                }
                Channel1LogKind::DiamondCut => {
                    risk_cap = risk_cap.saturating_add(1);
                }
                Channel1LogKind::GovernanceOrTimelock => {
                    risk_cap = risk_cap.saturating_add(1);
                    if sig.topic0 != proto_sol::Paused::SIGNATURE_HASH {
                        timelock_cap = timelock_cap.saturating_add(1);
                    }
                }
                _ => {}
            }
        }

        let mut outcome = ProtocolBlockOutcome {
            undo: ProtocolBlockUndo {
                block_number,
                prev_block_number,
                prev_block_hash,
                lending_diffs: Vec::with_capacity(lending_cap),
                vault_diffs: Vec::new(),
                gauge_diffs: Vec::with_capacity(gauge_cap),
                oracle_diffs: Vec::with_capacity(oracle_cap),
                timelock_diffs: Vec::with_capacity(timelock_cap),
            },
            risk_signals: Vec::with_capacity(risk_cap),
        };

        if !touched_morpho.is_empty() {
            if touched_morpho.len() > 1 {
                // Stable sort preserves exact intra-block write order for last-write-wins parity
                // while ordering market updates identically to `0..morpho_watched_markets.len()`.
                touched_morpho.sort_by_key(|&(idx, _, _)| idx);
            }
            let mut pos: usize = 0;
            while let Some(&(market_idx, first_kind, first_val)) = touched_morpho.get(pos) {
                let mut words = [None, None, None];
                if let Some(slot_opt) = words.get_mut(usize::from(first_kind)) {
                    *slot_opt = Some(first_val);
                }
                pos = pos.saturating_add(1);
                while let Some(&(next_idx, slot_kind, next_val)) = touched_morpho.get(pos) {
                    if next_idx != market_idx {
                        break;
                    }
                    if let Some(slot_opt) = words.get_mut(usize::from(slot_kind)) {
                        *slot_opt = Some(next_val);
                    }
                    pos = pos.saturating_add(1);
                }
                self.apply_morpho_market_update(
                    market_idx,
                    words,
                    frame.header.timestamp,
                    &mut outcome,
                );
            }
        }

        // 2. Channel-1 Logs across Lending, Staking, Oracles, Governance/Timelock, and DiamondCut
        for sig in &extracted.ch1_signals {
            let Some(log) = diff.receipt_logs.get(sig.receipt_log_idx) else {
                continue;
            };

            match sig.kind {
                Channel1LogKind::LendingOrVaultOrStaking => {
                    if sig.topic0 == proto_sol::ReserveDataUpdated::SIGNATURE_HASH
                        && let Some((
                            reserve,
                            liquidity_rate,
                            variable_borrow_rate,
                            liquidity_index,
                            variable_borrow_index,
                        )) =
                            decode_reserve_data_updated(log.topics.as_slice(), log.data.as_ref())
                    {
                        let key = self.cached_lending_key(
                            log.address,
                            None,
                            reserve,
                            KeyCachePolicy::Bounded,
                        );
                        let prev = match self.lending_markets.entry(key) {
                            std::collections::btree_map::Entry::Occupied(mut entry) => {
                                let old = *entry.get();
                                let mut next = old;
                                next.market_address = AddressBytes::from(log.address);
                                next.market_id = None;
                                next.asset = AddressBytes::from(reserve);
                                next.liquidity_index_ray = U256Bytes::from(liquidity_index);
                                next.borrow_index_ray = U256Bytes::from(variable_borrow_index);
                                next.supply_rate_ray = U256Bytes::from(liquidity_rate);
                                next.borrow_rate_ray = U256Bytes::from(variable_borrow_rate);
                                next.last_update_ts = frame.header.timestamp;
                                entry.insert(next);
                                Some(old)
                            }
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                entry.insert(LendingMarketState {
                                    protocol_id: ProtocolId::AaveV3.as_u8(),
                                    market_address: AddressBytes::from(log.address),
                                    market_id: None,
                                    asset: AddressBytes::from(reserve),
                                    total_supply_assets: U256Bytes::default(),
                                    total_borrow_assets: U256Bytes::default(),
                                    liquidity_index_ray: U256Bytes::from(liquidity_index),
                                    borrow_index_ray: U256Bytes::from(variable_borrow_index),
                                    supply_rate_ray: U256Bytes::from(liquidity_rate),
                                    borrow_rate_ray: U256Bytes::from(variable_borrow_rate),
                                    supply_cap: U256Bytes::default(),
                                    borrow_cap: U256Bytes::default(),
                                    ltv_bps: 0,
                                    liquidation_threshold_bps: 0,
                                    status_flags: LENDING_FLAG_ACTIVE
                                        | LENDING_FLAG_BORROWING_ENABLED,
                                    last_update_ts: frame.header.timestamp,
                                });
                                None
                            }
                        };
                        outcome
                            .undo
                            .lending_diffs
                            .push((B256Bytes::from(key), prev));
                    } else if sig.topic0 == proto_sol::GaugeCreated::SIGNATURE_HASH
                        && let Some((pool, gauge)) =
                            decode_gauge_created(log.topics.as_slice(), log.data.as_ref())
                    {
                        let next = StakingGaugeState {
                            protocol_id: ProtocolId::AeroMetaDex.as_u8(),
                            gauge_or_escrow: AddressBytes::from(gauge),
                            pool_or_token: AddressBytes::from(pool),
                            total_staked_or_locked: U256Bytes::default(),
                            reward_rate_per_sec: U256Bytes::default(),
                            emission_cap: U256Bytes::default(),
                            cooldown_secs: 0,
                            status_flags: GAUGE_FLAG_ALIVE | GAUGE_FLAG_CHAIN_ACTIVE,
                        };
                        let prev = self.staking_gauges.insert(gauge, next);
                        outcome
                            .undo
                            .gauge_diffs
                            .push((AddressBytes::from(gauge), prev));
                    } else if sig.topic0 == proto_sol::GaugeKilled::SIGNATURE_HASH
                        && let Some(gauge) =
                            decode_gauge_killed(log.topics.as_slice(), log.data.as_ref())
                    {
                        let prev = match self.staking_gauges.entry(gauge) {
                            std::collections::btree_map::Entry::Occupied(mut entry) => {
                                let old = *entry.get();
                                let mut next = old;
                                next.status_flags =
                                    (next.status_flags & !GAUGE_FLAG_ALIVE) | GAUGE_FLAG_KILLED;
                                entry.insert(next);
                                Some(old)
                            }
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                entry.insert(StakingGaugeState {
                                    protocol_id: ProtocolId::AeroMetaDex.as_u8(),
                                    gauge_or_escrow: AddressBytes::from(gauge),
                                    pool_or_token: AddressBytes::default(),
                                    total_staked_or_locked: U256Bytes::default(),
                                    reward_rate_per_sec: U256Bytes::default(),
                                    emission_cap: U256Bytes::default(),
                                    cooldown_secs: 0,
                                    status_flags: GAUGE_FLAG_KILLED,
                                });
                                None
                            }
                        };
                        outcome
                            .undo
                            .gauge_diffs
                            .push((AddressBytes::from(gauge), prev));
                    }
                }
                Channel1LogKind::OracleUpdate => {
                    if sig.topic0 == proto_sol::AnswerUpdated::SIGNATURE_HASH
                        && let Some((current, updated_at_u256)) =
                            decode_answer_updated(log.topics.as_slice(), log.data.as_ref())
                    {
                        let updated_at =
                            u64::try_from(updated_at_u256).unwrap_or(frame.header.timestamp);
                        self.apply_oracle_update(
                            ORACLE_KIND_CHAINLINK,
                            log.address,
                            None,
                            current,
                            0,
                            updated_at,
                            frame.header.timestamp,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::PriceFeedUpdate::SIGNATURE_HASH
                        && let Some((id, publish_time, price, conf)) =
                            decode_price_feed_update(log.topics.as_slice(), log.data.as_ref())
                    {
                        let abs_price = u128::from(price.unsigned_abs());
                        let conf_bps_u128 = if abs_price > 0 {
                            mul_div_ceil_u128(
                                u128::from(conf),
                                u128::from(BPS_DENOMINATOR),
                                abs_price,
                            )
                            .unwrap_or_else(|_| u128::from(u16::MAX))
                        } else {
                            u128::from(u16::MAX)
                        };
                        let conf_bps = u16::try_from(conf_bps_u128).unwrap_or(u16::MAX);
                        let answer = I256::try_from(price).unwrap_or(I256::ZERO);
                        self.apply_oracle_update(
                            ORACLE_KIND_PYTH,
                            log.address,
                            Some(id),
                            answer,
                            conf_bps,
                            publish_time,
                            frame.header.timestamp,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::OpPoked::SIGNATURE_HASH
                        && let Some((val, age)) =
                            decode_op_poked(log.topics.as_slice(), log.data.as_ref())
                    {
                        let answer = I256::from_raw(val);
                        let updated_at = u64::try_from(age).unwrap_or(frame.header.timestamp);
                        self.apply_oracle_update(
                            ORACLE_KIND_CHRONICLE,
                            log.address,
                            None,
                            answer,
                            0,
                            updated_at,
                            frame.header.timestamp,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    }
                }
                Channel1LogKind::DiamondCut => {
                    if let Some(selectors) =
                        decode_diamond_cut_selectors(log.topics.as_slice(), log.data.as_ref())
                    {
                        outcome.risk_signals.push(ProtocolRiskSignal {
                            chain_id,
                            block_number,
                            block_hash,
                            tx_hash: B256Bytes::from(log.tx_hash),
                            tx_index: log.tx_index,
                            severity: RiskSeverity::Critical,
                            kind: ProtocolRiskKind::DiamondFacetCut {
                                diamond: AddressBytes::from(log.address),
                                affected_selectors: selectors,
                            },
                        });
                    }
                }
                Channel1LogKind::GovernanceOrTimelock => {
                    if sig.topic0 == proto_sol::CallScheduled::SIGNATURE_HASH
                        && let Some((id, target, selector, delay)) =
                            decode_call_scheduled(log.topics.as_slice(), log.data.as_ref())
                    {
                        let delay_secs = u64::try_from(delay).unwrap_or(0);
                        let eta = frame.header.timestamp.saturating_add(delay_secs);
                        self.record_timelock_event(
                            log.address,
                            id,
                            TimelockStage::Queued,
                            eta,
                            target,
                            selector,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::CallExecuted::SIGNATURE_HASH
                        && let Some((id, target, selector)) =
                            decode_call_executed(log.topics.as_slice(), log.data.as_ref())
                    {
                        self.record_timelock_event(
                            log.address,
                            id,
                            TimelockStage::Executed,
                            frame.header.timestamp,
                            target,
                            selector,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::Cancelled::SIGNATURE_HASH
                        && let Some(id) = decode_cancelled(log.topics.as_slice(), log.data.as_ref())
                    {
                        self.record_timelock_event(
                            log.address,
                            id,
                            TimelockStage::Cancelled,
                            frame.header.timestamp,
                            Address::ZERO,
                            [0u8; 4],
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::MinDelayChange::SIGNATURE_HASH
                        && let Some(new_duration) =
                            decode_min_delay_change(log.topics.as_slice(), log.data.as_ref())
                    {
                        let new_delay = u64::try_from(new_duration).unwrap_or(0);
                        self.record_timelock_event(
                            log.address,
                            log.tx_hash,
                            TimelockStage::MinDelayChanged,
                            new_delay,
                            log.address,
                            [0u8; 4],
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::QueueTransaction::SIGNATURE_HASH
                        && let Some((tx_hash, target, selector, eta_u256)) =
                            decode_queue_transaction(log.topics.as_slice(), log.data.as_ref())
                    {
                        let eta = u64::try_from(eta_u256).unwrap_or(frame.header.timestamp);
                        self.record_timelock_event(
                            log.address,
                            tx_hash,
                            TimelockStage::Queued,
                            eta,
                            target,
                            selector,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::ExecuteTransaction::SIGNATURE_HASH
                        && let Some((tx_hash, target, selector, eta_u256)) =
                            decode_execute_transaction(log.topics.as_slice(), log.data.as_ref())
                    {
                        let eta = u64::try_from(eta_u256).unwrap_or(frame.header.timestamp);
                        self.record_timelock_event(
                            log.address,
                            tx_hash,
                            TimelockStage::Executed,
                            eta,
                            target,
                            selector,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::CancelTransaction::SIGNATURE_HASH
                        && let Some((tx_hash, target, selector, eta_u256)) =
                            decode_cancel_transaction(log.topics.as_slice(), log.data.as_ref())
                    {
                        let eta = u64::try_from(eta_u256).unwrap_or(frame.header.timestamp);
                        self.record_timelock_event(
                            log.address,
                            tx_hash,
                            TimelockStage::Cancelled,
                            eta,
                            target,
                            selector,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                    } else if sig.topic0 == proto_sol::Paused::SIGNATURE_HASH {
                        outcome.risk_signals.push(ProtocolRiskSignal {
                            chain_id,
                            block_number,
                            block_hash,
                            tx_hash: B256Bytes::from(log.tx_hash),
                            tx_index: log.tx_index,
                            severity: RiskSeverity::Critical,
                            kind: ProtocolRiskKind::ProtocolPausedOrCapChanged {
                                protocol_id: ProtocolId::AaveV3.as_u8(),
                                target: AddressBytes::from(log.address),
                                pause_mask: LENDING_FLAG_PAUSED,
                                new_supply_cap: None,
                                new_borrow_cap: None,
                            },
                        });
                    }
                }
                _ => {}
            }
        }

        if !outcome.undo.lending_diffs.is_empty()
            || !outcome.undo.vault_diffs.is_empty()
            || !outcome.undo.gauge_diffs.is_empty()
            || !outcome.undo.oracle_diffs.is_empty()
            || !outcome.undo.timelock_diffs.is_empty()
        {
            self.state_epoch = self.state_epoch.wrapping_add(1);
        }

        outcome
    }

    /// Reverses one [`ProtocolBlockUndo`] record bit-for-bit during `ChainReverted` / `ChainReorged`.
    pub fn apply_undo(&mut self, undo: &ProtocolBlockUndo) {
        for (key, prev) in undo.lending_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.lending_markets.insert(key.to_b256(), *old);
                }
                None => {
                    self.lending_markets.remove(&key.to_b256());
                }
            }
        }
        for (addr, prev) in undo.vault_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.vaults.insert(addr.to_address(), *old);
                }
                None => {
                    self.vaults.remove(&addr.to_address());
                }
            }
        }
        for (addr, prev) in undo.gauge_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.staking_gauges.insert(addr.to_address(), *old);
                }
                None => {
                    self.staking_gauges.remove(&addr.to_address());
                }
            }
        }
        for (key, prev) in undo.oracle_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.oracles.insert(key.to_b256(), *old);
                }
                None => {
                    self.oracles.remove(&key.to_b256());
                }
            }
        }
        for (key, prev) in undo.timelock_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.timelock_ops.insert(key.to_b256(), *old);
                }
                None => {
                    self.timelock_ops.remove(&key.to_b256());
                }
            }
        }
        self.block_number = undo.prev_block_number;
        self.block_hash = undo.prev_block_hash;
        if !undo.lending_diffs.is_empty()
            || !undo.vault_diffs.is_empty()
            || !undo.gauge_diffs.is_empty()
            || !undo.oracle_diffs.is_empty()
            || !undo.timelock_diffs.is_empty()
        {
            self.state_epoch = self.state_epoch.wrapping_add(1);
        }
    }

    fn collect_touched_morpho_writes(
        &self,
        diff: &BundleDiffView,
        extracted: &BlockExtractionResult,
    ) -> SmallVec<[(usize, u8, U256); 4]> {
        let mut touched: SmallVec<[(usize, u8, U256); 4]> = SmallVec::new();
        let Some(index) = self.morpho_watch_index.as_ref() else {
            return touched;
        };

        let mut missing_addrs: SmallVec<[Address; 2]> = SmallVec::new();
        for &morpho_addr in &index.watched_addrs {
            if let Some(diffs) = extracted.ch2.storage_by_address.get(&morpho_addr) {
                if let Some(slot_map) = index.slots_by_addr.get(&morpho_addr) {
                    for d in diffs {
                        if let Some(&(market_idx, slot_kind)) = slot_map.get(&d.slot) {
                            touched.push((market_idx, slot_kind, d.next_value));
                        }
                    }
                }
            } else {
                missing_addrs.push(morpho_addr);
            }
        }

        if missing_addrs.len() == 1 {
            if let Some(&target_addr) = missing_addrs.first() {
                let mut slot_map: Option<&HashMap<U256, (usize, u8)>> = None;
                for d in &diff.storage_diffs {
                    if d.address != target_addr || d.prev_value == d.next_value {
                        continue;
                    }
                    let slots = match slot_map {
                        Some(s) => s,
                        None => match index.slots_by_addr.get(&target_addr) {
                            Some(s) => {
                                slot_map = Some(s);
                                s
                            }
                            None => break,
                        },
                    };
                    if let Some(&(market_idx, slot_kind)) = slots.get(&d.slot) {
                        touched.push((market_idx, slot_kind, d.next_value));
                    }
                }
            }
        } else if !missing_addrs.is_empty() {
            if missing_addrs.len() <= 4 {
                for d in &diff.storage_diffs {
                    if d.prev_value == d.next_value || !missing_addrs.contains(&d.address) {
                        continue;
                    }
                    if let Some(slot_map) = index.slots_by_addr.get(&d.address)
                        && let Some(&(market_idx, slot_kind)) = slot_map.get(&d.slot)
                    {
                        touched.push((market_idx, slot_kind, d.next_value));
                    }
                }
            } else {
                let missing_set: HashSet<Address> = missing_addrs.iter().copied().collect();
                for d in &diff.storage_diffs {
                    if d.prev_value == d.next_value || !missing_set.contains(&d.address) {
                        continue;
                    }
                    if let Some(slot_map) = index.slots_by_addr.get(&d.address)
                        && let Some(&(market_idx, slot_kind)) = slot_map.get(&d.slot)
                    {
                        touched.push((market_idx, slot_kind, d.next_value));
                    }
                }
            }
        }

        touched
    }

    fn apply_morpho_market_update(
        &mut self,
        market_idx: usize,
        words: [Option<U256>; 3],
        block_timestamp: u64,
        outcome: &mut ProtocolBlockOutcome,
    ) {
        let Some(&(morpho_addr, market_id, _, key)) = self.morpho_watched_markets.get(market_idx)
        else {
            return;
        };
        let [w0, w1, w2] = words;
        let decoded = decode_morpho_blue_market(
            w0.unwrap_or(U256::ZERO),
            w1.unwrap_or(U256::ZERO),
            w2.unwrap_or(U256::ZERO),
        );
        let prev = match self.lending_markets.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let old = *entry.get();
                let mut next = old;
                if w0.is_some() {
                    next.total_supply_assets =
                        U256Bytes::from(U256::from(decoded.total_supply_assets));
                }
                if w1.is_some() {
                    next.total_borrow_assets =
                        U256Bytes::from(U256::from(decoded.total_borrow_assets));
                }
                if w2.is_some() {
                    next.last_update_ts =
                        u64::try_from(decoded.last_update).unwrap_or(block_timestamp);
                }
                entry.insert(next);
                Some(old)
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut next = LendingMarketState {
                    protocol_id: ProtocolId::MorphoBlue.as_u8(),
                    market_address: AddressBytes::from(morpho_addr),
                    market_id: Some(B256Bytes::from(market_id)),
                    asset: AddressBytes::default(),
                    total_supply_assets: U256Bytes::default(),
                    total_borrow_assets: U256Bytes::default(),
                    liquidity_index_ray: U256Bytes::default(),
                    borrow_index_ray: U256Bytes::default(),
                    supply_rate_ray: U256Bytes::default(),
                    borrow_rate_ray: U256Bytes::default(),
                    supply_cap: U256Bytes::default(),
                    borrow_cap: U256Bytes::default(),
                    ltv_bps: 0,
                    liquidation_threshold_bps: 0,
                    status_flags: LENDING_FLAG_ACTIVE | LENDING_FLAG_BORROWING_ENABLED,
                    last_update_ts: block_timestamp,
                };
                if w0.is_some() {
                    next.total_supply_assets =
                        U256Bytes::from(U256::from(decoded.total_supply_assets));
                }
                if w1.is_some() {
                    next.total_borrow_assets =
                        U256Bytes::from(U256::from(decoded.total_borrow_assets));
                }
                if w2.is_some() {
                    next.last_update_ts =
                        u64::try_from(decoded.last_update).unwrap_or(block_timestamp);
                }
                entry.insert(next);
                None
            }
        };
        outcome
            .undo
            .lending_diffs
            .push((B256Bytes::from(key), prev));
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal oracle update helper checking deviation, staleness, and circuit breaker"
    )]
    fn apply_oracle_update(
        &mut self,
        oracle_kind: u8,
        contract: Address,
        feed_id: Option<B256>,
        new_answer: I256,
        confidence_bps: u16,
        updated_at_secs: u64,
        block_timestamp: u64,
        block_number: u64,
        block_hash: B256Bytes,
        tx_hash: B256,
        tx_index: u32,
        outcome: &mut ProtocolBlockOutcome,
    ) {
        let key = self.cached_oracle_key(contract, feed_id, KeyCachePolicy::Bounded);
        let default_hb = self.thresholds.default_oracle_heartbeat_secs;
        let (prev, decimals, heartbeat_secs, min_answer, max_answer) = match self.oracles.entry(key)
        {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let old = *entry.get();
                let min_a = old.min_answer.to_i256();
                let max_a = old.max_answer.to_i256();
                let next = OracleFeedState {
                    oracle_kind,
                    contract: AddressBytes::from(contract),
                    feed_id: feed_id.map(B256Bytes::from),
                    answer: I256Bytes::from(new_answer),
                    decimals: old.decimals,
                    confidence_bps,
                    updated_at_secs,
                    heartbeat_secs: old.heartbeat_secs,
                    min_answer: old.min_answer,
                    max_answer: old.max_answer,
                };
                entry.insert(next);
                (Some(old), old.decimals, old.heartbeat_secs, min_a, max_a)
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                let next = OracleFeedState {
                    oracle_kind,
                    contract: AddressBytes::from(contract),
                    feed_id: feed_id.map(B256Bytes::from),
                    answer: I256Bytes::from(new_answer),
                    decimals: 8,
                    confidence_bps,
                    updated_at_secs,
                    heartbeat_secs: default_hb,
                    min_answer: I256Bytes::from(I256::MIN),
                    max_answer: I256Bytes::from(I256::MAX),
                };
                entry.insert(next);
                (None, 8, default_hb, I256::MIN, I256::MAX)
            }
        };
        outcome.undo.oracle_diffs.push((B256Bytes::from(key), prev));

        let stale_secs = block_timestamp.saturating_sub(updated_at_secs);
        let circuit_breaker_hit = (min_answer != I256::MIN && new_answer <= min_answer)
            || (max_answer != I256::MAX && new_answer >= max_answer)
            || new_answer <= I256::ZERO;

        let (deviation_bps, normalized) = try_fast_oracle_deviation_bps(prev, new_answer, decimals)
            .map_or_else(
                || {
                    let old_e18 = prev.map_or(U256::ZERO, |o| {
                        normalize_oracle_answer_e18(o.answer.to_i256(), o.decimals)
                    });
                    let new_e18 = normalize_oracle_answer_e18(new_answer, decimals);
                    let bps = if prev.is_some() && !old_e18.is_zero() {
                        compute_deviation_bps_u256(old_e18, new_e18)
                    } else {
                        0
                    };
                    (bps, Some((old_e18, new_e18)))
                },
                |bps| (bps, None),
            );

        if deviation_bps > self.thresholds.oracle_jump_alert_bps
            || (heartbeat_secs > 0 && stale_secs > heartbeat_secs)
            || circuit_breaker_hit
        {
            let (old_e18, new_e18) = normalized.unwrap_or_else(|| {
                let old_val = prev.map_or(U256::ZERO, |o| {
                    normalize_oracle_answer_e18(o.answer.to_i256(), o.decimals)
                });
                (old_val, normalize_oracle_answer_e18(new_answer, decimals))
            });
            outcome.risk_signals.push(ProtocolRiskSignal {
                chain_id: self.chain.chain_id().0,
                block_number,
                block_hash,
                tx_hash: B256Bytes::from(tx_hash),
                tx_index,
                severity: RiskSeverity::Critical,
                kind: ProtocolRiskKind::OracleAnomaly {
                    oracle: AddressBytes::from(contract),
                    feed_id: feed_id.map(B256Bytes::from),
                    old_answer_e18: U256Bytes::from(old_e18),
                    new_answer_e18: U256Bytes::from(new_e18),
                    deviation_bps,
                    stale_secs,
                },
            });
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal timelock helper storing operation and emitting GovernanceTimelockEvent"
    )]
    fn record_timelock_event(
        &mut self,
        timelock: Address,
        op_id: B256,
        stage: TimelockStage,
        eta_unix_secs: u64,
        target: Address,
        selector: [u8; 4],
        block_number: u64,
        block_hash: B256Bytes,
        tx_hash: B256,
        tx_index: u32,
        outcome: &mut ProtocolBlockOutcome,
    ) {
        let key = timelock_key(timelock, op_id);
        let op = TimelockOperationState {
            timelock: AddressBytes::from(timelock),
            op_id: B256Bytes::from(op_id),
            stage,
            eta_unix_secs,
            target: AddressBytes::from(target),
            selector,
            observed_block: block_number,
        };
        let prev = self.timelock_ops.insert(key, op);
        outcome
            .undo
            .timelock_diffs
            .push((B256Bytes::from(key), prev));

        let severity = match stage {
            TimelockStage::Queued | TimelockStage::Executed | TimelockStage::MinDelayChanged => {
                RiskSeverity::High
            }
            TimelockStage::Cancelled => RiskSeverity::Info,
        };
        outcome.risk_signals.push(ProtocolRiskSignal {
            chain_id: self.chain.chain_id().0,
            block_number,
            block_hash,
            tx_hash: B256Bytes::from(tx_hash),
            tx_index,
            severity,
            kind: ProtocolRiskKind::GovernanceTimelockEvent {
                timelock: AddressBytes::from(timelock),
                op_id: B256Bytes::from(op_id),
                stage,
                eta_unix_secs,
                target: AddressBytes::from(target),
                selector,
            },
        });
    }
}

const POW10_U128: [u128; 39] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000_000,
];

const MAX_FAST_WAD_ASSETS: u128 = u128::MAX / WAD_SCALE;

const fn u256_fits_u128(v: U256) -> bool {
    let [_, _, l2, l3] = *v.as_limbs();
    l2 == 0 && l3 == 0
}

fn u256_low_u128(v: U256) -> u128 {
    let [l0, l1, _, _] = *v.as_limbs();
    u128::from(l0) | (u128::from(l1) << 64)
}

fn pow10_u256(shift: u8) -> U256 {
    if let Some(&small) = POW10_U128.get(usize::from(shift)) {
        return U256::from(small);
    }
    if shift <= 76 {
        let rem = usize::from(shift.saturating_sub(38));
        if let (Some(&hi), Some(&lo)) = (POW10_U128.get(38), POW10_U128.get(rem)) {
            return U256::from(hi).saturating_mul(U256::from(lo));
        }
    }
    if shift == 77
        && let (Some(&hi), Some(&mid)) = (POW10_U128.get(38), POW10_U128.get(38))
    {
        return U256::from(hi)
            .saturating_mul(U256::from(mid))
            .saturating_mul(U256::from(10u64));
    }
    U256::MAX
}

/// Fast exact unscaled oracle deviation path: for `decimals <= 18` and positive `u128` answers,
/// `raw * 10^(18 - decimals) <= u128::MAX * 10^18 << U256::MAX` never saturates, so the scaling
/// factor cancels identically in `|new - old| * 10_000 / old`, avoiding both e18 normalizations
/// on nominal steady-state updates.
fn try_fast_oracle_deviation_bps(
    prev: Option<OracleFeedState>,
    new_answer: I256,
    decimals: u8,
) -> Option<u32> {
    let old_feed = prev?;
    if decimals > 18 || new_answer <= I256::ZERO {
        return None;
    }
    let prior_val = old_feed.answer.to_i256();
    if prior_val <= I256::ZERO {
        return None;
    }
    let prior_mag = prior_val.unsigned_abs();
    let fresh_mag = new_answer.unsigned_abs();
    if u256_fits_u128(prior_mag) && u256_fits_u128(fresh_mag) {
        Some(compute_deviation_bps_u256(prior_mag, fresh_mag))
    } else {
        None
    }
}

/// Computes exact integer vault share price (`floor(total_assets * 1e18 / total_supply)`),
/// returning `1e18` when `total_supply == 0`.
#[must_use]
pub fn compute_share_price_wad(total_assets: U256, total_supply: U256) -> U256 {
    if total_supply.is_zero() {
        return U256::from(WAD_SCALE);
    }
    if u256_fits_u128(total_assets) && u256_fits_u128(total_supply) {
        let assets = u256_low_u128(total_assets);
        let supply = u256_low_u128(total_supply);
        if assets <= MAX_FAST_WAD_ASSETS
            && let Some(price) = assets.saturating_mul(WAD_SCALE).checked_div(supply)
        {
            return U256::from(price);
        }
    }
    total_assets
        .saturating_mul(U256::from(WAD_SCALE))
        .checked_div(total_supply)
        .unwrap_or(U256::ZERO)
}

/// Computes `|new - old| * 10_000 / old` in exact integer basis points.
#[must_use]
pub fn compute_deviation_bps_u256(old: U256, new: U256) -> u32 {
    if old.is_zero() || old == new {
        return 0;
    }
    let diff = if new >= old {
        new.saturating_sub(old)
    } else {
        old.saturating_sub(new)
    };
    if u256_fits_u128(old) && u256_fits_u128(diff) {
        let old_u128 = u256_low_u128(old);
        let diff_u128 = u256_low_u128(diff);
        if let Some(num) = diff_u128.checked_mul(u128::from(BPS_DENOMINATOR))
            && let Some(bps) = num.checked_div(old_u128)
        {
            return u32::try_from(bps).unwrap_or(u32::MAX);
        }
    }
    let bps = diff
        .saturating_mul(U256::from(BPS_DENOMINATOR))
        .checked_div(old)
        .unwrap_or(U256::ZERO);
    u32::try_from(bps).unwrap_or(u32::MAX)
}

fn normalize_oracle_answer_e18(answer: I256, decimals: u8) -> U256 {
    if answer <= I256::ZERO {
        return U256::ZERO;
    }
    let raw = answer.unsigned_abs();
    match decimals.cmp(&18) {
        core::cmp::Ordering::Less => {
            let shift = 18u8.saturating_sub(decimals);
            let factor = pow10_u256(shift);
            raw.saturating_mul(factor)
        }
        core::cmp::Ordering::Greater => {
            let shift = decimals.saturating_sub(18);
            let factor = pow10_u256(shift);
            raw.checked_div(factor).unwrap_or(U256::ZERO)
        }
        core::cmp::Ordering::Equal => raw,
    }
}

fn read_u256_word(data: &[u8], offset: usize) -> Option<U256> {
    let slice = data.get(offset..offset.saturating_add(32))?;
    let arr: [u8; 32] = slice.try_into().ok()?;
    Some(U256::from_be_bytes(arr))
}

fn read_canonical_address_word(word: &[u8]) -> Option<Address> {
    if word.get(0..12)? != [0u8; 12] {
        return None;
    }
    let tail = word.get(12..32)?;
    let arr: [u8; 20] = tail.try_into().ok()?;
    Some(Address::from(arr))
}

fn read_canonical_u64_word(data: &[u8], offset: usize) -> Option<u64> {
    let word = data.get(offset..offset.saturating_add(32))?;
    if word.get(0..24)? != [0u8; 24] {
        return None;
    }
    let tail: [u8; 8] = word.get(24..32)?.try_into().ok()?;
    Some(u64::from_be_bytes(tail))
}

fn read_canonical_i64_word(data: &[u8], offset: usize) -> Option<i64> {
    let word = data.get(offset..offset.saturating_add(32))?;
    let tail: [u8; 8] = word.get(24..32)?.try_into().ok()?;
    let val = i64::from_be_bytes(tail);
    let expected_pad = if val < 0 { [0xFFu8; 24] } else { [0u8; 24] };
    if word.get(0..24)? != expected_pad {
        return None;
    }
    Some(val)
}

fn decode_reserve_data_updated(
    topics: &[B256],
    data: &[u8],
) -> Option<(Address, U256, U256, U256, U256)> {
    if let [_, topic1] = topics
        && data.len() == 160
        && let Some(reserve) = read_canonical_address_word(topic1.as_slice())
        && let (Some(liq_rate), Some(var_borrow_rate), Some(liq_idx), Some(var_borrow_idx)) = (
            read_u256_word(data, 0),
            read_u256_word(data, 64),
            read_u256_word(data, 96),
            read_u256_word(data, 128),
        )
    {
        return Some((reserve, liq_rate, var_borrow_rate, liq_idx, var_borrow_idx));
    }
    let ev = proto_sol::ReserveDataUpdated::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((
        ev.reserve,
        ev.liquidityRate,
        ev.variableBorrowRate,
        ev.liquidityIndex,
        ev.variableBorrowIndex,
    ))
}

fn decode_gauge_created(topics: &[B256], data: &[u8]) -> Option<(Address, Address)> {
    if let [_, t1, t2, t3] = topics
        && data.len() == 160
        && read_canonical_address_word(t1.as_slice()).is_some()
        && read_canonical_address_word(t2.as_slice()).is_some()
        && read_canonical_address_word(t3.as_slice()).is_some()
        && let Some(pool) = data.get(0..32).and_then(read_canonical_address_word)
        && data
            .get(32..64)
            .and_then(read_canonical_address_word)
            .is_some()
        && data
            .get(64..96)
            .and_then(read_canonical_address_word)
            .is_some()
        && let Some(gauge) = data.get(96..128).and_then(read_canonical_address_word)
        && data
            .get(128..160)
            .and_then(read_canonical_address_word)
            .is_some()
    {
        return Some((pool, gauge));
    }
    let ev = proto_sol::GaugeCreated::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((ev.pool, ev.gauge))
}

fn decode_gauge_killed(topics: &[B256], data: &[u8]) -> Option<Address> {
    if let [_, t1] = topics
        && data.is_empty()
        && let Some(gauge) = read_canonical_address_word(t1.as_slice())
    {
        return Some(gauge);
    }
    let ev = proto_sol::GaugeKilled::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some(ev.gauge)
}

fn decode_answer_updated(topics: &[B256], data: &[u8]) -> Option<(I256, U256)> {
    if let [_, t1, _] = topics
        && data.len() == 32
        && let Some(updated_at) = read_u256_word(data, 0)
    {
        return Some((I256::from_raw(U256::from_be_bytes(t1.0)), updated_at));
    }
    let ev = proto_sol::AnswerUpdated::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((ev.current, ev.updatedAt))
}

fn decode_price_feed_update(topics: &[B256], data: &[u8]) -> Option<(B256, u64, i64, u64)> {
    if let [_, t1] = topics
        && data.len() == 96
        && let (Some(publish_time), Some(price), Some(conf)) = (
            read_canonical_u64_word(data, 0),
            read_canonical_i64_word(data, 32),
            read_canonical_u64_word(data, 64),
        )
    {
        return Some((*t1, publish_time, price, conf));
    }
    let ev = proto_sol::PriceFeedUpdate::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((ev.id, ev.publishTime, ev.price, ev.conf))
}

fn decode_op_poked(topics: &[B256], data: &[u8]) -> Option<(U256, U256)> {
    if let [_, t1] = topics
        && data.len() == 64
        && read_canonical_address_word(t1.as_slice()).is_some()
        && let (Some(val), Some(age)) = (read_u256_word(data, 0), read_u256_word(data, 32))
    {
        return Some((val, age));
    }
    let ev = proto_sol::OpPoked::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((ev.val, ev.age))
}

fn extract_selector_4(data: &[u8]) -> [u8; 4] {
    data.get(0..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .unwrap_or([0u8; 4])
}

#[inline]
fn read_abi_usize_word(data: &[u8], offset: usize) -> Option<usize> {
    let val = read_canonical_u64_word(data, offset)?;
    usize::try_from(val).ok()
}

/// Validates a dynamic `bytes` / `string` ABI field pointed to by the offset word at `offset_pos`
/// relative to `base`, returning the borrowed unpadded payload slice without allocating.
#[inline]
fn read_abi_bytes_slice(data: &[u8], base: usize, offset_pos: usize) -> Option<&[u8]> {
    let rel_off = read_abi_usize_word(data, offset_pos)?;
    let len_pos = base.checked_add(rel_off)?;
    let len = read_abi_usize_word(data, len_pos)?;
    let start = len_pos.checked_add(32)?;
    let end = start.checked_add(len)?;
    let padded = len.checked_next_multiple_of(32)?;
    let padded_end = start.checked_add(padded)?;
    if padded_end > data.len() {
        return None;
    }
    data.get(start..end)
}

#[inline]
fn read_canonical_bytes4_word(word: &[u8]) -> Option<[u8; 4]> {
    if word.get(4..32)? != [0u8; 28] {
        return None;
    }
    word.get(0..4)?.try_into().ok()
}

/// Zero-copy canonical ABI fast path for EIP-2535 `DiamondCut(FacetCut[], address, bytes)`.
///
/// Validates all head/tail offsets, `_init` address padding, `_calldata` bounds (without copying
/// `_calldata`), each `FacetCut` header, and all `bytes4[]` selector words, then allocates one
/// exact-capacity `Vec<[u8; 4]>`. Returns `None` on any non-canonical layout so the caller falls
/// back to `proto_sol::DiamondCut::decode_raw_log`.
fn try_decode_diamond_cut_selectors_fast(topics: &[B256], data: &[u8]) -> Option<Vec<[u8; 4]>> {
    let [sig] = topics else {
        return None;
    };
    if *sig != proto_sol::DiamondCut::SIGNATURE_HASH || data.len() < 96 {
        return None;
    }
    let cuts_offset = read_abi_usize_word(data, 0)?;
    let _init = data.get(32..64).and_then(read_canonical_address_word)?;
    let _calldata = read_abi_bytes_slice(data, 0, 64)?;

    let cuts_len = read_abi_usize_word(data, cuts_offset)?;
    let cuts_base = cuts_offset.checked_add(32)?;
    let cuts_head_end = cuts_base.checked_add(cuts_len.checked_mul(32)?)?;
    if cuts_head_end > data.len() {
        return None;
    }
    if cuts_len == 0 {
        return Some(Vec::new());
    }

    if cuts_len == 1 {
        let elem_rel = read_abi_usize_word(data, cuts_base)?;
        let elem_pos = cuts_base.checked_add(elem_rel)?;
        let _facet = data
            .get(elem_pos..elem_pos.checked_add(32)?)
            .and_then(read_canonical_address_word)?;
        let act_word = data.get(elem_pos.checked_add(32)?..elem_pos.checked_add(64)?)?;
        if act_word.get(0..31)? != [0u8; 31] {
            return None;
        }
        let sels_rel = read_abi_usize_word(data, elem_pos.checked_add(64)?)?;
        let sels_pos = elem_pos.checked_add(sels_rel)?;
        let sels_len = read_abi_usize_word(data, sels_pos)?;
        let sels_start = sels_pos.checked_add(32)?;
        let sels_end = sels_start.checked_add(sels_len.checked_mul(32)?)?;
        let sels_bytes = data.get(sels_start..sels_end)?;
        let mut selectors = Vec::with_capacity(sels_len);
        for word in sels_bytes.as_chunks::<32>().0 {
            selectors.push(read_canonical_bytes4_word(word)?);
        }
        return Some(selectors);
    }

    let mut spans: SmallVec<[(usize, usize); 16]> = SmallVec::with_capacity(cuts_len);
    let mut total_selectors = 0usize;
    for i in 0..cuts_len {
        let off_pos = cuts_base.checked_add(i.checked_mul(32)?)?;
        let elem_rel = read_abi_usize_word(data, off_pos)?;
        let elem_pos = cuts_base.checked_add(elem_rel)?;
        let _facet = data
            .get(elem_pos..elem_pos.checked_add(32)?)
            .and_then(read_canonical_address_word)?;
        let act_word = data.get(elem_pos.checked_add(32)?..elem_pos.checked_add(64)?)?;
        if act_word.get(0..31)? != [0u8; 31] {
            return None;
        }
        let sels_rel = read_abi_usize_word(data, elem_pos.checked_add(64)?)?;
        let sels_pos = elem_pos.checked_add(sels_rel)?;
        let sels_len = read_abi_usize_word(data, sels_pos)?;
        let sels_start = sels_pos.checked_add(32)?;
        let sels_end = sels_start.checked_add(sels_len.checked_mul(32)?)?;
        if sels_end > data.len() {
            return None;
        }
        total_selectors = total_selectors.checked_add(sels_len)?;
        spans.push((sels_start, sels_end));
    }

    let mut selectors = Vec::with_capacity(total_selectors);
    for (start, end) in spans {
        let sels_bytes = data.get(start..end)?;
        for word in sels_bytes.as_chunks::<32>().0 {
            selectors.push(read_canonical_bytes4_word(word)?);
        }
    }
    Some(selectors)
}

fn decode_diamond_cut_selectors(topics: &[B256], data: &[u8]) -> Option<Vec<[u8; 4]>> {
    if let Some(selectors) = try_decode_diamond_cut_selectors_fast(topics, data) {
        return Some(selectors);
    }
    let ev = proto_sol::DiamondCut::decode_raw_log(topics.iter().copied(), data).ok()?;
    let total: usize = ev
        ._diamondCut
        .iter()
        .map(|cut| cut.functionSelectors.len())
        .sum();
    let mut selectors = Vec::with_capacity(total);
    for cut in &ev._diamondCut {
        for sel in &cut.functionSelectors {
            selectors.push(sel.0);
        }
    }
    Some(selectors)
}

fn decode_call_scheduled(topics: &[B256], data: &[u8]) -> Option<(B256, Address, [u8; 4], U256)> {
    if let [sig, id, _index] = topics
        && *sig == proto_sol::CallScheduled::SIGNATURE_HASH
        && data.len() >= 160
        && let Some(target) = data.get(0..32).and_then(read_canonical_address_word)
        && let Some(payload) = read_abi_bytes_slice(data, 0, 64)
        && let Some(delay) = read_u256_word(data, 128)
    {
        return Some((*id, target, extract_selector_4(payload), delay));
    }
    let ev = proto_sol::CallScheduled::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((
        ev.id,
        ev.target,
        extract_selector_4(ev.data.as_ref()),
        ev.delay,
    ))
}

fn decode_call_executed(topics: &[B256], data: &[u8]) -> Option<(B256, Address, [u8; 4])> {
    if let [sig, id, _index] = topics
        && *sig == proto_sol::CallExecuted::SIGNATURE_HASH
        && data.len() >= 96
        && let Some(target) = data.get(0..32).and_then(read_canonical_address_word)
        && let Some(payload) = read_abi_bytes_slice(data, 0, 64)
    {
        return Some((*id, target, extract_selector_4(payload)));
    }
    let ev = proto_sol::CallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((ev.id, ev.target, extract_selector_4(ev.data.as_ref())))
}

fn decode_cancelled(topics: &[B256], data: &[u8]) -> Option<B256> {
    if let [sig, id] = topics
        && *sig == proto_sol::Cancelled::SIGNATURE_HASH
        && data.is_empty()
    {
        return Some(*id);
    }
    let ev = proto_sol::Cancelled::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some(ev.id)
}

fn decode_min_delay_change(topics: &[B256], data: &[u8]) -> Option<U256> {
    if let [sig] = topics
        && *sig == proto_sol::MinDelayChange::SIGNATURE_HASH
        && data.len() == 64
        && let Some(new_duration) = read_u256_word(data, 32)
    {
        return Some(new_duration);
    }
    let ev = proto_sol::MinDelayChange::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some(ev.newDuration)
}

#[inline]
fn try_decode_compound_timelock_fast(
    expected_topic0: B256,
    topics: &[B256],
    data: &[u8],
) -> Option<(B256, Address, [u8; 4], U256)> {
    let [sig, tx_hash, target_topic] = topics else {
        return None;
    };
    if *sig != expected_topic0 || data.len() < 128 {
        return None;
    }
    let target = read_canonical_address_word(target_topic.as_slice())?;
    let sig_bytes = read_abi_bytes_slice(data, 0, 32)?;
    let _ = core::str::from_utf8(sig_bytes).ok()?;
    let payload = read_abi_bytes_slice(data, 0, 64)?;
    let eta = read_u256_word(data, 96)?;
    Some((*tx_hash, target, extract_selector_4(payload), eta))
}

fn decode_queue_transaction(
    topics: &[B256],
    data: &[u8],
) -> Option<(B256, Address, [u8; 4], U256)> {
    if let Some(decoded) =
        try_decode_compound_timelock_fast(proto_sol::QueueTransaction::SIGNATURE_HASH, topics, data)
    {
        return Some(decoded);
    }
    let ev = proto_sol::QueueTransaction::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((
        ev.txHash,
        ev.target,
        extract_selector_4(ev.data.as_ref()),
        ev.eta,
    ))
}

fn decode_execute_transaction(
    topics: &[B256],
    data: &[u8],
) -> Option<(B256, Address, [u8; 4], U256)> {
    if let Some(decoded) = try_decode_compound_timelock_fast(
        proto_sol::ExecuteTransaction::SIGNATURE_HASH,
        topics,
        data,
    ) {
        return Some(decoded);
    }
    let ev = proto_sol::ExecuteTransaction::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((
        ev.txHash,
        ev.target,
        extract_selector_4(ev.data.as_ref()),
        ev.eta,
    ))
}

fn decode_cancel_transaction(
    topics: &[B256],
    data: &[u8],
) -> Option<(B256, Address, [u8; 4], U256)> {
    if let Some(decoded) = try_decode_compound_timelock_fast(
        proto_sol::CancelTransaction::SIGNATURE_HASH,
        topics,
        data,
    ) {
        return Some(decoded);
    }
    let ev = proto_sol::CancelTransaction::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some((
        ev.txHash,
        ev.target,
        extract_selector_4(ev.data.as_ref()),
        ev.eta,
    ))
}

struct StackHashBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackHashBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn push(&mut self, src: &[u8]) {
        let end = self.len.saturating_add(src.len());
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(src);
            self.len = end;
        }
    }

    fn finalize_b256(&self) -> B256 {
        let slice = self.buf.get(0..self.len).unwrap_or(&[]);
        B256::new(*blake3::hash(slice).as_bytes())
    }
}

fn lending_key(market: Address, market_id: Option<B256>, asset: Address) -> B256 {
    let mut buf = StackHashBuf::<98>::new();
    buf.push(b"hpm.exex.proto.lending.v1");
    buf.push(market.as_slice());
    if let Some(id) = market_id {
        buf.push(&[1u8]);
        buf.push(id.as_slice());
    } else {
        buf.push(&[0u8]);
    }
    buf.push(asset.as_slice());
    buf.finalize_b256()
}

fn oracle_key(contract: Address, feed_id: Option<B256>) -> B256 {
    let mut buf = StackHashBuf::<77>::new();
    buf.push(b"hpm.exex.proto.oracle.v1");
    buf.push(contract.as_slice());
    if let Some(id) = feed_id {
        buf.push(&[1u8]);
        buf.push(id.as_slice());
    } else {
        buf.push(&[0u8]);
    }
    buf.finalize_b256()
}

fn timelock_key(timelock: Address, op_id: B256) -> B256 {
    let mut buf = StackHashBuf::<78>::new();
    buf.push(b"hpm.exex.proto.timelock.v1");
    buf.push(timelock.as_slice());
    buf.push(op_id.as_slice());
    buf.finalize_b256()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{ExtractionWatchSets, ThreeChannelExtractor};
    use alloy_primitives::LogData;
    use hpm_domain::BlockRef;
    use hpm_exex_core::CommittedReceiptLog;

    #[test]
    fn oracle_anomaly_and_timelock_scheduled_emit_critical_and_high_risk_signals_and_unwind() {
        let oracle = Address::repeat_byte(0xAA);
        let timelock = Address::repeat_byte(0xBB);
        let mut indexer = ProtocolStateIndexer::new(Chain::Base, ProtocolRiskThresholds::default());
        indexer.register_oracle(OracleFeedState {
            oracle_kind: ORACLE_KIND_CHAINLINK,
            contract: AddressBytes::from(oracle),
            feed_id: None,
            answer: I256Bytes::from(I256::try_from(300_000_000_000_i64).expect("i256")), // $3000 (8 dec)
            decimals: 8,
            confidence_bps: 0,
            updated_at_secs: 1_793_901_600,
            heartbeat_secs: 3_600,
            min_answer: I256Bytes::from(I256::try_from(10_000_000_000_i64).expect("i256")),
            max_answer: I256Bytes::from(I256::try_from(5_000_000_000_000_i64).expect("i256")),
        });
        let baseline = indexer.snapshot();

        // 10% drop to $2700 (> 500 bps alert threshold) + Timelock CallScheduled
        let ans_data: LogData = proto_sol::AnswerUpdated {
            current: I256::try_from(270_000_000_000_i64).expect("i256"),
            roundId: U256::from(100u64),
            updatedAt: U256::from(1_793_901_700u64),
        }
        .encode_log_data();
        let tl_data: LogData = proto_sol::CallScheduled {
            id: B256::repeat_byte(0x99),
            index: U256::ZERO,
            target: Address::repeat_byte(0xCC),
            value: U256::ZERO,
            data: alloy_primitives::Bytes::from_static(&[0x36, 0x59, 0xcf, 0xe6]),
            predecessor: B256::ZERO,
            delay: U256::from(86_400u64),
        }
        .encode_log_data();

        let frame = CanonicalBlockFrame {
            header: BlockRef {
                chain: Chain::Base,
                number: 10,
                hash: B256::repeat_byte(0x10),
                parent_hash: B256::repeat_byte(0x09),
                state_root: B256::repeat_byte(0x20),
                timestamp: 1_793_901_700,
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::ZERO,
            timestamp_ms: None,
            transactions: Vec::new(),
        };
        let diff = BundleDiffView {
            first_block: 10,
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 10,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x01),
                    log_index: 0,
                    address: oracle,
                    topics: ans_data.topics().iter().copied().collect(),
                    data: ans_data.data,
                },
                CommittedReceiptLog {
                    block_number: 10,
                    tx_index: 1,
                    tx_hash: B256::repeat_byte(0x02),
                    log_index: 1,
                    address: timelock,
                    topics: tl_data.topics().iter().copied().collect(),
                    data: tl_data.data,
                },
            ],
            ..BundleDiffView::default()
        };

        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.watched_oracles.insert(oracle);
        watch.watched_protocols_and_proxies.insert(timelock);
        let extracted = ThreeChannelExtractor::new(Chain::Base)
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");

        let out = indexer.process_block(&frame, &diff, &extracted);
        assert_eq!(out.risk_signals.len(), 2);
        assert!(out.risk_signals.iter().any(|s| matches!(
            s.kind,
            ProtocolRiskKind::OracleAnomaly {
                deviation_bps: 1_000,
                ..
            }
        )));
        assert!(out.risk_signals.iter().any(|s| matches!(
            s.kind,
            ProtocolRiskKind::GovernanceTimelockEvent {
                stage: TimelockStage::Queued,
                selector: [0x36, 0x59, 0xcf, 0xe6],
                ..
            }
        )));

        // Reorg unwind restores exact bit-for-bit baseline snapshot!
        indexer.apply_undo(&out.undo);
        assert_eq!(indexer.snapshot(), baseline);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive bit-exact parity test for MorphoWatchIndex across untouched, active, multi-singleton, duplicate-write, revert, and restore paths"
    )]
    fn morpho_watch_index_parity_across_untouched_active_multi_addr_revert_and_restore() {
        use hpm_exex_core::StorageSlotDiff;

        // Verify `const fn new()` remains const-constructible.
        const CONST_INDEXER: ProtocolStateIndexer = ProtocolStateIndexer::new(
            Chain::Base,
            ProtocolRiskThresholds {
                oracle_jump_alert_bps: 500,
                vault_share_drop_bps: 100,
                default_oracle_heartbeat_secs: 3_600,
            },
        );
        assert_eq!(CONST_INDEXER.state_epoch(), 0);
        assert_eq!(CONST_INDEXER.watched_morpho_singletons().count(), 0);

        let mut indexer = ProtocolStateIndexer::new(Chain::Base, ProtocolRiskThresholds::default());
        let morpho_a = Address::repeat_byte(0xA1);
        let morpho_b = Address::repeat_byte(0xA2);
        let morpho_c = Address::repeat_byte(0xA3);
        let morpho_d = Address::repeat_byte(0xA4);
        let morpho_e = Address::repeat_byte(0xA5);
        let morpho_f = Address::repeat_byte(0xA6);

        let id_0 = B256::repeat_byte(0x10);
        let id_1 = B256::repeat_byte(0x11);
        let id_2 = B256::repeat_byte(0x12);
        let id_3 = B256::repeat_byte(0x13);
        let id_4 = B256::repeat_byte(0x14);
        let id_5 = B256::repeat_byte(0x15);
        let id_6 = B256::repeat_byte(0x16);

        // Register across 6 singletons + verify duplicate registration is idempotent.
        indexer.register_morpho_market(morpho_a, id_0);
        let epoch_after_first = indexer.state_epoch();
        indexer.register_morpho_market(morpho_a, id_0);
        assert_eq!(
            indexer.state_epoch(),
            epoch_after_first,
            "duplicate Morpho registration must not bump state_epoch"
        );
        indexer.register_morpho_market(morpho_a, id_1);
        indexer.register_morpho_market(morpho_b, id_2);
        indexer.register_morpho_market(morpho_c, id_3);
        indexer.register_morpho_market(morpho_d, id_4);
        indexer.register_morpho_market(morpho_e, id_5);
        indexer.register_morpho_market(morpho_f, id_6);

        let singletons: Vec<Address> = indexer.watched_morpho_singletons().collect();
        assert_eq!(
            singletons,
            vec![morpho_a, morpho_b, morpho_c, morpho_d, morpho_e, morpho_f]
        );

        let frame = CanonicalBlockFrame {
            header: BlockRef {
                chain: Chain::Base,
                number: 42,
                hash: B256::repeat_byte(0x42),
                parent_hash: B256::repeat_byte(0x41),
                state_root: B256::repeat_byte(0x43),
                timestamp: 1_793_902_000,
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::ZERO,
            timestamp_ms: None,
            transactions: Vec::new(),
        };

        // 1. Untouched block with unrelated + noop Morpho diffs produces zero lending updates.
        let baseline = indexer.snapshot();
        let [s0_a0, _, _] = morpho_blue_market_slots(id_0);
        let untouched_diff = BundleDiffView {
            first_block: 42,
            storage_diffs: vec![
                StorageSlotDiff {
                    address: Address::repeat_byte(0xEE),
                    slot: U256::from(1u64),
                    prev_value: U256::ZERO,
                    next_value: U256::from(99u64),
                },
                StorageSlotDiff {
                    address: morpho_a,
                    slot: s0_a0,
                    prev_value: U256::from(77u64),
                    next_value: U256::from(77u64), // noop must be ignored
                },
            ],
            ..BundleDiffView::default()
        };
        let untouched_out =
            indexer.process_block(&frame, &untouched_diff, &BlockExtractionResult::default());
        assert_eq!(untouched_out.undo.lending_diffs.len(), 0);
        indexer.apply_undo(&untouched_out.undo);
        assert_eq!(indexer.snapshot(), baseline);

        // 2. Active block mixing storage_by_address (out-of-order + duplicate slot last-write-wins)
        //    AND > 4 missing singletons falling back to diff.storage_diffs.
        let [a0_s0, a0_s1, a0_s2] = morpho_blue_market_slots(id_0);
        let [a1_s0, _, _] = morpho_blue_market_slots(id_1);
        let [f6_s0, f6_s1, _] = morpho_blue_market_slots(id_6);

        let mut extracted = BlockExtractionResult::default();
        extracted.ch2.storage_by_address.insert(
            morpho_a,
            vec![
                // Market idx 1 written BEFORE market idx 0 to verify deterministic ascending sort.
                StorageSlotDiff {
                    address: morpho_a,
                    slot: a1_s0,
                    prev_value: U256::ZERO,
                    next_value: U256::from(2_222u128),
                },
                // Market idx 0 slot 0 written twice -> last write (5_555) must win!
                StorageSlotDiff {
                    address: morpho_a,
                    slot: a0_s0,
                    prev_value: U256::ZERO,
                    next_value: U256::from(1_111u128),
                },
                StorageSlotDiff {
                    address: morpho_a,
                    slot: a0_s0,
                    prev_value: U256::from(1_111u128),
                    next_value: U256::from(5_555u128),
                },
                StorageSlotDiff {
                    address: morpho_a,
                    slot: a0_s1,
                    prev_value: U256::ZERO,
                    next_value: U256::from(3_333u128),
                },
                StorageSlotDiff {
                    address: morpho_a,
                    slot: a0_s2,
                    prev_value: U256::ZERO,
                    next_value: U256::from(1_793_901_999u128),
                },
            ],
        );
        // morpho_b..morpho_f are NOT in storage_by_address (5 missing > 4 -> exercises missing_set).
        let active_diff = BundleDiffView {
            first_block: 42,
            storage_diffs: vec![
                StorageSlotDiff {
                    address: morpho_f,
                    slot: f6_s0,
                    prev_value: U256::ZERO,
                    next_value: U256::from(8_888u128),
                },
                StorageSlotDiff {
                    address: morpho_f,
                    slot: f6_s1,
                    prev_value: U256::from(9u64),
                    next_value: U256::from(9u64), // noop skipped
                },
            ],
            ..BundleDiffView::default()
        };

        let active_out = indexer.process_block(&frame, &active_diff, &extracted);
        let expected_keys = vec![
            B256Bytes::from(lending_key(morpho_a, Some(id_0), Address::ZERO)),
            B256Bytes::from(lending_key(morpho_a, Some(id_1), Address::ZERO)),
            B256Bytes::from(lending_key(morpho_f, Some(id_6), Address::ZERO)),
        ];
        let actual_keys: Vec<B256Bytes> = active_out
            .undo
            .lending_diffs
            .iter()
            .map(|&(k, _)| k)
            .collect();
        assert_eq!(
            actual_keys, expected_keys,
            "undo lending_diffs ordering must match registration order bit-for-bit"
        );

        let m0 = indexer
            .lending_markets
            .get(&lending_key(morpho_a, Some(id_0), Address::ZERO))
            .copied()
            .expect("market 0 updated");
        assert_eq!(m0.total_supply_assets.to_u256(), U256::from(5_555u128));
        assert_eq!(m0.total_borrow_assets.to_u256(), U256::from(3_333u128));
        assert_eq!(m0.last_update_ts, 1_793_901_999);

        let m6 = indexer
            .lending_markets
            .get(&lending_key(morpho_f, Some(id_6), Address::ZERO))
            .copied()
            .expect("market 6 updated via missing_set");
        assert_eq!(m6.total_supply_assets.to_u256(), U256::from(8_888u128));
        assert_eq!(m6.total_borrow_assets.to_u256(), U256::ZERO);

        // 3. Reorg unwind restores exact baseline.
        indexer.apply_undo(&active_out.undo);
        assert_eq!(indexer.snapshot(), baseline);

        // 4. Restore with duplicate markets + empty restore + single-singleton restore parity.
        let mut full_snap = indexer.full_state_snapshot();
        full_snap
            .morpho_watched_markets
            .push((AddressBytes::from(morpho_a), B256Bytes::from(id_0)));
        let mut restored =
            ProtocolStateIndexer::new(Chain::Base, ProtocolRiskThresholds::default());
        restored.restore_from_full_state(&full_snap);
        assert_eq!(
            restored.full_state_snapshot().morpho_watched_markets,
            indexer.full_state_snapshot().morpho_watched_markets
        );
        let restored_out = restored.process_block(&frame, &active_diff, &extracted);
        assert_eq!(restored_out.undo, active_out.undo);

        // Restore to empty list clears lazy watch index cleanly.
        restored.restore_from_full_state(&ProtocolIndexerStateSnapshot::default());
        assert_eq!(restored.watched_morpho_singletons().count(), 0);
        let empty_out = restored.process_block(&frame, &active_diff, &extracted);
        assert_eq!(empty_out.undo.lending_diffs.len(), 0);

        // Single-singleton restore fast path preserves dedup + active block parity.
        let single_snap = ProtocolIndexerStateSnapshot {
            chain_id: Chain::Base.chain_id().0,
            morpho_watched_markets: vec![
                (AddressBytes::from(morpho_a), B256Bytes::from(id_0)),
                (AddressBytes::from(morpho_a), B256Bytes::from(id_0)),
                (AddressBytes::from(morpho_a), B256Bytes::from(id_1)),
            ],
            ..ProtocolIndexerStateSnapshot::default()
        };
        restored.restore_from_full_state(&single_snap);
        assert_eq!(restored.morpho_watched_markets.len(), 2);
        let single_out = restored.process_block(&frame, &BundleDiffView::default(), &extracted);
        assert_eq!(single_out.undo.lending_diffs.len(), 2);
        assert_eq!(
            restored
                .lending_markets
                .get(&lending_key(morpho_a, Some(id_0), Address::ZERO))
                .map(|m| m.total_supply_assets.to_u256()),
            Some(U256::from(5_555u128))
        );
    }

    struct BruteForceMorphoRef {
        watched: Vec<(Address, B256, [U256; 3])>,
        lending_markets: BTreeMap<B256, LendingMarketState>,
    }

    impl BruteForceMorphoRef {
        fn new() -> Self {
            Self {
                watched: Vec::new(),
                lending_markets: BTreeMap::new(),
            }
        }

        fn register(&mut self, addr: Address, id: B256) {
            if !self.watched.iter().any(|&(a, m, _)| a == addr && m == id) {
                self.watched.push((addr, id, morpho_blue_market_slots(id)));
            }
        }

        fn watched_singleton_set(&self) -> std::collections::BTreeSet<Address> {
            self.watched.iter().map(|&(a, _, _)| a).collect()
        }

        fn process_block_morpho(
            &mut self,
            timestamp: u64,
            diff: &BundleDiffView,
            extracted: &BlockExtractionResult,
        ) -> Vec<(B256Bytes, Option<LendingMarketState>)> {
            let mut undo_diffs = Vec::new();
            for &(morpho_addr, market_id, [s0, s1, s2]) in &self.watched {
                let mut w0 = None;
                let mut w1 = None;
                let mut w2 = None;
                if let Some(diffs) = extracted.ch2.storage_by_address.get(&morpho_addr) {
                    for d in diffs {
                        if d.slot == s0 {
                            w0 = Some(d.next_value);
                        } else if d.slot == s1 {
                            w1 = Some(d.next_value);
                        } else if d.slot == s2 {
                            w2 = Some(d.next_value);
                        }
                    }
                } else {
                    for d in &diff.storage_diffs {
                        if d.address != morpho_addr || d.prev_value == d.next_value {
                            continue;
                        }
                        if d.slot == s0 {
                            w0 = Some(d.next_value);
                        } else if d.slot == s1 {
                            w1 = Some(d.next_value);
                        } else if d.slot == s2 {
                            w2 = Some(d.next_value);
                        }
                    }
                }
                if w0.is_some() || w1.is_some() || w2.is_some() {
                    let key = lending_key(morpho_addr, Some(market_id), Address::ZERO);
                    let prev = self.lending_markets.get(&key).copied();
                    let decoded = decode_morpho_blue_market(
                        w0.unwrap_or(U256::ZERO),
                        w1.unwrap_or(U256::ZERO),
                        w2.unwrap_or(U256::ZERO),
                    );
                    let mut next = prev.unwrap_or_else(|| LendingMarketState {
                        protocol_id: ProtocolId::MorphoBlue.as_u8(),
                        market_address: AddressBytes::from(morpho_addr),
                        market_id: Some(B256Bytes::from(market_id)),
                        asset: AddressBytes::default(),
                        total_supply_assets: U256Bytes::default(),
                        total_borrow_assets: U256Bytes::default(),
                        liquidity_index_ray: U256Bytes::default(),
                        borrow_index_ray: U256Bytes::default(),
                        supply_rate_ray: U256Bytes::default(),
                        borrow_rate_ray: U256Bytes::default(),
                        supply_cap: U256Bytes::default(),
                        borrow_cap: U256Bytes::default(),
                        ltv_bps: 0,
                        liquidation_threshold_bps: 0,
                        status_flags: LENDING_FLAG_ACTIVE | LENDING_FLAG_BORROWING_ENABLED,
                        last_update_ts: timestamp,
                    });
                    if w0.is_some() {
                        next.total_supply_assets =
                            U256Bytes::from(U256::from(decoded.total_supply_assets));
                    }
                    if w1.is_some() {
                        next.total_borrow_assets =
                            U256Bytes::from(U256::from(decoded.total_borrow_assets));
                    }
                    if w2.is_some() {
                        next.last_update_ts =
                            u64::try_from(decoded.last_update).unwrap_or(timestamp);
                    }
                    self.lending_markets.insert(key, next);
                    undo_diffs.push((B256Bytes::from(key), prev));
                }
            }
            undo_diffs
        }

        fn apply_undo(&mut self, diffs: &[(B256Bytes, Option<LendingMarketState>)]) {
            for (k, prev) in diffs.iter().rev() {
                match prev {
                    Some(old) => {
                        self.lending_markets.insert(k.to_b256(), *old);
                    }
                    None => {
                        self.lending_markets.remove(&k.to_b256());
                    }
                }
            }
        }
    }

    fn build_random_morpho_block(
        step: u64,
        seed: &mut u64,
        singletons: &[Address],
        market_ids: &[B256],
    ) -> (CanonicalBlockFrame, BundleDiffView, BlockExtractionResult) {
        use hpm_exex_core::StorageSlotDiff;

        let mut next_rand = || {
            *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let frame = CanonicalBlockFrame {
            header: BlockRef {
                chain: Chain::Base,
                number: step,
                hash: B256::repeat_byte(u8::try_from(step % 251).unwrap_or(1)),
                parent_hash: B256::repeat_byte(
                    u8::try_from(step.saturating_add(250) % 251).unwrap_or(0),
                ),
                state_root: B256::repeat_byte(0x43),
                timestamp: 1_793_902_000u64.saturating_add(step.saturating_mul(2)),
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::ZERO,
            timestamp_ms: None,
            transactions: Vec::new(),
        };
        let mut extracted = BlockExtractionResult::default();
        let mut diff = BundleDiffView {
            first_block: step,
            ..BundleDiffView::default()
        };
        let writes = usize::try_from((next_rand() % 10).saturating_add(1)).unwrap_or(1);
        for w in 0..writes {
            let s_idx = usize::try_from(next_rand() % 8).unwrap_or(0);
            let m_idx = usize::try_from(next_rand() % 16).unwrap_or(0);
            let slot_kind = usize::try_from(next_rand() % 4).unwrap_or(0);
            let (Some(&addr), Some(&mid)) = (singletons.get(s_idx), market_ids.get(m_idx)) else {
                continue;
            };
            let slots = morpho_blue_market_slots(mid);
            let slot = slots
                .get(slot_kind)
                .copied()
                .unwrap_or_else(|| U256::from(step.saturating_mul(100)));
            let next_val = U256::from(
                step.saturating_mul(1_000)
                    .saturating_add(u64::try_from(w).unwrap_or(0).saturating_mul(7))
                    .saturating_add(1),
            );
            let prev_val = if slot_kind == 3 || next_rand().is_multiple_of(8) {
                next_val
            } else {
                U256::ZERO
            };
            let entry = StorageSlotDiff {
                address: addr,
                slot,
                prev_value: prev_val,
                next_value: next_val,
            };
            if (s_idx & 1) == 0 && prev_val != next_val {
                extracted
                    .ch2
                    .storage_by_address
                    .entry(addr)
                    .or_default()
                    .push(entry);
            } else {
                diff.storage_diffs.push(entry);
            }
        }
        (frame, diff, extracted)
    }

    #[test]
    fn morpho_watch_index_differential_set_equality_across_reorgs_duplicates_and_restores() {
        use std::collections::BTreeSet;

        type UndoPair = (
            ProtocolBlockUndo,
            Vec<(B256Bytes, Option<LendingMarketState>)>,
        );

        let mut indexer = ProtocolStateIndexer::new(Chain::Base, ProtocolRiskThresholds::default());
        let mut reference = BruteForceMorphoRef::new();
        let singletons: Vec<Address> = (1u8..=8)
            .map(|i| Address::repeat_byte(0x40u8.saturating_add(i)))
            .collect();
        let market_ids: Vec<B256> = (1u8..=16)
            .map(|i| B256::repeat_byte(0x70u8.saturating_add(i)))
            .collect();
        let mut seed: u64 = 0x8800_C0DE_1234_5678;
        let mut undo_stack: Vec<UndoPair> = Vec::new();

        for step in 1u64..=60 {
            if step <= 24 {
                seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let s_idx = usize::try_from(seed % 8).unwrap_or(0);
                let m_idx = usize::try_from((seed >> 8) % 16).unwrap_or(0);
                if let (Some(&addr), Some(&mid)) = (singletons.get(s_idx), market_ids.get(m_idx)) {
                    indexer.register_morpho_market(addr, mid);
                    reference.register(addr, mid);
                    if step.is_multiple_of(3) {
                        indexer.register_morpho_market(addr, mid);
                        reference.register(addr, mid);
                    }
                }
            }

            let actual_singletons: BTreeSet<Address> =
                indexer.watched_morpho_singletons().collect();
            assert_eq!(
                actual_singletons,
                reference.watched_singleton_set(),
                "step {step}: watched Morpho singleton set diverged"
            );

            let (frame, diff, extracted) =
                build_random_morpho_block(step, &mut seed, &singletons, &market_ids);
            let out = indexer.process_block(&frame, &diff, &extracted);
            let ref_undo =
                reference.process_block_morpho(frame.header.timestamp, &diff, &extracted);
            assert_eq!(
                out.undo.lending_diffs, ref_undo,
                "step {step}: undo diverged"
            );
            assert_eq!(
                indexer.lending_markets, reference.lending_markets,
                "step {step}: markets diverged"
            );
            undo_stack.push((out.undo, ref_undo));

            if step.is_multiple_of(11) {
                for _ in 0..2 {
                    if let Some((u_opt, u_ref)) = undo_stack.pop() {
                        indexer.apply_undo(&u_opt);
                        reference.apply_undo(&u_ref);
                        assert_eq!(indexer.lending_markets, reference.lending_markets);
                    }
                }
            }
            if step.is_multiple_of(15) {
                let mut snap = indexer.full_state_snapshot();
                if let Some(&first) = snap.morpho_watched_markets.first() {
                    snap.morpho_watched_markets.push(first);
                }
                let mut restored =
                    ProtocolStateIndexer::new(Chain::Base, ProtocolRiskThresholds::default());
                restored.restore_from_full_state(&snap);
                let restored_singletons: BTreeSet<Address> =
                    restored.watched_morpho_singletons().collect();
                assert_eq!(restored_singletons, reference.watched_singleton_set());
                assert_eq!(restored.lending_markets, reference.lending_markets);
                indexer = restored;
            }
        }
    }

    #[test]
    fn pow10_u256_and_u128_math_fast_paths_match_u256_reference_bit_for_bit() {
        for shift in 0u8..=255 {
            assert_eq!(
                pow10_u256(shift),
                U256::from(10u64).saturating_pow(U256::from(shift)),
                "pow10_u256 mismatch at shift={shift}"
            );
        }
        let values = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(10_000u64),
            U256::from(250_000_000_000_u64),
            U256::from(251_234_567_890_u64),
            U256::from(MAX_FAST_WAD_ASSETS),
            U256::from(MAX_FAST_WAD_ASSETS).saturating_add(U256::from(1u64)),
            U256::from(u128::MAX),
            U256::from(u128::MAX).saturating_add(U256::from(1u64)),
            U256::MAX / U256::from(100_000u64),
            U256::MAX,
        ];
        for a in values {
            for b in values {
                let ref_wad = if b.is_zero() {
                    U256::from(WAD_SCALE)
                } else {
                    a.saturating_mul(U256::from(WAD_SCALE))
                        .checked_div(b)
                        .unwrap_or(U256::ZERO)
                };
                assert_eq!(compute_share_price_wad(a, b), ref_wad);

                let ref_dev = if a.is_zero() {
                    0
                } else {
                    let diff = if b >= a {
                        b.saturating_sub(a)
                    } else {
                        a.saturating_sub(b)
                    };
                    let bps = diff
                        .saturating_mul(U256::from(BPS_DENOMINATOR))
                        .checked_div(a)
                        .unwrap_or(U256::ZERO);
                    u32::try_from(bps).unwrap_or(u32::MAX)
                };
                assert_eq!(compute_deviation_bps_u256(a, b), ref_dev);
            }
        }
    }

    #[test]
    fn stack_blake3_keys_match_hasher_reference() {
        let addr_a = Address::repeat_byte(0x11);
        let addr_b = Address::repeat_byte(0x22);
        let id = B256::repeat_byte(0xAB);

        let ref_lending = |m: Address, mid: Option<B256>, a: Address| {
            let mut h = blake3::Hasher::new();
            h.update(b"hpm.exex.proto.lending.v1");
            h.update(m.as_slice());
            if let Some(x) = mid {
                h.update(&[1u8]);
                h.update(x.as_slice());
            } else {
                h.update(&[0u8]);
            }
            h.update(a.as_slice());
            B256::new(*h.finalize().as_bytes())
        };
        assert_eq!(
            lending_key(addr_a, None, addr_b),
            ref_lending(addr_a, None, addr_b)
        );
        assert_eq!(
            lending_key(addr_a, Some(id), addr_b),
            ref_lending(addr_a, Some(id), addr_b)
        );

        let ref_oracle = |c: Address, fid: Option<B256>| {
            let mut h = blake3::Hasher::new();
            h.update(b"hpm.exex.proto.oracle.v1");
            h.update(c.as_slice());
            if let Some(x) = fid {
                h.update(&[1u8]);
                h.update(x.as_slice());
            } else {
                h.update(&[0u8]);
            }
            B256::new(*h.finalize().as_bytes())
        };
        assert_eq!(oracle_key(addr_a, None), ref_oracle(addr_a, None));
        assert_eq!(oracle_key(addr_a, Some(id)), ref_oracle(addr_a, Some(id)));

        let mut h = blake3::Hasher::new();
        h.update(b"hpm.exex.proto.timelock.v1");
        h.update(addr_a.as_slice());
        h.update(id.as_slice());
        assert_eq!(
            timelock_key(addr_a, id),
            B256::new(*h.finalize().as_bytes())
        );
    }

    #[test]
    fn word_decoders_match_sol_event_reference() {
        let addr_a = Address::repeat_byte(0x11);
        let addr_b = Address::repeat_byte(0x22);
        let id = B256::repeat_byte(0xAB);

        let rdu = proto_sol::ReserveDataUpdated {
            reserve: addr_b,
            liquidityRate: U256::from(101u64),
            stableBorrowRate: U256::from(202u64),
            variableBorrowRate: U256::from(303u64),
            liquidityIndex: U256::from(404u64),
            variableBorrowIndex: U256::from(505u64),
        };
        let rdu_log: LogData = rdu.encode_log_data();
        assert_eq!(
            decode_reserve_data_updated(rdu_log.topics(), rdu_log.data.as_ref()),
            Some((
                addr_b,
                U256::from(101u64),
                U256::from(303u64),
                U256::from(404u64),
                U256::from(505u64),
            ))
        );
        assert_eq!(
            decode_reserve_data_updated(rdu_log.topics(), &[0u8; 4]),
            None
        );

        for price in [i64::MIN, -1_234_567_890, 0, 1, 250_000_000_000, i64::MAX] {
            let pfu = proto_sol::PriceFeedUpdate {
                id,
                publishTime: 1_700_000_000,
                price,
                conf: 42,
            };
            let pfu_log: LogData = pfu.encode_log_data();
            assert_eq!(
                decode_price_feed_update(pfu_log.topics(), pfu_log.data.as_ref()),
                Some((id, 1_700_000_000, price, 42))
            );
        }

        let ans = proto_sol::AnswerUpdated {
            current: I256::try_from(-9_876_543_210i64).unwrap_or(I256::ZERO),
            roundId: U256::from(77u64),
            updatedAt: U256::from(1_700_000_123u64),
        };
        let ans_log: LogData = ans.encode_log_data();
        assert_eq!(
            decode_answer_updated(ans_log.topics(), ans_log.data.as_ref()),
            Some((ans.current, ans.updatedAt))
        );

        let poked = proto_sol::OpPoked {
            caller: addr_a,
            val: U256::from(1_234_567_890_000_000_000u128),
            age: U256::from(1_700_000_456u64),
        };
        let poked_log: LogData = poked.encode_log_data();
        assert_eq!(
            decode_op_poked(poked_log.topics(), poked_log.data.as_ref()),
            Some((poked.val, poked.age))
        );

        let created = proto_sol::GaugeCreated {
            poolFactory: addr_a,
            votingRewardsFactory: addr_a,
            gaugeFactory: addr_a,
            pool: addr_a,
            bribeVotingReward: addr_b,
            feeVotingReward: addr_b,
            gauge: addr_b,
            creator: addr_a,
        };
        let created_log: LogData = created.encode_log_data();
        assert_eq!(
            decode_gauge_created(created_log.topics(), created_log.data.as_ref()),
            Some((addr_a, addr_b))
        );

        let killed = proto_sol::GaugeKilled { gauge: addr_b };
        let killed_log: LogData = killed.encode_log_data();
        assert_eq!(
            decode_gauge_killed(killed_log.topics(), killed_log.data.as_ref()),
            Some(addr_b)
        );
    }

    fn sample_protocol_snapshot() -> ProtocolStateSnapshot {
        let lending = LendingMarketState {
            protocol_id: 1,
            market_address: AddressBytes([0x11; 20]),
            market_id: Some(B256Bytes([0x22; 32])),
            asset: AddressBytes([0x33; 20]),
            total_supply_assets: U256Bytes([0x44; 32]),
            total_borrow_assets: U256Bytes([0x55; 32]),
            liquidity_index_ray: U256Bytes([0x66; 32]),
            borrow_index_ray: U256Bytes([0x77; 32]),
            supply_rate_ray: U256Bytes([0x88; 32]),
            borrow_rate_ray: U256Bytes([0x99; 32]),
            supply_cap: U256Bytes([0xAA; 32]),
            borrow_cap: U256Bytes([0xBB; 32]),
            ltv_bps: 8000,
            liquidation_threshold_bps: 8500,
            status_flags: LENDING_FLAG_ACTIVE,
            last_update_ts: 1_750_000_000,
        };
        let vault = VaultProtocolState {
            protocol_id: 2,
            vault: AddressBytes([0x12; 20]),
            underlying_asset: AddressBytes([0x13; 20]),
            total_assets: U256Bytes([0x14; 32]),
            total_supply: U256Bytes([0x15; 32]),
            share_price_wad: U256Bytes([0x16; 32]),
            max_deposit: U256Bytes([0x17; 32]),
            max_redeem: U256Bytes([0x18; 32]),
            queued_exit_delay_secs: 86_400,
            pause_flags: 0,
        };
        let gauge = StakingGaugeState {
            protocol_id: 3,
            gauge_or_escrow: AddressBytes([0x21; 20]),
            pool_or_token: AddressBytes([0x22; 20]),
            total_staked_or_locked: U256Bytes([0x23; 32]),
            reward_rate_per_sec: U256Bytes([0x24; 32]),
            emission_cap: U256Bytes([0x25; 32]),
            cooldown_secs: 3600,
            status_flags: GAUGE_FLAG_ALIVE,
        };
        let oracle = OracleFeedState {
            oracle_kind: ORACLE_KIND_PYTH,
            contract: AddressBytes([0x31; 20]),
            feed_id: Some(B256Bytes([0x32; 32])),
            answer: I256Bytes([0x33; 32]),
            decimals: 8,
            confidence_bps: 12,
            updated_at_secs: 1_750_000_000,
            heartbeat_secs: 3600,
            min_answer: I256Bytes([0; 32]),
            max_answer: I256Bytes([0x7f; 32]),
        };
        let timelock = TimelockOperationState {
            timelock: AddressBytes([0x41; 20]),
            op_id: B256Bytes([0x42; 32]),
            stage: TimelockStage::Queued,
            eta_unix_secs: 1_750_086_400,
            target: AddressBytes([0x43; 20]),
            selector: [0xde, 0xad, 0xbe, 0xef],
            observed_block: 20_000_000,
        };
        ProtocolStateSnapshot {
            chain_id: 8453,
            block_number: 25_000_000,
            block_hash: B256Bytes([0xAB; 32]),
            lending_markets: vec![lending],
            vaults: vec![vault],
            staking_gauges: vec![gauge],
            oracles: vec![oracle],
            timelock_ops: vec![timelock],
        }
    }

    #[test]
    fn protocol_pod_rkyv_roundtrip_and_access_archived_parity() {
        let snap = sample_protocol_snapshot();
        let bytes = snap.to_rkyv_bytes().expect("serialize protocol snapshot");
        let arch = ProtocolStateSnapshot::access_archived(bytes.as_slice()).expect("access ok");
        assert_eq!(arch.block_hash.0, [0xAB; 32], "block_hash matches");
        assert_eq!(
            arch.timelock_ops.first().map(|t| t.selector.to_bytes()),
            Some([0xde, 0xad, 0xbe, 0xef]),
            "selector matches"
        );
        assert_eq!(
            ProtocolStateSnapshot::from_rkyv_bytes(bytes.as_slice()).expect("deserialize ok"),
            snap,
            "ProtocolStateSnapshot roundtrip exact"
        );
        let full = ProtocolIndexerStateSnapshot {
            chain_id: 8453,
            block_number: 25_000_000,
            block_hash: B256Bytes([0xCD; 32]),
            lending_markets: snap.lending_markets,
            vaults: snap.vaults,
            staking_gauges: snap.staking_gauges,
            oracles: snap.oracles,
            timelock_ops: snap.timelock_ops,
            morpho_watched_markets: vec![(AddressBytes([0x51; 20]), B256Bytes([0x52; 32]))],
        };
        let full_bytes = rkyv::to_bytes::<RkyvError>(&full).expect("serialize full");
        let full_arch = ProtocolIndexerStateSnapshot::access_archived(full_bytes.as_slice())
            .expect("access full");
        let full_dec: ProtocolIndexerStateSnapshot =
            rkyv::deserialize::<ProtocolIndexerStateSnapshot, RkyvError>(full_arch)
                .expect("deserialize full");
        assert_eq!(
            full_dec, full,
            "ProtocolIndexerStateSnapshot roundtrip exact"
        );
    }

    #[test]
    fn diamond_cut_fast_decoder_matches_sol_event_reference() {
        use alloy_primitives::{Bytes, FixedBytes};

        let target = Address::repeat_byte(0x33);
        for facet_counts in [vec![], vec![4usize], vec![3usize, 0, 5, 2]] {
            let cuts: Vec<proto_sol::FacetCut> = facet_counts
                .iter()
                .enumerate()
                .map(|(fi, &cnt)| proto_sol::FacetCut {
                    facetAddress: Address::repeat_byte(
                        u8::try_from(fi.saturating_add(1)).unwrap_or(1),
                    ),
                    action: u8::try_from(fi % 3).unwrap_or(0),
                    functionSelectors: (0..cnt)
                        .map(|si| {
                            FixedBytes::from([
                                u8::try_from(fi).unwrap_or(0),
                                u8::try_from(si).unwrap_or(0),
                                0xaa,
                                0xbb,
                            ])
                        })
                        .collect(),
                })
                .collect();
            let ev = proto_sol::DiamondCut {
                _diamondCut: cuts,
                _init: target,
                _calldata: Bytes::from(vec![0x42u8; 512]),
            };
            let log = ev.encode_log_data();
            let ref_ev = proto_sol::DiamondCut::decode_raw_log(
                log.topics().iter().copied(),
                log.data.as_ref(),
            )
            .expect("ref diamond");
            let ref_sels: Vec<[u8; 4]> = ref_ev
                ._diamondCut
                .iter()
                .flat_map(|c| c.functionSelectors.iter().map(|s| s.0))
                .collect();
            let fast = try_decode_diamond_cut_selectors_fast(log.topics(), log.data.as_ref())
                .expect("fast diamond path");
            assert_eq!(fast, ref_sels);
            assert_eq!(
                decode_diamond_cut_selectors(log.topics(), log.data.as_ref()),
                Some(ref_sels)
            );
        }
        assert_eq!(decode_diamond_cut_selectors(&[], &[]), None);
    }

    #[test]
    fn oz_timelock_fast_decoders_match_sol_event_reference() {
        use alloy_primitives::Bytes;

        let target = Address::repeat_byte(0x33);
        let id = B256::repeat_byte(0x55);
        let payload = Bytes::from(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x99]);

        let sched_log = proto_sol::CallScheduled {
            id,
            index: U256::from(7u64),
            target,
            value: U256::from(1000u64),
            data: payload,
            predecessor: B256::ZERO,
            delay: U256::from(86_400u64),
        }
        .encode_log_data();
        assert_eq!(
            decode_call_scheduled(sched_log.topics(), sched_log.data.as_ref()),
            Some((id, target, [0xde, 0xad, 0xbe, 0xef], U256::from(86_400u64)))
        );
        assert_eq!(decode_call_scheduled(sched_log.topics(), &[0u8; 8]), None);

        let exec_log = proto_sol::CallExecuted {
            id,
            index: U256::from(7u64),
            target,
            value: U256::ZERO,
            data: Bytes::from(vec![0x12, 0x34]),
        }
        .encode_log_data();
        assert_eq!(
            decode_call_executed(exec_log.topics(), exec_log.data.as_ref()),
            Some((id, target, [0u8; 4]))
        );

        let cancelled_log = proto_sol::Cancelled { id }.encode_log_data();
        assert_eq!(
            decode_cancelled(cancelled_log.topics(), cancelled_log.data.as_ref()),
            Some(id)
        );

        let delay_log = proto_sol::MinDelayChange {
            oldDuration: U256::from(3600u64),
            newDuration: U256::from(7200u64),
        }
        .encode_log_data();
        assert_eq!(
            decode_min_delay_change(delay_log.topics(), delay_log.data.as_ref()),
            Some(U256::from(7200u64))
        );
    }

    #[test]
    fn compound_timelock_fast_decoders_match_sol_event_reference() {
        use alloy_primitives::Bytes;

        let target = Address::repeat_byte(0x33);
        let id = B256::repeat_byte(0x55);
        let payload = Bytes::from(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x99]);

        let queue_log = proto_sol::QueueTransaction {
            txHash: id,
            target,
            value: U256::from(5u64),
            signature: String::from("setPendingAdmin(address)"),
            data: payload.clone(),
            eta: U256::from(1_800_000_000u64),
        }
        .encode_log_data();
        assert_eq!(
            decode_queue_transaction(queue_log.topics(), queue_log.data.as_ref()),
            Some((
                id,
                target,
                [0xde, 0xad, 0xbe, 0xef],
                U256::from(1_800_000_000u64)
            ))
        );

        let mut bad_utf8 = queue_log.data.to_vec();
        if let Some(slot) = bad_utf8.get_mut(160) {
            *slot = 0xFF;
        }
        let ref_bad = proto_sol::QueueTransaction::decode_raw_log(
            queue_log.topics().iter().copied(),
            bad_utf8.as_slice(),
        )
        .ok()
        .map(|ev| {
            (
                ev.txHash,
                ev.target,
                extract_selector_4(ev.data.as_ref()),
                ev.eta,
            )
        });
        assert_eq!(
            decode_queue_transaction(queue_log.topics(), bad_utf8.as_slice()),
            ref_bad
        );
        assert_eq!(
            decode_queue_transaction(queue_log.topics(), &[0u8; 32]),
            None
        );

        let execute_log = proto_sol::ExecuteTransaction {
            txHash: id,
            target,
            value: U256::ZERO,
            signature: String::from("execute()"),
            data: payload.clone(),
            eta: U256::from(1_800_000_100u64),
        }
        .encode_log_data();
        assert_eq!(
            decode_execute_transaction(execute_log.topics(), execute_log.data.as_ref()),
            Some((
                id,
                target,
                [0xde, 0xad, 0xbe, 0xef],
                U256::from(1_800_000_100u64)
            ))
        );

        let cancel_log = proto_sol::CancelTransaction {
            txHash: id,
            target,
            value: U256::ZERO,
            signature: String::new(),
            data: payload,
            eta: U256::from(1_800_000_200u64),
        }
        .encode_log_data();
        assert_eq!(
            decode_cancel_transaction(cancel_log.topics(), cancel_log.data.as_ref()),
            Some((
                id,
                target,
                [0xde, 0xad, 0xbe, 0xef],
                U256::from(1_800_000_200u64)
            ))
        );
    }
}
