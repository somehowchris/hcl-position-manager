//! Protocol-partitioned Structure-of-Arrays (`SoA`) pool state buffers.
//!
//! Covers all 14 supported pool families (`UniV2`, `AeroV2`, `UniV3`, `AeroCL`, `UniV4`,
//! `CurveNg`, `Balancer`, `Pendle`, `ERC4626`, `CurveCrypto`, `GyroElliptic`, `DiscreteBin`,
//! `ProactivePmm`, `ShiftedCp`) plus sparse initialized-tick and discrete-bin pages (`SPEC-06 §3.3`).

#![expect(
    clippy::exhaustive_enums,
    reason = "closed pool-state curve/pause ontologies and rkyv Archive-generated mirror enums"
)]

use alloy_primitives::U256;
use rkyv::with::Map;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::ids::{
    AddressBytes, B256Bytes, HookPolicy, I256Bytes, PoolId, PoolKindTag, PoolStateError, RangeU32,
    TokenId, U256Bytes,
};

/// Sentinel value indicating no linked base/underlying pool ID (`u32::MAX`).
pub const NO_LINKED_POOL: u32 = u32::MAX;

mod pod_rkyv {
    use rkyv::rancor::Fallible;
    use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
    use rkyv::{Archive, Deserialize as RkyvDeserialize, Place, Serialize as RkyvSerialize};

    use crate::ids::{AddressBytes, B256Bytes, I256Bytes, U256Bytes};

    /// Binary-tree `#[repr(C)]` POD building blocks (`align = 1`, zero array loops).
    ///
    /// `bytecheck`'s blanket `CheckBytes` for `[T; N]` loops `0..N`, which prevents LLVM from
    /// inlining `<[u8; 20/32] as CheckBytes>::check_bytes` into `<[T] as CheckBytes>::check_bytes`
    /// before loop deletion, leaving `O(N)` non-inlined calls to `xor eax, eax; ret` on every
    /// `ArchivedVec<ArchivedAddressBytes / B256Bytes / U256Bytes / I256Bytes>`. Decomposing the
    /// exact same 20/32/64-byte `align = 1` layout into 2-field `#[repr(C)]` tuples lets LLVM
    /// fold every level bottom-up to `Ok(())` and delete the entire per-element `CheckBytes` loop
    /// while preserving bit-for-bit identical `rkyv` archive wire bytes.
    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash))]
    pub struct Bytes2(u8, u8);

    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash))]
    pub struct Bytes4(Bytes2, Bytes2);

    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash))]
    pub struct Bytes8(Bytes4, Bytes4);

    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash))]
    pub struct Bytes16(Bytes8, Bytes8);

    /// Wire-identical `#[repr(C)]` 20-byte (`align = 1`) POD archived representation for `SoA`
    /// address columns.
    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(
        archived = ArchivedPodBytes20,
        derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)
    )]
    pub struct RawBytes20(Bytes16, Bytes4);

    /// Wire-identical `#[repr(C)]` 32-byte (`align = 1`) POD archived representation for `SoA`
    /// 256-bit columns (`B256Bytes`, `U256Bytes`, `I256Bytes`).
    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(
        archived = ArchivedPodBytes32,
        derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)
    )]
    pub struct RawBytes32(Bytes16, Bytes16);

    /// Wire-identical `#[repr(C)]` 64-byte (`align = 1`) POD archived representation for
    /// `[U256Bytes; 2]` `SoA` pairs.
    #[repr(C)]
    #[derive(
        Clone,
        Copy,
        Debug,
        Default,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Archive,
        RkyvSerialize,
        RkyvDeserialize,
    )]
    #[rkyv(
        archived = ArchivedPodBytes64,
        derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)
    )]
    pub struct RawBytes64(RawBytes32, RawBytes32);

    #[inline]
    const fn b4(b0: u8, b1: u8, b2: u8, b3: u8) -> Bytes4 {
        Bytes4(Bytes2(b0, b1), Bytes2(b2, b3))
    }

    #[inline]
    const fn b16(b: [u8; 16]) -> Bytes16 {
        Bytes16(
            Bytes8(b4(b[0], b[1], b[2], b[3]), b4(b[4], b[5], b[6], b[7])),
            Bytes8(b4(b[8], b[9], b[10], b[11]), b4(b[12], b[13], b[14], b[15])),
        )
    }

    #[inline]
    const fn a16_to_bytes(v: ArchivedBytes16) -> [u8; 16] {
        let ArchivedBytes16(
            ArchivedBytes8(
                ArchivedBytes4(ArchivedBytes2(b0, b1), ArchivedBytes2(b2, b3)),
                ArchivedBytes4(ArchivedBytes2(b4, b5), ArchivedBytes2(b6, b7)),
            ),
            ArchivedBytes8(
                ArchivedBytes4(ArchivedBytes2(b8, b9), ArchivedBytes2(b10, b11)),
                ArchivedBytes4(ArchivedBytes2(b12, b13), ArchivedBytes2(b14, b15)),
            ),
        ) = v;
        [
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
        ]
    }

    #[inline]
    const fn raw20(b: [u8; 20]) -> RawBytes20 {
        RawBytes20(
            b16([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            ]),
            b4(b[16], b[17], b[18], b[19]),
        )
    }

    #[inline]
    const fn raw32(b: [u8; 32]) -> RawBytes32 {
        RawBytes32(
            b16([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            ]),
            b16([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27],
                b[28], b[29], b[30], b[31],
            ]),
        )
    }

    impl ArchivedPodBytes20 {
        /// Reads the archived 20-byte array in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 20] {
            let lo = a16_to_bytes(self.0);
            let ArchivedBytes4(ArchivedBytes2(b16, b17), ArchivedBytes2(b18, b19)) = self.1;
            [
                lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], lo[8], lo[9], lo[10],
                lo[11], lo[12], lo[13], lo[14], lo[15], b16, b17, b18, b19,
            ]
        }

        /// Converts to `alloy_primitives::Address`.
        #[inline]
        #[must_use]
        pub const fn to_address(self) -> alloy_primitives::Address {
            alloy_primitives::Address::new(self.to_bytes())
        }
    }

    impl ArchivedPodBytes32 {
        /// Reads the archived 32-byte array in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 32] {
            let a = a16_to_bytes(self.0);
            let b = a16_to_bytes(self.1);
            [
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12],
                a[13], a[14], a[15], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9],
                b[10], b[11], b[12], b[13], b[14], b[15],
            ]
        }
    }

    impl ArchivedPodBytes64 {
        /// Reads the archived `[U256Bytes; 2]` pair in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_u256_pair(self) -> [U256Bytes; 2] {
            [U256Bytes(self.0.to_bytes()), U256Bytes(self.1.to_bytes())]
        }
    }

    /// Zero-`unsafe` `rkyv::with` adapter archiving [`AddressBytes`] via [`ArchivedPodBytes20`].
    #[derive(Debug)]
    pub struct AddressBytesPodRkyv;

    impl ArchiveWith<AddressBytes> for AddressBytesPodRkyv {
        type Archived = ArchivedPodBytes20;
        type Resolver = <RawBytes20 as Archive>::Resolver;

        #[inline]
        fn resolve_with(
            field: &AddressBytes,
            resolver: Self::Resolver,
            out: Place<Self::Archived>,
        ) {
            raw20(field.0).resolve(resolver, out);
        }
    }

    impl<S: Fallible + ?Sized> SerializeWith<AddressBytes, S> for AddressBytesPodRkyv {
        #[inline]
        fn serialize_with(
            field: &AddressBytes,
            serializer: &mut S,
        ) -> Result<Self::Resolver, S::Error> {
            RkyvSerialize::serialize(&raw20(field.0), serializer)
        }
    }

    impl<D: Fallible + ?Sized> DeserializeWith<ArchivedPodBytes20, AddressBytes, D>
        for AddressBytesPodRkyv
    {
        #[inline]
        fn deserialize_with(
            field: &ArchivedPodBytes20,
            _deserializer: &mut D,
        ) -> Result<AddressBytes, D::Error> {
            Ok(AddressBytes(field.to_bytes()))
        }
    }

    macro_rules! impl_pod_bytes32_rkyv {
        ($adapter:ident, $ty:ident) => {
            /// Zero-`unsafe` `rkyv::with` adapter archiving 32-byte wrappers via [`ArchivedPodBytes32`].
            #[derive(Debug)]
            pub struct $adapter;

            impl ArchiveWith<$ty> for $adapter {
                type Archived = ArchivedPodBytes32;
                type Resolver = <RawBytes32 as Archive>::Resolver;

                #[inline]
                fn resolve_with(field: &$ty, resolver: Self::Resolver, out: Place<Self::Archived>) {
                    raw32(field.0).resolve(resolver, out);
                }
            }

            impl<S: Fallible + ?Sized> SerializeWith<$ty, S> for $adapter {
                #[inline]
                fn serialize_with(
                    field: &$ty,
                    serializer: &mut S,
                ) -> Result<Self::Resolver, S::Error> {
                    RkyvSerialize::serialize(&raw32(field.0), serializer)
                }
            }

            impl<D: Fallible + ?Sized> DeserializeWith<ArchivedPodBytes32, $ty, D> for $adapter {
                #[inline]
                fn deserialize_with(
                    field: &ArchivedPodBytes32,
                    _deserializer: &mut D,
                ) -> Result<$ty, D::Error> {
                    Ok($ty(field.to_bytes()))
                }
            }
        };
    }

    impl_pod_bytes32_rkyv!(B256BytesPodRkyv, B256Bytes);
    impl_pod_bytes32_rkyv!(U256BytesPodRkyv, U256Bytes);
    impl_pod_bytes32_rkyv!(I256BytesPodRkyv, I256Bytes);

    /// Zero-`unsafe` `rkyv::with` adapter archiving `[U256Bytes; 2]` via [`ArchivedPodBytes64`].
    #[derive(Debug)]
    pub struct U256PairPodRkyv;

    impl ArchiveWith<[U256Bytes; 2]> for U256PairPodRkyv {
        type Archived = ArchivedPodBytes64;
        type Resolver = <RawBytes64 as Archive>::Resolver;

        #[inline]
        fn resolve_with(
            field: &[U256Bytes; 2],
            resolver: Self::Resolver,
            out: Place<Self::Archived>,
        ) {
            RawBytes64(raw32(field[0].0), raw32(field[1].0)).resolve(resolver, out);
        }
    }

    impl<S: Fallible + ?Sized> SerializeWith<[U256Bytes; 2], S> for U256PairPodRkyv {
        #[inline]
        fn serialize_with(
            field: &[U256Bytes; 2],
            serializer: &mut S,
        ) -> Result<Self::Resolver, S::Error> {
            RkyvSerialize::serialize(
                &RawBytes64(raw32(field[0].0), raw32(field[1].0)),
                serializer,
            )
        }
    }

    impl<D: Fallible + ?Sized> DeserializeWith<ArchivedPodBytes64, [U256Bytes; 2], D>
        for U256PairPodRkyv
    {
        #[inline]
        fn deserialize_with(
            field: &ArchivedPodBytes64,
            _deserializer: &mut D,
        ) -> Result<[U256Bytes; 2], D::Error> {
            Ok(field.to_u256_pair())
        }
    }

    /// Marker trait for adapters whose `Archived` wire representation (size, alignment, and byte
    /// layout) is bit-for-bit identical to `<O as Archive>::Archived`, letting [`VecPodMap`]
    /// delegate serialization to `ArchivedVec::serialize_from_slice` (preserving `rkyv`'s
    /// single-`memcpy` `COPY_OPTIMIZATION` fast path with zero `unsafe` and zero scratch
    /// allocations).
    pub trait WireIdenticalPod<O: Archive>: ArchiveWith<O> {
        /// Compile-time layout parity assertion against `<O as Archive>::Archived`.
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

    impl WireIdenticalPod<AddressBytes> for AddressBytesPodRkyv {}
    impl WireIdenticalPod<B256Bytes> for B256BytesPodRkyv {}
    impl WireIdenticalPod<U256Bytes> for U256BytesPodRkyv {}
    impl WireIdenticalPod<I256Bytes> for I256BytesPodRkyv {}
    impl WireIdenticalPod<Option<[U256Bytes; 2]>> for rkyv::with::Map<U256PairPodRkyv> {}

    /// Zero-scratch, `COPY_OPTIMIZATION`-preserving `rkyv::with` adapter for `Vec<O>` whose
    /// `Archived` representation is bit-identical to `<O as Archive>::Archived`.
    #[derive(Debug)]
    pub struct VecPodMap<A>(core::marker::PhantomData<A>);

    impl<A, O> ArchiveWith<Vec<O>> for VecPodMap<A>
    where
        A: ArchiveWith<O>,
    {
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

use pod_rkyv::{
    AddressBytesPodRkyv, B256BytesPodRkyv, I256BytesPodRkyv, U256BytesPodRkyv, U256PairPodRkyv,
    VecPodMap,
};
pub use pod_rkyv::{ArchivedPodBytes20, ArchivedPodBytes32, ArchivedPodBytes64};

/// Distinguishes standard `UniV2` pools from asymmetric-fee and TWAMM variants.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UniV2Flavor {
    /// Standard symmetric-fee constant-product pair (`x*y=k`).
    #[default]
    Standard = 0,
    /// Directional asymmetric-fee pair (e.g., Camelot v2 `fee_ppm_01` / `fee_ppm_10`).
    AsymmetricFee = 1,
    /// Fraxswap TWAMM pair carrying pending virtual-order reserve offsets.
    FraxswapTwamm = 2,
}

/// Constant-product AMM (`x*y=k`) `SoA` table (Uniswap v2, `SushiSwap` v2, `PancakeSwap` v2,
/// Camelot v2, `BaseSwap` v2, `AlienBase` v2, `SwapBased` v2, Fraxswap TWAMM).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct UniV2SoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pair contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Token0 reserves.
    pub reserve0: Vec<u128>,
    /// Token1 reserves.
    pub reserve1: Vec<u128>,
    /// Swap fee in basis points (e.g. `30` = 0.30%).
    pub fee_bps: Vec<u16>,
    /// Estimated swap gas overhead.
    pub gas_overhead: Vec<u32>,
    /// Optional exact `0 -> 1` fee in ppm (`1_000_000 = 100%`); empty falls back to `fee_bps * 100`.
    #[serde(default)]
    pub fee_ppm_01: Vec<u32>,
    /// Optional asymmetric `1 -> 0` fee in ppm (`1_000_000 = 100%`); empty equals `fee_ppm_01`.
    #[serde(default)]
    pub fee_ppm_10: Vec<u32>,
    /// Optional curve flavor column; empty defaults to [`UniV2Flavor::Standard`].
    #[serde(default)]
    pub flavor: Vec<UniV2Flavor>,
    /// Optional signed Fraxswap TWAMM virtual reserve0 offset; empty defaults to `0`.
    #[serde(default)]
    pub twamm_virtual_offset0: Vec<i128>,
    /// Optional signed Fraxswap TWAMM virtual reserve1 offset; empty defaults to `0`.
    #[serde(default)]
    pub twamm_virtual_offset1: Vec<i128>,
}

impl UniV2SoA {
    /// Returns the static `0 -> 1` swap fee in ppm for `row`, preferring `fee_ppm_01` when
    /// populated and otherwise converting `fee_bps * 100`.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.fee_ppm_01_at(row)
    }

    /// Returns the `0 -> 1` swap fee in ppm for `row`.
    #[must_use]
    pub fn fee_ppm_01_at(&self, row: usize) -> Option<u32> {
        if !self.fee_ppm_01.is_empty() {
            return self.fee_ppm_01.get(row).copied();
        }
        self.fee_bps.get(row).copied().map(bps_to_ppm)
    }

    /// Returns the `1 -> 0` swap fee in ppm for `row` (falls back to `0 -> 1` fee when symmetric).
    #[must_use]
    pub fn fee_ppm_10_at(&self, row: usize) -> Option<u32> {
        if !self.fee_ppm_10.is_empty() {
            return self.fee_ppm_10.get(row).copied();
        }
        self.fee_ppm_01_at(row)
    }

    /// Returns the [`UniV2Flavor`] for `row`, defaulting to [`UniV2Flavor::Standard`] when the
    /// optional `flavor` column is omitted.
    #[must_use]
    pub fn flavor_at(&self, row: usize) -> Option<UniV2Flavor> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.flavor.is_empty() {
            Some(UniV2Flavor::Standard)
        } else {
            self.flavor.get(row).copied()
        }
    }

    /// Returns the signed Fraxswap TWAMM virtual reserve offsets `(offset0, offset1)` for `row`.
    #[must_use]
    pub fn twamm_offsets_at(&self, row: usize) -> (i128, i128) {
        (
            self.twamm_virtual_offset0.get(row).copied().unwrap_or(0),
            self.twamm_virtual_offset1.get(row).copied().unwrap_or(0),
        )
    }
}

/// Distinguishes Solidly volatile (`x*y=k`) vs. stable (`x^3*y + y^3*x = k`) pools.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SolidlyCurveKind {
    /// Volatile constant-product invariant.
    Volatile,
    /// Stable `x^3*y + y^3*x >= k` invariant.
    Stable,
}

/// Aerodrome / Velodrome v2 AMM `SoA` table (volatile + stable).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct AeroV2SoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Curve kind (`Volatile` vs. `Stable`).
    pub curve_kind: Vec<SolidlyCurveKind>,
    /// Raw token0 reserves.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub reserve0: Vec<U256Bytes>,
    /// Raw token1 reserves.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub reserve1: Vec<U256Bytes>,
    /// `10^decimals0` normalization scale.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub dec0_scale: Vec<U256Bytes>,
    /// `10^decimals1` normalization scale.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub dec1_scale: Vec<U256Bytes>,
    /// Fee in parts per million (`1_000_000 = 100%`).
    ///
    /// Hydration can obtain the live fee from the pool's factory.
    pub fee_ppm: Vec<u32>,
    /// Fee cap per row (see [`FeeCaps`]); empty when the table records no caps.
    #[serde(default)]
    pub fee_cap_ppm: Vec<u32>,
}

impl AeroV2SoA {
    /// Hydrated swap fee charged in local replay.
    #[must_use]
    pub fn replay_fee_ppm(&self, row: usize) -> Option<u32> {
        self.fee_ppm.get(row).copied()
    }

    /// Borrows the fee and fee-cap columns.
    #[must_use]
    pub fn fee_caps(&self) -> FeeCaps<'_> {
        FeeCaps::new(&self.fee_ppm, &self.fee_cap_ppm)
    }
}

/// Authoritative hydrated tick-bitmap word bounds verified for one CLMM pool (`R2-M4`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TickWordCoverage {
    /// Pool ticks were not authoritatively hydrated (e.g. `HeaderOnly` or `tick_window_words == 0`).
    #[default]
    None,
    /// Every tick-bitmap word `w` with `min_word <= w <= max_word` was authoritatively fetched
    /// (`(min_word, max_word)` inclusive).
    InclusiveWords(i32, i32),
}

impl TickWordCoverage {
    /// Constructs an inclusive hydrated tick-bitmap word window `[min_word, max_word]`.
    #[must_use]
    pub const fn inclusive(min_word: i32, max_word: i32) -> Self {
        Self::InclusiveWords(min_word, max_word)
    }

    /// Returns `Some((min_word, max_word))` when ticks were authoritatively hydrated.
    #[must_use]
    pub const fn bounds(self) -> Option<(i32, i32)> {
        match self {
            Self::None => None,
            Self::InclusiveWords(min_word, max_word) => Some((min_word, max_word)),
        }
    }

    /// Returns `true` iff `word_pos` lies inside the authoritatively hydrated bitmap word range.
    #[must_use]
    pub const fn contains_word(self, word_pos: i32) -> bool {
        match self {
            Self::None => false,
            Self::InclusiveWords(min_word, max_word) => {
                word_pos >= min_word && word_pos <= max_word
            }
        }
    }
}

/// Sparse initialized-tick storage shared by all CLMM pools (`UniV3`, `AeroCL`, `UniV4`).
///
/// Each pool's hydrated active tick window is stored as a contiguous sorted slice addressed by
/// `RangeU32` — zero pointer-chasing and strict hydrated-capacity enforcement!
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct TickPageStore {
    /// Sorted initialized tick indices across all pools.
    pub tick_idx: Vec<i32>,
    /// Corresponding signed net liquidity delta when crossing left-to-right.
    pub liquidity_net: Vec<i128>,
    /// Corresponding unsigned gross liquidity referencing each initialized tick (`> 0`).
    pub liquidity_gross: Vec<u128>,
}

impl TickPageStore {
    /// Appends a sorted slice of `(tick, liquidity_net)` entries (inferring minimal valid
    /// `liquidity_gross = liquidity_net.unsigned_abs().max(1)`) and returns its [`RangeU32`].
    ///
    /// # Errors
    ///
    /// Returns `None` if capacity exceeds `u32::MAX`.
    pub fn push_page(&mut self, entries: &[(i32, i128)]) -> Option<RangeU32> {
        let start = u32::try_from(self.tick_idx.len()).ok()?;
        let len = u32::try_from(entries.len()).ok()?;
        let _end = start.checked_add(len)?;
        self.tick_idx.reserve(entries.len());
        self.liquidity_net.reserve(entries.len());
        self.liquidity_gross.reserve(entries.len());
        for &(tick, liq_net) in entries {
            self.tick_idx.push(tick);
            self.liquidity_net.push(liq_net);
            self.liquidity_gross.push(liq_net.unsigned_abs().max(1));
        }
        Some(RangeU32 { start, len })
    }

    /// Appends a sorted slice of `(tick, liquidity_net, liquidity_gross)` entries with exact
    /// on-chain gross liquidity and returns its [`RangeU32`].
    ///
    /// # Errors
    ///
    /// Returns `None` if capacity exceeds `u32::MAX`.
    pub fn push_page_with_gross(&mut self, entries: &[(i32, i128, u128)]) -> Option<RangeU32> {
        let start = u32::try_from(self.tick_idx.len()).ok()?;
        let len = u32::try_from(entries.len()).ok()?;
        let _end = start.checked_add(len)?;
        self.tick_idx.reserve(entries.len());
        self.liquidity_net.reserve(entries.len());
        self.liquidity_gross.reserve(entries.len());
        for &(tick, liq_net, liq_gross) in entries {
            self.tick_idx.push(tick);
            self.liquidity_net.push(liq_net);
            self.liquidity_gross.push(liq_gross);
        }
        Some(RangeU32 { start, len })
    }

    /// Borrows the sorted `(tick_idx, liquidity_net)` parallel slices for `range`.
    #[must_use]
    pub fn page(&self, range: RangeU32) -> Option<(&[i32], &[i128])> {
        let start = usize::try_from(range.start).ok()?;
        let len = usize::try_from(range.len).ok()?;
        let end = start.checked_add(len)?;
        Some((
            self.tick_idx.get(start..end)?,
            self.liquidity_net.get(start..end)?,
        ))
    }

    /// Borrows the sorted `(tick_idx, liquidity_net, liquidity_gross)` parallel slices for `range`.
    #[must_use]
    pub fn page_with_gross(&self, range: RangeU32) -> Option<(&[i32], &[i128], &[u128])> {
        let start = usize::try_from(range.start).ok()?;
        let len = usize::try_from(range.len).ok()?;
        let end = start.checked_add(len)?;
        Some((
            self.tick_idx.get(start..end)?,
            self.liquidity_net.get(start..end)?,
            self.liquidity_gross.get(start..end)?,
        ))
    }
}

/// Concentrated-liquidity algebraic flavor for [`ClmmSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ClmmFlavor {
    /// Standard Q64.96 `sqrtPriceX96` CLMM (Uniswap v3, Slipstream, `SushiSwap` v3, `PancakeSwap` v3).
    #[default]
    UniV3Q96 = 0,
    /// Algebra v1.9 / Integral dynamic directional fee CLMM (`fee_ppm` = Zto, `fee_otz_ppm` = Otz).
    AlgebraDynFee = 1,
    /// Ambient / `CrocSwap` CLMM combining concentrated liquidity with full-range `ambient_liq`.
    AmbientL = 2,
    /// Ekubo Q128.128 sqrt-ratio (`1.000001^tick`) concentrated liquidity pool.
    EkuboQ128 = 3,
}

/// Concentrated-liquidity `SoA` table (used for `UniV3`, `AeroCL` Slipstream, `UniV4`, Algebra,
/// Ambient, and Ekubo).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ClmmSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses (or `PoolManager` for `UniV4`).
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Current `sqrtPriceX96` (or Q128.128 sqrt-ratio for [`ClmmFlavor::EkuboQ128`]).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub sqrt_price_x96: Vec<U256Bytes>,
    /// Current active tick index.
    pub tick: Vec<i32>,
    /// Current in-range active concentrated liquidity `L`.
    pub liquidity: Vec<u128>,
    /// Pool swap fee (or `zero_to_one` fee for Algebra) in parts per million.
    pub fee_ppm: Vec<u32>,
    /// Fee cap per row (see [`FeeCaps`]); empty when the table records no caps.
    #[serde(default)]
    pub fee_cap_ppm: Vec<u32>,
    /// Pool tick spacing.
    pub tick_spacing: Vec<i32>,
    /// Slice range into [`Self::ticks`] covering the hydrated initialized-tick window.
    pub tick_page_range: Vec<RangeU32>,
    /// Authoritative hydrated tick-bitmap word coverage per pool (`R2-M4`).
    pub hydrated_word_bounds: Vec<TickWordCoverage>,
    /// Shared contiguous initialized-tick pages.
    pub ticks: TickPageStore,
    /// Optional CLMM curve flavor per row; empty defaults to [`ClmmFlavor::UniV3Q96`].
    #[serde(default)]
    pub flavor: Vec<ClmmFlavor>,
    /// Optional `one_to_zero` dynamic fee in ppm (Algebra Integral); empty equals `fee_ppm`.
    #[serde(default)]
    pub fee_otz_ppm: Vec<u32>,
    /// Optional Ambient baseline full-range liquidity `L_amb`; empty defaults to `0`.
    #[serde(default)]
    pub ambient_liq: Vec<u128>,
    /// Optional extended unsigned tick spacing (Ekubo / Ambient); empty falls back to `tick_spacing`.
    #[serde(default)]
    pub tick_spacing_ext: Vec<u32>,
    /// Native singleton pool ID (for example, Infinity CL's full pool key hash).
    #[serde(default)]
    #[rkyv(with = VecPodMap<B256BytesPodRkyv>)]
    pub pool_key_id: Vec<B256Bytes>,
    /// Ambient pool index for the row's ordered base and quote tokens.
    #[serde(default)]
    pub ambient_pool_idx: Vec<u128>,
    /// Native Ambient query contract for this row's singleton.
    #[serde(default)]
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub ambient_query: Vec<AddressBytes>,
    /// Native Q0.64 Ekubo fee from the pool key. Other CLMM families have no value.
    #[serde(default)]
    pub ekubo_fee_q64: Vec<Option<u64>>,
    /// Ekubo extension address (zero identifies a pool without extensions).
    #[serde(default)]
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub ekubo_extension: Vec<AddressBytes>,
    /// Native `PancakeSwap` Infinity key; other pool families have no value.
    #[serde(default)]
    pub pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
    /// Directional protocol fee in ppm for swaps from token 0 to token 1.
    #[serde(default)]
    pub protocol_fee_01_ppm: Vec<u32>,
    /// Directional protocol fee in ppm for swaps from token 1 to token 0.
    #[serde(default)]
    pub protocol_fee_10_ppm: Vec<u32>,
    /// Ambient protocol share of the swap fee in units of 1/256.
    #[serde(default)]
    pub protocol_take: Vec<u8>,
}

impl ClmmSoA {
    /// Returns the native Ekubo fee. Zero is a valid fee.
    #[must_use]
    pub fn ekubo_fee_q64_at(&self, row: usize) -> Option<u64> {
        self.ekubo_fee_q64.get(row).copied().flatten()
    }

    /// Hydrated swap fee charged in local replay.
    #[must_use]
    pub fn replay_fee_ppm(&self, row: usize) -> Option<u32> {
        self.fee_ppm.get(row).copied()
    }

    /// Borrows the fee and fee-cap columns.
    #[must_use]
    pub fn fee_caps(&self) -> FeeCaps<'_> {
        FeeCaps::new(&self.fee_ppm, &self.fee_cap_ppm)
    }

    /// Returns the [`ClmmFlavor`] for `row`, defaulting to [`ClmmFlavor::UniV3Q96`] when omitted.
    #[must_use]
    pub fn flavor_at(&self, row: usize) -> Option<ClmmFlavor> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.flavor.is_empty() {
            Some(ClmmFlavor::UniV3Q96)
        } else {
            self.flavor.get(row).copied()
        }
    }

    /// Returns the `one_to_zero` fee in ppm for `row`, falling back to `fee_ppm` when symmetric.
    #[must_use]
    pub fn fee_otz_ppm_at(&self, row: usize) -> Option<u32> {
        if !self.fee_otz_ppm.is_empty() {
            return self.fee_otz_ppm.get(row).copied();
        }
        self.fee_ppm.get(row).copied()
    }

    /// Returns the live one-to-zero swap fee charged in local replay.
    #[must_use]
    pub fn replay_fee_otz_ppm(&self, row: usize) -> Option<u32> {
        self.fee_otz_ppm_at(row)
    }

    /// Returns the Ambient full-range baseline liquidity `L_amb` for `row` (`0` when omitted).
    #[must_use]
    pub fn ambient_liq_at(&self, row: usize) -> u128 {
        self.ambient_liq.get(row).copied().unwrap_or(0)
    }

    /// Returns the unsigned tick spacing for `row`, preferring `tick_spacing_ext` when populated.
    #[must_use]
    pub fn tick_spacing_ext_at(&self, row: usize) -> Option<u32> {
        if !self.tick_spacing_ext.is_empty() {
            return self.tick_spacing_ext.get(row).copied();
        }
        self.tick_spacing
            .get(row)
            .copied()
            .and_then(|s| u32::try_from(s).ok())
    }
}

/// `1_000_000` ppm, a fee of 100 %. Every fee cap is below it.
pub const PPM_DENOMINATOR: u32 = 1_000_000;

/// Curve fee denominator (`1e10 = 100%`).
pub const CURVE_FEE_DENOMINATOR: u64 = 10_000_000_000;

/// Balancer / Pendle WAD fee denominator (`1e18 = 100%`).
pub const WAD_FEE_DENOMINATOR: u64 = 1_000_000_000_000_000_000;

/// Converts basis points (`10_000 = 100%`) into exact parts per million (`1_000_000 = 100%`).
#[must_use]
pub fn bps_to_ppm(bps: u16) -> u32 {
    u32::from(bps).saturating_mul(100)
}

/// Converts a Curve StableSwap-NG `1e10`-scaled `(fee, offpeg_fee_multiplier)` pair into a
/// conservative ceiling-rounded worst-case fee in ppm (`1_000_000 = 100%`).
///
/// Returns `None` if `fee >= CURVE_FEE_DENOMINATOR` or intermediate arithmetic overflows.
#[must_use]
pub fn curve_fee_to_ppm_ceil(fee_e10: u64, offpeg_fee_multiplier_e10: u64) -> Option<u32> {
    if fee_e10 >= CURVE_FEE_DENOMINATOR {
        return None;
    }
    let effective_e10: u128 = if offpeg_fee_multiplier_e10 > CURVE_FEE_DENOMINATOR {
        let prod = u128::from(fee_e10).checked_mul(u128::from(offpeg_fee_multiplier_e10))?;
        prod.div_ceil(u128::from(CURVE_FEE_DENOMINATOR))
    } else {
        u128::from(fee_e10)
    };
    let ppm_u128 = effective_e10.div_ceil(10_000);
    u32::try_from(ppm_u128).ok()
}

/// Converts a `1e18` WAD swap fee (Balancer / Pendle) into a ceiling-rounded fee in ppm.
///
/// Returns `None` if `fee_wad >= WAD_FEE_DENOMINATOR`.
#[must_use]
pub fn wad_fee_to_ppm_ceil(fee_wad: u64) -> Option<u32> {
    if fee_wad >= WAD_FEE_DENOMINATOR {
        return None;
    }
    u32::try_from(fee_wad.div_ceil(1_000_000_000_000)).ok()
}

/// Why a fee cap cannot stand beside its row's fee ([`FeeCaps::check_cap`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeCapViolation {
    /// The cap is [`PPM_DENOMINATOR`] (100 %) or more.
    OutOfRange,
    /// The cap is below the fee the pool charges at the snapshot's block.
    BelowFee,
}

impl FeeCapViolation {
    /// This violation as the error for `row` of a `kind` table.
    const fn at(
        self,
        kind: PoolKindTag,
        row: usize,
        fee_ppm: u32,
        fee_cap_ppm: u32,
    ) -> PoolStateError {
        match self {
            Self::OutOfRange => PoolStateError::FeeCapOutOfRange {
                kind,
                row,
                fee_cap_ppm,
            },
            Self::BelowFee => PoolStateError::FeeCapBelowFee {
                kind,
                row,
                fee_cap_ppm,
                fee_ppm,
            },
        }
    }
}

/// The fee and fee-cap columns of a table whose pools may charge a dynamic fee (the Solidly v2
/// and CLMM tables).
///
/// A row's fee cap is the highest fee in ppm its pool can charge, read by the caller through the
/// provider venue's `fee_cap_ppm` template at the snapshot's block and stored by hydration beside
/// the pool's fee at that block (the fee a CLMM pool reports; for a Solidly v2 pool, which has no
/// fee getter, fail-closed hydration stores the cap as the fee too, see [`AeroV2SoA::fee_ppm`]). A
/// local replay charges the cap, so a swap floor derived from the replay holds under any fee the
/// pool may charge at execution.
///
/// A table records a cap for every row or for none. Every hydrated table records one for every
/// row (a pool without a supplied cap is capped at its pinned fee unless hydration fails closed);
/// a table built by hand records none, and its replay charges the pinned fee. Every cap obeys
/// [`Self::check_cap`], the one rule hydration and snapshot validation share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeCaps<'a> {
    fee_ppm: &'a [u32],
    fee_cap_ppm: &'a [u32],
}

impl<'a> FeeCaps<'a> {
    /// Pairs a table's fee column with its fee-cap column.
    #[must_use]
    pub const fn new(fee_ppm: &'a [u32], fee_cap_ppm: &'a [u32]) -> Self {
        Self {
            fee_ppm,
            fee_cap_ppm,
        }
    }

    /// The rule for one row: a cap is below 100 % and not below the row's fee. Returns the cap.
    ///
    /// # Errors
    ///
    /// [`FeeCapViolation::OutOfRange`] for a cap of [`PPM_DENOMINATOR`] or more, else
    /// [`FeeCapViolation::BelowFee`] for a cap below `fee_ppm`.
    pub const fn check_cap(fee_ppm: u32, fee_cap_ppm: u32) -> Result<u32, FeeCapViolation> {
        if fee_cap_ppm >= PPM_DENOMINATOR {
            Err(FeeCapViolation::OutOfRange)
        } else if fee_cap_ppm < fee_ppm {
            Err(FeeCapViolation::BelowFee)
        } else {
            Ok(fee_cap_ppm)
        }
    }

    /// Fee in ppm that a local replay of `row` charges: the larger of the row's pinned fee and its
    /// cap, or the pinned fee when the table records no caps. `None` when `row` has no fee, or the
    /// table records caps but none for `row`.
    #[must_use]
    pub fn replay_fee_ppm(self, row: usize) -> Option<u32> {
        let fee_ppm = self.fee_ppm.get(row).copied()?;
        if self.fee_cap_ppm.is_empty() {
            return Some(fee_ppm);
        }
        self.fee_cap_ppm
            .get(row)
            .map(|&fee_cap_ppm| fee_cap_ppm.max(fee_ppm))
    }

    /// Explicit slippage bound for this row, when hydration or policy supplied one.
    #[must_use]
    pub fn fee_cap_ppm_at(self, row: usize) -> Option<u32> {
        self.fee_cap_ppm.get(row).copied()
    }

    /// Checks that the `kind` table records a cap for every row or for none, and that every cap
    /// obeys [`Self::check_cap`].
    ///
    /// # Errors
    ///
    /// As [`Self::check_columns`].
    pub fn check(self, kind: PoolKindTag) -> Result<(), PoolStateError> {
        Self::check_columns(
            kind,
            self.fee_ppm.iter().copied(),
            self.fee_cap_ppm.iter().copied(),
        )
    }

    /// [`Self::check`] over a `kind` table's fee and fee-cap columns given as their rows, so an
    /// archived table is checked by the same rule without copying its columns.
    ///
    /// # Errors
    ///
    /// [`PoolStateError::FeeCapColumnLength`] for a partial cap column, else
    /// [`PoolStateError::FeeCapOutOfRange`] or [`PoolStateError::FeeCapBelowFee`] for the first
    /// row whose cap breaks [`Self::check_cap`].
    pub fn check_columns(
        kind: PoolKindTag,
        fee_ppm: impl ExactSizeIterator<Item = u32>,
        fee_cap_ppm: impl ExactSizeIterator<Item = u32>,
    ) -> Result<(), PoolStateError> {
        if fee_cap_ppm.len() == 0 {
            return Ok(());
        }
        if fee_cap_ppm.len() != fee_ppm.len() {
            return Err(PoolStateError::FeeCapColumnLength {
                kind,
                caps: fee_cap_ppm.len(),
                pools: fee_ppm.len(),
            });
        }
        for (row, (fee_ppm, fee_cap_ppm)) in fee_ppm.zip(fee_cap_ppm).enumerate() {
            Self::check_cap(fee_ppm, fee_cap_ppm)
                .map_err(|violation| violation.at(kind, row, fee_ppm, fee_cap_ppm))?;
        }
        Ok(())
    }
}

/// Full `PancakeSwap` Infinity CL or Bin key as supplied to the protocol router.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct PancakeInfinityPoolKey {
    /// Canonically ordered first currency.
    #[rkyv(with = AddressBytesPodRkyv)]
    pub currency0: AddressBytes,
    /// Canonically ordered second currency.
    #[rkyv(with = AddressBytesPodRkyv)]
    pub currency1: AddressBytes,
    /// Pool hook address.
    #[rkyv(with = AddressBytesPodRkyv)]
    pub hooks: AddressBytes,
    /// Native CL or Bin pool manager address.
    #[rkyv(with = AddressBytesPodRkyv)]
    pub pool_manager: AddressBytes,
    /// Key fee including the dynamic fee flag, as a uint24.
    pub fee: u32,
    /// Packed hook permissions and tick spacing or bin step.
    #[rkyv(with = B256BytesPodRkyv)]
    pub parameters: B256Bytes,
}

/// Full Uniswap v4 singleton `PoolKey` (`SPEC-05 §4.10`).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct UniV4PoolKey {
    /// Currency 0 (`Address::ZERO` represents native ETH).
    #[rkyv(with = AddressBytesPodRkyv)]
    pub currency0: AddressBytes,
    /// Currency 1.
    #[rkyv(with = AddressBytesPodRkyv)]
    pub currency1: AddressBytes,
    /// Fee tier or dynamic-fee flag (`uint24`).
    pub fee: u32,
    /// Tick spacing (`int24`).
    pub tick_spacing: i32,
    /// Hook contract address (`Address::ZERO` if hookless).
    #[rkyv(with = AddressBytesPodRkyv)]
    pub hooks: AddressBytes,
}

/// Singleton pool-manager flavor for [`UniV4SoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SingletonVariant {
    /// Uniswap v4 singleton `PoolManager`.
    #[default]
    UniV4 = 0,
    /// `PancakeSwap` Infinity concentrated-liquidity singleton `CLPoolManager`.
    PancakeInfinityCl = 1,
}

/// Uniswap v4 / `PancakeSwap` Infinity CL singleton `SoA` table pairing full `PoolKey` +
/// [`HookPolicy`] with CLMM tick pages and dynamic-fee bounds.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct UniV4SoA {
    /// Full v4 `PoolKey` per row.
    pub pool_keys: Vec<UniV4PoolKey>,
    /// Mandatory hook safety policy per pool.
    pub hook_policy: Vec<HookPolicy>,
    /// Underlying CLMM state and sparse initialized ticks.
    pub clmm: ClmmSoA,
    /// Optional singleton manager variant; empty defaults to [`SingletonVariant::UniV4`].
    #[serde(default)]
    pub singleton_variant: Vec<SingletonVariant>,
    /// Optional hydrated live `lpFee` in ppm for dynamic-fee (`0x800000`) pools.
    #[serde(default)]
    pub dynamic_lp_fee_ppm: Vec<u32>,
    /// Optional deterministic dynamic-fee upper bound in ppm (`< PPM_DENOMINATOR`).
    #[serde(default)]
    pub fee_cap_ppm: Vec<u32>,
    /// Directional protocol fee in ppm for swaps from token 0 to token 1.
    #[serde(default)]
    pub protocol_fee_01_ppm: Vec<u32>,
    /// Directional protocol fee in ppm for swaps from token 1 to token 0.
    #[serde(default)]
    pub protocol_fee_10_ppm: Vec<u32>,
}

impl UniV4SoA {
    /// Returns the [`SingletonVariant`] for `row`, defaulting to [`SingletonVariant::UniV4`].
    #[must_use]
    pub fn singleton_variant_at(&self, row: usize) -> Option<SingletonVariant> {
        if row >= self.clmm.pool_ids.len() {
            return None;
        }
        if self.singleton_variant.is_empty() {
            Some(SingletonVariant::UniV4)
        } else {
            self.singleton_variant.get(row).copied()
        }
    }

    /// Returns the hydrated live dynamic LP fee in ppm if populated for `row`.
    #[must_use]
    pub fn dynamic_lp_fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.dynamic_lp_fee_ppm.get(row).copied()
    }

    /// Returns the hydrated LP fee in ppm. Static pools use the CLMM fee column.
    #[must_use]
    pub fn live_lp_fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.dynamic_lp_fee_ppm_at(row)
            .filter(|_| {
                self.pool_keys
                    .get(row)
                    .is_some_and(|key| key.fee & 0x0080_0000 != 0)
            })
            .or_else(|| self.clmm.replay_fee_ppm(row))
    }

    /// Returns the conservative LP fee bound in ppm.
    #[must_use]
    pub fn effective_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let mut fee = self.clmm.fee_caps().replay_fee_ppm(row)?;
        if let Some(&dyn_fee) = self.dynamic_lp_fee_ppm.get(row) {
            fee = fee.max(dyn_fee);
        }
        if let Some(&cap) = self.fee_cap_ppm.get(row) {
            fee = fee.max(cap);
        }
        Some(fee)
    }
}

/// Curve `StableSwap` curve generation / composition flavor for [`CurveNgSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CurveStableFlavor {
    /// Curve v1 plain pool (static fee, `A_PRECISION = 1` or `100`).
    V1Plain = 0,
    /// Curve StableSwap-NG (`A_PRECISION = 100`, dynamic `offpeg_fee_multiplier`).
    #[default]
    StableNg = 1,
    /// Curve `MetaPool` pairing a coin with a base pool LP token (`base_pool_id`, `base_virtual_price`).
    MetaPool = 2,
    /// Curve lending / interest-bearing underlying pool (`exchange_underlying`).
    LendingUnderlying = 3,
}

/// Curve `StableSwap` v1 / StableSwap-NG / `MetaPool` / `PancakeSwap` `StableSwap` `SoA` table
/// with flattened multi-coin slices.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct CurveNgSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Curve pool addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Slice range per pool into flattened `balances` and `stored_rates`.
    pub coin_range: Vec<RangeU32>,
    /// Flattened coin balances across all pools.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub balances: Vec<U256Bytes>,
    /// Flattened rate multipliers (`1e18` precision).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub stored_rates: Vec<U256Bytes>,
    /// Initial amplification parameter `A`.
    pub initial_a: Vec<u64>,
    /// Future ramped amplification parameter `A`.
    pub future_a: Vec<u64>,
    /// Initial ramp timestamp.
    pub initial_a_time: Vec<u64>,
    /// Future ramp timestamp.
    pub future_a_time: Vec<u64>,
    /// Base swap fee (`1e10` scale).
    pub fee: Vec<u64>,
    /// Dynamic off-peg fee multiplier (`1e10` scale).
    pub offpeg_fee_multiplier: Vec<u64>,
    /// Admin fee fraction (`1e10` scale).
    pub admin_fee: Vec<u64>,
    /// Optional Curve `StableSwap` flavor per row; empty defaults to [`CurveStableFlavor::StableNg`].
    #[serde(default)]
    pub flavor: Vec<CurveStableFlavor>,
    /// Optional `A_PRECISION` divisor (`1` for v1 unscaled, `100` for NG); empty defaults to `100`.
    #[serde(default)]
    pub a_precision: Vec<u64>,
    /// Optional linked base pool `PoolId` raw `u32` for [`CurveStableFlavor::MetaPool`]
    /// ([`NO_LINKED_POOL`] when none).
    #[serde(default)]
    pub base_pool_id: Vec<u32>,
    /// Optional base pool virtual price (`1e18` WAD) for [`CurveStableFlavor::MetaPool`].
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub base_virtual_price: Vec<U256Bytes>,
    /// Pinned LP token total supply, used when a metapool links to this base pool.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub lp_total_supply: Vec<U256Bytes>,
}

impl CurveNgSoA {
    /// Conservative worst-case fee in ppm for `row` incorporating `offpeg_fee_multiplier`.
    #[must_use]
    pub fn effective_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let fee = self.fee.get(row).copied()?;
        let offpeg = self.offpeg_fee_multiplier.get(row).copied()?;
        curve_fee_to_ppm_ceil(fee, offpeg)
    }

    /// Returns the [`CurveStableFlavor`] for `row`, defaulting to [`CurveStableFlavor::StableNg`].
    #[must_use]
    pub fn flavor_at(&self, row: usize) -> Option<CurveStableFlavor> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.flavor.is_empty() {
            Some(CurveStableFlavor::StableNg)
        } else {
            self.flavor.get(row).copied()
        }
    }

    /// Returns `A_PRECISION` for `row`, defaulting to `100` when the optional column is empty.
    #[must_use]
    pub fn a_precision_at(&self, row: usize) -> Option<u64> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.a_precision.is_empty() {
            Some(100)
        } else {
            self.a_precision.get(row).copied()
        }
    }

    /// Returns the linked base pool [`PoolId`] for `row` if present and `!= NO_LINKED_POOL`.
    #[must_use]
    pub fn base_pool_id_at(&self, row: usize) -> Option<PoolId> {
        self.base_pool_id
            .get(row)
            .copied()
            .filter(|&id| id != NO_LINKED_POOL)
            .map(PoolId)
    }

    /// Returns the base pool virtual price (`1e18` WAD) for `row` if populated.
    #[must_use]
    pub fn base_virtual_price_at(&self, row: usize) -> Option<U256Bytes> {
        self.base_virtual_price.get(row).copied()
    }
}

/// Curve flavor discriminator for [`BalancerSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BalancerFlavor {
    /// Constant-mean weighted pool (Balancer v2/v3 Weighted & `CoW` AMM 0-fee weighted).
    #[default]
    Weighted = 0,
    /// `ComposableStable` / `MetaStable` / v3 `Stable` pool.
    Stable = 1,
    /// Balancer v3 `StableSurge` dynamic surge-fee hook pool.
    StableSurge = 2,
    /// Balancer v3 `ReClamm` virtual-balance concentrated constant-product pool.
    ReClamm = 3,
    /// Native `CoW` AMM `BPool` weighted math with its own fee and input limit.
    CowBPool = 4,
}

/// Balancer v2 / v3 weighted, stable, `StableSurge`, `ReClamm`, and `CoW` AMM `SoA` table with
/// flattened token arrays.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct BalancerSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Slice into the flattened swap tokens' balances, weights and scales.
    /// Composable Stable swaps omit the pool's own BPT from all three columns.
    pub token_range: Vec<RangeU32>,
    /// Flattened token balances.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub balances: Vec<U256Bytes>,
    /// Flattened normalized weights (`1e18` WAD sum = `1e18`). May be empty when
    /// the table has no weighted pools.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub weights_wad: Vec<U256Bytes>,
    /// Flattened token scaling factors (`1e18` WAD).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub scaling_factors: Vec<U256Bytes>,
    /// Swap fee (`1e18` WAD).
    pub swap_fee_wad: Vec<u64>,
    /// Optional stable-pool amplification (`0` for weighted pools).
    pub amplification: Vec<u64>,
    /// Optional Balancer pool flavor; empty infers `Stable` when `amplification > 0`, else `Weighted`.
    #[serde(default)]
    pub flavor: Vec<BalancerFlavor>,
    /// Optional owning Balancer Vault version (`2` or `3`); empty defaults to `3`.
    #[serde(default)]
    pub vault_version: Vec<u8>,
    /// Optional Balancer v2 `bytes32` pool ID; empty defaults to zero bytes.
    #[serde(default)]
    #[rkyv(with = VecPodMap<B256BytesPodRkyv>)]
    pub v2_pool_id: Vec<B256Bytes>,
    /// Optional amplification precision divisor (`1_000` for Balancer `getAmplificationParameter()`);
    /// empty defaults to `1` (legacy unscaled `amplification`).
    #[serde(default)]
    pub amp_precision: Vec<u64>,
    /// Optional Balancer v3 `StableSurge` maximum surge fee (`1e18` WAD).
    #[serde(default)]
    pub max_surge_fee_wad: Vec<u64>,
    /// Optional Balancer v3 `StableSurge` imbalance threshold (`1e18` WAD).
    #[serde(default)]
    pub surge_threshold_wad: Vec<u64>,
    /// Optional Balancer v3 `ReClamm` virtual balance for token 0.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub virtual_balance_0: Vec<U256Bytes>,
    /// Optional Balancer v3 `ReClamm` virtual balance for token 1.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub virtual_balance_1: Vec<U256Bytes>,
}

impl BalancerSoA {
    /// Returns the ceiling-rounded swap fee in ppm for `row`.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.swap_fee_wad
            .get(row)
            .copied()
            .and_then(wad_fee_to_ppm_ceil)
    }

    /// Returns the [`BalancerFlavor`] for `row`, inferring `Stable` vs. `Weighted` from
    /// `amplification` when the optional `flavor` column is omitted.
    #[must_use]
    pub fn flavor_at(&self, row: usize) -> Option<BalancerFlavor> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if !self.flavor.is_empty() {
            return self.flavor.get(row).copied();
        }
        let amp = self.amplification.get(row).copied()?;
        if amp > 0 {
            Some(BalancerFlavor::Stable)
        } else {
            Some(BalancerFlavor::Weighted)
        }
    }

    /// Returns the Balancer Vault version (`2` or `3`) for `row`, defaulting to `3`.
    #[must_use]
    pub fn vault_version_at(&self, row: usize) -> Option<u8> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.vault_version.is_empty() {
            Some(3)
        } else {
            self.vault_version.get(row).copied()
        }
    }

    /// Returns the Balancer v2 `bytes32` pool ID for `row`, if populated.
    #[must_use]
    pub fn v2_pool_id_at(&self, row: usize) -> Option<B256Bytes> {
        self.v2_pool_id.get(row).copied()
    }

    /// Returns the amplification precision divisor for `row`, defaulting to `1` for legacy
    /// unscaled rows when the optional column is omitted.
    #[must_use]
    pub fn amp_precision_at(&self, row: usize) -> Option<u64> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.amp_precision.is_empty() {
            Some(1)
        } else {
            self.amp_precision.get(row).copied()
        }
    }
}

/// Pendle v3/v4 logit AMM market `SoA` table (`SPEC-06 §3.3`).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct PendleLogitSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pendle market addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Total Principal Token reserves in market.
    pub total_pt: Vec<i128>,
    /// Total Standardized Yield reserves in market.
    pub total_sy: Vec<i128>,
    /// Total LP supply.
    pub total_lp: Vec<i128>,
    /// Market maturity Unix timestamp in seconds.
    pub expiry: Vec<u64>,
    /// Logit `scalarRoot` parameter.
    pub scalar_root: Vec<i128>,
    /// Logit `initialAnchor` parameter.
    pub initial_anchor: Vec<i128>,
    /// Logit `lnFeeRateRoot` parameter.
    pub ln_fee_rate_root: Vec<u64>,
    /// Pinned treasury fee percentage (`0..=100`, from `MarketState.reserveFeePercent`).
    pub reserve_fee_percent: Vec<u8>,
    /// Last observed log implied rate.
    pub last_ln_implied_rate: Vec<u64>,
    /// Stored SY/PY exchange index (`1e18`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub py_index_stored: Vec<U256Bytes>,
    /// Last PY index update timestamp.
    pub py_index_last_updated: Vec<u64>,
}

impl PendleLogitSoA {
    /// Returns `true` iff market `row` has reached or passed maturity at `block_timestamp`.
    #[must_use]
    pub fn is_expired_at(&self, row: usize, block_timestamp: u64) -> bool {
        self.expiry
            .get(row)
            .is_none_or(|&exp| exp <= block_timestamp)
    }

    /// Returns the ceiling-rounded fee rate root in ppm for `row`.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.ln_fee_rate_root
            .get(row)
            .copied()
            .and_then(wad_fee_to_ppm_ceil)
    }
}

/// Explicit vault pause state avoiding bool fields in `SoA` tables.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VaultPauseState {
    /// Deposits and redemptions active.
    Active,
    /// Deposits paused; redemptions active.
    DepositsPaused,
    /// Redemptions paused or queued (`ValuationOutcome::Locked`).
    RedemptionsPaused,
    /// Both deposits and redemptions paused.
    FullyPaused,
}

/// Conversion mode discriminator for [`Erc4626EdgeSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WrapperMode {
    /// Standard bidirectional ERC-4626 vault (`deposit` / `redeem`).
    #[default]
    Standard4626 = 0,
    /// Irreversible one-way deposit/mint only (e.g., `cvxCRV` `CrvDepositor`).
    OneWayMintOnly = 1,
    /// Linear fixed/oracle exchange-rate wrapper (e.g., `wstETH`, `rETH`, Balancer v3 buffer).
    LinearRate = 2,
    /// Convex `Booster` / `ConvexWrapper` edge linked to an underlying Curve pool.
    ConvexCurveBooster = 3,
}

/// Directed ERC-4626 / LST / Balancer buffer / Convex conversion edge `SoA` table (`asset <-> share`).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct Erc4626EdgeSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Vault, buffer, LST, or Convex wrapper contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub vault_addresses: Vec<AddressBytes>,
    /// Underlying asset [`TokenId`].
    pub asset_token: Vec<TokenId>,
    /// Receipt share [`TokenId`].
    pub share_token: Vec<TokenId>,
    /// Total underlying assets (`totalAssets()`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub total_assets: Vec<U256Bytes>,
    /// Total share supply (`totalSupply()`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub total_supply: Vec<U256Bytes>,
    /// Instantaneous deposit cap (`maxDeposit()`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub max_deposit: Vec<U256Bytes>,
    /// Instantaneous redeem cap (`maxRedeem()`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub max_redeem: Vec<U256Bytes>,
    /// Entry fee in bps.
    pub entry_fee_bps: Vec<u16>,
    /// Exit / withdrawal fee in bps.
    pub exit_fee_bps: Vec<u16>,
    /// Operational pause state.
    pub pause_state: Vec<VaultPauseState>,
    /// Optional wrapper mode per row; empty defaults to [`WrapperMode::Standard4626`].
    #[serde(default)]
    pub mode: Vec<WrapperMode>,
    /// Optional linked underlying pool `PoolId` raw `u32` (e.g., Curve pool behind Convex);
    /// [`NO_LINKED_POOL`] when none.
    #[serde(default)]
    pub linked_pool_id: Vec<u32>,
    /// Optional Convex `Booster` pool ID (`pid`); `0` when unused.
    #[serde(default)]
    pub booster_pid: Vec<u32>,
}

impl Erc4626EdgeSoA {
    /// Returns the larger of entry and exit fee in ppm for `row`.
    #[must_use]
    pub fn max_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let entry = self.entry_fee_bps.get(row).copied()?;
        let exit = self.exit_fee_bps.get(row).copied()?;
        Some(bps_to_ppm(entry.max(exit)))
    }

    /// Returns the [`WrapperMode`] for `row`, defaulting to [`WrapperMode::Standard4626`].
    #[must_use]
    pub fn mode_at(&self, row: usize) -> Option<WrapperMode> {
        if row >= self.pool_ids.len() {
            return None;
        }
        if self.mode.is_empty() {
            Some(WrapperMode::Standard4626)
        } else {
            self.mode.get(row).copied()
        }
    }

    /// Returns the linked underlying [`PoolId`] for `row` if present and `!= NO_LINKED_POOL`.
    #[must_use]
    pub fn linked_pool_id_at(&self, row: usize) -> Option<PoolId> {
        self.linked_pool_id
            .get(row)
            .copied()
            .filter(|&id| id != NO_LINKED_POOL)
            .map(PoolId)
    }

    /// Returns the hydrated Convex `Booster` pool ID (`pid`) for `row`. Zero is valid.
    #[must_use]
    pub fn booster_pid_at(&self, row: usize) -> Option<u32> {
        self.booster_pid
            .get(row)
            .copied()
            .filter(|&pid| pid != u32::MAX)
    }
}

/// Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG `SoA` table (2-coin or 3-coin volatile
/// invariant with dynamic `price_scale`, `gamma`, and `fee_gamma`).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct CurveCryptoSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Number of coins in each pool (`2` or `3`).
    pub token_count: Vec<u8>,
    /// Slice range per pool into flattened `balances`, `price_scale`, and `precisions`
    /// (`len == token_count`).
    pub coin_range: Vec<RangeU32>,
    /// Flattened raw coin balances across all pools.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub balances: Vec<U256Bytes>,
    /// Flattened coin price scales (`1e18` precision; coin 0 = `1e18`, coin `k >= 1` = `price_scale(k - 1)`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub price_scale: Vec<U256Bytes>,
    /// Flattened decimal precision multipliers (`10^(18 - decimals)`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub precisions: Vec<U256Bytes>,
    /// Hydrated `A()` (Vyper `ANN`, including `N^N * A_MULTIPLIER`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub a: Vec<U256Bytes>,
    /// Curve `CryptoSwap` `gamma` parameter (`1e18` precision).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub gamma: Vec<U256Bytes>,
    /// Cached invariant `D` (`1e18` precision).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub d: Vec<U256Bytes>,
    /// Mid-peg swap fee (`1e10` scale).
    pub mid_fee: Vec<u64>,
    /// Out-of-peg swap fee (`1e10` scale).
    pub out_fee: Vec<u64>,
    /// Dynamic fee transition parameter `fee_gamma` (`1e18` precision).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub fee_gamma: Vec<U256Bytes>,
    /// Admin fee fraction (`1e10` scale).
    pub admin_fee: Vec<u64>,
    /// Ramp end timestamp. An absent column or zero indicates no active A/gamma ramp.
    #[serde(default)]
    pub future_a_gamma_time: Vec<u64>,
}

impl CurveCryptoSoA {
    /// Returns the pinned A/gamma ramp end timestamp, or zero for older rows.
    #[must_use]
    pub fn future_a_gamma_time_at(&self, row: usize) -> u64 {
        self.future_a_gamma_time
            .get(row)
            .copied()
            .unwrap_or_default()
    }

    /// Conservative worst-case fee in ppm for `row` (`max(mid_fee, out_fee)` in `1e10` units).
    #[must_use]
    pub fn effective_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let mid = self.mid_fee.get(row).copied()?;
        let out = self.out_fee.get(row).copied()?;
        curve_fee_to_ppm_ceil(mid.max(out), 0)
    }
}

/// Gyroscope elliptic concentrated-liquidity pool flavor for [`GyroSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GyroFlavor {
    /// 2-CLP concentrated constant product (`sqrt_alpha` in `alpha`, `sqrt_beta` in `beta`).
    Gyro2 = 0,
    /// 3-CLP symmetric 3-token concentrated pool (`root3_alpha` in `alpha`).
    Gyro3 = 1,
    /// E-CLP asymmetric rotated/stretched elliptic pool (`c`, `s`, `alpha`, `beta`, `lambda`, derived constants).
    #[default]
    GyroE = 2,
}

impl GyroFlavor {
    /// Expected coin count for this Gyro flavor (`2` for `Gyro2`/`GyroE`, `3` for `Gyro3`).
    #[must_use]
    pub const fn expected_token_count(self) -> u32 {
        match self {
            Self::Gyro2 | Self::GyroE => 2,
            Self::Gyro3 => 3,
        }
    }
}

/// Gyroscope 2-CLP / 3-CLP / E-CLP `SoA` table (Balancer v2 & v3 Vault backed).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct GyroSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Gyro pool contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Gyro curve flavor (`Gyro2`, `Gyro3`, or `GyroE`).
    pub flavor: Vec<GyroFlavor>,
    /// Slice range per pool into flattened `balances` and `scaling_factors` (`2` or `3`).
    pub token_range: Vec<RangeU32>,
    /// Flattened raw token balances.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub balances: Vec<U256Bytes>,
    /// Flattened token scaling factors (`1e18` WAD).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub scaling_factors: Vec<U256Bytes>,
    /// Swap fee (`1e18` WAD).
    pub swap_fee_wad: Vec<u64>,
    /// Owning Balancer Vault version (`2` or `3`).
    pub vault_version: Vec<u8>,
    /// Balancer v2 `bytes32` pool ID (`B256Bytes::default()` for v3).
    #[rkyv(with = VecPodMap<B256BytesPodRkyv>)]
    pub v2_pool_id: Vec<B256Bytes>,
    /// E-CLP rotation cosine `c` (`1e18` signed fixed-point).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub c: Vec<I256Bytes>,
    /// E-CLP rotation sine `s` (`1e18` signed fixed-point).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub s: Vec<I256Bytes>,
    /// Lower price bound `alpha` (`1e18`; `sqrt_alpha` for `Gyro2`, `root3_alpha` for `Gyro3`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub alpha: Vec<I256Bytes>,
    /// Upper price bound `beta` (`1e18`; `sqrt_beta` for `Gyro2`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub beta: Vec<I256Bytes>,
    /// E-CLP stretching parameter `lambda` (`1e18`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub lambda: Vec<I256Bytes>,
    /// E-CLP derived `tauAlpha.x` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub tau_alpha_x: Vec<I256Bytes>,
    /// E-CLP derived `tauAlpha.y` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub tau_alpha_y: Vec<I256Bytes>,
    /// E-CLP derived `tauBeta.x` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub tau_beta_x: Vec<I256Bytes>,
    /// E-CLP derived `tauBeta.y` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub tau_beta_y: Vec<I256Bytes>,
    /// E-CLP derived `u` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub u: Vec<I256Bytes>,
    /// E-CLP derived `v` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub v: Vec<I256Bytes>,
    /// E-CLP derived `w` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub w: Vec<I256Bytes>,
    /// E-CLP derived `z` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub z: Vec<I256Bytes>,
    /// E-CLP derived `dSq` (`1e38`).
    #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
    pub d_sq: Vec<I256Bytes>,
}

impl GyroSoA {
    /// Returns the ceiling-rounded swap fee in ppm for `row`.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.swap_fee_wad
            .get(row)
            .copied()
            .and_then(wad_fee_to_ppm_ceil)
    }
}

/// Discrete-bin AMM flavor for [`DiscreteBinSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BinFlavor {
    /// Trader Joe / LFJ Liquidity Book v2.0–v2.2 (`bin_id` in `0..2^24`, `2^23` = 1.0).
    #[default]
    LiquidityBook = 0,
    /// Maverick v1 / v2 discrete tick bins (`bin_id` = signed tick, directional fees).
    MaverickV1V2 = 1,
    /// `PancakeSwap` Infinity Bin singleton (`BinPoolManager`, LB-style bins with `pool_key_id`).
    PancakeInfinityBin = 2,
}

/// Sparse hydrated discrete-bin storage shared across [`DiscreteBinSoA`] pools.
///
/// Each pool's hydrated active bin window is stored as a contiguous strictly ascending slice
/// addressed by [`RangeU32`] — zero pointer chasing and deterministic bin walking.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct BinPageStore {
    /// Strictly ascending bin IDs (`0..2^24` for LB/Infinity Bin, signed tick for Maverick).
    pub bin_id: Vec<i32>,
    /// Reserve of token X (token 0) in each bin.
    pub reserve_x: Vec<u128>,
    /// Reserve of token Y (token 1) in each bin.
    pub reserve_y: Vec<u128>,
}

impl BinPageStore {
    /// Appends a sorted slice of `(bin_id, reserve_x, reserve_y)` entries and returns its [`RangeU32`].
    pub fn push_page(&mut self, entries: &[(i32, u128, u128)]) -> Option<RangeU32> {
        let start = u32::try_from(self.bin_id.len()).ok()?;
        let len = u32::try_from(entries.len()).ok()?;
        let _end = start.checked_add(len)?;
        self.bin_id.reserve(entries.len());
        self.reserve_x.reserve(entries.len());
        self.reserve_y.reserve(entries.len());
        for &(id, rx, ry) in entries {
            self.bin_id.push(id);
            self.reserve_x.push(rx);
            self.reserve_y.push(ry);
        }
        Some(RangeU32 { start, len })
    }

    /// Borrows the sorted `(bin_id, reserve_x, reserve_y)` parallel slices for `range`.
    #[must_use]
    pub fn page(&self, range: RangeU32) -> Option<(&[i32], &[u128], &[u128])> {
        let start = usize::try_from(range.start).ok()?;
        let len = usize::try_from(range.len).ok()?;
        let end = start.checked_add(len)?;
        Some((
            self.bin_id.get(start..end)?,
            self.reserve_x.get(start..end)?,
            self.reserve_y.get(start..end)?,
        ))
    }
}

/// Discrete constant-sum bin AMM `SoA` table (Trader Joe / LFJ Liquidity Book v2.0–v2.2,
/// Maverick v1/v2, `PancakeSwap` Infinity Bin).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct DiscreteBinSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract address (or `BinPoolManager` for `PancakeSwap` Infinity Bin).
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Optional 32-byte pool key ID (`PancakeSwap` Infinity Bin; zero for standalone pools).
    #[rkyv(with = VecPodMap<B256BytesPodRkyv>)]
    pub pool_key_id: Vec<B256Bytes>,
    /// Discrete-bin flavor (`LiquidityBook`, `MaverickV1V2`, or `PancakeInfinityBin`).
    pub flavor: Vec<BinFlavor>,
    /// Current active bin ID (`0..2^24` for LB/Infinity Bin, signed tick for Maverick).
    pub active_id: Vec<i32>,
    /// Bin step in bps (LB / Infinity Bin) or tick spacing (Maverick).
    pub bin_step: Vec<u16>,
    /// LB static base fee factor (`baseFactor`).
    pub base_factor: Vec<u16>,
    /// LB variable fee control (`variableFeeControl`).
    pub var_fee_ctl: Vec<u32>,
    /// LB current volatility accumulator (`volatilityAccumulator`).
    pub vol_accum: Vec<u32>,
    /// Directional `A -> B` (`X -> Y`) swap fee in ppm (`1_000_000 = 100%`).
    pub fee_a_in_ppm: Vec<u32>,
    /// Directional `B -> A` (`Y -> X`) swap fee in ppm (`1_000_000 = 100%`).
    pub fee_b_in_ppm: Vec<u32>,
    /// Slice range into [`Self::bins`] covering hydrated active bins in ascending `bin_id` order.
    pub bin_page_range: Vec<RangeU32>,
    /// Shared contiguous hydrated discrete-bin pages.
    pub bins: BinPageStore,
    /// Pinned Liquidity Book index reference stored by the pair.
    #[serde(default)]
    pub id_reference: Vec<i32>,
    /// Pinned Liquidity Book volatility reference.
    #[serde(default)]
    pub volatility_reference: Vec<u32>,
    /// Protocol cap on the Liquidity Book volatility accumulator.
    #[serde(default)]
    pub max_volatility_accumulator: Vec<u32>,
    /// Native `PancakeSwap` Infinity key; other pool families have no value.
    #[serde(default)]
    pub pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
    /// Liquidity Book minimum interval between reference updates, in seconds.
    #[serde(default)]
    pub filter_period: Vec<u16>,
    /// Liquidity Book interval after which the volatility reference resets, in seconds.
    #[serde(default)]
    pub decay_period: Vec<u16>,
    /// Liquidity Book volatility carried into the next update, in basis points.
    #[serde(default)]
    pub reduction_factor: Vec<u16>,
    /// Timestamp of the last Liquidity Book reference update.
    #[serde(default)]
    pub time_of_last_update: Vec<u64>,
    /// Directional protocol fee in ppm for swaps from token 0 to token 1.
    #[serde(default)]
    pub protocol_fee_01_ppm: Vec<u32>,
    /// Directional protocol fee in ppm for swaps from token 1 to token 0.
    #[serde(default)]
    pub protocol_fee_10_ppm: Vec<u32>,
    /// Protocol share of the swap fee, in basis points (LFJ and Maverick).
    #[serde(default)]
    pub protocol_share_bps: Vec<u16>,
}

impl DiscreteBinSoA {
    /// Returns the larger of directional `A -> B` and `B -> A` fees in ppm for `row`.
    #[must_use]
    pub fn max_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let a = self.fee_a_in_ppm.get(row).copied()?;
        let b = self.fee_b_in_ppm.get(row).copied()?;
        Some(a.max(b))
    }
}

/// Proactive / oracle-guided market maker flavor for [`ProactivePmmSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PmmFlavor {
    /// DODO v1 / v2 proactive market maker (DVM / DPP / DSP).
    #[default]
    Dodo = 0,
    /// `WOOFi` sPMM v2.1 synthetic proactive market maker.
    WooFiSpmm = 1,
}

/// Additional base token in a three-token `WooPPV2` row ordered [base, quote, second base].
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct WooFiSecondBase {
    /// Reserve in raw token units.
    #[rkyv(with = U256BytesPodRkyv)]
    pub reserve: U256Bytes,
    /// Raw price as returned by Wooracle.
    #[rkyv(with = U256BytesPodRkyv)]
    pub oracle_price: U256Bytes,
    /// Decimals of the raw oracle price.
    pub oracle_decimals: u8,
    /// Token fee rate in units of 1/100,000.
    pub fee_rate_e5: u16,
    /// Oracle spread in WAD.
    pub spread_e18: u64,
    /// Oracle price impact coefficient in WAD per whole quote token.
    pub coeff_e18: u64,
    /// Maximum permitted gamma in WAD, including zero.
    pub max_gamma_e18: u64,
    /// Maximum notional swap size in raw quote units.
    #[rkyv(with = U256BytesPodRkyv)]
    pub max_notional_swap: U256Bytes,
}

/// Proactive / oracle-guided market maker `SoA` table (DODO DVM/DPP/DSP and `WOOFi` sPMM v2.1).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ProactivePmmSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool / `WooPP` contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// PMM flavor (`Dodo` vs. `WooFiSpmm`).
    pub flavor: Vec<PmmFlavor>,
    /// Current base / token0 reserve (`B`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub reserve0: Vec<U256Bytes>,
    /// Current quote / token1 reserve (`Q`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub reserve1: Vec<U256Bytes>,
    /// DODO guide price in WAD or raw Wooracle price scaled by the oracle decimal column.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub guide_price_e18: Vec<U256Bytes>,
    /// DODO slippage curvature parameter `k` (`1e18`).
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub k_e18: Vec<U256Bytes>,
    /// DODO target base reserve `B0`.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub b0: Vec<U256Bytes>,
    /// DODO target quote reserve `Q0`.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub q0: Vec<U256Bytes>,
    /// DODO inventory state `R` (`0 = ONE`, `1 = ABOVE_ONE`, `2 = BELOW_ONE`).
    pub r_state: Vec<u8>,
    /// LP swap fee rate (`1e18` WAD).
    pub lp_fee_e18: Vec<u64>,
    /// Maintainer / protocol fee rate (`1e18` WAD).
    pub mt_fee_e18: Vec<u64>,
    /// `WOOFi` sPMM oracle spread `s` (`1e18` WAD).
    pub spread_e18: Vec<u64>,
    /// `WOOFi` sPMM price impact coefficient `c` (`1e18` WAD).
    pub coeff_e18: Vec<u64>,
    /// `WOOFi` sPMM maximum price impact cap `maxGamma` (`1e18` WAD).
    pub max_gamma_e18: Vec<u64>,
    /// Decimals of the pinned Wooracle price. An empty column means the price was stored in WAD.
    #[serde(default)]
    pub oracle_decimals: Vec<u8>,
    /// `WooPPV2` token fee rate in units of 1/100,000 (ten units per basis point).
    #[serde(default)]
    pub fee_rate_e5: Vec<u16>,
    /// `WooPPV2` maximum notional trade size in raw quote units.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub max_notional_swap: Vec<U256Bytes>,
    /// Optional second `WOOFi` base. Its token decimals come from the third CSR token.
    #[serde(default)]
    pub woofi_second_base: Vec<Option<WooFiSecondBase>>,
}

impl ProactivePmmSoA {
    /// Returns the total swap fee (`lp_fee + mt_fee`) ceiling-rounded to ppm for `row`.
    #[must_use]
    pub fn total_fee_ppm_at(&self, row: usize) -> Option<u32> {
        if self.flavor.get(row) == Some(&PmmFlavor::WooFiSpmm)
            && let Some(&fee) = self.fee_rate_e5.get(row)
        {
            let max_rate = self
                .woofi_second_base
                .get(row)
                .and_then(Option::as_ref)
                .map_or(fee, |base| fee.max(base.fee_rate_e5));
            return Some(u32::from(max_rate) * 10);
        }
        let lp = self.lp_fee_e18.get(row).copied()?;
        let mt = self.mt_fee_e18.get(row).copied()?;
        wad_fee_to_ppm_ceil(lp.checked_add(mt)?)
    }
}

/// Shifted / virtual-reserve constant-product flavor for [`ShiftedCpSoA`] rows.
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ShiftedFlavor {
    /// Instadapp Fluid DEX smart-collateral / smart-debt shifted constant product.
    #[default]
    FluidDex = 0,
    /// `KyberSwap` Classic DMM amplified virtual reserves.
    KyberDmm = 1,
    /// `SmarDex` fictitious-reserve constant product.
    SmardexFictitious = 2,
    /// Bancor v3 virtual-reserve pool.
    BancorV3 = 3,
    /// Bancor Carbon `DeFi` asymmetric shifted range curve.
    CarbonAsym = 4,
}

/// One Carbon order selling inventory of the token at the corresponding pair index.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct CarbonOrder {
    /// Current sell-side inventory in raw token units.
    pub y: u128,
    /// Inventory at full capacity in raw token units.
    pub z: u128,
    /// Expanded curve parameter A with 48 fractional bits.
    pub a: u128,
    /// Expanded curve parameter B with 48 fractional bits.
    pub b: u128,
}

/// Fluid DEX T1 collateral and debt curves in the core's adjusted 12-decimal units.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct FluidDualCurve {
    /// Collateral imaginary reserve for token0.
    #[rkyv(with = U256BytesPodRkyv)]
    pub col_r0: U256Bytes,
    /// Collateral imaginary reserve for token1.
    #[rkyv(with = U256BytesPodRkyv)]
    pub col_r1: U256Bytes,
    /// Available collateral withdrawal for token0.
    #[rkyv(with = U256BytesPodRkyv)]
    pub col_max_out_0: U256Bytes,
    /// Available collateral withdrawal for token1.
    #[rkyv(with = U256BytesPodRkyv)]
    pub col_max_out_1: U256Bytes,
    /// Debt imaginary reserve for token0.
    #[rkyv(with = U256BytesPodRkyv)]
    pub debt_r0: U256Bytes,
    /// Debt imaginary reserve for token1.
    #[rkyv(with = U256BytesPodRkyv)]
    pub debt_r1: U256Bytes,
    /// Available debt borrow for token0.
    #[rkyv(with = U256BytesPodRkyv)]
    pub debt_max_out_0: U256Bytes,
    /// Available debt borrow for token1.
    #[rkyv(with = U256BytesPodRkyv)]
    pub debt_max_out_1: U256Bytes,
    /// Protocol enablement bits. Zero output caps represent no directional liquidity.
    pub flags: u8,
    /// Share of the swap fee retained as protocol revenue, in whole percent.
    #[serde(default)]
    pub revenue_cut_percent: u8,
}

impl FluidDualCurve {
    /// The collateral curve is enabled.
    pub const COLLATERAL_ENABLED: u8 = 1;
    /// The debt curve is enabled.
    pub const DEBT_ENABLED: u8 = 2;
}

/// Shifted / virtual-reserve constant-product `SoA` table (`(x + v_x)(y + v_y) = k`, output
/// capped by real withdrawable reserves).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ShiftedCpSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses.
    #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
    pub addresses: Vec<AddressBytes>,
    /// Shifted constant-product flavor.
    pub flavor: Vec<ShiftedFlavor>,
    /// Real withdrawable token0 reserve (`x_real`), in token0 atomic units.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub real_r0: Vec<U256Bytes>,
    /// Real withdrawable token1 reserve (`y_real`), in token1 atomic units.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub real_r1: Vec<U256Bytes>,
    /// Virtual token0 shift (`v_x`), in token0 atomic units.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub virtual_r0: Vec<U256Bytes>,
    /// Virtual token1 shift (`v_y`), in token1 atomic units.
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub virtual_r1: Vec<U256Bytes>,
    /// Swap fee for `0 -> 1` in ppm (`1_000_000 = 100%`).
    pub fee_ppm_01: Vec<u32>,
    /// Swap fee for `1 -> 0` in ppm (`1_000_000 = 100%`).
    pub fee_ppm_10: Vec<u32>,
    /// Carbon strategy ID forwarded to execution. Zero or absent is not executable.
    #[serde(default)]
    pub strategy_id: Vec<u64>,
    /// Full-width Carbon strategy ID, which includes the pair ID in the upper 128 bits.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub carbon_strategy_id: Vec<U256Bytes>,
    /// Fluid output limit for token0 in its raw decimals. Zero has no additional cap.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub max_out_0: Vec<U256Bytes>,
    /// Fluid output limit for token1 in its raw decimals. Zero has no additional cap.
    #[serde(default)]
    #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
    pub max_out_1: Vec<U256Bytes>,
    /// Carbon orders in token order, each selling its own token.
    #[serde(default)]
    pub carbon_orders: Vec<Option<[CarbonOrder; 2]>>,
    /// Fluid's two separately capped imaginary reserve curves.
    #[serde(default)]
    pub fluid_curves: Vec<Option<FluidDualCurve>>,
    /// Native `SmarDex` fictitious reserves in token order.
    #[serde(default)]
    #[rkyv(with = VecPodMap<Map<U256PairPodRkyv>>)]
    pub smardex_fictitious: Vec<Option<[U256Bytes; 2]>>,
}

impl ShiftedCpSoA {
    /// Returns the pair of Carbon orders for an executable strategy.
    #[must_use]
    pub fn carbon_orders_at(&self, row: usize) -> Option<[CarbonOrder; 2]> {
        self.carbon_orders.get(row).copied().flatten()
    }

    /// Returns native Fluid curves, when present.
    #[must_use]
    pub fn fluid_curves_at(&self, row: usize) -> Option<FluidDualCurve> {
        self.fluid_curves.get(row).copied().flatten()
    }

    /// Returns the full-width Carbon strategy ID, using the compact column when absent.
    #[must_use]
    pub fn strategy_id_at(&self, row: usize) -> U256 {
        self.carbon_strategy_id.get(row).map_or_else(
            || U256::from(self.strategy_id.get(row).copied().unwrap_or_default()),
            |id| id.to_u256(),
        )
    }

    /// Returns the output limits in token order. Legacy tables use two zero limits.
    /// A partial pair of limit columns has no executable interpretation.
    #[must_use]
    pub fn output_limits_at(&self, row: usize) -> Option<[U256; 2]> {
        if self.max_out_0.is_empty() && self.max_out_1.is_empty() {
            return self.pool_ids.get(row).map(|_| [U256::ZERO; 2]);
        }
        Some([
            self.max_out_0.get(row)?.to_u256(),
            self.max_out_1.get(row)?.to_u256(),
        ])
    }

    /// Returns the larger of `0 -> 1` and `1 -> 0` fees in ppm for `row`.
    #[must_use]
    pub fn max_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let f01 = self.fee_ppm_01.get(row).copied()?;
        let f10 = self.fee_ppm_10.get(row).copied()?;
        Some(f01.max(f10))
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{BlockRef, Chain};

    use super::{
        AeroV2SoA, ClmmSoA, FeeCapViolation, FeeCaps, PPM_DENOMINATOR, SolidlyCurveKind,
        TickWordCoverage,
    };
    use crate::csr::PoolGraphCsr;
    use crate::ids::{
        AddressBytes, CustodyKind, PoolFlags, PoolId, PoolKindTag, PoolLocator, PoolStateError,
        TokenFlags, TokenId, TokenMeta, U256Bytes,
    };
    use crate::snapshot::{PoolBitmaps, PoolSnapshot, PoolSnapshotHeader};

    #[test]
    fn replay_charges_the_cap_when_the_table_records_caps() {
        let caps = FeeCaps::new(&[500, 100], &[3_000, 100]);
        assert_eq!(
            caps.replay_fee_ppm(0),
            Some(3_000),
            "capped row replays at its cap"
        );
        assert_eq!(
            caps.replay_fee_ppm(1),
            Some(100),
            "a static-fee row is capped at its fee"
        );
        assert_eq!(caps.replay_fee_ppm(2), None, "row out of range");
    }

    #[test]
    fn replay_charges_the_pinned_fee_when_the_table_records_no_caps() {
        let caps = FeeCaps::new(&[500, 10_000], &[]);
        assert_eq!(caps.replay_fee_ppm(0), Some(500));
        assert_eq!(caps.replay_fee_ppm(1), Some(10_000));
        assert_eq!(caps.replay_fee_ppm(2), None);
    }

    #[test]
    fn replay_never_charges_less_than_the_pinned_fee() {
        let caps = FeeCaps::new(&[3_000], &[500]);
        assert_eq!(
            caps.replay_fee_ppm(0),
            Some(3_000),
            "a cap below the pinned fee (refused by check) never lowers the replay fee"
        );
    }

    #[test]
    fn a_row_without_its_cap_has_no_replay_fee() {
        let caps = FeeCaps::new(&[500, 500], &[3_000]);
        assert_eq!(caps.replay_fee_ppm(0), Some(3_000));
        assert_eq!(
            caps.replay_fee_ppm(1),
            None,
            "never falls back to the pinned fee"
        );
    }

    #[test]
    fn check_accepts_a_cap_for_every_row_or_for_none() {
        FeeCaps::new(&[500, 3_000], &[500, 10_000])
            .check(PoolKindTag::AeroCl)
            .unwrap();
        FeeCaps::new(&[500, 3_000], &[])
            .check(PoolKindTag::AeroCl)
            .unwrap();
        FeeCaps::new(&[], &[]).check(PoolKindTag::AeroCl).unwrap();
        FeeCaps::new(&[0], &[PPM_DENOMINATOR - 1])
            .check(PoolKindTag::UniV3)
            .unwrap();
    }

    #[test]
    fn check_refuses_a_partial_cap_column() {
        let err = FeeCaps::new(&[500, 3_000], &[3_000])
            .check(PoolKindTag::UniV3)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PoolStateError::FeeCapColumnLength {
                    kind: PoolKindTag::UniV3,
                    caps: 1,
                    pools: 2
                }
            ),
            "{err}"
        );
        assert_eq!(err.to_string(), "uni_v3 records 1 fee caps for 2 pools");
        let err = FeeCaps::new(&[500], &[3_000, 3_000])
            .check(PoolKindTag::UniV3)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PoolStateError::FeeCapColumnLength {
                    caps: 2,
                    pools: 1,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn check_refuses_a_cap_below_the_pinned_fee() {
        let err = FeeCaps::new(&[500, 3_000], &[500, 2_999])
            .check(PoolKindTag::AeroV2)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PoolStateError::FeeCapBelowFee {
                    kind: PoolKindTag::AeroV2,
                    row: 1,
                    fee_cap_ppm: 2_999,
                    fee_ppm: 3_000
                }
            ),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            "aero_v2 row 1: fee cap 2999 ppm is below the pinned fee 3000 ppm"
        );
    }

    #[test]
    fn check_refuses_a_cap_of_100_percent_or_more() {
        for fee_cap_ppm in [PPM_DENOMINATOR, u32::MAX] {
            let err = FeeCaps::new(&[500, 500], &[500, fee_cap_ppm])
                .check(PoolKindTag::UniV4)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    PoolStateError::FeeCapOutOfRange {
                        kind: PoolKindTag::UniV4,
                        row: 1,
                        fee_cap_ppm: cap
                    } if cap == fee_cap_ppm
                ),
                "{err}"
            );
        }
        assert_eq!(
            FeeCaps::new(&[0], &[PPM_DENOMINATOR])
                .check(PoolKindTag::AeroCl)
                .unwrap_err()
                .to_string(),
            "aero_cl row 0: fee cap 1000000 ppm is not below 1000000 ppm"
        );
    }

    #[test]
    fn the_row_rule_checks_the_range_before_the_fee() {
        assert_eq!(FeeCaps::check_cap(500, 500), Ok(500));
        assert_eq!(FeeCaps::check_cap(0, 0), Ok(0));
        assert_eq!(
            FeeCaps::check_cap(0, PPM_DENOMINATOR - 1),
            Ok(PPM_DENOMINATOR - 1)
        );
        assert_eq!(FeeCaps::check_cap(500, 499), Err(FeeCapViolation::BelowFee));
        assert_eq!(
            FeeCaps::check_cap(500, PPM_DENOMINATOR),
            Err(FeeCapViolation::OutOfRange)
        );
        assert_eq!(
            FeeCaps::check_cap(u32::MAX, PPM_DENOMINATOR),
            Err(FeeCapViolation::OutOfRange),
            "a cap of 100 % is out of range whatever the fee"
        );
    }

    #[test]
    fn table_accessors_read_their_own_columns() {
        let clmm = ClmmSoA {
            fee_ppm: vec![500],
            fee_cap_ppm: vec![2_500],
            ..ClmmSoA::default()
        };
        assert_eq!(clmm.replay_fee_ppm(0), Some(500));
        assert_eq!(clmm.fee_caps(), FeeCaps::new(&[500], &[2_500]));
        let solidly = AeroV2SoA {
            fee_ppm: vec![3_000],
            fee_cap_ppm: vec![5_000],
            ..AeroV2SoA::default()
        };
        assert_eq!(solidly.replay_fee_ppm(0), Some(3_000));
        assert_eq!(solidly.fee_caps(), FeeCaps::new(&[3_000], &[5_000]));
    }

    /// Two tokens, one CLMM pool and one Solidly pool, each with a fee cap above its fee.
    fn capped_snapshot() -> PoolSnapshot {
        let token = |byte: u8, decimals: u8| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(byte)),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        };
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locator = |protocol_tag| PoolLocator {
            protocol_tag,
            flags,
            row_index: 0,
        };
        let csr = PoolGraphCsr::build(
            2,
            &[&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]],
            vec![locator(PoolKindTag::AeroCl), locator(PoolKindTag::AeroV2)],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 64_184_800,
            hash: B256::repeat_byte(0x10),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x20),
            timestamp: 1_795_000_000,
        });
        let mut snap =
            PoolSnapshot::new(header, vec![token(0x11, 18), token(0x22, 6)], csr, bitmaps);

        let page = snap
            .aero_cl
            .ticks
            .push_page(&[(-100, 50_000), (100, -50_000)])
            .unwrap();
        snap.aero_cl.pool_ids.push(PoolId(0));
        snap.aero_cl
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x33)));
        snap.aero_cl
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        snap.aero_cl.tick.push(0);
        snap.aero_cl.liquidity.push(1_000_000);
        snap.aero_cl.fee_ppm.push(500);
        snap.aero_cl.fee_cap_ppm.push(4_000);
        snap.aero_cl.tick_spacing.push(100);
        snap.aero_cl.tick_page_range.push(page);
        snap.aero_cl
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-1, 0));

        snap.aero_v2.pool_ids.push(PoolId(1));
        snap.aero_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x44)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(1_000_000u64)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(2_000_000u64)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(10u128.pow(18))));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(10u128.pow(6))));
        snap.aero_v2.fee_ppm.push(3_000);
        snap.aero_v2.fee_cap_ppm.push(10_000);
        snap.validate_invariants().unwrap();
        snap
    }

    #[test]
    fn archive_round_trip_keeps_fee_caps() {
        let snap = capped_snapshot();
        let bytes = snap.to_rkyv_bytes().unwrap();

        let archived = PoolSnapshot::access_archived(&bytes).unwrap();
        let archived_caps = |caps: &[rkyv::rend::u32_le]| -> Vec<u32> {
            caps.iter().map(|cap| cap.to_native()).collect()
        };
        assert_eq!(archived_caps(&archived.aero_cl.fee_cap_ppm), vec![4_000]);
        assert_eq!(archived_caps(&archived.aero_v2.fee_cap_ppm), vec![10_000]);
        assert!(archived.uni_v3.fee_cap_ppm.is_empty());

        let restored = PoolSnapshot::from_rkyv_bytes(&bytes).unwrap();
        assert_eq!(
            restored.aero_cl, snap.aero_cl,
            "CLMM table survives the archive"
        );
        assert_eq!(
            restored.aero_v2, snap.aero_v2,
            "Solidly table survives the archive"
        );
        assert_eq!(
            restored.aero_cl.replay_fee_ppm(0),
            restored.aero_cl.fee_ppm.first().copied()
        );
        assert_eq!(
            restored.aero_v2.replay_fee_ppm(0),
            restored.aero_v2.fee_ppm.first().copied()
        );
        assert_eq!(restored.uni_v3.replay_fee_ppm(0), None);
    }

    #[test]
    fn pod_rkyv_layout_and_wire_bytes_are_bit_identical_to_legacy_arrays() {
        use alloy_primitives::{B256, I256};
        use rkyv::with::Map;
        use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

        use super::pod_rkyv::{
            AddressBytesPodRkyv, ArchivedPodBytes20, ArchivedPodBytes32, ArchivedPodBytes64,
            B256BytesPodRkyv, I256BytesPodRkyv, U256BytesPodRkyv, U256PairPodRkyv, VecPodMap,
        };
        use crate::ids::{B256Bytes, I256Bytes};

        #[derive(Archive, RkyvSerialize, RkyvDeserialize)]
        struct LegacyVectors {
            addrs: Vec<AddressBytes>,
            b256s: Vec<B256Bytes>,
            u256s: Vec<U256Bytes>,
            i256s: Vec<I256Bytes>,
            pairs: Vec<Option<[U256Bytes; 2]>>,
        }

        #[derive(Archive, RkyvSerialize, RkyvDeserialize)]
        struct PodVectors {
            #[rkyv(with = VecPodMap<AddressBytesPodRkyv>)]
            addrs: Vec<AddressBytes>,
            #[rkyv(with = VecPodMap<B256BytesPodRkyv>)]
            b256s: Vec<B256Bytes>,
            #[rkyv(with = VecPodMap<U256BytesPodRkyv>)]
            u256s: Vec<U256Bytes>,
            #[rkyv(with = VecPodMap<I256BytesPodRkyv>)]
            i256s: Vec<I256Bytes>,
            #[rkyv(with = VecPodMap<Map<U256PairPodRkyv>>)]
            pairs: Vec<Option<[U256Bytes; 2]>>,
        }

        assert_eq!(size_of::<ArchivedPodBytes20>(), 20);
        assert_eq!(align_of::<ArchivedPodBytes20>(), 1);
        assert_eq!(size_of::<ArchivedPodBytes32>(), 32);
        assert_eq!(align_of::<ArchivedPodBytes32>(), 1);
        assert_eq!(size_of::<ArchivedPodBytes64>(), 64);
        assert_eq!(align_of::<ArchivedPodBytes64>(), 1);

        let addr_raw: [u8; 20] = core::array::from_fn(|i| u8::try_from(i + 1).unwrap());
        let b256_raw: [u8; 32] = core::array::from_fn(|i| u8::try_from(0xA0 + i).unwrap());
        let u256_a = U256Bytes::from(U256::from_be_bytes::<32>(core::array::from_fn(|i| {
            u8::try_from(0x10 + i).unwrap()
        })));
        let u256_b = U256Bytes::from(U256::MAX);
        let i256_neg = I256Bytes::from(I256::MIN);
        let i256_pos = I256Bytes::from(I256::MAX);

        let legacy = LegacyVectors {
            addrs: vec![AddressBytes(addr_raw), AddressBytes([0xFF; 20])],
            b256s: vec![B256Bytes(b256_raw), B256Bytes::from(B256::ZERO)],
            u256s: vec![u256_a, u256_b],
            i256s: vec![i256_neg, i256_pos],
            pairs: vec![None, Some([u256_a, u256_b])],
        };
        let pod = PodVectors {
            addrs: legacy.addrs.clone(),
            b256s: legacy.b256s.clone(),
            u256s: legacy.u256s.clone(),
            i256s: legacy.i256s.clone(),
            pairs: legacy.pairs.clone(),
        };

        let legacy_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&legacy).unwrap();
        let pod_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&pod).unwrap();
        assert_eq!(
            pod_bytes.as_slice(),
            legacy_bytes.as_slice(),
            "POD SoA rkyv wire encoding must be byte-for-byte identical to legacy [u8; N] layout"
        );

        // Cross-archive decode: legacy-encoded bytes validate and deserialize via PodVectors.
        let archived_pod =
            rkyv::access::<ArchivedPodVectors, rkyv::rancor::Error>(&legacy_bytes).unwrap();
        assert_eq!(archived_pod.addrs.first().unwrap().to_bytes(), addr_raw);
        assert_eq!(
            archived_pod.addrs.first().unwrap().to_address(),
            Address::new(addr_raw)
        );
        assert_eq!(archived_pod.b256s.first().unwrap().to_bytes(), b256_raw);
        assert_eq!(archived_pod.u256s.first().unwrap().to_bytes(), u256_a.0);
        assert_eq!(archived_pod.i256s.first().unwrap().to_bytes(), i256_neg.0);
        let roundtripped: PodVectors =
            rkyv::deserialize::<PodVectors, rkyv::rancor::Error>(archived_pod).unwrap();
        assert_eq!(roundtripped.addrs, legacy.addrs);
        assert_eq!(roundtripped.b256s, legacy.b256s);
        assert_eq!(roundtripped.u256s, legacy.u256s);
        assert_eq!(roundtripped.i256s, legacy.i256s);
        assert_eq!(roundtripped.pairs, legacy.pairs);

        // Truncated buffer still fails bytecheck closed.
        let truncated = pod_bytes
            .get(..pod_bytes.len().saturating_sub(4))
            .unwrap_or_default();
        assert!(rkyv::access::<ArchivedPodVectors, rkyv::rancor::Error>(truncated).is_err());
    }

    #[test]
    fn univ4_pool_key_preserves_exact_legacy_rkyv_wire_bytes() {
        use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

        use super::{ArchivedUniV4PoolKey, UniV4PoolKey};

        #[derive(Archive, RkyvSerialize, RkyvDeserialize)]
        struct LegacyUniV4PoolKey {
            currency0: AddressBytes,
            currency1: AddressBytes,
            fee: u32,
            tick_spacing: i32,
            hooks: AddressBytes,
        }

        assert_eq!(
            size_of::<ArchivedUniV4PoolKey>(),
            size_of::<ArchivedLegacyUniV4PoolKey>()
        );
        assert_eq!(
            align_of::<ArchivedUniV4PoolKey>(),
            align_of::<ArchivedLegacyUniV4PoolKey>()
        );

        let c0 = AddressBytes(core::array::from_fn(|i| u8::try_from(0x10 + i).unwrap()));
        let c1 = AddressBytes(core::array::from_fn(|i| u8::try_from(0x30 + i).unwrap()));
        let hooks = AddressBytes(core::array::from_fn(|i| u8::try_from(0x50 + i).unwrap()));

        let legacy_v4 = vec![LegacyUniV4PoolKey {
            currency0: c0,
            currency1: c1,
            fee: 3_000,
            tick_spacing: 60,
            hooks,
        }];
        let pod_v4 = vec![UniV4PoolKey {
            currency0: c0,
            currency1: c1,
            fee: 3_000,
            tick_spacing: 60,
            hooks,
        }];
        let legacy_v4_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&legacy_v4).unwrap();
        let pod_v4_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&pod_v4).unwrap();
        assert_eq!(pod_v4_bytes.as_slice(), legacy_v4_bytes.as_slice());

        let archived_v4 = rkyv::access::<
            rkyv::vec::ArchivedVec<ArchivedUniV4PoolKey>,
            rkyv::rancor::Error,
        >(&legacy_v4_bytes)
        .unwrap();
        let decoded_v4: Vec<UniV4PoolKey> =
            rkyv::deserialize::<Vec<UniV4PoolKey>, rkyv::rancor::Error>(archived_v4).unwrap();
        assert_eq!(decoded_v4, pod_v4);
    }

    #[test]
    fn pancake_infinity_pool_key_preserves_exact_legacy_rkyv_wire_bytes() {
        use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

        use super::{ArchivedPancakeInfinityPoolKey, PancakeInfinityPoolKey};
        use crate::ids::B256Bytes;

        #[derive(Archive, RkyvSerialize, RkyvDeserialize)]
        struct LegacyPancakeInfinityPoolKey {
            currency0: AddressBytes,
            currency1: AddressBytes,
            hooks: AddressBytes,
            pool_manager: AddressBytes,
            fee: u32,
            parameters: B256Bytes,
        }

        assert_eq!(
            size_of::<ArchivedPancakeInfinityPoolKey>(),
            size_of::<ArchivedLegacyPancakeInfinityPoolKey>()
        );
        assert_eq!(
            align_of::<ArchivedPancakeInfinityPoolKey>(),
            align_of::<ArchivedLegacyPancakeInfinityPoolKey>()
        );

        let c0 = AddressBytes(core::array::from_fn(|i| u8::try_from(0x10 + i).unwrap()));
        let c1 = AddressBytes(core::array::from_fn(|i| u8::try_from(0x30 + i).unwrap()));
        let hooks = AddressBytes(core::array::from_fn(|i| u8::try_from(0x50 + i).unwrap()));
        let mgr = AddressBytes(core::array::from_fn(|i| u8::try_from(0x70 + i).unwrap()));
        let params = B256Bytes(core::array::from_fn(|i| u8::try_from(0x90 + i).unwrap()));

        let legacy_inf = vec![
            None,
            Some(LegacyPancakeInfinityPoolKey {
                currency0: c0,
                currency1: c1,
                hooks,
                pool_manager: mgr,
                fee: 500,
                parameters: params,
            }),
        ];
        let pod_inf = vec![
            None,
            Some(PancakeInfinityPoolKey {
                currency0: c0,
                currency1: c1,
                hooks,
                pool_manager: mgr,
                fee: 500,
                parameters: params,
            }),
        ];
        let legacy_inf_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&legacy_inf).unwrap();
        let pod_inf_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&pod_inf).unwrap();
        assert_eq!(pod_inf_bytes.as_slice(), legacy_inf_bytes.as_slice());

        let archived_inf = rkyv::access::<
            rkyv::vec::ArchivedVec<rkyv::option::ArchivedOption<ArchivedPancakeInfinityPoolKey>>,
            rkyv::rancor::Error,
        >(&legacy_inf_bytes)
        .unwrap();
        let decoded_inf: Vec<Option<PancakeInfinityPoolKey>> = rkyv::deserialize::<
            Vec<Option<PancakeInfinityPoolKey>>,
            rkyv::rancor::Error,
        >(archived_inf)
        .unwrap();
        assert_eq!(decoded_inf, pod_inf);
    }
}
