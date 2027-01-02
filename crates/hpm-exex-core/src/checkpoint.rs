//! Shared `rkyv 0.8.18` (`bytecheck`) checkpoint, snapshot publication, discovery, risk-signal,
//! and bi-directional watchlist IPC schemas locked verbatim across `SPEC-14`, `SPEC-15`, and
//! `ADR-030`.
//!
//! Zero `dyn`, zero `unsafe`, zero floating-point fields, zero custody reachability.

#![expect(
    clippy::exhaustive_enums,
    reason = "closed ExEx checkpoint and IPC wire ontologies and rkyv Archive-generated mirror enums"
)]
#![expect(
    missing_docs,
    reason = "rkyv 0.8 Archive derive generates undocumented Resolver enum struct-variant fields alongside documented public types"
)]

use hpm_domain::AlertSeverity;
use hpm_pool_state::{AddressBytes, B256Bytes, PoolSnapshot, U256Bytes};
use rkyv::rancor::{Error as RkyvError, Strategy};
use rkyv::ser::Serializer;
use rkyv::ser::allocator::SubAllocator;
use rkyv::ser::writer::Buffer;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::error::ExExCoreError;
use crate::ipc::{INDEXER_LANE_BULK, INDEXER_LANE_PRIORITY};

/// Domain separator for [`BlockStateDeltaHeader::compute_payload_blake3`].
const BLOCK_DELTA_BLAKE3_DOMAIN: &[u8] = b"hpm.exex.block_delta.v1";

/// Upper-bound out-of-line archived bytes for a `String` in `rkyv 0.8` (strings `<= 8` bytes are
/// stored inline inside `ArchivedString`; longer strings precede the root plus <= 8 B alignment).
#[inline]
const fn out_of_line_str_cap(s: &str) -> usize {
    if s.len() <= 8 {
        0
    } else {
        s.len().saturating_add(8)
    }
}

/// Upper-bound out-of-line archived bytes for an `Option<String>` in `rkyv 0.8`.
#[inline]
const fn out_of_line_opt_str_cap(s: Option<&str>) -> usize {
    match s {
        Some(v) => out_of_line_str_cap(v),
        None => 0,
    }
}

/// Aligns `n` up to a 16-byte boundary with saturating arithmetic (matching `AlignedVec<16>`).
#[inline]
const fn align_up_16(n: usize) -> usize {
    let rem = n & 15;
    if rem == 0 {
        n
    } else {
        n.saturating_add(16usize.saturating_sub(rem))
    }
}

#[inline]
fn serialize_no_scratch_to_aligned<T>(
    value: &T,
    capacity: usize,
    label: &str,
) -> Result<AlignedVec<16>, ExExCoreError>
where
    T: RkyvSerialize<Strategy<Serializer<AlignedVec<16>, (), ()>, RkyvError>>,
{
    let mut serializer = Serializer::new(AlignedVec::<16>::with_capacity(capacity), (), ());
    rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
        .map_err(|err| ExExCoreError::Bytecheck(format!("serialize {label}: {err}")))?;
    Ok(serializer.into_writer())
}

#[inline]
fn serialize_no_scratch_into_aligned<T>(
    value: &T,
    dst: &mut AlignedVec<16>,
    capacity: usize,
    label: &str,
) -> Result<(), ExExCoreError>
where
    T: for<'a> RkyvSerialize<Strategy<Serializer<&'a mut AlignedVec<16>, (), ()>, RkyvError>>,
{
    dst.clear();
    if dst.capacity() < capacity {
        dst.reserve(capacity);
    }
    let mut serializer = Serializer::new(&mut *dst, (), ());
    rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
        .map(|_| ())
        .map_err(|err| ExExCoreError::Bytecheck(format!("serialize {label}: {err}")))
}

#[inline]
fn serialize_zst_vec_to_aligned<T>(
    value: &T,
    capacity: usize,
    label: &str,
) -> Result<AlignedVec<16>, ExExCoreError>
where
    T: for<'a> RkyvSerialize<Strategy<Serializer<AlignedVec<16>, SubAllocator<'a>, ()>, RkyvError>>,
{
    let mut serializer = Serializer::new(
        AlignedVec::<16>::with_capacity(capacity),
        SubAllocator::empty(),
        (),
    );
    rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
        .map_err(|err| ExExCoreError::Bytecheck(format!("serialize {label}: {err}")))?;
    Ok(serializer.into_writer())
}

#[inline]
fn serialize_zst_vec_into_aligned<T>(
    value: &T,
    dst: &mut AlignedVec<16>,
    capacity: usize,
    label: &str,
) -> Result<(), ExExCoreError>
where
    T: for<'a, 'b> RkyvSerialize<
        Strategy<Serializer<&'a mut AlignedVec<16>, SubAllocator<'b>, ()>, RkyvError>,
    >,
{
    dst.clear();
    if dst.capacity() < capacity {
        dst.reserve(capacity);
    }
    let mut serializer = Serializer::new(&mut *dst, SubAllocator::empty(), ());
    rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
        .map(|_| ())
        .map_err(|err| ExExCoreError::Bytecheck(format!("serialize {label}: {err}")))
}

#[inline]
fn serialize_fixed_into_stack<'a, T, const N: usize>(
    value: &T,
    dst: &'a mut [u8; N],
    label: &str,
) -> Result<&'a [u8], ExExCoreError>
where
    T: for<'b> RkyvSerialize<Strategy<Serializer<Buffer<'b>, (), ()>, RkyvError>>,
{
    let mut serializer = Serializer::new(Buffer::from(dst.as_mut_slice()), (), ());
    rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
        .map_err(|err| ExExCoreError::Bytecheck(format!("serialize {label}: {err}")))?;
    let written = serializer.into_writer().len();
    dst.get(..written).ok_or_else(|| {
        ExExCoreError::Bytecheck(format!("serialized {label} length exceeds ARCHIVED_LEN"))
    })
}

#[expect(
    missing_debug_implementations,
    reason = "rkyv Archive derive generates internal unit Resolver structs for POD mirrors"
)]
mod pod_rkyv {
    use core::marker::PhantomData;

    use hpm_pool_state::{AddressBytes, B256Bytes};
    use rkyv::rancor::Fallible;
    use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
    use rkyv::{Archive, Place, Serialize as RkyvSerialize};

    /// Binary-tree `#[repr(C)]` POD building blocks (`align = 1`, zero array loops).
    ///
    /// `bytecheck-0.8.3`'s blanket `CheckBytes` for `[T; N]` emits a `0..N` element loop that
    /// exceeds LLVM's loop-unroll threshold for 20-byte (`AddressBytes`) and 32-byte
    /// (`B256Bytes`) payloads inside `ArchivedVec`, leaving `O(N * 20)` / `O(N * 32)` validation
    /// loops on every `rkyv::access`. Nested 2-field `#[repr(C)]` tuples preserve bit-for-bit
    /// identical `rkyv` wire layout while folding every level bottom-up to `Ok(())`.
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

    /// Wire-identical `#[repr(C)]` 20-byte (`align = 1`) POD archived representation for
    /// [`AddressBytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes20, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes20(Bytes16, Bytes4);

    /// Wire-identical `#[repr(C)]` 32-byte (`align = 1`) POD archived representation for
    /// [`B256Bytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes32, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes32(Bytes16, Bytes16);

    #[inline]
    const fn unpack_a4(v: ArchivedBytes4) -> [u8; 4] {
        let ArchivedBytes4(ArchivedBytes2(b0, b1), ArchivedBytes2(b2, b3)) = v;
        [b0, b1, b2, b3]
    }

    #[inline]
    const fn unpack_a8(v: ArchivedBytes8) -> [u8; 8] {
        let [b0, b1, b2, b3] = unpack_a4(v.0);
        let [b4, b5, b6, b7] = unpack_a4(v.1);
        [b0, b1, b2, b3, b4, b5, b6, b7]
    }

    #[inline]
    const fn unpack_a16(v: ArchivedBytes16) -> [u8; 16] {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = unpack_a8(v.0);
        let [b8, b9, b10, b11, b12, b13, b14, b15] = unpack_a8(v.1);
        [
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
        ]
    }

    impl ArchivedPodBytes20 {
        /// Reads the archived 20-byte address payload in identical byte order without branches.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 20] {
            let [
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                b8,
                b9,
                b10,
                b11,
                b12,
                b13,
                b14,
                b15,
            ] = unpack_a16(self.0);
            let [b16, b17, b18, b19] = unpack_a4(self.1);
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
                b18, b19,
            ]
        }

        /// Decodes this archived 20-byte payload into [`AddressBytes`].
        #[inline]
        #[must_use]
        pub const fn to_address_bytes(self) -> AddressBytes {
            AddressBytes(self.to_bytes())
        }
    }

    impl ArchivedPodBytes32 {
        /// Reads the archived 32-byte hash payload in identical byte order without branches.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 32] {
            let [
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                b8,
                b9,
                b10,
                b11,
                b12,
                b13,
                b14,
                b15,
            ] = unpack_a16(self.0);
            let [
                b16,
                b17,
                b18,
                b19,
                b20,
                b21,
                b22,
                b23,
                b24,
                b25,
                b26,
                b27,
                b28,
                b29,
                b30,
                b31,
            ] = unpack_a16(self.1);
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
                b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
            ]
        }

        /// Decodes this archived 32-byte payload into [`B256Bytes`].
        #[inline]
        #[must_use]
        pub const fn to_b256_bytes(self) -> B256Bytes {
            B256Bytes(self.to_bytes())
        }
    }

    /// Infallible element decoding trait for zero-`unsafe` wire-identical POD slice adapters.
    pub trait PodElem<O>: Archive + Sized {
        fn decode(archived: &Self::Archived) -> O;
    }

    impl PodElem<AddressBytes> for RawBytes20 {
        #[inline]
        fn decode(a: &Self::Archived) -> AddressBytes {
            a.to_address_bytes()
        }
    }

    impl PodElem<B256Bytes> for RawBytes32 {
        #[inline]
        fn decode(a: &Self::Archived) -> B256Bytes {
            a.to_b256_bytes()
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

    /// Marker trait for adapters whose `Archived` wire layout is bit-for-bit identical to
    /// `<O as Archive>::Archived`, letting [`VecPodMap`] delegate serialization to
    /// `ArchivedVec::serialize_from_slice` with zero `unsafe`, zero serialization regression, and
    /// infallible `TrustedLen` slice decoding.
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

        fn decode_elem(archived: &Self::Archived) -> O;
    }

    impl<P: PodElem<O>, O: Archive> WireIdenticalPod<O> for PodElemRkyv<P> {
        #[inline]
        fn decode_elem(archived: &Self::Archived) -> O {
            P::decode(archived)
        }
    }

    /// Zero-scratch, wire-identical `rkyv::with` adapter for `Vec<O>`.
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
        O: Archive,
        A: WireIdenticalPod<O>,
        D: Fallible + ?Sized,
    {
        #[inline]
        fn deserialize_with(
            field: &rkyv::vec::ArchivedVec<A::Archived>,
            _deserializer: &mut D,
        ) -> Result<Vec<O>, D::Error> {
            Ok(field.as_slice().iter().map(A::decode_elem).collect())
        }
    }
}

pub use pod_rkyv::{ArchivedPodBytes20, ArchivedPodBytes32};
use pod_rkyv::{PodElemRkyv, RawBytes20, RawBytes32, VecPodMap};

/// Unified durable `ExEx` checkpoint committed atomically in `redb` (`Durability::Immediate`)
/// strictly BEFORE emitting `ExExEvent::FinishedHeight` (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ExExCheckpoint {
    /// Numeric EVM chain ID (`1`, `10`, `8453`, `42161`).
    pub chain_id: u64,
    /// Last durably processed canonical block number.
    pub block_number: u64,
    /// Last durably processed canonical block hash.
    pub block_hash: B256Bytes,
    /// Parent hash of [`Self::block_hash`].
    pub parent_hash: B256Bytes,
    /// State root of [`Self::block_hash`].
    pub state_root: B256Bytes,
    /// Monotonic reorg epoch incremented on every `CanonicalReorged` / `CanonicalReverted`.
    pub reorg_epoch: u64,
    /// Monotonic `redb` WAL generation counter.
    pub wal_generation: u64,
    /// Last height emitted to Reth's `ExExEvent::FinishedHeight` pruning barrier.
    pub finished_height: u64,
    /// Relative or absolute path of the latest crash-atomic `.rkyv` snapshot file.
    pub rkyv_snapshot_file: String,
    /// Last acknowledged [`SentinelWatchlistSync`] revision.
    pub watchlist_revision: u64,
}

impl ExExCheckpoint {
    /// Returns a conservative 16-byte-aligned byte capacity sufficient to archive this checkpoint
    /// in a single allocation without growth reallocations.
    #[must_use]
    pub const fn rkyv_capacity_hint(&self) -> usize {
        align_up_16(
            size_of::<ArchivedExExCheckpoint>()
                .saturating_add(out_of_line_str_cap(self.rkyv_snapshot_file.as_str()))
                .saturating_add(16),
        )
    }

    /// Serializes this checkpoint with `rkyv 0.8.18` directly into an exact-capacity 16-byte
    /// aligned [`AlignedVec<16>`] with zero `Arena` scratch allocation and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let mut serializer = Serializer::new(
            AlignedVec::<16>::with_capacity(self.rkyv_capacity_hint()),
            (),
            (),
        );
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::WalOrCheckpointCorrupt(format!("serialize checkpoint: {err}"))
        })?;
        Ok(serializer.into_writer())
    }

    /// Serializes this checkpoint into a caller-owned reusable [`AlignedVec<16>`] with zero heap
    /// allocations once `dst` has sufficient capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) if serialization fails.
    pub fn encode_rkyv_into(&self, dst: &mut AlignedVec<16>) -> Result<(), ExExCoreError> {
        let cap = self.rkyv_capacity_hint();
        dst.clear();
        if dst.capacity() < cap {
            dst.reserve(cap);
        }
        let mut serializer = Serializer::new(&mut *dst, (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer)
            .map(|_| ())
            .map_err(|err| {
                ExExCoreError::WalOrCheckpointCorrupt(format!("serialize checkpoint: {err}"))
            })
    }

    /// Validates (`bytecheck`) and deserializes an [`ExExCheckpoint`] from `rkyv` bytes,
    /// decoding zero-copy without copying into a fresh `AlignedVec<16>` when already 16-byte aligned.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) if validation fails.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        let archived = rkyv::access::<ArchivedExExCheckpoint, RkyvError>(bytes).map_err(|err| {
            ExExCoreError::WalOrCheckpointCorrupt(format!("checkpoint bytecheck failed: {err}"))
        })?;
        rkyv::deserialize::<Self, RkyvError>(archived).map_err(|err| {
            ExExCoreError::WalOrCheckpointCorrupt(format!("checkpoint deserialize failed: {err}"))
        })
    }
}

/// Versioned header emitted on every immutable `SPEC-15` snapshot publication (`PoolSnapshot` v8).
/// Locked 1:1 with `SPEC-14 §5.2` and `SPEC-15 §5.2`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PublishedSnapshotHeader {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height at which the snapshot was materialized.
    pub block_number: u64,
    /// Canonical block hash at which the snapshot was materialized.
    pub block_hash: B256Bytes,
    /// Parent block hash for continuity checks.
    pub parent_hash: B256Bytes,
    /// Block state root.
    pub state_root: B256Bytes,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Monotonic published snapshot generation.
    pub generation: u64,
    /// Must equal [`PoolSnapshot::FORMAT_VERSION`] (`8`).
    pub format_version: u32,
    /// BLAKE3 integrity digest of the serialized `PoolSnapshot` archive at
    /// [`Self::rkyv_snapshot_path`].
    pub pool_snapshot_blake3: B256Bytes,
    /// Crash-atomic `.rkyv` snapshot path (`/run/hpm/snapshots/<chain>-<generation>.rkyv`),
    /// read safely via `PoolSnapshot::read_aligned_file` + `PoolSnapshot::access_archived`
    /// (zero `unsafe` `mmap`).
    pub rkyv_snapshot_path: String,
    /// Optional crash-atomic `.rkyv` path for the paired `BridgeStateSnapshot`.
    pub bridge_snapshot_path: Option<String>,
    /// Optional crash-atomic `.rkyv` path for the paired `ProtocolStateSnapshot`.
    pub protocol_snapshot_path: Option<String>,
}

impl PublishedSnapshotHeader {
    /// Returns a conservative 16-byte-aligned byte capacity sufficient to archive this header in a
    /// single allocation without growth reallocations.
    #[must_use]
    pub fn rkyv_capacity_hint(&self) -> usize {
        align_up_16(
            size_of::<ArchivedPublishedSnapshotHeader>()
                .saturating_add(out_of_line_str_cap(&self.rkyv_snapshot_path))
                .saturating_add(out_of_line_opt_str_cap(
                    self.bridge_snapshot_path.as_deref(),
                ))
                .saturating_add(out_of_line_opt_str_cap(
                    self.protocol_snapshot_path.as_deref(),
                ))
                .saturating_add(16),
        )
    }

    /// Serializes this header with `rkyv 0.8.18` directly into a pre-sized [`AlignedVec<16>`]
    /// without `Arena` scratch allocation or `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_no_scratch_to_aligned(self, self.rkyv_capacity_hint(), "PublishedSnapshotHeader")
    }

    /// Serializes this header into a caller-owned reusable [`AlignedVec<16>`] with zero heap
    /// allocations once `dst` has sufficient capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into(&self, dst: &mut AlignedVec<16>) -> Result<(), ExExCoreError> {
        serialize_no_scratch_into_aligned(
            self,
            dst,
            self.rkyv_capacity_hint(),
            "PublishedSnapshotHeader",
        )
    }

    /// Verifies that [`Self::format_version`] equals [`PoolSnapshot::FORMAT_VERSION`] (`8`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) on version mismatch.
    pub fn validate_format_version(&self) -> Result<(), ExExCoreError> {
        if self.format_version != PoolSnapshot::FORMAT_VERSION {
            return Err(ExExCoreError::WalOrCheckpointCorrupt(format!(
                "unsupported PoolSnapshot format_version {}, expected {}",
                self.format_version,
                PoolSnapshot::FORMAT_VERSION
            )));
        }
        Ok(())
    }
}

/// Trust classification preventing unknown heuristic pools from poisoning automated routing
/// (`SPEC-14 §5.2`, `SPEC-15 §3.1 & §5.2`).
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum DiscoveryTrustTier {
    /// Factory/contract bytecode-pinned in `contracts/manifest.toml` (eligible for `active_pools`).
    ManifestPinned = 0,
    /// Enumerated from a live-RPC-verified factory in `hpm_protocols::amm_registry::AMM_VENUES`.
    RegistryVerified = 1,
    /// Discovered via Tier-2 `CREATE`/`CREATE2` bytecode fingerprinting (analytics/discovery only;
    /// NEVER admitted to `PoolBitmaps::active_pools` without explicit pin/allowlist).
    UnverifiedHeuristic = 2,
}

impl DiscoveryTrustTier {
    /// Alias for [`Self::ManifestPinned`] (manifest-pinned bytecode provenance).
    pub const VERIFIED_MANIFEST: Self = Self::ManifestPinned;

    /// Alias for [`Self::RegistryVerified`] (verified protocol factory provenance).
    pub const VERIFIED_FACTORY: Self = Self::RegistryVerified;

    /// Returns `true` iff entities at this trust tier may be admitted to `PoolBitmaps::active_pools`
    /// once safety checks (`E3033`/`E3034`/`HOOK_SAFE`) pass.
    #[must_use]
    pub const fn is_routing_eligible(self) -> bool {
        !matches!(self, Self::UnverifiedHeuristic)
    }
}

/// Bridge contract role classification carried inside [`DiscoveredEntityKind::BridgeContract`]
/// (`SPEC-15 §5.3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BridgeContractRole {
    /// Canonical L1 rollup portal (`OptimismPortal`, `DelayedInbox`/`Bridge`).
    CanonicalPortal = 0,
    /// Canonical standard/gateway bridge (`L1StandardBridge`, `L2StandardBridge`, `L1GatewayRouter`).
    CanonicalBridge = 1,
    /// Liquidity/intent spoke or router (`Across SpokePool`, `CCIP Router`, `EverclearSpoke`,
    /// `RelayRouter`).
    SpokeOrRouter = 2,
    /// Burn/mint token messenger (`CCTP TokenMessengerV2`).
    TokenMessenger = 3,
    /// Cross-domain message transmitter/endpoint (`CCTP MessageTransmitterV2`, `LayerZero EndpointV2`).
    MessageTransmitter = 4,
    /// Liquidity pool (`StargatePool`, `Across HubPool`).
    LiquidityPool = 5,
    /// Warp route or interchain security module (`Hyperlane Mailbox` / `ISM` / `NTT`).
    WarpRouteOrIsm = 6,
}

/// Rich discovered entity classification shared by `hpm-exex-indexer` provenance tables and
/// downstream consumers (`SPEC-15 §5.3`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum DiscoveredEntityKind {
    /// Discovered AMM / DEX liquidity pool across all 14 `PoolKindTag` partitions / 29 wire ABIs.
    AmmPool {
        /// Pool contract (or singleton manager) address.
        address: AddressBytes,
        /// Optional singleton pool identifier (Uniswap v4 / Balancer / `PancakeSwap` Infinity).
        singleton_pool_id: Option<B256Bytes>,
        /// Encoded `hpm_pool_state::PoolKindTag` discriminant.
        pool_kind_tag: u8,
        /// Encoded `hpm_domain::SwapWireAbi` discriminant.
        wire_abi: u8,
        /// Ordered constituent ERC-20 / native asset addresses.
        #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes20>>)]
        tokens: Vec<AddressBytes>,
        /// Anti-honeypot trust tier (`UnverifiedHeuristic` quarantined from `active_pools`).
        trust_tier: DiscoveryTrustTier,
    },
    /// Discovered canonical or liquidity/messaging bridge contract.
    BridgeContract {
        /// Encoded bridge protocol identifier tag.
        protocol_tag: u8,
        /// Bridge contract address.
        address: AddressBytes,
        /// Structural role of the bridge contract.
        role: BridgeContractRole,
    },
    /// Discovered lending market (Aave v3/v4, Morpho Blue, Compound v2/v3, Euler v2).
    LendingMarket {
        /// Encoded `hpm_domain::ProtocolId` tag.
        protocol_id: u8,
        /// Pool / Comet / `EVault` / Morpho contract address.
        market_address: AddressBytes,
        /// Optional isolated market identifier (e.g., Morpho Blue `Id`).
        market_id: Option<B256Bytes>,
        /// Collateral asset address.
        collateral_asset: AddressBytes,
        /// Borrow/debt asset address.
        debt_asset: AddressBytes,
    },
    /// Discovered ERC-4626, Convex, or Makina vault contract.
    VaultContract {
        /// Vault contract address.
        address: AddressBytes,
        /// Underlying asset address (`asset()`).
        underlying_asset: AddressBytes,
        /// Share token address (equal to `address` for standard ERC-4626).
        share_token: AddressBytes,
    },
    /// Discovered price oracle feed (Chainlink, Pyth, Chronicle, CLMM TWAP).
    OracleFeed {
        /// Oracle contract address.
        address: AddressBytes,
        /// Optional feed identifier (e.g., Pyth `bytes32` feed ID).
        feed_id: Option<B256Bytes>,
        /// Base asset priced by this oracle.
        base_asset: AddressBytes,
        /// Quote asset / numeraire of this oracle.
        quote_asset: AddressBytes,
    },
    /// Discovered governance timelock, access-control admin, or Safe guard controller.
    GovernanceOrTimelock {
        /// Timelock or controller contract address.
        address: AddressBytes,
        /// Observed minimum execution delay in seconds (`0` if immediate).
        min_delay_secs: u64,
    },
}

impl DiscoveredEntityKind {
    /// Returns the canonical compact numeric `kind_tag` paired with [`DiscoveredEntityEvent`].
    #[must_use]
    pub const fn kind_tag(&self) -> u16 {
        match self {
            Self::AmmPool { .. } => 1,
            Self::BridgeContract { .. } => 2,
            Self::LendingMarket { .. } => 3,
            Self::VaultContract { .. } => 4,
            Self::OracleFeed { .. } => 5,
            Self::GovernanceOrTimelock { .. } => 6,
        }
    }
}

/// Compact `rkyv`-archived discovery notification carried on IPC `lane_id = 1`
/// (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredEntityEvent {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number where the entity was discovered.
    pub block_number: u64,
    /// Canonical block hash where the entity was discovered.
    pub block_hash: B256Bytes,
    /// Deterministic 32-byte unique entity key.
    pub entity_key: B256Bytes,
    /// Primary contract address of the discovered entity.
    pub address: AddressBytes,
    /// Compact entity kind tag matching [`DiscoveredEntityKind::kind_tag`].
    pub kind_tag: u16,
    /// Anti-honeypot trust tier.
    pub trust_tier: DiscoveryTrustTier,
}

impl DiscoveredEntityEvent {
    /// Exact archived byte size of [`DiscoveredEntityEvent`].
    pub const ARCHIVED_LEN: usize = size_of::<ArchivedDiscoveredEntityEvent>();

    /// Serializes this event with `rkyv 0.8.18` directly into stack buffer `dst` with zero heap
    /// allocations, zero `Arena` scratch, and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into<'a>(
        &self,
        dst: &'a mut [u8; Self::ARCHIVED_LEN],
    ) -> Result<&'a [u8], ExExCoreError> {
        serialize_fixed_into_stack(self, dst, "DiscoveredEntityEvent")
    }

    /// Serializes this event into an exact-capacity 16-byte-aligned [`AlignedVec<16>`] with zero
    /// `Arena` scratch allocation or growth reallocations.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_no_scratch_to_aligned(self, Self::ARCHIVED_LEN, "DiscoveredEntityEvent")
    }
}

/// Incremental per-block state delta frame streamed on IPC `lane_id = 1` (`SPEC-14 §5.2`,
/// `SPEC-15 §5.2`).
///
/// Enables long-lived subscribers to update `PoolSnapshot` in-memory and invalidate
/// `HotExitCache` entries in `< 0.5 ms` without re-reading full `.rkyv` files.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BlockStateDeltaHeader {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number for which this delta applies.
    pub block_number: u64,
    /// Canonical block hash for which this delta applies.
    pub block_hash: B256Bytes,
    /// Parent block hash for continuity validation.
    pub parent_hash: B256Bytes,
    /// Monotonic snapshot generation after applying this delta.
    pub generation: u64,
    /// Dense `PoolId` indices mutated in this block (for incremental `HotExitCache` invalidation).
    pub touched_pool_ids: Vec<u32>,
    /// `rkyv`-archived `ReversibleBlockDelta` bytes.
    pub block_delta_rkyv: Vec<u8>,
    /// `rkyv`-archived `ReversibleAuxiliaryDelta` bytes.
    pub aux_delta_rkyv: Vec<u8>,
    /// BLAKE3 integrity digest over the delta payload bytes.
    pub payload_blake3: B256Bytes,
}

impl BlockStateDeltaHeader {
    /// Returns a conservative 16-byte-aligned byte capacity sufficient to archive this delta header
    /// in a single allocation without growth reallocations.
    #[must_use]
    pub const fn rkyv_capacity_hint(&self) -> usize {
        align_up_16(
            size_of::<ArchivedBlockStateDeltaHeader>()
                .saturating_add(self.touched_pool_ids.len().saturating_mul(4))
                .saturating_add(self.block_delta_rkyv.len())
                .saturating_add(self.aux_delta_rkyv.len())
                .saturating_add(48),
        )
    }

    /// Serializes this delta header with `rkyv 0.8.18` directly into a pre-sized [`AlignedVec<16>`]
    /// with zero `Arena` allocation and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_zst_vec_to_aligned(self, self.rkyv_capacity_hint(), "BlockStateDeltaHeader")
    }

    /// Serializes this delta header into a caller-owned reusable [`AlignedVec<16>`] with zero heap
    /// allocations once `dst` has sufficient capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into(&self, dst: &mut AlignedVec<16>) -> Result<(), ExExCoreError> {
        serialize_zst_vec_into_aligned(
            self,
            dst,
            self.rkyv_capacity_hint(),
            "BlockStateDeltaHeader",
        )
    }

    /// Computes the canonical domain-separated BLAKE3 digest over [`Self::block_delta_rkyv`] and
    /// [`Self::aux_delta_rkyv`].
    #[must_use]
    pub fn compute_payload_blake3(&self) -> B256Bytes {
        let mut hasher = blake3::Hasher::new();
        hasher.update(BLOCK_DELTA_BLAKE3_DOMAIN);
        hasher.update(&self.chain_id.to_le_bytes());
        hasher.update(&self.block_number.to_le_bytes());
        hasher.update(&self.block_hash.0);
        let block_len = u64::try_from(self.block_delta_rkyv.len()).unwrap_or(u64::MAX);
        let aux_len = u64::try_from(self.aux_delta_rkyv.len()).unwrap_or(u64::MAX);
        hasher.update(&block_len.to_le_bytes());
        hasher.update(&self.block_delta_rkyv);
        hasher.update(&aux_len.to_le_bytes());
        hasher.update(&self.aux_delta_rkyv);
        B256Bytes(*hasher.finalize().as_bytes())
    }

    /// Verifies that [`Self::payload_blake3`] matches [`Self::compute_payload_blake3`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::IpcFraming`] (`E9007`) if the digest does not match.
    pub fn verify_payload_blake3(&self) -> Result<(), ExExCoreError> {
        let computed = self.compute_payload_blake3();
        if computed != self.payload_blake3 {
            return Err(ExExCoreError::IpcFraming(format!(
                "BlockStateDeltaHeader payload_blake3 mismatch: expected {}, computed {}",
                self.payload_blake3, computed
            )));
        }
        Ok(())
    }
}

/// `rkyv`-archived risk severity carried on IPC `lane_id = 0` (mapped to
/// [`hpm_domain::AlertSeverity`] at the `hpm-api` / CLI boundary).
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum RiskSeverity {
    /// Informational telemetry.
    Info = 0,
    /// Non-blocking warning requiring monitoring.
    Warning = 1,
    /// High-priority risk signal requiring immediate Sentinel evaluation.
    High = 2,
    /// Critical security mutation (e.g., `E3032`/`E3033`/`E3034`, pause, oracle break).
    Critical = 3,
}

impl From<RiskSeverity> for AlertSeverity {
    fn from(value: RiskSeverity) -> Self {
        match value {
            RiskSeverity::Info => Self::Info,
            RiskSeverity::Warning => Self::Warning,
            RiskSeverity::High | RiskSeverity::Critical => Self::Critical,
        }
    }
}

/// High-priority structural/admin risk alert emitted on dedicated IPC `lane_id = 0` from
/// `ExEx` #2 (`SPEC-15`) -> `ExEx` #1 (`SPEC-14`). Locked 1:1 across both specs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolRiskSignal {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number where the risk event occurred.
    pub block_number: u64,
    /// Canonical block hash where the risk event occurred.
    pub block_hash: B256Bytes,
    /// Transaction hash that triggered the risk event.
    pub tx_hash: B256Bytes,
    /// Zero-based index of the transaction within the block.
    pub tx_index: u32,
    /// Classified alert severity.
    pub severity: RiskSeverity,
    /// Structured risk event payload.
    pub kind: ProtocolRiskKind,
}

impl ProtocolRiskSignal {
    /// Returns a conservative 16-byte-aligned byte capacity sufficient to archive this risk signal
    /// in a single allocation without growth reallocations.
    #[must_use]
    pub const fn rkyv_capacity_hint(&self) -> usize {
        let extra = match &self.kind {
            ProtocolRiskKind::DiamondFacetCut {
                affected_selectors, ..
            } => affected_selectors.len().saturating_mul(4).saturating_add(8),
            ProtocolRiskKind::ProxyImplementationChanged { .. }
            | ProtocolRiskKind::BeaconImplementationChanged { .. }
            | ProtocolRiskKind::ProtocolPausedOrCapChanged { .. }
            | ProtocolRiskKind::GovernanceTimelockEvent { .. }
            | ProtocolRiskKind::OracleAnomaly { .. }
            | ProtocolRiskKind::BridgeRiskStateChanged { .. }
            | ProtocolRiskKind::MetamorphicOrSelfdestructDetected { .. }
            | ProtocolRiskKind::UnexpectedEip7702Delegation { .. } => 0,
        };
        align_up_16(
            size_of::<ArchivedProtocolRiskSignal>()
                .saturating_add(extra)
                .saturating_add(16),
        )
    }

    /// Serializes this risk signal with `rkyv 0.8.18` directly into a pre-sized [`AlignedVec<16>`]
    /// with zero `Arena` allocation and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_zst_vec_to_aligned(self, self.rkyv_capacity_hint(), "ProtocolRiskSignal")
    }

    /// Serializes this risk signal into a caller-owned reusable [`AlignedVec<16>`] with zero heap
    /// allocations once `dst` has sufficient capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into(&self, dst: &mut AlignedVec<16>) -> Result<(), ExExCoreError> {
        serialize_zst_vec_into_aligned(self, dst, self.rkyv_capacity_hint(), "ProtocolRiskSignal")
    }
}

/// Structured protocol/admin/proxy/bridge/oracle risk taxonomy carried inside
/// [`ProtocolRiskSignal`] (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum ProtocolRiskKind {
    /// EIP-1967, Compound Unitroller, or Safe proxy implementation slot changed (`E3032`).
    ProxyImplementationChanged {
        /// Proxy contract address.
        contract: AddressBytes,
        /// Encoded proxy kind identifier.
        proxy_kind: u8,
        /// Previous implementation address.
        old_impl: AddressBytes,
        /// Newly observed implementation address.
        new_impl: AddressBytes,
        /// Previous implementation runtime codehash.
        old_codehash: B256Bytes,
        /// New implementation runtime codehash.
        new_codehash: B256Bytes,
    },
    /// EIP-1967 Beacon contract upgraded, affecting all dependent child proxies (`E3032`).
    BeaconImplementationChanged {
        /// Beacon contract address.
        beacon: AddressBytes,
        /// Number of tracked child proxies invalidated by this beacon upgrade.
        affected_proxies_count: u32,
        /// Previous implementation address.
        old_impl: AddressBytes,
        /// Newly observed implementation address.
        new_impl: AddressBytes,
    },
    /// EIP-2535 Diamond proxy `DiamondCut` added, replaced, or removed facet selectors (`E3032`).
    DiamondFacetCut {
        /// Diamond proxy address.
        diamond: AddressBytes,
        /// Affected 4-byte function selectors.
        affected_selectors: Vec<[u8; 4]>,
    },
    /// Watched lending/vault/AMM protocol paused, frozen, or changed supply/borrow caps.
    ProtocolPausedOrCapChanged {
        /// Encoded `hpm_domain::ProtocolId` tag.
        protocol_id: u8,
        /// Affected pool, market, or vault address.
        target: AddressBytes,
        /// Protocol-specific pause/freeze bitmask.
        pause_mask: u16,
        /// Updated supply cap, if changed.
        new_supply_cap: Option<U256Bytes>,
        /// Updated borrow cap, if changed.
        new_borrow_cap: Option<U256Bytes>,
    },
    /// Timelock operation scheduled, executed, cancelled, or minimum delay modified.
    GovernanceTimelockEvent {
        /// Timelock controller contract address.
        timelock: AddressBytes,
        /// Operation or transaction identifier hash.
        op_id: B256Bytes,
        /// Lifecycle stage of the timelock operation.
        stage: TimelockStage,
        /// Scheduled earliest execution Unix timestamp in seconds.
        eta_unix_secs: u64,
        /// Target contract of the timelock call.
        target: AddressBytes,
        /// 4-byte function selector invoked on `target`.
        selector: [u8; 4],
    },
    /// Price oracle jump, stale heartbeat, circuit-breaker hit, or L2 sequencer downtime.
    OracleAnomaly {
        /// Oracle contract address.
        oracle: AddressBytes,
        /// Optional feed identifier (e.g. Pyth feed ID).
        feed_id: Option<B256Bytes>,
        /// Previous normalized 1e18 price answer.
        old_answer_e18: U256Bytes,
        /// Newly observed normalized 1e18 price answer.
        new_answer_e18: U256Bytes,
        /// Absolute deviation in basis points.
        deviation_bps: u32,
        /// Elapsed staleness duration in seconds.
        stale_secs: u64,
    },
    /// Bridge pause, CCIP ARM curse, Hyperlane ISM change, disputed root, or rate-limit depletion
    /// (`E9207`).
    BridgeRiskStateChanged {
        /// Encoded bridge protocol identifier tag.
        protocol_tag: u8,
        /// Affected bridge contract address.
        contract: AddressBytes,
        /// Bridge pause/curse bitmask.
        pause_mask: u8,
        /// Remaining corridor rate-limit ratio in basis points (`0..=10_000`).
        rate_limit_remaining_bps: u16,
        /// Disputed Merkle root hash, if applicable.
        disputed_root: Option<B256Bytes>,
    },
    /// `SELFDESTRUCT` opcode or metamorphic redeployment detected (`E3033`).
    MetamorphicOrSelfdestructDetected {
        /// Flagged contract address.
        contract: AddressBytes,
        /// Runtime bytecode hash containing `SELFDESTRUCT`.
        codehash: B256Bytes,
    },
    /// Unexpected EIP-7702 (`0xef0100`) EOA delegation designator observed (`E3034`).
    UnexpectedEip7702Delegation {
        /// Delegated EOA account address.
        account: AddressBytes,
        /// Observed unpinned delegation target address.
        delegate: AddressBytes,
    },
}

/// Lifecycle stage of a governance timelock operation (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum TimelockStage {
    /// Operation queued / scheduled (`CallScheduled` / `QueueTransaction`).
    Queued = 0,
    /// Operation executed (`CallExecuted` / `ExecuteTransaction`).
    Executed = 1,
    /// Operation cancelled (`Cancelled` / `CancelTransaction`).
    Cancelled = 2,
    /// Timelock minimum delay modified (`MinDelayChange`).
    MinDelayChanged = 3,
}

/// Explicit acknowledgment sent by `hpm-exex-indexer` on high-priority `lane_id = 0` once all
/// pools/contracts in a [`SentinelWatchlistSync`] revision have achieved `TickHydrationMode::Full`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct WatchlistAck {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Acknowledged [`SentinelWatchlistSync::watchlist_revision`].
    pub revision: u64,
}

impl WatchlistAck {
    /// Exact archived byte size of [`WatchlistAck`] (`16` bytes).
    pub const ARCHIVED_LEN: usize = size_of::<ArchivedWatchlistAck>();

    /// Serializes this acknowledgment with `rkyv 0.8.18` directly into stack buffer `dst` with
    /// zero heap allocations, zero `Arena` scratch, and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into<'a>(
        &self,
        dst: &'a mut [u8; Self::ARCHIVED_LEN],
    ) -> Result<&'a [u8], ExExCoreError> {
        serialize_fixed_into_stack(self, dst, "WatchlistAck")
    }

    /// Serializes this acknowledgment into an exact-capacity 16-byte-aligned [`AlignedVec<16>`]
    /// with zero `Arena` scratch allocation or growth reallocations.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_no_scratch_to_aligned(self, Self::ARCHIVED_LEN, "WatchlistAck")
    }
}

/// Top-level `rkyv`-archived IPC event stream from `ExEx` #2 (`SPEC-15`) -> `ExEx` #1 (`SPEC-14`)
/// and downstream consumers over `/run/hpm/exex-indexer.sock`. Locked 1:1 across both specs.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum IndexerIpcEvent {
    /// Atomic `PoolSnapshot` v8 publication notification (`lane_id = 1`).
    SnapshotPublished(PublishedSnapshotHeader),
    /// Newly discovered pool, bridge, lending market, vault, oracle, or timelock (`lane_id = 1`).
    EntityDiscovered(DiscoveredEntityEvent),
    /// Entities rolled back by a canonical chain reorg or revert (`lane_id = 0`, non-droppable).
    EntityReorged {
        /// Numeric EVM chain ID.
        chain_id: u64,
        /// Common-ancestor canonical block height restored after unwind.
        reverted_to_block: u64,
        /// Common-ancestor canonical block hash restored after unwind.
        reverted_to_hash: B256Bytes,
        /// Unique keys of entities modified or removed during the unwind.
        #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes32>>)]
        entity_keys: Vec<B256Bytes>,
    },
    /// High-priority structural/admin/proxy/oracle/bridge risk alert (`lane_id = 0`, non-droppable).
    ProtocolRiskSignal(ProtocolRiskSignal),
    /// Watchlist full-hydration synchronization acknowledgment (`lane_id = 0`, non-droppable).
    WatchlistAck {
        /// Numeric EVM chain ID.
        chain_id: u64,
        /// Acknowledged [`SentinelWatchlistSync::watchlist_revision`].
        revision: u64,
    },
    /// Incremental per-block state delta (`lane_id = 1`, coalesce-on-lag).
    BlockDelta(BlockStateDeltaHeader),
}

impl IndexerIpcEvent {
    /// Returns a conservative 16-byte-aligned byte capacity sufficient to archive this IPC event
    /// in a single allocation without growth reallocations.
    #[must_use]
    pub fn rkyv_capacity_hint(&self) -> usize {
        let extra = match self {
            Self::SnapshotPublished(header) => out_of_line_str_cap(&header.rkyv_snapshot_path)
                .saturating_add(out_of_line_opt_str_cap(
                    header.bridge_snapshot_path.as_deref(),
                ))
                .saturating_add(out_of_line_opt_str_cap(
                    header.protocol_snapshot_path.as_deref(),
                )),
            Self::EntityDiscovered(_) | Self::WatchlistAck { .. } => 0,
            Self::EntityReorged { entity_keys, .. } => {
                entity_keys.len().saturating_mul(32).saturating_add(16)
            }
            Self::ProtocolRiskSignal(signal) => match &signal.kind {
                ProtocolRiskKind::DiamondFacetCut {
                    affected_selectors, ..
                } => affected_selectors.len().saturating_mul(4).saturating_add(8),
                ProtocolRiskKind::ProxyImplementationChanged { .. }
                | ProtocolRiskKind::BeaconImplementationChanged { .. }
                | ProtocolRiskKind::ProtocolPausedOrCapChanged { .. }
                | ProtocolRiskKind::GovernanceTimelockEvent { .. }
                | ProtocolRiskKind::OracleAnomaly { .. }
                | ProtocolRiskKind::BridgeRiskStateChanged { .. }
                | ProtocolRiskKind::MetamorphicOrSelfdestructDetected { .. }
                | ProtocolRiskKind::UnexpectedEip7702Delegation { .. } => 0,
            },
            Self::BlockDelta(delta) => delta
                .touched_pool_ids
                .len()
                .saturating_mul(4)
                .saturating_add(delta.block_delta_rkyv.len())
                .saturating_add(delta.aux_delta_rkyv.len())
                .saturating_add(48),
        };
        align_up_16(
            size_of::<ArchivedIndexerIpcEvent>()
                .saturating_add(extra)
                .saturating_add(16),
        )
    }

    /// Serializes this IPC event with `rkyv 0.8.18` directly into a pre-sized [`AlignedVec<16>`]
    /// with zero `Arena` allocation and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_zst_vec_to_aligned(self, self.rkyv_capacity_hint(), "IndexerIpcEvent")
    }

    /// Serializes this IPC event into a caller-owned reusable [`AlignedVec<16>`] with zero heap
    /// allocations once `dst` has sufficient capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into(&self, dst: &mut AlignedVec<16>) -> Result<(), ExExCoreError> {
        serialize_zst_vec_into_aligned(self, dst, self.rkyv_capacity_hint(), "IndexerIpcEvent")
    }

    /// Runs `rkyv 0.8.18` `bytecheck` and returns a zero-copy reference to the archived
    /// [`ArchivedIndexerIpcEvent`] in `bytes` (zero heap allocations).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `bytes` fails `bytecheck` validation.
    pub fn access_archived(bytes: &[u8]) -> Result<&ArchivedIndexerIpcEvent, ExExCoreError> {
        rkyv::access::<ArchivedIndexerIpcEvent, RkyvError>(bytes)
            .map_err(|err| ExExCoreError::Bytecheck(format!("IndexerIpcEvent bytecheck: {err}")))
    }

    /// Validates (`bytecheck`) and deserializes an [`IndexerIpcEvent`] from raw `rkyv` bytes,
    /// decoding zero-copy without copying into a fresh `AlignedVec<16>` when already 16-byte
    /// aligned.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if validation or deserialization fails.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        let archived = Self::access_archived(bytes)?;
        rkyv::deserialize::<Self, RkyvError>(archived)
            .map_err(|err| ExExCoreError::Bytecheck(format!("IndexerIpcEvent deserialize: {err}")))
    }

    /// Returns the canonical `HPMX` priority lane for this event:
    /// - `INDEXER_LANE_PRIORITY` (`0`, non-droppable) for `ProtocolRiskSignal`, `EntityReorged`,
    ///   and `WatchlistAck`.
    /// - `INDEXER_LANE_BULK` (`1`, coalesce-on-lag) for `SnapshotPublished`, `EntityDiscovered`,
    ///   and `BlockDelta`.
    #[must_use]
    pub const fn lane_id(&self) -> u8 {
        match self {
            Self::ProtocolRiskSignal(_)
            | Self::EntityReorged { .. }
            | Self::WatchlistAck { .. } => INDEXER_LANE_PRIORITY,
            Self::SnapshotPublished(_) | Self::EntityDiscovered(_) | Self::BlockDelta(_) => {
                INDEXER_LANE_BULK
            }
        }
    }

    /// Returns `true` iff this event belongs on the non-droppable high-priority control/risk lane
    /// (`lane_id = 0`).
    #[must_use]
    pub const fn is_priority_lane(&self) -> bool {
        self.lane_id() == INDEXER_LANE_PRIORITY
    }
}

impl From<WatchlistAck> for IndexerIpcEvent {
    fn from(ack: WatchlistAck) -> Self {
        Self::WatchlistAck {
            chain_id: ack.chain_id,
            revision: ack.revision,
        }
    }
}

/// Reverse `rkyv`-archived IPC control message from `ExEx` #1 (`SPEC-14`) -> `ExEx` #2 (`SPEC-15`)
/// forcing `TickHydrationMode::Full` and Channel-3 contention tracing on watched addresses.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SentinelWatchlistSync {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Monotonic revision echoed back in [`IndexerIpcEvent::WatchlistAck`] / [`WatchlistAck`].
    pub watchlist_revision: u64,
    /// Watched AMM pool contract addresses requiring full tick/bin hydration.
    #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes20>>)]
    pub watched_pools: Vec<AddressBytes>,
    /// Watched singleton pool identifiers (Uniswap v4 / Balancer / `PancakeSwap` Infinity).
    #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes32>>)]
    pub watched_singleton_pool_ids: Vec<B256Bytes>,
    /// Watched lending, vault, staking, governance, and proxy/beacon/diamond addresses.
    #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes20>>)]
    pub watched_protocols_and_proxies: Vec<AddressBytes>,
    /// Watched oracle contracts (Chainlink, Pyth, Chronicle).
    #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes20>>)]
    pub watched_oracles: Vec<AddressBytes>,
    /// Watched bridge portals, spokes, routers, and ISM contracts.
    #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes20>>)]
    pub watched_bridges: Vec<AddressBytes>,
    /// Watched holder custody accounts (Safes, Makina Calibers, EOAs).
    #[rkyv(with = VecPodMap<PodElemRkyv<RawBytes20>>)]
    pub watched_custody_accounts: Vec<AddressBytes>,
}

impl SentinelWatchlistSync {
    /// Returns a conservative 16-byte-aligned byte capacity sufficient to archive this watchlist
    /// sync message in a single allocation without growth reallocations.
    #[must_use]
    pub const fn rkyv_capacity_hint(&self) -> usize {
        let addr_entries = self
            .watched_pools
            .len()
            .saturating_add(self.watched_protocols_and_proxies.len())
            .saturating_add(self.watched_oracles.len())
            .saturating_add(self.watched_bridges.len())
            .saturating_add(self.watched_custody_accounts.len());
        align_up_16(
            size_of::<ArchivedSentinelWatchlistSync>()
                .saturating_add(addr_entries.saturating_mul(20))
                .saturating_add(self.watched_singleton_pool_ids.len().saturating_mul(32))
                .saturating_add(64),
        )
    }

    /// Serializes this watchlist sync with `rkyv 0.8.18` directly into a pre-sized
    /// [`AlignedVec<16>`] with zero `Arena` allocation and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        serialize_zst_vec_to_aligned(self, self.rkyv_capacity_hint(), "SentinelWatchlistSync")
    }

    /// Serializes this watchlist sync into a caller-owned reusable [`AlignedVec<16>`] with zero
    /// heap allocations once `dst` has sufficient capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn encode_rkyv_into(&self, dst: &mut AlignedVec<16>) -> Result<(), ExExCoreError> {
        serialize_zst_vec_into_aligned(
            self,
            dst,
            self.rkyv_capacity_hint(),
            "SentinelWatchlistSync",
        )
    }

    /// Runs `rkyv 0.8.18` `bytecheck` and returns a zero-copy reference to the archived
    /// [`ArchivedSentinelWatchlistSync`] in `bytes` (zero heap allocations).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `bytes` fails `bytecheck` validation.
    pub fn access_archived(bytes: &[u8]) -> Result<&ArchivedSentinelWatchlistSync, ExExCoreError> {
        rkyv::access::<ArchivedSentinelWatchlistSync, RkyvError>(bytes).map_err(|err| {
            ExExCoreError::Bytecheck(format!("SentinelWatchlistSync bytecheck: {err}"))
        })
    }

    /// Validates (`bytecheck`) and deserializes a [`SentinelWatchlistSync`] from raw `rkyv` bytes,
    /// decoding zero-copy without copying into a fresh `AlignedVec<16>` when already 16-byte
    /// aligned.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if validation or deserialization fails.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        let archived = Self::access_archived(bytes)?;
        rkyv::deserialize::<Self, RkyvError>(archived).map_err(|err| {
            ExExCoreError::Bytecheck(format!("SentinelWatchlistSync deserialize: {err}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{deserialize_rkyv_payload, rkyv_to_aligned_bytes};

    #[test]
    fn checkpoint_and_ipc_events_round_trip_through_rkyv_bytecheck() {
        let ckpt = ExExCheckpoint {
            chain_id: 8453,
            block_number: 25_000_000,
            block_hash: B256Bytes([0x11; 32]),
            parent_hash: B256Bytes([0x10; 32]),
            state_root: B256Bytes([0x22; 32]),
            reorg_epoch: 3,
            wal_generation: 42,
            finished_height: 25_000_000,
            rkyv_snapshot_file: "/run/hpm/snapshots/base-42.rkyv".to_owned(),
            watchlist_revision: 7,
        };
        let ckpt_bytes = ckpt.to_rkyv_bytes().expect("serialize checkpoint");
        let ckpt_decoded =
            ExExCheckpoint::from_rkyv_bytes(ckpt_bytes.as_slice()).expect("decode checkpoint");
        assert_eq!(ckpt, ckpt_decoded);

        let risk = IndexerIpcEvent::ProtocolRiskSignal(ProtocolRiskSignal {
            chain_id: 8453,
            block_number: 25_000_001,
            block_hash: B256Bytes([0x33; 32]),
            tx_hash: B256Bytes([0x44; 32]),
            tx_index: 2,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProxyImplementationChanged {
                contract: AddressBytes([0xAA; 20]),
                proxy_kind: 1,
                old_impl: AddressBytes([0xBB; 20]),
                new_impl: AddressBytes([0xCC; 20]),
                old_codehash: B256Bytes([0xDD; 32]),
                new_codehash: B256Bytes([0xEE; 32]),
            },
        });
        assert_eq!(risk.lane_id(), INDEXER_LANE_PRIORITY);
        let risk_bytes = rkyv_to_aligned_bytes(&risk).expect("serialize risk");
        let risk_decoded: IndexerIpcEvent =
            deserialize_rkyv_payload(&risk_bytes).expect("decode risk");
        assert_eq!(risk, risk_decoded);

        let ack_event = IndexerIpcEvent::from(WatchlistAck {
            chain_id: 8453,
            revision: 7,
        });
        assert!(ack_event.is_priority_lane());

        let mut delta = BlockStateDeltaHeader {
            chain_id: 8453,
            block_number: 25_000_001,
            block_hash: B256Bytes([0x33; 32]),
            parent_hash: B256Bytes([0x11; 32]),
            generation: 43,
            touched_pool_ids: vec![1, 5, 9],
            block_delta_rkyv: vec![1, 2, 3, 4],
            aux_delta_rkyv: vec![5, 6],
            payload_blake3: B256Bytes::default(),
        };
        delta.payload_blake3 = delta.compute_payload_blake3();
        delta
            .verify_payload_blake3()
            .expect("delta payload blake3 valid");
        let delta_event = IndexerIpcEvent::BlockDelta(delta);
        assert_eq!(delta_event.lane_id(), INDEXER_LANE_BULK);
        let delta_bytes = rkyv_to_aligned_bytes(&delta_event).expect("serialize delta");
        let delta_decoded: IndexerIpcEvent =
            deserialize_rkyv_payload(&delta_bytes).expect("decode delta");
        assert_eq!(delta_event, delta_decoded);

        let sync = SentinelWatchlistSync {
            chain_id: 8453,
            watchlist_revision: 7,
            watched_pools: vec![AddressBytes([0x01; 20])],
            watched_singleton_pool_ids: vec![B256Bytes([0x02; 32])],
            watched_protocols_and_proxies: vec![AddressBytes([0x03; 20])],
            watched_oracles: vec![AddressBytes([0x04; 20])],
            watched_bridges: vec![AddressBytes([0x05; 20])],
            watched_custody_accounts: vec![AddressBytes([0x06; 20])],
        };
        let sync_bytes = rkyv_to_aligned_bytes(&sync).expect("serialize watchlist sync");
        let sync_decoded: SentinelWatchlistSync =
            deserialize_rkyv_payload(&sync_bytes).expect("decode watchlist sync");
        assert_eq!(sync, sync_decoded);

        assert!(DiscoveryTrustTier::ManifestPinned.is_routing_eligible());
        assert!(DiscoveryTrustTier::RegistryVerified.is_routing_eligible());
        assert!(!DiscoveryTrustTier::UnverifiedHeuristic.is_routing_eligible());
        assert_eq!(
            AlertSeverity::from(RiskSeverity::High),
            AlertSeverity::Critical
        );
    }

    #[test]
    fn published_snapshot_header_rejects_wrong_format_version() {
        let mut header = PublishedSnapshotHeader {
            chain_id: 1,
            block_number: 100,
            block_hash: B256Bytes([1; 32]),
            parent_hash: B256Bytes([0; 32]),
            state_root: B256Bytes([2; 32]),
            timestamp: 1_750_000_000,
            generation: 1,
            format_version: PoolSnapshot::FORMAT_VERSION,
            pool_snapshot_blake3: B256Bytes([3; 32]),
            rkyv_snapshot_path: "/run/hpm/snapshots/mainnet-1.rkyv".to_owned(),
            bridge_snapshot_path: None,
            protocol_snapshot_path: None,
        };
        assert!(header.validate_format_version().is_ok());

        header.format_version = 7;
        let err = header.validate_format_version().unwrap_err();
        assert_eq!(err.diag_code(), hpm_domain::DiagCode::E9001);
    }

    #[test]
    fn zero_arena_checkpoint_snapshot_and_fixed_encoders_match_reference() {
        let mut reusable = AlignedVec::<16>::new();
        reusable.extend_from_slice(&[0xEE; 128]);

        // 1. ExExCheckpoint across inline (0, 1, 8 B) and out-of-line (9, 64, 512 B) strings.
        for path_len in [0usize, 1, 7, 8, 9, 16, 48, 512] {
            let ckpt = ExExCheckpoint {
                chain_id: 8453,
                block_number: 25_000_000 + u64::try_from(path_len).unwrap_or(0),
                block_hash: B256Bytes([0x11; 32]),
                parent_hash: B256Bytes([0x10; 32]),
                state_root: B256Bytes([0x22; 32]),
                reorg_epoch: 3,
                wal_generation: 42,
                finished_height: 25_000_000,
                rkyv_snapshot_file: "a".repeat(path_len),
                watchlist_revision: 7,
            };
            let reference = rkyv::to_bytes::<RkyvError>(&ckpt).expect("ref ckpt");
            let fast = ckpt.to_rkyv_bytes().expect("fast ckpt");
            assert_eq!(fast.as_slice(), reference.as_slice());
            assert!(ckpt.rkyv_capacity_hint() >= fast.len());
            ckpt.encode_rkyv_into(&mut reusable).expect("into ckpt");
            assert_eq!(reusable.as_slice(), reference.as_slice());
            assert_eq!(
                rkyv_to_aligned_bytes(&ckpt)
                    .expect("generic ckpt")
                    .as_slice(),
                reference.as_slice()
            );
        }

        // 2. WatchlistAck & DiscoveredEntityEvent into dirty 0xFF stack buffers and AlignedVec.
        let ack = WatchlistAck {
            chain_id: 42161,
            revision: 999_999,
        };
        let ack_ref = rkyv::to_bytes::<RkyvError>(&ack).expect("ref ack");
        let mut ack_buf = [0xFFu8; WatchlistAck::ARCHIVED_LEN];
        let ack_slice = ack.encode_rkyv_into(&mut ack_buf).expect("stack ack");
        assert_eq!(ack_slice, ack_ref.as_slice());
        assert_eq!(
            ack.to_rkyv_bytes().expect("owned ack").as_slice(),
            ack_ref.as_slice()
        );

        for tier in [
            DiscoveryTrustTier::ManifestPinned,
            DiscoveryTrustTier::RegistryVerified,
            DiscoveryTrustTier::UnverifiedHeuristic,
        ] {
            let ev = DiscoveredEntityEvent {
                chain_id: 10,
                block_number: 130_000_000,
                block_hash: B256Bytes([0x55; 32]),
                entity_key: B256Bytes([0x66; 32]),
                address: AddressBytes([0x77; 20]),
                kind_tag: 4,
                trust_tier: tier,
            };
            let ev_ref = rkyv::to_bytes::<RkyvError>(&ev).expect("ref discovered");
            let mut ev_buf = [0xFFu8; DiscoveredEntityEvent::ARCHIVED_LEN];
            let ev_slice = ev.encode_rkyv_into(&mut ev_buf).expect("stack discovered");
            assert_eq!(ev_slice, ev_ref.as_slice());
            assert_eq!(
                ev.to_rkyv_bytes().expect("owned discovered").as_slice(),
                ev_ref.as_slice()
            );
        }

        // 3. PublishedSnapshotHeader across None/Some short/long optional paths.
        for (b, p) in [
            (None, None),
            (Some("short".to_owned()), Some("12345678".to_owned())),
            (
                Some("/run/hpm/snapshots/base-bridges-42.rkyv".to_owned()),
                Some("/run/hpm/snapshots/base-protocols-42.rkyv".to_owned()),
            ),
        ] {
            let hdr = PublishedSnapshotHeader {
                chain_id: 8453,
                block_number: 25_000_123,
                block_hash: B256Bytes([0x12; 32]),
                parent_hash: B256Bytes([0x11; 32]),
                state_root: B256Bytes([0x34; 32]),
                timestamp: 1_760_000_100,
                generation: 99,
                format_version: PoolSnapshot::FORMAT_VERSION,
                pool_snapshot_blake3: B256Bytes([0x56; 32]),
                rkyv_snapshot_path: "/run/hpm/snapshots/base-99.rkyv".to_owned(),
                bridge_snapshot_path: b,
                protocol_snapshot_path: p,
            };
            let hdr_ref = rkyv::to_bytes::<RkyvError>(&hdr).expect("ref snapshot hdr");
            let fast_hdr = hdr.to_rkyv_bytes().expect("fast snapshot hdr");
            assert_eq!(fast_hdr.as_slice(), hdr_ref.as_slice());
            assert!(hdr.rkyv_capacity_hint() >= fast_hdr.len());
            hdr.encode_rkyv_into(&mut reusable)
                .expect("into snapshot hdr");
            assert_eq!(reusable.as_slice(), hdr_ref.as_slice());
        }
    }

    #[test]
    fn zero_arena_risk_signal_encoders_match_reference_across_all_nine_variants() {
        let mut reusable = AlignedVec::<16>::new();
        let risk_kinds = vec![
            ProtocolRiskKind::ProxyImplementationChanged {
                contract: AddressBytes([0x01; 20]),
                proxy_kind: 1,
                old_impl: AddressBytes([0x02; 20]),
                new_impl: AddressBytes([0x03; 20]),
                old_codehash: B256Bytes([0x04; 32]),
                new_codehash: B256Bytes([0x05; 32]),
            },
            ProtocolRiskKind::BeaconImplementationChanged {
                beacon: AddressBytes([0x11; 20]),
                affected_proxies_count: 17,
                old_impl: AddressBytes([0x12; 20]),
                new_impl: AddressBytes([0x13; 20]),
            },
            ProtocolRiskKind::DiamondFacetCut {
                diamond: AddressBytes([0x21; 20]),
                affected_selectors: vec![[0xaa, 0xbb, 0xcc, 0xdd]; 32],
            },
            ProtocolRiskKind::ProtocolPausedOrCapChanged {
                protocol_id: 4,
                target: AddressBytes([0x31; 20]),
                pause_mask: 0x000f,
                new_supply_cap: Some(U256Bytes([0x41; 32])),
                new_borrow_cap: None,
            },
            ProtocolRiskKind::GovernanceTimelockEvent {
                timelock: AddressBytes([0x41; 20]),
                op_id: B256Bytes([0x42; 32]),
                stage: TimelockStage::Queued,
                eta_unix_secs: 1_760_086_400,
                target: AddressBytes([0x43; 20]),
                selector: [0x12, 0x34, 0x56, 0x78],
            },
            ProtocolRiskKind::OracleAnomaly {
                oracle: AddressBytes([0x51; 20]),
                feed_id: Some(B256Bytes([0x52; 32])),
                old_answer_e18: U256Bytes([0x53; 32]),
                new_answer_e18: U256Bytes([0x54; 32]),
                deviation_bps: 750,
                stale_secs: 4200,
            },
            ProtocolRiskKind::BridgeRiskStateChanged {
                protocol_tag: 2,
                contract: AddressBytes([0x61; 20]),
                pause_mask: 3,
                rate_limit_remaining_bps: 1500,
                disputed_root: Some(B256Bytes([0x62; 32])),
            },
            ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                contract: AddressBytes([0x71; 20]),
                codehash: B256Bytes([0x72; 32]),
            },
            ProtocolRiskKind::UnexpectedEip7702Delegation {
                account: AddressBytes([0x81; 20]),
                delegate: AddressBytes([0x82; 20]),
            },
        ];
        for (idx, kind) in risk_kinds.into_iter().enumerate() {
            let sig = ProtocolRiskSignal {
                chain_id: 1,
                block_number: 22_000_000 + u64::try_from(idx).unwrap_or(0),
                block_hash: B256Bytes([0x91; 32]),
                tx_hash: B256Bytes([0x92; 32]),
                tx_index: u32::try_from(idx).unwrap_or(0),
                severity: RiskSeverity::Critical,
                kind,
            };
            let sig_ref = rkyv::to_bytes::<RkyvError>(&sig).expect("ref risk");
            let fast_sig = sig.to_rkyv_bytes().expect("fast risk");
            assert_eq!(fast_sig.as_slice(), sig_ref.as_slice());
            assert!(sig.rkyv_capacity_hint() >= fast_sig.len());
            sig.encode_rkyv_into(&mut reusable).expect("into risk");
            assert_eq!(reusable.as_slice(), sig_ref.as_slice());

            let ev = IndexerIpcEvent::ProtocolRiskSignal(sig);
            let ev_ref = rkyv::to_bytes::<RkyvError>(&ev).expect("ref ipc risk");
            let fast_ev = ev.to_rkyv_bytes().expect("fast ipc risk");
            assert_eq!(fast_ev.as_slice(), ev_ref.as_slice());
            assert!(ev.rkyv_capacity_hint() >= fast_ev.len());
            ev.encode_rkyv_into(&mut reusable).expect("into ipc risk");
            assert_eq!(reusable.as_slice(), ev_ref.as_slice());
        }
    }

    #[test]
    fn zero_arena_delta_ipc_and_watchlist_encoders_match_reference() {
        let mut reusable = AlignedVec::<16>::new();

        let mut delta = BlockStateDeltaHeader {
            chain_id: 8453,
            block_number: 25_000_500,
            block_hash: B256Bytes([0xAA; 32]),
            parent_hash: B256Bytes([0xA9; 32]),
            generation: 500,
            touched_pool_ids: (0u32..128).collect(),
            block_delta_rkyv: vec![0x5Au8; 4096],
            aux_delta_rkyv: vec![0xA5u8; 1024],
            payload_blake3: B256Bytes::default(),
        };
        delta.payload_blake3 = delta.compute_payload_blake3();
        let delta_ref = rkyv::to_bytes::<RkyvError>(&delta).expect("ref delta");
        let fast_delta = delta.to_rkyv_bytes().expect("fast delta");
        assert_eq!(fast_delta.as_slice(), delta_ref.as_slice());
        assert!(delta.rkyv_capacity_hint() >= fast_delta.len());
        delta.encode_rkyv_into(&mut reusable).expect("into delta");
        assert_eq!(reusable.as_slice(), delta_ref.as_slice());

        let ipc_events = vec![
            IndexerIpcEvent::SnapshotPublished(PublishedSnapshotHeader {
                chain_id: 8453,
                block_number: 25_000_500,
                block_hash: B256Bytes([0xAA; 32]),
                parent_hash: B256Bytes([0xA9; 32]),
                state_root: B256Bytes([0xAB; 32]),
                timestamp: 1_760_000_500,
                generation: 500,
                format_version: PoolSnapshot::FORMAT_VERSION,
                pool_snapshot_blake3: B256Bytes([0xAC; 32]),
                rkyv_snapshot_path: "/run/hpm/snapshots/base-500.rkyv".to_owned(),
                bridge_snapshot_path: Some("/run/hpm/snapshots/base-bridge-500.rkyv".to_owned()),
                protocol_snapshot_path: None,
            }),
            IndexerIpcEvent::EntityDiscovered(DiscoveredEntityEvent {
                chain_id: 8453,
                block_number: 25_000_500,
                block_hash: B256Bytes([0xAA; 32]),
                entity_key: B256Bytes([0xBB; 32]),
                address: AddressBytes([0xCC; 20]),
                kind_tag: 1,
                trust_tier: DiscoveryTrustTier::ManifestPinned,
            }),
            IndexerIpcEvent::EntityReorged {
                chain_id: 8453,
                reverted_to_block: 25_000_498,
                reverted_to_hash: B256Bytes([0xA8; 32]),
                entity_keys: vec![B256Bytes([0xDD; 32]); 64],
            },
            IndexerIpcEvent::WatchlistAck {
                chain_id: 8453,
                revision: 42,
            },
            IndexerIpcEvent::BlockDelta(delta),
        ];
        for ev in &ipc_events {
            let ev_ref = rkyv::to_bytes::<RkyvError>(ev).expect("ref ipc ev");
            let fast_ev = ev.to_rkyv_bytes().expect("fast ipc ev");
            assert_eq!(fast_ev.as_slice(), ev_ref.as_slice());
            assert!(ev.rkyv_capacity_hint() >= fast_ev.len());
            ev.encode_rkyv_into(&mut reusable).expect("into ipc ev");
            assert_eq!(reusable.as_slice(), ev_ref.as_slice());
            assert_eq!(
                rkyv_to_aligned_bytes(ev)
                    .expect("generic ipc ev")
                    .as_slice(),
                ev_ref.as_slice()
            );
        }

        for count in [0usize, 1, 64, 512] {
            let sync = SentinelWatchlistSync {
                chain_id: 8453,
                watchlist_revision: u64::try_from(count).unwrap_or(0),
                watched_pools: vec![AddressBytes([0x01; 20]); count],
                watched_singleton_pool_ids: vec![B256Bytes([0x02; 32]); count / 2],
                watched_protocols_and_proxies: vec![AddressBytes([0x03; 20]); count / 4],
                watched_oracles: vec![AddressBytes([0x04; 20]); count / 8],
                watched_bridges: vec![AddressBytes([0x05; 20]); count / 16],
                watched_custody_accounts: vec![AddressBytes([0x06; 20]); count.min(8)],
            };
            let sync_ref = rkyv::to_bytes::<RkyvError>(&sync).expect("ref sync");
            let fast_sync = sync.to_rkyv_bytes().expect("fast sync");
            assert_eq!(fast_sync.as_slice(), sync_ref.as_slice());
            assert!(sync.rkyv_capacity_hint() >= fast_sync.len());
            sync.encode_rkyv_into(&mut reusable).expect("into sync");
            assert_eq!(reusable.as_slice(), sync_ref.as_slice());
            assert_eq!(
                rkyv_to_aligned_bytes(&sync)
                    .expect("generic sync")
                    .as_slice(),
                sync_ref.as_slice()
            );
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacySentinelWatchlistSync {
        chain_id: u64,
        watchlist_revision: u64,
        watched_pools: Vec<AddressBytes>,
        watched_singleton_pool_ids: Vec<B256Bytes>,
        watched_protocols_and_proxies: Vec<AddressBytes>,
        watched_oracles: Vec<AddressBytes>,
        watched_bridges: Vec<AddressBytes>,
        watched_custody_accounts: Vec<AddressBytes>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    enum LegacyIndexerIpcEvent {
        SnapshotPublished(PublishedSnapshotHeader),
        EntityDiscovered(DiscoveredEntityEvent),
        EntityReorged {
            chain_id: u64,
            reverted_to_block: u64,
            reverted_to_hash: B256Bytes,
            entity_keys: Vec<B256Bytes>,
        },
        ProtocolRiskSignal(ProtocolRiskSignal),
        WatchlistAck {
            chain_id: u64,
            revision: u64,
        },
        BlockDelta(BlockStateDeltaHeader),
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    enum LegacyDiscoveredEntityKind {
        AmmPool {
            address: AddressBytes,
            singleton_pool_id: Option<B256Bytes>,
            pool_kind_tag: u8,
            wire_abi: u8,
            tokens: Vec<AddressBytes>,
            trust_tier: DiscoveryTrustTier,
        },
        BridgeContract {
            protocol_tag: u8,
            address: AddressBytes,
            role: BridgeContractRole,
        },
        LendingMarket {
            protocol_id: u8,
            market_address: AddressBytes,
            market_id: Option<B256Bytes>,
            collateral_asset: AddressBytes,
            debt_asset: AddressBytes,
        },
        VaultContract {
            address: AddressBytes,
            underlying_asset: AddressBytes,
            share_token: AddressBytes,
        },
        OracleFeed {
            address: AddressBytes,
            feed_id: Option<B256Bytes>,
            base_asset: AddressBytes,
            quote_asset: AddressBytes,
        },
        GovernanceOrTimelock {
            address: AddressBytes,
            min_delay_secs: u64,
        },
    }

    fn pattern_addr(seed: u8) -> AddressBytes {
        let mut out = [0u8; 20];
        for (idx, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(u8::try_from(idx).unwrap_or(0).wrapping_mul(7));
        }
        AddressBytes(out)
    }

    fn pattern_b256(seed: u8) -> B256Bytes {
        let mut out = [0u8; 32];
        for (idx, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(u8::try_from(idx).unwrap_or(0).wrapping_mul(11));
        }
        B256Bytes(out)
    }

    #[test]
    fn watchlist_sync_pod_wire_parity_and_unaligned_decode() {
        for count in [0usize, 1, 3, 17] {
            let pools: Vec<AddressBytes> = (0..count)
                .map(|i| pattern_addr(u8::try_from(i).unwrap_or(0)))
                .collect();
            let singletons: Vec<B256Bytes> = (0..count.div_ceil(2))
                .map(|i| pattern_b256(u8::try_from(i).unwrap_or(0).wrapping_add(10)))
                .collect();
            let protos: Vec<AddressBytes> = (0..(count / 2))
                .map(|i| pattern_addr(u8::try_from(i).unwrap_or(0).wrapping_add(20)))
                .collect();
            let oracles: Vec<AddressBytes> = (0..(count % 3))
                .map(|i| pattern_addr(u8::try_from(i).unwrap_or(0).wrapping_add(30)))
                .collect();
            let bridges: Vec<AddressBytes> = (0..(count % 2))
                .map(|i| pattern_addr(u8::try_from(i).unwrap_or(0).wrapping_add(40)))
                .collect();
            let custody: Vec<AddressBytes> = (0..count.min(4))
                .map(|i| pattern_addr(u8::try_from(i).unwrap_or(0).wrapping_add(50)))
                .collect();

            let sync = SentinelWatchlistSync {
                chain_id: 8453,
                watchlist_revision: u64::try_from(count).unwrap_or(0),
                watched_pools: pools.clone(),
                watched_singleton_pool_ids: singletons.clone(),
                watched_protocols_and_proxies: protos.clone(),
                watched_oracles: oracles.clone(),
                watched_bridges: bridges.clone(),
                watched_custody_accounts: custody.clone(),
            };
            let legacy = LegacySentinelWatchlistSync {
                chain_id: 8453,
                watchlist_revision: u64::try_from(count).unwrap_or(0),
                watched_pools: pools,
                watched_singleton_pool_ids: singletons,
                watched_protocols_and_proxies: protos,
                watched_oracles: oracles,
                watched_bridges: bridges,
                watched_custody_accounts: custody,
            };

            let pod_bytes = sync.to_rkyv_bytes().expect("pod watchlist encode");
            let legacy_bytes = rkyv::to_bytes::<RkyvError>(&legacy).expect("legacy encode");
            assert_eq!(
                pod_bytes.as_slice(),
                legacy_bytes.as_slice(),
                "SentinelWatchlistSync wire bytes must match legacy layout bit-for-bit"
            );

            let archived =
                SentinelWatchlistSync::access_archived(legacy_bytes.as_slice()).expect("access");
            assert_eq!(archived.watched_pools.len(), sync.watched_pools.len());
            for (got, expected) in archived
                .watched_pools
                .as_slice()
                .iter()
                .zip(sync.watched_pools.iter())
            {
                assert_eq!(got.to_address_bytes(), *expected);
            }
            for (got, expected) in archived
                .watched_singleton_pool_ids
                .as_slice()
                .iter()
                .zip(sync.watched_singleton_pool_ids.iter())
            {
                assert_eq!(got.to_b256_bytes(), *expected);
            }

            let decoded =
                SentinelWatchlistSync::from_rkyv_bytes(legacy_bytes.as_slice()).expect("decode");
            assert_eq!(decoded, sync);

            // Unaligned slice decode must realign cleanly and round-trip identically.
            let mut unaligned = Vec::with_capacity(pod_bytes.len().saturating_add(1));
            unaligned.push(0xAA);
            unaligned.extend_from_slice(pod_bytes.as_slice());
            let unaligned_slice = unaligned.get(1..).expect("unaligned slice");
            assert_eq!(
                SentinelWatchlistSync::from_rkyv_bytes(unaligned_slice).expect("unaligned decode"),
                sync
            );

            // Legacy reader must validate and decode POD-encoded bytes.
            let legacy_arch = rkyv::access::<ArchivedLegacySentinelWatchlistSync, RkyvError>(
                pod_bytes.as_slice(),
            )
            .expect("legacy access on pod bytes");
            let legacy_dec =
                rkyv::deserialize::<LegacySentinelWatchlistSync, RkyvError>(legacy_arch)
                    .expect("legacy deserialize on pod bytes");
            assert_eq!(legacy_dec, legacy);
        }
    }

    #[test]
    fn reorg_and_amm_pool_pod_wire_parity() {
        for count in [0usize, 1, 5, 19] {
            let keys: Vec<B256Bytes> = (0..count)
                .map(|i| pattern_b256(u8::try_from(i).unwrap_or(0).wrapping_add(77)))
                .collect();
            let ev = IndexerIpcEvent::EntityReorged {
                chain_id: 1,
                reverted_to_block: 22_000_123,
                reverted_to_hash: pattern_b256(3),
                entity_keys: keys.clone(),
            };
            let legacy_ev = LegacyIndexerIpcEvent::EntityReorged {
                chain_id: 1,
                reverted_to_block: 22_000_123,
                reverted_to_hash: pattern_b256(3),
                entity_keys: keys,
            };
            let pod_bytes = ev.to_rkyv_bytes().expect("pod reorg encode");
            let legacy_bytes = rkyv::to_bytes::<RkyvError>(&legacy_ev).expect("legacy reorg");
            assert_eq!(
                pod_bytes.as_slice(),
                legacy_bytes.as_slice(),
                "EntityReorged wire bytes must match legacy layout bit-for-bit"
            );

            let arch = IndexerIpcEvent::access_archived(legacy_bytes.as_slice()).expect("access");
            let mut matched_reorg = false;
            if let ArchivedIndexerIpcEvent::EntityReorged { entity_keys, .. } = arch {
                matched_reorg = true;
                assert_eq!(entity_keys.len(), count);
                for (idx, got) in entity_keys.as_slice().iter().enumerate() {
                    let expected = pattern_b256(u8::try_from(idx).unwrap_or(0).wrapping_add(77));
                    assert_eq!(got.to_b256_bytes(), expected);
                }
            }
            assert!(matched_reorg, "expected EntityReorged variant");
            assert_eq!(
                IndexerIpcEvent::from_rkyv_bytes(legacy_bytes.as_slice()).expect("decode reorg"),
                ev
            );

            let tokens: Vec<AddressBytes> = (0..count)
                .map(|i| pattern_addr(u8::try_from(i).unwrap_or(0).wrapping_add(99)))
                .collect();
            let kind = DiscoveredEntityKind::AmmPool {
                address: pattern_addr(1),
                singleton_pool_id: Some(pattern_b256(2)),
                pool_kind_tag: 3,
                wire_abi: 4,
                tokens: tokens.clone(),
                trust_tier: DiscoveryTrustTier::ManifestPinned,
            };
            let legacy_kind = LegacyDiscoveredEntityKind::AmmPool {
                address: pattern_addr(1),
                singleton_pool_id: Some(pattern_b256(2)),
                pool_kind_tag: 3,
                wire_abi: 4,
                tokens,
                trust_tier: DiscoveryTrustTier::ManifestPinned,
            };
            let kind_bytes = rkyv::to_bytes::<RkyvError>(&kind).expect("pod kind");
            let legacy_kind_bytes = rkyv::to_bytes::<RkyvError>(&legacy_kind).expect("legacy kind");
            assert_eq!(
                kind_bytes.as_slice(),
                legacy_kind_bytes.as_slice(),
                "DiscoveredEntityKind::AmmPool wire bytes must match legacy layout bit-for-bit"
            );
            let dec_kind: DiscoveredEntityKind =
                deserialize_rkyv_payload(&legacy_kind_bytes).expect("decode kind");
            assert_eq!(dec_kind, kind);
        }
    }

    #[test]
    fn pod_access_rejects_truncated_and_corrupted_archives() {
        let sync = SentinelWatchlistSync {
            chain_id: 8453,
            watchlist_revision: 9,
            watched_pools: vec![pattern_addr(1), pattern_addr(2)],
            watched_singleton_pool_ids: vec![pattern_b256(3)],
            watched_protocols_and_proxies: Vec::new(),
            watched_oracles: Vec::new(),
            watched_bridges: Vec::new(),
            watched_custody_accounts: Vec::new(),
        };
        let bytes = sync.to_rkyv_bytes().expect("encode sync");
        let truncated = bytes.as_slice().get(..16).expect("prefix");
        let trunc_err = SentinelWatchlistSync::access_archived(truncated)
            .err()
            .expect("truncated watchlist must fail bytecheck");
        assert_eq!(trunc_err.diag_code(), hpm_domain::DiagCode::E9007);

        let mut corrupt = AlignedVec::<16>::with_capacity(bytes.len());
        corrupt.extend_from_slice(bytes.as_slice());
        // Corrupt the archived root's Vec lengths to out-of-bounds values.
        let tail_start = corrupt.len().saturating_sub(48);
        if let Some(tail) = corrupt.as_mut_slice().get_mut(tail_start..) {
            for b in tail {
                *b = 0xFF;
            }
        }
        let corrupt_err = SentinelWatchlistSync::access_archived(corrupt.as_slice())
            .err()
            .expect("corrupted watchlist lengths must fail bytecheck");
        assert_eq!(corrupt_err.diag_code(), hpm_domain::DiagCode::E9007);

        let reorg = IndexerIpcEvent::EntityReorged {
            chain_id: 1,
            reverted_to_block: 100,
            reverted_to_hash: pattern_b256(4),
            entity_keys: vec![pattern_b256(5)],
        };
        let reorg_bytes = reorg.to_rkyv_bytes().expect("encode reorg");
        let reorg_trunc = reorg_bytes.as_slice().get(..8).expect("reorg prefix");
        let reorg_err = IndexerIpcEvent::from_rkyv_bytes(reorg_trunc)
            .expect_err("truncated reorg must fail bytecheck");
        assert_eq!(reorg_err.diag_code(), hpm_domain::DiagCode::E9007);
    }
}
