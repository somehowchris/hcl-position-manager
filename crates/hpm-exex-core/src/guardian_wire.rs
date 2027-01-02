//! Zero-custody `rkyv 0.8.18` guardian IPC wire schemas and RFC-2104 HMAC-SHA256 authentication
//! (`SPEC-14 §3.6 & §5.3`, `ADR-030 §3`, `INV-CLI-06`).
//!
//! `hpm-exex-core` and `hpm-exex-sentinel` NEVER hold EVM private keys, keystores, or signing
//! crates. Authorized protection exits cross the OS process boundary to the isolated `hpm-exec`
//! guardian daemon over `/run/hpm/sentinel-exec.sock` (`0600` + `SO_PEERCRED`) as short-lived
//! (`expires_at <= now + 12s`), monotonically sequenced (`intent_seq`), HMAC-SHA256-authenticated
//! [`ProtectionTriggerIntent`] and [`ProtectionIntentCancel`] frames (`E9130`).

#![expect(
    clippy::exhaustive_enums,
    reason = "closed zero-custody guardian wire ontologies and rkyv Archive-generated mirror enums"
)]

use hmac::{Hmac, Mac};
use hpm_domain::Chain;
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{AddressBytes, B256Bytes};
use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::ser::writer::Buffer;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::ExExCoreError;
use crate::feed::OverlayPin;

#[expect(
    missing_debug_implementations,
    reason = "rkyv Archive derive generates internal unit Resolver structs for POD mirrors"
)]
mod pod_rkyv {
    use core::marker::PhantomData;
    use core::mem::{align_of, size_of};

    use hpm_pool_state::{AddressBytes, B256Bytes};
    use rkyv::rancor::Fallible;
    use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
    use rkyv::{Archive, Place, Serialize as RkyvSerialize};

    /// Binary-tree `#[repr(C)]` POD building blocks (`align = 1`, zero fixed-size array loops).
    ///
    /// `bytecheck-0.8.3`'s blanket `CheckBytes` for `[T; N]` emits a `0..N` element loop that
    /// prevents inlining for 20-byte (`AddressBytes`) and 32-byte (`B256Bytes`, `[u8; 32]`)
    /// fields, leaving out-of-line `check_bytes` calls on every `ProtectionTriggerIntent`,
    /// `OverlayPinWire`, `ProtectionIntentCancel`, and `ProtectionIntentAck` access. Nested
    /// 2-field `#[repr(C)]` tuples preserve bit-for-bit identical `rkyv` wire layout while
    /// folding every POD field bottom-up to `Ok(())`, keeping full discriminant validation on all
    /// enum, `Option`, and UTF-8 `String` fields.
    macro_rules! def_pod_pair {
        ($name:ident, $archived:ident, $inner:ty) => {
            #[repr(C)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize)]
            #[rkyv(archived = $archived, derive(Clone, Copy, Debug, PartialEq, Eq))]
            pub struct $name($inner, $inner);
        };
    }

    def_pod_pair!(Bytes2, ArchivedBytes2, u8);
    def_pod_pair!(Bytes4, ArchivedBytes4, Bytes2);
    def_pod_pair!(Bytes8, ArchivedBytes8, Bytes4);
    def_pod_pair!(RawBytes16, ArchivedPodBytes16, Bytes8);

    /// Wire-identical `#[repr(C)]` 20-byte (`align = 1`) POD archived representation for
    /// [`AddressBytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize)]
    #[rkyv(archived = ArchivedPodBytes20, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes20(RawBytes16, Bytes4);

    /// Wire-identical `#[repr(C)]` 32-byte (`align = 1`) POD archived representation for
    /// [`B256Bytes`] and `[u8; 32]`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize)]
    #[rkyv(archived = ArchivedPodBytes32, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes32(RawBytes16, RawBytes16);

    const _: () = {
        assert!(
            size_of::<ArchivedPodBytes16>() == size_of::<[u8; 16]>(),
            "ArchivedPodBytes16 size must match [u8; 16]"
        );
        assert!(
            align_of::<ArchivedPodBytes16>() == align_of::<[u8; 16]>(),
            "ArchivedPodBytes16 alignment must match [u8; 16]"
        );
        assert!(
            size_of::<ArchivedPodBytes20>() == size_of::<<AddressBytes as Archive>::Archived>(),
            "ArchivedPodBytes20 size must match ArchivedAddressBytes"
        );
        assert!(
            align_of::<ArchivedPodBytes20>() == align_of::<<AddressBytes as Archive>::Archived>(),
            "ArchivedPodBytes20 alignment must match ArchivedAddressBytes"
        );
        assert!(
            size_of::<ArchivedPodBytes32>() == size_of::<<B256Bytes as Archive>::Archived>(),
            "ArchivedPodBytes32 size must match ArchivedB256Bytes"
        );
        assert!(
            align_of::<ArchivedPodBytes32>() == align_of::<<B256Bytes as Archive>::Archived>(),
            "ArchivedPodBytes32 alignment must match ArchivedB256Bytes"
        );
    };

    #[inline]
    const fn pack4(b0: u8, b1: u8, b2: u8, b3: u8) -> Bytes4 {
        Bytes4(Bytes2(b0, b1), Bytes2(b2, b3))
    }

    #[inline]
    const fn pack16(b: [u8; 16]) -> RawBytes16 {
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
        ] = b;
        RawBytes16(
            Bytes8(pack4(b0, b1, b2, b3), pack4(b4, b5, b6, b7)),
            Bytes8(pack4(b8, b9, b10, b11), pack4(b12, b13, b14, b15)),
        )
    }

    #[inline]
    const fn pack20(b: [u8; 20]) -> RawBytes20 {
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
            b16,
            b17,
            b18,
            b19,
        ] = b;
        RawBytes20(
            pack16([
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
            ]),
            pack4(b16, b17, b18, b19),
        )
    }

    #[inline]
    const fn pack32(b: [u8; 32]) -> RawBytes32 {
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
        ] = b;
        RawBytes32(
            pack16([
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
            ]),
            pack16([
                b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
            ]),
        )
    }

    #[inline]
    const fn unpack4(v: ArchivedBytes4) -> [u8; 4] {
        let ArchivedBytes4(ArchivedBytes2(b0, b1), ArchivedBytes2(b2, b3)) = v;
        [b0, b1, b2, b3]
    }

    impl ArchivedPodBytes16 {
        /// Reads the archived 16-byte payload in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(&self) -> [u8; 16] {
            let [b0, b1, b2, b3] = unpack4(self.0.0);
            let [b4, b5, b6, b7] = unpack4(self.0.1);
            let [b8, b9, b10, b11] = unpack4(self.1.0);
            let [b12, b13, b14, b15] = unpack4(self.1.1);
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
            ]
        }
    }

    impl ArchivedPodBytes20 {
        /// Reads the archived 20-byte address payload in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(&self) -> [u8; 20] {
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
            ] = self.0.to_bytes();
            let [b16, b17, b18, b19] = unpack4(self.1);
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
                b18, b19,
            ]
        }
    }

    impl ArchivedPodBytes32 {
        /// Reads the archived 32-byte payload in identical byte order.
        #[inline]
        #[must_use]
        pub const fn to_bytes(&self) -> [u8; 32] {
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
            ] = self.0.to_bytes();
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
            ] = self.1.to_bytes();
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
                b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
            ]
        }
    }

    macro_rules! impl_pod_bytes_adapter {
        ($adapter:ident, $orig:ty, $raw:ident, $arch:ident, $pack:expr, $unpack:expr) => {
            #[derive(Debug)]
            pub struct $adapter;

            impl ArchiveWith<$orig> for $adapter {
                type Archived = $arch;
                type Resolver = <$raw as Archive>::Resolver;

                #[inline]
                fn resolve_with(
                    field: &$orig,
                    resolver: Self::Resolver,
                    out: Place<Self::Archived>,
                ) {
                    let raw: $raw = ($pack)(field);
                    raw.resolve(resolver, out);
                }
            }

            impl<S: Fallible + ?Sized> SerializeWith<$orig, S> for $adapter {
                #[inline]
                fn serialize_with(
                    field: &$orig,
                    serializer: &mut S,
                ) -> Result<Self::Resolver, S::Error> {
                    let raw: $raw = ($pack)(field);
                    RkyvSerialize::serialize(&raw, serializer)
                }
            }

            impl<D: Fallible + ?Sized> DeserializeWith<$arch, $orig, D> for $adapter {
                #[inline]
                fn deserialize_with(
                    field: &$arch,
                    _deserializer: &mut D,
                ) -> Result<$orig, D::Error> {
                    Ok(($unpack)(field))
                }
            }
        };
    }

    impl_pod_bytes_adapter!(
        Bytes16PodRkyv,
        [u8; 16],
        RawBytes16,
        ArchivedPodBytes16,
        |f: &[u8; 16]| pack16(*f),
        ArchivedPodBytes16::to_bytes
    );
    impl_pod_bytes_adapter!(
        Bytes32PodRkyv,
        [u8; 32],
        RawBytes32,
        ArchivedPodBytes32,
        |f: &[u8; 32]| pack32(*f),
        ArchivedPodBytes32::to_bytes
    );
    impl_pod_bytes_adapter!(
        AddressBytesPodRkyv,
        AddressBytes,
        RawBytes20,
        ArchivedPodBytes20,
        |f: &AddressBytes| pack20(f.0),
        |a: &ArchivedPodBytes20| AddressBytes(a.to_bytes())
    );
    impl_pod_bytes_adapter!(
        B256BytesPodRkyv,
        B256Bytes,
        RawBytes32,
        ArchivedPodBytes32,
        |f: &B256Bytes| pack32(f.0),
        |a: &ArchivedPodBytes32| B256Bytes(a.to_bytes())
    );

    pub trait WireIdenticalPod<O: Archive>: ArchiveWith<O> {
        const LAYOUT_ASSERT: () = {
            assert!(
                size_of::<Self::Archived>() == size_of::<O::Archived>(),
                "POD adapter archived size must match legacy archived size"
            );
            assert!(
                align_of::<Self::Archived>() == align_of::<O::Archived>(),
                "POD adapter archived alignment must match legacy archived alignment"
            );
        };
        fn decode_elem(archived: &Self::Archived) -> O;
    }

    impl WireIdenticalPod<[u8; 16]> for Bytes16PodRkyv {
        #[inline]
        fn decode_elem(archived: &Self::Archived) -> [u8; 16] {
            archived.to_bytes()
        }
    }

    impl WireIdenticalPod<B256Bytes> for B256BytesPodRkyv {
        #[inline]
        fn decode_elem(archived: &Self::Archived) -> B256Bytes {
            B256Bytes(archived.to_bytes())
        }
    }

    /// Inline `Option<O>` wrapper preserving exact `rkyv::option::ArchivedOption` tag
    /// validation (`0 | 1`) while eliminating out-of-line `Map::deserialize_with` calls.
    #[derive(Debug)]
    pub struct OptionPodRkyv<A>(PhantomData<A>);

    impl<A: ArchiveWith<O>, O> ArchiveWith<Option<O>> for OptionPodRkyv<A> {
        type Archived = rkyv::option::ArchivedOption<A::Archived>;
        type Resolver = Option<A::Resolver>;

        #[inline]
        fn resolve_with(field: &Option<O>, resolver: Self::Resolver, out: Place<Self::Archived>) {
            rkyv::with::Map::<A>::resolve_with(field, resolver, out);
        }
    }

    impl<A, O, S> SerializeWith<Option<O>, S> for OptionPodRkyv<A>
    where
        A: SerializeWith<O, S>,
        S: Fallible + ?Sized,
    {
        #[inline]
        fn serialize_with(
            field: &Option<O>,
            serializer: &mut S,
        ) -> Result<Self::Resolver, S::Error> {
            match field {
                Some(v) => Ok(Some(A::serialize_with(v, serializer)?)),
                None => Ok(None),
            }
        }
    }

    impl<A, O, D> DeserializeWith<rkyv::option::ArchivedOption<A::Archived>, Option<O>, D>
        for OptionPodRkyv<A>
    where
        O: Archive,
        A: WireIdenticalPod<O>,
        D: Fallible + ?Sized,
    {
        #[inline]
        fn deserialize_with(
            field: &rkyv::option::ArchivedOption<A::Archived>,
            _deserializer: &mut D,
        ) -> Result<Option<O>, D::Error> {
            Ok(match field {
                rkyv::option::ArchivedOption::Some(v) => Some(A::decode_elem(v)),
                rkyv::option::ArchivedOption::None => None,
            })
        }
    }

    /// Zero-scratch `rkyv::with` adapter for `Vec<O>` preserving `COPY_OPTIMIZATION`
    /// `serialize_from_slice` and zero-loop POD `bytecheck`.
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

use pod_rkyv::{
    AddressBytesPodRkyv, B256BytesPodRkyv, Bytes16PodRkyv, Bytes32PodRkyv, OptionPodRkyv, VecPodMap,
};
pub use pod_rkyv::{ArchivedPodBytes16, ArchivedPodBytes20, ArchivedPodBytes32};

type HmacSha256 = Hmac<Sha256>;

/// `HPMX` lane for outbound [`ProtectionTriggerIntent`] requests (`sentinel -> guardian`).
pub const GUARDIAN_LANE_TRIGGER_INTENT: u8 = 0;

/// `HPMX` lane for outbound [`ProtectionIntentCancel`] reorg cancellations (`sentinel -> guardian`).
pub const GUARDIAN_LANE_INTENT_CANCEL: u8 = 1;

/// `HPMX` lane for [`ProtectionIntentAck`] replies (`guardian -> sentinel`).
pub const GUARDIAN_LANE_INTENT_ACK: u8 = 2;

/// Hard upper bound on guardian intent lifetime (`expires_at_unix_secs <= now + 12s`,
/// `SPEC-14 §3.6`, `ADR-030 §3`).
pub const MAX_GUARDIAN_INTENT_TTL_SECS: u64 = 12;

/// Minimum required session HMAC-SHA256 shared secret length in bytes (256 bits).
pub const MIN_GUARDIAN_HMAC_KEY_LEN: usize = 32;

/// Maximum `HPMX` payload length permitted on `/run/hpm/sentinel-exec.sock` (`64 KiB`).
pub const MAX_GUARDIAN_FRAME_BYTES: u32 = 64 * 1024;

/// Maximum valid unwind percentage in basis points (`100.00%`).
pub const MAX_UNWIND_PCT_BPS: u16 = 10_000;

/// Canonical domain separator for [`ProtectionTriggerIntent`] RFC-2104 HMAC-SHA256 tags.
pub const GUARDIAN_HMAC_DOMAIN_TRIGGER_V1: &[u8] = b"hpm.guardian.trigger_intent.v1";

/// Canonical domain separator for [`ProtectionIntentCancel`] RFC-2104 HMAC-SHA256 tags.
pub const GUARDIAN_HMAC_DOMAIN_CANCEL_V1: &[u8] = b"hpm.guardian.intent_cancel.v1";

/// `rkyv`-archivable confirmation confidence tier mirrored 1:1 with
/// [`hpm_kernel::ConfirmationTier`] (`SPEC-14 §3.5 & §5.3`).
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
pub enum GuardianConfirmationTier {
    /// Unconfirmed Ethereum L1 mempool tx (default `M_tier = 30_000` = `3.00x`).
    Tier0UnconfirmedMempool = 0,
    /// Append-only OP 200 ms Flashblock or Arbitrum 125 ms Fast Feed (`M_tier = 15_000` = `1.50x`).
    Tier1SequencerPreconf = 1,
    /// Canonical sealed block — ETH L1 or Base post-Denim 200 ms (`M_tier = 11_500` = `1.15x`).
    Tier2CanonicalBlock = 2,
}

impl GuardianConfirmationTier {
    /// Returns the canonical wire discriminant byte (`0..=2`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tier0UnconfirmedMempool => 0,
            Self::Tier1SequencerPreconf => 1,
            Self::Tier2CanonicalBlock => 2,
        }
    }
}

impl From<ConfirmationTier> for GuardianConfirmationTier {
    fn from(value: ConfirmationTier) -> Self {
        match value {
            ConfirmationTier::Tier0UnconfirmedMempool => Self::Tier0UnconfirmedMempool,
            ConfirmationTier::Tier1SequencerPreconf => Self::Tier1SequencerPreconf,
            ConfirmationTier::Tier2CanonicalBlock => Self::Tier2CanonicalBlock,
        }
    }
}

impl From<GuardianConfirmationTier> for ConfirmationTier {
    fn from(value: GuardianConfirmationTier) -> Self {
        match value {
            GuardianConfirmationTier::Tier0UnconfirmedMempool => Self::Tier0UnconfirmedMempool,
            GuardianConfirmationTier::Tier1SequencerPreconf => Self::Tier1SequencerPreconf,
            GuardianConfirmationTier::Tier2CanonicalBlock => Self::Tier2CanonicalBlock,
        }
    }
}

/// Inclusion-rail atomic bundle conditioning mode (`SPEC-14 §3.5 & §5.3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BundleConditioningMode {
    /// Ethereum L1 atomic backrun `[T_threat, T_exit]` (`canRevert: false`, `T_threat` omitted
    /// from `revertingTxHashes` / `droppingTxHashes`).
    L1AtomicBackrun = 0,
    /// Ethereum L1 atomic frontrun `[T_exit, T_threat]` conditioned on `T_threat` still succeeding.
    L1AtomicFrontrunIfPreserving = 1,
    /// Ethereum L1 private standalone exit gated by the 5-point anti-bait credibility proof.
    L1PrivateStandaloneCredible = 2,
    /// L2 sequencer Priority Gas Auction (`eth_sendRawTransaction` on Base 200 ms, OP 200 ms
    /// Flashblock `k+1`, or Arbitrum 125 ms PGA / FCFS fallback).
    L2SequencerPga = 3,
}

impl BundleConditioningMode {
    /// Returns the canonical wire discriminant byte (`0..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::L1AtomicBackrun => 0,
            Self::L1AtomicFrontrunIfPreserving => 1,
            Self::L1PrivateStandaloneCredible => 2,
            Self::L2SequencerPga => 3,
        }
    }
}

/// Zero-custody / delegated guardian execution tier declared by `policy "protect"` (`SPEC-14 §3.1
/// & §3.6`, `ADR-030 §3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum GuardianCustodyTier {
    /// Default zero-custody unsigned webhook / `SealedExecutable` export.
    Tier0UnsignedWebhook = 0,
    /// Makina Caliber pre-committed emergency unwind/repay Merkle leaf (`ADR-029` DS-2b).
    Tier1MakinaLeaf = 1,
    /// Safe Path A: rolling owner-pre-signed EIP-712 `SafeTx` guarded by `HpmPostConditionGuardV2`
    /// (zero Safe modules; preserves `ADR-029` `E7106` unchanged).
    Tier2SafePresigned = 2,
    /// Safe Path B: explicitly opted-in, manifest-codehash-pinned Safe Sentinel Exit Module
    /// (`ADR-030` targeted `E7106` carve-out).
    Tier2SafeModule = 3,
    /// Plain EOA isolated `hpm-exec` guardian strictly limited to `NativeArg`-enforceable exits
    /// (`E7100` fail-closed otherwise).
    Tier2EoaGuardian = 4,
}

impl GuardianCustodyTier {
    /// Returns the canonical wire discriminant byte (`0..=4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tier0UnsignedWebhook => 0,
            Self::Tier1MakinaLeaf => 1,
            Self::Tier2SafePresigned => 2,
            Self::Tier2SafeModule => 3,
            Self::Tier2EoaGuardian => 4,
        }
    }
}

/// `rkyv`-archivable wire representation of [`OverlayPin`] carried inside
/// [`ProtectionTriggerIntent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct OverlayPinWire {
    /// Numeric EVM chain ID (`1`, `10`, `8453`, `42161`).
    pub chain_id: u64,
    /// Canonical Layer-0 block number.
    pub canonical_block_number: u64,
    /// Canonical Layer-0 block hash.
    #[rkyv(with = B256BytesPodRkyv)]
    pub canonical_block_hash: B256Bytes,
    /// Parent hash of [`Self::canonical_block_hash`].
    #[rkyv(with = B256BytesPodRkyv)]
    pub canonical_parent_hash: B256Bytes,
    /// State root of [`Self::canonical_block_hash`].
    #[rkyv(with = B256BytesPodRkyv)]
    pub canonical_state_root: B256Bytes,
    /// `None` for canonical Layer 0; `Some(k)` for preconfirmation subblock index `k`.
    pub preconf_index: Option<u32>,
    /// Effective Unix timestamp in seconds.
    pub effective_timestamp: u64,
    /// Optional sub-second Unix timestamp in milliseconds.
    pub effective_timestamp_ms: Option<u64>,
    /// Effective EIP-1559 base fee per gas in wei.
    pub effective_base_fee_wei: u128,
    /// Verified block `PREVRANDAO` / `mixHash` (`FC-08`).
    #[rkyv(with = B256BytesPodRkyv)]
    pub prevrandao: B256Bytes,
    /// Monotonic reorg epoch.
    pub reorg_epoch: u64,
}

impl From<OverlayPin> for OverlayPinWire {
    fn from(pin: OverlayPin) -> Self {
        Self {
            chain_id: pin.chain.chain_id().0,
            canonical_block_number: pin.canonical_block_number,
            canonical_block_hash: B256Bytes::from(pin.canonical_block_hash),
            canonical_parent_hash: B256Bytes::from(pin.canonical_parent_hash),
            canonical_state_root: B256Bytes::from(pin.canonical_state_root),
            preconf_index: pin.preconf_index,
            effective_timestamp: pin.effective_timestamp,
            effective_timestamp_ms: pin.effective_timestamp_ms,
            effective_base_fee_wei: pin.effective_base_fee_wei,
            prevrandao: B256Bytes::from(pin.prevrandao),
            reorg_epoch: pin.reorg_epoch,
        }
    }
}

impl TryFrom<OverlayPinWire> for OverlayPin {
    type Error = ExExCoreError;

    fn try_from(wire: OverlayPinWire) -> Result<Self, Self::Error> {
        let chain = Chain::from_chain_id(wire.chain_id)?;
        Ok(Self {
            chain,
            canonical_block_number: wire.canonical_block_number,
            canonical_block_hash: wire.canonical_block_hash.to_b256(),
            canonical_parent_hash: wire.canonical_parent_hash.to_b256(),
            canonical_state_root: wire.canonical_state_root.to_b256(),
            preconf_index: wire.preconf_index,
            effective_timestamp: wire.effective_timestamp,
            effective_timestamp_ms: wire.effective_timestamp_ms,
            effective_base_fee_wei: wire.effective_base_fee_wei,
            prevrandao: wire.prevrandao.to_b256(),
            reorg_epoch: wire.reorg_epoch,
        })
    }
}

/// Authenticated, zero-custody protection trigger intent emitted by `hpm-exex-sentinel` to the
/// isolated out-of-process `hpm-exec` guardian daemon over `/run/hpm/sentinel-exec.sock`
/// (`SPEC-14 §3.6 & §5.3`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtectionTriggerIntent {
    /// Strictly increasing 1-based monotonic anti-replay sequence counter.
    pub intent_seq: u64,
    /// Numeric EVM chain ID (must match `overlay_pin.chain_id`).
    pub chain_id: u64,
    /// Exact `FC-08` overlay pin at which the threat and exit were simulated.
    pub overlay_pin: OverlayPinWire,
    /// Deterministic digest identifying the authorizing `policy "protect"` declaration.
    #[rkyv(with = B256BytesPodRkyv)]
    pub policy_id: B256Bytes,
    /// Holder custody account address (`recipient == holder` or mandate-listed recipient).
    #[rkyv(with = AddressBytesPodRkyv)]
    pub holder: AddressBytes,
    /// Deterministic key identifying the protected position.
    #[rkyv(with = B256BytesPodRkyv)]
    pub position_key: B256Bytes,
    /// Confirmation tier governing anti-bait multiplier `M_tier`.
    pub confirmation_tier: GuardianConfirmationTier,
    /// Custody execution path authorized by the protection policy.
    pub custody_tier: GuardianCustodyTier,
    /// BLAKE3 digest over the deterministic trigger evidence bundle.
    #[rkyv(with = B256BytesPodRkyv)]
    pub trigger_evidence_blake3: B256Bytes,
    /// Optional threat transaction hash (populated for mempool/subblock triggers).
    #[rkyv(with = OptionPodRkyv<B256BytesPodRkyv>)]
    pub threat_tx_hash: Option<B256Bytes>,
    /// Exact digest of the pre-computed `HotExitPlan` / `SealedExecutable` artifact.
    #[rkyv(with = B256BytesPodRkyv)]
    pub exit_plan_digest: B256Bytes,
    /// Authorized unwind percentage in basis points (`1..=10_000`).
    pub unwind_pct_bps: u16,
    /// Maximum allowable priority fee / builder bribe in native wei (from `hpm-kernel` `(I3)`).
    pub c_bribe_max_wei: u128,
    /// Short hard expiry timestamp in Unix seconds (MUST satisfy `now <= expires_at <= now + 12`).
    pub expires_at_unix_secs: u64,
    /// Selected L1 atomic bundle or L2 PGA inclusion conditioning mode.
    pub bundle_conditioning: BundleConditioningMode,
    /// Optional RFC-4122 builder `replacementUuid` for L1 bundle cancellation on reorg.
    #[rkyv(with = OptionPodRkyv<Bytes16PodRkyv>)]
    pub replacement_uuid: Option<[u8; 16]>,
    /// Session-scoped RFC-2104 HMAC-SHA256 tag over canonical intent bytes (NOT an EVM signature).
    #[rkyv(with = Bytes32PodRkyv)]
    pub ipc_auth_hmac: [u8; 32],
}

impl ProtectionTriggerIntent {
    /// Exact archived byte size of [`ProtectionTriggerIntent`] (`496` bytes).
    pub const ARCHIVED_LEN: usize = size_of::<ArchivedProtectionTriggerIntent>();

    /// Serializes this intent with `rkyv 0.8.18` directly into caller-provided `dst` with zero
    /// heap allocations and zero `Arena` scratch space, returning the encoded byte slice.
    ///
    /// The encoded bytes are bit-for-bit identical to [`crate::ipc::rkyv_to_aligned_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
    pub fn encode_rkyv_into<'a>(
        &self,
        dst: &'a mut [u8; Self::ARCHIVED_LEN],
    ) -> Result<&'a [u8], ExExCoreError> {
        let mut serializer = Serializer::new(Buffer::from(dst.as_mut_slice()), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::Bytecheck(format!("serialize ProtectionTriggerIntent: {err}"))
        })?;
        let written = serializer.into_writer().len();
        dst.get(..written).ok_or_else(|| {
            ExExCoreError::Bytecheck(
                "serialized ProtectionTriggerIntent length exceeds ARCHIVED_LEN".to_owned(),
            )
        })
    }

    /// Serializes this intent into an exact-capacity 16-byte-aligned [`AlignedVec<16>`] without
    /// allocating an `rkyv` `Arena` or performing buffer reallocations.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let mut serializer =
            Serializer::new(AlignedVec::<16>::with_capacity(Self::ARCHIVED_LEN), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::Bytecheck(format!("serialize ProtectionTriggerIntent: {err}"))
        })?;
        Ok(serializer.into_writer())
    }
}

/// Authenticated reorg cancellation notice sent to the isolated `hpm-exec` guardian
/// (`SPEC-14 §2.4`).
///
/// Instructs the guardian to cancel unmined L1 builder bundles (`replacementUuid`) and replace
/// stale unconfirmed exits tied to `orphaned_block_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtectionIntentCancel {
    /// Strictly increasing 1-based monotonic anti-replay sequence counter.
    pub intent_seq: u64,
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Newly incremented reorg epoch triggering this cancellation.
    pub reorg_epoch: u64,
    /// Orphaned block hash whose pending intents must be cancelled.
    #[rkyv(with = B256BytesPodRkyv)]
    pub orphaned_block_hash: B256Bytes,
    /// Builder `replacementUuid` values to cancel on Ethereum L1 relays.
    #[rkyv(with = VecPodMap<Bytes16PodRkyv>)]
    pub replacement_uuids: Vec<[u8; 16]>,
    /// Short hard expiry timestamp in Unix seconds (MUST satisfy `now <= expires_at <= now + 12`).
    pub expires_at_unix_secs: u64,
    /// Session-scoped RFC-2104 HMAC-SHA256 tag over canonical cancel bytes.
    #[rkyv(with = Bytes32PodRkyv)]
    pub ipc_auth_hmac: [u8; 32],
}

/// Outcome status returned by the isolated `hpm-exec` guardian in [`ProtectionIntentAck`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum GuardianIntentStatus {
    /// Intent authenticated and queued for independent `evm2` re-simulation and gating.
    Accepted = 0,
    /// Intent passed independent `evm2` + `verify_executable_gate` and was submitted to rail.
    Submitted = 1,
    /// Pending intent/bundle was cancelled cleanly upon reorg notice.
    Cancelled = 2,
    /// Rejected due to `SO_PEERCRED` or HMAC-SHA256 authentication failure (`E9130`).
    RejectedAuth = 3,
    /// Rejected because `expires_at_unix_secs` was expired or exceeded `+12s` TTL bound (`E9130`).
    RejectedExpired = 4,
    /// Rejected because `intent_seq` was zero or non-monotonic replay (`E9130`).
    RejectedReplay = 5,
    /// Rejected by independent `hpm-exec` `evm2` re-simulation or `verify_executable_gate`.
    RejectedGateFailed = 6,
    /// Rejected because the pinned block hash was superseded by a canonical reorg.
    RejectedReorged = 7,
}

/// Structured acknowledgment returned by the isolated `hpm-exec` guardian daemon over
/// `/run/hpm/sentinel-exec.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtectionIntentAck {
    /// Echoed monotonic `intent_seq`.
    pub intent_seq: u64,
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Structured guardian decision status.
    pub status: GuardianIntentStatus,
    /// Optional numeric HPM diagnostic code (e.g., `9130`, `7100`, `7106`, `8102`).
    pub diag_code: Option<u16>,
    /// Submitted transaction or bundle hash when `status == GuardianIntentStatus::Submitted`.
    #[rkyv(with = OptionPodRkyv<B256BytesPodRkyv>)]
    pub tx_hash: Option<B256Bytes>,
    /// Concise human-readable status or rejection reason.
    pub detail: String,
}

impl ProtectionIntentAck {
    /// Serializes this guardian acknowledgment into a pre-sized 16-byte-aligned
    /// [`AlignedVec<16>`] without allocating an `rkyv` `Arena` (`ProtectionIntentAck` contains
    /// only fixed fields and `detail: String`, requiring no scratch allocator).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        // Out-of-line `String` payloads (> 8 bytes) precede the root struct, padded up to
        // `align_of::<ArchivedProtectionIntentAck>()`, so `+ 16` headroom guarantees zero reallocs.
        let cap = size_of::<ArchivedProtectionIntentAck>()
            .saturating_add(self.detail.len())
            .saturating_add(16);
        let mut serializer = Serializer::new(AlignedVec::<16>::with_capacity(cap), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::Bytecheck(format!("serialize ProtectionIntentAck: {err}"))
        })?;
        Ok(serializer.into_writer())
    }
}

/// Validates minimum shared HMAC key length (`>= 32` bytes) and initializes `HmacSha256`.
fn init_hmac(key: &[u8]) -> Result<HmacSha256, ExExCoreError> {
    if key.len() < MIN_GUARDIAN_HMAC_KEY_LEN {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "guardian HMAC session key length {} < required minimum {MIN_GUARDIAN_HMAC_KEY_LEN} bytes",
            key.len()
        )));
    }
    HmacSha256::new_from_slice(key)
        .map_err(|err| ExExCoreError::GuardianAuthFailed(format!("HMAC key init failed: {err}")))
}

fn update_opt_u32(mac: &mut HmacSha256, val: Option<u32>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v.to_le_bytes());
        }
        None => mac.update(&[0u8]),
    }
}

fn update_opt_u64(mac: &mut HmacSha256, val: Option<u64>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v.to_le_bytes());
        }
        None => mac.update(&[0u8]),
    }
}

fn update_opt_b256(mac: &mut HmacSha256, val: Option<B256Bytes>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v.0);
        }
        None => mac.update(&[0u8]),
    }
}

fn update_opt_uuid(mac: &mut HmacSha256, val: Option<[u8; 16]>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v);
        }
        None => mac.update(&[0u8]),
    }
}

/// Computes the canonical RFC-2104 HMAC-SHA256 tag over every authenticated field of `intent`
/// (zero heap allocations, zero cloning, domain-separated via
/// [`GUARDIAN_HMAC_DOMAIN_TRIGGER_V1`]).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn compute_trigger_intent_hmac(
    key: &[u8],
    intent: &ProtectionTriggerIntent,
) -> Result<[u8; 32], ExExCoreError> {
    let mut mac = init_hmac(key)?;
    mac.update(GUARDIAN_HMAC_DOMAIN_TRIGGER_V1);
    mac.update(&intent.intent_seq.to_le_bytes());
    mac.update(&intent.chain_id.to_le_bytes());

    // Canonical OverlayPinWire fields.
    let pin = &intent.overlay_pin;
    mac.update(&pin.chain_id.to_le_bytes());
    mac.update(&pin.canonical_block_number.to_le_bytes());
    mac.update(&pin.canonical_block_hash.0);
    mac.update(&pin.canonical_parent_hash.0);
    mac.update(&pin.canonical_state_root.0);
    update_opt_u32(&mut mac, pin.preconf_index);
    mac.update(&pin.effective_timestamp.to_le_bytes());
    update_opt_u64(&mut mac, pin.effective_timestamp_ms);
    mac.update(&pin.effective_base_fee_wei.to_le_bytes());
    mac.update(&pin.prevrandao.0);
    mac.update(&pin.reorg_epoch.to_le_bytes());

    mac.update(&intent.policy_id.0);
    mac.update(&intent.holder.0);
    mac.update(&intent.position_key.0);
    mac.update(&[intent.confirmation_tier.as_u8()]);
    mac.update(&[intent.custody_tier.as_u8()]);
    mac.update(&intent.trigger_evidence_blake3.0);
    update_opt_b256(&mut mac, intent.threat_tx_hash);
    mac.update(&intent.exit_plan_digest.0);
    mac.update(&intent.unwind_pct_bps.to_le_bytes());
    mac.update(&intent.c_bribe_max_wei.to_le_bytes());
    mac.update(&intent.expires_at_unix_secs.to_le_bytes());
    mac.update(&[intent.bundle_conditioning.as_u8()]);
    update_opt_uuid(&mut mac, intent.replacement_uuid);

    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(out.as_slice());
    Ok(tag)
}

/// Computes the canonical RFC-2104 HMAC-SHA256 tag over every authenticated field of `cancel`
/// (domain-separated via [`GUARDIAN_HMAC_DOMAIN_CANCEL_V1`]).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn compute_intent_cancel_hmac(
    key: &[u8],
    cancel: &ProtectionIntentCancel,
) -> Result<[u8; 32], ExExCoreError> {
    let mut mac = init_hmac(key)?;
    mac.update(GUARDIAN_HMAC_DOMAIN_CANCEL_V1);
    mac.update(&cancel.intent_seq.to_le_bytes());
    mac.update(&cancel.chain_id.to_le_bytes());
    mac.update(&cancel.reorg_epoch.to_le_bytes());
    mac.update(&cancel.orphaned_block_hash.0);
    let uuid_count = u64::try_from(cancel.replacement_uuids.len()).unwrap_or(u64::MAX);
    mac.update(&uuid_count.to_le_bytes());
    for uuid in &cancel.replacement_uuids {
        mac.update(uuid);
    }
    mac.update(&cancel.expires_at_unix_secs.to_le_bytes());

    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(out.as_slice());
    Ok(tag)
}

/// Signs `intent` in place by computing and setting [`ProtectionTriggerIntent::ipc_auth_hmac`].
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn sign_trigger_intent(
    key: &[u8],
    intent: &mut ProtectionTriggerIntent,
) -> Result<(), ExExCoreError> {
    intent.ipc_auth_hmac = compute_trigger_intent_hmac(key, intent)?;
    Ok(())
}

/// Signs `cancel` in place by computing and setting [`ProtectionIntentCancel::ipc_auth_hmac`].
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn sign_intent_cancel(
    key: &[u8],
    cancel: &mut ProtectionIntentCancel,
) -> Result<(), ExExCoreError> {
    cancel.ipc_auth_hmac = compute_intent_cancel_hmac(key, cancel)?;
    Ok(())
}

fn verify_seq_and_ttl(
    intent_seq: u64,
    expires_at_unix_secs: u64,
    now_unix_secs: u64,
    last_accepted_seq: Option<u64>,
) -> Result<(), ExExCoreError> {
    if intent_seq == 0 {
        return Err(ExExCoreError::GuardianAuthFailed(
            "intent_seq must be >= 1".to_owned(),
        ));
    }
    if let Some(prev) = last_accepted_seq
        && intent_seq <= prev
    {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "replayed or non-monotonic intent_seq {intent_seq} <= last_accepted {prev}"
        )));
    }
    if expires_at_unix_secs < now_unix_secs {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "guardian intent expired: expires_at={expires_at_unix_secs} < now={now_unix_secs}"
        )));
    }
    let max_allowed_expiry = now_unix_secs.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS);
    if expires_at_unix_secs > max_allowed_expiry {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "guardian intent TTL exceeds +{MAX_GUARDIAN_INTENT_TTL_SECS}s ceiling: expires_at={expires_at_unix_secs} > max={max_allowed_expiry}"
        )));
    }
    Ok(())
}

/// Verifies a [`ProtectionTriggerIntent`] fail-closed:
/// 1. Validates constant-time RFC-2104 HMAC-SHA256 (`subtle::ConstantTimeEq`).
/// 2. Validates `intent_seq >= 1` and strictly `> last_accepted_seq` (anti-replay).
/// 3. Validates `now_unix_secs <= expires_at_unix_secs <= now_unix_secs + 12` (`SPEC-14 §3.6`).
/// 4. Validates structural coherence (`overlay_pin.chain_id == chain_id`, supported chain ID, and
///    `1 <= unwind_pct_bps <= 10_000`).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) on any failed check.
pub fn verify_trigger_intent(
    key: &[u8],
    intent: &ProtectionTriggerIntent,
    now_unix_secs: u64,
    last_accepted_seq: Option<u64>,
) -> Result<(), ExExCoreError> {
    let expected = compute_trigger_intent_hmac(key, intent)?;
    if !bool::from(expected.ct_eq(&intent.ipc_auth_hmac)) {
        return Err(ExExCoreError::GuardianAuthFailed(
            "ProtectionTriggerIntent HMAC-SHA256 verification failed".to_owned(),
        ));
    }
    verify_seq_and_ttl(
        intent.intent_seq,
        intent.expires_at_unix_secs,
        now_unix_secs,
        last_accepted_seq,
    )?;
    if intent.overlay_pin.chain_id != intent.chain_id {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "intent chain_id {} != overlay_pin.chain_id {}",
            intent.chain_id, intent.overlay_pin.chain_id
        )));
    }
    if Chain::from_chain_id(intent.chain_id).is_err() {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "unsupported guardian intent chain_id {}",
            intent.chain_id
        )));
    }
    if intent.unwind_pct_bps == 0 || intent.unwind_pct_bps > MAX_UNWIND_PCT_BPS {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "invalid unwind_pct_bps {} (allowed 1..={MAX_UNWIND_PCT_BPS})",
            intent.unwind_pct_bps
        )));
    }
    Ok(())
}

/// Verifies a [`ProtectionIntentCancel`] fail-closed (constant-time HMAC-SHA256, monotonic
/// `intent_seq`, bounded `+12s` TTL, and supported `chain_id`).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) on any failed check.
pub fn verify_intent_cancel(
    key: &[u8],
    cancel: &ProtectionIntentCancel,
    now_unix_secs: u64,
    last_accepted_seq: Option<u64>,
) -> Result<(), ExExCoreError> {
    let expected = compute_intent_cancel_hmac(key, cancel)?;
    if !bool::from(expected.ct_eq(&cancel.ipc_auth_hmac)) {
        return Err(ExExCoreError::GuardianAuthFailed(
            "ProtectionIntentCancel HMAC-SHA256 verification failed".to_owned(),
        ));
    }
    verify_seq_and_ttl(
        cancel.intent_seq,
        cancel.expires_at_unix_secs,
        now_unix_secs,
        last_accepted_seq,
    )?;
    if Chain::from_chain_id(cancel.chain_id).is_err() {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "unsupported guardian cancel chain_id {}",
            cancel.chain_id
        )));
    }
    Ok(())
}

/// Stateful monotonic sequence tracker enforcing strict anti-replay across both
/// [`ProtectionTriggerIntent`] and [`ProtectionIntentCancel`] messages.
///
/// Stores ZERO secret keys; callers supply the session HMAC secret slice on each verification
/// call. Advances [`Self::last_accepted_seq`] ONLY after every authentication, TTL, and coherence
/// check succeeds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardianIntentVerifier {
    last_accepted_seq: Option<u64>,
}

impl GuardianIntentVerifier {
    /// Creates a verifier seeded with an optional durably persisted `last_accepted_seq` from
    /// `redb`.
    #[must_use]
    pub const fn new(last_accepted_seq: Option<u64>) -> Self {
        Self { last_accepted_seq }
    }

    /// Returns the highest accepted `intent_seq` observed so far.
    #[must_use]
    pub const fn last_accepted_seq(&self) -> Option<u64> {
        self.last_accepted_seq
    }

    /// Verifies `intent` and advances [`Self::last_accepted_seq`] iff all checks pass.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) without advancing sequence state.
    pub fn verify_and_advance_trigger(
        &mut self,
        key: &[u8],
        intent: &ProtectionTriggerIntent,
        now_unix_secs: u64,
    ) -> Result<(), ExExCoreError> {
        verify_trigger_intent(key, intent, now_unix_secs, self.last_accepted_seq)?;
        self.last_accepted_seq = Some(intent.intent_seq);
        Ok(())
    }

    /// Verifies `cancel` and advances [`Self::last_accepted_seq`] iff all checks pass.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) without advancing sequence state.
    pub fn verify_and_advance_cancel(
        &mut self,
        key: &[u8],
        cancel: &ProtectionIntentCancel,
        now_unix_secs: u64,
    ) -> Result<(), ExExCoreError> {
        verify_intent_cancel(key, cancel, now_unix_secs, self.last_accepted_seq)?;
        self.last_accepted_seq = Some(cancel.intent_seq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{deserialize_rkyv_payload, rkyv_to_aligned_bytes};
    use alloy_primitives::B256;
    use hpm_domain::DiagCode;

    const TEST_KEY: [u8; 32] = [0x42u8; 32];
    const WRONG_KEY: [u8; 32] = [0x24u8; 32];
    const NOW: u64 = 1_793_901_800;

    fn sample_intent(seq: u64, expires_at: u64) -> ProtectionTriggerIntent {
        let pin = OverlayPin {
            chain: Chain::Base,
            canonical_block_number: 25_000_001,
            canonical_block_hash: B256::repeat_byte(0xAA),
            canonical_parent_hash: B256::repeat_byte(0x99),
            canonical_state_root: B256::repeat_byte(0xBB),
            preconf_index: None,
            effective_timestamp: NOW,
            effective_timestamp_ms: Some(NOW.saturating_mul(1_000)),
            effective_base_fee_wei: 50_000_000,
            prevrandao: B256::repeat_byte(0xCC),
            reorg_epoch: 1,
        };
        ProtectionTriggerIntent {
            intent_seq: seq,
            chain_id: Chain::Base.chain_id().0,
            overlay_pin: OverlayPinWire::from(pin),
            policy_id: B256Bytes([0x11; 32]),
            holder: AddressBytes([0x22; 20]),
            position_key: B256Bytes([0x33; 32]),
            confirmation_tier: GuardianConfirmationTier::from(
                ConfirmationTier::Tier2CanonicalBlock,
            ),
            custody_tier: GuardianCustodyTier::Tier2SafePresigned,
            trigger_evidence_blake3: B256Bytes([0x44; 32]),
            threat_tx_hash: Some(B256Bytes([0x55; 32])),
            exit_plan_digest: B256Bytes([0x66; 32]),
            unwind_pct_bps: 10_000,
            c_bribe_max_wei: 5_000_000_000_000_000,
            expires_at_unix_secs: expires_at,
            bundle_conditioning: BundleConditioningMode::L2SequencerPga,
            replacement_uuid: Some([0x77; 16]),
            ipc_auth_hmac: [0u8; 32],
        }
    }

    #[test]
    fn trigger_intent_hmac_sign_verify_rkyv_and_replay_rejection() {
        let mut verifier = GuardianIntentVerifier::new(None);
        let mut intent = sample_intent(1, NOW.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS));
        sign_trigger_intent(&TEST_KEY, &mut intent).expect("sign trigger intent");

        // Round-trip through rkyv + bytecheck.
        let encoded = rkyv_to_aligned_bytes(&intent).expect("encode trigger intent");
        let decoded: ProtectionTriggerIntent =
            deserialize_rkyv_payload(&encoded).expect("decode trigger intent");
        assert_eq!(decoded, intent);

        // First verification succeeds and advances sequence.
        verifier
            .verify_and_advance_trigger(&TEST_KEY, &decoded, NOW)
            .expect("verify trigger intent");
        assert_eq!(verifier.last_accepted_seq(), Some(1));

        // Exact replay fails with E9130.
        let replay_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &decoded, NOW)
            .unwrap_err();
        assert_eq!(replay_err.diag_code(), DiagCode::E9130);

        // Wrong key fails with E9130.
        let mut next = sample_intent(2, NOW.saturating_add(5));
        sign_trigger_intent(&TEST_KEY, &mut next).expect("sign next trigger");
        let wrong_key_err = verifier
            .verify_and_advance_trigger(&WRONG_KEY, &next, NOW)
            .unwrap_err();
        assert_eq!(wrong_key_err.diag_code(), DiagCode::E9130);
        assert_eq!(verifier.last_accepted_seq(), Some(1));

        // Short key (< 32 B) fails closed with E9130.
        let short_err = sign_trigger_intent(&[0x11; 16], &mut next).unwrap_err();
        assert_eq!(short_err.diag_code(), DiagCode::E9130);

        // Tampering any field invalidates HMAC with E9130.
        let mut tampered = next.clone();
        tampered.c_bribe_max_wei = tampered.c_bribe_max_wei.saturating_add(1);
        let tamper_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &tampered, NOW)
            .unwrap_err();
        assert_eq!(tamper_err.diag_code(), DiagCode::E9130);

        // Tampering overlay_pin.reorg_epoch invalidates HMAC with E9130.
        let mut tampered_pin = next;
        tampered_pin.overlay_pin.reorg_epoch =
            tampered_pin.overlay_pin.reorg_epoch.saturating_add(1);
        assert_eq!(
            verifier
                .verify_and_advance_trigger(&TEST_KEY, &tampered_pin, NOW)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9130
        );

        // Cancel message advances the shared monotonic sequence space cleanly.
        let mut cancel = ProtectionIntentCancel {
            intent_seq: 2,
            chain_id: Chain::Base.chain_id().0,
            reorg_epoch: 2,
            orphaned_block_hash: B256Bytes([0xAA; 32]),
            replacement_uuids: vec![[0x77; 16]],
            expires_at_unix_secs: NOW.saturating_add(4),
            ipc_auth_hmac: [0u8; 32],
        };
        sign_intent_cancel(&TEST_KEY, &mut cancel).expect("sign cancel");
        verifier
            .verify_and_advance_cancel(&TEST_KEY, &cancel, NOW)
            .expect("verify cancel");
        assert_eq!(verifier.last_accepted_seq(), Some(2));

        // Ack round-trips through rkyv cleanly.
        let ack = ProtectionIntentAck {
            intent_seq: 2,
            chain_id: Chain::Base.chain_id().0,
            status: GuardianIntentStatus::Cancelled,
            diag_code: None,
            tx_hash: None,
            detail: "cancelled stale bundle".to_owned(),
        };
        let ack_bytes = rkyv_to_aligned_bytes(&ack).expect("encode ack");
        let ack_decoded: ProtectionIntentAck =
            deserialize_rkyv_payload(&ack_bytes).expect("decode ack");
        assert_eq!(ack, ack_decoded);
    }

    #[test]
    fn guardian_rejects_expired_and_over_ttl_12s_and_zero_seq() {
        let mut verifier = GuardianIntentVerifier::new(None);

        // Over +12s horizon -> E9130.
        let mut too_long = sample_intent(
            1,
            NOW.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS)
                .saturating_add(1),
        );
        sign_trigger_intent(&TEST_KEY, &mut too_long).expect("sign too_long");
        let over_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &too_long, NOW)
            .unwrap_err();
        assert_eq!(over_err.diag_code(), DiagCode::E9130);

        // Already expired -> E9130.
        let mut expired = sample_intent(1, NOW.saturating_sub(1));
        sign_trigger_intent(&TEST_KEY, &mut expired).expect("sign expired");
        let exp_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &expired, NOW)
            .unwrap_err();
        assert_eq!(exp_err.diag_code(), DiagCode::E9130);

        // Zero intent_seq -> E9130.
        let mut zero_seq = sample_intent(0, NOW.saturating_add(5));
        sign_trigger_intent(&TEST_KEY, &mut zero_seq).expect("sign zero_seq");
        let seq_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &zero_seq, NOW)
            .unwrap_err();
        assert_eq!(seq_err.diag_code(), DiagCode::E9130);

        assert_eq!(verifier.last_accepted_seq(), None);

        // ConfirmationTier round-trip.
        for tier in [
            ConfirmationTier::Tier0UnconfirmedMempool,
            ConfirmationTier::Tier1SequencerPreconf,
            ConfirmationTier::Tier2CanonicalBlock,
        ] {
            let wire = GuardianConfirmationTier::from(tier);
            assert_eq!(ConfirmationTier::from(wire), tier);
        }
    }

    proptest::proptest! {
        #[test]
        fn guardian_hmac_rejects_any_tag_bit_flip_or_over_ttl(
            seq in 1u64..1_000_000,
            ttl_secs in 0u64..=30,
            bit_idx in 0usize..256,
        ) {
            let mut intent = sample_intent(seq, NOW.saturating_add(ttl_secs));
            sign_trigger_intent(&TEST_KEY, &mut intent).expect("sign");

            let verify_res = verify_trigger_intent(&TEST_KEY, &intent, NOW, None);
            if ttl_secs <= MAX_GUARDIAN_INTENT_TTL_SECS {
                proptest::prop_assert!(verify_res.is_ok());
            } else {
                let err = verify_res.unwrap_err();
                proptest::prop_assert_eq!(err.diag_code(), DiagCode::E9130);
            }

            // Flip one bit in the HMAC tag -> MUST always fail with E9130.
            let mut bad = intent;
            let byte_pos = bit_idx >> 3;
            let mask = 1u8 << (bit_idx & 7);
            if let Some(slot) = bad.ipc_auth_hmac.get_mut(byte_pos) {
                *slot ^= mask;
            }
            let flip_err = verify_trigger_intent(&TEST_KEY, &bad, NOW, None).unwrap_err();
            proptest::prop_assert_eq!(flip_err.diag_code(), DiagCode::E9130);
        }
    }

    #[test]
    fn trigger_intent_zero_alloc_rkyv_matches_reference_across_options_enums_and_dirty_buffers() {
        let tiers = [
            GuardianConfirmationTier::Tier0UnconfirmedMempool,
            GuardianConfirmationTier::Tier1SequencerPreconf,
            GuardianConfirmationTier::Tier2CanonicalBlock,
        ];
        let custodies = [
            GuardianCustodyTier::Tier0UnsignedWebhook,
            GuardianCustodyTier::Tier1MakinaLeaf,
            GuardianCustodyTier::Tier2SafePresigned,
            GuardianCustodyTier::Tier2SafeModule,
            GuardianCustodyTier::Tier2EoaGuardian,
        ];
        let modes = [
            BundleConditioningMode::L1AtomicBackrun,
            BundleConditioningMode::L1AtomicFrontrunIfPreserving,
            BundleConditioningMode::L1PrivateStandaloneCredible,
            BundleConditioningMode::L2SequencerPga,
        ];

        // Cover all 2^4 = 16 Option<T> combinations alongside every enum variant.
        for mask in 0u8..16 {
            let mut intent = sample_intent(
                u64::from(mask).saturating_add(1),
                NOW.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS),
            );
            intent.overlay_pin.preconf_index = ((mask & 1) != 0).then_some(7);
            intent.overlay_pin.effective_timestamp_ms =
                ((mask & 2) != 0).then_some(NOW.saturating_mul(1_000).saturating_add(250));
            intent.threat_tx_hash = ((mask & 4) != 0).then_some(B256Bytes([0x5A; 32]));
            intent.replacement_uuid = ((mask & 8) != 0).then_some([0xA5; 16]);
            intent.confirmation_tier = tiers
                .get(usize::from(mask) % tiers.len())
                .copied()
                .expect("tier index in bounds");
            intent.custody_tier = custodies
                .get(usize::from(mask) % custodies.len())
                .copied()
                .expect("custody index in bounds");
            intent.bundle_conditioning = modes
                .get(usize::from(mask) % modes.len())
                .copied()
                .expect("mode index in bounds");
            sign_trigger_intent(&TEST_KEY, &mut intent).expect("sign intent");

            let reference = rkyv_to_aligned_bytes(&intent).expect("ref encode");
            assert_eq!(reference.len(), ProtectionTriggerIntent::ARCHIVED_LEN);

            let aligned = intent.to_rkyv_bytes().expect("to_rkyv_bytes");
            assert_eq!(aligned.as_slice(), reference.as_slice());

            // Pre-fill stack buffer with 0xFF to prove zero stale-byte leakage in padding/None slots.
            let mut dirty_buf = [0xFFu8; ProtectionTriggerIntent::ARCHIVED_LEN];
            let encoded = intent
                .encode_rkyv_into(&mut dirty_buf)
                .expect("encode_rkyv_into dirty");
            assert_eq!(encoded, reference.as_slice());

            // Also verify writing through an unaligned byte offset (offset +1).
            let mut unaligned_storage = [0xAAu8; ProtectionTriggerIntent::ARCHIVED_LEN + 1];
            let unaligned_arr: &mut [u8; ProtectionTriggerIntent::ARCHIVED_LEN] = unaligned_storage
                .get_mut(1..)
                .expect("unaligned slice")
                .try_into()
                .expect("exact unaligned array slice");
            let unaligned_encoded = intent
                .encode_rkyv_into(unaligned_arr)
                .expect("encode_rkyv_into unaligned");
            assert_eq!(unaligned_encoded, reference.as_slice());

            let decoded: ProtectionTriggerIntent =
                deserialize_rkyv_payload(&aligned).expect("roundtrip decode");
            assert_eq!(decoded, intent);
        }
    }

    #[test]
    fn intent_ack_zero_arena_rkyv_matches_reference_across_detail_lengths_and_variants() {
        let statuses = [
            GuardianIntentStatus::Accepted,
            GuardianIntentStatus::Submitted,
            GuardianIntentStatus::Cancelled,
            GuardianIntentStatus::RejectedAuth,
            GuardianIntentStatus::RejectedExpired,
            GuardianIntentStatus::RejectedReplay,
            GuardianIntentStatus::RejectedGateFailed,
            GuardianIntentStatus::RejectedReorged,
        ];
        let long_detail = "guardian-rejection-".repeat(220);
        let details = [
            "",
            "ok",
            "1234567",
            "12345678",
            "123456789",
            "submitted via base sequencer pga rail",
            "utf8-✓-🚀-boundary-check",
            long_detail.as_str(),
        ];

        for (idx, (&status, &detail)) in statuses.iter().zip(details.iter()).enumerate() {
            let ack = ProtectionIntentAck {
                intent_seq: u64::try_from(idx).unwrap_or(0).saturating_add(1),
                chain_id: Chain::Base.chain_id().0,
                status,
                diag_code: ((idx & 1) != 0).then_some(9130),
                tx_hash: ((idx & 2) != 0).then_some(B256Bytes([0xEE; 32])),
                detail: detail.to_owned(),
            };
            let reference = rkyv_to_aligned_bytes(&ack).expect("ref ack encode");
            let fast = ack.to_rkyv_bytes().expect("fast ack encode");
            assert_eq!(fast.as_slice(), reference.as_slice());

            let decoded: ProtectionIntentAck =
                deserialize_rkyv_payload(&fast).expect("roundtrip ack decode");
            assert_eq!(decoded, ack);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyOverlayPinWire {
        chain_id: u64,
        canonical_block_number: u64,
        canonical_block_hash: B256Bytes,
        canonical_parent_hash: B256Bytes,
        canonical_state_root: B256Bytes,
        preconf_index: Option<u32>,
        effective_timestamp: u64,
        effective_timestamp_ms: Option<u64>,
        effective_base_fee_wei: u128,
        prevrandao: B256Bytes,
        reorg_epoch: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyProtectionTriggerIntent {
        intent_seq: u64,
        chain_id: u64,
        overlay_pin: LegacyOverlayPinWire,
        policy_id: B256Bytes,
        holder: AddressBytes,
        position_key: B256Bytes,
        confirmation_tier: GuardianConfirmationTier,
        custody_tier: GuardianCustodyTier,
        trigger_evidence_blake3: B256Bytes,
        threat_tx_hash: Option<B256Bytes>,
        exit_plan_digest: B256Bytes,
        unwind_pct_bps: u16,
        c_bribe_max_wei: u128,
        expires_at_unix_secs: u64,
        bundle_conditioning: BundleConditioningMode,
        replacement_uuid: Option<[u8; 16]>,
        ipc_auth_hmac: [u8; 32],
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyProtectionIntentCancel {
        intent_seq: u64,
        chain_id: u64,
        reorg_epoch: u64,
        orphaned_block_hash: B256Bytes,
        replacement_uuids: Vec<[u8; 16]>,
        expires_at_unix_secs: u64,
        ipc_auth_hmac: [u8; 32],
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyProtectionIntentAck {
        intent_seq: u64,
        chain_id: u64,
        status: GuardianIntentStatus,
        diag_code: Option<u16>,
        tx_hash: Option<B256Bytes>,
        detail: String,
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies bit-exact wire parity across all four guardian schemas"
    )]
    fn pod_mirror_guardian_wire_matches_legacy_layouts_bit_for_bit() {
        assert_eq!(
            size_of::<ArchivedOverlayPinWire>(),
            size_of::<ArchivedLegacyOverlayPinWire>()
        );
        assert_eq!(
            size_of::<ArchivedProtectionTriggerIntent>(),
            size_of::<ArchivedLegacyProtectionTriggerIntent>()
        );
        assert_eq!(
            size_of::<ArchivedProtectionIntentCancel>(),
            size_of::<ArchivedLegacyProtectionIntentCancel>()
        );
        assert_eq!(
            size_of::<ArchivedProtectionIntentAck>(),
            size_of::<ArchivedLegacyProtectionIntentAck>()
        );

        for with_opts in [false, true] {
            let mut intent = sample_intent(77, NOW.saturating_add(6));
            if with_opts {
                intent.overlay_pin.preconf_index = Some(9);
                intent.overlay_pin.effective_timestamp_ms =
                    Some(NOW.saturating_mul(1_000).saturating_add(250));
                intent.threat_tx_hash = Some(B256Bytes([0x5A; 32]));
                intent.replacement_uuid = Some([0xA5; 16]);
            } else {
                intent.overlay_pin.preconf_index = None;
                intent.overlay_pin.effective_timestamp_ms = None;
                intent.threat_tx_hash = None;
                intent.replacement_uuid = None;
            }
            let legacy_intent = LegacyProtectionTriggerIntent {
                intent_seq: intent.intent_seq,
                chain_id: intent.chain_id,
                overlay_pin: LegacyOverlayPinWire {
                    chain_id: intent.overlay_pin.chain_id,
                    canonical_block_number: intent.overlay_pin.canonical_block_number,
                    canonical_block_hash: intent.overlay_pin.canonical_block_hash,
                    canonical_parent_hash: intent.overlay_pin.canonical_parent_hash,
                    canonical_state_root: intent.overlay_pin.canonical_state_root,
                    preconf_index: intent.overlay_pin.preconf_index,
                    effective_timestamp: intent.overlay_pin.effective_timestamp,
                    effective_timestamp_ms: intent.overlay_pin.effective_timestamp_ms,
                    effective_base_fee_wei: intent.overlay_pin.effective_base_fee_wei,
                    prevrandao: intent.overlay_pin.prevrandao,
                    reorg_epoch: intent.overlay_pin.reorg_epoch,
                },
                policy_id: intent.policy_id,
                holder: intent.holder,
                position_key: intent.position_key,
                confirmation_tier: intent.confirmation_tier,
                custody_tier: intent.custody_tier,
                trigger_evidence_blake3: intent.trigger_evidence_blake3,
                threat_tx_hash: intent.threat_tx_hash,
                exit_plan_digest: intent.exit_plan_digest,
                unwind_pct_bps: intent.unwind_pct_bps,
                c_bribe_max_wei: intent.c_bribe_max_wei,
                expires_at_unix_secs: intent.expires_at_unix_secs,
                bundle_conditioning: intent.bundle_conditioning,
                replacement_uuid: intent.replacement_uuid,
                ipc_auth_hmac: intent.ipc_auth_hmac,
            };
            let pod_bytes = intent.to_rkyv_bytes().expect("pod intent");
            let leg_bytes = rkyv_to_aligned_bytes(&legacy_intent).expect("legacy intent");
            assert_eq!(pod_bytes.as_slice(), leg_bytes.as_slice());
            let decoded: ProtectionTriggerIntent =
                deserialize_rkyv_payload(&leg_bytes).expect("decode legacy intent");
            assert_eq!(decoded, intent);
        }

        let cancel = ProtectionIntentCancel {
            intent_seq: 88,
            chain_id: Chain::Base.chain_id().0,
            reorg_epoch: 5,
            orphaned_block_hash: B256Bytes([0xEE; 32]),
            replacement_uuids: vec![[0x11; 16], [0x22; 16], [0x33; 16]],
            expires_at_unix_secs: NOW.saturating_add(5),
            ipc_auth_hmac: [0x99; 32],
        };
        let legacy_cancel = LegacyProtectionIntentCancel {
            intent_seq: cancel.intent_seq,
            chain_id: cancel.chain_id,
            reorg_epoch: cancel.reorg_epoch,
            orphaned_block_hash: cancel.orphaned_block_hash,
            replacement_uuids: cancel.replacement_uuids.clone(),
            expires_at_unix_secs: cancel.expires_at_unix_secs,
            ipc_auth_hmac: cancel.ipc_auth_hmac,
        };
        let pod_cancel = rkyv_to_aligned_bytes(&cancel).expect("pod cancel");
        let ref_cancel = rkyv_to_aligned_bytes(&legacy_cancel).expect("legacy cancel");
        assert_eq!(pod_cancel.as_slice(), ref_cancel.as_slice());
        let decoded_cancel: ProtectionIntentCancel =
            deserialize_rkyv_payload(&ref_cancel).expect("decode legacy cancel");
        assert_eq!(decoded_cancel, cancel);

        let ack = ProtectionIntentAck {
            intent_seq: 99,
            chain_id: Chain::Base.chain_id().0,
            status: GuardianIntentStatus::Submitted,
            diag_code: Some(9130),
            tx_hash: Some(B256Bytes([0x77; 32])),
            detail: "submitted-ok".to_owned(),
        };
        let legacy_ack = LegacyProtectionIntentAck {
            intent_seq: ack.intent_seq,
            chain_id: ack.chain_id,
            status: ack.status,
            diag_code: ack.diag_code,
            tx_hash: ack.tx_hash,
            detail: ack.detail.clone(),
        };
        let pod_ack = ack.to_rkyv_bytes().expect("pod ack");
        let ref_ack = rkyv_to_aligned_bytes(&legacy_ack).expect("legacy ack");
        assert_eq!(pod_ack.as_slice(), ref_ack.as_slice());
        let decoded_ack: ProtectionIntentAck =
            deserialize_rkyv_payload(&ref_ack).expect("decode legacy ack");
        assert_eq!(decoded_ack, ack);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies fail-closed rejection across every enum, option, vec, and UTF-8 field"
    )]
    fn adversarial_corrupted_guardian_payloads_fail_closed() {
        let intent = sample_intent(101, NOW.saturating_add(8));
        let valid_bytes = intent.to_rkyv_bytes().expect("serialize intent");

        // Every enum and Option discriminant inside ArchivedProtectionTriggerIntent MUST reject
        // out-of-range tags.
        let pin_off = core::mem::offset_of!(ArchivedProtectionTriggerIntent, overlay_pin);
        let bad_tag_offsets = [
            (
                pin_off
                    .saturating_add(core::mem::offset_of!(ArchivedOverlayPinWire, preconf_index)),
                2u8,
            ),
            (
                pin_off.saturating_add(core::mem::offset_of!(
                    ArchivedOverlayPinWire,
                    effective_timestamp_ms
                )),
                2u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionTriggerIntent, confirmation_tier),
                3u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionTriggerIntent, custody_tier),
                5u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionTriggerIntent, threat_tx_hash),
                2u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionTriggerIntent, bundle_conditioning),
                4u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionTriggerIntent, replacement_uuid),
                2u8,
            ),
        ];
        for (offset, bad_byte) in bad_tag_offsets {
            let mut mutated = AlignedVec::<16>::with_capacity(valid_bytes.len());
            mutated.extend_from_slice(valid_bytes.as_slice());
            if let Some(slot) = mutated.as_mut_slice().get_mut(offset) {
                *slot = bad_byte;
            }
            assert!(
                rkyv::access::<ArchivedProtectionTriggerIntent, RkyvError>(mutated.as_slice())
                    .is_err(),
                "bytecheck must reject invalid discriminant {bad_byte} at offset {offset}"
            );
        }

        // Truncated and misaligned intent buffers fail closed.
        if let Some(short) = valid_bytes
            .as_slice()
            .get(..valid_bytes.len().saturating_sub(1))
        {
            assert!(rkyv::access::<ArchivedProtectionTriggerIntent, RkyvError>(short).is_err());
        }
        let mut misaligned_buf = Vec::with_capacity(valid_bytes.len().saturating_add(1));
        misaligned_buf.push(0u8);
        misaligned_buf.extend_from_slice(valid_bytes.as_slice());
        let misaligned = misaligned_buf.get(1..).expect("misaligned slice");
        assert!(rkyv::access::<ArchivedProtectionTriggerIntent, RkyvError>(misaligned).is_err());

        // Corrupted ArchivedVec header in ProtectionIntentCancel fails closed.
        let cancel = ProtectionIntentCancel {
            intent_seq: 102,
            chain_id: Chain::Base.chain_id().0,
            reorg_epoch: 2,
            orphaned_block_hash: B256Bytes([0xCC; 32]),
            replacement_uuids: vec![[0x44; 16]],
            expires_at_unix_secs: NOW.saturating_add(4),
            ipc_auth_hmac: [0x55; 32],
        };
        let mut bad_cancel = rkyv_to_aligned_bytes(&cancel).expect("serialize cancel");
        let root_start = bad_cancel
            .len()
            .saturating_sub(size_of::<ArchivedProtectionIntentCancel>());
        let vec_off = root_start.saturating_add(core::mem::offset_of!(
            ArchivedProtectionIntentCancel,
            replacement_uuids
        ));
        if let Some(len_slot) = bad_cancel
            .as_mut_slice()
            .get_mut(vec_off.saturating_add(4)..vec_off.saturating_add(8))
        {
            len_slot.copy_from_slice(&u32::MAX.to_le_bytes());
        }
        assert!(
            rkyv::access::<ArchivedProtectionIntentCancel, RkyvError>(bad_cancel.as_slice())
                .is_err()
        );

        // Invalid status enum, invalid Option<B256Bytes> tag, and invalid UTF-8 detail in
        // ProtectionIntentAck MUST fail bytecheck.
        let ack = ProtectionIntentAck {
            intent_seq: 103,
            chain_id: Chain::Base.chain_id().0,
            status: GuardianIntentStatus::Accepted,
            diag_code: Some(9130),
            tx_hash: Some(B256Bytes([0x66; 32])),
            detail: "guardian-utf8-check-payload".to_owned(),
        };
        let ack_bytes = ack.to_rkyv_bytes().expect("serialize ack");
        let ack_root = ack_bytes
            .len()
            .saturating_sub(size_of::<ArchivedProtectionIntentAck>());
        for (field_off, bad_val) in [
            (
                core::mem::offset_of!(ArchivedProtectionIntentAck, status),
                8u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionIntentAck, diag_code),
                2u8,
            ),
            (
                core::mem::offset_of!(ArchivedProtectionIntentAck, tx_hash),
                2u8,
            ),
        ] {
            let mut mutated = AlignedVec::<16>::with_capacity(ack_bytes.len());
            mutated.extend_from_slice(ack_bytes.as_slice());
            if let Some(slot) = mutated
                .as_mut_slice()
                .get_mut(ack_root.saturating_add(field_off))
            {
                *slot = bad_val;
            }
            assert!(
                rkyv::access::<ArchivedProtectionIntentAck, RkyvError>(mutated.as_slice()).is_err()
            );
        }

        let mut bad_utf8 = AlignedVec::<16>::with_capacity(ack_bytes.len());
        bad_utf8.extend_from_slice(ack_bytes.as_slice());
        if let Some(pos) = bad_utf8
            .as_slice()
            .windows(8)
            .position(|w| w == b"guardian")
            && let Some(slot) = bad_utf8.as_mut_slice().get_mut(pos)
        {
            *slot = 0xFF;
        }
        assert!(
            rkyv::access::<ArchivedProtectionIntentAck, RkyvError>(bad_utf8.as_slice()).is_err()
        );
    }
}
