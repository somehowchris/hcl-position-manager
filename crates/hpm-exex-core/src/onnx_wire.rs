//! Byte-for-byte `rkyv 0.8.18` ONNX inference sidecar wire schemas and middle-padding-resistant
//! head+tail byte tokenizers (`SPEC-14 §4.1 & §4.2`).
//!
//! Every constant, struct field order, and archived byte size (`6,272` B Tier A, `18,688` B
//! Tier B, `60` B `OnnxVerdict`, `8` B `SidecarHealthRequest`, `96` B `SidecarHealthResponse`)
//! matches `integrations/hpm-onnx-sidecar/src/wire.rs` byte-for-byte with zero floats and zero
//! `unsafe`.

#![expect(
    clippy::exhaustive_enums,
    reason = "closed 8-class SPEC-14 §4.2 ONNX classification ontology"
)]

use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::error::ExExCoreError;

#[expect(
    missing_debug_implementations,
    reason = "rkyv Archive derive generates internal unit Resolver structs for POD mirrors"
)]
mod pod_rkyv {
    use core::mem::{align_of, size_of};

    use rkyv::rancor::Fallible;
    use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
    use rkyv::{Archive, Place, Serialize as RkyvSerialize};

    use super::{
        NUM_ONNX_CLASSES, TIER_A_CALLDATA_LEN, TIER_A_CODE_LEN, TIER_A_META_LEN,
        TIER_B_FRAME_CALLDATA_LEN, TIER_B_FRAME_META_LEN, TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN,
    };

    /// Binary-tree `#[repr(C)]` POD building blocks with zero fixed-size array loops in
    /// `bytecheck-0.8.3`.
    ///
    /// `bytecheck-0.8.3`'s blanket `CheckBytes` for `[T; N]` emits a `0..N` element loop whose
    /// pre-optimization IR cost exceeds LLVM's inliner threshold inside `ArchivedVec<S>`, leaving
    /// an `O(N)` out-of-line call loop per element on every `rkyv::access`. Decomposing fixed-size
    /// POD arrays into 2-field `#[repr(C)]` pairs lets LLVM fold every level bottom-up to `Ok(())`
    /// and delete the slice validation loop while keeping bit-for-bit identical `rkyv` wire bytes.
    macro_rules! def_pod_leaf {
        ($name:ident, $archived:ident, $elem:ty, $zero:expr, $to_native:ident) => {
            #[repr(C)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize)]
            #[rkyv(archived = $archived, derive(Clone, Copy, Debug, PartialEq, Eq))]
            pub struct $name($elem, $elem);

            impl $name {
                #[inline]
                fn from_slice(s: &[$elem]) -> Self {
                    Self(
                        s.first().copied().unwrap_or($zero),
                        s.get(1).copied().unwrap_or($zero),
                    )
                }
            }

            impl $archived {
                #[inline]
                fn write_slice(&self, dst: &mut [$elem]) {
                    if let Some(slot) = dst.first_mut() {
                        *slot = $to_native(self.0);
                    }
                    if let Some(slot) = dst.get_mut(1) {
                        *slot = $to_native(self.1);
                    }
                }
            }
        };
    }

    macro_rules! def_pod_node {
        ($name:ident, $archived:ident, $elem:ty, $half:ty, $half_len:expr) => {
            #[repr(C)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize)]
            #[rkyv(archived = $archived, derive(Clone, Copy, Debug, PartialEq, Eq))]
            pub struct $name($half, $half);

            impl $name {
                #[inline]
                fn from_slice(s: &[$elem]) -> Self {
                    if let Some((lo, hi)) = s.split_at_checked($half_len) {
                        Self(<$half>::from_slice(lo), <$half>::from_slice(hi))
                    } else {
                        Self(<$half>::from_slice(&[]), <$half>::from_slice(&[]))
                    }
                }
            }

            impl $archived {
                #[inline]
                fn write_slice(&self, dst: &mut [$elem]) {
                    if let Some((lo, hi)) = dst.split_at_mut_checked($half_len) {
                        self.0.write_slice(lo);
                        self.1.write_slice(hi);
                    }
                }
            }
        };
    }

    #[inline]
    const fn u8_id(v: u8) -> u8 {
        v
    }
    #[inline]
    const fn u16_native(v: rkyv::rend::u16_le) -> u16 {
        v.to_native()
    }
    #[inline]
    const fn i32_native(v: rkyv::rend::i32_le) -> i32 {
        v.to_native()
    }

    def_pod_leaf!(Bytes2, ArchivedBytes2, u8, 0u8, u8_id);
    def_pod_node!(Bytes4, ArchivedPodBytes4, u8, Bytes2, 2);
    def_pod_node!(Bytes8, ArchivedBytes8, u8, Bytes4, 4);
    def_pod_node!(Bytes16, ArchivedBytes16, u8, Bytes8, 8);
    def_pod_node!(RawBytes32, ArchivedPodBytes32, u8, Bytes16, 16);

    def_pod_leaf!(U16x2, ArchivedU16x2, u16, 0u16, u16_native);
    def_pod_node!(U16x4, ArchivedU16x4, u16, U16x2, 2);
    def_pod_node!(U16x8, ArchivedPodU16x8, u16, U16x4, 4);
    def_pod_node!(U16x16, ArchivedU16x16, u16, U16x8, 8);
    def_pod_node!(U16x32, ArchivedU16x32, u16, U16x16, 16);
    def_pod_node!(U16x64, ArchivedU16x64, u16, U16x32, 32);
    def_pod_node!(U16x128, ArchivedU16x128, u16, U16x64, 64);
    def_pod_node!(U16x256, ArchivedU16x256, u16, U16x128, 128);
    def_pod_node!(U16x512, ArchivedU16x512, u16, U16x256, 256);
    def_pod_node!(U16x1024, ArchivedPodU16x1024, u16, U16x512, 512);
    def_pod_node!(U16x2048, ArchivedPodU16x2048, u16, U16x1024, 1024);
    def_pod_node!(U16x4096, ArchivedU16x4096, u16, U16x2048, 2048);
    def_pod_node!(U16x8192, ArchivedPodU16x8192, u16, U16x4096, 4096);

    def_pod_leaf!(I32x2, ArchivedI32x2, i32, 0i32, i32_native);
    def_pod_node!(I32x4, ArchivedI32x4, i32, I32x2, 2);
    def_pod_node!(I32x8, ArchivedI32x8, i32, I32x4, 4);
    def_pod_node!(I32x16, ArchivedI32x16, i32, I32x8, 8);
    def_pod_node!(I32x32, ArchivedPodI32x32, i32, I32x16, 16);
    def_pod_node!(I32x64, ArchivedPodI32x64, i32, I32x32, 32);
    def_pod_node!(I32x128, ArchivedI32x128, i32, I32x64, 64);
    def_pod_node!(I32x256, ArchivedI32x256, i32, I32x128, 128);
    def_pod_node!(I32x512, ArchivedPodI32x512, i32, I32x256, 256);

    macro_rules! assert_pod_layout {
        ($pod:ty, $legacy:ty) => {
            assert!(size_of::<$pod>() == size_of::<$legacy>());
            assert!(align_of::<$pod>() == align_of::<$legacy>());
        };
    }

    const _: () = {
        assert_pod_layout!(ArchivedPodBytes4, [u8; 4]);
        assert_pod_layout!(ArchivedPodBytes32, [u8; 32]);
        assert_pod_layout!(ArchivedPodU16x8, [rkyv::rend::u16_le; NUM_ONNX_CLASSES]);
        assert_pod_layout!(
            ArchivedPodU16x1024,
            [rkyv::rend::u16_le; TIER_A_CALLDATA_LEN]
        );
        assert_pod_layout!(ArchivedPodU16x2048, [rkyv::rend::u16_le; TIER_A_CODE_LEN]);
        assert_pod_layout!(
            ArchivedPodU16x8192,
            [[rkyv::rend::u16_le; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES]
        );
        assert_pod_layout!(ArchivedPodI32x32, [rkyv::rend::i32_le; TIER_A_META_LEN]);
        assert_pod_layout!(
            ArchivedPodI32x64,
            [rkyv::rend::i32_le; TIER_B_STATE_DIFF_LEN]
        );
        assert_pod_layout!(
            ArchivedPodI32x512,
            [[rkyv::rend::i32_le; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES]
        );
    };

    macro_rules! impl_flat_array_adapter {
        ($adapter:ident, $elem:ty, $zero:expr, $len:expr, $raw:ident, $arch:ident) => {
            #[derive(Debug)]
            pub struct $adapter;

            impl ArchiveWith<[$elem; $len]> for $adapter {
                type Archived = $arch;
                type Resolver = <$raw as Archive>::Resolver;

                #[inline]
                fn resolve_with(
                    field: &[$elem; $len],
                    resolver: Self::Resolver,
                    out: Place<Self::Archived>,
                ) {
                    $raw::from_slice(field).resolve(resolver, out);
                }
            }

            impl<S: Fallible + ?Sized> SerializeWith<[$elem; $len], S> for $adapter {
                #[inline]
                fn serialize_with(
                    field: &[$elem; $len],
                    serializer: &mut S,
                ) -> Result<Self::Resolver, S::Error> {
                    RkyvSerialize::serialize(&$raw::from_slice(field), serializer)
                }
            }

            impl<D: Fallible + ?Sized> DeserializeWith<$arch, [$elem; $len], D> for $adapter {
                #[inline]
                fn deserialize_with(
                    field: &$arch,
                    _deserializer: &mut D,
                ) -> Result<[$elem; $len], D::Error> {
                    let mut out = [$zero; $len];
                    field.write_slice(&mut out);
                    Ok(out)
                }
            }
        };
    }

    macro_rules! impl_nested_array_adapter {
        ($adapter:ident, $elem:ty, $zero:expr, $cols:expr, $rows:expr, $raw:ident, $arch:ident) => {
            #[derive(Debug)]
            pub struct $adapter;

            impl ArchiveWith<[[$elem; $cols]; $rows]> for $adapter {
                type Archived = $arch;
                type Resolver = <$raw as Archive>::Resolver;

                #[inline]
                fn resolve_with(
                    field: &[[$elem; $cols]; $rows],
                    resolver: Self::Resolver,
                    out: Place<Self::Archived>,
                ) {
                    $raw::from_slice(field.as_flattened()).resolve(resolver, out);
                }
            }

            impl<S: Fallible + ?Sized> SerializeWith<[[$elem; $cols]; $rows], S> for $adapter {
                #[inline]
                fn serialize_with(
                    field: &[[$elem; $cols]; $rows],
                    serializer: &mut S,
                ) -> Result<Self::Resolver, S::Error> {
                    RkyvSerialize::serialize(&$raw::from_slice(field.as_flattened()), serializer)
                }
            }

            impl<D: Fallible + ?Sized> DeserializeWith<$arch, [[$elem; $cols]; $rows], D>
                for $adapter
            {
                #[inline]
                fn deserialize_with(
                    field: &$arch,
                    _deserializer: &mut D,
                ) -> Result<[[$elem; $cols]; $rows], D::Error> {
                    let mut out = [[$zero; $cols]; $rows];
                    field.write_slice(out.as_flattened_mut());
                    Ok(out)
                }
            }
        };
    }

    impl_flat_array_adapter!(Bytes4PodRkyv, u8, 0u8, 4, Bytes4, ArchivedPodBytes4);
    impl_flat_array_adapter!(Bytes32PodRkyv, u8, 0u8, 32, RawBytes32, ArchivedPodBytes32);
    impl_flat_array_adapter!(
        U16x8PodRkyv,
        u16,
        0u16,
        NUM_ONNX_CLASSES,
        U16x8,
        ArchivedPodU16x8
    );
    impl_flat_array_adapter!(
        U16x1024PodRkyv,
        u16,
        0u16,
        TIER_A_CALLDATA_LEN,
        U16x1024,
        ArchivedPodU16x1024
    );
    impl_flat_array_adapter!(
        U16x2048PodRkyv,
        u16,
        0u16,
        TIER_A_CODE_LEN,
        U16x2048,
        ArchivedPodU16x2048
    );
    impl_flat_array_adapter!(
        I32x32PodRkyv,
        i32,
        0i32,
        TIER_A_META_LEN,
        I32x32,
        ArchivedPodI32x32
    );
    impl_flat_array_adapter!(
        I32x64PodRkyv,
        i32,
        0i32,
        TIER_B_STATE_DIFF_LEN,
        I32x64,
        ArchivedPodI32x64
    );
    impl_nested_array_adapter!(
        U16x32x256PodRkyv,
        u16,
        0u16,
        TIER_B_FRAME_CALLDATA_LEN,
        TIER_B_MAX_FRAMES,
        U16x8192,
        ArchivedPodU16x8192
    );
    impl_nested_array_adapter!(
        I32x32x16PodRkyv,
        i32,
        0i32,
        TIER_B_FRAME_META_LEN,
        TIER_B_MAX_FRAMES,
        I32x512,
        ArchivedPodI32x512
    );
}

pub use pod_rkyv::{
    ArchivedPodBytes4, ArchivedPodBytes32, ArchivedPodI32x32, ArchivedPodI32x64,
    ArchivedPodI32x512, ArchivedPodU16x8, ArchivedPodU16x1024, ArchivedPodU16x2048,
    ArchivedPodU16x8192,
};
use pod_rkyv::{
    Bytes4PodRkyv, Bytes32PodRkyv, I32x32PodRkyv, I32x32x16PodRkyv, I32x64PodRkyv, U16x8PodRkyv,
    U16x32x256PodRkyv, U16x1024PodRkyv, U16x2048PodRkyv,
};

/// Maximum permitted `rkyv` payload size on `/run/hpm/onnx-sidecar.sock` (`256 KiB`).
pub const MAX_ONNX_FRAME_BYTES: u32 = 256 * 1024;

/// `HPMX` lane for Tier A pre-execution triage requests (`TierAInferenceRequest` -> `OnnxVerdict`).
pub const ONNX_LANE_TIER_A: u8 = 0;

/// `HPMX` lane for Tier B post-`evm2` deep call-frame requests (`TierBInferenceRequest` ->
/// `OnnxVerdict`).
pub const ONNX_LANE_TIER_B: u8 = 1;

/// `HPMX` lane for sidecar liveness & manifest digest inspection (`SidecarHealthRequest` ->
/// `SidecarHealthResponse`).
pub const ONNX_LANE_HEALTH: u8 = 2;

/// `HPMX` lane for batched Tier A pre-execution triage requests (`TierABatchInferenceRequest` ->
/// `TierABatchVerdictResponse`).
pub const ONNX_LANE_TIER_A_BATCH: u8 = 3;

/// Maximum requests permitted in a single [`TierABatchInferenceRequest`] (`32 * 6,272 = 200,704 B`,
/// fitting cleanly inside [`MAX_ONNX_FRAME_BYTES`]).
pub const MAX_TIER_A_BATCH_SIZE: usize = 32;

/// Discrete byte-vocabulary cardinality (`0..=255` raw bytes, `256` PAD, `257` `TRUNC_SEP`).
pub const BYTE_VOCAB_SIZE: u16 = 258;

/// Right-padding token for byte sequences shorter than the static tensor window.
pub const BYTE_VOCAB_PAD: u16 = 256;

/// Separator token inserted between head and tail windows when raw bytes exceed window length.
pub const BYTE_VOCAB_TRUNC_SEP: u16 = 257;

/// Static Tier A `calldata_tokens` length (`768` head + `1` `TRUNC_SEP` + `255` tail).
pub const TIER_A_CALLDATA_LEN: usize = 1024;

/// Static Tier A calldata head-window length before `TRUNC_SEP`.
pub const TIER_A_CALLDATA_HEAD: usize = 768;

/// Static Tier A calldata tail-window length after `TRUNC_SEP`.
pub const TIER_A_CALLDATA_TAIL: usize = 255;

/// Static Tier A `target_code_tokens` length (`1536` head + `1` `TRUNC_SEP` + `511` tail).
pub const TIER_A_CODE_LEN: usize = 2048;

/// Static Tier A target-code head-window length before `TRUNC_SEP`.
pub const TIER_A_CODE_HEAD: usize = 1536;

/// Static Tier A target-code tail-window length after `TRUNC_SEP`.
pub const TIER_A_CODE_TAIL: usize = 511;

/// Static Tier A integer/opcode feature vector length.
pub const TIER_A_META_LEN: usize = 32;

/// Static Tier B prioritized internal `CallFrame` slot count (`K = 32`).
pub const TIER_B_MAX_FRAMES: usize = 32;

/// Static Tier B per-frame calldata token length (`192` head + `1` `TRUNC_SEP` + `63` tail).
pub const TIER_B_FRAME_CALLDATA_LEN: usize = 256;

/// Static Tier B per-frame calldata head-window length before `TRUNC_SEP`.
pub const TIER_B_FRAME_CALLDATA_HEAD: usize = 192;

/// Static Tier B per-frame calldata tail-window length after `TRUNC_SEP`.
pub const TIER_B_FRAME_CALLDATA_TAIL: usize = 63;

/// Static Tier B per-frame integer descriptor count.
pub const TIER_B_FRAME_META_LEN: usize = 16;

/// Static Tier B aggregated `evm2` state-diff integer feature count.
pub const TIER_B_STATE_DIFF_LEN: usize = 64;

/// Number of fixed `SPEC-14 §4.2` exploit classification labels.
pub const NUM_ONNX_CLASSES: usize = 8;

/// Exact required sum of [`OnnxVerdict::class_probs_bps`] (`100.00%` in basis points).
pub const ONNX_BPS_TOTAL: u16 = 10_000;

/// Canonical `SPEC-14 §4.2` ordered class label names.
pub const ONNX_CLASS_LABELS: [&str; NUM_ONNX_CLASSES] = [
    "benign",
    "flashloan_drain",
    "oracle_manipulation",
    "reentrancy_exploit",
    "proxy_upgrade_rug",
    "governance_hijack",
    "approval_drain",
    "toxic_sandwich",
];

/// Exact archived byte size of [`TierAInferenceRequest`] (`6,272` bytes).
pub const TIER_A_ARCHIVED_LEN: usize =
    TIER_A_CALLDATA_LEN * 2 + TIER_A_CODE_LEN * 2 + TIER_A_META_LEN * 4;

/// Exact archived byte size of [`TierBInferenceRequest`] (`18,688` bytes).
pub const TIER_B_ARCHIVED_LEN: usize = TIER_B_MAX_FRAMES * TIER_B_FRAME_CALLDATA_LEN * 2
    + TIER_B_MAX_FRAMES * TIER_B_FRAME_META_LEN * 4
    + TIER_B_STATE_DIFF_LEN * 4;

/// Exact archived byte size of [`OnnxVerdict`] (`60` bytes).
pub const ONNX_VERDICT_ARCHIVED_LEN: usize = 60;

/// Exact archived byte size of [`SidecarHealthRequest`] (`8` bytes).
pub const SIDECAR_HEALTH_REQ_ARCHIVED_LEN: usize = 8;

/// Exact archived byte size of [`SidecarHealthResponse`] (`96` bytes).
pub const SIDECAR_HEALTH_RESP_ARCHIVED_LEN: usize = 96;

/// Exact archived byte size of an `rkyv` `ArchivedVec` header (`i32_le` relative offset +
/// `u32_le` length).
const ARCHIVED_VEC_HEADER_LEN: usize = 8;

/// Byte length of [`TierAInferenceRequest::calldata_tokens`] in archived little-endian form.
const TIER_A_CALLDATA_BYTES: usize = TIER_A_CALLDATA_LEN * 2;

/// Byte length of [`TierAInferenceRequest::target_code_tokens`] in archived little-endian form.
const TIER_A_CODE_BYTES: usize = TIER_A_CODE_LEN * 2;

/// Byte length of one [`TierBInferenceRequest::frame_calldata_tokens`] row.
const TIER_B_FRAME_CALLDATA_BYTES: usize = TIER_B_FRAME_CALLDATA_LEN * 2;

/// Total byte length of [`TierBInferenceRequest::frame_calldata_tokens`].
const TIER_B_ALL_CALLDATA_BYTES: usize = TIER_B_MAX_FRAMES * TIER_B_FRAME_CALLDATA_BYTES;

/// Byte length of one [`TierBInferenceRequest::frame_meta`] row.
const TIER_B_FRAME_META_BYTES: usize = TIER_B_FRAME_META_LEN * 4;

/// Total byte length of [`TierBInferenceRequest::frame_meta`].
const TIER_B_ALL_META_BYTES: usize = TIER_B_MAX_FRAMES * TIER_B_FRAME_META_BYTES;

// Compile-time layout proofs locking our zero-realloc direct little-endian `rkyv` encoders
// 1:1 with the `rkyv 0.8.18` `#[derive(Archive)]` struct layouts. Any field reorder, size
// change, or alignment shift causes a compile-time failure.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<rkyv::rend::u16_le>() == 2, "u16_le must be 2 B");
    assert!(size_of::<rkyv::rend::i32_le>() == 4, "i32_le must be 4 B");

    assert!(
        size_of::<ArchivedTierAInferenceRequest>() == TIER_A_ARCHIVED_LEN,
        "ArchivedTierAInferenceRequest size drift"
    );
    assert!(
        align_of::<ArchivedTierAInferenceRequest>() == 4,
        "ArchivedTierAInferenceRequest align drift"
    );
    assert!(
        offset_of!(ArchivedTierAInferenceRequest, calldata_tokens) == 0,
        "ArchivedTierAInferenceRequest::calldata_tokens offset drift"
    );
    assert!(
        offset_of!(ArchivedTierAInferenceRequest, target_code_tokens) == TIER_A_CALLDATA_BYTES,
        "ArchivedTierAInferenceRequest::target_code_tokens offset drift"
    );
    assert!(
        offset_of!(ArchivedTierAInferenceRequest, tier_a_meta)
            == TIER_A_CALLDATA_BYTES + TIER_A_CODE_BYTES,
        "ArchivedTierAInferenceRequest::tier_a_meta offset drift"
    );

    assert!(
        size_of::<ArchivedTierBInferenceRequest>() == TIER_B_ARCHIVED_LEN,
        "ArchivedTierBInferenceRequest size drift"
    );
    assert!(
        align_of::<ArchivedTierBInferenceRequest>() == 4,
        "ArchivedTierBInferenceRequest align drift"
    );
    assert!(
        offset_of!(ArchivedTierBInferenceRequest, frame_calldata_tokens) == 0,
        "ArchivedTierBInferenceRequest::frame_calldata_tokens offset drift"
    );
    assert!(
        offset_of!(ArchivedTierBInferenceRequest, frame_meta) == TIER_B_ALL_CALLDATA_BYTES,
        "ArchivedTierBInferenceRequest::frame_meta offset drift"
    );
    assert!(
        offset_of!(ArchivedTierBInferenceRequest, state_diff_features)
            == TIER_B_ALL_CALLDATA_BYTES + TIER_B_ALL_META_BYTES,
        "ArchivedTierBInferenceRequest::state_diff_features offset drift"
    );

    assert!(
        size_of::<ArchivedOnnxVerdict>() == ONNX_VERDICT_ARCHIVED_LEN,
        "ArchivedOnnxVerdict size drift"
    );
    assert!(
        align_of::<ArchivedOnnxVerdict>() == 4,
        "ArchivedOnnxVerdict align drift"
    );
    assert!(
        offset_of!(ArchivedOnnxVerdict, class_probs_bps) == 0,
        "ArchivedOnnxVerdict::class_probs_bps offset drift"
    );
    assert!(
        offset_of!(ArchivedOnnxVerdict, uncertainty_bps) == 16,
        "ArchivedOnnxVerdict::uncertainty_bps offset drift"
    );
    assert!(
        offset_of!(ArchivedOnnxVerdict, top_frame_indices) == 18,
        "ArchivedOnnxVerdict::top_frame_indices offset drift"
    );
    assert!(
        offset_of!(ArchivedOnnxVerdict, model_sha256) == 22,
        "ArchivedOnnxVerdict::model_sha256 offset drift"
    );
    assert!(
        offset_of!(ArchivedOnnxVerdict, inference_us) == 56,
        "ArchivedOnnxVerdict::inference_us offset drift"
    );

    assert!(
        size_of::<ArchivedTierABatchVerdictResponse>() == ARCHIVED_VEC_HEADER_LEN,
        "ArchivedTierABatchVerdictResponse size drift"
    );
    assert!(
        align_of::<ArchivedTierABatchVerdictResponse>() == 4,
        "ArchivedTierABatchVerdictResponse align drift"
    );
    assert!(
        offset_of!(ArchivedTierABatchVerdictResponse, verdicts) == 0,
        "ArchivedTierABatchVerdictResponse::verdicts offset drift"
    );

    assert!(
        size_of::<ArchivedTierABatchInferenceRequest>() == ARCHIVED_VEC_HEADER_LEN,
        "ArchivedTierABatchInferenceRequest size drift"
    );
    assert!(
        align_of::<ArchivedTierABatchInferenceRequest>() == 4,
        "ArchivedTierABatchInferenceRequest align drift"
    );
    assert!(
        offset_of!(ArchivedTierABatchInferenceRequest, requests) == 0,
        "ArchivedTierABatchInferenceRequest::requests offset drift"
    );

    assert!(
        size_of::<ArchivedSidecarHealthResponse>() == SIDECAR_HEALTH_RESP_ARCHIVED_LEN,
        "ArchivedSidecarHealthResponse size drift"
    );
    assert!(
        align_of::<ArchivedSidecarHealthResponse>() == 8,
        "ArchivedSidecarHealthResponse align drift"
    );
    assert!(
        offset_of!(ArchivedSidecarHealthResponse, nonce) == 0,
        "ArchivedSidecarHealthResponse::nonce offset drift"
    );
    assert!(
        offset_of!(ArchivedSidecarHealthResponse, tier_a_model_sha256) == 8,
        "ArchivedSidecarHealthResponse::tier_a_model_sha256 offset drift"
    );
    assert!(
        offset_of!(ArchivedSidecarHealthResponse, tier_b_model_sha256) == 40,
        "ArchivedSidecarHealthResponse::tier_b_model_sha256 offset drift"
    );
    assert!(
        offset_of!(ArchivedSidecarHealthResponse, tier_a_requests) == 72,
        "ArchivedSidecarHealthResponse::tier_a_requests offset drift"
    );
    assert!(
        offset_of!(ArchivedSidecarHealthResponse, tier_b_requests) == 80,
        "ArchivedSidecarHealthResponse::tier_b_requests offset drift"
    );
    assert!(
        offset_of!(ArchivedSidecarHealthResponse, uptime_secs) == 88,
        "ArchivedSidecarHealthResponse::uptime_secs offset drift"
    );
};

#[inline]
fn write_u16_slice_le(dst: &mut [u8], src: &[u16]) {
    let (chunks, _) = dst.as_chunks_mut::<2>();
    for (slot, &val) in chunks.iter_mut().zip(src.iter()) {
        *slot = val.to_le_bytes();
    }
}

#[inline]
fn write_i32_slice_le(dst: &mut [u8], src: &[i32]) {
    let (chunks, _) = dst.as_chunks_mut::<4>();
    for (slot, &val) in chunks.iter_mut().zip(src.iter()) {
        *slot = val.to_le_bytes();
    }
}

#[inline]
fn extend_u16_array_le<const N: usize, const BYTES: usize>(
    out: &mut AlignedVec<16>,
    src: &[u16; N],
) {
    let mut buf = [0u8; BYTES];
    write_u16_slice_le(&mut buf, src);
    out.extend_from_slice(&buf);
}

#[inline]
fn extend_i32_array_le<const N: usize, const BYTES: usize>(
    out: &mut AlignedVec<16>,
    src: &[i32; N],
) {
    let mut buf = [0u8; BYTES];
    write_i32_slice_le(&mut buf, src);
    out.extend_from_slice(&buf);
}

#[inline]
fn encode_onnx_verdict_archived_le(verdict: &OnnxVerdict) -> [u8; ONNX_VERDICT_ARCHIVED_LEN] {
    let mut buf = [0u8; ONNX_VERDICT_ARCHIVED_LEN];
    if let Some((probs_dst, rest)) = buf.split_at_mut_checked(16)
        && let Some((unc_dst, rest)) = rest.split_at_mut_checked(2)
        && let Some((top_dst, rest)) = rest.split_at_mut_checked(4)
        && let Some((sha_dst, rest)) = rest.split_at_mut_checked(32)
        && let Some((_pad_dst, inf_dst)) = rest.split_at_mut_checked(2)
    {
        write_u16_slice_le(probs_dst, &verdict.class_probs_bps);
        unc_dst.copy_from_slice(&verdict.uncertainty_bps.to_le_bytes());
        top_dst.copy_from_slice(&verdict.top_frame_indices);
        sha_dst.copy_from_slice(&verdict.model_sha256);
        inf_dst.copy_from_slice(&verdict.inference_us.to_le_bytes());
    }
    buf
}

#[inline]
fn archived_vec_bounds(count: usize, item_len: usize) -> Option<(usize, usize, i32, u32)> {
    let payload_bytes = count.checked_mul(item_len)?;
    let total_bytes = payload_bytes.checked_add(ARCHIVED_VEC_HEADER_LEN)?;
    let rel_pos = i32::try_from(payload_bytes).ok()?.checked_neg()?;
    let len_u32 = u32::try_from(count).ok()?;
    Some((payload_bytes, total_bytes, rel_pos, len_u32))
}

/// Canonical eight-class `SPEC-14 §4.2` exploit taxonomy indexed 1:1 with
/// [`OnnxVerdict::class_probs_bps`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OnnxClass {
    /// Class `0`: benign transaction.
    Benign = 0,
    /// Class `1`: flashloan liquidity/vault drain exploit.
    FlashloanDrain = 1,
    /// Class `2`: spot/TWAP/oracle price manipulation exploit.
    OracleManipulation = 2,
    /// Class `3`: reentrancy or read-only reentrancy exploit.
    ReentrancyExploit = 3,
    /// Class `4`: malicious proxy/beacon/diamond implementation upgrade rug.
    ProxyUpgradeRug = 4,
    /// Class `5`: governance/timelock hijack or unauthorized role takeover.
    GovernanceHijack = 5,
    /// Class `6`: ERC-20/721/1155 approval drain or Permit2 sweep.
    ApprovalDrain = 6,
    /// Class `7`: toxic MEV sandwich / front-run extraction.
    ToxicSandwich = 7,
}

impl OnnxClass {
    /// All eight canonical classes in exact `class_probs_bps` index order.
    pub const ALL: [Self; NUM_ONNX_CLASSES] = [
        Self::Benign,
        Self::FlashloanDrain,
        Self::OracleManipulation,
        Self::ReentrancyExploit,
        Self::ProxyUpgradeRug,
        Self::GovernanceHijack,
        Self::ApprovalDrain,
        Self::ToxicSandwich,
    ];

    /// Zero-based index into [`OnnxVerdict::class_probs_bps`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Benign => 0,
            Self::FlashloanDrain => 1,
            Self::OracleManipulation => 2,
            Self::ReentrancyExploit => 3,
            Self::ProxyUpgradeRug => 4,
            Self::GovernanceHijack => 5,
            Self::ApprovalDrain => 6,
            Self::ToxicSandwich => 7,
        }
    }

    /// Canonical `models/manifest.toml` class label string.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::FlashloanDrain => "flashloan_drain",
            Self::OracleManipulation => "oracle_manipulation",
            Self::ReentrancyExploit => "reentrancy_exploit",
            Self::ProxyUpgradeRug => "proxy_upgrade_rug",
            Self::GovernanceHijack => "governance_hijack",
            Self::ApprovalDrain => "approval_drain",
            Self::ToxicSandwich => "toxic_sandwich",
        }
    }

    /// Resolves a zero-based index (`0..8`) into an [`OnnxClass`].
    #[must_use]
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Benign),
            1 => Some(Self::FlashloanDrain),
            2 => Some(Self::OracleManipulation),
            3 => Some(Self::ReentrancyExploit),
            4 => Some(Self::ProxyUpgradeRug),
            5 => Some(Self::GovernanceHijack),
            6 => Some(Self::ApprovalDrain),
            7 => Some(Self::ToxicSandwich),
            _ => None,
        }
    }

    /// Returns `true` for all seven non-benign malicious exploit classes.
    #[must_use]
    pub const fn is_malicious(self) -> bool {
        !matches!(self, Self::Benign)
    }
}

fn encode_head_tail_write_tokens(
    bytes: &[u8],
    head_len: usize,
    tail_len: usize,
    dst: &mut [u16],
) -> usize {
    let total_len = dst.len();
    if total_len == 0 {
        return 0;
    }
    if bytes.len() <= total_len {
        for (slot, &byte) in dst.iter_mut().zip(bytes.iter()) {
            *slot = u16::from(byte);
        }
        return bytes.len();
    }

    let clamped_head = head_len.min(total_len.saturating_sub(1));
    let remaining_after_sep = total_len.saturating_sub(clamped_head.saturating_add(1));
    let clamped_tail = tail_len.min(remaining_after_sep);

    for (slot, &byte) in dst.iter_mut().take(clamped_head).zip(bytes.iter()) {
        *slot = u16::from(byte);
    }
    if let Some(sep_slot) = dst.get_mut(clamped_head) {
        *sep_slot = BYTE_VOCAB_TRUNC_SEP;
    }
    if clamped_tail > 0 {
        let tail_start = bytes.len().saturating_sub(clamped_tail);
        if let Some(raw_tail) = bytes.get(tail_start..) {
            for (slot, &byte) in dst
                .iter_mut()
                .skip(clamped_head.saturating_add(1))
                .take(clamped_tail)
                .zip(raw_tail.iter())
            {
                *slot = u16::from(byte);
            }
        }
    }
    clamped_head.saturating_add(1).saturating_add(clamped_tail)
}

/// Encodes `bytes` into a caller-provided static dual-window token buffer
/// `[head || TRUNC_SEP || tail]` right-padded with [`BYTE_VOCAB_PAD`] (`256`), neutralizing
/// middle-padding evasion (`SPEC-14 §4.2`, `STM-03`).
///
/// - When `bytes.len() <= dst.len()`: writes all raw bytes (`0..=255`) verbatim and right-pads
///   remaining slots with [`BYTE_VOCAB_PAD`] (`256`).
/// - When `bytes.len() > dst.len()`: writes `clamped_head` leading bytes, a single
///   [`BYTE_VOCAB_TRUNC_SEP`] (`257`), and `clamped_tail` trailing bytes (right-padding any
///   leftover slots with `256`).
pub fn encode_head_tail_into(bytes: &[u8], head_len: usize, tail_len: usize, dst: &mut [u16]) {
    let written = encode_head_tail_write_tokens(bytes, head_len, tail_len, dst);
    if let Some(pad_tail) = dst.get_mut(written..) {
        pad_tail.fill(BYTE_VOCAB_PAD);
    }
}

/// Encodes `bytes` into a fixed-length `[u16; N]` dual-window token array
/// (`[head || TRUNC_SEP || tail]`, padded with `256`, every token strictly `< 258`).
#[must_use]
pub fn encode_head_tail_tokens<const N: usize>(
    bytes: &[u8],
    head_len: usize,
    tail_len: usize,
) -> [u16; N] {
    let mut out = [BYTE_VOCAB_PAD; N];
    let _written = encode_head_tail_write_tokens(bytes, head_len, tail_len, &mut out);
    out
}

/// Maximum valid discrete byte-vocabulary token (`BYTE_VOCAB_SIZE - 1 = 257`).
///
/// For every `tok: u16`, `tok.saturating_sub(MAX_VALID_VOCAB_TOKEN) != 0` iff
/// `tok >= BYTE_VOCAB_SIZE`. Reducing across slices via bitwise OR avoids early-exit branches
/// inside the hot loop so LLVM auto-vectorizes to SSE2 `psubusw`+`por` / NEON `uqsub`+`orr`.
const MAX_VALID_VOCAB_TOKEN: u16 = BYTE_VOCAB_SIZE - 1;

#[inline]
fn vocab_oob_acc_u16(tokens: &[u16]) -> u16 {
    tokens.iter().copied().fold(0u16, |acc, tok| {
        acc | tok.saturating_sub(MAX_VALID_VOCAB_TOKEN)
    })
}

#[inline]
fn vocab_oob_acc_le_bytes(bytes: &[u8]) -> u16 {
    let (chunks, _) = bytes.as_chunks::<2>();
    chunks.iter().fold(0u16, |acc, &pair| {
        acc | u16::from_le_bytes(pair).saturating_sub(MAX_VALID_VOCAB_TOKEN)
    })
}

/// Byte length of the contiguous token prefix (`calldata_tokens || target_code_tokens`) inside
/// [`ArchivedTierAInferenceRequest`].
const TIER_A_ALL_TOKEN_BYTES: usize = TIER_A_CALLDATA_BYTES + TIER_A_CODE_BYTES;

#[cold]
#[inline(never)]
fn tier_a_vocab_oob_error(req: &TierAInferenceRequest) -> ExExCoreError {
    for &tok in &req.calldata_tokens {
        if tok >= BYTE_VOCAB_SIZE {
            return ExExCoreError::OnnxProtocol(format!(
                "TierA calldata token {tok} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
            ));
        }
    }
    for &tok in &req.target_code_tokens {
        if tok >= BYTE_VOCAB_SIZE {
            return ExExCoreError::OnnxProtocol(format!(
                "TierA target_code token {tok} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
            ));
        }
    }
    ExExCoreError::OnnxProtocol(format!(
        "TierA token out of vocabulary 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[cold]
#[inline(never)]
fn tier_b_vocab_oob_error(
    frames: &[[u16; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
) -> ExExCoreError {
    for frame in frames {
        for &tok in frame {
            if tok >= BYTE_VOCAB_SIZE {
                return ExExCoreError::OnnxProtocol(format!(
                    "TierB frame calldata token {tok} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
                ));
            }
        }
    }
    ExExCoreError::OnnxProtocol(format!(
        "TierB frame calldata token out of vocabulary 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[cold]
#[inline(never)]
fn archived_tier_a_vocab_oob_error_bytes(token_bytes: &[u8]) -> ExExCoreError {
    if let Some((calldata_bytes, code_bytes)) = token_bytes.split_at_checked(TIER_A_CALLDATA_BYTES)
    {
        let (cd_chunks, _) = calldata_bytes.as_chunks::<2>();
        for &pair in cd_chunks {
            let v = u16::from_le_bytes(pair);
            if v >= BYTE_VOCAB_SIZE {
                return ExExCoreError::OnnxProtocol(format!(
                    "TierA calldata token {v} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
                ));
            }
        }
        let (code_chunks, _) = code_bytes.as_chunks::<2>();
        for &pair in code_chunks {
            let v = u16::from_le_bytes(pair);
            if v >= BYTE_VOCAB_SIZE {
                return ExExCoreError::OnnxProtocol(format!(
                    "TierA target_code token {v} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
                ));
            }
        }
    }
    ExExCoreError::OnnxProtocol(format!(
        "TierA token out of vocabulary 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[cold]
#[inline(never)]
fn archived_tier_b_vocab_oob_error_bytes(token_bytes: &[u8]) -> ExExCoreError {
    let (chunks, _) = token_bytes.as_chunks::<2>();
    for &pair in chunks {
        let v = u16::from_le_bytes(pair);
        if v >= BYTE_VOCAB_SIZE {
            return ExExCoreError::OnnxProtocol(format!(
                "TierB frame calldata token {v} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
            ));
        }
    }
    ExExCoreError::OnnxProtocol(format!(
        "TierB frame calldata token out of vocabulary 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[cold]
#[inline(never)]
fn archived_tier_a_batch_vocab_oob_error_bytes(items_bytes: &[u8]) -> ExExCoreError {
    for (item_idx, item) in items_bytes
        .as_chunks::<TIER_A_ARCHIVED_LEN>()
        .0
        .iter()
        .enumerate()
    {
        if let Some((calldata_bytes, rest)) = item.split_at_checked(TIER_A_CALLDATA_BYTES)
            && let Some((code_bytes, _)) = rest.split_at_checked(TIER_A_CODE_BYTES)
        {
            let (cd_chunks, _) = calldata_bytes.as_chunks::<2>();
            for &pair in cd_chunks {
                let v = u16::from_le_bytes(pair);
                if v >= BYTE_VOCAB_SIZE {
                    return ExExCoreError::OnnxProtocol(format!(
                        "TierABatch[{item_idx}] calldata token {v} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
                    ));
                }
            }
            let (code_chunks, _) = code_bytes.as_chunks::<2>();
            for &pair in code_chunks {
                let v = u16::from_le_bytes(pair);
                if v >= BYTE_VOCAB_SIZE {
                    return ExExCoreError::OnnxProtocol(format!(
                        "TierABatch[{item_idx}] target_code token {v} out of vocabulary 0..{BYTE_VOCAB_SIZE}"
                    ));
                }
            }
        }
    }
    ExExCoreError::OnnxProtocol(format!(
        "TierABatch token out of vocabulary 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[inline]
fn archived_vec_items_bytes(payload: &[u8], len: usize, item_len: usize) -> Option<&[u8]> {
    let root_pos = payload.len().checked_sub(ARCHIVED_VEC_HEADER_LEN)?;
    let rel_bytes: [u8; 4] = payload
        .get(root_pos..root_pos.checked_add(4)?)?
        .try_into()
        .ok()?;
    let rel_isize = isize::try_from(i32::from_le_bytes(rel_bytes)).ok()?;
    let data_start = root_pos.checked_add_signed(rel_isize)?;
    let data_len = len.checked_mul(item_len)?;
    let data_end = data_start.checked_add(data_len)?;
    payload.get(data_start..data_end)
}

/// Fixed-layout `rkyv 0.8.18` Tier A pre-execution triage request (`6,272` bytes archived).
///
/// Sent on [`ONNX_LANE_TIER_A`] (`lane_id = 0`). Byte-for-byte identical to
/// `integrations/hpm-onnx-sidecar::wire::TierAInferenceRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierAInferenceRequest {
    /// Dual-window `tx.input` bytes (`768` head + `TRUNC_SEP` + `255` tail; padded with `256`).
    #[rkyv(with = U16x1024PodRkyv)]
    pub calldata_tokens: [u16; TIER_A_CALLDATA_LEN],
    /// Dual-window target runtime/impl/initcode bytes (`1536` head + `TRUNC_SEP` + `511` tail).
    #[rkyv(with = U16x2048PodRkyv)]
    pub target_code_tokens: [u16; TIER_A_CODE_LEN],
    /// 32 deterministic integer/opcode descriptors (`SPEC-14 §4.2`).
    #[rkyv(with = I32x32PodRkyv)]
    pub tier_a_meta: [i32; TIER_A_META_LEN],
}

impl TierAInferenceRequest {
    /// Allocates a boxed blank request initialized with [`BYTE_VOCAB_PAD`] (`256`) tokens and
    /// zero metadata.
    #[must_use]
    pub fn boxed_empty() -> Box<Self> {
        Box::new(Self {
            calldata_tokens: [BYTE_VOCAB_PAD; TIER_A_CALLDATA_LEN],
            target_code_tokens: [BYTE_VOCAB_PAD; TIER_A_CODE_LEN],
            tier_a_meta: [0i32; TIER_A_META_LEN],
        })
    }

    /// Validates that every token in [`Self::calldata_tokens`] and [`Self::target_code_tokens`]
    /// lies strictly within `0..BYTE_VOCAB_SIZE` (`0..258`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::OnnxProtocol`] (`E9120`) if any token is out of vocabulary.
    pub fn validate_vocab(&self) -> Result<(), ExExCoreError> {
        if (vocab_oob_acc_u16(&self.calldata_tokens) | vocab_oob_acc_u16(&self.target_code_tokens))
            != 0
        {
            return Err(tier_a_vocab_oob_error(self));
        }
        Ok(())
    }

    /// Serializes this request with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let mut out = AlignedVec::<16>::with_capacity(TIER_A_ARCHIVED_LEN);
        extend_u16_array_le::<TIER_A_CALLDATA_LEN, TIER_A_CALLDATA_BYTES>(
            &mut out,
            &self.calldata_tokens,
        );
        extend_u16_array_le::<TIER_A_CODE_LEN, TIER_A_CODE_BYTES>(
            &mut out,
            &self.target_code_tokens,
        );
        extend_i32_array_le::<TIER_A_META_LEN, { TIER_A_META_LEN * 4 }>(
            &mut out,
            &self.tier_a_meta,
        );
        Ok(out)
    }
}

/// Fixed-layout `rkyv 0.8.18` Tier B post-`evm2` deep call-frame request (`18,688` bytes archived).
///
/// Sent on [`ONNX_LANE_TIER_B`] (`lane_id = 1`). Byte-for-byte identical to
/// `integrations/hpm-onnx-sidecar::wire::TierBInferenceRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierBInferenceRequest {
    /// Top `32` prioritized internal `CallFrame` input byte windows (`192` head + `TRUNC_SEP` +
    /// `63` tail).
    #[rkyv(with = U16x32x256PodRkyv)]
    pub frame_calldata_tokens: [[u16; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
    /// Top `32` prioritized `CallFrame` 16-integer descriptors (`SPEC-14 §4.2`).
    #[rkyv(with = I32x32x16PodRkyv)]
    pub frame_meta: [[i32; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
    /// 64 aggregated `evm2` execution & economic state-diff integers (`SPEC-14 §4.2`).
    #[rkyv(with = I32x64PodRkyv)]
    pub state_diff_features: [i32; TIER_B_STATE_DIFF_LEN],
}

impl TierBInferenceRequest {
    /// Allocates a boxed blank request initialized with [`BYTE_VOCAB_PAD`] (`256`) tokens and
    /// zero metadata.
    #[must_use]
    pub fn boxed_empty() -> Box<Self> {
        Box::new(Self {
            frame_calldata_tokens: [[BYTE_VOCAB_PAD; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
            frame_meta: [[0i32; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
            state_diff_features: [0i32; TIER_B_STATE_DIFF_LEN],
        })
    }

    /// Validates that every token across all 32 frames lies strictly within `0..BYTE_VOCAB_SIZE`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::OnnxProtocol`] (`E9120`) if any token is out of vocabulary.
    pub fn validate_vocab(&self) -> Result<(), ExExCoreError> {
        let mut oob = 0u16;
        for frame in &self.frame_calldata_tokens {
            oob |= vocab_oob_acc_u16(frame);
        }
        if oob != 0 {
            return Err(tier_b_vocab_oob_error(&self.frame_calldata_tokens));
        }
        Ok(())
    }

    /// Serializes this request with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let mut out = AlignedVec::<16>::with_capacity(TIER_B_ARCHIVED_LEN);
        out.resize(TIER_B_ARCHIVED_LEN, 0);
        if let Some((frames_dst, rest)) = out
            .as_mut_slice()
            .split_at_mut_checked(TIER_B_ALL_CALLDATA_BYTES)
            && let Some((meta_dst, sdiff_dst)) = rest.split_at_mut_checked(TIER_B_ALL_META_BYTES)
        {
            let (frame_chunks, _) = frames_dst.as_chunks_mut::<TIER_B_FRAME_CALLDATA_BYTES>();
            for (dst_frame, src_frame) in frame_chunks
                .iter_mut()
                .zip(self.frame_calldata_tokens.iter())
            {
                write_u16_slice_le(dst_frame, src_frame);
            }
            let (meta_chunks, _) = meta_dst.as_chunks_mut::<TIER_B_FRAME_META_BYTES>();
            for (dst_meta, src_meta) in meta_chunks.iter_mut().zip(self.frame_meta.iter()) {
                write_i32_slice_le(dst_meta, src_meta);
            }
            write_i32_slice_le(sdiff_dst, &self.state_diff_features);
            return Ok(out);
        }
        rkyv::to_bytes::<RkyvError>(self)
            .map_err(|err| ExExCoreError::Bytecheck(format!("serialize TierB: {err}")))
    }
}

#[inline]
fn decode_onnx_verdict_le_bytes(chunk: &[u8]) -> Option<OnnxVerdict> {
    let (probs_src, rest) = chunk.split_at_checked(16)?;
    let (unc_src, rest) = rest.split_at_checked(2)?;
    let (top_src, rest) = rest.split_at_checked(4)?;
    let (sha_src, rest) = rest.split_at_checked(32)?;
    let (_pad_src, inf_src) = rest.split_at_checked(2)?;
    let (prob_pairs, _) = probs_src.as_chunks::<2>();
    let mut class_probs_bps = [0u16; NUM_ONNX_CLASSES];
    for (dst, &pair) in class_probs_bps.iter_mut().zip(prob_pairs.iter()) {
        *dst = u16::from_le_bytes(pair);
    }
    let uncertainty_bps = u16::from_le_bytes(unc_src.try_into().ok()?);
    let top_frame_indices: [u8; 4] = top_src.try_into().ok()?;
    let model_sha256: [u8; 32] = sha_src.try_into().ok()?;
    let inference_us = u32::from_le_bytes(inf_src.get(..4)?.try_into().ok()?);
    Some(OnnxVerdict {
        class_probs_bps,
        uncertainty_bps,
        top_frame_indices,
        model_sha256,
        inference_us,
    })
}

/// Fixed-point integer verdict returned by `integrations/hpm-onnx-sidecar` (`60` bytes archived,
/// zero floats). Byte-for-byte identical to `integrations/hpm-onnx-sidecar::wire::OnnxVerdict`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct OnnxVerdict {
    /// Calibrated probabilities in basis points (`sum == 10_000`):
    /// `[benign, flashloan_drain, oracle_manipulation, reentrancy_exploit,
    ///   proxy_upgrade_rug, governance_hijack, approval_drain, toxic_sandwich]`.
    #[rkyv(with = U16x8PodRkyv)]
    pub class_probs_bps: [u16; NUM_ONNX_CLASSES],
    /// Normalized predictive entropy in basis points (`0..=10_000`).
    pub uncertainty_bps: u16,
    /// Top-4 internal `CallFrame` indices (`[0, 0, 0, 0]` for Tier A).
    #[rkyv(with = Bytes4PodRkyv)]
    pub top_frame_indices: [u8; 4],
    /// SHA-256 digest of the executed pinned `.onnx` artifact.
    #[rkyv(with = Bytes32PodRkyv)]
    pub model_sha256: [u8; 32],
    /// Wall-clock inference latency in microseconds (`u32::MAX` saturated).
    pub inference_us: u32,
}

impl OnnxVerdict {
    /// Validates `SPEC-14 §4.2` verdict invariants (`sum(class_probs_bps) == 10_000` and
    /// `uncertainty_bps <= 10_000`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::OnnxInvalidVerdict`] (`E9122`) if any invariant fails.
    pub fn validate_sum_10000(&self) -> Result<(), ExExCoreError> {
        let mut sum: u32 = 0;
        for &p in &self.class_probs_bps {
            sum = sum.saturating_add(u32::from(p));
        }
        if sum != u32::from(ONNX_BPS_TOTAL) {
            return Err(ExExCoreError::OnnxInvalidVerdict(format!(
                "class_probs_bps sum {sum} != {ONNX_BPS_TOTAL}"
            )));
        }
        if self.uncertainty_bps > ONNX_BPS_TOTAL {
            return Err(ExExCoreError::OnnxInvalidVerdict(format!(
                "uncertainty_bps {} > {ONNX_BPS_TOTAL}",
                self.uncertainty_bps
            )));
        }
        Ok(())
    }

    /// Returns the basis-point probability assigned to `class`.
    #[must_use]
    pub const fn prob_bps(&self, class: OnnxClass) -> u16 {
        match class {
            OnnxClass::Benign => self.class_probs_bps[0],
            OnnxClass::FlashloanDrain => self.class_probs_bps[1],
            OnnxClass::OracleManipulation => self.class_probs_bps[2],
            OnnxClass::ReentrancyExploit => self.class_probs_bps[3],
            OnnxClass::ProxyUpgradeRug => self.class_probs_bps[4],
            OnnxClass::GovernanceHijack => self.class_probs_bps[5],
            OnnxClass::ApprovalDrain => self.class_probs_bps[6],
            OnnxClass::ToxicSandwich => self.class_probs_bps[7],
        }
    }

    /// Returns total non-benign (malicious) probability `10_000 - class_probs_bps[0]`.
    #[must_use]
    pub const fn malicious_prob_bps(&self) -> u16 {
        ONNX_BPS_TOTAL.saturating_sub(self.class_probs_bps[0])
    }

    /// Returns the highest-probability `(OnnxClass, prob_bps)` pair (ties broken by lower index).
    #[must_use]
    pub fn top_class(&self) -> (OnnxClass, u16) {
        let mut best_class = OnnxClass::Benign;
        let mut best_prob = self.class_probs_bps[0];
        for class in OnnxClass::ALL {
            let p = self.prob_bps(class);
            if p > best_prob {
                best_class = class;
                best_prob = p;
            }
        }
        (best_class, best_prob)
    }

    /// Serializes this verdict with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let mut serializer = Serializer::new(
            AlignedVec::<16>::with_capacity(ONNX_VERDICT_ARCHIVED_LEN),
            (),
            (),
        );
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer)
            .map_err(|err| ExExCoreError::Bytecheck(format!("serialize OnnxVerdict: {err}")))?;
        Ok(serializer.into_writer())
    }
}

/// Sidecar health/liveness probe payload sent on [`ONNX_LANE_HEALTH`] (`lane_id = 2`, `8` bytes
/// archived).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SidecarHealthRequest {
    /// Caller-chosen nonce echoed verbatim in [`SidecarHealthResponse`].
    pub nonce: u64,
}

/// Sidecar health/liveness response returned on [`ONNX_LANE_HEALTH`] (`lane_id = 2`, `96` bytes
/// archived).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SidecarHealthResponse {
    /// Echoed caller nonce.
    pub nonce: u64,
    /// Pinned SHA-256 digest of the loaded Tier A `.onnx` model.
    #[rkyv(with = Bytes32PodRkyv)]
    pub tier_a_model_sha256: [u8; 32],
    /// Pinned SHA-256 digest of the loaded Tier B `.onnx` model.
    #[rkyv(with = Bytes32PodRkyv)]
    pub tier_b_model_sha256: [u8; 32],
    /// Total Tier A inference requests served since startup.
    pub tier_a_requests: u64,
    /// Total Tier B inference requests served since startup.
    pub tier_b_requests: u64,
    /// Sidecar uptime in seconds.
    pub uptime_secs: u64,
}

/// Structured error response payload sent with `HPMX_FLAG_RESPONSE | HPMX_FLAG_ERROR`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SidecarErrorResponse {
    /// Numeric `SPEC-14` / `SPEC-15` diagnostic code (`9007`, `9120`, `9121`, `9122`).
    pub code: u16,
    /// Concise diagnostic message.
    pub message: String,
}

impl SidecarErrorResponse {
    /// Converts this wire error response into the corresponding typed [`ExExCoreError`].
    #[must_use]
    pub fn into_error(self) -> ExExCoreError {
        match self.code {
            9007 => ExExCoreError::IpcFraming(self.message),
            9121 => ExExCoreError::OnnxManifestMismatch(self.message),
            9122 => ExExCoreError::OnnxInvalidVerdict(self.message),
            _ => ExExCoreError::OnnxProtocol(self.message),
        }
    }
}

/// Validates (`bytecheck`) and accesses an archived [`TierAInferenceRequest`] zero-copy,
/// rejecting any token `>= BYTE_VOCAB_SIZE` with `E9120`.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) or [`ExExCoreError::OnnxProtocol`] (`E9120`).
pub fn access_tier_a_request(
    payload: &AlignedVec<16>,
) -> Result<&ArchivedTierAInferenceRequest, ExExCoreError> {
    let slice = payload.as_slice();
    let archived = rkyv::access::<ArchivedTierAInferenceRequest, RkyvError>(slice)
        .map_err(|err| ExExCoreError::Bytecheck(format!("TierA bytecheck failed: {err}")))?;
    let root_start = slice.len().saturating_sub(TIER_A_ARCHIVED_LEN);
    let token_bytes = slice
        .get(root_start..root_start.saturating_add(TIER_A_ALL_TOKEN_BYTES))
        .ok_or_else(|| {
            ExExCoreError::Bytecheck("TierA archived payload shorter than token prefix".to_owned())
        })?;
    if vocab_oob_acc_le_bytes(token_bytes) != 0 {
        return Err(archived_tier_a_vocab_oob_error_bytes(token_bytes));
    }
    Ok(archived)
}

/// Validates (`bytecheck`) and accesses an archived [`TierBInferenceRequest`] zero-copy,
/// rejecting any token `>= BYTE_VOCAB_SIZE` with `E9120`.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) or [`ExExCoreError::OnnxProtocol`] (`E9120`).
pub fn access_tier_b_request(
    payload: &AlignedVec<16>,
) -> Result<&ArchivedTierBInferenceRequest, ExExCoreError> {
    let slice = payload.as_slice();
    let archived = rkyv::access::<ArchivedTierBInferenceRequest, RkyvError>(slice)
        .map_err(|err| ExExCoreError::Bytecheck(format!("TierB bytecheck failed: {err}")))?;
    let root_start = slice.len().saturating_sub(TIER_B_ARCHIVED_LEN);
    let token_bytes = slice
        .get(root_start..root_start.saturating_add(TIER_B_ALL_CALLDATA_BYTES))
        .ok_or_else(|| {
            ExExCoreError::Bytecheck("TierB archived payload shorter than token prefix".to_owned())
        })?;
    if vocab_oob_acc_le_bytes(token_bytes) != 0 {
        return Err(archived_tier_b_vocab_oob_error_bytes(token_bytes));
    }
    Ok(archived)
}

/// Additive batched Tier A pre-execution triage request (`1..=32` requests in one UDS frame).
///
/// Sent on [`ONNX_LANE_TIER_A_BATCH`] (`lane_id = 3`). Byte-for-byte identical to
/// `integrations/hpm-onnx-sidecar::wire::TierABatchInferenceRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierABatchInferenceRequest {
    /// Ordered batch of `1..=MAX_TIER_A_BATCH_SIZE` Tier-A requests.
    pub requests: Vec<TierAInferenceRequest>,
}

impl TierABatchInferenceRequest {
    /// Validates that the batch contains `1..=MAX_TIER_A_BATCH_SIZE` items and that every token
    /// lies strictly within `0..BYTE_VOCAB_SIZE` (`0..258`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::OnnxProtocol`] (`E9120`) if the batch size or any token is
    /// invalid.
    pub fn validate_vocab(&self) -> Result<(), ExExCoreError> {
        let len = self.requests.len();
        if len == 0 || len > MAX_TIER_A_BATCH_SIZE {
            return Err(ExExCoreError::OnnxProtocol(format!(
                "TierABatch length {len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
            )));
        }
        let mut oob = 0u16;
        for req in &self.requests {
            oob |= vocab_oob_acc_u16(&req.calldata_tokens)
                | vocab_oob_acc_u16(&req.target_code_tokens);
        }
        if oob != 0 {
            for req in &self.requests {
                req.validate_vocab()?;
            }
        }
        Ok(())
    }

    /// Serializes this batched request with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let Some((_payload_bytes, total_bytes, rel_pos, len_u32)) =
            archived_vec_bounds(self.requests.len(), TIER_A_ARCHIVED_LEN)
        else {
            return rkyv::to_bytes::<RkyvError>(self)
                .map_err(|err| ExExCoreError::Bytecheck(format!("serialize TierABatch: {err}")));
        };
        let mut out = AlignedVec::<16>::with_capacity(total_bytes);
        for req in &self.requests {
            extend_u16_array_le::<TIER_A_CALLDATA_LEN, TIER_A_CALLDATA_BYTES>(
                &mut out,
                &req.calldata_tokens,
            );
            extend_u16_array_le::<TIER_A_CODE_LEN, TIER_A_CODE_BYTES>(
                &mut out,
                &req.target_code_tokens,
            );
            extend_i32_array_le::<TIER_A_META_LEN, { TIER_A_META_LEN * 4 }>(
                &mut out,
                &req.tier_a_meta,
            );
        }
        out.extend_from_slice(&rel_pos.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        Ok(out)
    }
}

/// Additive batched Tier A verdict response returned on [`ONNX_LANE_TIER_A_BATCH`] (`lane_id = 3`).
///
/// Byte-for-byte identical to `integrations/hpm-onnx-sidecar::wire::TierABatchVerdictResponse`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierABatchVerdictResponse {
    /// Ordered verdicts matching [`TierABatchInferenceRequest::requests`] 1:1 by index.
    pub verdicts: Vec<OnnxVerdict>,
}

impl TierABatchVerdictResponse {
    /// Serializes this batched verdict response with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let Some((_payload_bytes, total_bytes, rel_pos, len_u32)) =
            archived_vec_bounds(self.verdicts.len(), ONNX_VERDICT_ARCHIVED_LEN)
        else {
            return rkyv::to_bytes::<RkyvError>(self).map_err(|err| {
                ExExCoreError::Bytecheck(format!("serialize TierABatchVerdict: {err}"))
            });
        };
        let mut out = AlignedVec::<16>::with_capacity(total_bytes);
        for verdict in &self.verdicts {
            let encoded = encode_onnx_verdict_archived_le(verdict);
            out.extend_from_slice(&encoded);
        }
        out.extend_from_slice(&rel_pos.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        Ok(out)
    }
}

/// Validates (`bytecheck`) and accesses an archived [`TierABatchInferenceRequest`] zero-copy,
/// rejecting empty/oversized batches and any token `>= BYTE_VOCAB_SIZE` with `E9120`.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) or [`ExExCoreError::OnnxProtocol`] (`E9120`).
pub fn access_tier_a_batch_request(
    payload: &AlignedVec<16>,
) -> Result<&ArchivedTierABatchInferenceRequest, ExExCoreError> {
    let slice = payload.as_slice();
    let archived = rkyv::access::<ArchivedTierABatchInferenceRequest, RkyvError>(slice)
        .map_err(|err| ExExCoreError::Bytecheck(format!("TierABatch bytecheck failed: {err}")))?;
    let len = archived.requests.len();
    if len == 0 || len > MAX_TIER_A_BATCH_SIZE {
        return Err(ExExCoreError::OnnxProtocol(format!(
            "TierABatch length {len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
        )));
    }
    let items_bytes =
        archived_vec_items_bytes(slice, len, TIER_A_ARCHIVED_LEN).ok_or_else(|| {
            ExExCoreError::Bytecheck(
                "TierABatch archived items slice outside validated buffer bounds".to_owned(),
            )
        })?;
    let mut oob = 0u16;
    for item in items_bytes.as_chunks::<TIER_A_ARCHIVED_LEN>().0 {
        if let Some(token_bytes) = item.get(..TIER_A_ALL_TOKEN_BYTES) {
            oob |= vocab_oob_acc_le_bytes(token_bytes);
        }
    }
    if oob != 0 {
        return Err(archived_tier_a_batch_vocab_oob_error_bytes(items_bytes));
    }
    Ok(archived)
}

/// Validates (`bytecheck`), deserializes, and enforces [`OnnxVerdict::validate_sum_10000`]
/// (`E9122`) on every verdict in a 16-byte-aligned batched Tier A response slice.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`), [`ExExCoreError::OnnxProtocol`] (`E9120`), or
/// [`ExExCoreError::OnnxInvalidVerdict`] (`E9122`).
pub fn decode_onnx_tier_a_batch_verdicts_slice(
    payload: &[u8],
) -> Result<TierABatchVerdictResponse, ExExCoreError> {
    let archived =
        rkyv::access::<ArchivedTierABatchVerdictResponse, RkyvError>(payload).map_err(|err| {
            ExExCoreError::Bytecheck(format!("TierABatchVerdict bytecheck failed: {err}"))
        })?;
    let len = archived.verdicts.len();
    if len == 0 || len > MAX_TIER_A_BATCH_SIZE {
        return Err(ExExCoreError::OnnxProtocol(format!(
            "TierABatchVerdict length {len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
        )));
    }
    let items_bytes = archived_vec_items_bytes(payload, len, ONNX_VERDICT_ARCHIVED_LEN)
        .ok_or_else(|| {
            ExExCoreError::Bytecheck(
                "TierABatchVerdict archived slice outside validated buffer bounds".to_owned(),
            )
        })?;
    let mut verdicts = Vec::with_capacity(len);
    for chunk in items_bytes.as_chunks::<ONNX_VERDICT_ARCHIVED_LEN>().0 {
        let verdict = decode_onnx_verdict_le_bytes(chunk).ok_or_else(|| {
            ExExCoreError::Bytecheck("TierABatchVerdict chunk decode failed".to_owned())
        })?;
        verdict.validate_sum_10000()?;
        verdicts.push(verdict);
    }
    Ok(TierABatchVerdictResponse { verdicts })
}

/// Validates (`bytecheck`), deserializes, and enforces [`OnnxVerdict::validate_sum_10000`]
/// (`E9122`) on every verdict in a batched Tier A response payload.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`), [`ExExCoreError::OnnxProtocol`] (`E9120`), or
/// [`ExExCoreError::OnnxInvalidVerdict`] (`E9122`).
pub fn decode_onnx_tier_a_batch_verdicts(
    payload: &AlignedVec<16>,
) -> Result<TierABatchVerdictResponse, ExExCoreError> {
    decode_onnx_tier_a_batch_verdicts_slice(payload.as_slice())
}

/// Validates (`bytecheck`), deserializes, and enforces [`OnnxVerdict::validate_sum_10000`]
/// (`E9122`) on a 16-byte-aligned response payload slice.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed `rkyv` bytes or
/// [`ExExCoreError::OnnxInvalidVerdict`] (`E9122`) if `sum(class_probs_bps) != 10_000` or
/// `uncertainty_bps > 10_000`.
pub fn decode_onnx_verdict_slice(payload: &[u8]) -> Result<OnnxVerdict, ExExCoreError> {
    let _archived = rkyv::access::<ArchivedOnnxVerdict, RkyvError>(payload)
        .map_err(|err| ExExCoreError::Bytecheck(format!("OnnxVerdict bytecheck failed: {err}")))?;
    let root_start = payload.len().saturating_sub(ONNX_VERDICT_ARCHIVED_LEN);
    let root_bytes = payload.get(root_start..).ok_or_else(|| {
        ExExCoreError::Bytecheck("OnnxVerdict archived payload shorter than root".to_owned())
    })?;
    let verdict = decode_onnx_verdict_le_bytes(root_bytes)
        .ok_or_else(|| ExExCoreError::Bytecheck("OnnxVerdict decode failed".to_owned()))?;
    verdict.validate_sum_10000()?;
    Ok(verdict)
}

/// Validates (`bytecheck`), deserializes, and enforces [`OnnxVerdict::validate_sum_10000`]
/// (`E9122`) on a response payload.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed `rkyv` bytes or
/// [`ExExCoreError::OnnxInvalidVerdict`] (`E9122`) if `sum(class_probs_bps) != 10_000` or
/// `uncertainty_bps > 10_000`.
pub fn decode_onnx_verdict(payload: &AlignedVec<16>) -> Result<OnnxVerdict, ExExCoreError> {
    decode_onnx_verdict_slice(payload.as_slice())
}

/// Validates (`bytecheck`) and deserializes a [`SidecarHealthResponse`] from a 16-byte-aligned
/// payload slice.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed bytes.
pub fn decode_sidecar_health_response_slice(
    payload: &[u8],
) -> Result<SidecarHealthResponse, ExExCoreError> {
    let archived =
        rkyv::access::<ArchivedSidecarHealthResponse, RkyvError>(payload).map_err(|err| {
            ExExCoreError::Bytecheck(format!("SidecarHealthResponse bytecheck failed: {err}"))
        })?;
    rkyv::deserialize::<SidecarHealthResponse, RkyvError>(archived).map_err(|err| {
        ExExCoreError::Bytecheck(format!("SidecarHealthResponse deserialize failed: {err}"))
    })
}

/// Validates (`bytecheck`) and deserializes a [`SidecarHealthResponse`].
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed bytes.
pub fn decode_sidecar_health_response(
    payload: &AlignedVec<16>,
) -> Result<SidecarHealthResponse, ExExCoreError> {
    decode_sidecar_health_response_slice(payload.as_slice())
}

/// Validates (`bytecheck`) and deserializes a [`SidecarErrorResponse`] from a 16-byte-aligned
/// payload slice.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed bytes.
pub fn decode_sidecar_error_response_slice(
    payload: &[u8],
) -> Result<SidecarErrorResponse, ExExCoreError> {
    let archived =
        rkyv::access::<ArchivedSidecarErrorResponse, RkyvError>(payload).map_err(|err| {
            ExExCoreError::Bytecheck(format!("SidecarErrorResponse bytecheck failed: {err}"))
        })?;
    rkyv::deserialize::<SidecarErrorResponse, RkyvError>(archived).map_err(|err| {
        ExExCoreError::Bytecheck(format!("SidecarErrorResponse deserialize failed: {err}"))
    })
}

/// Validates (`bytecheck`) and deserializes a [`SidecarErrorResponse`].
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed bytes.
pub fn decode_sidecar_error_response(
    payload: &AlignedVec<16>,
) -> Result<SidecarErrorResponse, ExExCoreError> {
    decode_sidecar_error_response_slice(payload.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::rkyv_to_aligned_bytes;
    use hpm_domain::DiagCode;
    use proptest::prelude::*;

    #[test]
    fn archived_wire_sizes_match_sidecar_byte_for_byte() {
        let req_a = TierAInferenceRequest::boxed_empty();
        let bytes_a = req_a.to_rkyv_bytes().expect("serialize TierA");
        assert_eq!(bytes_a.len(), TIER_A_ARCHIVED_LEN);
        assert_eq!(bytes_a.len(), 6_272);
        let _ = access_tier_a_request(&bytes_a).expect("bytecheck TierA");

        let req_b = TierBInferenceRequest::boxed_empty();
        let bytes_b = req_b.to_rkyv_bytes().expect("serialize TierB");
        assert_eq!(bytes_b.len(), TIER_B_ARCHIVED_LEN);
        assert_eq!(bytes_b.len(), 18_688);
        let _ = access_tier_b_request(&bytes_b).expect("bytecheck TierB");

        let verdict = OnnxVerdict {
            class_probs_bps: [2_500, 7_500, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 420,
            top_frame_indices: [2, 5, 0, 0],
            model_sha256: [0xAB; 32],
            inference_us: 63,
        };
        let verdict_bytes = verdict.to_rkyv_bytes().expect("serialize verdict");
        assert_eq!(verdict_bytes.len(), ONNX_VERDICT_ARCHIVED_LEN);
        assert_eq!(verdict_bytes.len(), 60);
        let decoded_verdict = decode_onnx_verdict(&verdict_bytes).expect("decode verdict");
        assert_eq!(decoded_verdict, verdict);
        assert_eq!(
            decoded_verdict.top_class(),
            (OnnxClass::FlashloanDrain, 7_500)
        );
        assert_eq!(decoded_verdict.malicious_prob_bps(), 7_500);

        let health_req = SidecarHealthRequest { nonce: 0xDEAD_BEEF };
        let health_req_bytes = rkyv_to_aligned_bytes(&health_req).expect("serialize health req");
        assert_eq!(health_req_bytes.len(), SIDECAR_HEALTH_REQ_ARCHIVED_LEN);
        assert_eq!(health_req_bytes.len(), 8);

        let health_resp = SidecarHealthResponse {
            nonce: 0xDEAD_BEEF,
            tier_a_model_sha256: [0x11; 32],
            tier_b_model_sha256: [0x22; 32],
            tier_a_requests: 10,
            tier_b_requests: 5,
            uptime_secs: 99,
        };
        let health_resp_bytes = rkyv_to_aligned_bytes(&health_resp).expect("serialize health resp");
        assert_eq!(health_resp_bytes.len(), SIDECAR_HEALTH_RESP_ARCHIVED_LEN);
        assert_eq!(health_resp_bytes.len(), 96);
        assert_eq!(
            decode_sidecar_health_response(&health_resp_bytes).expect("decode health resp"),
            health_resp
        );

        let err_resp = SidecarErrorResponse {
            code: 9121,
            message: "digest mismatch".to_owned(),
        };
        let err_bytes = rkyv_to_aligned_bytes(&err_resp).expect("serialize err resp");
        let decoded_err = decode_sidecar_error_response(&err_bytes).expect("decode err resp");
        assert_eq!(decoded_err.into_error().diag_code(), DiagCode::E9121);

        // Max-size Tier-A batch (N=32) fits cleanly within MAX_ONNX_FRAME_BYTES (256 KiB).
        let mut batch_items = Vec::with_capacity(MAX_TIER_A_BATCH_SIZE);
        for _ in 0..MAX_TIER_A_BATCH_SIZE {
            batch_items.push(*TierAInferenceRequest::boxed_empty());
        }
        let batch_req = TierABatchInferenceRequest {
            requests: batch_items,
        };
        batch_req.validate_vocab().expect("batch 32 valid");
        let batch_bytes = batch_req.to_rkyv_bytes().expect("serialize batch 32");
        let max_frame_usize = usize::try_from(MAX_ONNX_FRAME_BYTES).unwrap_or(0);
        assert!(
            batch_bytes.len() <= max_frame_usize,
            "TierABatch(32) payload {} exceeds MAX_ONNX_FRAME_BYTES {}",
            batch_bytes.len(),
            max_frame_usize
        );
        let archived_batch = access_tier_a_batch_request(&batch_bytes).expect("bytecheck batch 32");
        assert_eq!(archived_batch.requests.len(), MAX_TIER_A_BATCH_SIZE);

        let batch_resp = TierABatchVerdictResponse {
            verdicts: vec![verdict; 4],
        };
        let batch_resp_bytes = batch_resp.to_rkyv_bytes().expect("serialize batch resp");
        let decoded_batch_resp =
            decode_onnx_tier_a_batch_verdicts(&batch_resp_bytes).expect("decode batch resp");
        assert_eq!(decoded_batch_resp, batch_resp);

        // Empty and oversized Tier-A batches fail closed with E9120.
        let empty_batch = TierABatchInferenceRequest {
            requests: Vec::new(),
        };
        assert_eq!(
            empty_batch.validate_vocab().unwrap_err().diag_code(),
            DiagCode::E9120
        );
        let empty_bytes = empty_batch.to_rkyv_bytes().expect("serialize empty");
        assert!(matches!(
            access_tier_a_batch_request(&empty_bytes),
            Err(ref err) if err.diag_code() == DiagCode::E9120
        ));
    }

    #[test]
    fn onnx_verdict_validation_rejects_bad_sum_and_uncertainty_with_e9122() {
        let bad_sum = OnnxVerdict {
            class_probs_bps: [9_999, 0, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 0,
            top_frame_indices: [0; 4],
            model_sha256: [0; 32],
            inference_us: 10,
        };
        let err = bad_sum.validate_sum_10000().unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9122);

        let bad_unc = OnnxVerdict {
            class_probs_bps: [10_000, 0, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 10_001,
            top_frame_indices: [0; 4],
            model_sha256: [0; 32],
            inference_us: 10,
        };
        let unc_err = bad_unc.validate_sum_10000().unwrap_err();
        assert_eq!(unc_err.diag_code(), DiagCode::E9122);
    }

    #[test]
    fn access_tier_a_and_b_reject_out_of_vocab_tokens_with_e9120() {
        let mut a = TierAInferenceRequest::boxed_empty();
        a.calldata_tokens[0] = BYTE_VOCAB_SIZE;
        assert_eq!(a.validate_vocab().unwrap_err().diag_code(), DiagCode::E9120);
        let a_bytes = a.to_rkyv_bytes().expect("serialize TierA");
        assert!(matches!(
            access_tier_a_request(&a_bytes),
            Err(ref err) if err.diag_code() == DiagCode::E9120
        ));

        let mut b = TierBInferenceRequest::boxed_empty();
        b.frame_calldata_tokens[0][0] = 999;
        assert_eq!(b.validate_vocab().unwrap_err().diag_code(), DiagCode::E9120);
        let b_bytes = b.to_rkyv_bytes().expect("serialize TierB");
        assert!(matches!(
            access_tier_b_request(&b_bytes),
            Err(ref err) if err.diag_code() == DiagCode::E9120
        ));
    }

    #[test]
    fn head_tail_tokenizer_neutralizes_middle_padding_evasion() {
        let mut payload = vec![0xAAu8; 10];
        payload.extend_from_slice(&[0x00u8; 500]); // Attacker NOP / zero middle-padding sled.
        payload.extend_from_slice(&[0xBBu8; 5]);

        let tokens = encode_head_tail_tokens::<16>(&payload, 10, 5);
        assert_eq!(tokens.get(..10), Some([0xAAu16; 10].as_slice()));
        assert_eq!(tokens.get(10).copied(), Some(BYTE_VOCAB_TRUNC_SEP));
        assert_eq!(tokens.get(11..16), Some([0xBBu16; 5].as_slice()));

        let short = encode_head_tail_tokens::<16>(&[1u8, 2, 3], 10, 5);
        assert_eq!(short.get(..3), Some([1u16, 2, 3].as_slice()));
        assert!(
            short
                .get(3..)
                .is_some_and(|pad| pad.iter().all(|&t| t == BYTE_VOCAB_PAD))
        );

        // Edge cases: N=0, head+1+tail < N, dirty reused dst buffer vs fresh encode_head_tail_tokens.
        let empty_zero = encode_head_tail_tokens::<0>(&payload, 10, 5);
        assert_eq!(empty_zero, [0u16; 0]);
        let mut dirty = [999u16; 16];
        encode_head_tail_into(&payload, 4, 3, &mut dirty);
        let fresh = encode_head_tail_tokens::<16>(&payload, 4, 3);
        assert_eq!(fresh, dirty);
        assert!(
            fresh
                .get(8..)
                .is_some_and(|pad| pad.iter().all(|&t| t == BYTE_VOCAB_PAD))
        );
    }

    #[test]
    fn vocab_oob_reduction_matches_exhaustive_u16_domain() {
        // Exhaustively prove equivalence over all 65,536 u16 values for native and archived slices.
        for tok in 0u16..=u16::MAX {
            let expected_oob = tok >= BYTE_VOCAB_SIZE;
            assert_eq!(
                vocab_oob_acc_u16(&[tok]) != 0,
                expected_oob,
                "native vocab_oob_acc_u16 mismatch at token {tok}"
            );
            let le_bytes = tok.to_le_bytes();
            assert_eq!(
                vocab_oob_acc_le_bytes(&le_bytes) != 0,
                expected_oob,
                "archived vocab_oob_acc_le_bytes mismatch at token {tok}"
            );
        }

        // Max valid token (257 == BYTE_VOCAB_TRUNC_SEP) across every slot passes cleanly.
        let mut max_valid_a = TierAInferenceRequest::boxed_empty();
        max_valid_a.calldata_tokens.fill(MAX_VALID_VOCAB_TOKEN);
        max_valid_a.target_code_tokens.fill(MAX_VALID_VOCAB_TOKEN);
        assert!(max_valid_a.validate_vocab().is_ok());
        let max_valid_a_bytes = max_valid_a.to_rkyv_bytes().expect("serialize max valid A");
        assert!(access_tier_a_request(&max_valid_a_bytes).is_ok());
    }

    #[test]
    fn vocab_oob_preserves_first_offender_order_across_tier_a_b_and_batch() {
        // Single OOB token at boundary positions (lane edges and final slot) fails with exact msg.
        for &(pos, bad_val) in &[
            (0usize, BYTE_VOCAB_SIZE),
            (1, 259),
            (7, 512),
            (8, 0x8000),
            (TIER_A_CALLDATA_LEN - 1, u16::MAX),
        ] {
            let mut req = TierAInferenceRequest::boxed_empty();
            if let Some(slot) = req.calldata_tokens.get_mut(pos) {
                *slot = bad_val;
            }
            let expected_msg =
                format!("TierA calldata token {bad_val} out of vocabulary 0..{BYTE_VOCAB_SIZE}");
            assert!(
                req.validate_vocab()
                    .unwrap_err()
                    .to_string()
                    .contains(&expected_msg),
                "validate_vocab missing exact msg at pos={pos}"
            );
            let bytes = req.to_rkyv_bytes().expect("serialize");
            let err = access_tier_a_request(&bytes).err().expect("must reject");
            assert_eq!(err.diag_code(), DiagCode::E9120);
            assert!(err.to_string().contains(&expected_msg));
        }

        // Multi-offender precedence: calldata OOB wins over target_code OOB.
        let mut both_oob = TierAInferenceRequest::boxed_empty();
        both_oob.calldata_tokens[TIER_A_CALLDATA_LEN - 1] = 300;
        both_oob.target_code_tokens[0] = 400;
        let expected_first =
            format!("TierA calldata token 300 out of vocabulary 0..{BYTE_VOCAB_SIZE}");
        assert!(
            both_oob
                .validate_vocab()
                .unwrap_err()
                .to_string()
                .contains(&expected_first)
        );
        let both_bytes = both_oob.to_rkyv_bytes().expect("serialize both_oob");
        assert!(
            access_tier_a_request(&both_bytes)
                .err()
                .expect("reject both_oob")
                .to_string()
                .contains(&expected_first)
        );

        // TierB last frame last token OOB & first-offender precedence.
        let mut bad_b = TierBInferenceRequest::boxed_empty();
        bad_b.frame_calldata_tokens[TIER_B_MAX_FRAMES - 1][TIER_B_FRAME_CALLDATA_LEN - 1] = 777;
        let b_msg =
            format!("TierB frame calldata token 777 out of vocabulary 0..{BYTE_VOCAB_SIZE}");
        assert!(
            bad_b
                .validate_vocab()
                .unwrap_err()
                .to_string()
                .contains(&b_msg)
        );
        let b_bytes = bad_b.to_rkyv_bytes().expect("serialize bad_b");
        assert!(
            access_tier_b_request(&b_bytes)
                .err()
                .expect("reject bad_b")
                .to_string()
                .contains(&b_msg)
        );

        // TierABatch(32) exact index & field precedence across multiple offending items.
        let mut batch = TierABatchInferenceRequest {
            requests: vec![*TierAInferenceRequest::boxed_empty(); MAX_TIER_A_BATCH_SIZE],
        };
        if let Some(item19) = batch.requests.get_mut(19) {
            item19.target_code_tokens[TIER_A_CODE_LEN - 1] = 513;
        }
        if let Some(item31) = batch.requests.get_mut(31) {
            item31.calldata_tokens[0] = 999;
        }
        let batch_err_native = batch.validate_vocab().unwrap_err();
        assert_eq!(batch_err_native.diag_code(), DiagCode::E9120);
        assert!(batch_err_native.to_string().contains("513"));
        let batch_bytes = batch.to_rkyv_bytes().expect("serialize bad batch");
        let batch_err_arch = access_tier_a_batch_request(&batch_bytes)
            .err()
            .expect("reject bad batch");
        assert_eq!(batch_err_arch.diag_code(), DiagCode::E9120);
        assert!(
            batch_err_arch
                .to_string()
                .contains("TierABatch[19] target_code token 513")
        );
    }

    proptest! {
        #[test]
        fn head_tail_tokenizer_always_produces_valid_vocab_tokens(
            raw in prop::collection::vec(any::<u8>(), 0..4096),
        ) {
            let tier_a_calldata = encode_head_tail_tokens::<TIER_A_CALLDATA_LEN>(
                &raw,
                TIER_A_CALLDATA_HEAD,
                TIER_A_CALLDATA_TAIL,
            );
            prop_assert!(tier_a_calldata.iter().all(|&t| t < BYTE_VOCAB_SIZE));
            if raw.len() <= TIER_A_CALLDATA_LEN {
                prop_assert!(!tier_a_calldata.contains(&BYTE_VOCAB_TRUNC_SEP));
                for (idx, &b) in raw.iter().enumerate() {
                    prop_assert_eq!(tier_a_calldata.get(idx).copied(), Some(u16::from(b)));
                }
                if let Some(tail_pad) = tier_a_calldata.get(raw.len()..) {
                    prop_assert!(tail_pad.iter().all(|&t| t == BYTE_VOCAB_PAD));
                }
            } else {
                prop_assert_eq!(
                    tier_a_calldata.get(TIER_A_CALLDATA_HEAD).copied(),
                    Some(BYTE_VOCAB_TRUNC_SEP)
                );
                for (idx, &b) in raw.iter().take(TIER_A_CALLDATA_HEAD).enumerate() {
                    prop_assert_eq!(tier_a_calldata.get(idx).copied(), Some(u16::from(b)));
                }
                let expected_tail_start = raw.len().saturating_sub(TIER_A_CALLDATA_TAIL);
                if let Some(expected_tail) = raw.get(expected_tail_start..) {
                    for (offset, &b) in expected_tail.iter().enumerate() {
                        let dst_idx = TIER_A_CALLDATA_HEAD.saturating_add(1).saturating_add(offset);
                        prop_assert_eq!(tier_a_calldata.get(dst_idx).copied(), Some(u16::from(b)));
                    }
                }
            }
        }

        #[test]
        fn direct_rkyv_verdict_and_batch_match_reference_byte_for_byte(
            probs in prop::array::uniform8(0u16..=u16::MAX),
            uncertainty_bps in any::<u16>(),
            top_frame_indices in prop::array::uniform4(any::<u8>()),
            model_sha256 in prop::array::uniform32(any::<u8>()),
            inference_us in any::<u32>(),
            batch_len in 0usize..=8,
        ) {
            let verdict = OnnxVerdict {
                class_probs_bps: probs,
                uncertainty_bps,
                top_frame_indices,
                model_sha256,
                inference_us,
            };
            let fast = verdict.to_rkyv_bytes().expect("fast verdict");
            let reference = rkyv::to_bytes::<RkyvError>(&verdict).expect("ref verdict");
            prop_assert_eq!(fast.as_slice(), reference.as_slice());

            let batch = TierABatchVerdictResponse {
                verdicts: vec![verdict; batch_len],
            };
            let fast_batch = batch.to_rkyv_bytes().expect("fast batch verdict");
            let ref_batch = rkyv::to_bytes::<RkyvError>(&batch).expect("ref batch verdict");
            prop_assert_eq!(fast_batch.as_slice(), ref_batch.as_slice());
        }
    }

    #[test]
    fn direct_rkyv_tier_a_and_b_match_reference_byte_for_byte() {
        // Non-trivial multi-byte endianness & signedness edge patterns.
        let mut tier_a = TierAInferenceRequest::boxed_empty();
        for (i, slot) in tier_a.calldata_tokens.iter_mut().enumerate() {
            *slot = u16::try_from(i % usize::from(BYTE_VOCAB_SIZE)).unwrap_or(0)
                ^ u16::try_from((i & 1) * 0x0100).unwrap_or(0);
        }
        for (i, slot) in tier_a.target_code_tokens.iter_mut().enumerate() {
            *slot = u16::try_from((i.wrapping_mul(37)) & 0xFFFF).unwrap_or(0);
        }
        for (i, slot) in tier_a.tier_a_meta.iter_mut().enumerate() {
            *slot = match i {
                0 => i32::MIN,
                1 => -1,
                2 => 0,
                3 => 1,
                4 => i32::MAX,
                _ => i32::try_from(i).unwrap_or(0).wrapping_mul(-12_345_679),
            };
        }
        let encoded_a = tier_a.to_rkyv_bytes().expect("fast TierA");
        let expected_a = rkyv::to_bytes::<RkyvError>(&*tier_a).expect("ref TierA");
        assert_eq!(encoded_a.as_slice(), expected_a.as_slice());
        assert_eq!(encoded_a.len(), TIER_A_ARCHIVED_LEN);

        let mut tier_b = TierBInferenceRequest::boxed_empty();
        for (f_idx, frame) in tier_b.frame_calldata_tokens.iter_mut().enumerate() {
            for (t_idx, slot) in frame.iter_mut().enumerate() {
                *slot = u16::try_from((f_idx * 257 + t_idx * 13) & 0xFFFF).unwrap_or(0);
            }
        }
        for (f_idx, meta) in tier_b.frame_meta.iter_mut().enumerate() {
            for (m_idx, slot) in meta.iter_mut().enumerate() {
                *slot = if (f_idx + m_idx) % 2 == 0 {
                    i32::MIN.wrapping_add(i32::try_from(f_idx * 31 + m_idx).unwrap_or(0))
                } else {
                    i32::MAX.wrapping_sub(i32::try_from(f_idx * 17 + m_idx).unwrap_or(0))
                };
            }
        }
        for (i, slot) in tier_b.state_diff_features.iter_mut().enumerate() {
            *slot = i32::try_from(i)
                .unwrap_or(0)
                .wrapping_mul(0x0102_0304)
                .wrapping_sub(0x55AA_00FF);
        }
        let encoded_b = tier_b.to_rkyv_bytes().expect("fast TierB");
        let expected_b = rkyv::to_bytes::<RkyvError>(&*tier_b).expect("ref TierB");
        assert_eq!(encoded_b.as_slice(), expected_b.as_slice());
        assert_eq!(encoded_b.len(), TIER_B_ARCHIVED_LEN);
    }

    #[test]
    fn direct_rkyv_batch_verdict_matches_reference_byte_for_byte_and_guards_overflow() {
        // Batch sizes spanning 0 (empty), 1, 2, 7, 8, 31, 32 (max), and 33 (over-max).
        for batch_len in [0usize, 1, 2, 7, 8, 31, MAX_TIER_A_BATCH_SIZE, 33] {
            let verdicts: Vec<OnnxVerdict> = (0..batch_len)
                .map(|idx| {
                    let b = u8::try_from(idx & 0xFF).unwrap_or(0);
                    OnnxVerdict {
                        class_probs_bps: [
                            10_000u16.saturating_sub(u16::from(b)),
                            u16::from(b),
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ],
                        uncertainty_bps: u16::from(b).wrapping_mul(37),
                        top_frame_indices: [b, b.wrapping_add(1), b.wrapping_add(2), 0xFF],
                        model_sha256: [b ^ 0xA5; 32],
                        inference_us: u32::from(b).wrapping_mul(0x0101_0101) ^ 0xDEAD_BEEF,
                    }
                })
                .collect();
            let batch_resp = TierABatchVerdictResponse { verdicts };
            let encoded = batch_resp.to_rkyv_bytes().expect("fast BatchVerdict");
            let expected = rkyv::to_bytes::<RkyvError>(&batch_resp).expect("ref BatchVerdict");
            assert_eq!(
                encoded.as_slice(),
                expected.as_slice(),
                "TierABatchVerdictResponse mismatch at batch_len={batch_len}"
            );
            assert_eq!(
                encoded.len(),
                batch_len * ONNX_VERDICT_ARCHIVED_LEN + ARCHIVED_VEC_HEADER_LEN
            );
            let _ =
                rkyv::access::<ArchivedTierABatchVerdictResponse, RkyvError>(encoded.as_slice())
                    .expect("bytecheck BatchVerdict");
        }

        // Checked bounds helper fails closed cleanly on overflow instead of panicking or wrapping.
        assert!(archived_vec_bounds(usize::MAX, ONNX_VERDICT_ARCHIVED_LEN).is_none());
        assert!(archived_vec_bounds(1usize << 28, TIER_A_ARCHIVED_LEN).is_none());
        assert_eq!(
            archived_vec_bounds(0, ONNX_VERDICT_ARCHIVED_LEN),
            Some((0, 8, 0, 0))
        );
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyTierA {
        calldata_tokens: [u16; TIER_A_CALLDATA_LEN],
        target_code_tokens: [u16; TIER_A_CODE_LEN],
        tier_a_meta: [i32; TIER_A_META_LEN],
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyTierB {
        frame_calldata_tokens: [[u16; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
        frame_meta: [[i32; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
        state_diff_features: [i32; TIER_B_STATE_DIFF_LEN],
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyOnnxVerdict {
        class_probs_bps: [u16; NUM_ONNX_CLASSES],
        uncertainty_bps: u16,
        top_frame_indices: [u8; 4],
        model_sha256: [u8; 32],
        inference_us: u32,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacySidecarHealthResponse {
        nonce: u64,
        tier_a_model_sha256: [u8; 32],
        tier_b_model_sha256: [u8; 32],
        tier_a_requests: u64,
        tier_b_requests: u64,
        uptime_secs: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyTierABatch {
        requests: Vec<LegacyTierA>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    struct LegacyTierABatchVerdicts {
        verdicts: Vec<LegacyOnnxVerdict>,
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies byte-for-byte wire parity across all six ONNX wire schemas"
    )]
    fn pod_mirror_wire_bytes_match_legacy_array_layouts_bit_for_bit() {
        let mut req_a = *TierAInferenceRequest::boxed_empty();
        for (i, slot) in req_a.calldata_tokens.iter_mut().enumerate() {
            *slot = u16::try_from((i.wrapping_mul(29)) % usize::from(BYTE_VOCAB_SIZE)).unwrap_or(0);
        }
        for (i, slot) in req_a.target_code_tokens.iter_mut().enumerate() {
            *slot = u16::try_from((i.wrapping_mul(13)) % usize::from(BYTE_VOCAB_SIZE)).unwrap_or(0);
        }
        for (i, slot) in req_a.tier_a_meta.iter_mut().enumerate() {
            *slot = i32::try_from(i).unwrap_or(0).wrapping_mul(-7919);
        }
        let leg_a = LegacyTierA {
            calldata_tokens: req_a.calldata_tokens,
            target_code_tokens: req_a.target_code_tokens,
            tier_a_meta: req_a.tier_a_meta,
        };
        let pod_tier_a = rkyv::to_bytes::<RkyvError>(&req_a).expect("pod TierA");
        let legacy_tier_a = rkyv::to_bytes::<RkyvError>(&leg_a).expect("legacy TierA");
        assert_eq!(pod_tier_a.as_slice(), legacy_tier_a.as_slice());
        assert_eq!(
            req_a.to_rkyv_bytes().expect("direct TierA").as_slice(),
            legacy_tier_a.as_slice()
        );
        let arch_a = access_tier_a_request(&legacy_tier_a).expect("access legacy TierA");
        let round_a =
            rkyv::deserialize::<TierAInferenceRequest, RkyvError>(arch_a).expect("deser TierA");
        assert_eq!(round_a, req_a);

        let mut req_b = *TierBInferenceRequest::boxed_empty();
        for (f, frame) in req_b.frame_calldata_tokens.iter_mut().enumerate() {
            for (t, slot) in frame.iter_mut().enumerate() {
                *slot = u16::try_from((f * 31 + t * 7) % usize::from(BYTE_VOCAB_SIZE)).unwrap_or(0);
            }
        }
        for (f, meta) in req_b.frame_meta.iter_mut().enumerate() {
            for (m, slot) in meta.iter_mut().enumerate() {
                *slot = i32::try_from(f * 17 + m).unwrap_or(0).wrapping_sub(500);
            }
        }
        for (i, slot) in req_b.state_diff_features.iter_mut().enumerate() {
            *slot = i32::try_from(i).unwrap_or(0).wrapping_mul(1009);
        }
        let leg_b = LegacyTierB {
            frame_calldata_tokens: req_b.frame_calldata_tokens,
            frame_meta: req_b.frame_meta,
            state_diff_features: req_b.state_diff_features,
        };
        let pod_tier_b = rkyv::to_bytes::<RkyvError>(&req_b).expect("pod TierB");
        let legacy_tier_b = rkyv::to_bytes::<RkyvError>(&leg_b).expect("legacy TierB");
        assert_eq!(pod_tier_b.as_slice(), legacy_tier_b.as_slice());
        let arch_b = access_tier_b_request(&legacy_tier_b).expect("access legacy TierB");
        let round_b =
            rkyv::deserialize::<TierBInferenceRequest, RkyvError>(arch_b).expect("deser TierB");
        assert_eq!(round_b, req_b);

        let verdict = OnnxVerdict {
            class_probs_bps: [7_200, 1_800, 500, 200, 100, 100, 50, 50],
            uncertainty_bps: 315,
            top_frame_indices: [4, 9, 12, 31],
            model_sha256: core::array::from_fn(|i| u8::try_from(i.wrapping_mul(9)).unwrap_or(0)),
            inference_us: 128,
        };
        let leg_verdict = LegacyOnnxVerdict {
            class_probs_bps: verdict.class_probs_bps,
            uncertainty_bps: verdict.uncertainty_bps,
            top_frame_indices: verdict.top_frame_indices,
            model_sha256: verdict.model_sha256,
            inference_us: verdict.inference_us,
        };
        let pod_verdict = rkyv::to_bytes::<RkyvError>(&verdict).expect("pod verdict");
        let legacy_verdict = rkyv::to_bytes::<RkyvError>(&leg_verdict).expect("legacy verdict");
        assert_eq!(pod_verdict.as_slice(), legacy_verdict.as_slice());
        assert_eq!(
            decode_onnx_verdict(&legacy_verdict).expect("decode legacy verdict"),
            verdict
        );

        let health = SidecarHealthResponse {
            nonce: 0x0123_4567_89AB_CDEF,
            tier_a_model_sha256: [0x3C; 32],
            tier_b_model_sha256: [0xC3; 32],
            tier_a_requests: 999,
            tier_b_requests: 111,
            uptime_secs: 42_000,
        };
        let leg_health = LegacySidecarHealthResponse {
            nonce: health.nonce,
            tier_a_model_sha256: health.tier_a_model_sha256,
            tier_b_model_sha256: health.tier_b_model_sha256,
            tier_a_requests: health.tier_a_requests,
            tier_b_requests: health.tier_b_requests,
            uptime_secs: health.uptime_secs,
        };
        let pod_health = rkyv::to_bytes::<RkyvError>(&health).expect("pod health");
        let legacy_health = rkyv::to_bytes::<RkyvError>(&leg_health).expect("legacy health");
        assert_eq!(pod_health.as_slice(), legacy_health.as_slice());
        assert_eq!(
            decode_sidecar_health_response(&legacy_health).expect("decode legacy health"),
            health
        );

        for batch_len in [0usize, 1, 2, 7, MAX_TIER_A_BATCH_SIZE] {
            let batch = TierABatchInferenceRequest {
                requests: vec![req_a.clone(); batch_len],
            };
            let leg_batch = LegacyTierABatch {
                requests: vec![leg_a.clone(); batch_len],
            };
            let direct = batch.to_rkyv_bytes().expect("direct TierABatch");
            let pod_ref = rkyv::to_bytes::<RkyvError>(&batch).expect("pod TierABatch");
            let leg_ref = rkyv::to_bytes::<RkyvError>(&leg_batch).expect("legacy TierABatch");
            assert_eq!(direct.as_slice(), leg_ref.as_slice());
            assert_eq!(pod_ref.as_slice(), leg_ref.as_slice());
            if batch_len > 0 {
                let arch_batch =
                    access_tier_a_batch_request(&leg_ref).expect("access legacy batch");
                assert_eq!(arch_batch.requests.len(), batch_len);
            }

            let vbatch = TierABatchVerdictResponse {
                verdicts: vec![verdict; batch_len],
            };
            let reference_vbatch = LegacyTierABatchVerdicts {
                verdicts: vec![leg_verdict; batch_len],
            };
            let pod_vb = vbatch.to_rkyv_bytes().expect("direct vbatch");
            let reference_vb =
                rkyv::to_bytes::<RkyvError>(&reference_vbatch).expect("legacy vbatch");
            assert_eq!(pod_vb.as_slice(), reference_vb.as_slice());
            if batch_len > 0 {
                assert_eq!(
                    decode_onnx_tier_a_batch_verdicts(&reference_vb).expect("decode legacy vbatch"),
                    vbatch
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises truncation, alignment, vec bounds, and UTF-8 adversarial rejections"
    )]
    fn adversarial_corrupted_onnx_wire_payloads_fail_closed() {
        let req_a = TierAInferenceRequest::boxed_empty();
        let bytes_a = req_a.to_rkyv_bytes().expect("serialize TierA");
        // Truncation and misalignment fail closed with Bytecheck (E9007).
        for trunc in [0usize, 1, 16, TIER_A_ARCHIVED_LEN - 1] {
            let mut short = AlignedVec::<16>::with_capacity(trunc);
            if let Some(prefix) = bytes_a.as_slice().get(..trunc) {
                short.extend_from_slice(prefix);
            }
            assert_eq!(
                access_tier_a_request(&short)
                    .err()
                    .expect("truncated TierA must fail")
                    .diag_code(),
                DiagCode::E9007
            );
        }
        let mut padded_misaligned = Vec::with_capacity(bytes_a.len().saturating_add(1));
        padded_misaligned.push(0u8);
        padded_misaligned.extend_from_slice(bytes_a.as_slice());
        let misaligned = padded_misaligned.get(1..).expect("misaligned slice");
        assert!(rkyv::access::<ArchivedTierAInferenceRequest, RkyvError>(misaligned).is_err());

        // Corrupted ArchivedVec relative pointer and overflowing length on TierABatch fail closed.
        let batch = TierABatchInferenceRequest {
            requests: vec![*req_a],
        };
        let mut bad_rel = batch.to_rkyv_bytes().expect("serialize batch");
        let root_pos = bad_rel.len().saturating_sub(ARCHIVED_VEC_HEADER_LEN);
        if let Some(rel_slot) = bad_rel.as_mut_slice().get_mut(root_pos..root_pos + 4) {
            rel_slot.copy_from_slice(&i32::MIN.to_le_bytes());
        }
        assert_eq!(
            access_tier_a_batch_request(&bad_rel)
                .err()
                .expect("corrupted rel_pos must fail")
                .diag_code(),
            DiagCode::E9007
        );

        let mut bad_len = batch.to_rkyv_bytes().expect("serialize batch");
        if let Some(len_slot) = bad_len.as_mut_slice().get_mut(root_pos + 4..root_pos + 8) {
            len_slot.copy_from_slice(&u32::MAX.to_le_bytes());
        }
        assert_eq!(
            access_tier_a_batch_request(&bad_len)
                .err()
                .expect("overflowing len must fail")
                .diag_code(),
            DiagCode::E9007
        );

        // Corrupted ArchivedVec header and out-of-range batch length on TierABatchVerdictResponse.
        let verdict = OnnxVerdict {
            class_probs_bps: [10_000, 0, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 0,
            top_frame_indices: [0; 4],
            model_sha256: [0x55; 32],
            inference_us: 10,
        };
        let mut bad_vb_rel = TierABatchVerdictResponse {
            verdicts: vec![verdict],
        }
        .to_rkyv_bytes()
        .expect("serialize vbatch");
        let vb_root = bad_vb_rel.len().saturating_sub(ARCHIVED_VEC_HEADER_LEN);
        if let Some(rel_slot) = bad_vb_rel.as_mut_slice().get_mut(vb_root..vb_root + 4) {
            rel_slot.copy_from_slice(&123_456i32.to_le_bytes());
        }
        assert_eq!(
            decode_onnx_tier_a_batch_verdicts(&bad_vb_rel)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9007
        );

        let empty_vb = TierABatchVerdictResponse {
            verdicts: Vec::new(),
        }
        .to_rkyv_bytes()
        .expect("serialize empty vbatch");
        assert_eq!(
            decode_onnx_tier_a_batch_verdicts(&empty_vb)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9120
        );
        let over_vb = TierABatchVerdictResponse {
            verdicts: vec![verdict; MAX_TIER_A_BATCH_SIZE + 1],
        }
        .to_rkyv_bytes()
        .expect("serialize over vbatch");
        assert_eq!(
            decode_onnx_tier_a_batch_verdicts(&over_vb)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9120
        );

        // Invalid UTF-8 inside SidecarErrorResponse MUST still fail bytecheck with E9007.
        let err_resp = SidecarErrorResponse {
            code: 9120,
            message: "valid-utf8-msg".to_owned(),
        };
        let mut err_bytes = rkyv_to_aligned_bytes(&err_resp).expect("serialize err resp");
        if let Some(pos) = err_bytes.as_slice().windows(5).position(|w| w == b"valid")
            && let Some(slot) = err_bytes.as_mut_slice().get_mut(pos)
        {
            *slot = 0xFF;
        }
        assert_eq!(
            decode_sidecar_error_response(&err_bytes)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9007
        );
    }
}
