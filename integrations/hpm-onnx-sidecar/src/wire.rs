//! `HPMX` UDS framing, pure-Rust Castagnoli CRC32C, and `rkyv 0.8.18` fixed-layout wire types.
//!
//! All constants and `rkyv` structs in this module define the canonical byte-for-byte wire
//! contract shared between `crates/hpm-exex-core` (`SPEC-14` / `SPEC-15`) and the isolated
//! `integrations/hpm-onnx-sidecar` daemon.

use std::mem::MaybeUninit;

use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::ser::allocator::SubAllocator;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::SidecarError;

/// Exact 4-byte `HPMX` wire magic (`*b"HPMX"`).
pub const HPMX_MAGIC: [u8; 4] = *b"HPMX";

/// Current `HPMX` wire protocol version (`1`, little-endian `u16`).
pub const HPMX_WIRE_VERSION: u16 = 1;

/// Fixed `HPMX` frame header size in bytes:
/// `[magic: 4B][wire_ver: u16 LE][lane_id: u8][flags: u8][payload_len: u32 LE][crc32c: u32 LE]`.
pub const HPMX_HEADER_LEN: usize = 16;

/// Maximum permitted `rkyv` payload size on `/run/hpm/onnx-sidecar.sock` (`256 KiB`).
/// Bounds allocation `DoS` while leaving >13x headroom above Tier B (`18,688` bytes).
pub const MAX_ONNX_FRAME_BYTES: u32 = 256 * 1024;

/// `HPMX` lane for Tier A pre-execution triage requests (`TierAInferenceRequest` -> `OnnxVerdict`).
pub const ONNX_LANE_TIER_A: u8 = 0;

/// `HPMX` lane for Tier B post-REVM deep call-frame requests (`TierBInferenceRequest` -> `OnnxVerdict`).
pub const ONNX_LANE_TIER_B: u8 = 1;

/// `HPMX` lane for sidecar liveness & manifest digest inspection (`SidecarHealthRequest` -> `SidecarHealthResponse`).
pub const ONNX_LANE_HEALTH: u8 = 2;

/// `HPMX` lane for batched Tier A pre-execution triage requests
/// (`TierABatchInferenceRequest` -> `TierABatchVerdictResponse`).
pub const ONNX_LANE_TIER_A_BATCH: u8 = 3;

/// Maximum requests permitted in a single [`TierABatchInferenceRequest`]
/// (`32 * 6,272 B = 200,704 B`, comfortably under [`MAX_ONNX_FRAME_BYTES`]).
pub const MAX_TIER_A_BATCH_SIZE: usize = 32;

/// No frame flags set (accepted on incoming requests for zero-boilerplate clients).
pub const HPMX_FLAG_NONE: u8 = 0x00;

/// Request frame flag (client -> sidecar).
pub const HPMX_FLAG_REQUEST: u8 = 0x01;

/// Response frame flag (sidecar -> client).
pub const HPMX_FLAG_RESPONSE: u8 = 0x02;

/// Error response flag (OR'd with [`HPMX_FLAG_RESPONSE`] when payload is [`SidecarErrorResponse`]).
pub const HPMX_FLAG_ERROR: u8 = 0x04;

/// Reflected Castagnoli CRC32C polynomial (RFC 3720 / iSCSI / SSE4.2).
pub const CRC32C_CASTAGNOLI_POLY: u32 = 0x82F6_3B78;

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

/// Static Tier A `target_code_tokens` length (`1536` head + `1` `TRUNC_SEP` + `511` tail).
pub const TIER_A_CODE_LEN: usize = 2048;

/// Static Tier A target-code head-window length before `TRUNC_SEP`.
pub const TIER_A_CODE_HEAD: usize = 1536;

/// Static Tier A integer/opcode feature vector length.
pub const TIER_A_META_LEN: usize = 32;

/// Static Tier B prioritized internal `CallFrame` slot count (`K = 32`).
pub const TIER_B_MAX_FRAMES: usize = 32;

/// Static Tier B per-frame calldata token length (`192` head + `1` `TRUNC_SEP` + `63` tail).
pub const TIER_B_FRAME_CALLDATA_LEN: usize = 256;

/// Static Tier B per-frame calldata head-window length before `TRUNC_SEP`.
pub const TIER_B_FRAME_CALLDATA_HEAD: usize = 192;

/// Static Tier B per-frame integer descriptor count.
pub const TIER_B_FRAME_META_LEN: usize = 16;

/// Static Tier B aggregated REVM state-diff integer feature count.
pub const TIER_B_STATE_DIFF_LEN: usize = 64;

/// Number of fixed `SPEC-14` exploit classification labels.
pub const NUM_CLASSES: usize = 8;

/// Exact required sum of `OnnxVerdict::class_probs_bps` (`100.00%` in basis points).
pub const BPS_TOTAL: u16 = 10_000;

/// Canonical `SPEC-14 §4.2` ordered class label names.
pub const CLASS_LABELS: [&str; NUM_CLASSES] = [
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

/// Exact archived byte size of an `rkyv` `ArchivedVec` root header (`i32_le` relpos + `u32_le` len).
pub(crate) const ARCHIVED_VEC_HEADER_LEN: usize = 8;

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

/// Streams a `u16` slice in archived little-endian layout through a 512-byte L1-hot stack chunk,
/// avoiding both `rkyv` `Arena`/`Share` heap overhead and redundant zero-fill passes.
#[inline]
fn emit_u16_slice_le(src: &[u16], mut emit: impl FnMut(&[u8])) {
    const CHUNK_ELEMS: usize = 256;
    const CHUNK_BYTES: usize = CHUNK_ELEMS * 2;
    let mut buf = [0u8; CHUNK_BYTES];
    let (full_chunks, rem) = src.as_chunks::<CHUNK_ELEMS>();
    for chunk in full_chunks {
        write_u16_slice_le(&mut buf, chunk);
        emit(&buf);
    }
    if !rem.is_empty() {
        let byte_len = rem.len().saturating_mul(2);
        if let Some(dst) = buf.get_mut(..byte_len) {
            write_u16_slice_le(dst, rem);
            emit(dst);
        }
    }
}

#[inline]
fn emit_i32_slice_le(src: &[i32], mut emit: impl FnMut(&[u8])) {
    const CHUNK_ELEMS: usize = 64;
    const CHUNK_BYTES: usize = CHUNK_ELEMS * 4;
    let mut buf = [0u8; CHUNK_BYTES];
    let (full_chunks, rem) = src.as_chunks::<CHUNK_ELEMS>();
    for chunk in full_chunks {
        write_i32_slice_le(&mut buf, chunk);
        emit(&buf);
    }
    if !rem.is_empty() {
        let byte_len = rem.len().saturating_mul(4);
        if let Some(dst) = buf.get_mut(..byte_len) {
            write_i32_slice_le(dst, rem);
            emit(dst);
        }
    }
}

#[inline]
fn emit_tier_a_rkyv(req: &TierAInferenceRequest, mut emit: impl FnMut(&[u8])) {
    emit_u16_slice_le(&req.calldata_tokens, &mut emit);
    emit_u16_slice_le(&req.target_code_tokens, &mut emit);
    emit_i32_slice_le(&req.tier_a_meta, &mut emit);
}

#[inline]
fn emit_tier_b_rkyv(req: &TierBInferenceRequest, mut emit: impl FnMut(&[u8])) {
    emit_u16_slice_le(req.frame_calldata_tokens.as_flattened(), &mut emit);
    emit_i32_slice_le(req.frame_meta.as_flattened(), &mut emit);
    emit_i32_slice_le(&req.state_diff_features, &mut emit);
}

#[inline]
fn write_tier_a_into_slice(dst: &mut [u8], req: &TierAInferenceRequest) {
    if let Some((cd_dst, rest)) = dst.split_at_mut_checked(TIER_A_CALLDATA_BYTES)
        && let Some((tc_dst, meta_dst)) = rest.split_at_mut_checked(TIER_A_CODE_BYTES)
    {
        write_u16_slice_le(cd_dst, &req.calldata_tokens);
        write_u16_slice_le(tc_dst, &req.target_code_tokens);
        write_i32_slice_le(meta_dst, &req.tier_a_meta);
    }
}

#[inline]
fn archived_vec_bounds(count: usize, item_len: usize) -> Option<(usize, usize, i32, u32)> {
    let payload_bytes = count.checked_mul(item_len)?;
    let total_bytes = payload_bytes.checked_add(ARCHIVED_VEC_HEADER_LEN)?;
    let rel_pos = i32::try_from(payload_bytes).ok()?.checked_neg()?;
    let len_u32 = u32::try_from(count).ok()?;
    Some((payload_bytes, total_bytes, rel_pos, len_u32))
}

const fn u8_to_usize_const(b: u8) -> usize {
    let mut out: usize = 0;
    if (b & 0x01) != 0 {
        out |= 0x01;
    }
    if (b & 0x02) != 0 {
        out |= 0x02;
    }
    if (b & 0x04) != 0 {
        out |= 0x04;
    }
    if (b & 0x08) != 0 {
        out |= 0x08;
    }
    if (b & 0x10) != 0 {
        out |= 0x10;
    }
    if (b & 0x20) != 0 {
        out |= 0x20;
    }
    if (b & 0x40) != 0 {
        out |= 0x40;
    }
    if (b & 0x80) != 0 {
        out |= 0x80;
    }
    out
}

/// Compile-time slice-by-16 Castagnoli CRC32C lookup tables (`16 KiB`, fits inside L1D;
/// zero external crates, zero `unsafe`, zero `as`).
const CRC32C_SLICE16_TABLES: [[u32; 256]; 16] = {
    let mut tables = [[0u32; 256]; 16];
    let mut i: u32 = 0;
    let mut idx: usize = 0;
    while idx < 256 {
        let mut crc = i;
        let mut bit: u8 = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_CASTAGNOLI_POLY;
            } else {
                crc >>= 1;
            }
            bit = bit.wrapping_add(1);
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "const loop invariant guarantees idx < 256 within [u32; 256]"
        )]
        {
            tables[0][idx] = crc;
        }
        i = i.wrapping_add(1);
        idx = idx.wrapping_add(1);
    }

    let mut t: usize = 1;
    while t < 16 {
        let prev_t = t.wrapping_sub(1);
        let mut j: usize = 0;
        while j < 256 {
            #[expect(
                clippy::indexing_slicing,
                reason = "const loop invariants guarantee t in 1..16, prev_t < 16, j < 256, and u8 index < 256"
            )]
            {
                let prev = tables[prev_t][j];
                let low_idx = u8_to_usize_const(prev.to_le_bytes()[0]);
                tables[t][j] = (prev >> 8) ^ tables[0][low_idx];
            }
            j = j.wrapping_add(1);
        }
        t = t.wrapping_add(1);
    }
    tables
};

/// Compile-time GF(2) matrix-vector product `mat * vec` over Castagnoli CRC32C bit vectors.
#[inline]
const fn gf2_mat_vec_const(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut bit: usize = 0;
    while vec != 0 && bit < 32 {
        if (vec & 1) != 0 {
            #[expect(
                clippy::indexing_slicing,
                reason = "const loop invariant guarantees bit < 32 within [u32; 32]"
            )]
            {
                sum ^= mat[bit];
            }
        }
        vec >>= 1;
        bit = bit.wrapping_add(1);
    }
    sum
}

/// Compile-time GF(2) matrix squaring (`mat * mat`) over 32-bit CRC32C states.
const fn gf2_mat_square_const(mat: &[u32; 32]) -> [u32; 32] {
    let mut out = [0u32; 32];
    let mut i: usize = 0;
    while i < 32 {
        #[expect(
            clippy::indexing_slicing,
            reason = "const loop invariant guarantees i < 32 within [u32; 32]"
        )]
        {
            out[i] = gf2_mat_vec_const(mat, mat[i]);
        }
        i = i.wrapping_add(1);
    }
    out
}

/// Precomputed GF(2) zero-extension operators `M_k` advancing an un-complemented Castagnoli
/// CRC32C state across `2^(k + 4)` zero bytes (`16 B` .. `128 MiB` per lane).
const CRC32C_ZERO_CHUNK16_POW2_MATS: [[u32; 32]; 24] = {
    let mut m1 = [0u32; 32];
    let mut i: usize = 0;
    while i < 32 {
        let v = 1u32 << i;
        let low_idx = u8_to_usize_const(v.to_le_bytes()[0]);
        #[expect(
            clippy::indexing_slicing,
            reason = "const loop invariants guarantee i < 32 and low_idx < 256"
        )]
        {
            m1[i] = (v >> 8) ^ CRC32C_SLICE16_TABLES[0][low_idx];
        }
        i = i.wrapping_add(1);
    }
    let m2 = gf2_mat_square_const(&m1);
    let m4 = gf2_mat_square_const(&m2);
    let m8 = gf2_mat_square_const(&m4);
    let mut mats = [[0u32; 32]; 24];
    mats[0] = gf2_mat_square_const(&m8);
    let mut k: usize = 1;
    while k < 24 {
        let prev = k.wrapping_sub(1);
        #[expect(
            clippy::indexing_slicing,
            reason = "const loop invariants guarantee k in 1..24 and prev < 24"
        )]
        {
            mats[k] = gf2_mat_square_const(&mats[prev]);
        }
        k = k.wrapping_add(1);
    }
    mats
};

#[inline]
fn crc32c_table_lookup(table: &[u32; 256], byte: u8) -> u32 {
    table.get(usize::from(byte)).copied().unwrap_or(0)
}

#[inline]
fn gf2_mat_vec(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    while vec != 0 {
        let bit = usize::try_from(vec.trailing_zeros()).unwrap_or(0);
        sum ^= mat.get(bit).copied().unwrap_or(0);
        vec &= vec.wrapping_sub(1);
    }
    sum
}

/// Advances an un-complemented CRC32C state `crc` by `q_chunks * 16` zero bytes in `O(popcount)`
/// GF(2) matrix-vector products using [`CRC32C_ZERO_CHUNK16_POW2_MATS`].
#[inline]
fn crc32c_shift_zero_chunks16(mut crc: u32, mut q_chunks: usize) -> u32 {
    let mut bit: usize = 0;
    while q_chunks != 0 {
        if (q_chunks & 1) != 0
            && let Some(mat) = CRC32C_ZERO_CHUNK16_POW2_MATS.get(bit)
        {
            crc = gf2_mat_vec(mat, crc);
        }
        q_chunks >>= 1;
        bit = bit.wrapping_add(1);
    }
    crc
}

/// Single 16-byte Castagnoli slice-by-16 step using 4 word loads (`u32::from_le_bytes`) and
/// 4 balanced XOR accumulators so all 16 table lookups overlap cleanly on out-of-order cores.
#[inline]
fn crc32c_step16(crc: u32, chunk: &[u8; 16]) -> u32 {
    let tbl = &CRC32C_SLICE16_TABLES;
    let b0 = (u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc).to_le_bytes();
    let b1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]).to_le_bytes();
    let b2 = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]).to_le_bytes();
    let b3 = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]).to_le_bytes();

    let lane0 = crc32c_table_lookup(&tbl[15], b0[0])
        ^ crc32c_table_lookup(&tbl[11], b1[0])
        ^ crc32c_table_lookup(&tbl[7], b2[0])
        ^ crc32c_table_lookup(&tbl[3], b3[0]);
    let lane1 = crc32c_table_lookup(&tbl[14], b0[1])
        ^ crc32c_table_lookup(&tbl[10], b1[1])
        ^ crc32c_table_lookup(&tbl[6], b2[1])
        ^ crc32c_table_lookup(&tbl[2], b3[1]);
    let lane2 = crc32c_table_lookup(&tbl[13], b0[2])
        ^ crc32c_table_lookup(&tbl[9], b1[2])
        ^ crc32c_table_lookup(&tbl[5], b2[2])
        ^ crc32c_table_lookup(&tbl[1], b3[2]);
    let lane3 = crc32c_table_lookup(&tbl[12], b0[3])
        ^ crc32c_table_lookup(&tbl[8], b1[3])
        ^ crc32c_table_lookup(&tbl[4], b2[3])
        ^ crc32c_table_lookup(&tbl[0], b3[3]);
    (lane0 ^ lane1) ^ (lane2 ^ lane3)
}

/// Minimum byte length before activating 3-way independent interleaved slice-by-16 streams.
const CRC32C_PARALLEL_MIN_BYTES: usize = 384;
/// Maximum 16-byte chunks per lane covered by the 24-entry `CRC32C_ZERO_CHUNK16_POW2_MATS` table
/// (`(2^24 - 1) * 16 = 256 MiB` per lane / `768 MiB` total stripe).
const CRC32C_MAX_LANE_CHUNKS16: usize = (1usize << 24) - 1;

/// Computes the standard Castagnoli CRC32C checksum (RFC 3720 / iSCSI) over `bytes` using a
/// 100% safe pure-Rust 3-way interleaved slice-by-16 engine with exact GF(2) lane combination
/// (zero `unsafe`, zero `as` casts, zero heap allocations).
///
/// Verified against canonical test vector `crc32c(b"123456789") == 0xE306_9283`.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut rest = bytes;

    while rest.len() >= CRC32C_PARALLEL_MIN_BYTES {
        let q_chunks = (rest.len() / 48).min(CRC32C_MAX_LANE_CHUNKS16);
        let q_bytes = q_chunks.saturating_mul(16);
        let Some((s0, after0)) = rest.split_at_checked(q_bytes) else {
            break;
        };
        let Some((s1, after1)) = after0.split_at_checked(q_bytes) else {
            break;
        };
        let Some((s2, tail)) = after1.split_at_checked(q_bytes) else {
            break;
        };

        let (c0_chunks, _) = s0.as_chunks::<16>();
        let (c1_chunks, _) = s1.as_chunks::<16>();
        let (c2_chunks, _) = s2.as_chunks::<16>();

        let mut c0 = crc;
        let mut c1 = 0u32;
        let mut c2 = 0u32;

        for ((a, b), c) in c0_chunks.iter().zip(c1_chunks.iter()).zip(c2_chunks.iter()) {
            c0 = crc32c_step16(c0, a);
            c1 = crc32c_step16(c1, b);
            c2 = crc32c_step16(c2, c);
        }

        crc = crc32c_shift_zero_chunks16(c0, q_chunks) ^ c1;
        crc = crc32c_shift_zero_chunks16(crc, q_chunks) ^ c2;
        rest = tail;
    }

    let (chunks16, rem16) = rest.as_chunks::<16>();
    for chunk in chunks16 {
        crc = crc32c_step16(crc, chunk);
    }
    let t0 = &CRC32C_SLICE16_TABLES[0];
    for &b in rem16 {
        let low = crc.to_le_bytes()[0];
        crc = (crc >> 8) ^ crc32c_table_lookup(t0, low ^ b);
    }
    !crc
}

/// Encodes raw bytes into a static dual-window token buffer `[head || TRUNC_SEP || tail]`
/// right-padded with [`BYTE_VOCAB_PAD`] (`256`), per `SPEC-14 §4.2`.
pub fn dual_window_encode_into(raw: &[u8], head_len: usize, dst: &mut [u16]) {
    let total_len = dst.len();
    if total_len == 0 {
        return;
    }
    if raw.len() <= total_len {
        if let Some((prefix, pad)) = dst.split_at_mut_checked(raw.len()) {
            for (slot, &byte) in prefix.iter_mut().zip(raw.iter()) {
                *slot = u16::from(byte);
            }
            pad.fill(BYTE_VOCAB_PAD);
        }
        return;
    }

    let clamped_head = head_len.min(total_len.saturating_sub(1));
    if let Some((head_dst, rest)) = dst.split_at_mut_checked(clamped_head) {
        if let Some(raw_head) = raw.get(..clamped_head) {
            for (slot, &byte) in head_dst.iter_mut().zip(raw_head.iter()) {
                *slot = u16::from(byte);
            }
        }
        if let Some((sep_slot, tail_dst)) = rest.split_first_mut() {
            *sep_slot = BYTE_VOCAB_TRUNC_SEP;
            let tail_len = tail_dst.len();
            if tail_len > 0 {
                let tail_start = raw.len().saturating_sub(tail_len);
                if let Some(raw_tail) = raw.get(tail_start..) {
                    for (slot, &byte) in tail_dst.iter_mut().zip(raw_tail.iter()) {
                        *slot = u16::from(byte);
                    }
                }
            }
        }
    }
}

/// Parsed 16-byte `HPMX` frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpmxHeader {
    /// Wire protocol version (must equal [`HPMX_WIRE_VERSION`]).
    pub wire_ver: u16,
    /// Logical priority/message lane (`0` Tier A, `1` Tier B, `2` Health).
    pub lane_id: u8,
    /// Frame flags bitmask (`HPMX_FLAG_*`).
    pub flags: u8,
    /// Byte length of the following `rkyv` payload.
    pub payload_len: u32,
    /// Castagnoli CRC32C checksum over the `rkyv` payload bytes.
    pub crc32c: u32,
}

impl HpmxHeader {
    /// Encodes the header into its exact 16-byte wire representation.
    pub fn encode(self) -> [u8; HPMX_HEADER_LEN] {
        let mut out = [0u8; HPMX_HEADER_LEN];
        let ver = self.wire_ver.to_le_bytes();
        let len = self.payload_len.to_le_bytes();
        let crc = self.crc32c.to_le_bytes();

        out[0] = HPMX_MAGIC[0];
        out[1] = HPMX_MAGIC[1];
        out[2] = HPMX_MAGIC[2];
        out[3] = HPMX_MAGIC[3];
        out[4] = ver[0];
        out[5] = ver[1];
        out[6] = self.lane_id;
        out[7] = self.flags;
        out[8] = len[0];
        out[9] = len[1];
        out[10] = len[2];
        out[11] = len[3];
        out[12] = crc[0];
        out[13] = crc[1];
        out[14] = crc[2];
        out[15] = crc[3];
        out
    }

    /// Decodes and validates a 16-byte `HPMX` frame header.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Framing`] (`E9007`) on bad magic, unsupported version,
    /// zero payload length, or payload length exceeding [`MAX_ONNX_FRAME_BYTES`].
    pub fn decode(buf: &[u8; HPMX_HEADER_LEN]) -> Result<Self, SidecarError> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != HPMX_MAGIC {
            return Err(SidecarError::Framing(format!(
                "invalid magic bytes: {magic:?}, expected {HPMX_MAGIC:?}"
            )));
        }

        let wire_ver = u16::from_le_bytes([buf[4], buf[5]]);
        if wire_ver != HPMX_WIRE_VERSION {
            return Err(SidecarError::Framing(format!(
                "unsupported wire_ver {wire_ver}, expected {HPMX_WIRE_VERSION}"
            )));
        }

        let lane_id = buf[6];
        let flags = buf[7];
        let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let crc32c = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);

        if payload_len == 0 {
            return Err(SidecarError::Framing(
                "payload_len must be non-zero".to_owned(),
            ));
        }
        if payload_len > MAX_ONNX_FRAME_BYTES {
            return Err(SidecarError::Framing(format!(
                "payload_len {payload_len} exceeds MAX_ONNX_FRAME_BYTES ({MAX_ONNX_FRAME_BYTES})"
            )));
        }

        Ok(Self {
            wire_ver,
            lane_id,
            flags,
            payload_len,
            crc32c,
        })
    }
}

/// A validated raw `HPMX` frame whose payload is aligned for safe `rkyv::access`.
#[derive(Debug)]
pub struct HpmxFrame {
    /// Verified 16-byte frame header.
    pub header: HpmxHeader,
    /// 16-byte aligned `rkyv` payload bytes whose CRC32C has already been verified.
    pub payload: AlignedVec<16>,
}

/// Reusable buffered `HPMX` frame reader with single-syscall fast path and `O(N)` sliding cursor.
///
/// Receives the 16-byte header and payload in one `read()` syscall on the fast path while
/// guaranteeing 16-byte alignment of the payload slice for zero-copy `rkyv::access`.
/// Advances a sliding cursor across pipelined frames buffered in [`AlignedVec<16>`] so multi-frame
/// bursts avoid quadratic per-frame `copy_within` shifts: frames starting on a 16-byte boundary
/// are exposed zero-copy in place, while unaligned pipelined frames use an amortized
/// `O(frame_len)` aligned scratch slice or tail compaction.
#[derive(Debug)]
pub struct HpmxFrameReader {
    buf: AlignedVec<16>,
    frame_start: usize,
    filled: usize,
    consumed: usize,
    aligned_scratch: AlignedVec<16>,
    payload_in_scratch: bool,
}

impl HpmxFrameReader {
    /// Creates an empty [`HpmxFrameReader`] with zero heap allocation (useful as a swap placeholder).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            buf: AlignedVec::new(),
            frame_start: 0,
            filled: 0,
            consumed: 0,
            aligned_scratch: AlignedVec::new(),
            payload_in_scratch: false,
        }
    }

    /// Creates an [`HpmxFrameReader`] with an initial pre-sized read window of at least
    /// `initial_bytes.max(HPMX_HEADER_LEN)` bytes so typical frames arrive in one `read()` syscall.
    #[must_use]
    pub fn with_read_window(initial_bytes: usize) -> Self {
        let cap = initial_bytes.max(HPMX_HEADER_LEN);
        let mut buf = AlignedVec::<16>::with_capacity(cap);
        buf.resize(cap, 0u8);
        Self {
            buf,
            frame_start: 0,
            filled: 0,
            consumed: 0,
            aligned_scratch: AlignedVec::new(),
            payload_in_scratch: false,
        }
    }

    #[inline]
    const fn reset_cursors(&mut self) {
        self.frame_start = 0;
        self.filled = 0;
        self.consumed = 0;
        self.payload_in_scratch = false;
    }

    #[inline]
    fn compact_unread(&mut self) {
        if self.frame_start == 0 {
            return;
        }
        if self.frame_start >= self.filled {
            self.frame_start = 0;
            self.filled = 0;
            self.consumed = 0;
            return;
        }
        let remaining = self.filled.saturating_sub(self.frame_start);
        self.buf
            .as_mut_slice()
            .copy_within(self.frame_start..self.filled, 0);
        self.frame_start = 0;
        self.filled = remaining;
        self.consumed = 0;
    }

    #[inline]
    fn decode_header_at_cursor(&self) -> Result<(HpmxHeader, usize, usize), SidecarError> {
        let header_end = self
            .frame_start
            .checked_add(HPMX_HEADER_LEN)
            .ok_or_else(|| SidecarError::Framing("header_end overflows usize".to_owned()))?;
        let header_slice = self
            .buf
            .as_slice()
            .get(self.frame_start..header_end)
            .ok_or_else(|| SidecarError::Framing("header slice invalid".to_owned()))?;
        let header_buf: [u8; HPMX_HEADER_LEN] = header_slice
            .try_into()
            .map_err(|_| SidecarError::Framing("header array conversion failed".to_owned()))?;
        let header = HpmxHeader::decode(&header_buf)?;
        let payload_len = usize::try_from(header.payload_len)
            .map_err(|_| SidecarError::Framing("payload_len overflows usize".to_owned()))?;
        let frame_len = HPMX_HEADER_LEN
            .checked_add(payload_len)
            .ok_or_else(|| SidecarError::Framing("frame_end overflows usize".to_owned()))?;
        Ok((header, payload_len, frame_len))
    }

    #[inline]
    fn commit_unverified_payload(
        &mut self,
        payload_len: usize,
        frame_len: usize,
    ) -> Result<(), SidecarError> {
        let payload_start = self
            .frame_start
            .checked_add(HPMX_HEADER_LEN)
            .ok_or_else(|| SidecarError::Framing("payload_start overflows usize".to_owned()))?;
        let frame_end = self
            .frame_start
            .checked_add(frame_len)
            .ok_or_else(|| SidecarError::Framing("frame_end overflows usize".to_owned()))?;

        if self.frame_start.trailing_zeros() >= 4 {
            self.consumed = frame_end;
        } else if self.filled.saturating_sub(frame_end) <= payload_len {
            self.compact_unread();
            self.consumed = frame_len;
        } else {
            let payload_slice = self
                .buf
                .as_slice()
                .get(payload_start..frame_end)
                .ok_or_else(|| SidecarError::Framing("payload slice invalid".to_owned()))?;
            self.aligned_scratch.clear();
            self.aligned_scratch.extend_from_slice(payload_slice);
            self.payload_in_scratch = true;
            self.consumed = frame_end;
        }
        Ok(())
    }

    /// Returns the 16-byte-aligned payload slice of the most recently validated frame.
    #[must_use]
    pub fn current_payload(&self) -> &[u8] {
        if self.payload_in_scratch {
            return self.aligned_scratch.as_slice();
        }
        let start = self.frame_start.saturating_add(HPMX_HEADER_LEN);
        self.buf
            .as_slice()
            .get(start..self.consumed)
            .unwrap_or_default()
    }

    /// Reads one complete `HPMX` frame (validated header + exact payload bytes) from `reader`
    /// without yet computing payload CRC32C. Callers MUST invoke [`Self::verify_current_crc`]
    /// before inspecting [`Self::current_payload`].
    ///
    /// Splitting I/O from CRC verification allows async UDS servers to offload large-frame
    /// CRC32C verification alongside inference on blocking workers, keeping async I/O workers
    /// completely free for `/health` probes.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::PeerClosed`] on clean EOF before any header byte arrives,
    /// [`SidecarError::Framing`] on truncated frames or invalid header fields, or
    /// [`SidecarError::Io`] on transport errors.
    pub async fn read_next_unverified<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<HpmxHeader, SidecarError> {
        self.payload_in_scratch = false;
        if self.consumed >= self.filled {
            self.frame_start = 0;
            self.filled = 0;
            self.consumed = 0;
        } else {
            self.frame_start = self.consumed;
        }

        if self.buf.len() < HPMX_HEADER_LEN {
            self.buf.resize(4_096, 0u8);
        }

        if self.filled.saturating_sub(self.frame_start) < HPMX_HEADER_LEN {
            self.compact_unread();
            while self.filled < HPMX_HEADER_LEN {
                let Some(dst) = self.buf.as_mut_slice().get_mut(self.filled..) else {
                    return Err(SidecarError::Framing("read window exhausted".to_owned()));
                };
                let n = reader.read(dst).await?;
                if n == 0 {
                    if self.filled == 0 {
                        return Err(SidecarError::PeerClosed);
                    }
                    return Err(SidecarError::Framing(
                        "truncated HPMX header: unexpected EOF".to_owned(),
                    ));
                }
                self.filled = self.filled.saturating_add(n);
            }
        }

        let (header, payload_len, frame_len) = self.decode_header_at_cursor()?;

        if self.filled.saturating_sub(self.frame_start) < frame_len {
            self.compact_unread();
            if self.buf.len() < frame_len {
                self.buf.resize(frame_len, 0u8);
            }
            while self.filled < frame_len {
                let Some(dst) = self.buf.as_mut_slice().get_mut(self.filled..) else {
                    return Err(SidecarError::Framing(
                        "payload read window exhausted".to_owned(),
                    ));
                };
                let n = reader.read(dst).await?;
                if n == 0 {
                    return Err(SidecarError::Framing(
                        "truncated HPMX payload: unexpected EOF".to_owned(),
                    ));
                }
                self.filled = self.filled.saturating_add(n);
            }
        }

        self.commit_unverified_payload(payload_len, frame_len)?;
        Ok(header)
    }

    /// Verifies the Castagnoli CRC32C checksum of [`Self::current_payload`] against `header`.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Framing`] (`E9007`) on checksum mismatch.
    pub fn verify_current_crc(&mut self, header: HpmxHeader) -> Result<(), SidecarError> {
        let actual_crc = crc32c(self.current_payload());
        if actual_crc != header.crc32c {
            self.reset_cursors();
            return Err(SidecarError::Framing(format!(
                "CRC32C mismatch: header=0x{:08x}, computed=0x{:08x}",
                header.crc32c, actual_crc
            )));
        }
        Ok(())
    }

    /// Reads and validates the next complete `HPMX` frame (including Castagnoli CRC32C) from
    /// `reader`.
    ///
    /// Returns [`SidecarError::PeerClosed`] on a clean EOF before any header byte arrives.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Framing`] on truncated frames, invalid header fields, or CRC32C
    /// mismatch, or [`SidecarError::Io`] on transport errors.
    pub async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<HpmxHeader, SidecarError> {
        let header = self.read_next_unverified(reader).await?;
        self.verify_current_crc(header)?;
        Ok(header)
    }
}

/// Reads and validates one complete `HPMX` frame (header + CRC32C) from `reader` into a
/// caller-provided reusable 16-byte-aligned `scratch` buffer.
///
/// Reads the full 16-byte header in a single `read()` syscall on the fast path and reuses
/// `scratch`'s heap allocation across frames. Returns [`SidecarError::PeerClosed`] on a clean
/// EOF before any header byte arrives.
///
/// # Errors
///
/// Returns [`SidecarError::Framing`] on truncated frames, invalid header fields, or CRC32C
/// mismatch, or [`SidecarError::Io`] on underlying transport errors.
pub async fn read_hpmx_frame_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    scratch: &mut AlignedVec<16>,
) -> Result<HpmxHeader, SidecarError> {
    let mut header_buf = [0u8; HPMX_HEADER_LEN];
    let mut header_read: usize = 0;
    while header_read < HPMX_HEADER_LEN {
        let Some(dst) = header_buf.get_mut(header_read..) else {
            return Err(SidecarError::Framing("header slice invalid".to_owned()));
        };
        let n = reader.read(dst).await?;
        if n == 0 {
            if header_read == 0 {
                return Err(SidecarError::PeerClosed);
            }
            return Err(SidecarError::Framing(
                "truncated HPMX header: unexpected EOF".to_owned(),
            ));
        }
        header_read = header_read.saturating_add(n);
    }

    let header = HpmxHeader::decode(&header_buf)?;
    let len = usize::try_from(header.payload_len)
        .map_err(|_| SidecarError::Framing("payload_len overflows usize".to_owned()))?;

    scratch.clear();
    scratch.resize(len, 0u8);
    reader
        .read_exact(scratch.as_mut_slice())
        .await
        .map_err(|err| SidecarError::Framing(format!("truncated HPMX payload: {err}")))?;

    let actual_crc = crc32c(scratch.as_slice());
    if actual_crc != header.crc32c {
        return Err(SidecarError::Framing(format!(
            "CRC32C mismatch: header=0x{:08x}, computed=0x{:08x}",
            header.crc32c, actual_crc
        )));
    }

    Ok(header)
}

/// Reads and validates one complete `HPMX` frame (header + CRC32C) from `reader`.
///
/// Returns [`SidecarError::PeerClosed`] on a clean EOF before any header byte arrives.
///
/// # Errors
///
/// Returns [`SidecarError::Framing`] on truncated frames, invalid header fields, or CRC32C
/// mismatch, or [`SidecarError::Io`] on underlying transport errors.
pub async fn read_hpmx_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<HpmxFrame, SidecarError> {
    let mut payload = AlignedVec::<16>::new();
    let header = read_hpmx_frame_into(reader, &mut payload).await?;
    Ok(HpmxFrame { header, payload })
}

/// Coalesces an `HPMX` header and `payload` into a reusable `write_buf` and emits the entire
/// frame in a single `write_all` syscall, then flushes `writer`.
///
/// # Errors
///
/// Returns [`SidecarError::Framing`] if `payload` is empty or exceeds [`MAX_ONNX_FRAME_BYTES`],
/// or [`SidecarError::Io`] on write failures.
pub async fn write_hpmx_frame_with_buf<W: AsyncWrite + Unpin>(
    writer: &mut W,
    write_buf: &mut Vec<u8>,
    lane_id: u8,
    flags: u8,
    payload: &[u8],
) -> Result<(), SidecarError> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| SidecarError::Framing("payload exceeds u32::MAX".to_owned()))?;
    if payload_len == 0 || payload_len > MAX_ONNX_FRAME_BYTES {
        return Err(SidecarError::Framing(format!(
            "invalid outbound payload_len {payload_len}"
        )));
    }

    let header = HpmxHeader {
        wire_ver: HPMX_WIRE_VERSION,
        lane_id,
        flags,
        payload_len,
        crc32c: crc32c(payload),
    };
    let header_bytes = header.encode();
    let total_len = HPMX_HEADER_LEN.saturating_add(payload.len());
    write_buf.clear();
    if write_buf.capacity() < total_len {
        write_buf.reserve(total_len.saturating_sub(write_buf.len()));
    }
    write_buf.extend_from_slice(&header_bytes);
    write_buf.extend_from_slice(payload);
    writer.write_all(write_buf.as_slice()).await?;
    writer.flush().await?;
    Ok(())
}

/// Encodes an `HPMX` payload directly into `write_buf` after the 16-byte header slot, stamps
/// the CRC32C header in place, and writes the entire frame in a single `write_all` syscall
/// (zero intermediate payload allocation and zero redundant payload `memcpy`).
pub(crate) async fn write_hpmx_frame_encoded_with_buf<W, F>(
    writer: &mut W,
    write_buf: &mut Vec<u8>,
    lane_id: u8,
    flags: u8,
    expected_payload_len: usize,
    encode_payload: F,
) -> Result<(), SidecarError>
where
    W: AsyncWrite + Unpin,
    F: FnOnce(&mut Vec<u8>) -> Result<(), SidecarError>,
{
    let expected_u32 = u32::try_from(expected_payload_len)
        .map_err(|_| SidecarError::Framing("payload exceeds u32::MAX".to_owned()))?;
    if expected_u32 == 0 || expected_u32 > MAX_ONNX_FRAME_BYTES {
        return Err(SidecarError::Framing(format!(
            "invalid outbound payload_len {expected_u32}"
        )));
    }

    let total_len = HPMX_HEADER_LEN.saturating_add(expected_payload_len);
    write_buf.clear();
    if write_buf.capacity() < total_len {
        write_buf.reserve(total_len);
    }
    write_buf.extend_from_slice(&[0u8; HPMX_HEADER_LEN]);
    encode_payload(write_buf)?;

    let actual_payload_len = write_buf.len().saturating_sub(HPMX_HEADER_LEN);
    let payload_len = u32::try_from(actual_payload_len)
        .map_err(|_| SidecarError::Framing("payload exceeds u32::MAX".to_owned()))?;
    if payload_len == 0 || payload_len > MAX_ONNX_FRAME_BYTES {
        return Err(SidecarError::Framing(format!(
            "invalid outbound payload_len {payload_len}"
        )));
    }

    let payload_crc = write_buf
        .get(HPMX_HEADER_LEN..)
        .map(crc32c)
        .ok_or_else(|| SidecarError::Framing("encoded frame shorter than header".to_owned()))?;
    let header_bytes = HpmxHeader {
        wire_ver: HPMX_WIRE_VERSION,
        lane_id,
        flags,
        payload_len,
        crc32c: payload_crc,
    }
    .encode();
    if let Some(hdr_dst) = write_buf.get_mut(..HPMX_HEADER_LEN) {
        hdr_dst.copy_from_slice(&header_bytes);
    }
    writer.write_all(write_buf.as_slice()).await?;
    writer.flush().await?;
    Ok(())
}

/// Encodes and writes one complete `HPMX` frame (`header || payload`) in a single coalesced
/// `write_all` syscall and flushes `writer`.
///
/// # Errors
///
/// Returns [`SidecarError::Framing`] if `payload` is empty or exceeds [`MAX_ONNX_FRAME_BYTES`],
/// or [`SidecarError::Io`] on write failures.
pub async fn write_hpmx_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    lane_id: u8,
    flags: u8,
    payload: &[u8],
) -> Result<(), SidecarError> {
    const INLINE_STACK_LIMIT: usize = 256;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| SidecarError::Framing("payload exceeds u32::MAX".to_owned()))?;
    if payload_len == 0 || payload_len > MAX_ONNX_FRAME_BYTES {
        return Err(SidecarError::Framing(format!(
            "invalid outbound payload_len {payload_len}"
        )));
    }

    let header_bytes = HpmxHeader {
        wire_ver: HPMX_WIRE_VERSION,
        lane_id,
        flags,
        payload_len,
        crc32c: crc32c(payload),
    }
    .encode();

    let total_len = HPMX_HEADER_LEN.saturating_add(payload.len());
    if total_len <= INLINE_STACK_LIMIT {
        let mut stack_buf = [0u8; INLINE_STACK_LIMIT];
        if let Some(hdr_dst) = stack_buf.get_mut(..HPMX_HEADER_LEN) {
            hdr_dst.copy_from_slice(&header_bytes);
        }
        if let Some(pay_dst) = stack_buf.get_mut(HPMX_HEADER_LEN..total_len) {
            pay_dst.copy_from_slice(payload);
        }
        if let Some(frame_slice) = stack_buf.get(..total_len) {
            writer.write_all(frame_slice).await?;
            writer.flush().await?;
            return Ok(());
        }
    }

    let mut coalesced = Vec::with_capacity(total_len);
    coalesced.extend_from_slice(&header_bytes);
    coalesced.extend_from_slice(payload);
    writer.write_all(coalesced.as_slice()).await?;
    writer.flush().await?;
    Ok(())
}

/// Fixed-layout `rkyv 0.8.18` Tier A pre-execution triage request (`6,272` bytes archived).
///
/// Sent on [`ONNX_LANE_TIER_A`] (`lane_id = 0`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierAInferenceRequest {
    /// Dual-window `tx.input` bytes (`768` head + `TRUNC_SEP` + `255` tail; padded with `256`).
    pub calldata_tokens: [u16; TIER_A_CALLDATA_LEN],
    /// Dual-window target runtime/impl/initcode bytes (`1536` head + `TRUNC_SEP` + `511` tail).
    pub target_code_tokens: [u16; TIER_A_CODE_LEN],
    /// 32 deterministic integer/opcode descriptors (`SPEC-14 §4.2`).
    pub tier_a_meta: [i32; TIER_A_META_LEN],
}

impl TierAInferenceRequest {
    /// Allocates a boxed blank request initialized with `PAD` (`256`) tokens and zero metadata.
    pub fn boxed_empty() -> Box<Self> {
        Box::new(Self {
            calldata_tokens: [BYTE_VOCAB_PAD; TIER_A_CALLDATA_LEN],
            target_code_tokens: [BYTE_VOCAB_PAD; TIER_A_CODE_LEN],
            tier_a_meta: [0i32; TIER_A_META_LEN],
        })
    }

    /// Serializes this request with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Bytecheck`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, SidecarError> {
        let mut out = AlignedVec::<16>::with_capacity(TIER_A_ARCHIVED_LEN);
        emit_tier_a_rkyv(self, |chunk| out.extend_from_slice(chunk));
        Ok(out)
    }

    /// Appends this request's exact `rkyv 0.8.18` archived bytes directly into `dst`.
    #[inline]
    pub(crate) fn extend_rkyv_into(&self, dst: &mut Vec<u8>) {
        emit_tier_a_rkyv(self, |chunk| dst.extend_from_slice(chunk));
    }
}

/// Fixed-layout `rkyv 0.8.18` Tier B post-REVM deep call-frame request (`18,688` bytes archived).
///
/// Sent on [`ONNX_LANE_TIER_B`] (`lane_id = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierBInferenceRequest {
    /// Top `32` prioritized internal `CallFrame` input byte windows (`192` head + `TRUNC_SEP` + `63` tail).
    pub frame_calldata_tokens: [[u16; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
    /// Top `32` prioritized `CallFrame` 16-integer descriptors (`SPEC-14 §4.2`).
    pub frame_meta: [[i32; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
    /// 64 aggregated REVM execution & economic state-diff integers (`SPEC-14 §4.2`).
    pub state_diff_features: [i32; TIER_B_STATE_DIFF_LEN],
}

impl TierBInferenceRequest {
    /// Allocates a boxed blank request initialized with `PAD` (`256`) tokens and zero metadata.
    pub fn boxed_empty() -> Box<Self> {
        Box::new(Self {
            frame_calldata_tokens: [[BYTE_VOCAB_PAD; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
            frame_meta: [[0i32; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
            state_diff_features: [0i32; TIER_B_STATE_DIFF_LEN],
        })
    }

    /// Serializes this request with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Bytecheck`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, SidecarError> {
        let mut out = AlignedVec::<16>::with_capacity(TIER_B_ARCHIVED_LEN);
        emit_tier_b_rkyv(self, |chunk| out.extend_from_slice(chunk));
        Ok(out)
    }

    /// Appends this request's exact `rkyv 0.8.18` archived bytes directly into `dst`.
    #[inline]
    pub(crate) fn extend_rkyv_into(&self, dst: &mut Vec<u8>) {
        emit_tier_b_rkyv(self, |chunk| dst.extend_from_slice(chunk));
    }
}

/// Fixed-point integer verdict returned by `hpm-onnx-sidecar` (`60` bytes archived, zero floats).
///
/// Byte-for-byte compatible with `hpm-exex-core`'s `OnnxVerdict` where `model_sha256` is
/// `B256Bytes([u8; 32])` (`#[repr(C)]` identical layout in `rkyv 0.8.18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct OnnxVerdict {
    /// Calibrated probabilities in basis points (`sum == 10_000`):
    /// `[benign, flashloan_drain, oracle_manipulation, reentrancy_exploit,
    ///   proxy_upgrade_rug, governance_hijack, approval_drain, toxic_sandwich]`.
    pub class_probs_bps: [u16; NUM_CLASSES],
    /// Normalized predictive entropy in basis points (`0..=10_000`).
    pub uncertainty_bps: u16,
    /// Top-4 internal `CallFrame` indices (`[0, 0, 0, 0]` for Tier A).
    pub top_frame_indices: [u8; 4],
    /// SHA-256 digest of the executed pinned `.onnx` artifact.
    pub model_sha256: [u8; 32],
    /// Wall-clock inference latency in microseconds (`u32::MAX` saturated).
    pub inference_us: u32,
}

impl OnnxVerdict {
    /// Validates `SPEC-14 §4.2` verdict invariants (`sum(class_probs_bps) == 10_000`
    /// and `uncertainty_bps <= 10_000`).
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::InvalidVerdict`] (`E9122`) if any invariant fails.
    pub fn validate(&self) -> Result<(), SidecarError> {
        let sum: u32 = self.class_probs_bps.iter().map(|&p| u32::from(p)).sum();
        if sum != u32::from(BPS_TOTAL) {
            return Err(SidecarError::InvalidVerdict(format!(
                "class_probs_bps sum {sum} != {BPS_TOTAL}"
            )));
        }
        if self.uncertainty_bps > BPS_TOTAL {
            return Err(SidecarError::InvalidVerdict(format!(
                "uncertainty_bps {} > {BPS_TOTAL}",
                self.uncertainty_bps
            )));
        }
        Ok(())
    }

    /// Serializes this verdict with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Bytecheck`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, SidecarError> {
        let mut serializer = Serializer::new(
            AlignedVec::<16>::with_capacity(ONNX_VERDICT_ARCHIVED_LEN),
            (),
            (),
        );
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize OnnxVerdict: {err}")))?;
        Ok(serializer.into_writer())
    }
}

/// Sidecar health/liveness probe payload sent on [`ONNX_LANE_HEALTH`] (`lane_id = 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SidecarHealthRequest {
    /// Caller-chosen nonce echoed verbatim in [`SidecarHealthResponse`].
    pub nonce: u64,
}

/// Sidecar health/liveness response returned on [`ONNX_LANE_HEALTH`] (`lane_id = 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SidecarHealthResponse {
    /// Echoed caller nonce.
    pub nonce: u64,
    /// Pinned SHA-256 digest of the loaded Tier A `.onnx` model.
    pub tier_a_model_sha256: [u8; 32],
    /// Pinned SHA-256 digest of the loaded Tier B `.onnx` model.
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
    /// Serializes this error response with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Bytecheck`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, SidecarError> {
        let cap = size_of::<ArchivedSidecarErrorResponse>()
            .saturating_add(self.message.len())
            .saturating_add(16);
        let mut serializer = Serializer::new(AlignedVec::<16>::with_capacity(cap), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize SidecarError: {err}")))?;
        Ok(serializer.into_writer())
    }
}

/// Maximum valid discrete byte-vocabulary token (`BYTE_VOCAB_SIZE - 1 = 257`).
///
/// For every `tok: u16`, `tok.saturating_sub(MAX_VALID_VOCAB_TOKEN) != 0` iff
/// `tok >= BYTE_VOCAB_SIZE`. Folding via bitwise OR removes early-exit branches from the
/// hot validation loop so LLVM auto-vectorizes across archived little-endian `u16` slices.
const MAX_VALID_VOCAB_TOKEN: u16 = BYTE_VOCAB_SIZE.saturating_sub(1);

#[inline]
fn vocab_oob_acc_archived(tokens: &[rkyv::rend::u16_le]) -> u16 {
    tokens.iter().fold(0u16, |acc, tok| {
        acc | tok.to_native().saturating_sub(MAX_VALID_VOCAB_TOKEN)
    })
}

#[cold]
#[inline(never)]
fn archived_tier_a_vocab_oob_error(archived: &ArchivedTierAInferenceRequest) -> SidecarError {
    for &tok in &archived.calldata_tokens {
        let v = tok.to_native();
        if v >= BYTE_VOCAB_SIZE {
            return SidecarError::Protocol(format!(
                "TierA calldata token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
            ));
        }
    }
    for &tok in &archived.target_code_tokens {
        let v = tok.to_native();
        if v >= BYTE_VOCAB_SIZE {
            return SidecarError::Protocol(format!(
                "TierA target_code token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
            ));
        }
    }
    SidecarError::Protocol(format!(
        "TierA token out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[cold]
#[inline(never)]
fn archived_tier_b_vocab_oob_error(archived: &ArchivedTierBInferenceRequest) -> SidecarError {
    for frame in &archived.frame_calldata_tokens {
        for &tok in frame {
            let v = tok.to_native();
            if v >= BYTE_VOCAB_SIZE {
                return SidecarError::Protocol(format!(
                    "TierB frame calldata token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
                ));
            }
        }
    }
    SidecarError::Protocol(format!(
        "TierB frame calldata token out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
    ))
}

#[cold]
#[inline(never)]
fn archived_tier_a_batch_vocab_oob_error(
    archived: &ArchivedTierABatchInferenceRequest,
) -> SidecarError {
    for (item_idx, item) in archived.requests.iter().enumerate() {
        for &tok in &item.calldata_tokens {
            let v = tok.to_native();
            if v >= BYTE_VOCAB_SIZE {
                return SidecarError::Protocol(format!(
                    "TierABatch[{item_idx}] calldata token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
                ));
            }
        }
        for &tok in &item.target_code_tokens {
            let v = tok.to_native();
            if v >= BYTE_VOCAB_SIZE {
                return SidecarError::Protocol(format!(
                    "TierABatch[{item_idx}] target_code token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
                ));
            }
        }
    }
    SidecarError::Protocol(format!(
        "TierABatch token out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
    ))
}

/// Validates and accesses an archived [`TierAInferenceRequest`] zero-copy (`bytecheck`) from a
/// 16-byte-aligned payload slice.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] if `payload` fails `rkyv` validation, or
/// [`SidecarError::Protocol`] if any byte token exceeds [`BYTE_VOCAB_SIZE`] - 1.
pub fn access_tier_a_request_slice(
    payload: &[u8],
) -> Result<&ArchivedTierAInferenceRequest, SidecarError> {
    let archived = rkyv::access::<ArchivedTierAInferenceRequest, RkyvError>(payload)
        .map_err(|err| SidecarError::Bytecheck(format!("TierA bytecheck failed: {err}")))?;

    if (vocab_oob_acc_archived(&archived.calldata_tokens)
        | vocab_oob_acc_archived(&archived.target_code_tokens))
        != 0
    {
        return Err(archived_tier_a_vocab_oob_error(archived));
    }
    Ok(archived)
}

/// Validates and accesses an archived [`TierAInferenceRequest`] zero-copy (`bytecheck`).
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] if `payload` fails `rkyv` validation, or
/// [`SidecarError::Protocol`] if any byte token exceeds [`BYTE_VOCAB_SIZE`] - 1.
pub fn access_tier_a_request(
    payload: &AlignedVec<16>,
) -> Result<&ArchivedTierAInferenceRequest, SidecarError> {
    access_tier_a_request_slice(payload.as_slice())
}

/// Validates and accesses an archived [`TierBInferenceRequest`] zero-copy (`bytecheck`) from a
/// 16-byte-aligned payload slice.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] if `payload` fails `rkyv` validation, or
/// [`SidecarError::Protocol`] if any byte token exceeds [`BYTE_VOCAB_SIZE`] - 1.
pub fn access_tier_b_request_slice(
    payload: &[u8],
) -> Result<&ArchivedTierBInferenceRequest, SidecarError> {
    let archived = rkyv::access::<ArchivedTierBInferenceRequest, RkyvError>(payload)
        .map_err(|err| SidecarError::Bytecheck(format!("TierB bytecheck failed: {err}")))?;

    if vocab_oob_acc_archived(archived.frame_calldata_tokens.as_flattened()) != 0 {
        return Err(archived_tier_b_vocab_oob_error(archived));
    }
    Ok(archived)
}

/// Validates and accesses an archived [`TierBInferenceRequest`] zero-copy (`bytecheck`).
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] if `payload` fails `rkyv` validation, or
/// [`SidecarError::Protocol`] if any byte token exceeds [`BYTE_VOCAB_SIZE`] - 1.
pub fn access_tier_b_request(
    payload: &AlignedVec<16>,
) -> Result<&ArchivedTierBInferenceRequest, SidecarError> {
    access_tier_b_request_slice(payload.as_slice())
}

/// Additive batched Tier A pre-execution triage request (`1..=32` requests in one UDS frame).
///
/// Sent on [`ONNX_LANE_TIER_A_BATCH`] (`lane_id = 3`). Byte-for-byte identical to
/// `hpm-exex-core::onnx_wire::TierABatchInferenceRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct TierABatchInferenceRequest {
    /// Ordered batch of `1..=MAX_TIER_A_BATCH_SIZE` Tier-A requests.
    pub requests: Vec<TierAInferenceRequest>,
}

impl TierABatchInferenceRequest {
    /// Serializes this batched request with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Bytecheck`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, SidecarError> {
        let Some((_payload_bytes, total_bytes, _rel_pos, _len_u32)) =
            archived_vec_bounds(self.requests.len(), TIER_A_ARCHIVED_LEN)
        else {
            return rkyv::to_bytes::<RkyvError>(self)
                .map_err(|err| SidecarError::Bytecheck(format!("serialize TierABatch: {err}")));
        };
        let mut scratch: [MaybeUninit<u8>; 0] = [];
        let mut serializer = Serializer::new(
            AlignedVec::<16>::with_capacity(total_bytes),
            SubAllocator::new(&mut scratch),
            (),
        );
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize TierABatch: {err}")))?;
        Ok(serializer.into_writer())
    }

    /// Returns the exact archived byte length of this batch when representable as a 32-bit
    /// `ArchivedVec`.
    #[inline]
    pub(crate) fn rkyv_encoded_len(&self) -> Option<usize> {
        archived_vec_bounds(self.requests.len(), TIER_A_ARCHIVED_LEN).map(|(_, total, _, _)| total)
    }

    /// Appends this batched request's exact `rkyv 0.8.18` archived bytes directly into `dst`.
    pub(crate) fn extend_rkyv_into(&self, dst: &mut Vec<u8>) -> Result<(), SidecarError> {
        let Some((payload_bytes, total_bytes, rel_pos, len_u32)) =
            archived_vec_bounds(self.requests.len(), TIER_A_ARCHIVED_LEN)
        else {
            let fallback = self.to_rkyv_bytes()?;
            dst.extend_from_slice(fallback.as_slice());
            return Ok(());
        };
        let start = dst.len();
        let new_len = start.saturating_add(total_bytes);
        dst.resize(new_len, 0);
        if let Some(target) = dst.get_mut(start..new_len)
            && let Some((items_dst, hdr_dst)) = target.split_at_mut_checked(payload_bytes)
        {
            let (slots, _) = items_dst.as_chunks_mut::<TIER_A_ARCHIVED_LEN>();
            for (slot, req) in slots.iter_mut().zip(self.requests.iter()) {
                write_tier_a_into_slice(slot, req);
            }
            if let Some((rel_dst, len_dst)) = hdr_dst.split_at_mut_checked(4) {
                rel_dst.copy_from_slice(&rel_pos.to_le_bytes());
                len_dst.copy_from_slice(&len_u32.to_le_bytes());
            }
        }
        Ok(())
    }
}

/// Additive batched Tier A response returned on [`ONNX_LANE_TIER_A_BATCH`] (`lane_id = 3`).
///
/// Byte-for-byte identical to `hpm-exex-core::onnx_wire::TierABatchVerdictResponse`.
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
    /// Returns [`SidecarError::Bytecheck`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, SidecarError> {
        let Some((_payload_bytes, total_bytes, _rel_pos, _len_u32)) =
            archived_vec_bounds(self.verdicts.len(), ONNX_VERDICT_ARCHIVED_LEN)
        else {
            return rkyv::to_bytes::<RkyvError>(self).map_err(|err| {
                SidecarError::Bytecheck(format!("serialize TierABatchVerdict: {err}"))
            });
        };
        let mut scratch: [MaybeUninit<u8>; 0] = [];
        let mut serializer = Serializer::new(
            AlignedVec::<16>::with_capacity(total_bytes),
            SubAllocator::new(&mut scratch),
            (),
        );
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            SidecarError::Bytecheck(format!("serialize TierABatchVerdict: {err}"))
        })?;
        Ok(serializer.into_writer())
    }

    /// Encodes this batched verdict response directly into a reusable `dst` buffer (zero
    /// per-call heap allocations once warmed).
    pub(crate) fn encode_rkyv_into_vec(&self, dst: &mut Vec<u8>) -> Result<(), SidecarError> {
        dst.clear();
        let Some((_payload_bytes, total_bytes, _rel_pos, _len_u32)) =
            archived_vec_bounds(self.verdicts.len(), ONNX_VERDICT_ARCHIVED_LEN)
        else {
            let fallback = self.to_rkyv_bytes()?;
            dst.extend_from_slice(fallback.as_slice());
            return Ok(());
        };
        if dst.capacity() < total_bytes {
            dst.reserve(total_bytes);
        }
        let mut scratch: [MaybeUninit<u8>; 0] = [];
        let mut serializer = Serializer::new(dst, SubAllocator::new(&mut scratch), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            SidecarError::Bytecheck(format!("serialize TierABatchVerdict: {err}"))
        })?;
        Ok(())
    }
}

/// Validates and accesses an archived [`TierABatchInferenceRequest`] zero-copy (`bytecheck`)
/// from a 16-byte-aligned payload slice.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] if `payload` fails `rkyv` validation, or
/// [`SidecarError::Protocol`] if the batch is empty, exceeds [`MAX_TIER_A_BATCH_SIZE`], or
/// contains any token `>= BYTE_VOCAB_SIZE`.
pub fn access_tier_a_batch_request_slice(
    payload: &[u8],
) -> Result<&ArchivedTierABatchInferenceRequest, SidecarError> {
    let archived = rkyv::access::<ArchivedTierABatchInferenceRequest, RkyvError>(payload)
        .map_err(|err| SidecarError::Bytecheck(format!("TierABatch bytecheck failed: {err}")))?;

    let batch_len = archived.requests.len();
    if batch_len == 0 || batch_len > MAX_TIER_A_BATCH_SIZE {
        return Err(SidecarError::Protocol(format!(
            "TierABatch length {batch_len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
        )));
    }
    let oob = archived.requests.iter().fold(0u16, |acc, item| {
        acc | vocab_oob_acc_archived(&item.calldata_tokens)
            | vocab_oob_acc_archived(&item.target_code_tokens)
    });
    if oob != 0 {
        return Err(archived_tier_a_batch_vocab_oob_error(archived));
    }
    Ok(archived)
}

/// Validates and accesses an archived [`TierABatchInferenceRequest`] zero-copy (`bytecheck`).
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] if `payload` fails `rkyv` validation, or
/// [`SidecarError::Protocol`] if the batch is empty, exceeds [`MAX_TIER_A_BATCH_SIZE`], or
/// contains any token `>= BYTE_VOCAB_SIZE`.
pub fn access_tier_a_batch_request(
    payload: &AlignedVec<16>,
) -> Result<&ArchivedTierABatchInferenceRequest, SidecarError> {
    access_tier_a_batch_request_slice(payload.as_slice())
}

/// Validates and deserializes a [`TierABatchVerdictResponse`] from a 16-byte-aligned payload slice.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] on malformed `rkyv` bytes, [`SidecarError::Protocol`] if
/// batch length is empty or exceeds [`MAX_TIER_A_BATCH_SIZE`], or
/// [`SidecarError::InvalidVerdict`] (`E9122`) if any verdict fails [`OnnxVerdict::validate`].
pub fn decode_tier_a_batch_verdicts_slice(
    payload: &[u8],
) -> Result<TierABatchVerdictResponse, SidecarError> {
    let archived =
        rkyv::access::<ArchivedTierABatchVerdictResponse, RkyvError>(payload).map_err(|err| {
            SidecarError::Bytecheck(format!("TierABatchVerdict bytecheck failed: {err}"))
        })?;
    let batch_len = archived.verdicts.len();
    if batch_len == 0 || batch_len > MAX_TIER_A_BATCH_SIZE {
        return Err(SidecarError::Protocol(format!(
            "TierABatchVerdict length {batch_len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
        )));
    }
    let batch: TierABatchVerdictResponse =
        rkyv::deserialize::<TierABatchVerdictResponse, RkyvError>(archived).map_err(|err| {
            SidecarError::Bytecheck(format!("TierABatchVerdict deserialize failed: {err}"))
        })?;
    for verdict in &batch.verdicts {
        verdict.validate()?;
    }
    Ok(batch)
}

/// Validates and deserializes a [`TierABatchVerdictResponse`] from an `HPMX` response payload.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] on malformed `rkyv` bytes, [`SidecarError::Protocol`] if
/// batch length is empty or exceeds [`MAX_TIER_A_BATCH_SIZE`], or
/// [`SidecarError::InvalidVerdict`] (`E9122`) if any verdict fails [`OnnxVerdict::validate`].
pub fn decode_tier_a_batch_verdicts(
    payload: &AlignedVec<16>,
) -> Result<TierABatchVerdictResponse, SidecarError> {
    decode_tier_a_batch_verdicts_slice(payload.as_slice())
}

/// Validates and deserializes an [`OnnxVerdict`] from a 16-byte-aligned payload slice.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] on malformed `rkyv` bytes or
/// [`SidecarError::InvalidVerdict`] (`E9122`) if `sum(class_probs_bps) != 10_000`.
pub fn decode_verdict_slice(payload: &[u8]) -> Result<OnnxVerdict, SidecarError> {
    let archived = rkyv::access::<ArchivedOnnxVerdict, RkyvError>(payload)
        .map_err(|err| SidecarError::Bytecheck(format!("OnnxVerdict bytecheck failed: {err}")))?;
    let verdict: OnnxVerdict = rkyv::deserialize::<OnnxVerdict, RkyvError>(archived)
        .map_err(|err| SidecarError::Bytecheck(format!("OnnxVerdict deserialize failed: {err}")))?;
    verdict.validate()?;
    Ok(verdict)
}

/// Validates and deserializes an [`OnnxVerdict`] from an `HPMX` response payload.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] on malformed `rkyv` bytes or
/// [`SidecarError::InvalidVerdict`] (`E9122`) if `sum(class_probs_bps) != 10_000`.
pub fn decode_verdict(payload: &AlignedVec<16>) -> Result<OnnxVerdict, SidecarError> {
    decode_verdict_slice(payload.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32c_reference_byte_at_a_time(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ CRC32C_CASTAGNOLI_POLY;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    #[test]
    fn crc32c_matches_canonical_iscsi_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);
    }

    #[test]
    fn crc32c_slice_by_8_exact_parity_across_unaligned_and_tier_sizes() {
        let mut buf = Vec::with_capacity(256);
        for len in 0usize..=129 {
            buf.clear();
            for i in 0usize..len {
                let byte = u8::try_from(
                    i.wrapping_mul(37)
                        .wrapping_add(len.wrapping_mul(13))
                        .wrapping_add(7)
                        & 0xFF,
                )
                .unwrap_or(0);
                buf.push(byte);
            }
            assert_eq!(
                crc32c(&buf),
                crc32c_reference_byte_at_a_time(&buf),
                "slice-by-8 CRC32C mismatch at length {len}"
            );
        }

        for size in [
            TIER_A_ARCHIVED_LEN,
            TIER_B_ARCHIVED_LEN,
            TIER_A_ARCHIVED_LEN.saturating_mul(MAX_TIER_A_BATCH_SIZE),
        ] {
            let payload: Vec<u8> = (0usize..size)
                .map(|i| u8::try_from(i.wrapping_mul(131).wrapping_add(17) & 0xFF).unwrap_or(0))
                .collect();
            assert_eq!(
                crc32c(&payload),
                crc32c_reference_byte_at_a_time(&payload),
                "slice-by-8 CRC32C mismatch at payload size {size}"
            );
        }
    }

    #[test]
    fn crc32c_three_way_slice16_exact_parity_across_stripe_boundaries() {
        let max_len = 262_145usize;
        let data: Vec<u8> = (0usize..max_len)
            .map(|i| u8::try_from(i.wrapping_mul(251).wrapping_add(i >> 7) & 0xFF).unwrap_or(0))
            .collect();
        // Exhaustive check across the 3-way threshold (384 B) and all 48-byte remainder classes.
        for len in 350usize..=520 {
            if let Some(slice) = data.get(..len) {
                assert_eq!(
                    crc32c(slice),
                    crc32c_reference_byte_at_a_time(slice),
                    "3-way slice-by-16 CRC32C mismatch at length {len}"
                );
            }
        }
        // Check unaligned offsets and frame-size boundaries up to MAX_ONNX_FRAME_BYTES + 1.
        for len in [
            1023usize, 1024, 1025, 4095, 4096, 4097, 6271, 6272, 6273, 18_687, 18_688, 18_689,
            65_535, 65_536, 65_537, 200_711, 200_712, 200_713, 262_143, 262_144, 262_145,
        ] {
            if let Some(slice) = data.get(..len) {
                assert_eq!(
                    crc32c(slice),
                    crc32c_reference_byte_at_a_time(slice),
                    "3-way slice-by-16 CRC32C mismatch at boundary {len}"
                );
            }
        }
    }

    #[tokio::test]
    async fn frame_reader_handles_single_read_pipelined_and_bad_crc() -> Result<(), SidecarError> {
        let mut wire = Vec::new();
        let mut write_buf = Vec::new();
        let p1 = b"first-frame-payload";
        let p2 = vec![0x5Au8; 1024];
        write_hpmx_frame_with_buf(
            &mut wire,
            &mut write_buf,
            ONNX_LANE_TIER_A,
            HPMX_FLAG_REQUEST,
            p1,
        )
        .await?;
        write_hpmx_frame_with_buf(
            &mut wire,
            &mut write_buf,
            ONNX_LANE_TIER_B,
            HPMX_FLAG_RESPONSE,
            &p2,
        )
        .await?;

        let mut cursor = wire.as_slice();
        let mut reader = HpmxFrameReader::with_read_window(4_096);

        let h1 = reader.read_next(&mut cursor).await?;
        assert_eq!(h1.lane_id, ONNX_LANE_TIER_A);
        assert_eq!(reader.current_payload(), p1);

        let h2 = reader.read_next(&mut cursor).await?;
        assert_eq!(h2.lane_id, ONNX_LANE_TIER_B);
        assert_eq!(reader.current_payload(), p2.as_slice());

        assert!(matches!(
            reader.read_next(&mut cursor).await,
            Err(SidecarError::PeerClosed)
        ));

        // Flip a payload bit and confirm CRC32C rejection (E9007).
        let mut corrupted = wire;
        if let Some(byte) = corrupted.get_mut(HPMX_HEADER_LEN) {
            *byte ^= 0x01;
        }
        let mut bad_cursor = corrupted.as_slice();
        assert!(matches!(
            reader.read_next(&mut bad_cursor).await,
            Err(SidecarError::Framing(_))
        ));
        Ok(())
    }

    #[test]
    fn archived_sizes_match_locked_wire_contract() -> Result<(), SidecarError> {
        let a = TierAInferenceRequest::boxed_empty();
        let a_bytes = a.to_rkyv_bytes()?;
        assert_eq!(a_bytes.len(), TIER_A_ARCHIVED_LEN);
        assert_eq!(a_bytes.len(), 6_272);

        let b = TierBInferenceRequest::boxed_empty();
        let b_bytes = b.to_rkyv_bytes()?;
        assert_eq!(b_bytes.len(), TIER_B_ARCHIVED_LEN);
        assert_eq!(b_bytes.len(), 18_688);

        let v = OnnxVerdict {
            class_probs_bps: [10_000, 0, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 0,
            top_frame_indices: [0, 0, 0, 0],
            model_sha256: [0xAB; 32],
            inference_us: 123,
        };
        let v_bytes = v.to_rkyv_bytes()?;
        assert_eq!(v_bytes.len(), ONNX_VERDICT_ARCHIVED_LEN);
        assert_eq!(v_bytes.len(), 60);
        Ok(())
    }

    #[test]
    fn dual_window_preserves_head_and_tail_around_trunc_sep() {
        let mut raw = vec![0xAAu8; 10];
        raw.extend_from_slice(&[0x00u8; 100]);
        raw.extend_from_slice(&[0xBBu8; 5]);
        let mut out = [0u16; 16];
        dual_window_encode_into(&raw, 10, &mut out);
        assert_eq!(&out[..10], &[0xAAu16; 10]);
        assert_eq!(out[10], BYTE_VOCAB_TRUNC_SEP);
        assert_eq!(&out[11..], &[0xBBu16; 5]);

        let short = [1u8, 2, 3];
        dual_window_encode_into(&short, 10, &mut out);
        assert_eq!(&out[..3], &[1, 2, 3]);
        assert!(out[3..].iter().all(|&t| t == BYTE_VOCAB_PAD));
    }

    #[test]
    fn header_rejects_bad_magic_version_and_bounds() {
        let valid = HpmxHeader {
            wire_ver: HPMX_WIRE_VERSION,
            lane_id: ONNX_LANE_TIER_A,
            flags: HPMX_FLAG_REQUEST,
            payload_len: 64,
            crc32c: 0xDEAD_BEEF,
        }
        .encode();
        assert!(HpmxHeader::decode(&valid).is_ok());

        let mut bad_magic = valid;
        bad_magic[0] = b'X';
        assert!(matches!(
            HpmxHeader::decode(&bad_magic),
            Err(SidecarError::Framing(_))
        ));

        let mut bad_ver = valid;
        bad_ver[4] = 99;
        assert!(matches!(
            HpmxHeader::decode(&bad_ver),
            Err(SidecarError::Framing(_))
        ));

        let mut zero_len = valid;
        zero_len[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            HpmxHeader::decode(&zero_len),
            Err(SidecarError::Framing(_))
        ));

        let mut oversized = valid;
        oversized[8..12].copy_from_slice(&(MAX_ONNX_FRAME_BYTES + 1).to_le_bytes());
        assert!(matches!(
            HpmxHeader::decode(&oversized),
            Err(SidecarError::Framing(_))
        ));
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
    }

    impl AsyncRead for ChunkedReader<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let Some(rem) = self.data.get(self.pos..) else {
                return std::task::Poll::Ready(Ok(()));
            };
            if rem.is_empty() {
                return std::task::Poll::Ready(Ok(()));
            }
            let n = rem.len().min(self.chunk_size).min(buf.remaining());
            if let Some(chunk) = rem.get(..n) {
                buf.put_slice(chunk);
                self.pos = self.pos.saturating_add(n);
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn frame_reader_sliding_cursor_preserves_alignment_across_mixed_and_trickle_chunks()
    -> Result<(), SidecarError> {
        let sizes = [
            1usize,
            7,
            8,
            15,
            16,
            17,
            31,
            32,
            60,
            64,
            88,
            96,
            127,
            512,
            TIER_A_ARCHIVED_LEN,
            60,
            8,
            13,
        ];
        let mut wire = Vec::new();
        let mut wbuf = Vec::new();
        let mut expected_payloads = Vec::with_capacity(sizes.len().saturating_mul(3));
        for round in 0usize..3 {
            for (idx, &len) in sizes.iter().enumerate() {
                let payload: Vec<u8> = (0..len)
                    .map(|j| {
                        u8::try_from(
                            round
                                .wrapping_mul(53)
                                .wrapping_add(idx.wrapping_mul(29))
                                .wrapping_add(j.wrapping_mul(11))
                                & 0xFF,
                        )
                        .unwrap_or(0)
                    })
                    .collect();
                let lane = u8::try_from(idx % 4).unwrap_or(0);
                write_hpmx_frame_with_buf(&mut wire, &mut wbuf, lane, HPMX_FLAG_REQUEST, &payload)
                    .await?;
                expected_payloads.push((lane, payload));
            }
        }

        for (window, chunk_size) in [
            (0usize, 1usize),
            (64, 7),
            (256, 15),
            (4_096, 17),
            (18_704, 53),
            (64 * 1024, 64 * 1024),
        ] {
            let mut reader = if window == 0 {
                HpmxFrameReader::empty()
            } else {
                HpmxFrameReader::with_read_window(window)
            };
            let mut src = ChunkedReader {
                data: wire.as_slice(),
                pos: 0,
                chunk_size,
            };
            for (expected_lane, expected) in &expected_payloads {
                let hdr = reader.read_next(&mut src).await?;
                assert_eq!(hdr.lane_id, *expected_lane);
                let payload = reader.current_payload();
                assert_eq!(
                    payload.as_ptr().align_offset(16),
                    0,
                    "payload must remain 16-byte aligned (window={window}, chunk={chunk_size})"
                );
                assert_eq!(payload, expected.as_slice());
            }
            assert!(matches!(
                reader.read_next(&mut src).await,
                Err(SidecarError::PeerClosed)
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn frame_reader_split_unverified_and_crc_error_clears_scratch_state()
    -> Result<(), SidecarError> {
        // Build 3 unaligned frames so frame 1 (offset 0) leaves frames 2 & 3 buffered,
        // placing frame 2 at an unaligned cursor (`frame_start == 16 + 7 == 23`) with
        // trailing bytes > payload_len (forcing the `aligned_scratch` path).
        let p1 = b"1234567";
        let p2 = b"abcdefg";
        let p3 = vec![0xCCu8; 64];
        let mut wire = Vec::new();
        let mut wbuf = Vec::new();
        write_hpmx_frame_with_buf(
            &mut wire,
            &mut wbuf,
            ONNX_LANE_HEALTH,
            HPMX_FLAG_REQUEST,
            p1,
        )
        .await?;
        write_hpmx_frame_with_buf(
            &mut wire,
            &mut wbuf,
            ONNX_LANE_HEALTH,
            HPMX_FLAG_REQUEST,
            p2,
        )
        .await?;
        write_hpmx_frame_with_buf(
            &mut wire,
            &mut wbuf,
            ONNX_LANE_TIER_A,
            HPMX_FLAG_REQUEST,
            &p3,
        )
        .await?;

        // Corrupt a payload byte inside frame 2 (the unaligned scratch-backed frame).
        let frame2_payload_offset = HPMX_HEADER_LEN + p1.len() + HPMX_HEADER_LEN;
        let mut corrupted = wire.clone();
        if let Some(b) = corrupted.get_mut(frame2_payload_offset) {
            *b ^= 0xFF;
        }

        let mut reader = HpmxFrameReader::with_read_window(4_096);
        let mut src = corrupted.as_slice();
        let h1 = reader.read_next_unverified(&mut src).await?;
        reader.verify_current_crc(h1)?;
        assert_eq!(reader.current_payload(), p1);

        let h2 = reader.read_next_unverified(&mut src).await?;
        assert!(reader.payload_in_scratch, "expected scratch alignment path");
        assert_eq!(reader.current_payload().as_ptr().align_offset(16), 0);
        assert!(matches!(
            reader.verify_current_crc(h2),
            Err(SidecarError::Framing(_))
        ));
        assert_eq!(
            reader.current_payload(),
            b"",
            "CRC mismatch must clear aligned_scratch and cursor state"
        );

        // Truncated header & truncated payload after a valid pipelined frame fail closed cleanly.
        let mut trunc_header = Vec::new();
        write_hpmx_frame_with_buf(
            &mut trunc_header,
            &mut wbuf,
            ONNX_LANE_HEALTH,
            HPMX_FLAG_REQUEST,
            p1,
        )
        .await?;
        trunc_header.extend_from_slice(&HPMX_MAGIC);
        let mut header_eof_src = trunc_header.as_slice();
        let mut header_eof_reader = HpmxFrameReader::with_read_window(4_096);
        let ok_hdr = header_eof_reader.read_next(&mut header_eof_src).await?;
        assert_eq!(ok_hdr.lane_id, ONNX_LANE_HEALTH);
        assert!(matches!(
            header_eof_reader.read_next(&mut header_eof_src).await,
            Err(SidecarError::Framing(_))
        ));
        assert_eq!(header_eof_reader.current_payload(), b"");

        let mut trunc_payload = wire;
        trunc_payload.truncate(trunc_payload.len().saturating_sub(10));
        let mut payload_eof_src = trunc_payload.as_slice();
        let mut payload_eof_reader = HpmxFrameReader::with_read_window(4_096);
        let _ = payload_eof_reader.read_next(&mut payload_eof_src).await?;
        let _ = payload_eof_reader.read_next(&mut payload_eof_src).await?;
        assert!(matches!(
            payload_eof_reader.read_next(&mut payload_eof_src).await,
            Err(SidecarError::Framing(_))
        ));
        assert_eq!(payload_eof_reader.current_payload(), b"");
        Ok(())
    }

    #[tokio::test]
    async fn frame_reader_live_uds_pipelined_onnx_verdicts_zero_copy() -> Result<(), SidecarError> {
        let count = 256usize;
        let mut wire = Vec::with_capacity(count.saturating_mul(HPMX_HEADER_LEN + 60));
        let mut wbuf = Vec::with_capacity(128);
        for idx in 0..count {
            let v = OnnxVerdict {
                class_probs_bps: [9_500, 500, 0, 0, 0, 0, 0, 0],
                uncertainty_bps: u16::try_from(idx % 500).unwrap_or(0),
                top_frame_indices: [0, 1, 2, 3],
                model_sha256: [u8::try_from(idx & 0xFF).unwrap_or(0); 32],
                inference_us: u32::try_from(idx).unwrap_or(0).saturating_add(10),
            };
            let bytes = v.to_rkyv_bytes()?;
            write_hpmx_frame_with_buf(
                &mut wire,
                &mut wbuf,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                bytes.as_slice(),
            )
            .await?;
        }

        let (mut tx, mut rx) = tokio::net::UnixStream::pair()?;
        let writer = tokio::spawn(async move {
            tx.write_all(&wire).await?;
            tx.shutdown().await
        });

        let mut reader = HpmxFrameReader::with_read_window(64 * 1024);
        for idx in 0..count {
            let hdr = reader.read_next(&mut rx).await?;
            assert_eq!(hdr.lane_id, ONNX_LANE_TIER_A);
            let payload = reader.current_payload();
            assert_eq!(payload.as_ptr().align_offset(16), 0);
            let verdict = decode_verdict_slice(payload)?;
            assert_eq!(
                verdict.inference_us,
                u32::try_from(idx).unwrap_or(0).saturating_add(10)
            );
            assert_eq!(
                verdict.model_sha256,
                [u8::try_from(idx & 0xFF).unwrap_or(0); 32]
            );
        }
        assert!(matches!(
            reader.read_next(&mut rx).await,
            Err(SidecarError::PeerClosed)
        ));
        if let Ok(io_res) = writer.await {
            io_res?;
        }
        Ok(())
    }

    #[test]
    fn vectorized_vocab_validation_matches_boundaries_and_first_offender_order()
    -> Result<(), SidecarError> {
        // Tier A: boundary 257 accepted across every slot; 258 and u16::MAX rejected with
        // verbatim first-offender precedence (`calldata_tokens` before `target_code_tokens`).
        let mut tier_a = TierAInferenceRequest::boxed_empty();
        tier_a.calldata_tokens.fill(BYTE_VOCAB_TRUNC_SEP);
        tier_a.target_code_tokens.fill(BYTE_VOCAB_TRUNC_SEP);
        let valid_tier_a = tier_a.to_rkyv_bytes()?;
        assert!(access_tier_a_request(&valid_tier_a).is_ok());

        tier_a.target_code_tokens[TIER_A_CODE_LEN - 1] = BYTE_VOCAB_SIZE;
        let bad_target_bytes = tier_a.to_rkyv_bytes()?;
        let err = access_tier_a_request(&bad_target_bytes)
            .err()
            .map(|e| e.to_string());
        assert_eq!(
            err.as_deref(),
            Some(
                "[E9120] ONNX sidecar protocol error: TierA target_code token 258 out of vocabulary range 0..258"
            )
        );

        // Adding an earlier calldata error must take precedence over target_code.
        tier_a.calldata_tokens[TIER_A_CALLDATA_LEN - 1] = u16::MAX;
        let bad_both_bytes = tier_a.to_rkyv_bytes()?;
        let err = access_tier_a_request(&bad_both_bytes)
            .err()
            .map(|e| e.to_string());
        assert_eq!(
            err.as_deref(),
            Some(
                "[E9120] ONNX sidecar protocol error: TierA calldata token 65535 out of vocabulary range 0..258"
            )
        );

        // Tier B: boundary 257 accepted; earliest offending frame/slot wins.
        let mut tier_b = TierBInferenceRequest::boxed_empty();
        for frame in &mut tier_b.frame_calldata_tokens {
            frame.fill(BYTE_VOCAB_TRUNC_SEP);
        }
        let valid_tier_b = tier_b.to_rkyv_bytes()?;
        assert!(access_tier_b_request(&valid_tier_b).is_ok());

        tier_b.frame_calldata_tokens[TIER_B_MAX_FRAMES - 1][TIER_B_FRAME_CALLDATA_LEN - 1] = 300;
        tier_b.frame_calldata_tokens[7][12] = BYTE_VOCAB_SIZE;
        let invalid_tier_b = tier_b.to_rkyv_bytes()?;
        let err = access_tier_b_request(&invalid_tier_b)
            .err()
            .map(|e| e.to_string());
        assert_eq!(
            err.as_deref(),
            Some(
                "[E9120] ONNX sidecar protocol error: TierB frame calldata token 258 out of vocabulary range 0..258"
            )
        );

        // Tier A batch: boundary 257 accepted; first offending (item_idx, field) reported verbatim.
        let mut item0 = *TierAInferenceRequest::boxed_empty();
        item0.calldata_tokens.fill(BYTE_VOCAB_TRUNC_SEP);
        item0.target_code_tokens.fill(BYTE_VOCAB_TRUNC_SEP);
        let mut item1 = item0.clone();
        let mut item2 = item0.clone();
        let ok_batch = TierABatchInferenceRequest {
            requests: vec![item0.clone(), item1.clone(), item2.clone()],
        };
        let ok_batch_bytes = ok_batch.to_rkyv_bytes()?;
        assert!(access_tier_a_batch_request(&ok_batch_bytes).is_ok());

        item1.target_code_tokens[TIER_A_CODE_LEN - 1] = 259;
        item2.calldata_tokens[0] = 500;
        let bad_batch = TierABatchInferenceRequest {
            requests: vec![item0, item1, item2],
        };
        let bad_batch_bytes = bad_batch.to_rkyv_bytes()?;
        let err = access_tier_a_batch_request(&bad_batch_bytes)
            .err()
            .map(|e| e.to_string());
        assert_eq!(
            err.as_deref(),
            Some(
                "[E9120] ONNX sidecar protocol error: TierABatch[1] target_code token 259 out of vocabulary range 0..258"
            )
        );
        Ok(())
    }

    #[test]
    fn dual_window_encode_into_exact_parity_across_dirty_buffers_and_edges() {
        fn reference(raw: &[u8], head_len: usize, dst: &mut [u16]) {
            dst.fill(BYTE_VOCAB_PAD);
            let total_len = dst.len();
            if raw.len() <= total_len {
                for (slot, &byte) in dst.iter_mut().zip(raw.iter()) {
                    *slot = u16::from(byte);
                }
                return;
            }
            let clamped_head = head_len.min(total_len.saturating_sub(1));
            let tail_len = total_len.saturating_sub(clamped_head.saturating_add(1));
            for (slot, &byte) in dst.iter_mut().take(clamped_head).zip(raw.iter()) {
                *slot = u16::from(byte);
            }
            if let Some(sep) = dst.get_mut(clamped_head) {
                *sep = BYTE_VOCAB_TRUNC_SEP;
            }
            if tail_len > 0 {
                let tail_start = raw.len().saturating_sub(tail_len);
                if let Some(raw_tail) = raw.get(tail_start..) {
                    for (slot, &byte) in dst
                        .iter_mut()
                        .skip(clamped_head.saturating_add(1))
                        .zip(raw_tail.iter())
                    {
                        *slot = u16::from(byte);
                    }
                }
            }
        }

        for dst_len in [0usize, 1, 2, 3, 16, 64] {
            for head_len in [0usize, 1, 5, 10, 64, 100] {
                for raw_len in [0usize, 1, 2, 3, 15, 16, 17, 63, 64, 65, 128] {
                    let raw: Vec<u8> = (0..raw_len)
                        .map(|i| {
                            u8::try_from(i.wrapping_mul(37).wrapping_add(11) & 0xFF).unwrap_or(0)
                        })
                        .collect();
                    let mut actual = vec![0xBEEFu16; dst_len];
                    let mut expected = vec![0xCAFEu16; dst_len];
                    dual_window_encode_into(&raw, head_len, &mut actual);
                    reference(&raw, head_len, &mut expected);
                    assert_eq!(
                        actual, expected,
                        "mismatch for dst_len={dst_len}, head_len={head_len}, raw_len={raw_len}"
                    );
                }
            }
        }
    }

    fn sample_tier_a_request() -> Box<TierAInferenceRequest> {
        let mut tier_a = TierAInferenceRequest::boxed_empty();
        for (i, slot) in tier_a.calldata_tokens.iter_mut().enumerate() {
            *slot =
                u16::try_from(i.wrapping_mul(17).wrapping_add(3) % usize::from(BYTE_VOCAB_SIZE))
                    .unwrap_or(0);
        }
        for (i, slot) in tier_a.target_code_tokens.iter_mut().enumerate() {
            *slot =
                u16::try_from(i.wrapping_mul(31).wrapping_add(9) % usize::from(BYTE_VOCAB_SIZE))
                    .unwrap_or(0);
        }
        for (i, slot) in tier_a.tier_a_meta.iter_mut().enumerate() {
            let v = i32::try_from(i).unwrap_or(0);
            *slot = if i.is_multiple_of(2) {
                i32::MAX.wrapping_sub(v.wrapping_mul(13_337))
            } else {
                i32::MIN.wrapping_add(v.wrapping_mul(7_919))
            };
        }
        tier_a
    }

    #[test]
    fn direct_rkyv_single_encoders_match_rkyv_to_bytes_bit_for_bit() -> Result<(), SidecarError> {
        let tier_a = sample_tier_a_request();
        let expected_a = rkyv::to_bytes::<RkyvError>(&*tier_a)
            .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
        let fast_a = tier_a.to_rkyv_bytes()?;
        assert_eq!(fast_a.as_slice(), expected_a.as_slice());
        let mut vec_a = Vec::new();
        tier_a.extend_rkyv_into(&mut vec_a);
        assert_eq!(vec_a.as_slice(), expected_a.as_slice());

        let mut tier_b = TierBInferenceRequest::boxed_empty();
        for (f_idx, frame) in tier_b.frame_calldata_tokens.iter_mut().enumerate() {
            for (t_idx, slot) in frame.iter_mut().enumerate() {
                *slot = u16::try_from(
                    f_idx.wrapping_mul(41).wrapping_add(t_idx.wrapping_mul(13))
                        % usize::from(BYTE_VOCAB_SIZE),
                )
                .unwrap_or(0);
            }
        }
        for (f_idx, meta) in tier_b.frame_meta.iter_mut().enumerate() {
            for (m_idx, slot) in meta.iter_mut().enumerate() {
                let raw = i32::try_from(f_idx.wrapping_mul(32).wrapping_add(m_idx)).unwrap_or(0);
                *slot = raw.wrapping_mul(-1_000_003).wrapping_add(42);
            }
        }
        for (s_idx, slot) in tier_b.state_diff_features.iter_mut().enumerate() {
            let raw = i32::try_from(s_idx).unwrap_or(0);
            *slot = raw.wrapping_mul(99_991).wrapping_sub(500_000);
        }

        let expected_b = rkyv::to_bytes::<RkyvError>(&*tier_b)
            .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
        let fast_b = tier_b.to_rkyv_bytes()?;
        assert_eq!(fast_b.as_slice(), expected_b.as_slice());
        let mut vec_b = Vec::new();
        tier_b.extend_rkyv_into(&mut vec_b);
        assert_eq!(vec_b.as_slice(), expected_b.as_slice());

        for idx in 0u8..8 {
            let mut probs = [0u16; NUM_CLASSES];
            if let Some(slot) = probs.get_mut(usize::from(idx)) {
                *slot = BPS_TOTAL;
            }
            let verdict = OnnxVerdict {
                class_probs_bps: probs,
                uncertainty_bps: u16::from(idx).saturating_mul(1_111),
                top_frame_indices: [idx, idx.wrapping_add(1), idx.wrapping_add(2), 31],
                model_sha256: [0x5A ^ idx; 32],
                inference_us: u32::MAX.wrapping_sub(u32::from(idx).saturating_mul(9_973)),
            };
            let expected_v = rkyv::to_bytes::<RkyvError>(&verdict)
                .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
            let fast_v = verdict.to_rkyv_bytes()?;
            assert_eq!(fast_v.as_slice(), expected_v.as_slice());
            assert_eq!(decode_verdict_slice(fast_v.as_slice())?, verdict);
        }

        for msg in [
            "",
            "a",
            "1234567",
            "12345678",
            "123456789",
            "utf8-✓-🚀-sidecar",
            &"err-".repeat(100),
        ] {
            let err_body = SidecarErrorResponse {
                code: 9120,
                message: msg.to_owned(),
            };
            let expected_err = rkyv::to_bytes::<RkyvError>(&err_body)
                .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
            let fast_err = err_body.to_rkyv_bytes()?;
            assert_eq!(fast_err.as_slice(), expected_err.as_slice());
        }
        Ok(())
    }

    #[test]
    fn direct_rkyv_batch_encoders_match_rkyv_to_bytes_bit_for_bit() -> Result<(), SidecarError> {
        let base_req = sample_tier_a_request();
        let mut reusable_buf = vec![0xEEu8; 64];
        for count in [0usize, 1, 2, 3, 7, 16, MAX_TIER_A_BATCH_SIZE] {
            let mut requests = Vec::with_capacity(count);
            let mut verdicts = Vec::with_capacity(count);
            for i in 0..count {
                let mut req = (*base_req).clone();
                if let Some(first_meta) = req.tier_a_meta.first_mut() {
                    *first_meta = i32::try_from(i).unwrap_or(0);
                }
                requests.push(req);

                let idx = i % NUM_CLASSES;
                let mut probs = [0u16; NUM_CLASSES];
                if let Some(slot) = probs.get_mut(idx) {
                    *slot = BPS_TOTAL;
                }
                let idx_u8 = u8::try_from(i).unwrap_or(0);
                verdicts.push(OnnxVerdict {
                    class_probs_bps: probs,
                    uncertainty_bps: u16::try_from(i.saturating_mul(250)).unwrap_or(0),
                    top_frame_indices: [idx_u8, 1, 2, 3],
                    model_sha256: [0xC0 ^ idx_u8; 32],
                    inference_us: u32::try_from(i.saturating_mul(77).saturating_add(11))
                        .unwrap_or(0),
                });
            }

            let batch_req = TierABatchInferenceRequest { requests };
            let expected_req = rkyv::to_bytes::<RkyvError>(&batch_req)
                .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
            let fast_req = batch_req.to_rkyv_bytes()?;
            assert_eq!(fast_req.as_slice(), expected_req.as_slice());
            assert_eq!(batch_req.rkyv_encoded_len(), Some(expected_req.len()));
            let mut vec_req = Vec::new();
            batch_req.extend_rkyv_into(&mut vec_req)?;
            assert_eq!(vec_req.as_slice(), expected_req.as_slice());
            if count > 0 {
                let archived_req = access_tier_a_batch_request(&fast_req)?;
                assert_eq!(archived_req.requests.len(), count);
            }

            let batch_verdict = TierABatchVerdictResponse { verdicts };
            let expected_verdict = rkyv::to_bytes::<RkyvError>(&batch_verdict)
                .map_err(|err| SidecarError::Bytecheck(err.to_string()))?;
            let fast_verdict = batch_verdict.to_rkyv_bytes()?;
            assert_eq!(fast_verdict.as_slice(), expected_verdict.as_slice());
            batch_verdict.encode_rkyv_into_vec(&mut reusable_buf)?;
            assert_eq!(reusable_buf.as_slice(), expected_verdict.as_slice());
            if count > 0 {
                let decoded_verdict = decode_tier_a_batch_verdicts(&fast_verdict)?;
                assert_eq!(decoded_verdict, batch_verdict);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn write_hpmx_frame_encoded_matches_buffered_writer_byte_for_byte()
    -> Result<(), SidecarError> {
        let mut req = TierAInferenceRequest::boxed_empty();
        if let Some(first) = req.calldata_tokens.first_mut() {
            *first = 0xAA;
        }
        if let Some(first_meta) = req.tier_a_meta.first_mut() {
            *first_meta = -12345;
        }
        let payload = req.to_rkyv_bytes()?;

        let mut expected_wire = Vec::new();
        let mut ref_buf = Vec::new();
        write_hpmx_frame_with_buf(
            &mut expected_wire,
            &mut ref_buf,
            ONNX_LANE_TIER_A,
            HPMX_FLAG_REQUEST,
            payload.as_slice(),
        )
        .await?;

        let mut actual_wire = Vec::new();
        let mut direct_buf = vec![0xFFu8; 32];
        write_hpmx_frame_encoded_with_buf(
            &mut actual_wire,
            &mut direct_buf,
            ONNX_LANE_TIER_A,
            HPMX_FLAG_REQUEST,
            TIER_A_ARCHIVED_LEN,
            |buf| {
                req.extend_rkyv_into(buf);
                Ok(())
            },
        )
        .await?;

        assert_eq!(actual_wire, expected_wire);
        Ok(())
    }
}
