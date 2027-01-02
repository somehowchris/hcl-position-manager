//! Safe-Rust `HPMX` Unix-domain-socket framing, Castagnoli CRC32C, and [`DualLaneChannel`].
//!
//! Provides the byte-for-byte wire contract shared with `integrations/hpm-onnx-sidecar/src/wire.rs`
//! (`SPEC-14 §4.1 & §5.2`, `SPEC-15 §5.4`), `0600` + `SO_PEERCRED` UDS listener binding, `rkyv
//! 0.8.18` `bytecheck` helpers, and dual-lane priority isolation with zero `unsafe` and zero `mmap`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, Permissions};
use std::io::{self, IoSlice};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hpm_domain::DiagCode;
use parking_lot::Mutex;
use rkyv::api::high::{HighDeserializer, HighSerializer, HighValidator};
use rkyv::bytecheck::CheckBytes;
use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::ser::allocator::{Arena, ArenaHandle};
use rkyv::ser::sharing::Share;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, mpsc};

use crate::checkpoint::IndexerIpcEvent;
use crate::error::ExExCoreError;

/// Exact 4-byte `HPMX` wire magic (`*b"HPMX"`).
pub const HPMX_MAGIC: [u8; 4] = *b"HPMX";

/// Current `HPMX` wire protocol version (`1`, little-endian `u16`).
pub const HPMX_WIRE_VERSION: u16 = 1;

/// Fixed `HPMX` frame header size in bytes:
/// `[magic: 4B][wire_ver: u16 LE][lane_id: u8][flags: u8][payload_len: u32 LE][crc32c: u32 LE]`.
pub const HPMX_HEADER_LEN: usize = 16;

/// Reflected Castagnoli CRC32C polynomial (RFC 3720 / iSCSI / SSE4.2).
pub const CRC32C_CASTAGNOLI_POLY: u32 = 0x82F6_3B78;

/// No frame flags set (accepted on incoming requests for zero-boilerplate clients).
pub const HPMX_FLAG_NONE: u8 = 0x00;

/// Request frame flag (client -> server).
pub const HPMX_FLAG_REQUEST: u8 = 0x01;

/// Response frame flag (server -> client).
pub const HPMX_FLAG_RESPONSE: u8 = 0x02;

/// Error response flag (OR'd with [`HPMX_FLAG_RESPONSE`] when carrying a structured error payload).
pub const HPMX_FLAG_ERROR: u8 = 0x04;

/// Default maximum `HPMX` payload length (`4 MiB`) for general `ExEx` indexer delta streams.
pub const DEFAULT_MAX_HPMX_FRAME_BYTES: u32 = 4 * 1024 * 1024;

/// High-priority control & risk lane on `/run/hpm/exex-indexer.sock` (`ProtocolRiskSignal`,
/// `EntityReorged`, `WatchlistAck` — NEVER dropped).
pub const INDEXER_LANE_PRIORITY: u8 = 0;

/// Bulk snapshot, discovery & incremental delta lane on `/run/hpm/exex-indexer.sock`
/// (`SnapshotPublished`, `EntityDiscovered`, `BlockDelta` — coalesce-on-lag).
pub const INDEXER_LANE_BULK: u8 = 1;

/// Reverse control lane for `SentinelWatchlistSync` sent from `ExEx` #1 -> `ExEx` #2.
pub const INDEXER_LANE_WATCHLIST_SYNC: u8 = 2;

/// Default non-droppable capacity for `lane_id = 0` (`SPEC-14 §5.2`, `SPEC-15 §5.4`).
pub const DEFAULT_PRIORITY_LANE_CAPACITY: usize = 4_096;

/// Default coalesce-on-lag capacity for `lane_id = 1` (`SPEC-14 §5.2`, `SPEC-15 §5.4`).
pub const DEFAULT_BULK_LANE_CAPACITY: usize = 1_024;

/// Default production Unix socket path for `ExEx` #2 (`hpm-exex-indexer`).
pub const DEFAULT_INDEXER_SOCKET_PATH: &str = "/run/hpm/exex-indexer.sock";

/// Default production Unix socket path for `integrations/hpm-onnx-sidecar`.
pub const DEFAULT_ONNX_SOCKET_PATH: &str = "/run/hpm/onnx-sidecar.sock";

/// Default production Unix socket path for the isolated out-of-process `hpm-exec` guardian daemon.
pub const DEFAULT_GUARDIAN_SOCKET_PATH: &str = "/run/hpm/sentinel-exec.sock";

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
                reason = "const loop invariants guarantee t in 1..16, prev_t < 16, j < 256, and u8 byte index < 256"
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

/// Computes the standard Castagnoli CRC32C checksum (RFC 3720 / iSCSI) over `bytes`.
///
/// Uses a safe pure-Rust 3-way interleaved slice-by-16 engine with exact GF(2) lane combination
/// and zero heap allocations. Verified against `crc32c(b"123456789") == 0xE306_9283`.
#[must_use]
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

/// 16-byte-aligned reusable payload buffer type for zero-allocation `HPMX` frame reads.
pub type HpmxAlignedBuf = AlignedVec<16>;

/// Parsed 16-byte `HPMX` frame header matching `integrations/hpm-onnx-sidecar/src/wire.rs`
/// byte-for-byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HpmxHeader {
    /// Wire protocol version (must equal [`HPMX_WIRE_VERSION`]).
    pub wire_ver: u16,
    /// Logical priority/message lane identifier.
    pub lane_id: u8,
    /// Frame flags bitmask (`HPMX_FLAG_*`).
    pub flags: u8,
    /// Byte length of the following `rkyv` payload.
    pub payload_len: u32,
    /// Castagnoli CRC32C checksum over the `rkyv` payload bytes.
    pub crc32c: u32,
}

impl HpmxHeader {
    /// Encodes this header into its exact 16-byte wire representation.
    #[must_use]
    pub const fn encode(self) -> [u8; HPMX_HEADER_LEN] {
        let ver = self.wire_ver.to_le_bytes();
        let len = self.payload_len.to_le_bytes();
        let crc = self.crc32c.to_le_bytes();

        [
            HPMX_MAGIC[0],
            HPMX_MAGIC[1],
            HPMX_MAGIC[2],
            HPMX_MAGIC[3],
            ver[0],
            ver[1],
            self.lane_id,
            self.flags,
            len[0],
            len[1],
            len[2],
            len[3],
            crc[0],
            crc[1],
            crc[2],
            crc[3],
        ]
    }

    /// Decodes and validates a 16-byte `HPMX` frame header against `max_frame_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::IpcFraming`] (`E9007`) on bad magic, unsupported wire version,
    /// zero payload length, or payload length exceeding `max_frame_bytes`.
    pub fn decode(
        buf: &[u8; HPMX_HEADER_LEN],
        max_frame_bytes: u32,
    ) -> Result<Self, ExExCoreError> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != HPMX_MAGIC {
            return Err(ExExCoreError::IpcFraming(format!(
                "invalid HPMX magic bytes: {magic:?}, expected {HPMX_MAGIC:?}"
            )));
        }

        let wire_ver = u16::from_le_bytes([buf[4], buf[5]]);
        if wire_ver != HPMX_WIRE_VERSION {
            return Err(ExExCoreError::IpcFraming(format!(
                "unsupported HPMX wire_ver {wire_ver}, expected {HPMX_WIRE_VERSION}"
            )));
        }

        let lane_id = buf[6];
        let flags = buf[7];
        let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let crc32c_val = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);

        if payload_len == 0 {
            return Err(ExExCoreError::IpcFraming(
                "HPMX payload_len must be non-zero".to_owned(),
            ));
        }
        if payload_len > max_frame_bytes {
            return Err(ExExCoreError::IpcFraming(format!(
                "HPMX payload_len {payload_len} exceeds max_frame_bytes ({max_frame_bytes})"
            )));
        }

        Ok(Self {
            wire_ver,
            lane_id,
            flags,
            payload_len,
            crc32c: crc32c_val,
        })
    }
}

/// A CRC32C-validated raw `HPMX` frame whose payload is 16-byte aligned for safe zero-copy
/// `rkyv::access` (`bytecheck`).
#[derive(Debug)]
pub struct HpmxFrame {
    /// Validated 16-byte frame header.
    pub header: HpmxHeader,
    /// 16-byte aligned `rkyv` payload bytes whose Castagnoli CRC32C has already been verified.
    pub payload: AlignedVec<16>,
}

impl HpmxFrame {
    /// Runs `rkyv 0.8.18` `bytecheck` and returns a zero-copy reference to the archived root `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if validation fails.
    pub fn access_archived<T>(&self) -> Result<&T::Archived, ExExCoreError>
    where
        T: Archive,
        for<'a> T::Archived: CheckBytes<HighValidator<'a, RkyvError>>,
    {
        access_rkyv_payload::<T>(&self.payload)
    }

    /// Runs `rkyv 0.8.18` `bytecheck` and deserializes the payload into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if validation or deserialization fails.
    pub fn deserialize_payload<T>(&self) -> Result<T, ExExCoreError>
    where
        T: Archive,
        for<'a> T::Archived: CheckBytes<HighValidator<'a, RkyvError>>
            + RkyvDeserialize<T, HighDeserializer<RkyvError>>,
    {
        deserialize_rkyv_payload::<T>(&self.payload)
    }
}

/// Maximum thread-local `rkyv` scratch [`Arena`] capacity retained across IPC frame encodes
/// (`64 KiB`); one-off oversized frames reset back to [`Arena::DEFAULT_CAPACITY`] after encoding.
const MAX_RETAINED_IPC_ARENA_BYTES: usize = 64 * 1024;

thread_local! {
    static IPC_RKYV_ARENA: RefCell<Arena> = RefCell::new(Arena::new());
}

#[inline]
const fn align_up_16(n: usize) -> usize {
    let rem = n & 15;
    if rem == 0 {
        n
    } else {
        n.saturating_add(16usize.saturating_sub(rem))
    }
}

/// Serializes `value` into a 16-byte aligned `rkyv 0.8.18` buffer, reusing a bounded thread-local
/// scratch [`Arena`] and pre-sizing the output buffer to the archived root size.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
pub fn rkyv_to_aligned_bytes<T>(value: &T) -> Result<AlignedVec<16>, ExExCoreError>
where
    T: for<'a> RkyvSerialize<HighSerializer<AlignedVec<16>, ArenaHandle<'a>, RkyvError>>,
{
    let initial_cap = align_up_16(size_of::<T::Archived>());
    IPC_RKYV_ARENA.with(|cell| {
        cell.try_borrow_mut().map_or_else(
            |_| {
                let mut fallback = Arena::new();
                let mut serializer = Serializer::new(
                    AlignedVec::<16>::with_capacity(initial_cap),
                    fallback.acquire(),
                    Share::new(),
                );
                rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
                    .map(|_| serializer.into_writer())
                    .map_err(|err| {
                        ExExCoreError::Bytecheck(format!("rkyv serialize failed: {err}"))
                    })
            },
            |mut arena| {
                let mut serializer = Serializer::new(
                    AlignedVec::<16>::with_capacity(initial_cap),
                    arena.acquire(),
                    Share::new(),
                );
                let res = rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
                    .map(|_| serializer.into_writer())
                    .map_err(|err| {
                        ExExCoreError::Bytecheck(format!("rkyv serialize failed: {err}"))
                    });
                if arena.capacity() > MAX_RETAINED_IPC_ARENA_BYTES {
                    *arena = Arena::new();
                }
                res
            },
        )
    })
}

/// Validates (`bytecheck`) and accesses an archived `rkyv 0.8.18` root `T` from 16-byte aligned
/// bytes with zero `unsafe`.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed archive bytes.
pub fn access_rkyv_payload<T>(payload: &AlignedVec<16>) -> Result<&T::Archived, ExExCoreError>
where
    T: Archive,
    for<'a> T::Archived: CheckBytes<HighValidator<'a, RkyvError>>,
{
    rkyv::access::<T::Archived, RkyvError>(payload.as_slice())
        .map_err(|err| ExExCoreError::Bytecheck(format!("rkyv bytecheck failed: {err}")))
}

/// Validates (`bytecheck`) and deserializes an `rkyv 0.8.18` value `T` from 16-byte aligned bytes.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) on malformed archive bytes.
pub fn deserialize_rkyv_payload<T>(payload: &AlignedVec<16>) -> Result<T, ExExCoreError>
where
    T: Archive,
    for<'a> T::Archived:
        CheckBytes<HighValidator<'a, RkyvError>> + RkyvDeserialize<T, HighDeserializer<RkyvError>>,
{
    let archived = access_rkyv_payload::<T>(payload)?;
    rkyv::deserialize::<T, RkyvError>(archived)
        .map_err(|err| ExExCoreError::Bytecheck(format!("rkyv deserialize failed: {err}")))
}

/// Reusable buffered `HPMX` frame reader with single-syscall fast path and `O(N)` sliding cursor.
///
/// Receives the 16-byte header and payload in one `read()` syscall on the fast path while
/// guaranteeing 16-byte alignment of the payload slice for zero-copy `rkyv::access`.
/// Advances a sliding cursor across pipelined frames buffered in [`AlignedVec<16>`] so multi-frame
/// bursts avoid quadratic per-frame `copy_within` shifts: frames starting on a 16-byte boundary
/// are exposed zero-copy in place, while unaligned pipelined frames use an amortized `O(frame_len)`
/// aligned scratch slice or tail compaction.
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
    /// Creates an [`HpmxFrameReader`] with a pre-sized read window of at least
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
            aligned_scratch: AlignedVec::<16>::new(),
            payload_in_scratch: false,
        }
    }

    /// Returns the allocated byte capacity of the underlying aligned read buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Discards any buffered frame cursors while keeping the underlying heap allocation warm.
    pub const fn reset(&mut self) {
        self.frame_start = 0;
        self.filled = 0;
        self.consumed = 0;
        self.payload_in_scratch = false;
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
    fn decode_header_at_cursor(
        &self,
        max_frame_bytes: u32,
    ) -> Result<(HpmxHeader, usize, usize), ExExCoreError> {
        let header_end = self
            .frame_start
            .checked_add(HPMX_HEADER_LEN)
            .ok_or_else(|| {
                ExExCoreError::IpcFraming("HPMX header_end overflows usize".to_owned())
            })?;
        let header_slice = self
            .buf
            .as_slice()
            .get(self.frame_start..header_end)
            .ok_or_else(|| ExExCoreError::IpcFraming("header slice invalid".to_owned()))?;
        let header_buf: [u8; HPMX_HEADER_LEN] = header_slice
            .try_into()
            .map_err(|_| ExExCoreError::IpcFraming("header array conversion failed".to_owned()))?;
        let header = HpmxHeader::decode(&header_buf, max_frame_bytes)?;
        let payload_len = usize::try_from(header.payload_len).map_err(|_| {
            ExExCoreError::IpcFraming("HPMX payload_len overflows usize".to_owned())
        })?;
        let frame_len = HPMX_HEADER_LEN.checked_add(payload_len).ok_or_else(|| {
            ExExCoreError::IpcFraming("HPMX frame_end overflows usize".to_owned())
        })?;
        Ok((header, payload_len, frame_len))
    }

    #[inline]
    fn verify_and_commit_payload(
        &mut self,
        header: HpmxHeader,
        payload_len: usize,
        frame_len: usize,
    ) -> Result<HpmxHeader, ExExCoreError> {
        let payload_start = self
            .frame_start
            .checked_add(HPMX_HEADER_LEN)
            .ok_or_else(|| {
                ExExCoreError::IpcFraming("HPMX payload_start overflows usize".to_owned())
            })?;
        let frame_end = self.frame_start.checked_add(frame_len).ok_or_else(|| {
            ExExCoreError::IpcFraming("HPMX frame_end overflows usize".to_owned())
        })?;
        let payload_slice = self
            .buf
            .as_slice()
            .get(payload_start..frame_end)
            .ok_or_else(|| ExExCoreError::IpcFraming("payload slice invalid".to_owned()))?;
        let actual_crc = crc32c(payload_slice);
        if actual_crc != header.crc32c {
            self.reset();
            return Err(ExExCoreError::IpcFraming(format!(
                "HPMX CRC32C mismatch: header=0x{:08x}, computed=0x{:08x}",
                header.crc32c, actual_crc
            )));
        }

        if self.frame_start.trailing_zeros() >= 4 {
            self.consumed = frame_end;
        } else if self.filled.saturating_sub(frame_end) <= payload_len {
            self.compact_unread();
            self.consumed = frame_len;
        } else {
            self.aligned_scratch.clear();
            self.aligned_scratch.extend_from_slice(payload_slice);
            self.payload_in_scratch = true;
            self.consumed = frame_end;
        }
        Ok(header)
    }

    /// Reads and validates one complete `HPMX` frame from `reader` against `max_frame_bytes`.
    ///
    /// Returns [`ExExCoreError::PeerClosed`] on a clean EOF before any header byte arrives.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::IpcFraming`] (`E9007`) on truncated frames, invalid header
    /// fields, oversized frames, or CRC32C mismatch, or [`ExExCoreError::Io`] on transport errors.
    pub async fn read_next<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        max_frame_bytes: u32,
    ) -> Result<HpmxHeader, ExExCoreError> {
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
                    return Err(ExExCoreError::IpcFraming(
                        "HPMX read window exhausted".to_owned(),
                    ));
                };
                let n = reader.read(dst).await?;
                if n == 0 {
                    if self.filled == 0 {
                        return Err(ExExCoreError::PeerClosed);
                    }
                    return Err(ExExCoreError::IpcFraming(
                        "truncated HPMX header: unexpected EOF".to_owned(),
                    ));
                }
                self.filled = self.filled.saturating_add(n);
            }
        }

        let (header, payload_len, frame_len) = self.decode_header_at_cursor(max_frame_bytes)?;

        if self.filled.saturating_sub(self.frame_start) < frame_len {
            self.compact_unread();
            if self.buf.len() < frame_len {
                self.buf.resize(frame_len, 0u8);
            }
            while self.filled < frame_len {
                let Some(dst) = self.buf.as_mut_slice().get_mut(self.filled..) else {
                    return Err(ExExCoreError::IpcFraming(
                        "HPMX payload read window exhausted".to_owned(),
                    ));
                };
                let n = reader.read(dst).await?;
                if n == 0 {
                    return Err(ExExCoreError::IpcFraming(
                        "truncated HPMX payload: unexpected EOF".to_owned(),
                    ));
                }
                self.filled = self.filled.saturating_add(n);
            }
        }

        self.verify_and_commit_payload(header, payload_len, frame_len)
    }
}

/// Reads and validates one complete `HPMX` frame (header + max length + Castagnoli CRC32C) from
/// `reader` into a caller-supplied reusable 16-byte aligned `scratch` buffer.
///
/// Reads the full 16-byte header in a single `read()` call on the fast path and reuses `scratch`'s
/// heap allocation across frames. Returns [`ExExCoreError::PeerClosed`] on a clean EOF before any
/// header byte arrives.
///
/// # Errors
///
/// Returns [`ExExCoreError::IpcFraming`] (`E9007`) on truncated frames, invalid header fields,
/// oversized frames, or CRC32C mismatch, or [`ExExCoreError::Io`] on underlying transport errors.
pub async fn read_hpmx_frame_into<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    scratch: &mut AlignedVec<16>,
    max_frame_bytes: u32,
) -> Result<HpmxHeader, ExExCoreError> {
    let mut header_buf = [0u8; HPMX_HEADER_LEN];
    let mut header_read: usize = 0;
    while header_read < HPMX_HEADER_LEN {
        let Some(dst) = header_buf.get_mut(header_read..) else {
            return Err(ExExCoreError::IpcFraming("header slice invalid".to_owned()));
        };
        let n = reader.read(dst).await?;
        if n == 0 {
            if header_read == 0 {
                return Err(ExExCoreError::PeerClosed);
            }
            return Err(ExExCoreError::IpcFraming(
                "truncated HPMX header: unexpected EOF".to_owned(),
            ));
        }
        header_read = header_read.saturating_add(n);
    }

    let header = HpmxHeader::decode(&header_buf, max_frame_bytes)?;
    let len = usize::try_from(header.payload_len)
        .map_err(|_| ExExCoreError::IpcFraming("HPMX payload_len overflows usize".to_owned()))?;

    scratch.clear();
    scratch.resize(len, 0u8);
    reader
        .read_exact(scratch.as_mut_slice())
        .await
        .map_err(|err| ExExCoreError::IpcFraming(format!("truncated HPMX payload: {err}")))?;

    let actual_crc = crc32c(scratch.as_slice());
    if actual_crc != header.crc32c {
        return Err(ExExCoreError::IpcFraming(format!(
            "HPMX CRC32C mismatch: header=0x{:08x}, computed=0x{:08x}",
            header.crc32c, actual_crc
        )));
    }

    Ok(header)
}

/// Reads and validates one complete `HPMX` frame (header + max length + Castagnoli CRC32C) from
/// `reader`.
///
/// Returns [`ExExCoreError::PeerClosed`] on a clean EOF before any header byte arrives.
///
/// # Errors
///
/// Returns [`ExExCoreError::IpcFraming`] (`E9007`) on truncated frames, invalid header fields,
/// oversized frames, or CRC32C mismatch, or [`ExExCoreError::Io`] on underlying transport errors.
pub async fn read_hpmx_frame<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    max_frame_bytes: u32,
) -> Result<HpmxFrame, ExExCoreError> {
    let mut payload = AlignedVec::<16>::new();
    let header = read_hpmx_frame_into(reader, &mut payload, max_frame_bytes).await?;
    Ok(HpmxFrame { header, payload })
}

/// Writes a pre-encoded 16-byte `HPMX` header and `payload` slice in a single vectored `writev`
/// syscall (looping cleanly on partial writes) and flushes `writer`.
///
/// # Errors
///
/// Returns [`ExExCoreError::Io`] on write or flush failures.
pub async fn write_preencoded_hpmx_frame_vectored<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    header_bytes: &[u8; HPMX_HEADER_LEN],
    payload: &[u8],
) -> Result<(), ExExCoreError> {
    let mut header_rem: &[u8] = header_bytes.as_slice();
    let mut payload_rem: &[u8] = payload;
    while !header_rem.is_empty() || !payload_rem.is_empty() {
        let written = if header_rem.is_empty() {
            writer.write(payload_rem).await?
        } else if payload_rem.is_empty() {
            writer.write(header_rem).await?
        } else {
            let bufs = [IoSlice::new(header_rem), IoSlice::new(payload_rem)];
            writer.write_vectored(&bufs).await?
        };
        if written == 0 {
            return Err(ExExCoreError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write complete HPMX frame",
            )));
        }
        if written <= header_rem.len() {
            header_rem = header_rem.get(written..).unwrap_or_default();
        } else {
            let payload_advance = written.saturating_sub(header_rem.len());
            header_rem = &[];
            payload_rem = payload_rem.get(payload_advance..).unwrap_or_default();
        }
    }
    writer.flush().await?;
    Ok(())
}

/// Encodes and writes one complete `HPMX` frame (`[header, payload]`) using vectored I/O
/// (`writev` in 1 syscall on the fast path) and flushes `writer`.
///
/// # Errors
///
/// Returns [`ExExCoreError::IpcFraming`] (`E9007`) if `payload` is empty or exceeds
/// `max_frame_bytes`, or [`ExExCoreError::Io`] on write failures.
pub async fn write_hpmx_frame_vectored<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    lane_id: u8,
    flags: u8,
    payload: &[u8],
    max_frame_bytes: u32,
) -> Result<(), ExExCoreError> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ExExCoreError::IpcFraming("outbound payload exceeds u32::MAX".to_owned()))?;
    if payload_len == 0 || payload_len > max_frame_bytes {
        return Err(ExExCoreError::IpcFraming(format!(
            "invalid outbound HPMX payload_len {payload_len} (allowed 1..={max_frame_bytes})"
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
    write_preencoded_hpmx_frame_vectored(writer, &header_bytes, payload).await
}

/// Coalesces an `HPMX` header and `payload` into a caller-provided reusable `write_buf` and
/// emits the entire frame in a single `write_all` syscall, then flushes `writer`.
///
/// # Errors
///
/// Returns [`ExExCoreError::IpcFraming`] (`E9007`) if `payload` is empty or exceeds
/// `max_frame_bytes`, or [`ExExCoreError::Io`] on write failures.
pub async fn write_hpmx_frame_with_buf<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    write_buf: &mut Vec<u8>,
    lane_id: u8,
    flags: u8,
    payload: &[u8],
    max_frame_bytes: u32,
) -> Result<(), ExExCoreError> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ExExCoreError::IpcFraming("outbound payload exceeds u32::MAX".to_owned()))?;
    if payload_len == 0 || payload_len > max_frame_bytes {
        return Err(ExExCoreError::IpcFraming(format!(
            "invalid outbound HPMX payload_len {payload_len} (allowed 1..={max_frame_bytes})"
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

/// Encodes and writes one complete `HPMX` frame (`header || payload`) to `writer` and flushes.
///
/// # Errors
///
/// Returns [`ExExCoreError::IpcFraming`] (`E9007`) if `payload` is empty or exceeds
/// `max_frame_bytes`, or [`ExExCoreError::Io`] on write failures.
pub async fn write_hpmx_frame<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    lane_id: u8,
    flags: u8,
    payload: &[u8],
    max_frame_bytes: u32,
) -> Result<(), ExExCoreError> {
    write_hpmx_frame_vectored(writer, lane_id, flags, payload, max_frame_bytes).await
}

/// Serializes `value` with `rkyv 0.8.18` and writes it as a single `HPMX` frame to `writer`.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`), [`ExExCoreError::IpcFraming`] (`E9007`), or
/// [`ExExCoreError::Io`].
pub async fn write_hpmx_rkyv<W, T>(
    writer: &mut W,
    lane_id: u8,
    flags: u8,
    value: &T,
    max_frame_bytes: u32,
) -> Result<(), ExExCoreError>
where
    W: AsyncWrite + Unpin + Send,
    T: Sync + for<'a> RkyvSerialize<HighSerializer<AlignedVec<16>, ArenaHandle<'a>, RkyvError>>,
{
    let payload = rkyv_to_aligned_bytes(value)?;
    write_hpmx_frame(writer, lane_id, flags, payload.as_slice(), max_frame_bytes).await
}

/// Kernel-attested Linux/Unix `SO_PEERCRED` peer identity for an accepted [`UnixStream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PeerIdentity {
    /// Kernel-attested peer effective UID.
    pub uid: u32,
    /// Kernel-attested peer effective GID.
    pub gid: u32,
    /// Optional peer PID reported by the OS kernel.
    pub pid: Option<i32>,
}

/// Explicitly permitted Unix UID allowlist enforced via `SO_PEERCRED` on every accepted UDS peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerUidAllowlist {
    allowed_uids: Vec<u32>,
}

impl PeerUidAllowlist {
    /// Constructs a [`PeerUidAllowlist`] permitting only the listed UIDs.
    #[must_use]
    pub const fn from_uids(allowed_uids: Vec<u32>) -> Self {
        Self { allowed_uids }
    }

    /// Constructs a [`PeerUidAllowlist`] restricted strictly to the current process's effective
    /// UID (`euid`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Io`] if the current effective UID cannot be read from `/proc/self`.
    pub fn same_effective_uid() -> Result<Self, ExExCoreError> {
        Ok(Self {
            allowed_uids: vec![current_effective_uid()?],
        })
    }

    /// Returns `true` iff `uid` is explicitly permitted by this allowlist.
    #[must_use]
    pub fn contains(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }

    /// Returns the underlying permitted UID slice.
    #[must_use]
    pub fn uids(&self) -> &[u32] {
        &self.allowed_uids
    }
}

/// Reads the current process effective UID (`euid`) in 100% safe Rust (zero `unsafe`).
///
/// Parses the kernel `Uid:` line in `/proc/self/status` (column 2 = effective UID) and falls back
/// to `stat("/proc/self").st_uid` if needed.
///
/// # Errors
///
/// Returns [`ExExCoreError::Io`] if neither `/proc/self/status` nor `/proc/self` metadata is
/// readable.
pub fn current_effective_uid() -> Result<u32, ExExCoreError> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut cols = rest.split_whitespace();
                let _real = cols.next();
                if let Some(effective) = cols.next()
                    && let Ok(euid) = effective.parse::<u32>()
                {
                    return Ok(euid);
                }
            }
        }
    }
    let meta = fs::metadata("/proc/self")?;
    Ok(meta.uid())
}

/// Verifies `stream`'s kernel-attested `SO_PEERCRED` credentials against `allowlist`.
///
/// # Errors
///
/// Returns [`ExExCoreError::PeerUnauthorized`] (`E9130`) when the peer UID is not allowlisted, or
/// [`ExExCoreError::Io`] if `SO_PEERCRED` cannot be queried.
pub fn verify_peer_cred(
    stream: &UnixStream,
    allowlist: &PeerUidAllowlist,
) -> Result<PeerIdentity, ExExCoreError> {
    let cred = stream.peer_cred()?;
    let identity = PeerIdentity {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid(),
    };
    if !allowlist.contains(identity.uid) {
        tracing::warn!(
            peer_uid = identity.uid,
            peer_gid = identity.gid,
            peer_pid = ?identity.pid,
            "[E9130] rejected unauthorized UDS peer via SO_PEERCRED"
        );
        return Err(ExExCoreError::PeerUnauthorized {
            peer_uid: identity.uid,
            peer_gid: identity.gid,
        });
    }
    Ok(identity)
}

/// Safe-Rust Unix domain socket listener enforcing `0600` permissions and `SO_PEERCRED` auth.
///
/// Refuses pre-existing symlinks, non-socket files, and live listeners on bind, and verifies
/// filesystem inode `(dev, ino)` before unlinking on cleanup (`SPEC-14 §3.6 & §4.1`, `SPEC-15 §5.4`).
#[derive(Debug)]
pub struct SecureUdsListener {
    listener: UnixListener,
    socket_path: PathBuf,
    socket_dev: u64,
    socket_ino: u64,
    allowlist: PeerUidAllowlist,
}

impl SecureUdsListener {
    /// Binds a Unix domain socket at `socket_path`, refuses pre-existing symlinks, non-socket
    /// files, and active live listeners, applies strict `0600` (`rw-------`) filesystem
    /// permissions, records the created socket inode for safe cleanup, and prepares `SO_PEERCRED`
    /// verification.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::IpcFraming`] if `socket_path` is a symlink, a non-socket file, or
    /// if post-chmod permissions do not match `0600`, or [`ExExCoreError::Io`] on filesystem or
    /// socket errors (including [`std::io::ErrorKind::AddrInUse`] when a live listener is already
    /// serving at `socket_path`).
    pub fn bind(
        socket_path: impl AsRef<Path>,
        allowlist: PeerUidAllowlist,
    ) -> Result<Self, ExExCoreError> {
        let path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        prepare_uds_bind_path(&path)?;

        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        let bound_meta = fs::symlink_metadata(&path)?;
        let mode = bound_meta.permissions().mode() & 0o777;
        if bound_meta.file_type().is_symlink() || !bound_meta.file_type().is_socket() {
            return Err(ExExCoreError::IpcFraming(format!(
                "bound UDS path {} is not a Unix socket",
                path.display()
            )));
        }
        let socket_dev = bound_meta.dev();
        let socket_ino = bound_meta.ino();
        if mode != 0o600 {
            cleanup_inode_verified_socket(&path, socket_dev, socket_ino);
            return Err(ExExCoreError::IpcFraming(format!(
                "expected UDS permissions 0600 on {}, observed 0{mode:o}",
                path.display()
            )));
        }

        tracing::info!(
            socket = %path.display(),
            allowed_uids = ?allowlist.uids(),
            "bound secure HPMX UDS listener (mode 0600)"
        );

        Ok(Self {
            listener,
            socket_path: path,
            socket_dev,
            socket_ino,
            allowlist,
        })
    }

    /// Returns the bound filesystem path of this listener.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the active [`PeerUidAllowlist`].
    #[must_use]
    pub const fn allowlist(&self) -> &PeerUidAllowlist {
        &self.allowlist
    }

    /// Accepts one incoming [`UnixStream`] and verifies its `SO_PEERCRED` UID against
    /// [`Self::allowlist`] before returning.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::PeerUnauthorized`] (`E9130`) if the peer UID is not allowlisted,
    /// or [`ExExCoreError::Io`] on socket accept/credential errors.
    pub async fn accept_verified(&self) -> Result<(UnixStream, PeerIdentity), ExExCoreError> {
        let (stream, _addr) = self.listener.accept().await?;
        let identity = verify_peer_cred(&stream, &self.allowlist)?;
        Ok((stream, identity))
    }

    /// Explicitly removes the bound Unix socket file from the filesystem strictly when its
    /// filesystem inode `(dev, ino)` still matches the socket created by this listener.
    pub fn cleanup_socket(&self) {
        cleanup_inode_verified_socket(&self.socket_path, self.socket_dev, self.socket_ino);
    }
}

impl Drop for SecureUdsListener {
    fn drop(&mut self) {
        self.cleanup_socket();
    }
}

fn prepare_uds_bind_path(path: &Path) -> Result<(), ExExCoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(ExExCoreError::IpcFraming(format!(
                    "refusing to bind UDS over symlink {}",
                    path.display()
                )));
            }
            if !ft.is_socket() {
                return Err(ExExCoreError::IpcFraming(format!(
                    "refusing to unlink non-socket path {} before UDS bind",
                    path.display()
                )));
            }
            match StdUnixStream::connect(path) {
                Ok(probe_stream) => {
                    drop(probe_stream);
                    Err(ExExCoreError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "refusing to replace active UDS listener at {}",
                            path.display()
                        ),
                    )))
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                    Ok(())
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    Err(ExExCoreError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "refusing to replace busy active UDS listener at {}",
                            path.display()
                        ),
                    )))
                }
                Err(err) => Err(ExExCoreError::Io(err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ExExCoreError::Io(err)),
    }
}

fn cleanup_inode_verified_socket(path: &Path, expected_dev: u64, expected_ino: u64) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_socket()
        && meta.dev() == expected_dev
        && meta.ino() == expected_ino
    {
        let _ = fs::remove_file(path);
    }
}

/// Outcome of enqueuing a `lane_id = 1` bulk notification into [`DualLaneSender`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-outcome bulk-lane enqueue result"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkSendOutcome {
    /// Enqueued without displacing any prior bulk notification.
    Enqueued,
    /// Bulk queue was at capacity; displaced the oldest queued item (`W9252`).
    Coalesced {
        /// Structured warning code ([`DiagCode::W9252`]).
        warning: DiagCode,
        /// Cumulative number of coalesced bulk items on this channel.
        total_coalesced: u64,
    },
}

/// Outcome of non-blocking reliable priority enqueue ([`DualLaneSender::send_priority_or_buffer`]).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-outcome priority lane enqueue and resync result"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrioritySendOutcome {
    /// Delivered directly into the primary `lane_id = 0` channel.
    Enqueued,
    /// Primary `lane_id = 0` channel was full; preserved intact in FIFO order inside the bounded
    /// priority overflow buffer so zero priority alerts or reorgs are lost.
    BufferedInOverflow {
        /// Current depth of the bounded priority overflow buffer.
        overflow_depth: usize,
    },
    /// Both the primary priority channel and the bounded overflow buffer were saturated by a
    /// wedged subscriber: non-priority bulk deltas were evicted, the newest priority item was
    /// retained, and the subscriber was explicitly flagged `priority_resync_required`.
    OverflowRequiresResync {
        /// Cumulative number of priority items displaced past the hard overflow bound.
        missed_priority_events: u64,
    },
    /// Receiver was dropped; channel is closed.
    Closed,
}

/// Error returned by non-blocking [`DualLaneSender::try_send_priority`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-cause priority try_send failure"
)]
#[derive(Debug, PartialEq, Eq)]
pub enum DualLaneTrySendError<P> {
    /// Priority lane (`lane_id = 0`) is at capacity (item returned intact, never dropped).
    Full(P),
    /// Receiver was dropped; channel is closed.
    Closed(P),
}

/// Item yielded by [`DualLaneReceiver::recv`] or [`DualLaneReceiver::try_recv`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-lane priority vs bulk item tag"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DualLaneItem<P, B> {
    /// Non-droppable `lane_id = 0` high-priority control/risk item.
    Priority(P),
    /// Coalesce-on-lag `lane_id = 1` bulk snapshot/delta/discovery item.
    Bulk(B),
}

#[derive(Debug)]
struct PriorityOverflowState<P> {
    capacity: usize,
    queue: Mutex<VecDeque<P>>,
    has_pending: AtomicBool,
    resync_required: AtomicBool,
    missed_total: AtomicU64,
}

#[derive(Debug)]
struct BulkLaneState<B> {
    capacity: usize,
    queue: Mutex<VecDeque<B>>,
    notify: Notify,
    coalesced_total: AtomicU64,
}

/// Dual-lane in-process transport factory enforcing strict `lane_id = 0` non-drop priority
/// isolation over `lane_id = 1` coalesce-on-lag bulk streams (`SPEC-14 §5.2`, `SPEC-15 §5.4`).
#[derive(Debug)]
pub struct DualLaneChannel;

impl DualLaneChannel {
    /// Creates a [`DualLaneSender`] / [`DualLaneReceiver`] pair using canonical `SPEC-14`/`SPEC-15`
    /// capacities (`lane_id = 0`: `4_096` non-droppable; `lane_id = 1`: `1_024` coalesce-on-lag).
    #[must_use]
    pub fn canonical<P, B>() -> (DualLaneSender<P, B>, DualLaneReceiver<P, B>) {
        Self::with_capacities(DEFAULT_PRIORITY_LANE_CAPACITY, DEFAULT_BULK_LANE_CAPACITY)
    }

    /// Creates a [`DualLaneSender`] / [`DualLaneReceiver`] pair with explicit bounded capacities.
    #[must_use]
    pub fn with_capacities<P, B>(
        priority_capacity: usize,
        bulk_capacity: usize,
    ) -> (DualLaneSender<P, B>, DualLaneReceiver<P, B>) {
        let p_cap = priority_capacity.max(1);
        let b_cap = bulk_capacity.max(1);
        let (priority_tx, priority_rx) = mpsc::channel(p_cap);
        let priority_overflow = Arc::new(PriorityOverflowState {
            capacity: p_cap,
            queue: Mutex::new(VecDeque::new()),
            has_pending: AtomicBool::new(false),
            resync_required: AtomicBool::new(false),
            missed_total: AtomicU64::new(0),
        });
        let bulk = Arc::new(BulkLaneState {
            capacity: b_cap,
            queue: Mutex::new(VecDeque::with_capacity(b_cap.min(1_024))),
            notify: Notify::new(),
            coalesced_total: AtomicU64::new(0),
        });
        let sender = DualLaneSender {
            priority_tx,
            priority_capacity: p_cap,
            priority_overflow: Arc::clone(&priority_overflow),
            bulk: Arc::clone(&bulk),
        };
        let receiver = DualLaneReceiver {
            priority_rx,
            priority_capacity: p_cap,
            priority_overflow,
            bulk,
        };
        (sender, receiver)
    }
}

/// Producer handle for [`DualLaneChannel`].
///
/// `lane_id = 0` (`send_priority` / `try_send_priority` / `send_priority_or_buffer`) NEVER
/// silently drops items; `lane_id = 1` (`send_bulk`) coalesces the oldest buffered item when
/// lagging (`W9252`) and never blocks the producer or stalls `lane_id = 0`.
#[derive(Debug)]
pub struct DualLaneSender<P, B> {
    priority_tx: mpsc::Sender<P>,
    priority_capacity: usize,
    priority_overflow: Arc<PriorityOverflowState<P>>,
    bulk: Arc<BulkLaneState<B>>,
}

impl<P, B> DualLaneSender<P, B> {
    /// Returns whether the sole receiver shared by both lanes has been dropped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.priority_tx.is_closed()
    }

    /// Returns the bounded capacity of `lane_id = 0` (priority lane).
    #[must_use]
    pub const fn priority_capacity(&self) -> usize {
        self.priority_capacity
    }

    /// Returns the bounded capacity of `lane_id = 1` (bulk coalescing lane).
    #[must_use]
    pub fn bulk_capacity(&self) -> usize {
        self.bulk.capacity
    }

    /// Returns the cumulative count of `lane_id = 1` items coalesced due to slow consumption.
    #[must_use]
    pub fn coalesced_bulk_count(&self) -> u64 {
        self.bulk.coalesced_total.load(Ordering::Relaxed)
    }

    /// Returns `true` iff the paired [`DualLaneReceiver`] has been flagged as requiring resync
    /// due to sustained priority-lane overflow.
    #[must_use]
    pub fn priority_resync_required(&self) -> bool {
        self.priority_overflow
            .resync_required
            .load(Ordering::Acquire)
    }

    /// Evicts all queued non-priority `lane_id = 1` items, returning how many items were cleared.
    pub fn clear_bulk(&self) -> usize {
        let mut guard = self.bulk.queue.lock();
        let evicted = guard.len();
        guard.clear();
        evicted
    }

    /// Enqueues a high-priority `lane_id = 0` item, awaiting backpressure if full — NEVER drops.
    ///
    /// # Errors
    ///
    /// Returns `Err(item)` if the paired [`DualLaneReceiver`] has been dropped.
    pub async fn send_priority(&self, item: P) -> Result<(), P> {
        self.priority_tx.send(item).await.map_err(|err| err.0)
    }

    /// Attempts to enqueue a high-priority `lane_id = 0` item without blocking; returns the item
    /// intact on full/closed rather than dropping it.
    ///
    /// # Errors
    ///
    /// Returns [`DualLaneTrySendError::Full`] or [`DualLaneTrySendError::Closed`].
    pub fn try_send_priority(&self, item: P) -> Result<(), DualLaneTrySendError<P>> {
        self.priority_tx.try_send(item).map_err(|err| match err {
            mpsc::error::TrySendError::Full(val) => DualLaneTrySendError::Full(val),
            mpsc::error::TrySendError::Closed(val) => DualLaneTrySendError::Closed(val),
        })
    }

    /// Enqueues a high-priority `lane_id = 0` item without blocking the producer and without EVER
    /// silently discarding it:
    /// 1. Fast path: sends directly into the primary `lane_id = 0` channel when no overflow is
    ///    pending and capacity is available.
    /// 2. Burst path: preserves FIFO ordering inside the bounded priority overflow buffer (same
    ///    capacity as the primary lane) and wakes the receiver.
    /// 3. Sustained saturation path: evicts stale non-priority `lane_id = 1` bulk deltas, retains
    ///    the newest critical priority event inside the bounded buffer, increments
    ///    `missed_priority_count`, and explicitly sets `priority_resync_required = true` so the
    ///    consumer NEVER silently misses an alert or reorg.
    pub fn send_priority_or_buffer(&self, item: P) -> PrioritySendOutcome {
        if !self.priority_overflow.has_pending.load(Ordering::Acquire) {
            match self.priority_tx.try_send(item) {
                Ok(()) => return PrioritySendOutcome::Enqueued,
                Err(mpsc::error::TrySendError::Closed(_)) => return PrioritySendOutcome::Closed,
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    return self.enqueue_into_priority_overflow(returned);
                }
            }
        }
        self.enqueue_into_priority_overflow(item)
    }

    fn enqueue_into_priority_overflow(&self, item: P) -> PrioritySendOutcome {
        if self.priority_tx.is_closed() {
            return PrioritySendOutcome::Closed;
        }
        let mut overflow = self.priority_overflow.queue.lock();

        // Drain any buffered overflow items back into the primary mpsc channel first to preserve
        // strict FIFO ordering whenever the consumer has freed slots.
        while let Some(front) = overflow.pop_front() {
            match self.priority_tx.try_send(front) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    overflow.clear();
                    self.priority_overflow
                        .has_pending
                        .store(false, Ordering::Release);
                    return PrioritySendOutcome::Closed;
                }
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    overflow.push_front(returned);
                    break;
                }
            }
        }

        if overflow.is_empty() {
            match self.priority_tx.try_send(item) {
                Ok(()) => {
                    self.priority_overflow
                        .has_pending
                        .store(false, Ordering::Release);
                    return PrioritySendOutcome::Enqueued;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.priority_overflow
                        .has_pending
                        .store(false, Ordering::Release);
                    return PrioritySendOutcome::Closed;
                }
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    overflow.push_back(returned);
                    let depth = overflow.len();
                    self.priority_overflow
                        .has_pending
                        .store(true, Ordering::Release);
                    drop(overflow);
                    self.bulk.notify.notify_one();
                    return PrioritySendOutcome::BufferedInOverflow {
                        overflow_depth: depth,
                    };
                }
            }
        }

        if overflow.len() < self.priority_overflow.capacity {
            overflow.push_back(item);
            let depth = overflow.len();
            self.priority_overflow
                .has_pending
                .store(true, Ordering::Release);
            drop(overflow);
            self.bulk.notify.notify_one();
            return PrioritySendOutcome::BufferedInOverflow {
                overflow_depth: depth,
            };
        }

        // Bounded overflow is completely saturated: evict non-priority bulk deltas, retain the
        // newest critical priority event, and explicitly flag resync_required!
        let _ = overflow.pop_front();
        overflow.push_back(item);
        self.priority_overflow
            .has_pending
            .store(true, Ordering::Release);
        self.priority_overflow
            .resync_required
            .store(true, Ordering::Release);
        let missed = self
            .priority_overflow
            .missed_total
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        drop(overflow);
        let _ = self.clear_bulk();
        self.bulk.notify.notify_one();
        PrioritySendOutcome::OverflowRequiresResync {
            missed_priority_events: missed,
        }
    }

    /// Enqueues a `lane_id = 1` bulk item without blocking, coalescing the oldest buffered bulk
    /// item (`W9252`) if the bulk queue is already at capacity.
    pub fn send_bulk(&self, item: B) -> BulkSendOutcome {
        let displaced = {
            let mut guard = self.bulk.queue.lock();
            let dropped = if guard.len() >= self.bulk.capacity {
                let _ = guard.pop_front();
                true
            } else {
                false
            };
            guard.push_back(item);
            dropped
        };
        self.bulk.notify.notify_one();
        if displaced {
            let total = self
                .bulk
                .coalesced_total
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            BulkSendOutcome::Coalesced {
                warning: DiagCode::W9252,
                total_coalesced: total,
            }
        } else {
            BulkSendOutcome::Enqueued
        }
    }
}

impl DualLaneSender<IndexerIpcEvent, IndexerIpcEvent> {
    /// Routes an [`IndexerIpcEvent`] onto its canonical lane (`lane_id = 0` non-droppable vs
    /// `lane_id = 1` coalesce-on-lag).
    ///
    /// # Errors
    ///
    /// Returns `Err(event)` if a priority-lane event cannot be delivered because the receiver
    /// closed.
    pub async fn send_indexer_event(
        &self,
        event: IndexerIpcEvent,
    ) -> Result<Option<BulkSendOutcome>, Box<IndexerIpcEvent>> {
        if event.is_priority_lane() {
            self.send_priority(event).await.map_err(Box::new)?;
            Ok(None)
        } else {
            Ok(Some(self.send_bulk(event)))
        }
    }
}

/// Consumer handle for [`DualLaneChannel`]. Always drains `lane_id = 0` (primary channel then
/// bounded priority overflow in strict FIFO order) strictly ahead of `lane_id = 1`.
#[derive(Debug)]
pub struct DualLaneReceiver<P, B> {
    priority_rx: mpsc::Receiver<P>,
    priority_capacity: usize,
    priority_overflow: Arc<PriorityOverflowState<P>>,
    bulk: Arc<BulkLaneState<B>>,
}

impl<P, B> DualLaneReceiver<P, B> {
    /// Returns the bounded capacity of `lane_id = 0`.
    #[must_use]
    pub const fn priority_capacity(&self) -> usize {
        self.priority_capacity
    }

    /// Returns the bounded capacity of `lane_id = 1`.
    #[must_use]
    pub fn bulk_capacity(&self) -> usize {
        self.bulk.capacity
    }

    /// Returns the cumulative count of `lane_id = 1` items coalesced due to slow consumption.
    #[must_use]
    pub fn coalesced_bulk_count(&self) -> u64 {
        self.bulk.coalesced_total.load(Ordering::Relaxed)
    }

    /// Returns `true` iff sustained `lane_id = 0` saturation exceeded the bounded priority
    /// overflow buffer, signaling that this consumer MUST perform a full state resync.
    #[must_use]
    pub fn priority_resync_required(&self) -> bool {
        self.priority_overflow
            .resync_required
            .load(Ordering::Acquire)
    }

    /// Atomically reads and clears the `priority_resync_required` flag.
    pub fn take_priority_resync_required(&self) -> bool {
        self.priority_overflow
            .resync_required
            .swap(false, Ordering::AcqRel)
    }

    /// Returns the cumulative number of priority items displaced after saturating both the
    /// primary priority queue and bounded overflow buffer.
    #[must_use]
    pub fn missed_priority_count(&self) -> u64 {
        self.priority_overflow.missed_total.load(Ordering::Acquire)
    }

    /// Attempts to receive the next available item without awaiting, strictly preferring
    /// `lane_id = 0` over `lane_id = 1`.
    pub fn try_recv(&mut self) -> Option<DualLaneItem<P, B>> {
        Self::try_recv_split(&mut self.priority_rx, &self.priority_overflow, &self.bulk)
    }

    fn try_recv_split(
        priority_rx: &mut mpsc::Receiver<P>,
        priority_overflow: &PriorityOverflowState<P>,
        bulk: &BulkLaneState<B>,
    ) -> Option<DualLaneItem<P, B>> {
        if let Ok(prio) = priority_rx.try_recv() {
            return Some(DualLaneItem::Priority(prio));
        }
        if priority_overflow.has_pending.load(Ordering::Acquire) {
            let mut guard = priority_overflow.queue.lock();
            if let Some(prio) = guard.pop_front() {
                if guard.is_empty() {
                    priority_overflow
                        .has_pending
                        .store(false, Ordering::Release);
                }
                return Some(DualLaneItem::Priority(prio));
            }
            priority_overflow
                .has_pending
                .store(false, Ordering::Release);
        }
        let bulk_item = bulk.queue.lock().pop_front();
        bulk_item.map(DualLaneItem::Bulk)
    }

    /// Receives the next available item, strictly prioritizing `lane_id = 0` over `lane_id = 1`.
    /// Returns `None` once all senders have been dropped and both lanes are completely drained.
    pub async fn recv(&mut self) -> Option<DualLaneItem<P, B>> {
        loop {
            if let Some(item) =
                Self::try_recv_split(&mut self.priority_rx, &self.priority_overflow, &self.bulk)
            {
                return Some(item);
            }
            if self.priority_rx.is_closed() {
                return Self::try_recv_split(
                    &mut self.priority_rx,
                    &self.priority_overflow,
                    &self.bulk,
                );
            }

            let notified = self.bulk.notify.notified();
            tokio::pin!(notified);
            // Register wake interest before re-checking overflow & bulk queues to prevent lost wakeups.
            notified.as_mut().enable();
            if let Some(item) =
                Self::try_recv_split(&mut self.priority_rx, &self.priority_overflow, &self.bulk)
            {
                return Some(item);
            }

            tokio::select! {
                biased;
                maybe_prio = self.priority_rx.recv() => {
                    match maybe_prio {
                        Some(prio) => return Some(DualLaneItem::Priority(prio)),
                        None => {
                            return Self::try_recv_split(
                                &mut self.priority_rx,
                                &self.priority_overflow,
                                &self.bulk,
                            );
                        }
                    }
                }
                () = notified => {
                    if let Some(item) = Self::try_recv_split(
                        &mut self.priority_rx,
                        &self.priority_overflow,
                        &self.bulk,
                    ) {
                        return Some(item);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::{
        DiscoveredEntityEvent, DiscoveryTrustTier, ProtocolRiskKind, ProtocolRiskSignal,
        RiskSeverity,
    };
    use hpm_pool_state::{AddressBytes, B256Bytes};
    use proptest::prelude::*;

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
    fn crc32c_matches_canonical_rfc3720_test_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);
    }

    #[test]
    fn crc32c_slice_by_8_is_bit_identical_to_reference_across_lengths() {
        let mut buf = Vec::with_capacity(512);
        for len in 0usize..=265 {
            buf.clear();
            for i in 0usize..len {
                let b = u8::try_from(
                    i.wrapping_mul(37)
                        .wrapping_add(len.wrapping_mul(13))
                        .wrapping_add(7)
                        & 0xFF,
                )
                .unwrap_or(0);
                buf.push(b);
            }
            assert_eq!(
                crc32c(&buf),
                crc32c_reference_byte_at_a_time(&buf),
                "slice-by-8 mismatch at length {len}"
            );
        }
        let large: Vec<u8> = (0u32..4099)
            .map(|n| u8::try_from(n.wrapping_mul(131) & 0xFF).unwrap_or(0))
            .collect();
        assert_eq!(crc32c(&large), crc32c_reference_byte_at_a_time(&large));
    }

    #[test]
    fn crc32c_three_way_slice16_exact_parity_across_stripe_and_ipc_sizes() {
        let data: Vec<u8> = (0usize..262_145)
            .map(|i| u8::try_from(i.wrapping_mul(251).wrapping_add(i >> 7) & 0xFF).unwrap_or(0))
            .collect();
        for len in 350usize..=520 {
            if let Some(slice) = data.get(..len) {
                assert_eq!(
                    crc32c(slice),
                    crc32c_reference_byte_at_a_time(slice),
                    "3-way slice-by-16 mismatch at length {len}"
                );
            }
        }
        for len in [
            1023usize, 1024, 1025, 4095, 4096, 4097, 6271, 6272, 6273, 18_687, 18_688, 18_689,
            65_535, 65_536, 65_537, 200_711, 200_712, 200_713, 262_143, 262_144, 262_145,
        ] {
            if let Some(slice) = data.get(..len) {
                assert_eq!(
                    crc32c(slice),
                    crc32c_reference_byte_at_a_time(slice),
                    "3-way slice-by-16 mismatch at boundary {len}"
                );
            }
        }
    }

    #[tokio::test]
    async fn vectored_write_and_reusable_read_hpmx_frame_into_roundtrip() {
        let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
        let payloads: [&[u8]; 3] = [b"alpha", b"beta-payload-0123456789", &[0xAB; 513]];
        let writer_task = tokio::spawn(async move {
            for (idx, payload) in payloads.iter().enumerate() {
                let lane = u8::try_from(idx).unwrap_or(0);
                write_hpmx_frame_vectored(
                    &mut client,
                    lane,
                    HPMX_FLAG_REQUEST,
                    payload,
                    DEFAULT_MAX_HPMX_FRAME_BYTES,
                )
                .await?;
            }
            Ok::<(), ExExCoreError>(())
        });

        let mut scratch = AlignedVec::<16>::new();
        for (idx, expected) in payloads.iter().enumerate() {
            let header =
                read_hpmx_frame_into(&mut server, &mut scratch, DEFAULT_MAX_HPMX_FRAME_BYTES)
                    .await
                    .expect("read frame into scratch");
            assert_eq!(header.lane_id, u8::try_from(idx).unwrap_or(0));
            assert_eq!(scratch.as_slice(), *expected);
        }
        // Subsequent read after peer drops yields PeerClosed cleanly.
        writer_task
            .await
            .expect("writer task")
            .expect("writer writes");
        let eof = read_hpmx_frame_into(&mut server, &mut scratch, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert!(matches!(eof, ExExCoreError::PeerClosed));
    }

    #[tokio::test]
    async fn frame_reader_and_coalesced_write_with_buf_roundtrip_and_pipelining() {
        let mut wire = Vec::new();
        let mut write_buf = Vec::with_capacity(64);
        let payloads: [&[u8]; 3] = [b"alpha", b"beta-0123456789abcdef", &[0x5Cu8; 2_055]];
        for (idx, payload) in payloads.iter().enumerate() {
            let lane = u8::try_from(idx).unwrap_or(0);
            write_hpmx_frame_with_buf(
                &mut wire,
                &mut write_buf,
                lane,
                HPMX_FLAG_REQUEST,
                payload,
                DEFAULT_MAX_HPMX_FRAME_BYTES,
            )
            .await
            .expect("coalesced write_hpmx_frame_with_buf");
        }

        let mut cursor = wire.as_slice();
        let mut reader = HpmxFrameReader::with_read_window(4_096);
        for (idx, expected) in payloads.iter().enumerate() {
            let header = reader
                .read_next(&mut cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("read frame via HpmxFrameReader");
            assert_eq!(header.lane_id, u8::try_from(idx).unwrap_or(0));
            assert_eq!(reader.current_payload(), *expected);
        }
        let eof = reader
            .read_next(&mut cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert!(matches!(eof, ExExCoreError::PeerClosed));

        // Corrupt a single payload byte and verify E9007 CRC32C rejection.
        let mut corrupted = wire;
        if let Some(byte) = corrupted.get_mut(HPMX_HEADER_LEN) {
            *byte ^= 0x80;
        }
        let mut bad_cursor = corrupted.as_slice();
        let err = reader
            .read_next(&mut bad_cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9007);
    }

    #[test]
    fn header_rejects_bad_magic_version_zero_and_oversized() {
        let valid = HpmxHeader {
            wire_ver: HPMX_WIRE_VERSION,
            lane_id: INDEXER_LANE_PRIORITY,
            flags: HPMX_FLAG_REQUEST,
            payload_len: 128,
            crc32c: 0x1234_5678,
        }
        .encode();
        let decoded = HpmxHeader::decode(&valid, 1_024).expect("valid header");
        assert_eq!(decoded.payload_len, 128);
        assert_eq!(decoded.crc32c, 0x1234_5678);

        let mut bad_magic = valid;
        bad_magic[0] = b'Z';
        assert_eq!(
            HpmxHeader::decode(&bad_magic, 1_024)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9007
        );

        let mut bad_ver = valid;
        bad_ver[4] = 9;
        assert_eq!(
            HpmxHeader::decode(&bad_ver, 1_024).unwrap_err().diag_code(),
            DiagCode::E9007
        );

        let mut zero_len = valid;
        if let Some(len_slice) = zero_len.get_mut(8..12) {
            len_slice.copy_from_slice(&0u32.to_le_bytes());
        }
        assert_eq!(
            HpmxHeader::decode(&zero_len, 1_024)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9007
        );

        let mut oversized = valid;
        if let Some(len_slice) = oversized.get_mut(8..12) {
            len_slice.copy_from_slice(&2_048u32.to_le_bytes());
        }
        assert_eq!(
            HpmxHeader::decode(&oversized, 1_024)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9007
        );
    }

    #[tokio::test]
    async fn live_uds_0600_so_peercred_and_hpmx_framing_round_trip_and_rejects_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("exex-core-test.sock");
        let euid = current_effective_uid().expect("read current euid");

        let listener = SecureUdsListener::bind(&sock_path, PeerUidAllowlist::from_uids(vec![euid]))
            .expect("bind listener");
        let mode = fs::symlink_metadata(&sock_path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "UDS socket must enforce strict 0600 mode");

        let client_path = sock_path.clone();
        let client_task = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&client_path).await?;
            let event = IndexerIpcEvent::WatchlistAck {
                chain_id: 8453,
                revision: 99,
            };
            write_hpmx_rkyv(
                &mut stream,
                INDEXER_LANE_PRIORITY,
                HPMX_FLAG_RESPONSE,
                &event,
                DEFAULT_MAX_HPMX_FRAME_BYTES,
            )
            .await?;

            // Second frame: intentionally corrupt CRC32C.
            let raw_payload = rkyv_to_aligned_bytes(&event)?;
            let bad_header = HpmxHeader {
                wire_ver: HPMX_WIRE_VERSION,
                lane_id: INDEXER_LANE_PRIORITY,
                flags: HPMX_FLAG_RESPONSE,
                payload_len: u32::try_from(raw_payload.len()).unwrap_or(0),
                crc32c: crc32c(raw_payload.as_slice()) ^ 0xFFFF_FFFF,
            }
            .encode();
            stream.write_all(&bad_header).await?;
            stream.write_all(raw_payload.as_slice()).await?;
            stream.flush().await?;
            Ok::<(), ExExCoreError>(())
        });

        let (mut server_stream, peer) = listener.accept_verified().await.expect("accept verified");
        assert_eq!(peer.uid, euid);

        let frame = read_hpmx_frame(&mut server_stream, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("read valid frame");
        assert_eq!(frame.header.lane_id, INDEXER_LANE_PRIORITY);
        let decoded: IndexerIpcEvent = frame.deserialize_payload().expect("deserialize event");
        assert_eq!(
            decoded,
            IndexerIpcEvent::WatchlistAck {
                chain_id: 8453,
                revision: 99,
            }
        );

        let bad_crc_err = read_hpmx_frame(&mut server_stream, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert_eq!(bad_crc_err.diag_code(), DiagCode::E9007);
        assert!(bad_crc_err.requires_disconnect());

        client_task
            .await
            .expect("client task panicked")
            .expect("client send succeeded");
        drop(listener);
        assert!(!sock_path.exists(), "Drop must clean up bound socket file");
    }

    #[tokio::test]
    async fn uds_rejects_unauthorized_peer_uid_with_e9130() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("unauth-peer.sock");
        let euid = current_effective_uid().expect("read current euid");
        let wrong_uid = euid.wrapping_add(1);

        let listener =
            SecureUdsListener::bind(&sock_path, PeerUidAllowlist::from_uids(vec![wrong_uid]))
                .expect("bind listener");
        let client_path = sock_path.clone();
        let client = tokio::spawn(async move { UnixStream::connect(&client_path).await });

        let err = listener.accept_verified().await.unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9130);
        assert!(
            matches!(err, ExExCoreError::PeerUnauthorized { peer_uid, .. } if peer_uid == euid)
        );
        let _ = client.await;
    }

    #[tokio::test]
    async fn read_hpmx_frame_rejects_truncated_payload_and_bad_bytecheck_with_e9007() {
        let mut truncated = HpmxHeader {
            wire_ver: HPMX_WIRE_VERSION,
            lane_id: 0,
            flags: HPMX_FLAG_REQUEST,
            payload_len: 32,
            crc32c: 0,
        }
        .encode()
        .to_vec();
        truncated.extend_from_slice(&[0u8; 8]);
        let mut cursor = truncated.as_slice();
        let trunc_err = read_hpmx_frame(&mut cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert_eq!(trunc_err.diag_code(), DiagCode::E9007);

        // Valid framing & CRC32C, but invalid rkyv enum tag for IndexerIpcEvent.
        let garbage_payload = [0xFFu8; 16];
        let mut bad_rkyv = HpmxHeader {
            wire_ver: HPMX_WIRE_VERSION,
            lane_id: 0,
            flags: HPMX_FLAG_RESPONSE,
            payload_len: 16,
            crc32c: crc32c(&garbage_payload),
        }
        .encode()
        .to_vec();
        bad_rkyv.extend_from_slice(&garbage_payload);
        let mut cursor2 = bad_rkyv.as_slice();
        let frame = read_hpmx_frame(&mut cursor2, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("header + CRC valid");
        let bytecheck_err = frame.deserialize_payload::<IndexerIpcEvent>().unwrap_err();
        assert_eq!(bytecheck_err.diag_code(), DiagCode::E9007);
    }

    #[tokio::test]
    async fn dual_lane_channel_never_drops_lane_0_under_lane_1_flood() {
        let (tx, mut rx) = DualLaneChannel::canonical::<IndexerIpcEvent, IndexerIpcEvent>();
        assert_eq!(tx.priority_capacity(), DEFAULT_PRIORITY_LANE_CAPACITY);
        assert_eq!(tx.bulk_capacity(), DEFAULT_BULK_LANE_CAPACITY);

        // Flood lane 1 with 5,000 bulk events (> 1,024 capacity -> coalescing triggers W9252).
        let mut saw_coalesced = false;
        for seq in 0u64..5_000 {
            let bulk = IndexerIpcEvent::EntityDiscovered(DiscoveredEntityEvent {
                chain_id: 8453,
                block_number: seq,
                block_hash: B256Bytes([0x11; 32]),
                entity_key: B256Bytes([0x22; 32]),
                address: AddressBytes([0x33; 20]),
                kind_tag: 1,
                trust_tier: DiscoveryTrustTier::ManifestPinned,
            });
            if let Ok(Some(BulkSendOutcome::Coalesced {
                warning: DiagCode::W9252,
                ..
            })) = tx.send_indexer_event(bulk).await
            {
                saw_coalesced = true;
            }
        }
        assert!(saw_coalesced, "lane 1 flood must trigger W9252 coalescing");
        assert_eq!(
            tx.coalesced_bulk_count(),
            5_000u64.saturating_sub(u64::try_from(DEFAULT_BULK_LANE_CAPACITY).unwrap_or(0))
        );

        // Enqueue 64 lane-0 risk alerts after the lane-1 flood.
        for idx in 0u32..64 {
            let prio = IndexerIpcEvent::ProtocolRiskSignal(ProtocolRiskSignal {
                chain_id: 8453,
                block_number: u64::from(idx),
                block_hash: B256Bytes([0x44; 32]),
                tx_hash: B256Bytes([0x55; 32]),
                tx_index: idx,
                severity: RiskSeverity::Critical,
                kind: ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                    contract: AddressBytes([0xAA; 20]),
                    codehash: B256Bytes([0xBB; 32]),
                },
            });
            let res = tx.send_indexer_event(prio).await.expect("priority send");
            assert!(res.is_none());
        }
        drop(tx);

        // All 64 lane-0 events MUST arrive FIRST, in exact FIFO order, with ZERO drops.
        let mut received_prio = Vec::new();
        let mut received_bulk = Vec::new();
        let mut unexpected = 0usize;
        while let Some(item) = rx.recv().await {
            match item {
                DualLaneItem::Priority(IndexerIpcEvent::ProtocolRiskSignal(sig)) => {
                    assert_eq!(
                        received_bulk.len(),
                        0,
                        "lane 0 MUST drain strictly ahead of lane 1"
                    );
                    received_prio.push(sig.tx_index);
                }
                DualLaneItem::Bulk(IndexerIpcEvent::EntityDiscovered(ev)) => {
                    received_bulk.push(ev.block_number);
                }
                _ => {
                    unexpected = unexpected.saturating_add(1);
                }
            }
        }
        assert_eq!(unexpected, 0, "unexpected dual-lane item received");

        let expected_prio: Vec<u32> = (0u32..64).collect();
        assert_eq!(received_prio, expected_prio);
        assert_eq!(received_bulk.len(), DEFAULT_BULK_LANE_CAPACITY);
        // Coalesce-on-lag retains the newest 1,024 bulk items (3976..5000).
        assert_eq!(received_bulk.first().copied(), Some(3_976));
        assert_eq!(received_bulk.last().copied(), Some(4_999));
    }

    #[tokio::test]
    async fn d1_19_secure_uds_listener_preserves_regular_files_live_listeners_and_verifies_inode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("allowlist");

        // 1. Refuse regular file and leave contents intact.
        let reg_path = dir.path().join("important.txt");
        fs::write(&reg_path, b"do-not-delete").expect("write regular file");
        let reg_err =
            SecureUdsListener::bind(&reg_path, allowlist.clone()).expect_err("must refuse file");
        assert!(matches!(reg_err, ExExCoreError::IpcFraming(_)));
        assert_eq!(
            fs::read(&reg_path).expect("read regular file"),
            b"do-not-delete"
        );

        // 2. Refuse directory.
        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).expect("mkdir");
        let dir_err =
            SecureUdsListener::bind(&subdir, allowlist.clone()).expect_err("must refuse dir");
        assert!(matches!(dir_err, ExExCoreError::IpcFraming(_)));
        assert!(subdir.is_dir());

        // 3. Refuse symlink.
        let link_path = dir.path().join("sym.sock");
        std::os::unix::fs::symlink(&reg_path, &link_path).expect("symlink");
        let sym_err =
            SecureUdsListener::bind(&link_path, allowlist.clone()).expect_err("must refuse link");
        assert!(matches!(sym_err, ExExCoreError::IpcFraming(_)));
        assert_eq!(
            fs::read(&reg_path).expect("target intact"),
            b"do-not-delete"
        );

        // 4. Clean up stale dead socket (ECONNREFUSED) and bind cleanly.
        let sock_path = dir.path().join("indexer.sock");
        {
            let stale = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind stale");
            drop(stale);
        }
        assert!(sock_path.exists());
        let live = SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind over stale");

        // 5. Refuse replacing a live listener with AddrInUse!
        let conflict = SecureUdsListener::bind(&sock_path, allowlist.clone())
            .expect_err("must refuse live listener");
        assert!(matches!(
            conflict,
            ExExCoreError::Io(ref io_err) if io_err.kind() == io::ErrorKind::AddrInUse
        ));
        assert!(sock_path.exists());

        // 6. Inode-verified Drop MUST NOT remove a replacement socket at the same path.
        fs::remove_file(&sock_path).expect("simulate path swap");
        let replacement =
            SecureUdsListener::bind(&sock_path, allowlist).expect("bind replacement socket");
        drop(live);
        assert!(
            sock_path.exists(),
            "old listener Drop must not unlink replacement socket with different inode"
        );
        drop(replacement);
        assert!(
            !sock_path.exists(),
            "replacement listener Drop must clean up its own matching inode"
        );
    }

    #[tokio::test]
    async fn d1_08_dual_lane_priority_overflow_preserves_fifo_and_signals_resync() {
        let (tx, mut rx) = DualLaneChannel::with_capacities::<u64, u64>(2, 4);

        // Queue bulk items first so we can verify priority preempts bulk and saturation evicts bulk.
        assert_eq!(tx.send_bulk(100), BulkSendOutcome::Enqueued);
        assert_eq!(tx.send_bulk(101), BulkSendOutcome::Enqueued);

        // Burst of 4 priority items (capacity 2 + overflow 2): zero items lost, exact FIFO!
        assert_eq!(tx.send_priority_or_buffer(1), PrioritySendOutcome::Enqueued);
        assert_eq!(tx.send_priority_or_buffer(2), PrioritySendOutcome::Enqueued);
        assert_eq!(
            tx.send_priority_or_buffer(3),
            PrioritySendOutcome::BufferedInOverflow { overflow_depth: 1 }
        );
        assert_eq!(
            tx.send_priority_or_buffer(4),
            PrioritySendOutcome::BufferedInOverflow { overflow_depth: 2 }
        );
        assert!(!rx.priority_resync_required());

        // Drain 1 item and send item 5 -> must flush 3 into mpsc before 5 to preserve strict FIFO!
        assert_eq!(rx.try_recv(), Some(DualLaneItem::Priority(1)));
        assert_eq!(
            tx.send_priority_or_buffer(5),
            PrioritySendOutcome::BufferedInOverflow { overflow_depth: 2 }
        );
        assert!(!rx.priority_resync_required());

        // Drain all 4 remaining priority items -> exact FIFO [2, 3, 4, 5], ahead of bulk!
        let mut drained = Vec::new();
        for _ in 0..4 {
            drained.push(rx.try_recv());
        }
        assert_eq!(
            drained,
            vec![
                Some(DualLaneItem::Priority(2)),
                Some(DualLaneItem::Priority(3)),
                Some(DualLaneItem::Priority(4)),
                Some(DualLaneItem::Priority(5)),
            ]
        );
        // Bulk items still intact when saturation wasn't exceeded.
        assert_eq!(rx.try_recv(), Some(DualLaneItem::Bulk(100)));
        assert_eq!(rx.try_recv(), Some(DualLaneItem::Bulk(101)));

        // Sustained saturation beyond capacity + overflow -> explicit resync flag + bulk evicted!
        assert_eq!(tx.send_bulk(200), BulkSendOutcome::Enqueued);
        for v in 10u64..14 {
            let _ = tx.send_priority_or_buffer(v);
        }
        assert!(!rx.priority_resync_required());
        assert_eq!(
            tx.send_priority_or_buffer(14),
            PrioritySendOutcome::OverflowRequiresResync {
                missed_priority_events: 1
            }
        );
        assert!(rx.priority_resync_required());
        assert_eq!(rx.missed_priority_count(), 1);
        assert!(rx.take_priority_resync_required());
        assert!(!rx.priority_resync_required());

        // Newest critical priority event (14) retained, stale bulk item (200) evicted.
        let mut final_items = Vec::new();
        while let Some(item) = rx.try_recv() {
            final_items.push(item);
        }
        assert!(final_items.contains(&DualLaneItem::Priority(14)));
        assert!(
            !final_items
                .iter()
                .any(|i| matches!(i, DualLaneItem::Bulk(_))),
            "sustained priority saturation must evict stale bulk deltas"
        );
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
        ) -> std::task::Poll<io::Result<()>> {
            let remaining = self.data.get(self.pos..).unwrap_or_default();
            if remaining.is_empty() {
                return std::task::Poll::Ready(Ok(()));
            }
            let take = remaining.len().min(self.chunk_size).min(buf.remaining());
            if let Some(slice) = remaining.get(..take) {
                buf.put_slice(slice);
                self.pos = self.pos.saturating_add(take);
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn frame_reader_sliding_cursor_preserves_16b_alignment_across_mixed_and_trickled_bursts()
    {
        let lengths: [usize; 14] = [1, 5, 15, 16, 17, 31, 32, 60, 63, 64, 96, 127, 128, 4_097];
        let mut wire = Vec::new();
        let mut expected_payloads = Vec::new();
        let mut write_buf = Vec::new();

        // Build a burst mixing unaligned, aligned, tiny, and oversized-window frames.
        for round in 0usize..6 {
            for (idx, &len) in lengths.iter().enumerate() {
                let payload: Vec<u8> = (0..len)
                    .map(|j| {
                        u8::try_from(
                            round
                                .wrapping_mul(53)
                                .wrapping_add(idx.wrapping_mul(17))
                                .wrapping_add(j.wrapping_mul(7))
                                & 0xFF,
                        )
                        .unwrap_or(0)
                    })
                    .collect();
                write_hpmx_frame_with_buf(
                    &mut wire,
                    &mut write_buf,
                    u8::try_from((round + idx) & 3).unwrap_or(0),
                    HPMX_FLAG_REQUEST,
                    &payload,
                    DEFAULT_MAX_HPMX_FRAME_BYTES,
                )
                .await
                .expect("write mixed burst frame");
                expected_payloads.push(payload);
            }
        }

        // Verify across full-window, tiny-window, and prime trickle chunk sizes.
        for &(window, chunk_size) in &[
            (65_536usize, usize::MAX),
            (64, usize::MAX),
            (16, usize::MAX),
            (4_096, 1),
            (4_096, 7),
            (4_096, 15),
            (4_096, 17),
            (512, 53),
        ] {
            let mut reader = HpmxFrameReader::with_read_window(window);
            assert_eq!(reader.current_payload(), b"");
            let mut stream = ChunkedReader {
                data: &wire,
                pos: 0,
                chunk_size,
            };
            for (frame_idx, expected) in expected_payloads.iter().enumerate() {
                let hdr = reader
                    .read_next(&mut stream, DEFAULT_MAX_HPMX_FRAME_BYTES)
                    .await
                    .expect("read frame");
                assert_eq!(
                    usize::try_from(hdr.payload_len).unwrap_or(0),
                    expected.len(),
                    "len mismatch frame {frame_idx} window={window} chunk={chunk_size}"
                );
                let got = reader.current_payload();
                assert_eq!(
                    got.as_ptr().align_offset(16),
                    0,
                    "current_payload MUST be 16-byte aligned (frame={frame_idx}, len={}, window={window})",
                    got.len()
                );
                assert_eq!(
                    got,
                    expected.as_slice(),
                    "payload mismatch frame {frame_idx} window={window} chunk={chunk_size}"
                );
            }
            let eof = reader
                .read_next(&mut stream, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .unwrap_err();
            assert!(matches!(eof, ExExCoreError::PeerClosed));
            assert_eq!(reader.current_payload(), b"");
        }
    }

    #[tokio::test]
    async fn frame_reader_pipelined_60b_rkyv_verdicts_over_unix_stream() {
        use crate::onnx_wire::{OnnxVerdict, decode_onnx_verdict_slice};

        // Verify pipelined 60-byte (non-16B-multiple) rkyv OnnxVerdict frames over a real UnixStream.
        let (mut client, mut server) = UnixStream::pair().expect("unix pair");
        let count = 256usize;
        let writer = tokio::spawn(async move {
            let mut wbuf = Vec::with_capacity(128);
            for idx in 0usize..count {
                let mut probs = [0u16; 8];
                let mal = u16::try_from((idx % 500).saturating_mul(10)).unwrap_or(0);
                probs[0] = 10_000u16.saturating_sub(mal);
                probs[1] = mal;
                let verdict = OnnxVerdict {
                    class_probs_bps: probs,
                    uncertainty_bps: 100,
                    top_frame_indices: [0, 1, 2, 3],
                    model_sha256: [u8::try_from(idx & 0xFF).unwrap_or(0); 32],
                    inference_us: u32::try_from(idx).unwrap_or(0),
                };
                let bytes = verdict.to_rkyv_bytes().expect("rkyv verdict");
                write_hpmx_frame_with_buf(
                    &mut client,
                    &mut wbuf,
                    0,
                    HPMX_FLAG_RESPONSE,
                    bytes.as_slice(),
                    DEFAULT_MAX_HPMX_FRAME_BYTES,
                )
                .await?;
            }
            Ok::<(), ExExCoreError>(())
        });

        let mut reader = HpmxFrameReader::with_read_window(32_768);
        for idx in 0usize..count {
            let _hdr = reader
                .read_next(&mut server, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("read UDS verdict");
            let payload = reader.current_payload();
            assert_eq!(payload.as_ptr().align_offset(16), 0);
            let decoded = decode_onnx_verdict_slice(payload).expect("zero-copy verdict decode");
            assert_eq!(decoded.inference_us, u32::try_from(idx).unwrap_or(0));
        }
        writer.await.expect("writer join").expect("writer ok");
        assert!(matches!(
            reader
                .read_next(&mut server, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await,
            Err(ExExCoreError::PeerClosed)
        ));
    }

    #[tokio::test]
    async fn frame_reader_error_and_reset_semantics_clear_stale_payloads() {
        let mut wire = Vec::new();
        let mut write_buf = Vec::new();
        for payload in [&b"first-frame"[..], &b"second-frame-payload"[..]] {
            write_hpmx_frame_with_buf(
                &mut wire,
                &mut write_buf,
                0,
                HPMX_FLAG_REQUEST,
                payload,
                DEFAULT_MAX_HPMX_FRAME_BYTES,
            )
            .await
            .expect("write");
        }

        // 1. Mid-burst reset discards buffered unread frame and accepts a fresh stream cleanly.
        let mut reader = HpmxFrameReader::with_read_window(4_096);
        let mut cur = wire.as_slice();
        let _ = reader
            .read_next(&mut cur, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("frame 1");
        assert_eq!(reader.current_payload(), b"first-frame");
        reader.reset();
        assert_eq!(reader.current_payload(), b"");

        let mut fresh = wire.as_slice();
        let _ = reader
            .read_next(&mut fresh, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("fresh frame 1");
        assert_eq!(reader.current_payload(), b"first-frame");

        // 2. Corrupt CRC on pipelined frame 2 fails with E9007 and clears current_payload().
        reader.reset();
        let mut bad_second = wire.clone();
        if let Some(last) = bad_second.last_mut() {
            *last ^= 0x55;
        }
        let mut bad_cur = bad_second.as_slice();
        let _ = reader
            .read_next(&mut bad_cur, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("valid frame 1");
        assert_eq!(reader.current_payload(), b"first-frame");
        let err = reader
            .read_next(&mut bad_cur, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9007);
        assert_eq!(reader.current_payload(), b"");

        // 3. Truncated header on pipelined frame 2 fails with E9007 and clears current_payload().
        let frame1_len = HPMX_HEADER_LEN.saturating_add(b"first-frame".len());
        let trunc_hdr = wire.get(..frame1_len.saturating_add(5)).expect("trunc hdr");
        let mut header_cursor = trunc_hdr;
        reader.reset();
        let _ = reader
            .read_next(&mut header_cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("frame 1");
        let err = reader
            .read_next(&mut header_cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9007);
        assert_eq!(reader.current_payload(), b"");

        // 4. Truncated payload on pipelined frame 2 fails with E9007 and clears current_payload().
        let trunc_pay = wire.get(..wire.len().saturating_sub(3)).expect("trunc pay");
        let mut payload_cursor = trunc_pay;
        reader.reset();
        let _ = reader
            .read_next(&mut payload_cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .expect("frame 1");
        let err = reader
            .read_next(&mut payload_cursor, DEFAULT_MAX_HPMX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9007);
        assert_eq!(reader.current_payload(), b"");
    }

    proptest! {
        #[test]
        fn crc32c_single_bit_flip_always_changes_checksum(
            payload in prop::collection::vec(any::<u8>(), 1..256),
            bit_idx in 0usize..2048,
        ) {
            let orig = crc32c(&payload);
            let byte_pos = (bit_idx >> 3).checked_rem(payload.len()).unwrap_or(0);
            let bit_mask = 1u8 << (bit_idx & 7);
            let mut mutated = payload;
            if let Some(slot) = mutated.get_mut(byte_pos) {
                *slot ^= bit_mask;
            }
            prop_assert_ne!(orig, crc32c(&mutated));
        }
    }
}
