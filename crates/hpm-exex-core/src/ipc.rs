//! Safe-Rust `HPMX` Unix-domain-socket framing, Castagnoli CRC32C, and [`DualLaneChannel`].
//!
//! Provides the byte-for-byte wire contract shared with `integrations/hpm-onnx-sidecar/src/wire.rs`
//! (`SPEC-14 §4.1 & §5.2`, `SPEC-15 §5.4`), `0600` + `SO_PEERCRED` UDS listener binding, `rkyv
//! 0.8.18` `bytecheck` helpers, and dual-lane priority isolation with zero `unsafe` and zero `mmap`.

use std::collections::VecDeque;
use std::fs::{self, Permissions};
use std::io::IoSlice;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hpm_domain::DiagCode;
use parking_lot::Mutex;
use rkyv::api::high::{HighDeserializer, HighSerializer, HighValidator};
use rkyv::bytecheck::CheckBytes;
use rkyv::rancor::Error as RkyvError;
use rkyv::ser::allocator::ArenaHandle;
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

/// Compile-time slice-by-8 Castagnoli CRC32C lookup tables (zero external crates, zero `unsafe`,
/// zero `as`).
const CRC32C_SLICE8_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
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
    while t < 8 {
        let prev_t = t.wrapping_sub(1);
        let mut j: usize = 0;
        while j < 256 {
            #[expect(
                clippy::indexing_slicing,
                reason = "const loop invariants guarantee t in 1..8, prev_t < 8, j < 256, and u8 byte index < 256"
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

#[inline]
fn crc32c_table_lookup(table: &[u32; 256], byte: u8) -> u32 {
    table.get(usize::from(byte)).copied().unwrap_or(0)
}

/// Computes the standard Castagnoli CRC32C checksum (RFC 3720 / iSCSI) over `bytes` using a
/// 100% safe slice-by-8 algorithm.
///
/// Verified against the canonical test vector `crc32c(b"123456789") == 0xE306_9283`.
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    let t0 = &CRC32C_SLICE8_TABLES[0];
    let t1 = &CRC32C_SLICE8_TABLES[1];
    let t2 = &CRC32C_SLICE8_TABLES[2];
    let t3 = &CRC32C_SLICE8_TABLES[3];
    let t4 = &CRC32C_SLICE8_TABLES[4];
    let t5 = &CRC32C_SLICE8_TABLES[5];
    let t6 = &CRC32C_SLICE8_TABLES[6];
    let t7 = &CRC32C_SLICE8_TABLES[7];

    let mut crc: u32 = 0xFFFF_FFFF;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for &[b0, b1, b2, b3, b4, b5, b6, b7] in chunks {
        let lo = (u32::from_le_bytes([b0, b1, b2, b3]) ^ crc).to_le_bytes();
        crc = crc32c_table_lookup(t7, lo[0])
            ^ crc32c_table_lookup(t6, lo[1])
            ^ crc32c_table_lookup(t5, lo[2])
            ^ crc32c_table_lookup(t4, lo[3])
            ^ crc32c_table_lookup(t3, b4)
            ^ crc32c_table_lookup(t2, b5)
            ^ crc32c_table_lookup(t1, b6)
            ^ crc32c_table_lookup(t0, b7);
    }
    for &b in remainder {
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

/// Serializes `value` into a 16-byte aligned `rkyv 0.8.18` buffer.
///
/// # Errors
///
/// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
pub fn rkyv_to_aligned_bytes<T>(value: &T) -> Result<AlignedVec<16>, ExExCoreError>
where
    T: for<'a> RkyvSerialize<HighSerializer<AlignedVec<16>, ArenaHandle<'a>, RkyvError>>,
{
    rkyv::to_bytes::<RkyvError>(value)
        .map_err(|err| ExExCoreError::Bytecheck(format!("rkyv serialize failed: {err}")))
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
            return Err(ExExCoreError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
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

/// Safe-Rust Unix domain socket listener enforcing `0600` socket file permissions and Linux
/// `SO_PEERCRED` peer UID verification (`SPEC-14 §3.6 & §4.1`, `SPEC-15 §5.4`).
#[derive(Debug)]
pub struct SecureUdsListener {
    listener: UnixListener,
    socket_path: PathBuf,
    allowlist: PeerUidAllowlist,
}

impl SecureUdsListener {
    /// Binds a Unix domain socket at `socket_path`, refuses pre-existing symlinks, applies strict
    /// `0600` (`rw-------`) filesystem permissions, and prepares `SO_PEERCRED` verification.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::IpcFraming`] if `socket_path` is a symlink or if post-chmod
    /// permissions do not match `0600`, or [`ExExCoreError::Io`] on filesystem/socket errors.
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

        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(ExExCoreError::IpcFraming(format!(
                    "refusing to bind UDS over symlink {}",
                    path.display()
                )));
            }
            fs::remove_file(&path)?;
        }

        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            let _ = fs::remove_file(&path);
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

    /// Explicitly removes the bound Unix socket file from the filesystem.
    pub fn cleanup_socket(&self) {
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for SecureUdsListener {
    fn drop(&mut self) {
        self.cleanup_socket();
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
        let bulk = Arc::new(BulkLaneState {
            capacity: b_cap,
            queue: Mutex::new(VecDeque::with_capacity(b_cap.min(1_024))),
            notify: Notify::new(),
            coalesced_total: AtomicU64::new(0),
        });
        let sender = DualLaneSender {
            priority_tx,
            priority_capacity: p_cap,
            bulk: Arc::clone(&bulk),
        };
        let receiver = DualLaneReceiver {
            priority_rx,
            priority_capacity: p_cap,
            bulk,
        };
        (sender, receiver)
    }
}

/// Producer handle for [`DualLaneChannel`].
///
/// `lane_id = 0` (`send_priority` / `try_send_priority`) NEVER drops items; `lane_id = 1`
/// (`send_bulk`) coalesces the oldest buffered item when lagging (`W9252`) and never blocks the
/// producer or stalls `lane_id = 0`.
#[derive(Debug)]
pub struct DualLaneSender<P, B> {
    priority_tx: mpsc::Sender<P>,
    priority_capacity: usize,
    bulk: Arc<BulkLaneState<B>>,
}

impl<P, B> DualLaneSender<P, B> {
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

/// Consumer handle for [`DualLaneChannel`]. Always drains `lane_id = 0` strictly ahead of
/// `lane_id = 1`.
#[derive(Debug)]
pub struct DualLaneReceiver<P, B> {
    priority_rx: mpsc::Receiver<P>,
    priority_capacity: usize,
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

    /// Attempts to receive the next available item without awaiting, strictly preferring
    /// `lane_id = 0` over `lane_id = 1`.
    pub fn try_recv(&mut self) -> Option<DualLaneItem<P, B>> {
        Self::try_recv_split(&mut self.priority_rx, &self.bulk)
    }

    fn try_recv_split(
        priority_rx: &mut mpsc::Receiver<P>,
        bulk: &BulkLaneState<B>,
    ) -> Option<DualLaneItem<P, B>> {
        if let Ok(prio) = priority_rx.try_recv() {
            return Some(DualLaneItem::Priority(prio));
        }
        let bulk_item = bulk.queue.lock().pop_front();
        bulk_item.map(DualLaneItem::Bulk)
    }

    /// Receives the next available item, strictly prioritizing `lane_id = 0` over `lane_id = 1`.
    /// Returns `None` once all senders have been dropped and both lanes are completely drained.
    pub async fn recv(&mut self) -> Option<DualLaneItem<P, B>> {
        loop {
            if let Some(item) = Self::try_recv_split(&mut self.priority_rx, &self.bulk) {
                return Some(item);
            }
            if self.priority_rx.is_closed() {
                return Self::try_recv_split(&mut self.priority_rx, &self.bulk);
            }

            let notified = self.bulk.notify.notified();
            tokio::pin!(notified);
            // Register wake interest before re-checking bulk queue to prevent lost wakeups.
            notified.as_mut().enable();
            if let Some(item) = Self::try_recv_split(&mut self.priority_rx, &self.bulk) {
                return Some(item);
            }

            tokio::select! {
                biased;
                maybe_prio = self.priority_rx.recv() => {
                    match maybe_prio {
                        Some(prio) => return Some(DualLaneItem::Priority(prio)),
                        None => return Self::try_recv_split(&mut self.priority_rx, &self.bulk),
                    }
                }
                () = notified => {
                    if let Some(item) = Self::try_recv_split(&mut self.priority_rx, &self.bulk) {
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
