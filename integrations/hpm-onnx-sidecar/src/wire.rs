//! `HPMX` UDS framing, pure-Rust Castagnoli CRC32C, and `rkyv 0.8.18` fixed-layout wire types.
//!
//! All constants and `rkyv` structs in this module define the canonical byte-for-byte wire
//! contract shared between `crates/hpm-exex-core` (`SPEC-14` / `SPEC-15`) and the isolated
//! `integrations/hpm-onnx-sidecar` daemon.

use rkyv::rancor::Error as RkyvError;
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

/// Compile-time Castagnoli CRC32C lookup table (zero external crates, zero `unsafe`).
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i: usize = 0;
    while i < 256 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "loop invariant guarantees i < 256 fits in u32"
        )]
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_CASTAGNOLI_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "const loop invariant guarantees i < 256 within [u32; 256]"
        )]
        {
            table[i] = crc;
        }
        i += 1;
    }
    table
};

/// Computes the standard Castagnoli CRC32C checksum (RFC 3720 / iSCSI) over `bytes`.
///
/// Verified against canonical test vector `crc32c(b"123456789") == 0xE306_9283`.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        let low = crc.to_le_bytes()[0];
        let idx = usize::from(low ^ b);
        if let Some(&entry) = CRC32C_TABLE.get(idx) {
            crc = (crc >> 8) ^ entry;
        }
    }
    !crc
}

/// Encodes raw bytes into a static dual-window token buffer `[head || TRUNC_SEP || tail]`
/// right-padded with [`BYTE_VOCAB_PAD`] (`256`), per `SPEC-14 §4.2`.
pub fn dual_window_encode_into(raw: &[u8], head_len: usize, dst: &mut [u16]) {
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
    if let Some(sep_slot) = dst.get_mut(clamped_head) {
        *sep_slot = BYTE_VOCAB_TRUNC_SEP;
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
    let mut header_buf = [0u8; HPMX_HEADER_LEN];
    let first = reader.read(&mut header_buf[..1]).await?;
    if first == 0 {
        return Err(SidecarError::PeerClosed);
    }
    reader
        .read_exact(&mut header_buf[1..])
        .await
        .map_err(|err| SidecarError::Framing(format!("truncated HPMX header: {err}")))?;

    let header = HpmxHeader::decode(&header_buf)?;
    let len = usize::try_from(header.payload_len)
        .map_err(|_| SidecarError::Framing("payload_len overflows usize".to_owned()))?;

    let mut payload = AlignedVec::<16>::with_capacity(len);
    payload.resize(len, 0u8);
    reader
        .read_exact(payload.as_mut_slice())
        .await
        .map_err(|err| SidecarError::Framing(format!("truncated HPMX payload: {err}")))?;

    let actual_crc = crc32c(payload.as_slice());
    if actual_crc != header.crc32c {
        return Err(SidecarError::Framing(format!(
            "CRC32C mismatch: header=0x{:08x}, computed=0x{:08x}",
            header.crc32c, actual_crc
        )));
    }

    Ok(HpmxFrame { header, payload })
}

/// Encodes and writes one complete `HPMX` frame (`header || payload`) to `writer` and flushes.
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
    writer.write_all(&header_bytes).await?;
    writer.write_all(payload).await?;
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
        rkyv::to_bytes::<RkyvError>(self)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize TierA: {err}")))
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
        rkyv::to_bytes::<RkyvError>(self)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize TierB: {err}")))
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
        rkyv::to_bytes::<RkyvError>(self)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize OnnxVerdict: {err}")))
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
        rkyv::to_bytes::<RkyvError>(self)
            .map_err(|err| SidecarError::Bytecheck(format!("serialize SidecarError: {err}")))
    }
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
    let archived = rkyv::access::<ArchivedTierAInferenceRequest, RkyvError>(payload.as_slice())
        .map_err(|err| SidecarError::Bytecheck(format!("TierA bytecheck failed: {err}")))?;

    for &tok in &archived.calldata_tokens {
        let v = tok.to_native();
        if v >= BYTE_VOCAB_SIZE {
            return Err(SidecarError::Protocol(format!(
                "TierA calldata token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
            )));
        }
    }
    for &tok in &archived.target_code_tokens {
        let v = tok.to_native();
        if v >= BYTE_VOCAB_SIZE {
            return Err(SidecarError::Protocol(format!(
                "TierA target_code token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
            )));
        }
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
    let archived = rkyv::access::<ArchivedTierBInferenceRequest, RkyvError>(payload.as_slice())
        .map_err(|err| SidecarError::Bytecheck(format!("TierB bytecheck failed: {err}")))?;

    for frame in &archived.frame_calldata_tokens {
        for &tok in frame {
            let v = tok.to_native();
            if v >= BYTE_VOCAB_SIZE {
                return Err(SidecarError::Protocol(format!(
                    "TierB frame calldata token {v} out of vocabulary range 0..{BYTE_VOCAB_SIZE}"
                )));
            }
        }
    }
    Ok(archived)
}

/// Validates and deserializes an [`OnnxVerdict`] from an `HPMX` response payload.
///
/// # Errors
///
/// Returns [`SidecarError::Bytecheck`] on malformed `rkyv` bytes or
/// [`SidecarError::InvalidVerdict`] (`E9122`) if `sum(class_probs_bps) != 10_000`.
pub fn decode_verdict(payload: &AlignedVec<16>) -> Result<OnnxVerdict, SidecarError> {
    let archived = rkyv::access::<ArchivedOnnxVerdict, RkyvError>(payload.as_slice())
        .map_err(|err| SidecarError::Bytecheck(format!("OnnxVerdict bytecheck failed: {err}")))?;
    let verdict: OnnxVerdict = rkyv::deserialize::<OnnxVerdict, RkyvError>(archived)
        .map_err(|err| SidecarError::Bytecheck(format!("OnnxVerdict deserialize failed: {err}")))?;
    verdict.validate()?;
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_canonical_iscsi_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);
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
}
