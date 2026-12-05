//! Typed errors for `hpm-onnx-sidecar` mapped 1:1 to `SPEC-14` / `SPEC-15` `DiagCode`s.

use thiserror::Error;

/// `SPEC-14` / `SPEC-15` numeric diagnostic codes carried in wire error responses and logs.
pub mod diag_code {
    /// `E9007`: `ExExIpcFramingOrBytecheckError` — bad magic, wire version, length, CRC32C, or `rkyv` bytecheck.
    pub const E9007_IPC_FRAMING_OR_BYTECHECK: u16 = 9007;
    /// `E9120`: `SentinelOnnxSidecarProtocolError` — unknown lane, bad flags, out-of-vocab token, or inference error.
    pub const E9120_ONNX_PROTOCOL_ERROR: u16 = 9120;
    /// `E9121`: `SentinelOnnxManifestMismatch` — SHA-256 mismatch, invalid manifest schema, or golden/engine parity failure.
    pub const E9121_ONNX_MANIFEST_MISMATCH: u16 = 9121;
    /// `E9122`: `SentinelOnnxInvalidVerdict` — non-finite logits or probability sum != `10_000` bps.
    pub const E9122_ONNX_INVALID_VERDICT: u16 = 9122;
}

/// Errors produced by `hpm-onnx-sidecar` startup verification, framing, inference, and UDS serving.
#[derive(Debug, Error)]
pub enum SidecarError {
    /// `E9007`: Malformed `HPMX` header, bad magic, unsupported wire version, invalid length, or CRC32C mismatch.
    #[error("[E9007] HPMX framing error: {0}")]
    Framing(String),

    /// `E9007`: `rkyv` `bytecheck` validation failure on incoming payload.
    #[error("[E9007] rkyv bytecheck error: {0}")]
    Bytecheck(String),

    /// `E9120`: Protocol-level violation (unknown lane, reserved flags, out-of-range token ID, or unauthorized peer UID).
    #[error("[E9120] ONNX sidecar protocol error: {0}")]
    Protocol(String),

    /// `E9121`: Fail-closed manifest schema, SHA-256 digest, golden-vector, or dual-engine parity mismatch.
    #[error("[E9121] ONNX manifest / integrity verification failed: {0}")]
    ManifestMismatch(String),

    /// `E9122`: Invalid model output (non-finite logits, invalid tensor shape, or quantized sum != `10_000` bps).
    #[error("[E9122] invalid ONNX verdict: {0}")]
    InvalidVerdict(String),

    /// Runtime execution error from `tract-onnx` or `ort` inference session.
    #[error("[E9120] ONNX engine runtime error: {0}")]
    Engine(String),

    /// I/O error reading manifests, models, or Unix domain sockets.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Clean EOF from peer on Unix domain socket.
    #[error("peer closed connection cleanly")]
    PeerClosed,
}

impl SidecarError {
    /// Returns the numeric `SPEC-14` / `SPEC-15` diagnostic code for wire responses.
    pub const fn diag_code(&self) -> u16 {
        match self {
            Self::Framing(_) | Self::Bytecheck(_) => diag_code::E9007_IPC_FRAMING_OR_BYTECHECK,
            Self::Protocol(_) | Self::Engine(_) | Self::Io(_) | Self::PeerClosed => {
                diag_code::E9120_ONNX_PROTOCOL_ERROR
            }
            Self::ManifestMismatch(_) => diag_code::E9121_ONNX_MANIFEST_MISMATCH,
            Self::InvalidVerdict(_) => diag_code::E9122_ONNX_INVALID_VERDICT,
        }
    }

    /// Returns `true` when framing is desynchronized and the server must close the peer stream.
    pub const fn requires_disconnect(&self) -> bool {
        matches!(
            self,
            Self::Framing(_) | Self::Bytecheck(_) | Self::Io(_) | Self::PeerClosed
        )
    }
}
