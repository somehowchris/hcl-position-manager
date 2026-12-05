//! Typed error and warning taxonomy for `hpm-exex-core` (`ADR-030`, `SPEC-14 §5.4`, `SPEC-15 §5.5`).
//!
//! Maps every shared `ExEx` core, IPC framing, ONNX wire, and guardian-authentication failure
//! cleanly to canonical [`DiagCode`] entries (`E9001..=E9007`, `E9120..=E9122`, `E9130`) without
//! opaque error wrappers or panics.

use alloy_primitives::B256;
use hpm_domain::{Chain, DiagCode, DomainError};
use hpm_sim::SimError;

/// Canonical error enum returned by `hpm-exex-core` overlay, checkpoint, IPC, ONNX wire, and
/// guardian wire operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExExCoreError {
    /// Durable `ExEx` WAL or checkpoint archive is corrupt or unreadable (`E9001`).
    #[error("[E9001] ExEx WAL or checkpoint corrupt: {0}")]
    WalOrCheckpointCorrupt(String),

    /// Canonical chain reorganization depth exceeded retained undo history (`E9002`).
    #[error(
        "[E9002] canonical reorg depth {requested_depth} exceeds retained undo depth {max_depth}"
    )]
    ReorgDepthExceeded {
        /// Requested rollback depth in blocks.
        requested_depth: u64,
        /// Configured retained undo depth ceiling.
        max_depth: u64,
    },

    /// Canonical block parent hash, block height, or chain does not continue the active
    /// [`crate::feed::OverlayPin`] (`E9003`).
    #[error(
        "[E9003] overlay pin continuity mismatch on {chain}: expected block {expected_block} (parent {expected_parent}), observed block {observed_block} (parent {observed_parent})"
    )]
    OverlayPinContinuityMismatch {
        /// Active chain of the overlay stack.
        chain: Chain,
        /// Expected next canonical block number.
        expected_block: u64,
        /// Observed incoming canonical block number.
        observed_block: u64,
        /// Expected canonical parent block hash.
        expected_parent: B256,
        /// Observed incoming block parent hash.
        observed_parent: B256,
    },

    /// Arbitrum Nitro sequencer feed sequence gap or transport disconnect (`E9004`).
    #[error("[E9004] Nitro sequencer feed sequence gap or disconnect: {0}")]
    NitroFeedSequenceGapOrDisconnect(String),

    /// `ExEx` durable `FinishedHeight` watermark stalled behind chain tip (`E9005`).
    #[error(
        "[E9005] ExEx FinishedHeight stalled on {chain}: finished={finished_height}, tip={chain_tip}"
    )]
    FinishedHeightStalled {
        /// Affected chain.
        chain: Chain,
        /// Last durably committed `FinishedHeight`.
        finished_height: u64,
        /// Current observed canonical chain tip height.
        chain_tip: u64,
    },

    /// Arbitrum Nitro sequencer feed message failed signature verification (`E9006`).
    #[error("[E9006] Nitro sequencer feed signature invalid: {0}")]
    NitroFeedSignatureInvalid(String),

    /// Local `HPMX` IPC frame failed magic, version, length, truncation, or Castagnoli CRC32C
    /// validation (`E9007`).
    #[error("[E9007] ExEx IPC framing error: {0}")]
    IpcFraming(String),

    /// Local IPC `rkyv 0.8.18` `bytecheck` or serialization validation failed (`E9007`).
    #[error("[E9007] ExEx IPC rkyv bytecheck error: {0}")]
    Bytecheck(String),

    /// Clean EOF reached before any bytes of the next `HPMX` header arrived.
    #[error("[E9007] ExEx IPC peer closed connection cleanly")]
    PeerClosed,

    /// ONNX inference sidecar returned a protocol, vocabulary, or lane error (`E9120`).
    #[error("[E9120] ONNX sidecar protocol error: {0}")]
    OnnxProtocol(String),

    /// ONNX model SHA-256 digest or golden-vector self-test mismatched manifest pin (`E9121`).
    #[error("[E9121] ONNX manifest or model digest mismatch: {0}")]
    OnnxManifestMismatch(String),

    /// ONNX sidecar verdict probabilities or uncertainty failed invariant validation (`E9122`).
    #[error("[E9122] ONNX invalid verdict: {0}")]
    OnnxInvalidVerdict(String),

    /// Guardian execution IPC HMAC tag, key, TTL bound, or monotonic `intent_seq` check failed
    /// (`E9130`).
    #[error("[E9130] guardian IPC authentication or replay check failed: {0}")]
    GuardianAuthFailed(String),

    /// Unix domain socket peer failed Linux `SO_PEERCRED` UID allowlist verification (`E9130`).
    #[error("[E9130] unauthorized UDS peer credentials (uid={peer_uid}, gid={peer_gid})")]
    PeerUnauthorized {
        /// Kernel-attested peer effective UID.
        peer_uid: u32,
        /// Kernel-attested peer effective GID.
        peer_gid: u32,
    },

    /// Underlying `hpm-sim` local `evm2` execution or state-reader failure.
    #[error("simulation error: {0}")]
    Simulation(#[from] SimError),

    /// Underlying `hpm-domain` validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    /// Underlying OS/socket I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ExExCoreError {
    /// Maps this error to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::WalOrCheckpointCorrupt(_) | Self::Domain(_) => DiagCode::E9001,
            Self::ReorgDepthExceeded { .. } => DiagCode::E9002,
            Self::OverlayPinContinuityMismatch { .. } => DiagCode::E9003,
            Self::NitroFeedSequenceGapOrDisconnect(_) => DiagCode::E9004,
            Self::FinishedHeightStalled { .. } => DiagCode::E9005,
            Self::NitroFeedSignatureInvalid(_) => DiagCode::E9006,
            Self::IpcFraming(_) | Self::Bytecheck(_) | Self::PeerClosed | Self::Io(_) => {
                DiagCode::E9007
            }
            Self::OnnxProtocol(_) => DiagCode::E9120,
            Self::OnnxManifestMismatch(_) => DiagCode::E9121,
            Self::OnnxInvalidVerdict(_) => DiagCode::E9122,
            Self::GuardianAuthFailed(_) | Self::PeerUnauthorized { .. } => DiagCode::E9130,
            Self::Simulation(sim_err) => sim_err.diag_code(),
        }
    }

    /// Returns `true` when an IPC server MUST immediately close the peer connection upon
    /// observing this error (framing desync, CRC32C/bytecheck corruption, auth violation, EOF, or
    /// transport I/O failure).
    #[must_use]
    pub const fn requires_disconnect(&self) -> bool {
        matches!(
            self,
            Self::IpcFraming(_)
                | Self::Bytecheck(_)
                | Self::PeerClosed
                | Self::PeerUnauthorized { .. }
                | Self::GuardianAuthFailed(_)
                | Self::Io(_)
        )
    }

    /// Returns the numeric code value (e.g. `9007`, `9120`, `9121`, `9122`, `9130`) used inside
    /// compact wire error frames such as [`crate::onnx_wire::SidecarErrorResponse`].
    #[must_use]
    pub const fn wire_code_u16(&self) -> u16 {
        match self.diag_code() {
            DiagCode::E9001 => 9001,
            DiagCode::E9002 => 9002,
            DiagCode::E9003 => 9003,
            DiagCode::E9004 => 9004,
            DiagCode::E9005 => 9005,
            DiagCode::E9006 => 9006,
            DiagCode::E9120 => 9120,
            DiagCode::E9121 => 9121,
            DiagCode::E9122 => 9122,
            DiagCode::E9130 => 9130,
            _ => 9007,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_variants_map_to_expected_diag_codes() {
        let cases: [(ExExCoreError, DiagCode, u16); 12] = [
            (
                ExExCoreError::WalOrCheckpointCorrupt("corrupt".to_owned()),
                DiagCode::E9001,
                9001,
            ),
            (
                ExExCoreError::ReorgDepthExceeded {
                    requested_depth: 300,
                    max_depth: 256,
                },
                DiagCode::E9002,
                9002,
            ),
            (
                ExExCoreError::OverlayPinContinuityMismatch {
                    chain: Chain::Base,
                    expected_block: 11,
                    observed_block: 12,
                    expected_parent: B256::ZERO,
                    observed_parent: B256::repeat_byte(1),
                },
                DiagCode::E9003,
                9003,
            ),
            (
                ExExCoreError::NitroFeedSequenceGapOrDisconnect("gap".to_owned()),
                DiagCode::E9004,
                9004,
            ),
            (
                ExExCoreError::FinishedHeightStalled {
                    chain: Chain::EthereumMainnet,
                    finished_height: 100,
                    chain_tip: 140,
                },
                DiagCode::E9005,
                9005,
            ),
            (
                ExExCoreError::NitroFeedSignatureInvalid("bad sig".to_owned()),
                DiagCode::E9006,
                9006,
            ),
            (
                ExExCoreError::IpcFraming("bad magic".to_owned()),
                DiagCode::E9007,
                9007,
            ),
            (
                ExExCoreError::Bytecheck("invalid archive".to_owned()),
                DiagCode::E9007,
                9007,
            ),
            (
                ExExCoreError::OnnxProtocol("bad lane".to_owned()),
                DiagCode::E9120,
                9120,
            ),
            (
                ExExCoreError::OnnxManifestMismatch("sha mismatch".to_owned()),
                DiagCode::E9121,
                9121,
            ),
            (
                ExExCoreError::OnnxInvalidVerdict("sum != 10000".to_owned()),
                DiagCode::E9122,
                9122,
            ),
            (
                ExExCoreError::GuardianAuthFailed("bad hmac".to_owned()),
                DiagCode::E9130,
                9130,
            ),
        ];

        for (err, expected_diag, expected_u16) in cases {
            assert_eq!(err.diag_code(), expected_diag, "diag mismatch for {err}");
            assert_eq!(
                err.wire_code_u16(),
                expected_u16,
                "wire u16 mismatch for {err}"
            );
        }

        let peer_unauth = ExExCoreError::PeerUnauthorized {
            peer_uid: 1001,
            peer_gid: 1001,
        };
        assert_eq!(peer_unauth.diag_code(), DiagCode::E9130);
        assert!(peer_unauth.requires_disconnect());
    }
}
