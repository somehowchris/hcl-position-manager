//! Typed error taxonomy for `hpm-nitro-adapter` (`ADR-030`, `SPEC-14 §5.4`, `SPEC-15 §5.5`).
//!
//! Maps every Arbitrum Nitro sequencer feed continuity, signature, decoding, endpoint-policy,
//! and local JSON-RPC reconciliation failure cleanly to canonical [`DiagCode`] entries
//! (`E9003`, `E9004`, `E9006`, `E9007`).

use alloy_primitives::B256;
use hpm_domain::{Chain, DiagCode};
use hpm_exex_core::ExExCoreError;

/// Concrete error enum returned by `hpm-nitro-adapter` decoding, `WebSocket` feed, and canonical
/// reconciliation operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NitroAdapterError {
    /// Canonical block height, parent hash, receipt block hash, or reorg ancestry violated
    /// Layer-0 continuity (`E9003`).
    #[error(
        "[E9003] Nitro canonical continuity mismatch on {chain}: expected block {expected_block} (parent {expected_parent}), observed block {observed_block} (parent {observed_parent})"
    )]
    ContinuityMismatch {
        /// Affected chain (`Chain::ArbitrumOne`).
        chain: Chain,
        /// Expected canonical block height.
        expected_block: u64,
        /// Observed block height.
        observed_block: u64,
        /// Expected canonical parent block hash.
        expected_parent: B256,
        /// Observed parent block hash.
        observed_parent: B256,
    },

    /// Nitro sequencer feed message sequence number skipped or regressed (`E9004`).
    #[error(
        "[E9004] Nitro sequencer feed sequence gap: expected sequence {expected}, observed {observed}"
    )]
    SequenceGap {
        /// Next contiguous sequence number expected by the tracker.
        expected: u64,
        /// Sequence number observed in the incoming `BroadcastFeedMessage`.
        observed: u64,
    },

    /// Nitro `delayedMessagesRead` counter regressed relative to a prior sequencer message
    /// (`E9004`).
    #[error(
        "[E9004] Nitro delayed L1->L2 inbox counter regressed: previous {previous}, observed {observed}"
    )]
    DelayedMessagesRegression {
        /// Previously observed monotonic `delayedMessagesRead` count.
        previous: u64,
        /// Smaller `delayedMessagesRead` value observed in a newer message.
        observed: u64,
    },

    /// Self-hosted Nitro `WebSocket` relay connection failed, timed out, or disconnected (`E9004`).
    #[error("[E9004] Nitro sequencer feed transport error: {0}")]
    FeedTransport(String),

    /// Rejected non-local, malformed, or banned third-party Nitro feed/RPC endpoint (`E9004`).
    #[error("[E9004] disallowed Nitro endpoint {endpoint}: {reason}")]
    DisallowedEndpoint {
        /// Credential-redacted endpoint URL.
        endpoint: String,
        /// Fail-closed policy rejection reason.
        reason: String,
    },

    /// Nitro sequencer feed ECDSA signature was missing, malformed, malleable, or failed signer
    /// recovery (`E9006`).
    #[error("[E9006] Nitro sequencer feed signature invalid: {0}")]
    InvalidSignature(String),

    /// Broadcast Feed v2 JSON frame, base64 payload, Brotli stream, `l2Msg` encoding, or local
    /// JSON-RPC payload failed validation (`E9007`).
    #[error("[E9007] Nitro payload decode error: {0}")]
    Decode(String),

    /// Bounded Brotli decompression exceeded the configured safety cap (`E9007`).
    #[error("[E9007] Nitro Brotli payload exceeded maximum decompressed size of {max_bytes} bytes")]
    DecompressionLimitExceeded {
        /// Configured maximum permitted decompressed payload size in bytes.
        max_bytes: usize,
    },

    /// Local self-hosted Nitro JSON-RPC call failed at the HTTP or RPC protocol layer (`E9007`).
    #[error("[E9007] local Nitro JSON-RPC '{method}' failed: {detail}")]
    RpcTransport {
        /// JSON-RPC method name invoked against the local Nitro node.
        method: &'static str,
        /// Sanitized transport or JSON-RPC error detail.
        detail: String,
    },

    /// Underlying `hpm-exex-core` error.
    #[error("ExEx core error: {0}")]
    Core(#[from] ExExCoreError),
}

impl NitroAdapterError {
    /// Maps this error to its canonical HPM [`DiagCode`] (`E9003`, `E9004`, `E9006`, or `E9007`).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::ContinuityMismatch { .. } => DiagCode::E9003,
            Self::SequenceGap { .. }
            | Self::DelayedMessagesRegression { .. }
            | Self::FeedTransport(_)
            | Self::DisallowedEndpoint { .. } => DiagCode::E9004,
            Self::InvalidSignature(_) => DiagCode::E9006,
            Self::Decode(_)
            | Self::DecompressionLimitExceeded { .. }
            | Self::RpcTransport { .. } => DiagCode::E9007,
            Self::Core(err) => err.diag_code(),
        }
    }

    /// Returns `true` when the feed loop may recover via bounded backoff reconnect and canonical
    /// reconciliation (`E9004` sequence gaps and transient disconnects).
    ///
    /// Invalid sequencer signatures (`E9006`), disallowed endpoints (`ADR-001`), malformed
    /// frames, decompression bombs, and continuity mismatches NEVER silently reconnect.
    #[must_use]
    pub const fn is_reconnectable(&self) -> bool {
        matches!(self, Self::SequenceGap { .. } | Self::FeedTransport(_))
    }

    /// Returns `true` iff this error represents a fail-closed `E9006` sequencer signature failure.
    #[must_use]
    pub const fn is_signature_failure(&self) -> bool {
        matches!(self, Self::InvalidSignature(_))
    }

    /// Converts this adapter error into a matching [`ExExCoreError`] preserving exact diagnostic
    /// code semantics across the `hpm-exex-core` boundary.
    #[must_use]
    pub fn into_exex_core_error(self) -> ExExCoreError {
        match self {
            Self::ContinuityMismatch {
                chain,
                expected_block,
                observed_block,
                expected_parent,
                observed_parent,
            } => ExExCoreError::OverlayPinContinuityMismatch {
                chain,
                expected_block,
                observed_block,
                expected_parent,
                observed_parent,
            },
            Self::SequenceGap { .. }
            | Self::DelayedMessagesRegression { .. }
            | Self::FeedTransport(_)
            | Self::DisallowedEndpoint { .. } => {
                ExExCoreError::NitroFeedSequenceGapOrDisconnect(self.to_string())
            }
            Self::InvalidSignature(detail) => ExExCoreError::NitroFeedSignatureInvalid(detail),
            Self::Decode(_)
            | Self::DecompressionLimitExceeded { .. }
            | Self::RpcTransport { .. } => ExExCoreError::IpcFraming(self.to_string()),
            Self::Core(err) => err,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nitro_error_variants_map_to_canonical_diag_codes() {
        let continuity = NitroAdapterError::ContinuityMismatch {
            chain: Chain::ArbitrumOne,
            expected_block: 101,
            observed_block: 105,
            expected_parent: B256::repeat_byte(0x11),
            observed_parent: B256::repeat_byte(0x22),
        };
        assert_eq!(continuity.diag_code(), DiagCode::E9003);
        assert!(!continuity.is_reconnectable());
        assert_eq!(
            continuity.into_exex_core_error().diag_code(),
            DiagCode::E9003
        );

        let gap = NitroAdapterError::SequenceGap {
            expected: 10,
            observed: 12,
        };
        assert_eq!(gap.diag_code(), DiagCode::E9004);
        assert!(gap.is_reconnectable());
        assert_eq!(gap.into_exex_core_error().diag_code(), DiagCode::E9004);

        let reg = NitroAdapterError::DelayedMessagesRegression {
            previous: 50,
            observed: 49,
        };
        assert_eq!(reg.diag_code(), DiagCode::E9004);
        assert!(!reg.is_reconnectable());

        let sig = NitroAdapterError::InvalidSignature("bad recovery id".to_owned());
        assert_eq!(sig.diag_code(), DiagCode::E9006);
        assert!(sig.is_signature_failure());
        assert!(!sig.is_reconnectable());
        assert_eq!(sig.into_exex_core_error().diag_code(), DiagCode::E9006);

        let dec = NitroAdapterError::Decode("truncated batch".to_owned());
        assert_eq!(dec.diag_code(), DiagCode::E9007);
        assert!(!dec.is_reconnectable());
        assert_eq!(dec.into_exex_core_error().diag_code(), DiagCode::E9007);

        let bomb = NitroAdapterError::DecompressionLimitExceeded { max_bytes: 1024 };
        assert_eq!(bomb.diag_code(), DiagCode::E9007);
        assert!(!bomb.is_reconnectable());

        let rpc = NitroAdapterError::RpcTransport {
            method: "debug_traceBlockByHash",
            detail: "connection refused".to_owned(),
        };
        assert_eq!(rpc.diag_code(), DiagCode::E9007);
    }
}
