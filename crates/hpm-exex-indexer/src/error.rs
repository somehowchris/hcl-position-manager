//! Typed error and warning taxonomy for `hpm-exex-indexer` (`SPEC-15 §5.5`, `ADR-030`).
//!
//! Maps every `ExEx` #2 indexing, slot-decoding, discovery, undo-WAL, snapshot-validation,
//! bootstrap, and bridge-risk failure cleanly to canonical [`DiagCode`] entries
//! (`E9001..=E9007`, `E9201..=E9207`, and warnings `W9250..=W9253`).

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, DiagCode, DomainError};
use hpm_exex_core::ExExCoreError;
use hpm_pool_state::PoolStateError;
use hpm_sim::SimError;

/// Canonical error enum returned by `hpm-exex-indexer` extraction, discovery, materialization,
/// bridge/protocol indexing, WAL persistence, publication, and single-writer actor operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExExIndexerError {
    /// Durable `ExEx` WAL or checkpoint archive is corrupt or unreadable (`E9001`).
    #[error("[E9001] ExEx indexer WAL or checkpoint corrupt: {0}")]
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

    /// Canonical block parent hash, block height, or chain does not continue the committed
    /// checkpoint (`E9003`).
    #[error(
        "[E9003] overlay/checkpoint continuity mismatch on {chain}: expected block {expected_block} (parent {expected_parent}), observed block {observed_block} (parent {observed_parent})"
    )]
    OverlayPinContinuityMismatch {
        /// Active chain of the indexer actor.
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

    /// Local `HPMX` IPC frame or `rkyv` `bytecheck` validation failed (`E9007`).
    #[error("[E9007] ExEx indexer IPC framing or bytecheck error: {0}")]
    IpcFramingOrBytecheck(String),

    /// Direct Tier-A storage-slot decoder drifted from Tier-B local `evm2` view cross-check and
    /// permanently switched `(address, codehash)` to `SlotLayoutKind::LocalViewFallback` (`E9201`).
    #[error(
        "[E9201] slot decoder drift detected for {address} (codehash {codehash}); failed over to Tier-B local view: {detail}"
    )]
    SlotDecoderDrift {
        /// Contract address whose slot decoder drifted.
        address: Address,
        /// Verified implementation codehash permanently disabled for Tier-A decoding.
        codehash: B256,
        /// Exact mismatch detail between Tier-A and Tier-B values.
        detail: String,
    },

    /// Required Channel-3 selective `evm2` deep-call trace failed on a watched target (`E9202`).
    #[error("[E9202] selective Channel-3 trace failed for tx {tx_hash}: {detail}")]
    SelectiveTraceRequiredTargetFailed {
        /// Transaction hash that failed selective replay.
        tx_hash: B256,
        /// Failure reason from local `evm2` replay.
        detail: String,
    },

    /// Protocol factory creation log payload could not be decoded cleanly (`E9203`).
    #[error("[E9203] factory creation log corrupt at {address} (tx {tx_hash}): {detail}")]
    FactoryCreationLogCorrupt {
        /// Emitting factory or singleton address.
        address: Address,
        /// Transaction hash carrying the malformed log.
        tx_hash: B256,
        /// Exact ABI decoding error detail.
        detail: String,
    },

    /// Required auxiliary undo delta row is missing for a committed block in the `ExEx` journal
    /// (`E9204`, `AuxDeltaPresencePolicy::RequirePresent`).
    #[error(
        "[E9204] missing required undo journal auxiliary delta on {chain} block {block_number}"
    )]
    UndoJournalAuxDeltaMissing {
        /// Affected chain.
        chain: Chain,
        /// Block height missing its atomic auxiliary undo record.
        block_number: u64,
    },

    /// Candidate `PoolSnapshot` v8 failed pre-publication invariant validation (`E9205`).
    #[error("[E9205] PoolSnapshot v8 invariant violation: {0}")]
    PoolSnapshotV8InvariantViolation(String),

    /// Bootstrap snapshot block hash or state root mismatched the local execution node (`E9206`).
    #[error(
        "[E9206] backfill bootstrap state root mismatch on {chain} block {block_number}: expected {expected}, observed {observed}"
    )]
    BackfillBootstrapStateRootMismatch {
        /// Affected chain.
        chain: Chain,
        /// Bootstrap block height.
        block_number: u64,
        /// Expected canonical state root or block hash from the local node.
        expected: B256,
        /// Observed bootstrap state root or block hash.
        observed: B256,
    },

    /// Critical bridge pause, ISM change, ARM curse, or disputed root anomaly detected (`E9207`).
    #[error(
        "[E9207] bridge critical risk anomaly (protocol_tag={protocol_tag}, contract={contract}): {detail}"
    )]
    BridgeCriticalRiskAnomaly {
        /// Encoded bridge protocol identifier tag.
        protocol_tag: u8,
        /// Affected bridge contract address.
        contract: Address,
        /// Human-readable anomaly detail.
        detail: String,
    },

    /// Underlying `hpm-exex-core` error.
    #[error("ExEx core error: {0}")]
    Core(#[from] ExExCoreError),

    /// Underlying `hpm-pool-state` error.
    #[error("pool-state error: {0}")]
    PoolState(#[from] PoolStateError),

    /// Underlying `hpm-sim` local `evm2` execution or state-reader error.
    #[error("simulation error: {0}")]
    Simulation(#[from] SimError),

    /// Underlying `hpm-domain` validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    /// Underlying filesystem or transport I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ExExIndexerError {
    /// Maps this error to its canonical HPM [`DiagCode`] (`E9001..=E9007`, `E9201..=E9207`).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::WalOrCheckpointCorrupt(_) | Self::Domain(_) | Self::Io(_) => DiagCode::E9001,
            Self::ReorgDepthExceeded { .. } => DiagCode::E9002,
            Self::OverlayPinContinuityMismatch { .. } => DiagCode::E9003,
            Self::NitroFeedSequenceGapOrDisconnect(_) => DiagCode::E9004,
            Self::FinishedHeightStalled { .. } => DiagCode::E9005,
            Self::NitroFeedSignatureInvalid(_) => DiagCode::E9006,
            Self::IpcFramingOrBytecheck(_) => DiagCode::E9007,
            Self::SlotDecoderDrift { .. } => DiagCode::E9201,
            Self::SelectiveTraceRequiredTargetFailed { .. } => DiagCode::E9202,
            Self::FactoryCreationLogCorrupt { .. } => DiagCode::E9203,
            Self::UndoJournalAuxDeltaMissing { .. } => DiagCode::E9204,
            Self::PoolSnapshotV8InvariantViolation(_) | Self::PoolState(_) => DiagCode::E9205,
            Self::BackfillBootstrapStateRootMismatch { .. } => DiagCode::E9206,
            Self::BridgeCriticalRiskAnomaly { .. } => DiagCode::E9207,
            Self::Core(err) => err.diag_code(),
            Self::Simulation(err) => err.diag_code(),
        }
    }
}

/// Structured non-blocking warnings emitted by `hpm-exex-indexer` (`SPEC-15 §5.5`: `W9250..=W9253`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-variant SPEC-15 §5.5 warning taxonomy (W9250..=W9253)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExExIndexerWarning {
    /// Newly deployed contract matched a heuristic pool fingerprint and was quarantined under
    /// `DiscoveryTrustTier::UnverifiedHeuristic`, excluded from `PoolBitmaps::active_pools`
    /// (`W9250`).
    UnknownContractQuarantinedHeuristic {
        /// Newly deployed contract address.
        address: Address,
        /// Runtime bytecode keccak256 hash.
        codehash: B256,
    },
    /// Channel-3 selective `evm2` trace budget was exceeded; lower-priority traces were shed while
    /// retaining 100% exact end-of-block state from Channel 2 + Tier-B views (`W9251`).
    SelectiveTraceBudgetTrimmed {
        /// Block height where shedding occurred.
        block_number: u64,
        /// Total Channel-3 candidate transactions before trimming.
        total_candidates: usize,
        /// Number of highest-priority transactions admitted for replay.
        admitted: usize,
        /// Number of lower-priority candidates trimmed.
        trimmed: usize,
    },
    /// Slow IPC subscriber lagged on `lane_id = 1`; intermediate bulk snapshot/delta notifications
    /// were coalesced while `lane_id = 0` stayed non-droppable (`W9252`).
    SlowIpcSubscriberCoalesced {
        /// Cumulative coalesced bulk-lane count observed on the subscriber channel.
        total_coalesced: u64,
    },
    /// Local node lacks historical receipts for cold start; fell back to local `erpc` bootstrap
    /// (`W9253`).
    PrunedNodeErpcBootstrapFallback {
        /// Affected chain.
        chain: Chain,
        /// Reason for falling back to local `erpc`.
        reason: String,
    },
}

impl ExExIndexerWarning {
    /// Maps this warning to its canonical HPM [`DiagCode`] (`W9250..=W9253`).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::UnknownContractQuarantinedHeuristic { .. } => DiagCode::W9250,
            Self::SelectiveTraceBudgetTrimmed { .. } => DiagCode::W9251,
            Self::SlowIpcSubscriberCoalesced { .. } => DiagCode::W9252,
            Self::PrunedNodeErpcBootstrapFallback { .. } => DiagCode::W9253,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive diagnostic-code table test covering all 14 E90xx/E92xx errors and 4 W925x warnings"
    )]
    fn errors_and_warnings_map_to_canonical_v21_diag_codes() {
        let error_cases: [(ExExIndexerError, DiagCode); 14] = [
            (
                ExExIndexerError::WalOrCheckpointCorrupt("corrupt".to_owned()),
                DiagCode::E9001,
            ),
            (
                ExExIndexerError::ReorgDepthExceeded {
                    requested_depth: 300,
                    max_depth: 256,
                },
                DiagCode::E9002,
            ),
            (
                ExExIndexerError::OverlayPinContinuityMismatch {
                    chain: Chain::Base,
                    expected_block: 10,
                    observed_block: 11,
                    expected_parent: B256::ZERO,
                    observed_parent: B256::repeat_byte(1),
                },
                DiagCode::E9003,
            ),
            (
                ExExIndexerError::NitroFeedSequenceGapOrDisconnect("gap".to_owned()),
                DiagCode::E9004,
            ),
            (
                ExExIndexerError::FinishedHeightStalled {
                    chain: Chain::EthereumMainnet,
                    finished_height: 10,
                    chain_tip: 30,
                },
                DiagCode::E9005,
            ),
            (
                ExExIndexerError::NitroFeedSignatureInvalid("bad sig".to_owned()),
                DiagCode::E9006,
            ),
            (
                ExExIndexerError::IpcFramingOrBytecheck("bad crc".to_owned()),
                DiagCode::E9007,
            ),
            (
                ExExIndexerError::SlotDecoderDrift {
                    address: Address::repeat_byte(0x11),
                    codehash: B256::repeat_byte(0x22),
                    detail: "reserve mismatch".to_owned(),
                },
                DiagCode::E9201,
            ),
            (
                ExExIndexerError::SelectiveTraceRequiredTargetFailed {
                    tx_hash: B256::repeat_byte(0x33),
                    detail: "missing witness".to_owned(),
                },
                DiagCode::E9202,
            ),
            (
                ExExIndexerError::FactoryCreationLogCorrupt {
                    address: Address::repeat_byte(0x44),
                    tx_hash: B256::repeat_byte(0x55),
                    detail: "short payload".to_owned(),
                },
                DiagCode::E9203,
            ),
            (
                ExExIndexerError::UndoJournalAuxDeltaMissing {
                    chain: Chain::Base,
                    block_number: 500,
                },
                DiagCode::E9204,
            ),
            (
                ExExIndexerError::PoolSnapshotV8InvariantViolation("bad csr".to_owned()),
                DiagCode::E9205,
            ),
            (
                ExExIndexerError::BackfillBootstrapStateRootMismatch {
                    chain: Chain::Optimism,
                    block_number: 99,
                    expected: B256::repeat_byte(0xAA),
                    observed: B256::repeat_byte(0xBB),
                },
                DiagCode::E9206,
            ),
            (
                ExExIndexerError::BridgeCriticalRiskAnomaly {
                    protocol_tag: 0,
                    contract: Address::repeat_byte(0x66),
                    detail: "paused".to_owned(),
                },
                DiagCode::E9207,
            ),
        ];

        for (err, expected) in error_cases {
            assert_eq!(err.diag_code(), expected, "error diag mismatch for {err}");
        }

        let warning_cases: [(ExExIndexerWarning, DiagCode); 4] = [
            (
                ExExIndexerWarning::UnknownContractQuarantinedHeuristic {
                    address: Address::repeat_byte(0x77),
                    codehash: B256::repeat_byte(0x88),
                },
                DiagCode::W9250,
            ),
            (
                ExExIndexerWarning::SelectiveTraceBudgetTrimmed {
                    block_number: 100,
                    total_candidates: 40,
                    admitted: 32,
                    trimmed: 8,
                },
                DiagCode::W9251,
            ),
            (
                ExExIndexerWarning::SlowIpcSubscriberCoalesced { total_coalesced: 3 },
                DiagCode::W9252,
            ),
            (
                ExExIndexerWarning::PrunedNodeErpcBootstrapFallback {
                    chain: Chain::ArbitrumOne,
                    reason: "pruned receipts".to_owned(),
                },
                DiagCode::W9253,
            ),
        ];

        for (warning, expected) in warning_cases {
            assert_eq!(warning.diag_code(), expected, "warning diag mismatch");
        }
    }
}
