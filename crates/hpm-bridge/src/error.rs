//! Concrete typed error taxonomy for `hpm-bridge` (zero `anyhow`, zero panics).

use std::borrow::Cow;

use alloy_primitives::{B256, U256};
use hpm_domain::{Chain, DiagCode};
use hpm_rpc::RpcError;

use crate::adapters::BridgeProtocol;
use crate::saga::SagaState;

/// Concrete error enum for `hpm-bridge` quoting, ABI calldata building, RPC-only arrival
/// verification, and durable `redb` settlement saga operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BridgeError {
    /// No bridge corridor satisfied the request's asset, chain, fee, and latency constraints
    /// (`E6020`).
    #[error("no feasible bridge corridor from {src_chain} to {dst_chain}: {reason}")]
    NoFeasibleCorridor {
        /// Source chain.
        src_chain: Chain,
        /// Destination chain.
        dst_chain: Chain,
        /// Explanation of why all candidates were filtered out.
        reason: Cow<'static, str>,
    },
    /// Specific bridge protocol does not support the requested `(src_chain, dst_chain)` or asset.
    #[error("bridge {protocol} does not support {src_chain} -> {dst_chain}: {detail}")]
    UnsupportedCorridor {
        /// Target bridge protocol.
        protocol: BridgeProtocol,
        /// Source chain.
        src_chain: Chain,
        /// Destination chain.
        dst_chain: Chain,
        /// Static rejection detail.
        detail: &'static str,
    },
    /// Malformed or zero-value [`crate::BridgeQuoteRequest`].
    #[error("invalid bridge quote request: {0}")]
    InvalidQuoteRequest(Cow<'static, str>),
    /// Bridge quote violated canonical output, deadline, contract, or refund-semantics invariants.
    #[error("bridge quote constraint violated for {protocol}: {detail}")]
    QuoteConstraintViolated {
        /// Target bridge protocol.
        protocol: BridgeProtocol,
        /// Validation failure detail.
        detail: Cow<'static, str>,
    },
    /// Quoted fee exceeds user `max_fee_bps`.
    #[error(
        "bridge {protocol} fee {observed_bps} bps exceeds configured max_fee_bps {max_fee_bps}"
    )]
    FeeExceedsMaxBps {
        /// Target bridge protocol.
        protocol: BridgeProtocol,
        /// Ceiling-rounded quoted fee in bps.
        observed_bps: u32,
        /// Maximum allowed fee in bps.
        max_fee_bps: u16,
    },
    /// Quoted worst-case latency exceeds `max_latency_secs` (e.g., Native OP Stack 7-day
    /// withdrawal challenge window).
    #[error(
        "bridge {protocol} p95 latency {p95_secs}s exceeds configured max_latency_secs {max_latency_secs}s"
    )]
    LatencyExceedsMax {
        /// Target bridge protocol.
        protocol: BridgeProtocol,
        /// Bridge p95 settlement latency in seconds.
        p95_secs: u64,
        /// User-configured maximum latency in seconds.
        max_latency_secs: u64,
    },
    /// Attempted to record an automatic source-chain refund for an irreversible burn protocol
    /// (e.g., Circle CCTP v2, which transitions to `NeedsManualRelay` on stall).
    #[error(
        "bridge {0} performs an irreversible burn and NEVER supports automatic source refunds; use NeedsManualRelay"
    )]
    ProtocolDoesNotSupportAutomaticRefund(BridgeProtocol),
    /// Onchain RPC arrival or refund verification failed closed.
    #[error("RPC arrival verification failed for {protocol}: {detail}")]
    ArrivalVerificationFailed {
        /// Target bridge protocol.
        protocol: BridgeProtocol,
        /// Failure detail.
        detail: Cow<'static, str>,
    },
    /// Destination block hash was evicted by a chain reorg during verification.
    #[error(
        "destination chain reorg detected on {chain}: expected {expected_block_hash}, observed {observed_block_hash}"
    )]
    DestinationReorgDetected {
        /// Destination chain.
        chain: Chain,
        /// Expected canonical block hash.
        expected_block_hash: B256,
        /// Live block hash returned by RPC.
        observed_block_hash: B256,
    },
    /// ABI log or view return decoding failure.
    #[error("ABI decode failed for {protocol}: {detail}")]
    AbiDecode {
        /// Bridge protocol.
        protocol: BridgeProtocol,
        /// Decode failure detail.
        detail: Cow<'static, str>,
    },
    /// Referenced saga ID does not exist in `CrossChainSagaStore`.
    #[error("cross-chain saga {0} not found")]
    SagaNotFound(B256),
    /// Attempted to create a saga with an already-persisted `saga_id`.
    #[error("cross-chain saga {0} already exists")]
    SagaAlreadyExists(B256),
    /// Illegal state machine transition rejected by TLA+ invariant guard.
    #[error("illegal saga transition for {saga_id} from {from:?} via '{attempted}': {detail}")]
    IllegalSagaTransition {
        /// Saga identifier.
        saga_id: B256,
        /// Current persisted state.
        from: SagaState,
        /// Attempted transition name.
        attempted: &'static str,
        /// Detailed invariant explanation.
        detail: Cow<'static, str>,
    },
    /// Post-async or source approval binding check failed (`FC-01` / `FC-07`).
    #[error("saga {saga_id} approval check failed: {detail}")]
    ApprovalInvalid {
        /// Saga identifier.
        saga_id: B256,
        /// Detailed failure explanation.
        detail: Cow<'static, str>,
    },
    /// Attested custody recipient or arrival correlation disagrees with the persisted saga (`R4-B1`).
    #[error("saga {saga_id} arrival/custody correlation mismatch: {detail}")]
    ArrivalCorrelationMismatch {
        /// Saga identifier.
        saga_id: B256,
        /// Detailed mismatch explanation.
        detail: Cow<'static, str>,
    },
    /// Requested post-async spend exceeds verified delivered destination proceeds (`FC-07`).
    #[error(
        "saga {saga_id} requested spend {requested_spend} exceeds verified delivered amount {verified_delivered}"
    )]
    InsufficientDeliveredCredit {
        /// Saga identifier.
        saga_id: B256,
        /// Requested spend amount.
        requested_spend: U256,
        /// Verified finalized delivered amount.
        verified_delivered: U256,
    },
    /// Legacy pre-upgrade saga record lacks verified schema v2 source correlation metadata
    /// (`R2-M10`: must be explicitly re-verified from its canonical source receipt before use).
    #[error(
        "legacy saga {saga_id} requires source-receipt reverification before arrival, approval, or broadcast"
    )]
    LegacySagaNeedsReverification {
        /// Saga identifier.
        saga_id: B256,
    },
    /// Durable `redb` saga store error.
    #[error("durable saga storage error: {0}")]
    Storage(String),
    /// Upstream `hpm-rpc` failure.
    #[error("RPC error: {0}")]
    Rpc(#[from] RpcError),
}

impl BridgeError {
    /// Maps this bridge error to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::NoFeasibleCorridor { .. }
            | Self::UnsupportedCorridor { .. }
            | Self::InvalidQuoteRequest(_)
            | Self::QuoteConstraintViolated { .. }
            | Self::FeeExceedsMaxBps { .. }
            | Self::LatencyExceedsMax { .. }
            | Self::ProtocolDoesNotSupportAutomaticRefund(_) => DiagCode::E6020,
            Self::ArrivalVerificationFailed { .. } | Self::DestinationReorgDetected { .. } => {
                DiagCode::E7003
            }
            Self::AbiDecode { .. } => DiagCode::E6002,
            Self::ApprovalInvalid { .. }
            | Self::ArrivalCorrelationMismatch { .. }
            | Self::InsufficientDeliveredCredit { .. } => DiagCode::E8010,
            Self::SagaNotFound(_)
            | Self::SagaAlreadyExists(_)
            | Self::IllegalSagaTransition { .. }
            | Self::LegacySagaNeedsReverification { .. }
            | Self::Storage(_) => DiagCode::E8020,
            Self::Rpc(rpc) => rpc.diag_code(),
        }
    }
}
