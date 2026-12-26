#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Shared Reth `ExEx` feed frames, three-layer `CoW` state overlays, `HPMX` Unix-domain-socket
//! framing, and zero-custody guardian and ONNX wire schemas (`SPEC-14`, `SPEC-15`, `ADR-030`).

pub mod checkpoint;
pub mod error;
pub mod feed;
pub mod guardian_wire;
pub mod ipc;
pub mod onnx_wire;
pub mod overlay;

/// Canonical domain schema version shared across Phase-7 `ExEx` crates.
pub const EXEX_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

pub use checkpoint::{
    ArchivedBlockStateDeltaHeader, ArchivedBridgeContractRole, ArchivedDiscoveredEntityEvent,
    ArchivedDiscoveredEntityKind, ArchivedDiscoveryTrustTier, ArchivedExExCheckpoint,
    ArchivedIndexerIpcEvent, ArchivedProtocolRiskKind, ArchivedProtocolRiskSignal,
    ArchivedPublishedSnapshotHeader, ArchivedRiskSeverity, ArchivedSentinelWatchlistSync,
    ArchivedTimelockStage, ArchivedWatchlistAck, BlockStateDeltaHeader, BridgeContractRole,
    DiscoveredEntityEvent, DiscoveredEntityKind, DiscoveryTrustTier, ExExCheckpoint,
    IndexerIpcEvent, ProtocolRiskKind, ProtocolRiskSignal, PublishedSnapshotHeader, RiskSeverity,
    SentinelWatchlistSync, TimelockStage, WatchlistAck,
};
pub use error::ExExCoreError;
pub use feed::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, ChainFeedEvent,
    CommittedBlockTransition, CommittedReceiptLog, DeployedCodeDiff, OverlayPin, RawCommittedTx,
    StorageSlotDiff, TxExecutionStatus,
};
pub use guardian_wire::{
    ArchivedBundleConditioningMode, ArchivedGuardianConfirmationTier, ArchivedGuardianCustodyTier,
    ArchivedGuardianIntentStatus, ArchivedOverlayPinWire, ArchivedProtectionIntentAck,
    ArchivedProtectionIntentCancel, ArchivedProtectionTriggerIntent, BundleConditioningMode,
    GUARDIAN_HMAC_DOMAIN_CANCEL_V1, GUARDIAN_HMAC_DOMAIN_TRIGGER_V1, GUARDIAN_LANE_INTENT_ACK,
    GUARDIAN_LANE_INTENT_CANCEL, GUARDIAN_LANE_TRIGGER_INTENT, GuardianConfirmationTier,
    GuardianCustodyTier, GuardianIntentStatus, GuardianIntentVerifier, MAX_GUARDIAN_FRAME_BYTES,
    MAX_GUARDIAN_INTENT_TTL_SECS, MAX_UNWIND_PCT_BPS, MIN_GUARDIAN_HMAC_KEY_LEN, OverlayPinWire,
    ProtectionIntentAck, ProtectionIntentCancel, ProtectionTriggerIntent,
    compute_intent_cancel_hmac, compute_trigger_intent_hmac, sign_intent_cancel,
    sign_trigger_intent, verify_intent_cancel, verify_trigger_intent,
};
pub use ipc::{
    BulkSendOutcome, CRC32C_CASTAGNOLI_POLY, DEFAULT_BULK_LANE_CAPACITY,
    DEFAULT_GUARDIAN_SOCKET_PATH, DEFAULT_INDEXER_SOCKET_PATH, DEFAULT_MAX_HPMX_FRAME_BYTES,
    DEFAULT_ONNX_SOCKET_PATH, DEFAULT_PRIORITY_LANE_CAPACITY, DualLaneChannel, DualLaneItem,
    DualLaneReceiver, DualLaneSender, DualLaneTrySendError, HPMX_FLAG_ERROR, HPMX_FLAG_NONE,
    HPMX_FLAG_REQUEST, HPMX_FLAG_RESPONSE, HPMX_HEADER_LEN, HPMX_MAGIC, HPMX_WIRE_VERSION,
    HpmxAlignedBuf, HpmxFrame, HpmxFrameReader, HpmxHeader, INDEXER_LANE_BULK,
    INDEXER_LANE_PRIORITY, INDEXER_LANE_WATCHLIST_SYNC, PeerIdentity, PeerUidAllowlist,
    PrioritySendOutcome, SecureUdsListener, access_rkyv_payload, crc32c, current_effective_uid,
    deserialize_rkyv_payload, read_hpmx_frame, read_hpmx_frame_into, rkyv_to_aligned_bytes,
    verify_peer_cred, write_hpmx_frame, write_hpmx_frame_vectored, write_hpmx_frame_with_buf,
    write_hpmx_rkyv, write_preencoded_hpmx_frame_vectored,
};
pub use onnx_wire::{
    ArchivedOnnxVerdict, ArchivedSidecarErrorResponse, ArchivedSidecarHealthRequest,
    ArchivedSidecarHealthResponse, ArchivedTierABatchInferenceRequest,
    ArchivedTierABatchVerdictResponse, ArchivedTierAInferenceRequest,
    ArchivedTierBInferenceRequest, BYTE_VOCAB_PAD, BYTE_VOCAB_SIZE, BYTE_VOCAB_TRUNC_SEP,
    MAX_ONNX_FRAME_BYTES, MAX_TIER_A_BATCH_SIZE, NUM_ONNX_CLASSES, ONNX_BPS_TOTAL,
    ONNX_CLASS_LABELS, ONNX_LANE_HEALTH, ONNX_LANE_TIER_A, ONNX_LANE_TIER_A_BATCH,
    ONNX_LANE_TIER_B, ONNX_VERDICT_ARCHIVED_LEN, OnnxClass, OnnxVerdict,
    SIDECAR_HEALTH_REQ_ARCHIVED_LEN, SIDECAR_HEALTH_RESP_ARCHIVED_LEN, SidecarErrorResponse,
    SidecarHealthRequest, SidecarHealthResponse, TIER_A_ARCHIVED_LEN, TIER_A_CALLDATA_HEAD,
    TIER_A_CALLDATA_LEN, TIER_A_CALLDATA_TAIL, TIER_A_CODE_HEAD, TIER_A_CODE_LEN, TIER_A_CODE_TAIL,
    TIER_A_META_LEN, TIER_B_ARCHIVED_LEN, TIER_B_FRAME_CALLDATA_HEAD, TIER_B_FRAME_CALLDATA_LEN,
    TIER_B_FRAME_CALLDATA_TAIL, TIER_B_FRAME_META_LEN, TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN,
    TierABatchInferenceRequest, TierABatchVerdictResponse, TierAInferenceRequest,
    TierBInferenceRequest, access_tier_a_batch_request, access_tier_a_request,
    access_tier_b_request, decode_onnx_tier_a_batch_verdicts,
    decode_onnx_tier_a_batch_verdicts_slice, decode_onnx_verdict, decode_onnx_verdict_slice,
    decode_sidecar_error_response, decode_sidecar_error_response_slice,
    decode_sidecar_health_response, decode_sidecar_health_response_slice, encode_head_tail_into,
    encode_head_tail_tokens,
};
pub use overlay::{
    CanonicalStateReader, DEFAULT_IMMUTABLE_CODE_CACHE_CAPACITY, DEFAULT_STATE_CHANNEL_CAPACITY,
    MAX_PRECONF_SUBBLOCK_COUNT, MdbxSnapshotHandle, NitroStateHandle, PersistentBridgeMessage,
    PersistentHeadPin, PreconfApplyOutcome, PreconfSubblock, SharedCodeCache, StateOverlayStack,
    StateReadRequest,
};
