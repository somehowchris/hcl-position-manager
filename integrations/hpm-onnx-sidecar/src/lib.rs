//! OS-isolated out-of-process ONNX inference sidecar for HPM Reth `ExEx` Sentinel
//! (`SPEC-14` Subsystem B / `ADR-030`).
//!
//! Runs in a standalone Cargo workspace completely isolated from root `Cargo.toml` so
//! ONNX execution engines (`tract-onnx` pure-Rust verifier + optional `ort` INT8 runtime)
//! never enter root `crates/hpm-*` and never share heap or crash domains with Reth.

pub mod engine;
pub mod error;
pub mod manifest;
pub mod postprocess;
pub mod server;
pub mod wire;

pub use engine::{ActiveBackend, InferenceRuntime, StartupVerificationReport};
pub use error::{SidecarError, diag_code};
pub use manifest::{
    GoldenVectorSuite, ModelManifestEntry, ModelManifestFile, ModelTier, RolloutMode,
    TierAGoldenVector, TierBGoldenVector, VerifiedManifestBundle, VerifiedModelArtifact,
    load_and_verify_manifest, sha256_bytes,
};
pub use postprocess::{
    TEMPERATURE_Q16_ONE, logits_to_bps_and_uncertainty, max_abs_bps_drift, top_4_frame_indices,
};
pub use server::{
    DEFAULT_MAX_CONCURRENT_CONNS, DEFAULT_SOCKET_PATH, SidecarClient, SidecarServer,
    SidecarServerConfig, current_effective_uid,
};
pub use wire::{
    ArchivedOnnxVerdict, ArchivedSidecarErrorResponse, ArchivedSidecarHealthRequest,
    ArchivedSidecarHealthResponse, ArchivedTierABatchInferenceRequest,
    ArchivedTierABatchVerdictResponse, ArchivedTierAInferenceRequest,
    ArchivedTierBInferenceRequest, BPS_TOTAL, BYTE_VOCAB_PAD, BYTE_VOCAB_SIZE,
    BYTE_VOCAB_TRUNC_SEP, CLASS_LABELS, CRC32C_CASTAGNOLI_POLY, HPMX_FLAG_ERROR, HPMX_FLAG_NONE,
    HPMX_FLAG_REQUEST, HPMX_FLAG_RESPONSE, HPMX_HEADER_LEN, HPMX_MAGIC, HPMX_WIRE_VERSION,
    HpmxFrame, HpmxFrameReader, HpmxHeader, MAX_ONNX_FRAME_BYTES, MAX_TIER_A_BATCH_SIZE,
    NUM_CLASSES, ONNX_LANE_HEALTH, ONNX_LANE_TIER_A, ONNX_LANE_TIER_A_BATCH, ONNX_LANE_TIER_B,
    ONNX_VERDICT_ARCHIVED_LEN, OnnxVerdict, SidecarErrorResponse, SidecarHealthRequest,
    SidecarHealthResponse, TIER_A_ARCHIVED_LEN, TIER_A_CALLDATA_HEAD, TIER_A_CALLDATA_LEN,
    TIER_A_CODE_HEAD, TIER_A_CODE_LEN, TIER_A_META_LEN, TIER_B_ARCHIVED_LEN,
    TIER_B_FRAME_CALLDATA_HEAD, TIER_B_FRAME_CALLDATA_LEN, TIER_B_FRAME_META_LEN,
    TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN, TierABatchInferenceRequest,
    TierABatchVerdictResponse, TierAInferenceRequest, TierBInferenceRequest,
    access_tier_a_batch_request, access_tier_a_batch_request_slice, access_tier_a_request,
    access_tier_a_request_slice, access_tier_b_request, access_tier_b_request_slice, crc32c,
    decode_tier_a_batch_verdicts, decode_tier_a_batch_verdicts_slice, decode_verdict,
    decode_verdict_slice, dual_window_encode_into, read_hpmx_frame, read_hpmx_frame_into,
    write_hpmx_frame, write_hpmx_frame_with_buf,
};
