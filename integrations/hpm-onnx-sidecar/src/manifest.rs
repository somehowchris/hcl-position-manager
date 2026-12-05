//! SHA-256 + golden-vector manifest parser and fail-closed startup integrity verifier (`SPEC-14 §4.3`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::SidecarError;
use crate::wire::{
    BPS_TOTAL, CLASS_LABELS, NUM_CLASSES, TIER_A_CALLDATA_HEAD, TIER_A_CALLDATA_LEN,
    TIER_A_CODE_HEAD, TIER_A_CODE_LEN, TIER_A_META_LEN, TIER_B_FRAME_CALLDATA_HEAD,
    TIER_B_FRAME_CALLDATA_LEN, TIER_B_FRAME_META_LEN, TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN,
    TierAInferenceRequest, TierBInferenceRequest, dual_window_encode_into,
};

/// Expected `models/manifest.toml` schema version.
pub const MANIFEST_SCHEMA_VERSION: &str = "1.0.0";

/// Permitted `SPEC-14 §4.3` ONNX opset range (`19..=21`).
pub const MIN_ONNX_OPSET: u32 = 19;
/// Maximum permitted `SPEC-14 §4.3` ONNX opset.
pub const MAX_ONNX_OPSET: u32 = 21;

/// Maximum permitted `SPEC-14 §4.3` false-positive rate ceiling (`5 bps`).
pub const MAX_ALLOWED_FPR_BPS: u16 = 5;

/// Maximum permitted `SPEC-14 §4.3` FP32-vs-INT8 / dual-engine probability drift (`15 bps`).
pub const MAX_ALLOWED_DRIFT_BPS: u16 = 15;

/// Top-level `models/manifest.toml` representation.
#[derive(Clone, Debug, Deserialize)]
pub struct ModelManifestFile {
    /// Manifest schema version (must equal `"1.0.0"`).
    pub schema_version: String,
    /// Pinned model artifact entries (must include one `tier_a` and one `tier_b`).
    pub models: Vec<ModelManifestEntry>,
}

/// Model tier identifier (`tier_a` or `tier_b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    /// Tier A pre-execution triage model.
    TierA,
    /// Tier B post-REVM deep call-frame + state-diff model.
    TierB,
}

/// Policy-bounded model rollout mode (`SPEC-14 §4.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutMode {
    /// Telemetry logging only (`>= 7d` and `>= 50k` blocks mandatory graduation gate).
    Shadow,
    /// Alerts + Stage-1 REVM queue prioritization only; zero automated exits.
    AlertOnly,
    /// Clamped `p_material_bps` within `[floor, ceil]` after shadow graduation.
    PolicyAssisted,
}

/// Single `[[models]]` entry in `models/manifest.toml`.
#[derive(Clone, Debug, Deserialize)]
pub struct ModelManifestEntry {
    /// Unique identifier for the pinned model version.
    pub model_id: String,
    /// Tier A or Tier B.
    pub tier: ModelTier,
    /// Repository-relative (or absolute) path to the `.onnx` artifact.
    pub onnx_path: String,
    /// Pinned 64-char lowercase hex SHA-256 digest of the `.onnx` artifact.
    pub onnx_sha256: String,
    /// ONNX operator set version (`19..=21`).
    pub opset: u32,
    /// Quantization scheme (e.g., `"int8_qdq_static"`).
    pub quantization: String,
    /// Static input tensor shapes keyed by ONNX input name.
    pub input_shapes: BTreeMap<String, Vec<usize>>,
    /// Ordered 8 class labels matching [`CLASS_LABELS`].
    pub class_labels: Vec<String>,
    /// Q16.16 softmax calibration temperature (`65536 == 1.0`).
    pub temperature_q16: u32,
    /// Optional path to calibration corpus artifact (verified when present).
    pub calibration_corpus_path: Option<String>,
    /// Pinned SHA-256 digest of calibration corpus.
    pub calibration_corpus_sha256: String,
    /// Optional path to golden vectors JSON (defaults to `models/fixtures/golden_vectors.json`).
    pub golden_vectors_path: Option<String>,
    /// Pinned SHA-256 digest of golden vectors JSON.
    pub golden_vectors_sha256: String,
    /// Maximum calibrated FPR ceiling in basis points (`<= 5`).
    pub max_fpr_bps: u16,
    /// Maximum permitted probability drift vs FP32 / cross-engine reference (`<= 15`).
    pub max_fp32_drift_bps: u16,
    /// Current rollout stage (`shadow`, `alert_only`, `policy_assisted`).
    pub rollout_mode: RolloutMode,
}

/// Verified in-memory model bundle whose bytes have already passed SHA-256 attestation.
#[derive(Clone, Debug)]
pub struct VerifiedModelArtifact {
    /// Parsed manifest entry.
    pub entry: ModelManifestEntry,
    /// Resolved filesystem path to the `.onnx` artifact.
    pub resolved_onnx_path: PathBuf,
    /// Raw verified `.onnx` bytes (loaded once to prevent TOCTOU).
    pub onnx_bytes: Vec<u8>,
    /// Verified 32-byte SHA-256 digest of `onnx_bytes`.
    pub onnx_sha256: [u8; 32],
}

/// Fully validated Tier A + Tier B model bundle and golden-vector suite.
#[derive(Clone, Debug)]
pub struct VerifiedManifestBundle {
    /// Verified Tier A model artifact.
    pub tier_a: VerifiedModelArtifact,
    /// Verified Tier B model artifact.
    pub tier_b: VerifiedModelArtifact,
    /// Parsed & SHA-256-verified golden test vectors.
    pub golden_vectors: GoldenVectorSuite,
}

/// Top-level `golden_vectors.json` schema.
#[derive(Clone, Debug, Deserialize)]
pub struct GoldenVectorSuite {
    /// Schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Ordered class labels (`CLASS_LABELS`).
    pub class_labels: Vec<String>,
    /// Tier A golden input/output vectors.
    pub tier_a: Vec<TierAGoldenVector>,
    /// Tier B golden input/output vectors.
    pub tier_b: Vec<TierBGoldenVector>,
}

/// Single Tier A golden test vector.
#[derive(Clone, Debug, Deserialize)]
pub struct TierAGoldenVector {
    /// Human-readable scenario name.
    pub name: String,
    /// Expected argmax class label.
    pub expected_top_class: String,
    /// Raw calldata hex bytes (encoded via dual-window into `[1, 1024]`).
    pub calldata_hex: String,
    /// Raw target runtime/initcode hex bytes (encoded via dual-window into `[1, 2048]`).
    pub target_code_hex: String,
    /// 32 integer metadata/opcode descriptors.
    pub tier_a_meta: Vec<i32>,
    /// Expected quantized probabilities summing to `10_000` bps.
    pub expected_class_probs_bps: [u16; NUM_CLASSES],
    /// Expected normalized entropy uncertainty in bps (`0..=10_000`).
    pub expected_uncertainty_bps: u16,
    /// Expected top frame indices (`[0, 0, 0, 0]` for Tier A).
    pub expected_top_frame_indices: [u8; 4],
    /// Maximum allowed per-class basis-point tolerance for this vector.
    pub max_tolerance_bps: u16,
}

impl TierAGoldenVector {
    /// Builds the exact [`TierAInferenceRequest`] corresponding to this golden vector.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::ManifestMismatch`] if hex or metadata lengths are invalid.
    pub fn to_request(&self) -> Result<Box<TierAInferenceRequest>, SidecarError> {
        let calldata = hex::decode(&self.calldata_hex).map_err(|err| {
            SidecarError::ManifestMismatch(format!(
                "golden {}: invalid calldata_hex: {err}",
                self.name
            ))
        })?;
        let target_code = hex::decode(&self.target_code_hex).map_err(|err| {
            SidecarError::ManifestMismatch(format!(
                "golden {}: invalid target_code_hex: {err}",
                self.name
            ))
        })?;
        if self.tier_a_meta.len() != TIER_A_META_LEN {
            return Err(SidecarError::ManifestMismatch(format!(
                "golden {}: tier_a_meta len {} != {TIER_A_META_LEN}",
                self.name,
                self.tier_a_meta.len()
            )));
        }

        let mut req = TierAInferenceRequest::boxed_empty();
        dual_window_encode_into(&calldata, TIER_A_CALLDATA_HEAD, &mut req.calldata_tokens);
        dual_window_encode_into(&target_code, TIER_A_CODE_HEAD, &mut req.target_code_tokens);
        for (dst, &val) in req.tier_a_meta.iter_mut().zip(self.tier_a_meta.iter()) {
            *dst = val;
        }
        Ok(req)
    }
}

/// Sparse populated internal frame within a Tier B golden test vector.
#[derive(Clone, Debug, Deserialize)]
pub struct TierBGoldenFrame {
    /// Frame slot index (`0..32`).
    pub frame_index: usize,
    /// Raw frame calldata hex bytes (encoded via dual-window into `256` tokens).
    pub calldata_hex: String,
    /// 16 integer frame metadata descriptors.
    pub frame_meta: Vec<i32>,
}

/// Single Tier B golden test vector.
#[derive(Clone, Debug, Deserialize)]
pub struct TierBGoldenVector {
    /// Human-readable scenario name.
    pub name: String,
    /// Expected argmax class label.
    pub expected_top_class: String,
    /// Populated call frames (unlisted slots default to `PAD = 256` and zero metadata).
    pub frames: Vec<TierBGoldenFrame>,
    /// 64 state-diff integer descriptors.
    pub state_diff_features: Vec<i32>,
    /// Expected quantized probabilities summing to `10_000` bps.
    pub expected_class_probs_bps: [u16; NUM_CLASSES],
    /// Expected normalized entropy uncertainty in bps (`0..=10_000`).
    pub expected_uncertainty_bps: u16,
    /// Expected top-4 ranked frame indices.
    pub expected_top_frame_indices: [u8; 4],
    /// Maximum allowed per-class basis-point tolerance for this vector.
    pub max_tolerance_bps: u16,
}

impl TierBGoldenVector {
    /// Builds the exact [`TierBInferenceRequest`] corresponding to this golden vector.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::ManifestMismatch`] if frame indices, hex, or feature lengths are invalid.
    pub fn to_request(&self) -> Result<Box<TierBInferenceRequest>, SidecarError> {
        if self.state_diff_features.len() != TIER_B_STATE_DIFF_LEN {
            return Err(SidecarError::ManifestMismatch(format!(
                "golden {}: state_diff_features len {} != {TIER_B_STATE_DIFF_LEN}",
                self.name,
                self.state_diff_features.len()
            )));
        }

        let mut req = TierBInferenceRequest::boxed_empty();
        for frame in &self.frames {
            if frame.frame_index >= TIER_B_MAX_FRAMES {
                return Err(SidecarError::ManifestMismatch(format!(
                    "golden {}: frame_index {} >= {TIER_B_MAX_FRAMES}",
                    self.name, frame.frame_index
                )));
            }
            if frame.frame_meta.len() != TIER_B_FRAME_META_LEN {
                return Err(SidecarError::ManifestMismatch(format!(
                    "golden {}: frame {} meta len {} != {TIER_B_FRAME_META_LEN}",
                    self.name,
                    frame.frame_index,
                    frame.frame_meta.len()
                )));
            }
            let raw_cd = hex::decode(&frame.calldata_hex).map_err(|err| {
                SidecarError::ManifestMismatch(format!(
                    "golden {}: frame {} invalid calldata_hex: {err}",
                    self.name, frame.frame_index
                ))
            })?;
            if let Some(dst_tokens) = req.frame_calldata_tokens.get_mut(frame.frame_index) {
                dual_window_encode_into(&raw_cd, TIER_B_FRAME_CALLDATA_HEAD, dst_tokens);
            }
            if let Some(dst_meta) = req.frame_meta.get_mut(frame.frame_index) {
                for (dst, &val) in dst_meta.iter_mut().zip(frame.frame_meta.iter()) {
                    *dst = val;
                }
            }
        }

        for (dst, &val) in req
            .state_diff_features
            .iter_mut()
            .zip(self.state_diff_features.iter())
        {
            *dst = val;
        }
        Ok(req)
    }
}

/// Computes the 32-byte SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Parses a 64-character hex SHA-256 string into `[u8; 32]`, rejecting zero-placeholder digests.
fn parse_pinned_sha256(field: &str, hex_str: &str) -> Result<[u8; 32], SidecarError> {
    let raw = hex::decode(hex_str).map_err(|err| {
        SidecarError::ManifestMismatch(format!("{field}: invalid hex digest '{hex_str}': {err}"))
    })?;
    if raw.len() != 32 {
        return Err(SidecarError::ManifestMismatch(format!(
            "{field}: expected 32-byte SHA-256 digest, got {} bytes",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    if out == [0u8; 32] {
        return Err(SidecarError::ManifestMismatch(format!(
            "{field}: all-zero placeholder SHA-256 digest is forbidden"
        )));
    }
    Ok(out)
}

/// Resolves a manifest-relative path against `base_dir` (preserving absolute paths as-is).
fn resolve_artifact_path(base_dir: &Path, path_str: &str) -> PathBuf {
    let p = Path::new(path_str);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

/// Reads a pinned file and checks its SHA-256 digest fail-closed.
fn read_and_verify_pinned_file(
    model_id: &str,
    label: &str,
    path: &Path,
    expected_sha: [u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), SidecarError> {
    let bytes = fs::read(path).map_err(|err| {
        SidecarError::ManifestMismatch(format!(
            "{model_id}: failed to read {label} '{}': {err}",
            path.display()
        ))
    })?;
    let actual_sha = sha256_bytes(&bytes);
    if actual_sha != expected_sha {
        return Err(SidecarError::ManifestMismatch(format!(
            "{model_id}: {label} SHA-256 mismatch for '{}' (expected {}, actual {})",
            path.display(),
            hex::encode(expected_sha),
            hex::encode(actual_sha)
        )));
    }
    Ok((bytes, actual_sha))
}

/// Validates schema constraints and SHA-256 pins for one manifest entry and returns verified bytes.
fn verify_entry(
    base_dir: &Path,
    entry: ModelManifestEntry,
) -> Result<(VerifiedModelArtifact, Vec<u8>), SidecarError> {
    if !(MIN_ONNX_OPSET..=MAX_ONNX_OPSET).contains(&entry.opset) {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: opset {} outside permitted range {MIN_ONNX_OPSET}..={MAX_ONNX_OPSET}",
            entry.model_id, entry.opset
        )));
    }
    if entry.temperature_q16 == 0 {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: temperature_q16 must be > 0",
            entry.model_id
        )));
    }
    if entry.max_fpr_bps > MAX_ALLOWED_FPR_BPS {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: max_fpr_bps {} exceeds SPEC-14 limit {MAX_ALLOWED_FPR_BPS}",
            entry.model_id, entry.max_fpr_bps
        )));
    }
    if entry.max_fp32_drift_bps > MAX_ALLOWED_DRIFT_BPS {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: max_fp32_drift_bps {} exceeds SPEC-14 limit {MAX_ALLOWED_DRIFT_BPS}",
            entry.model_id, entry.max_fp32_drift_bps
        )));
    }

    let expected_labels: Vec<&str> = CLASS_LABELS.to_vec();
    let actual_labels: Vec<&str> = entry.class_labels.iter().map(String::as_str).collect();
    if actual_labels != expected_labels {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: class_labels mismatch (expected {expected_labels:?}, got {actual_labels:?})",
            entry.model_id
        )));
    }

    verify_input_shapes(&entry)?;

    let expected_onnx_sha = parse_pinned_sha256("onnx_sha256", &entry.onnx_sha256)?;
    let resolved_onnx_path = resolve_artifact_path(base_dir, &entry.onnx_path);
    let (onnx_bytes, actual_onnx_sha) = read_and_verify_pinned_file(
        &entry.model_id,
        "ONNX artifact",
        &resolved_onnx_path,
        expected_onnx_sha,
    )?;

    let expected_calib_sha = parse_pinned_sha256(
        "calibration_corpus_sha256",
        &entry.calibration_corpus_sha256,
    )?;
    if let Some(calib_path_str) = &entry.calibration_corpus_path {
        let calib_path = resolve_artifact_path(base_dir, calib_path_str);
        let _ = read_and_verify_pinned_file(
            &entry.model_id,
            "calibration corpus",
            &calib_path,
            expected_calib_sha,
        )?;
    }

    let expected_golden_sha =
        parse_pinned_sha256("golden_vectors_sha256", &entry.golden_vectors_sha256)?;
    let golden_path_str = entry
        .golden_vectors_path
        .as_deref()
        .unwrap_or("models/fixtures/golden_vectors.json");
    let golden_path = resolve_artifact_path(base_dir, golden_path_str);
    let (golden_bytes, _) = read_and_verify_pinned_file(
        &entry.model_id,
        "golden vectors",
        &golden_path,
        expected_golden_sha,
    )?;

    Ok((
        VerifiedModelArtifact {
            entry,
            resolved_onnx_path,
            onnx_bytes,
            onnx_sha256: actual_onnx_sha,
        },
        golden_bytes,
    ))
}

fn verify_input_shapes(entry: &ModelManifestEntry) -> Result<(), SidecarError> {
    let expected: BTreeMap<&str, Vec<usize>> = match entry.tier {
        ModelTier::TierA => BTreeMap::from([
            ("calldata_tokens", vec![1, TIER_A_CALLDATA_LEN]),
            ("target_code_tokens", vec![1, TIER_A_CODE_LEN]),
            ("tier_a_meta", vec![1, TIER_A_META_LEN]),
        ]),
        ModelTier::TierB => BTreeMap::from([
            (
                "frame_calldata_tokens",
                vec![1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN],
            ),
            (
                "frame_meta",
                vec![1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN],
            ),
            ("state_diff_features", vec![1, TIER_B_STATE_DIFF_LEN]),
        ]),
    };

    if entry.input_shapes.len() != expected.len() {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: expected {} input_shapes, got {}",
            entry.model_id,
            expected.len(),
            entry.input_shapes.len()
        )));
    }
    for (name, exp_shape) in expected {
        match entry.input_shapes.get(name) {
            Some(actual_shape) if actual_shape == &exp_shape => {}
            other => {
                return Err(SidecarError::ManifestMismatch(format!(
                    "{}: input '{name}' shape mismatch (expected {exp_shape:?}, got {other:?})",
                    entry.model_id
                )));
            }
        }
    }
    Ok(())
}

/// Loads `models/manifest.toml`, verifies every schema rule and SHA-256 digest fail-closed,
/// and parses the verified golden-vector suite.
///
/// Relative paths inside `manifest.toml` (such as `"models/fixtures/tier_a_sentinel_v1.onnx"`)
/// are resolved against `base_dir` (typically the repository root).
///
/// # Errors
///
/// Returns [`SidecarError::ManifestMismatch`] (`E9121`) on any missing file, schema violation,
/// or SHA-256 mismatch.
pub fn load_and_verify_manifest(
    manifest_path: &Path,
    base_dir: &Path,
) -> Result<VerifiedManifestBundle, SidecarError> {
    let raw_toml = fs::read_to_string(manifest_path).map_err(|err| {
        SidecarError::ManifestMismatch(format!(
            "failed to read manifest '{}': {err}",
            manifest_path.display()
        ))
    })?;
    let manifest: ModelManifestFile = toml::from_str(&raw_toml).map_err(|err| {
        SidecarError::ManifestMismatch(format!(
            "failed to parse manifest '{}': {err}",
            manifest_path.display()
        ))
    })?;

    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(SidecarError::ManifestMismatch(format!(
            "unsupported manifest schema_version '{}' (expected '{MANIFEST_SCHEMA_VERSION}')",
            manifest.schema_version
        )));
    }

    let mut tier_a: Option<VerifiedModelArtifact> = None;
    let mut tier_b: Option<VerifiedModelArtifact> = None;
    let mut verified_golden_bytes: Option<Vec<u8>> = None;

    for entry in manifest.models {
        let tier = entry.tier;
        let (verified, golden_bytes) = verify_entry(base_dir, entry)?;
        if let Some(prev_bytes) = &verified_golden_bytes {
            if prev_bytes != &golden_bytes {
                return Err(SidecarError::ManifestMismatch(
                    "Tier A and Tier B manifest entries reference divergent golden_vectors files"
                        .to_owned(),
                ));
            }
        } else {
            verified_golden_bytes = Some(golden_bytes);
        }

        match tier {
            ModelTier::TierA => {
                if tier_a.is_some() {
                    return Err(SidecarError::ManifestMismatch(
                        "duplicate tier_a model entry in manifest".to_owned(),
                    ));
                }
                tier_a = Some(verified);
            }
            ModelTier::TierB => {
                if tier_b.is_some() {
                    return Err(SidecarError::ManifestMismatch(
                        "duplicate tier_b model entry in manifest".to_owned(),
                    ));
                }
                tier_b = Some(verified);
            }
        }
    }

    let tier_a = tier_a.ok_or_else(|| {
        SidecarError::ManifestMismatch("manifest missing required tier_a model entry".to_owned())
    })?;
    let tier_b = tier_b.ok_or_else(|| {
        SidecarError::ManifestMismatch("manifest missing required tier_b model entry".to_owned())
    })?;
    let golden_bytes = verified_golden_bytes.ok_or_else(|| {
        SidecarError::ManifestMismatch("manifest missing golden vectors".to_owned())
    })?;

    let golden_vectors = parse_and_validate_golden_suite(&golden_bytes)?;

    Ok(VerifiedManifestBundle {
        tier_a,
        tier_b,
        golden_vectors,
    })
}

fn parse_and_validate_golden_suite(golden_bytes: &[u8]) -> Result<GoldenVectorSuite, SidecarError> {
    let golden_vectors: GoldenVectorSuite =
        serde_json::from_slice(golden_bytes).map_err(|err| {
            SidecarError::ManifestMismatch(format!("failed to parse golden_vectors.json: {err}"))
        })?;

    if golden_vectors.tier_a.is_empty() || golden_vectors.tier_b.is_empty() {
        return Err(SidecarError::ManifestMismatch(
            "golden_vectors.json must contain non-empty tier_a and tier_b suites".to_owned(),
        ));
    }

    for vec in &golden_vectors.tier_a {
        let sum: u32 = vec
            .expected_class_probs_bps
            .iter()
            .map(|&p| u32::from(p))
            .sum();
        if sum != u32::from(BPS_TOTAL) {
            return Err(SidecarError::ManifestMismatch(format!(
                "golden {}: expected_class_probs_bps sum {sum} != {BPS_TOTAL}",
                vec.name
            )));
        }
    }
    for vec in &golden_vectors.tier_b {
        let sum: u32 = vec
            .expected_class_probs_bps
            .iter()
            .map(|&p| u32::from(p))
            .sum();
        if sum != u32::from(BPS_TOTAL) {
            return Err(SidecarError::ManifestMismatch(format!(
                "golden {}: expected_class_probs_bps sum {sum} != {BPS_TOTAL}",
                vec.name
            )));
        }
    }

    Ok(golden_vectors)
}
