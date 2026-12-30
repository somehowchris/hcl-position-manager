//! SHA-256 + golden-vector manifest parser and fail-closed startup integrity verifier (`SPEC-14 §4.3`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::SidecarError;
use crate::wire::{
    BPS_TOTAL, BYTE_VOCAB_TRUNC_SEP, CLASS_LABELS, NUM_CLASSES, TIER_A_CALLDATA_HEAD,
    TIER_A_CALLDATA_LEN, TIER_A_CODE_HEAD, TIER_A_CODE_LEN, TIER_A_META_LEN,
    TIER_B_FRAME_CALLDATA_HEAD, TIER_B_FRAME_CALLDATA_LEN, TIER_B_FRAME_META_LEN,
    TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN, TierAInferenceRequest, TierBInferenceRequest,
    dual_window_encode_into,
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    /// Tier A pre-execution triage model.
    #[default]
    TierA,
    /// Tier B post-REVM deep call-frame + state-diff model.
    TierB,
}

/// Policy-bounded model rollout mode (`SPEC-14 §4.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutMode {
    /// Telemetry logging only (`>= 7d` and `>= 50k` blocks mandatory graduation gate).
    #[default]
    Shadow,
    /// Alerts + Stage-1 REVM queue prioritization only; zero automated exits.
    AlertOnly,
    /// Clamped `p_material_bps` within `[floor, ceil]` after shadow graduation.
    PolicyAssisted,
}

/// Single `[[models]]` entry in `models/manifest.toml`.
#[derive(Clone, Debug, Default, Deserialize)]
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
#[derive(Clone, Debug, Default, Deserialize)]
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
        for (field, raw) in [
            ("calldata_hex", self.calldata_hex.as_str()),
            ("target_code_hex", self.target_code_hex.as_str()),
        ] {
            if !manifest_fast::is_valid_even_hex(raw.as_bytes()) {
                let _ = hex::decode(raw).map_err(|err| {
                    SidecarError::ManifestMismatch(format!(
                        "golden {}: invalid {field}: {err}",
                        self.name
                    ))
                })?;
            }
        }
        if self.tier_a_meta.len() != TIER_A_META_LEN {
            return Err(SidecarError::ManifestMismatch(format!(
                "golden {}: tier_a_meta len {} != {TIER_A_META_LEN}",
                self.name,
                self.tier_a_meta.len()
            )));
        }
        let mut req = TierAInferenceRequest::boxed_empty();
        manifest_fast::encode_hex_dual_window_padded(
            self.calldata_hex.as_bytes(),
            TIER_A_CALLDATA_HEAD,
            &mut req.calldata_tokens,
        );
        manifest_fast::encode_hex_dual_window_padded(
            self.target_code_hex.as_bytes(),
            TIER_A_CODE_HEAD,
            &mut req.target_code_tokens,
        );
        req.tier_a_meta.copy_from_slice(&self.tier_a_meta);
        Ok(req)
    }
}

/// Sparse populated internal frame within a Tier B golden test vector.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct TierBGoldenFrame {
    /// Frame slot index (`0..32`).
    pub frame_index: usize,
    /// Raw frame calldata hex bytes (encoded via dual-window into `256` tokens).
    pub calldata_hex: String,
    /// 16 integer frame metadata descriptors.
    pub frame_meta: Vec<i32>,
}

/// Single Tier B golden test vector.
#[derive(Clone, Debug, Default, Deserialize)]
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
        let mut dirty_frames = 0u32;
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
            let frame_bit = 1u32.checked_shl(u32::try_from(frame.frame_index).unwrap_or(32));
            let already_dirty = frame_bit.is_some_and(|b| (dirty_frames & b) != 0);
            if !already_dirty && manifest_fast::is_valid_even_hex(frame.calldata_hex.as_bytes()) {
                if let Some(b) = frame_bit {
                    dirty_frames |= b;
                }
                if let Some(dst_tokens) = req.frame_calldata_tokens.get_mut(frame.frame_index) {
                    manifest_fast::encode_hex_dual_window_padded(
                        frame.calldata_hex.as_bytes(),
                        TIER_B_FRAME_CALLDATA_HEAD,
                        dst_tokens,
                    );
                }
            } else {
                let raw_cd = hex::decode(&frame.calldata_hex).map_err(|err| {
                    SidecarError::ManifestMismatch(format!(
                        "golden {}: frame {} invalid calldata_hex: {err}",
                        self.name, frame.frame_index
                    ))
                })?;
                if let Some(b) = frame_bit {
                    dirty_frames |= b;
                }
                if let Some(dst_tokens) = req.frame_calldata_tokens.get_mut(frame.frame_index) {
                    dual_window_encode_into(&raw_cd, TIER_B_FRAME_CALLDATA_HEAD, dst_tokens);
                }
            }
            if let Some(dst_meta) = req.frame_meta.get_mut(frame.frame_index) {
                dst_meta.copy_from_slice(&frame.frame_meta);
            }
        }

        req.state_diff_features
            .copy_from_slice(&self.state_diff_features);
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
    let out = if let Some(decoded) = manifest_fast::try_decode_sha256_hex(hex_str.as_bytes()) {
        decoded
    } else {
        let raw = hex::decode(hex_str).map_err(|err| {
            SidecarError::ManifestMismatch(format!(
                "{field}: invalid hex digest '{hex_str}': {err}"
            ))
        })?;
        if raw.len() != 32 {
            return Err(SidecarError::ManifestMismatch(format!(
                "{field}: expected 32-byte SHA-256 digest, got {} bytes",
                raw.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        arr
    };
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

/// Canonical static input tensor shapes for Tier A ONNX models.
const TIER_A_EXPECTED_SHAPES: [(&str, &[usize]); 3] = [
    ("calldata_tokens", &[1, TIER_A_CALLDATA_LEN]),
    ("target_code_tokens", &[1, TIER_A_CODE_LEN]),
    ("tier_a_meta", &[1, TIER_A_META_LEN]),
];

/// Canonical static input tensor shapes for Tier B ONNX models.
const TIER_B_EXPECTED_SHAPES: [(&str, &[usize]); 3] = [
    (
        "frame_calldata_tokens",
        &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN],
    ),
    ("frame_meta", &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN]),
    ("state_diff_features", &[1, TIER_B_STATE_DIFF_LEN]),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CacheRetention {
    DigestOnly,
    RetainBytes,
}

/// Deduplicates disk reads and SHA-256 hashing across manifest entries that share the same
/// pinned artifact file (such as `calibration_corpus.json` and `golden_vectors.json`), while
/// still verifying every entry's expected SHA-256 digest fail-closed.
#[derive(Default)]
struct SharedArtifactCache {
    entries: Vec<(PathBuf, [u8; 32], Vec<u8>)>,
    #[cfg(test)]
    disk_reads: usize,
}

impl SharedArtifactCache {
    fn normalized_key(path: &Path) -> PathBuf {
        use std::path::Component;
        let mut out = PathBuf::with_capacity(path.as_os_str().len());
        for comp in path.components() {
            if comp != Component::CurDir {
                out.push(comp.as_os_str());
            }
        }
        out
    }

    fn verify_cached(
        &mut self,
        model_id: &str,
        label: &str,
        path: &Path,
        expected_sha: [u8; 32],
        retention: CacheRetention,
    ) -> Result<usize, SidecarError> {
        let key = Self::normalized_key(path);
        let retain_bytes = retention == CacheRetention::RetainBytes;
        if let Some((idx, (_, cached_sha, cached_bytes))) = self
            .entries
            .iter()
            .enumerate()
            .find(|(_, (p, _, _))| p == &key)
        {
            if *cached_sha != expected_sha {
                return Err(SidecarError::ManifestMismatch(format!(
                    "{model_id}: {label} SHA-256 mismatch for '{}' (expected {}, actual {})",
                    path.display(),
                    hex::encode(expected_sha),
                    hex::encode(cached_sha)
                )));
            }
            if !retain_bytes || !cached_bytes.is_empty() {
                return Ok(idx);
            }
        }
        let (bytes, actual_sha) = read_and_verify_pinned_file(model_id, label, path, expected_sha)?;
        #[cfg(test)]
        {
            self.disk_reads = self.disk_reads.saturating_add(1);
        }
        let stored_bytes = if retain_bytes { bytes } else { Vec::new() };
        if let Some((idx, (_, cached_sha, cached_bytes))) = self
            .entries
            .iter_mut()
            .enumerate()
            .find(|(_, (p, _, _))| p == &key)
        {
            *cached_sha = actual_sha;
            if retain_bytes {
                *cached_bytes = stored_bytes;
            }
            return Ok(idx);
        }
        let idx = self.entries.len();
        self.entries.push((key, actual_sha, stored_bytes));
        Ok(idx)
    }

    fn bytes_at(&self, idx: usize) -> Option<&[u8]> {
        self.entries.get(idx).map(|(_, _, b)| b.as_slice())
    }
}

/// Validates schema constraints and SHA-256 pins for one manifest entry and returns the verified
/// model artifact together with the cache slot index of its verified golden vectors.
fn verify_entry(
    base_dir: &Path,
    entry: ModelManifestEntry,
    shared_cache: &mut SharedArtifactCache,
) -> Result<(VerifiedModelArtifact, usize), SidecarError> {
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

    let labels_match = entry.class_labels.len() == CLASS_LABELS.len()
        && entry
            .class_labels
            .iter()
            .zip(CLASS_LABELS.iter())
            .all(|(actual, expected)| actual.as_str() == *expected);
    if !labels_match {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: class_labels mismatch (expected {CLASS_LABELS:?}, got {:?})",
            entry.model_id, entry.class_labels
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
        let _ = shared_cache.verify_cached(
            &entry.model_id,
            "calibration corpus",
            &calib_path,
            expected_calib_sha,
            CacheRetention::DigestOnly,
        )?;
    }

    let expected_golden_sha =
        parse_pinned_sha256("golden_vectors_sha256", &entry.golden_vectors_sha256)?;
    let golden_path_str = entry
        .golden_vectors_path
        .as_deref()
        .unwrap_or("models/fixtures/golden_vectors.json");
    let golden_path = resolve_artifact_path(base_dir, golden_path_str);
    let golden_idx = shared_cache.verify_cached(
        &entry.model_id,
        "golden vectors",
        &golden_path,
        expected_golden_sha,
        CacheRetention::RetainBytes,
    )?;

    Ok((
        VerifiedModelArtifact {
            entry,
            resolved_onnx_path,
            onnx_bytes,
            onnx_sha256: actual_onnx_sha,
        },
        golden_idx,
    ))
}

fn verify_input_shapes(entry: &ModelManifestEntry) -> Result<(), SidecarError> {
    let expected: &[(&str, &[usize])] = match entry.tier {
        ModelTier::TierA => &TIER_A_EXPECTED_SHAPES,
        ModelTier::TierB => &TIER_B_EXPECTED_SHAPES,
    };

    if entry.input_shapes.len() != expected.len() {
        return Err(SidecarError::ManifestMismatch(format!(
            "{}: expected {} input_shapes, got {}",
            entry.model_id,
            expected.len(),
            entry.input_shapes.len()
        )));
    }
    for &(name, exp_shape) in expected {
        match entry.input_shapes.get(name) {
            Some(actual_shape) if actual_shape.as_slice() == exp_shape => {}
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
    load_and_verify_manifest_with_cache(
        manifest_path,
        base_dir,
        &mut SharedArtifactCache::default(),
    )
}

fn parse_manifest_toml(
    raw_toml: &str,
    manifest_path: &Path,
) -> Result<ModelManifestFile, SidecarError> {
    if let Some(parsed) = manifest_fast::try_parse_manifest_toml_fast(raw_toml) {
        return Ok(parsed);
    }
    toml::from_str(raw_toml).map_err(|err| {
        SidecarError::ManifestMismatch(format!(
            "failed to parse manifest '{}': {err}",
            manifest_path.display()
        ))
    })
}

fn load_and_verify_manifest_with_cache(
    manifest_path: &Path,
    base_dir: &Path,
    shared_cache: &mut SharedArtifactCache,
) -> Result<VerifiedManifestBundle, SidecarError> {
    let raw_toml = fs::read_to_string(manifest_path).map_err(|err| {
        SidecarError::ManifestMismatch(format!(
            "failed to read manifest '{}': {err}",
            manifest_path.display()
        ))
    })?;
    let manifest = parse_manifest_toml(&raw_toml, manifest_path)?;

    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(SidecarError::ManifestMismatch(format!(
            "unsupported manifest schema_version '{}' (expected '{MANIFEST_SCHEMA_VERSION}')",
            manifest.schema_version
        )));
    }

    let mut tier_a: Option<VerifiedModelArtifact> = None;
    let mut tier_b: Option<VerifiedModelArtifact> = None;
    let mut verified_golden_idx: Option<usize> = None;

    for entry in manifest.models {
        let tier = entry.tier;
        let (verified, golden_idx) = verify_entry(base_dir, entry, shared_cache)?;
        if let Some(prev_idx) = verified_golden_idx {
            if prev_idx != golden_idx
                && shared_cache.bytes_at(prev_idx) != shared_cache.bytes_at(golden_idx)
            {
                return Err(SidecarError::ManifestMismatch(
                    "Tier A and Tier B manifest entries reference divergent golden_vectors files"
                        .to_owned(),
                ));
            }
        } else {
            verified_golden_idx = Some(golden_idx);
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
    let golden_bytes = verified_golden_idx
        .and_then(|idx| shared_cache.bytes_at(idx))
        .ok_or_else(|| {
            SidecarError::ManifestMismatch("manifest missing golden vectors".to_owned())
        })?;

    let golden_vectors = parse_and_validate_golden_suite(golden_bytes)?;

    Ok(VerifiedManifestBundle {
        tier_a,
        tier_b,
        golden_vectors,
    })
}

fn parse_and_validate_golden_suite(golden_bytes: &[u8]) -> Result<GoldenVectorSuite, SidecarError> {
    if let Some(suite) = manifest_fast::try_parse_golden_suite_fast(golden_bytes) {
        return Ok(suite);
    }
    let golden_vectors: GoldenVectorSuite =
        serde_json::from_slice(golden_bytes).map_err(|err| {
            SidecarError::ManifestMismatch(format!("failed to parse golden_vectors.json: {err}"))
        })?;

    if golden_vectors.tier_a.is_empty() || golden_vectors.tier_b.is_empty() {
        return Err(SidecarError::ManifestMismatch(
            "golden_vectors.json must contain non-empty tier_a and tier_b suites".to_owned(),
        ));
    }

    for (name, probs) in golden_vectors
        .tier_a
        .iter()
        .map(|v| (v.name.as_str(), &v.expected_class_probs_bps))
        .chain(
            golden_vectors
                .tier_b
                .iter()
                .map(|v| (v.name.as_str(), &v.expected_class_probs_bps)),
        )
    {
        let sum: u32 = probs.iter().map(|&p| u32::from(p)).sum();
        if sum != u32::from(BPS_TOTAL) {
            return Err(SidecarError::ManifestMismatch(format!(
                "golden {name}: expected_class_probs_bps sum {sum} != {BPS_TOTAL}"
            )));
        }
    }

    Ok(golden_vectors)
}

/// Zero-DOM SWAR hex, JSON, and canonical TOML codecs for ONNX sidecar manifest verification.
/// Any escape, non-canonical syntax, duplicate/unknown key, or schema failure returns `None` so
/// callers fall back seamlessly to `toml::from_str` / `serde_json::from_slice` / `hex::decode`.
mod manifest_fast {
    use std::collections::BTreeMap;

    use super::{
        BPS_TOTAL, BYTE_VOCAB_TRUNC_SEP, GoldenVectorSuite, ModelManifestEntry, ModelManifestFile,
        ModelTier, NUM_CLASSES, RolloutMode, TIER_A_META_LEN, TIER_B_FRAME_META_LEN,
        TIER_B_STATE_DIFF_LEN, TierAGoldenVector, TierBGoldenFrame, TierBGoldenVector,
    };

    const HI: u64 = 0x8080_8080_8080_8080;
    const REQUIRED_MANIFEST_MASK: u16 = u16::MAX ^ ((1 << 9) | (1 << 11));

    #[inline]
    const fn swar_all_hex(w: u64) -> bool {
        if (w & HI) != 0 {
            return false;
        }
        let wh = w | HI;
        let dec = wh.wrapping_sub(0x3030_3030_3030_3030) & !wh.wrapping_sub(0x3a3a_3a3a_3a3a_3a3a);
        let aw = wh | 0x2020_2020_2020_2020;
        let alpha =
            aw.wrapping_sub(0x6161_6161_6161_6161) & !aw.wrapping_sub(0x6767_6767_6767_6767);
        ((dec | alpha) & HI) == HI
    }

    #[inline]
    pub(super) fn is_valid_even_hex(bytes: &[u8]) -> bool {
        bytes.len().is_multiple_of(2)
            && bytes
                .as_chunks::<8>()
                .0
                .iter()
                .all(|&c| swar_all_hex(u64::from_ne_bytes(c)))
            && bytes.as_chunks::<8>().1.iter().all(u8::is_ascii_hexdigit)
    }

    const fn hex_pair_u8(hi: u8, lo: u8) -> u8 {
        (((hi & 0x0f).wrapping_add((hi >> 6).wrapping_mul(9))) << 4)
            | (lo & 0x0f).wrapping_add((lo >> 6).wrapping_mul(9))
    }

    pub(super) fn try_decode_sha256_hex(bytes: &[u8]) -> Option<[u8; 32]> {
        (bytes.len() == 64 && is_valid_even_hex(bytes)).then_some(())?;
        let mut out = [0u8; 32];
        for (dst, &[hi, lo]) in out.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
            *dst = hex_pair_u8(hi, lo);
        }
        Some(out)
    }

    fn decode_pairs_u16(hex_bytes: &[u8], dst: &mut [u16]) {
        for (slot, &[hi, lo]) in dst.iter_mut().zip(hex_bytes.as_chunks::<2>().0.iter()) {
            *slot = u16::from(hex_pair_u8(hi, lo));
        }
    }

    pub(super) fn encode_hex_dual_window_padded(hex: &[u8], head_len: usize, dst: &mut [u16]) {
        let (total, raw_len) = (dst.len(), hex.len() / 2);
        if total == 0 {
            return;
        }
        if raw_len <= total {
            if let Some(prefix) = dst.get_mut(..raw_len) {
                decode_pairs_u16(hex, prefix);
            }
            return;
        }
        let clamped = head_len.min(total.saturating_sub(1));
        if let Some((head_dst, rest)) = dst.split_at_mut_checked(clamped) {
            if let Some(h) = hex.get(..clamped.saturating_mul(2)) {
                decode_pairs_u16(h, head_dst);
            }
            if let Some((sep, tail_dst)) = rest.split_first_mut() {
                *sep = BYTE_VOCAB_TRUNC_SEP;
                let n = tail_dst.len().saturating_mul(2);
                if n > 0
                    && let Some(t) = hex.get(hex.len().saturating_sub(n)..)
                {
                    decode_pairs_u16(t, tail_dst);
                }
            }
        }
    }

    #[inline]
    const fn swar_ascii_str_stop(w: u64) -> bool {
        let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
        let q = w ^ 0x2222_2222_2222_2222;
        let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & HI;
        let s = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & HI;
        ((w & HI) | ctrl | quote | slash) != 0
    }

    const fn claim_bit(mask: &mut u16, bit: u16) -> Option<()> {
        if (*mask & bit) != 0 {
            return None;
        }
        *mask |= bit;
        Some(())
    }

    struct Cursor<'a> {
        text: &'a str,
        bytes: &'a [u8],
    }

    impl<'a> Cursor<'a> {
        fn eat(&mut self, lit: &[u8]) -> bool {
            self.bytes.strip_prefix(lit).is_some_and(|rest| {
                self.bytes = rest;
                true
            })
        }

        #[inline]
        const fn skip_ws(&mut self) {
            if let Some((&b'\n', rest)) = self.bytes.split_first() {
                self.bytes = rest;
            }
            while let Some((chunk, rest)) = self.bytes.split_first_chunk::<8>() {
                if u64::from_ne_bytes(*chunk) != 0x2020_2020_2020_2020 {
                    break;
                }
                self.bytes = rest;
            }
            while let Some((&b, rest)) = self.bytes.split_first() {
                if !matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    break;
                }
                self.bytes = rest;
            }
        }

        fn eat_sep_or_close(&mut self, close: &[u8]) -> Option<bool> {
            if self.eat(b",") {
                self.skip_ws();
                return Some(true);
            }
            self.skip_ws();
            if self.eat(b",") {
                self.skip_ws();
                return Some(true);
            }
            self.eat(close).then_some(false)
        }

        #[inline]
        fn read_ascii_str(&mut self) -> Option<&'a str> {
            self.eat(b"\"").then_some(())?;
            let mut off = 0usize;
            for &c in self.bytes.as_chunks::<8>().0 {
                if swar_ascii_str_stop(u64::from_ne_bytes(c)) {
                    break;
                }
                off = off.checked_add(8)?;
            }
            for &b in self.bytes.get(off..)? {
                if b == b'"' {
                    let start = self.text.len().saturating_sub(self.bytes.len());
                    let slice = self.text.get(start..start.checked_add(off)?)?;
                    self.bytes = self.bytes.get(off.checked_add(1)?..)?;
                    return Some(slice);
                }
                if !(0x20..0x80).contains(&b) || b == b'\\' {
                    return None;
                }
                off = off.checked_add(1)?;
            }
            None
        }

        #[inline]
        fn read_u64(&mut self) -> Option<u64> {
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            let (mut val, mut idx) = (u64::from(first.saturating_sub(b'0')), 1usize);
            if first == b'0' {
                (!self
                    .bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E')))
                .then_some(())?;
            } else {
                while let Some(&b) = self.bytes.get(idx) {
                    if !b.is_ascii_digit() {
                        (!matches!(b, b'.' | b'e' | b'E')).then_some(())?;
                        break;
                    }
                    val = val
                        .checked_mul(10)?
                        .checked_add(u64::from(b.saturating_sub(b'0')))?;
                    idx = idx.checked_add(1)?;
                }
            }
            self.bytes = self.bytes.get(idx..)?;
            Some(val)
        }

        fn read_int<T: TryFrom<u64>>(&mut self) -> Option<T> {
            T::try_from(self.read_u64()?).ok()
        }

        fn read_i32(&mut self) -> Option<i32> {
            let (neg, mag) = (self.eat(b"-"), self.read_u64()?);
            if !neg {
                i32::try_from(mag).ok()
            } else if mag == 0x8000_0000 {
                Some(i32::MIN)
            } else {
                i32::try_from(mag).ok()?.checked_neg()
            }
        }

        #[inline]
        fn parse_object(
            &mut self,
            mut on_kv: impl FnMut(&mut Self, &'a str) -> Option<()>,
        ) -> Option<()> {
            self.skip_ws();
            self.eat(b"{").then_some(())?;
            self.skip_ws();
            if self.eat(b"}") {
                return Some(());
            }
            loop {
                let k = self.read_ascii_str()?;
                if !self.eat(b": ") {
                    self.skip_ws();
                    self.eat(b":").then_some(())?;
                }
                self.skip_ws();
                on_kv(self, k)?;
                if !self.eat_sep_or_close(b"}")? {
                    return Some(());
                }
            }
        }

        #[inline]
        fn parse_array(
            &mut self,
            mut on_elem: impl FnMut(&mut Self) -> Option<()>,
        ) -> Option<usize> {
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            if self.eat(b"]") {
                return Some(0);
            }
            let mut count = 0usize;
            loop {
                on_elem(self)?;
                count = count.saturating_add(1);
                if !self.eat_sep_or_close(b"]")? {
                    return Some(count);
                }
            }
        }

        fn read_vec<T>(
            &mut self,
            cap: usize,
            mut item: impl FnMut(&mut Self) -> Option<T>,
        ) -> Option<Vec<T>> {
            let mut out = Vec::with_capacity(cap);
            self.parse_array(|c| {
                out.push(item(c)?);
                Some(())
            })?;
            Some(out)
        }

        #[inline]
        fn read_i32_vec(&mut self, cap: usize) -> Option<Vec<i32>> {
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            let mut out = Vec::with_capacity(cap);
            if self.eat(b"]") {
                return Some(out);
            }
            loop {
                if let Some(rest) = self.bytes.strip_prefix(b"0,") {
                    out.push(0);
                    self.bytes = rest;
                    self.skip_ws();
                    continue;
                }
                out.push(self.read_i32()?);
                if !self.eat_sep_or_close(b"]")? {
                    return Some(out);
                }
            }
        }

        fn read_probs(&mut self) -> Option<[u16; NUM_CLASSES]> {
            let (mut probs, mut idx, mut sum) = ([0u16; NUM_CLASSES], 0usize, 0u32);
            let n = self.parse_array(|c| {
                let v = c.read_int::<u16>()?;
                *probs.get_mut(idx)? = v;
                idx = idx.saturating_add(1);
                sum = sum.checked_add(u32::from(v))?;
                Some(())
            })?;
            (n == NUM_CLASSES && sum == u32::from(BPS_TOTAL)).then_some(probs)
        }

        fn read_top_frames(&mut self) -> Option<[u8; 4]> {
            let (mut top, mut idx) = ([0u8; 4], 0usize);
            let n = self.parse_array(|c| {
                *top.get_mut(idx)? = c.read_int::<u8>()?;
                idx = idx.saturating_add(1);
                Some(())
            })?;
            (n == 4).then_some(top)
        }

        fn read_tier_a_vec(&mut self) -> Option<TierAGoldenVector> {
            let (mut mask, mut v) = (0u16, TierAGoldenVector::default());
            self.parse_object(|c, k| {
                let bit = match k {
                    "name" => (v.name = c.read_ascii_str()?.into(), 1 << 0).1,
                    "expected_top_class" => {
                        (v.expected_top_class = c.read_ascii_str()?.into(), 1 << 1).1
                    }
                    "calldata_hex" => (v.calldata_hex = c.read_ascii_str()?.into(), 1 << 2).1,
                    "target_code_hex" => (v.target_code_hex = c.read_ascii_str()?.into(), 1 << 3).1,
                    "tier_a_meta" => (v.tier_a_meta = c.read_i32_vec(TIER_A_META_LEN)?, 1 << 4).1,
                    "expected_class_probs_bps" => {
                        (v.expected_class_probs_bps = c.read_probs()?, 1 << 5).1
                    }
                    "expected_uncertainty_bps" => {
                        (v.expected_uncertainty_bps = c.read_int()?, 1 << 6).1
                    }
                    "expected_top_frame_indices" => {
                        (v.expected_top_frame_indices = c.read_top_frames()?, 1 << 7).1
                    }
                    "max_tolerance_bps" => (v.max_tolerance_bps = c.read_int()?, 1 << 8).1,
                    _ => return None,
                };
                claim_bit(&mut mask, bit)
            })?;
            (mask == 0x1ff).then_some(v)
        }

        fn read_tier_b_vec(&mut self) -> Option<TierBGoldenVector> {
            let (mut mask, mut v) = (0u16, TierBGoldenVector::default());
            self.parse_object(|c, k| {
                let bit = match k {
                    "name" => (v.name = c.read_ascii_str()?.into(), 1 << 0).1,
                    "expected_top_class" => {
                        (v.expected_top_class = c.read_ascii_str()?.into(), 1 << 1).1
                    }
                    "frames" => {
                        v.frames.reserve(4);
                        c.parse_array(|c| {
                            let (mut fm, mut f) = (0u16, TierBGoldenFrame::default());
                            c.parse_object(|c, fk| {
                                let fb = match fk {
                                    "frame_index" => (f.frame_index = c.read_int()?, 1 << 0).1,
                                    "calldata_hex" => {
                                        (f.calldata_hex = c.read_ascii_str()?.into(), 1 << 1).1
                                    }
                                    "frame_meta" => {
                                        (
                                            f.frame_meta = c.read_i32_vec(TIER_B_FRAME_META_LEN)?,
                                            1 << 2,
                                        )
                                            .1
                                    }
                                    _ => return None,
                                };
                                claim_bit(&mut fm, fb)
                            })?;
                            (fm == 0b111).then_some(())?;
                            v.frames.push(f);
                            Some(())
                        })?;
                        1 << 2
                    }
                    "state_diff_features" => {
                        (
                            v.state_diff_features = c.read_i32_vec(TIER_B_STATE_DIFF_LEN)?,
                            1 << 3,
                        )
                            .1
                    }
                    "expected_class_probs_bps" => {
                        (v.expected_class_probs_bps = c.read_probs()?, 1 << 4).1
                    }
                    "expected_uncertainty_bps" => {
                        (v.expected_uncertainty_bps = c.read_int()?, 1 << 5).1
                    }
                    "expected_top_frame_indices" => {
                        (v.expected_top_frame_indices = c.read_top_frames()?, 1 << 6).1
                    }
                    "max_tolerance_bps" => (v.max_tolerance_bps = c.read_int()?, 1 << 7).1,
                    _ => return None,
                };
                claim_bit(&mut mask, bit)
            })?;
            (mask == 0xff).then_some(v)
        }
    }

    pub(super) fn try_parse_golden_suite_fast(bytes: &[u8]) -> Option<GoldenVectorSuite> {
        let text = core::str::from_utf8(bytes).ok()?;
        let mut c = Cursor {
            text,
            bytes: text.as_bytes(),
        };
        let (mut mask, mut schema_version, mut class_labels, mut tier_a, mut tier_b) =
            (0u16, String::new(), Vec::new(), Vec::new(), Vec::new());
        c.parse_object(|c, k| {
            let bit = match k {
                "schema_version" => (schema_version = c.read_ascii_str()?.into(), 1 << 0).1,
                "class_labels" => {
                    (
                        class_labels =
                            c.read_vec(NUM_CLASSES, |c| Some(c.read_ascii_str()?.into()))?,
                        1 << 1,
                    )
                        .1
                }
                "tier_a" => (tier_a = c.read_vec(4, Cursor::read_tier_a_vec)?, 1 << 2).1,
                "tier_b" => (tier_b = c.read_vec(6, Cursor::read_tier_b_vec)?, 1 << 3).1,
                _ => return None,
            };
            claim_bit(&mut mask, bit)
        })?;
        c.skip_ws();
        (mask == 0b1111 && c.bytes.is_empty() && !tier_a.is_empty() && !tier_b.is_empty())
            .then_some(GoldenVectorSuite {
                schema_version,
                class_labels,
                tier_a,
                tier_b,
            })
    }

    fn trim_toml_ws(s: &str) -> &str {
        s.trim_matches(|c| c == ' ' || c == '\t')
    }

    fn parse_toml_str(s: &str) -> Option<&str> {
        let inner = s.strip_prefix('"')?.strip_suffix('"')?;
        (!inner.as_bytes().contains(&b'"') && !inner.as_bytes().contains(&b'\t')).then_some(inner)
    }

    fn parse_toml_int<T: TryFrom<u64>>(s: &str) -> Option<T> {
        let mut c = Cursor {
            text: s,
            bytes: s.as_bytes(),
        };
        let n = c.read_int::<T>()?;
        c.bytes.is_empty().then_some(n)
    }

    fn parse_toml_shapes(s: &str) -> Option<BTreeMap<String, Vec<usize>>> {
        let mut c = Cursor {
            text: s,
            bytes: s.as_bytes(),
        };
        c.eat(b"{").then_some(())?;
        c.skip_ws();
        let mut map = BTreeMap::new();
        if !c.eat(b"}") {
            loop {
                let k_end = c
                    .bytes
                    .iter()
                    .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    .count();
                let start = c.text.len().saturating_sub(c.bytes.len());
                let key = c
                    .text
                    .get(start..start.checked_add(k_end)?)
                    .filter(|k| !k.is_empty())?;
                c.bytes = c.bytes.get(k_end..)?;
                c.skip_ws();
                c.eat(b"=").then_some(())?;
                c.skip_ws();
                let dims = c.read_vec(3, Cursor::read_int::<usize>)?;
                map.insert(key.into(), dims).is_none().then_some(())?;
                if !c.eat_sep_or_close(b"}")? {
                    break;
                }
            }
        }
        c.skip_ws();
        c.bytes.is_empty().then_some(map)
    }

    fn apply_entry_kv(e: &mut ModelManifestEntry, mask: &mut u16, k: &str, v: &str) -> Option<()> {
        if let Some((slot, bit)) = match k {
            "model_id" => Some((&mut e.model_id, 1 << 0)),
            "onnx_path" => Some((&mut e.onnx_path, 1 << 2)),
            "onnx_sha256" => Some((&mut e.onnx_sha256, 1 << 3)),
            "quantization" => Some((&mut e.quantization, 1 << 5)),
            "calibration_corpus_sha256" => Some((&mut e.calibration_corpus_sha256, 1 << 10)),
            "golden_vectors_sha256" => Some((&mut e.golden_vectors_sha256, 1 << 12)),
            _ => None,
        } {
            *slot = parse_toml_str(v)?.into();
            return claim_bit(mask, bit);
        }
        let bit = match k {
            "tier" => {
                (
                    e.tier = match parse_toml_str(v)? {
                        "tier_a" => ModelTier::TierA,
                        "tier_b" => ModelTier::TierB,
                        _ => return None,
                    },
                    1 << 1,
                )
                    .1
            }
            "opset" => (e.opset = parse_toml_int(v)?, 1 << 4).1,
            "input_shapes" => (e.input_shapes = parse_toml_shapes(v)?, 1 << 6).1,
            "class_labels" => {
                let mut c = Cursor {
                    text: v,
                    bytes: v.as_bytes(),
                };
                e.class_labels = c.read_vec(NUM_CLASSES, |c| Some(c.read_ascii_str()?.into()))?;
                c.skip_ws();
                c.bytes.is_empty().then_some(1 << 7)?
            }
            "temperature_q16" => (e.temperature_q16 = parse_toml_int(v)?, 1 << 8).1,
            "calibration_corpus_path" | "golden_vectors_path" => {
                let s = Some(String::from(parse_toml_str(v)?));
                if k == "calibration_corpus_path" {
                    (e.calibration_corpus_path = s, 1 << 9).1
                } else {
                    (e.golden_vectors_path = s, 1 << 11).1
                }
            }
            "max_fpr_bps" => (e.max_fpr_bps = parse_toml_int(v)?, 1 << 13).1,
            "max_fp32_drift_bps" => (e.max_fp32_drift_bps = parse_toml_int(v)?, 1 << 14).1,
            "rollout_mode" => {
                (
                    e.rollout_mode = match parse_toml_str(v)? {
                        "shadow" => RolloutMode::Shadow,
                        "alert_only" => RolloutMode::AlertOnly,
                        "policy_assisted" => RolloutMode::PolicyAssisted,
                        _ => return None,
                    },
                    1 << 15,
                )
                    .1
            }
            _ => return None,
        };
        claim_bit(mask, bit)
    }

    pub(super) fn try_parse_manifest_toml_fast(raw: &str) -> Option<ModelManifestFile> {
        let (mut schema_version, mut models, mut cur, mut rest) = (
            None,
            Vec::with_capacity(2),
            None::<(ModelManifestEntry, u16)>,
            raw,
        );
        while !rest.is_empty() {
            let line = if let Some((seg, after)) = rest.split_once('\n') {
                rest = after;
                seg.strip_suffix('\r').unwrap_or(seg)
            } else {
                core::mem::take(&mut rest)
            };
            let clean = trim_toml_ws(line);
            let is_ign = clean.is_empty() || clean.starts_with('#');
            (!line.as_bytes().iter().any(|&b| {
                (b < 0x20 && b != b'\t') || b == 0x7f || (!is_ign && (b == b'#' || b == b'\\'))
            }))
            .then_some(())?;
            if is_ign {
                continue;
            }
            if clean == "[[models]]" {
                if let Some((prev, mask)) = cur.take() {
                    ((mask & REQUIRED_MANIFEST_MASK) == REQUIRED_MANIFEST_MASK).then_some(())?;
                    models.push(prev);
                }
                cur = Some((ModelManifestEntry::default(), 0));
                continue;
            }
            let (k, v) = clean.split_once('=')?;
            let (k, v) = (trim_toml_ws(k), trim_toml_ws(v));
            if let Some((entry, mask)) = cur.as_mut() {
                apply_entry_kv(entry, mask, k, v)?;
            } else if k == "schema_version" && schema_version.is_none() {
                schema_version = Some(parse_toml_str(v)?.into());
            } else {
                return None;
            }
        }
        if let Some((last, mask)) = cur {
            ((mask & REQUIRED_MANIFEST_MASK) == REQUIRED_MANIFEST_MASK).then_some(())?;
            models.push(last);
        }
        (!models.is_empty()).then_some(ModelManifestFile {
            schema_version: schema_version?,
            models,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn shared_artifact_cache_dedups_shared_calibration_and_golden_reads() -> Result<(), SidecarError>
    {
        let root = repo_root();
        let manifest_path = root.join("models/manifest.toml");
        let mut cache = SharedArtifactCache::default();
        let bundle = load_and_verify_manifest_with_cache(&manifest_path, &root, &mut cache)?;
        // Both tier_a and tier_b reference the same calibration_corpus.json + golden_vectors.json:
        // SharedArtifactCache must read & hash each shared file strictly ONCE (2 reads, not 4!).
        assert_eq!(cache.disk_reads, 2);
        assert_eq!(cache.entries.len(), 2);

        // Public API produces identical verified artifacts & golden counts.
        let bundle2 = load_and_verify_manifest(&manifest_path, &root)?;
        assert_eq!(bundle.tier_a.onnx_sha256, bundle2.tier_a.onnx_sha256);
        assert_eq!(bundle.tier_b.onnx_sha256, bundle2.tier_b.onnx_sha256);
        assert_eq!(bundle.tier_a.onnx_bytes, bundle2.tier_a.onnx_bytes);
        assert_eq!(bundle.tier_b.onnx_bytes, bundle2.tier_b.onnx_bytes);
        assert_eq!(
            bundle.golden_vectors.tier_a.len(),
            bundle2.golden_vectors.tier_a.len()
        );
        assert_eq!(
            bundle.golden_vectors.tier_b.len(),
            bundle2.golden_vectors.tier_b.len()
        );
        Ok(())
    }

    #[test]
    fn shared_artifact_cache_rejects_mismatched_digest_on_cached_path_fail_closed()
    -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let file = dir.path().join("golden_vectors.json");
        fs::write(&file, b"{\"hello\":\"world\"}").map_err(|e| e.to_string())?;
        let good_sha = sha256_bytes(b"{\"hello\":\"world\"}");
        let mut bad_sha = good_sha;
        if let Some(first) = bad_sha.first_mut() {
            *first ^= 0xff;
        }

        let mut cache = SharedArtifactCache::default();
        let idx = cache
            .verify_cached(
                "tier_a",
                "golden vectors",
                &file,
                good_sha,
                CacheRetention::RetainBytes,
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(cache.disk_reads, 1);
        assert_eq!(
            cache.bytes_at(idx),
            Some(b"{\"hello\":\"world\"}".as_slice())
        );

        // Same path with matching digest hits cache with 0 additional disk reads.
        let idx2 = cache
            .verify_cached(
                "tier_b",
                "golden vectors",
                &file,
                good_sha,
                CacheRetention::RetainBytes,
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(idx2, idx);
        assert_eq!(cache.disk_reads, 1);

        // Same path with wrong expected digest MUST fail closed immediately!
        let err = cache.verify_cached(
            "tier_b",
            "golden vectors",
            &file,
            bad_sha,
            CacheRetention::RetainBytes,
        );
        assert!(matches!(
            err,
            Err(SidecarError::ManifestMismatch(msg)) if msg.contains("SHA-256 mismatch")
        ));
        assert_eq!(cache.disk_reads, 1);
        Ok(())
    }

    #[test]
    fn fast_manifest_toml_matches_toml_parser_and_strict_fallbacks() -> Result<(), String> {
        let manifest_path = repo_root().join("models/manifest.toml");
        let raw = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
        let reference: ModelManifestFile = toml::from_str(&raw).map_err(|e| e.to_string())?;
        let fast = manifest_fast::try_parse_manifest_toml_fast(&raw)
            .ok_or_else(|| String::from("canonical manifest.toml must hit fast path"))?;
        assert_eq!(fast.schema_version, reference.schema_version);
        assert_eq!(fast.models.len(), reference.models.len());
        for (a, b) in fast.models.iter().zip(&reference.models) {
            assert_eq!(a.model_id, b.model_id);
            assert_eq!(a.tier, b.tier);
            assert_eq!(a.onnx_path, b.onnx_path);
            assert_eq!(a.onnx_sha256, b.onnx_sha256);
            assert_eq!(a.opset, b.opset);
            assert_eq!(a.quantization, b.quantization);
            assert_eq!(a.input_shapes, b.input_shapes);
            assert_eq!(a.class_labels, b.class_labels);
            assert_eq!(a.temperature_q16, b.temperature_q16);
            assert_eq!(a.calibration_corpus_path, b.calibration_corpus_path);
            assert_eq!(a.calibration_corpus_sha256, b.calibration_corpus_sha256);
            assert_eq!(a.golden_vectors_path, b.golden_vectors_path);
            assert_eq!(a.golden_vectors_sha256, b.golden_vectors_sha256);
            assert_eq!(a.max_fpr_bps, b.max_fpr_bps);
            assert_eq!(a.max_fp32_drift_bps, b.max_fp32_drift_bps);
            assert_eq!(a.rollout_mode, b.rollout_mode);
        }

        // CRLF + omitted optional paths still hit fast path.
        let crlf = raw.replace('\n', "\r\n");
        assert!(manifest_fast::try_parse_manifest_toml_fast(&crlf).is_some());
        let no_opt_paths: String = raw
            .lines()
            .filter(|l| {
                !l.contains("calibration_corpus_path") && !l.contains("golden_vectors_path")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let parsed_no_opt = manifest_fast::try_parse_manifest_toml_fast(&no_opt_paths)
            .ok_or_else(|| String::from("omitted optional paths must hit fast path"))?;
        assert!(
            parsed_no_opt
                .models
                .iter()
                .all(|m| m.calibration_corpus_path.is_none() && m.golden_vectors_path.is_none())
        );

        // Malformed TOML MUST NOT hit fast path and MUST fail via toml fallback.
        let vtab = char::from(0x0b);
        let del = char::from(0x7f);
        for bad in [
            format!("{raw}\r"),
            raw.replacen("opset = 21", "opset = 021", 1),
            raw.replacen("[[models]]", &format!("{vtab}[[models]]"), 1),
            raw.replacen(
                "schema_version = \"1.0.0\"",
                &format!("schema_version = \"1.0.0{del}\""),
                1,
            ),
            String::from("schema_version = \"1.0.0\"\n"),
        ] {
            assert_ne!(bad, raw);
            assert!(manifest_fast::try_parse_manifest_toml_fast(&bad).is_none());
            assert!(parse_manifest_toml(&bad, &manifest_path).is_err());
        }

        // Valid non-canonical TOML falls back cleanly to toml::from_str.
        for valid_fb in [
            raw.replacen("opset = 21", "opset = +21 # comment", 1),
            raw.replacen("tier_a_meta = [1, 32] }", "tier_a_meta = [1, 32], }", 1),
        ] {
            assert_ne!(valid_fb, raw);
            assert!(manifest_fast::try_parse_manifest_toml_fast(&valid_fb).is_none());
            let fb = parse_manifest_toml(&valid_fb, &manifest_path).map_err(|e| e.to_string())?;
            assert_eq!(fb.models.len(), reference.models.len());
        }
        Ok(())
    }

    #[test]
    fn fast_golden_suite_and_to_request_match_reference_parity() -> Result<(), String> {
        let bytes = fs::read(repo_root().join("models/fixtures/golden_vectors.json"))
            .map_err(|e| e.to_string())?;
        let fast = manifest_fast::try_parse_golden_suite_fast(&bytes)
            .ok_or_else(|| String::from("workspace golden_vectors.json must hit fast path"))?;
        let reference: GoldenVectorSuite =
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        assert_eq!(fast.schema_version, reference.schema_version);
        assert_eq!(fast.class_labels, reference.class_labels);
        assert_eq!(fast.tier_a.len(), reference.tier_a.len());
        assert_eq!(fast.tier_b.len(), reference.tier_b.len());

        // Compare every vector's to_request() against reference hex::decode + dual_window_encode_into.
        for va in &fast.tier_a {
            let req = va.to_request().map_err(|e| e.to_string())?;
            let cd = hex::decode(&va.calldata_hex).map_err(|e| e.to_string())?;
            let code = hex::decode(&va.target_code_hex).map_err(|e| e.to_string())?;
            let mut ref_req = TierAInferenceRequest::boxed_empty();
            dual_window_encode_into(&cd, TIER_A_CALLDATA_HEAD, &mut ref_req.calldata_tokens);
            dual_window_encode_into(&code, TIER_A_CODE_HEAD, &mut ref_req.target_code_tokens);
            ref_req.tier_a_meta.copy_from_slice(&va.tier_a_meta);
            assert_eq!(req.calldata_tokens, ref_req.calldata_tokens);
            assert_eq!(req.target_code_tokens, ref_req.target_code_tokens);
            assert_eq!(req.tier_a_meta, ref_req.tier_a_meta);
        }

        // Truncated >1024-byte calldata AND duplicate Tier-B frame_index parity!
        let long_hex = "aB01cD23".repeat(400);
        let long_va = TierAGoldenVector {
            name: String::from("long_trunc"),
            expected_top_class: String::from("benign"),
            calldata_hex: long_hex.clone(),
            target_code_hex: long_hex.repeat(2),
            tier_a_meta: vec![-7; TIER_A_META_LEN],
            expected_class_probs_bps: [10_000, 0, 0, 0, 0, 0, 0, 0],
            expected_uncertainty_bps: 0,
            expected_top_frame_indices: [0; 4],
            max_tolerance_bps: 10,
        };
        let long_req = long_va.to_request().map_err(|e| e.to_string())?;
        let mut ref_cd = [crate::wire::BYTE_VOCAB_PAD; TIER_A_CALLDATA_LEN];
        let mut ref_code = [crate::wire::BYTE_VOCAB_PAD; TIER_A_CODE_LEN];
        dual_window_encode_into(
            &hex::decode(&long_va.calldata_hex).map_err(|e| e.to_string())?,
            TIER_A_CALLDATA_HEAD,
            &mut ref_cd,
        );
        dual_window_encode_into(
            &hex::decode(&long_va.target_code_hex).map_err(|e| e.to_string())?,
            TIER_A_CODE_HEAD,
            &mut ref_code,
        );
        assert_eq!(long_req.calldata_tokens, ref_cd);
        assert_eq!(long_req.target_code_tokens, ref_code);

        // Duplicate frame_index with shorter second payload must still re-pad tail slots!
        let dup_vb = TierBGoldenVector {
            name: String::from("dup_frame"),
            expected_top_class: String::from("benign"),
            frames: vec![
                TierBGoldenFrame {
                    frame_index: 2,
                    calldata_hex: "deadbeefcafebabe".to_owned(),
                    frame_meta: vec![1; TIER_B_FRAME_META_LEN],
                },
                TierBGoldenFrame {
                    frame_index: 2,
                    calldata_hex: "aa".to_owned(),
                    frame_meta: vec![2; TIER_B_FRAME_META_LEN],
                },
            ],
            state_diff_features: vec![0; TIER_B_STATE_DIFF_LEN],
            expected_class_probs_bps: [10_000, 0, 0, 0, 0, 0, 0, 0],
            expected_uncertainty_bps: 0,
            expected_top_frame_indices: [2, 0, 0, 0],
            max_tolerance_bps: 10,
        };
        let dup_req = dup_vb.to_request().map_err(|e| e.to_string())?;
        let frame2 = dup_req
            .frame_calldata_tokens
            .get(2)
            .ok_or_else(|| String::from("missing frame 2"))?;
        assert_eq!(frame2.first().copied(), Some(0xaa));
        assert_eq!(frame2.get(1).copied(), Some(crate::wire::BYTE_VOCAB_PAD));
        Ok(())
    }

    #[test]
    fn fast_golden_suite_and_sha256_edge_cases_fail_closed() -> Result<(), String> {
        let raw = fs::read_to_string(repo_root().join("models/fixtures/golden_vectors.json"))
            .map_err(|e| e.to_string())?;
        let escaped = raw.replacen("\"name\": \"", "\"name\": \"ok\\t", 1);
        assert!(manifest_fast::try_parse_golden_suite_fast(escaped.as_bytes()).is_none());
        assert!(parse_and_validate_golden_suite(escaped.as_bytes()).is_ok());

        let trailing = format!("{raw} {{}}");
        assert!(manifest_fast::try_parse_golden_suite_fast(trailing.as_bytes()).is_none());
        assert!(parse_and_validate_golden_suite(trailing.as_bytes()).is_err());

        // Uppercase + lowercase hex accepted by parse_pinned_sha256; zero / odd / non-hex rejected.
        let upper = "0123456789ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef";
        let sha = parse_pinned_sha256("test", upper).map_err(|e| e.to_string())?;
        assert_eq!(sha.first().copied(), Some(0x01));
        assert_eq!(sha.last().copied(), Some(0xef));
        for bad in [
            "0".repeat(64),
            "a".repeat(63),
            format!("g{}", "a".repeat(63)),
        ] {
            assert!(parse_pinned_sha256("test", &bad).is_err());
        }
        Ok(())
    }
}
