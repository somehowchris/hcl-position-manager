//! Verifies `models/manifest.toml` schema invariants, SHA-256 digests of every pinned ONNX model,
//! golden-vector suite, and calibration corpus, and 100% disk/manifest parity beneath `models/`
//! (`SPEC-14 §4.3`, `ADR-030`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

const MANIFEST_REL_PATH: &str = "models/manifest.toml";
const EXPECTED_SCHEMA_VERSION: &str = "1.0.0";
const MIN_ONNX_OPSET: u32 = 19;
const MAX_ONNX_OPSET: u32 = 21;
const MAX_ALLOWED_FPR_BPS: u16 = 5;
const MAX_ALLOWED_DRIFT_BPS: u16 = 15;
const BPS_TOTAL: u32 = 10_000;
const NUM_CLASSES: usize = 8;

const TIER_A_CALLDATA_LEN: usize = 1024;
const TIER_A_CODE_LEN: usize = 2048;
const TIER_A_META_LEN: usize = 32;
const TIER_B_MAX_FRAMES: usize = 32;
const TIER_B_FRAME_CALLDATA_LEN: usize = 256;
const TIER_B_FRAME_META_LEN: usize = 16;
const TIER_B_STATE_DIFF_LEN: usize = 64;

const TIER_A_EXPECTED_SHAPES: [(&str, &[usize]); 3] = [
    ("calldata_tokens", &[1, TIER_A_CALLDATA_LEN]),
    ("target_code_tokens", &[1, TIER_A_CODE_LEN]),
    ("tier_a_meta", &[1, TIER_A_META_LEN]),
];
const TIER_B_EXPECTED_SHAPES: [(&str, &[usize]); 3] = [
    (
        "frame_calldata_tokens",
        &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN],
    ),
    ("frame_meta", &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN]),
    ("state_diff_features", &[1, TIER_B_STATE_DIFF_LEN]),
];

const CANONICAL_CLASS_LABELS: [&str; NUM_CLASSES] = [
    "benign",
    "flashloan_drain",
    "oracle_manipulation",
    "reentrancy_exploit",
    "proxy_upgrade_rug",
    "governance_hijack",
    "approval_drain",
    "toxic_sandwich",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelManifestFile {
    schema_version: String,
    models: Vec<ModelManifestEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ModelTier {
    TierA,
    TierB,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RolloutMode {
    Shadow,
    AlertOnly,
    PolicyAssisted,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelManifestEntry {
    model_id: String,
    tier: ModelTier,
    onnx_path: String,
    onnx_sha256: String,
    opset: u32,
    quantization: String,
    input_shapes: BTreeMap<String, Vec<usize>>,
    class_labels: Vec<String>,
    temperature_q16: u32,
    calibration_corpus_path: String,
    calibration_corpus_sha256: String,
    golden_vectors_path: String,
    golden_vectors_sha256: String,
    max_fpr_bps: u16,
    max_fp32_drift_bps: u16,
    rollout_mode: RolloutMode,
}

#[derive(Debug, Deserialize)]
struct GoldenVectorSuite {
    schema_version: String,
    class_labels: Vec<String>,
    tier_a: Vec<TierAGoldenVector>,
    tier_b: Vec<TierBGoldenVector>,
}

#[derive(Debug, Deserialize)]
struct TierAGoldenVector {
    name: String,
    expected_top_class: String,
    calldata_hex: String,
    target_code_hex: String,
    tier_a_meta: Vec<i32>,
    expected_class_probs_bps: [u16; NUM_CLASSES],
    expected_uncertainty_bps: u16,
    expected_top_frame_indices: [u8; 4],
    max_tolerance_bps: u16,
}

#[derive(Debug, Deserialize)]
struct TierBGoldenFrame {
    frame_index: usize,
    calldata_hex: String,
    frame_meta: Vec<i32>,
}

#[derive(Debug, Deserialize)]
struct TierBGoldenVector {
    name: String,
    expected_top_class: String,
    frames: Vec<TierBGoldenFrame>,
    state_diff_features: Vec<i32>,
    expected_class_probs_bps: [u16; NUM_CLASSES],
    expected_uncertainty_bps: u16,
    expected_top_frame_indices: [u8; 4],
    max_tolerance_bps: u16,
}

#[derive(Debug, Deserialize)]
struct CalibrationCorpus {
    schema_version: String,
    temperature_q16: u32,
    samples_per_class: u32,
    empirical_fpr_bps: u16,
    max_fp32_drift_bps: u16,
    models: BTreeMap<String, String>,
}

struct VerifiedEntries {
    referenced_files: BTreeSet<String>,
    verified_models: BTreeMap<String, (String, u32, u16, u16)>,
    golden_bytes: Vec<u8>,
    calib_bytes: Vec<u8>,
}

struct GoldenCounts {
    tier_a: usize,
    tier_b: usize,
}

#[derive(Default)]
struct SharedArtifactCache {
    entries: Vec<(PathBuf, [u8; 32], Vec<u8>)>,
    #[cfg(test)]
    disk_reads: usize,
}

impl SharedArtifactCache {
    fn verify_pinned_cached(
        &mut self,
        workspace_root: &Path,
        model_id: &str,
        field: &str,
        rel_path: &str,
        expected_hex: &str,
    ) -> Result<usize, String> {
        let expected = parse_pinned_sha256(model_id, field, expected_hex)?;
        let full_path = workspace_root.join(rel_path);
        if let Some((idx, (_, cached_sha, _))) = self
            .entries
            .iter()
            .enumerate()
            .find(|(_, (p, _, _))| p == &full_path)
        {
            if *cached_sha != expected {
                return Err(format!(
                    "{model_id}: SHA-256 mismatch for '{rel_path}' (expected {expected_hex}, actual {})",
                    hex::encode(cached_sha)
                ));
            }
            return Ok(idx);
        }
        let bytes = verify_pinned_file(workspace_root, model_id, field, rel_path, expected_hex)?;
        #[cfg(test)]
        {
            self.disk_reads = self.disk_reads.saturating_add(1);
        }
        let idx = self.entries.len();
        self.entries.push((full_path, expected, bytes));
        Ok(idx)
    }

    fn bytes_at(&self, idx: usize) -> Option<&[u8]> {
        self.entries.get(idx).map(|(_, _, b)| b.as_slice())
    }

    fn take_bytes(&mut self, idx: usize) -> Option<Vec<u8>> {
        self.entries.get_mut(idx).map(|(_, _, b)| std::mem::take(b))
    }
}

#[derive(Default)]
struct EntryAccumulator {
    seen_ids: BTreeSet<String>,
    seen_tier_a: bool,
    seen_tier_b: bool,
    referenced_files: BTreeSet<String>,
    verified_models: BTreeMap<String, (String, u32, u16, u16)>,
    shared_cache: SharedArtifactCache,
    golden_pin: Option<(String, usize)>,
    calib_pin: Option<(String, usize)>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let models_dir = workspace_root.join("models");
    let manifest_path = workspace_root.join(MANIFEST_REL_PATH);
    reject_symlink(&models_dir)?;
    reject_symlink(&manifest_path)?;

    let raw_toml = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed reading {}: {e}", manifest_path.display()))?;
    let manifest: ModelManifestFile = toml::from_str(&raw_toml)
        .map_err(|e| format!("failed parsing {MANIFEST_REL_PATH}: {e}"))?;

    if manifest.schema_version != EXPECTED_SCHEMA_VERSION {
        return Err(format!(
            "{MANIFEST_REL_PATH}: unsupported schema_version '{}' (expected '{EXPECTED_SCHEMA_VERSION}')",
            manifest.schema_version
        ));
    }

    let verified = verify_manifest_entries(workspace_root, &manifest)?;

    // Verify 100% disk parity under `models/` (every non-manifest file must be referenced).
    let mut disk_files = BTreeSet::new();
    collect_model_files(&models_dir, workspace_root, &mut disk_files)?;
    if disk_files != verified.referenced_files {
        let extra_on_disk: Vec<&String> =
            disk_files.difference(&verified.referenced_files).collect();
        let missing_on_disk: Vec<&String> =
            verified.referenced_files.difference(&disk_files).collect();
        return Err(format!(
            "models/ disk parity mismatch: unreferenced_on_disk={extra_on_disk:?}, missing_on_disk={missing_on_disk:?}"
        ));
    }

    let max_allowed_tol = manifest
        .models
        .iter()
        .map(|m| m.max_fp32_drift_bps)
        .min()
        .unwrap_or(MAX_ALLOWED_DRIFT_BPS);
    let golden_counts = validate_golden_vectors(&verified.golden_bytes, max_allowed_tol)?;
    let samples_per_class =
        validate_calibration_corpus(&verified.calib_bytes, &verified.verified_models)?;

    Ok(format!(
        "verify-models PASS: {} pinned models (tier_a + tier_b), {} artifact files 100% disk/manifest SHA-256 verified, {} Tier-A + {} Tier-B golden vectors valid, calibration corpus verified ({samples_per_class} samples/class)",
        manifest.models.len(),
        disk_files.len(),
        golden_counts.tier_a,
        golden_counts.tier_b,
    ))
}

fn verify_manifest_entries(
    workspace_root: &Path,
    manifest: &ModelManifestFile,
) -> Result<VerifiedEntries, String> {
    let mut acc = EntryAccumulator::default();
    for entry in &manifest.models {
        verify_single_entry(workspace_root, entry, &mut acc)?;
    }

    if !acc.seen_tier_a {
        return Err(format!(
            "{MANIFEST_REL_PATH}: missing required tier_a model entry"
        ));
    }
    if !acc.seen_tier_b {
        return Err(format!(
            "{MANIFEST_REL_PATH}: missing required tier_b model entry"
        ));
    }

    let (_, golden_idx) = acc
        .golden_pin
        .ok_or_else(|| format!("{MANIFEST_REL_PATH}: missing verified golden_vectors"))?;
    let (_, calib_idx) = acc
        .calib_pin
        .ok_or_else(|| format!("{MANIFEST_REL_PATH}: missing verified calibration_corpus"))?;

    let golden_bytes = acc
        .shared_cache
        .take_bytes(golden_idx)
        .ok_or_else(|| format!("{MANIFEST_REL_PATH}: missing cached golden_vectors"))?;
    let calib_bytes = acc
        .shared_cache
        .take_bytes(calib_idx)
        .ok_or_else(|| format!("{MANIFEST_REL_PATH}: missing cached calibration_corpus"))?;

    Ok(VerifiedEntries {
        referenced_files: acc.referenced_files,
        verified_models: acc.verified_models,
        golden_bytes,
        calib_bytes,
    })
}

fn verify_single_entry(
    workspace_root: &Path,
    entry: &ModelManifestEntry,
    acc: &mut EntryAccumulator,
) -> Result<(), String> {
    if entry.model_id.trim().is_empty() {
        return Err(format!("{MANIFEST_REL_PATH}: model_id must be non-empty"));
    }
    if !acc.seen_ids.insert(entry.model_id.clone()) {
        return Err(format!(
            "{MANIFEST_REL_PATH}: duplicate model_id '{}'",
            entry.model_id
        ));
    }
    match entry.tier {
        ModelTier::TierA => {
            if acc.seen_tier_a {
                return Err(format!("{MANIFEST_REL_PATH}: duplicate tier_a model entry"));
            }
            acc.seen_tier_a = true;
        }
        ModelTier::TierB => {
            if acc.seen_tier_b {
                return Err(format!("{MANIFEST_REL_PATH}: duplicate tier_b model entry"));
            }
            acc.seen_tier_b = true;
        }
    }

    validate_entry_metadata(entry)?;

    let onnx_rel = validate_models_rel_path(&entry.model_id, "onnx_path", &entry.onnx_path)?;
    if Path::new(&onnx_rel).extension().and_then(|e| e.to_str()) != Some("onnx") {
        return Err(format!(
            "{}: onnx_path '{onnx_rel}' must have a lowercase .onnx extension",
            entry.model_id
        ));
    }
    let onnx_bytes = verify_pinned_file(
        workspace_root,
        &entry.model_id,
        "onnx_path",
        &onnx_rel,
        &entry.onnx_sha256,
    )?;
    if onnx_bytes.is_empty() {
        return Err(format!(
            "{}: ONNX artifact '{onnx_rel}' is empty",
            entry.model_id
        ));
    }
    acc.referenced_files.insert(onnx_rel);

    let calib_rel = validate_models_rel_path(
        &entry.model_id,
        "calibration_corpus_path",
        &entry.calibration_corpus_path,
    )?;
    let calib_idx = acc.shared_cache.verify_pinned_cached(
        workspace_root,
        &entry.model_id,
        "calibration_corpus_path",
        &calib_rel,
        &entry.calibration_corpus_sha256,
    )?;
    acc.referenced_files.insert(calib_rel.clone());
    pin_shared_artifact(
        &mut acc.calib_pin,
        &acc.shared_cache,
        &entry.model_id,
        "calibration_corpus",
        calib_rel,
        calib_idx,
    )?;

    let golden_rel = validate_models_rel_path(
        &entry.model_id,
        "golden_vectors_path",
        &entry.golden_vectors_path,
    )?;
    let golden_idx = acc.shared_cache.verify_pinned_cached(
        workspace_root,
        &entry.model_id,
        "golden_vectors_path",
        &golden_rel,
        &entry.golden_vectors_sha256,
    )?;
    acc.referenced_files.insert(golden_rel.clone());
    pin_shared_artifact(
        &mut acc.golden_pin,
        &acc.shared_cache,
        &entry.model_id,
        "golden_vectors",
        golden_rel,
        golden_idx,
    )?;

    acc.verified_models.insert(
        entry.model_id.clone(),
        (
            entry.onnx_sha256.clone(),
            entry.temperature_q16,
            entry.max_fpr_bps,
            entry.max_fp32_drift_bps,
        ),
    );
    Ok(())
}

fn pin_shared_artifact(
    slot: &mut Option<(String, usize)>,
    cache: &SharedArtifactCache,
    model_id: &str,
    label: &str,
    rel: String,
    idx: usize,
) -> Result<(), String> {
    if let Some((prev_path, prev_idx)) = slot {
        if prev_path != &rel
            || (*prev_idx != idx && cache.bytes_at(*prev_idx) != cache.bytes_at(idx))
        {
            return Err(format!(
                "{model_id}: {label} differs across model tiers ({prev_path} vs {rel})"
            ));
        }
    } else {
        *slot = Some((rel, idx));
    }
    Ok(())
}

fn has_canonical_class_labels(labels: &[String]) -> bool {
    labels.len() == CANONICAL_CLASS_LABELS.len()
        && labels
            .iter()
            .zip(CANONICAL_CLASS_LABELS.iter())
            .all(|(actual, expected)| actual.as_str() == *expected)
}

fn validate_entry_metadata(entry: &ModelManifestEntry) -> Result<(), String> {
    if !(MIN_ONNX_OPSET..=MAX_ONNX_OPSET).contains(&entry.opset) {
        return Err(format!(
            "{}: opset {} outside permitted range {MIN_ONNX_OPSET}..={MAX_ONNX_OPSET}",
            entry.model_id, entry.opset
        ));
    }
    if entry.quantization.trim().is_empty() {
        return Err(format!(
            "{}: quantization must be non-empty",
            entry.model_id
        ));
    }
    if entry.temperature_q16 == 0 {
        return Err(format!("{}: temperature_q16 must be > 0", entry.model_id));
    }
    if entry.max_fpr_bps > MAX_ALLOWED_FPR_BPS {
        return Err(format!(
            "{}: max_fpr_bps {} exceeds SPEC-14 limit {MAX_ALLOWED_FPR_BPS}",
            entry.model_id, entry.max_fpr_bps
        ));
    }
    if entry.max_fp32_drift_bps > MAX_ALLOWED_DRIFT_BPS {
        return Err(format!(
            "{}: max_fp32_drift_bps {} exceeds SPEC-14 limit {MAX_ALLOWED_DRIFT_BPS}",
            entry.model_id, entry.max_fp32_drift_bps
        ));
    }
    match entry.rollout_mode {
        RolloutMode::Shadow | RolloutMode::AlertOnly | RolloutMode::PolicyAssisted => {}
    }

    if !has_canonical_class_labels(&entry.class_labels) {
        return Err(format!(
            "{}: class_labels mismatch (expected {CANONICAL_CLASS_LABELS:?}, got {:?})",
            entry.model_id, entry.class_labels
        ));
    }

    let expected_shapes: &[(&str, &[usize])] = match entry.tier {
        ModelTier::TierA => &TIER_A_EXPECTED_SHAPES,
        ModelTier::TierB => &TIER_B_EXPECTED_SHAPES,
    };

    if entry.input_shapes.len() != expected_shapes.len() {
        return Err(format!(
            "{}: expected {} input_shapes, got {}",
            entry.model_id,
            expected_shapes.len(),
            entry.input_shapes.len()
        ));
    }
    for &(name, exp_shape) in expected_shapes {
        match entry.input_shapes.get(name) {
            Some(actual_shape) if actual_shape.as_slice() == exp_shape => {}
            other => {
                return Err(format!(
                    "{}: input '{name}' shape mismatch (expected {exp_shape:?}, got {other:?})",
                    entry.model_id
                ));
            }
        }
    }
    Ok(())
}

fn validate_models_rel_path(model_id: &str, field: &str, raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\\') {
        return Err(format!("{model_id}: invalid {field} '{raw}'"));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(format!(
            "{model_id}: {field} '{raw}' must be a repo-relative path under models/"
        ));
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(os) => {
                let seg = os.to_str().ok_or_else(|| {
                    format!("{model_id}: non-UTF-8 path segment in {field} '{raw}'")
                })?;
                parts.push(seg);
            }
            _ => {
                return Err(format!(
                    "{model_id}: non-normalized path component forbidden in {field} '{raw}'"
                ));
            }
        }
    }
    if parts.first().copied() != Some("models") || parts.len() < 2 {
        return Err(format!(
            "{model_id}: {field} '{raw}' must live beneath models/"
        ));
    }
    let normalized = parts.join("/");
    if normalized == MANIFEST_REL_PATH {
        return Err(format!(
            "{model_id}: {field} cannot reference {MANIFEST_REL_PATH}"
        ));
    }
    Ok(normalized)
}

fn parse_pinned_sha256(model_id: &str, field: &str, digest_hex: &str) -> Result<[u8; 32], String> {
    if digest_hex.len() != 64
        || !digest_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "{model_id}: {field} '{digest_hex}' must be 64 lowercase hex characters"
        ));
    }
    let decoded =
        hex::decode(digest_hex).map_err(|e| format!("{model_id}: invalid hex in {field}: {e}"))?;
    let mut out = [0u8; 32];
    if decoded.len() != 32 {
        return Err(format!(
            "{model_id}: {field} decoded to {} bytes, expected 32",
            decoded.len()
        ));
    }
    out.copy_from_slice(&decoded);
    if out == [0u8; 32] {
        return Err(format!(
            "{model_id}: {field} all-zero placeholder SHA-256 digest is forbidden"
        ));
    }
    Ok(out)
}

fn verify_pinned_file(
    workspace_root: &Path,
    model_id: &str,
    field: &str,
    rel_path: &str,
    expected_hex: &str,
) -> Result<Vec<u8>, String> {
    let expected = parse_pinned_sha256(model_id, field, expected_hex)?;
    let full_path = workspace_root.join(rel_path);
    reject_symlink(&full_path)?;
    let bytes = fs::read(&full_path)
        .map_err(|e| format!("{model_id}: failed reading '{rel_path}': {e}"))?;
    let actual_digest = Sha256::digest(&bytes);
    if actual_digest.as_slice() != expected {
        return Err(format!(
            "{model_id}: SHA-256 mismatch for '{rel_path}' (expected {expected_hex}, actual {})",
            hex::encode(actual_digest)
        ));
    }
    Ok(bytes)
}

fn validate_golden_vectors(
    golden_bytes: &[u8],
    max_allowed_tol_bps: u16,
) -> Result<GoldenCounts, String> {
    let suite: GoldenVectorSuite = serde_json::from_slice(golden_bytes)
        .map_err(|e| format!("failed parsing golden_vectors.json: {e}"))?;
    if suite.schema_version != EXPECTED_SCHEMA_VERSION {
        return Err(format!(
            "golden_vectors.json: unsupported schema_version '{}' (expected '{EXPECTED_SCHEMA_VERSION}')",
            suite.schema_version
        ));
    }
    if !has_canonical_class_labels(&suite.class_labels) {
        return Err(format!(
            "golden_vectors.json: class_labels mismatch (expected {CANONICAL_CLASS_LABELS:?}, got {:?})",
            suite.class_labels
        ));
    }
    if suite.tier_a.is_empty() || suite.tier_b.is_empty() {
        return Err(
            "golden_vectors.json must contain non-empty tier_a and tier_b vector suites".to_owned(),
        );
    }

    for vec in &suite.tier_a {
        validate_common_golden_fields(
            &vec.name,
            &vec.expected_top_class,
            vec.expected_class_probs_bps,
            vec.expected_uncertainty_bps,
            vec.max_tolerance_bps,
            max_allowed_tol_bps,
        )?;
        let _ = hex::decode(&vec.calldata_hex)
            .map_err(|e| format!("golden {}: invalid calldata_hex: {e}", vec.name))?;
        let _ = hex::decode(&vec.target_code_hex)
            .map_err(|e| format!("golden {}: invalid target_code_hex: {e}", vec.name))?;
        if vec.tier_a_meta.len() != TIER_A_META_LEN {
            return Err(format!(
                "golden {}: tier_a_meta length {} != {TIER_A_META_LEN}",
                vec.name,
                vec.tier_a_meta.len()
            ));
        }
        if vec.expected_top_frame_indices != [0, 0, 0, 0] {
            return Err(format!(
                "golden {}: Tier A expected_top_frame_indices must be [0, 0, 0, 0], got {:?}",
                vec.name, vec.expected_top_frame_indices
            ));
        }
    }

    for vec in &suite.tier_b {
        validate_common_golden_fields(
            &vec.name,
            &vec.expected_top_class,
            vec.expected_class_probs_bps,
            vec.expected_uncertainty_bps,
            vec.max_tolerance_bps,
            max_allowed_tol_bps,
        )?;
        if vec.state_diff_features.len() != TIER_B_STATE_DIFF_LEN {
            return Err(format!(
                "golden {}: state_diff_features length {} != {TIER_B_STATE_DIFF_LEN}",
                vec.name,
                vec.state_diff_features.len()
            ));
        }
        for frame in &vec.frames {
            if frame.frame_index >= TIER_B_MAX_FRAMES {
                return Err(format!(
                    "golden {}: frame_index {} >= {TIER_B_MAX_FRAMES}",
                    vec.name, frame.frame_index
                ));
            }
            if frame.frame_meta.len() != TIER_B_FRAME_META_LEN {
                return Err(format!(
                    "golden {}: frame {} meta length {} != {TIER_B_FRAME_META_LEN}",
                    vec.name,
                    frame.frame_index,
                    frame.frame_meta.len()
                ));
            }
            let _ = hex::decode(&frame.calldata_hex).map_err(|e| {
                format!(
                    "golden {}: frame {} invalid calldata_hex: {e}",
                    vec.name, frame.frame_index
                )
            })?;
        }
        for &idx in &vec.expected_top_frame_indices {
            if usize::from(idx) >= TIER_B_MAX_FRAMES {
                return Err(format!(
                    "golden {}: top_frame_index {idx} >= {TIER_B_MAX_FRAMES}",
                    vec.name
                ));
            }
        }
    }

    Ok(GoldenCounts {
        tier_a: suite.tier_a.len(),
        tier_b: suite.tier_b.len(),
    })
}

fn validate_common_golden_fields(
    name: &str,
    expected_top_class: &str,
    probs: [u16; NUM_CLASSES],
    uncertainty_bps: u16,
    max_tolerance_bps: u16,
    max_allowed_tol_bps: u16,
) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("golden vector name must be non-empty".to_owned());
    }
    if !CANONICAL_CLASS_LABELS.contains(&expected_top_class) {
        return Err(format!(
            "golden {name}: unknown expected_top_class '{expected_top_class}'"
        ));
    }
    let sum: u32 = probs.iter().map(|&p| u32::from(p)).sum();
    if sum != BPS_TOTAL {
        return Err(format!(
            "golden {name}: expected_class_probs_bps sum {sum} != {BPS_TOTAL}"
        ));
    }
    if u32::from(uncertainty_bps) > BPS_TOTAL {
        return Err(format!(
            "golden {name}: expected_uncertainty_bps {uncertainty_bps} > {BPS_TOTAL}"
        ));
    }
    if max_tolerance_bps > max_allowed_tol_bps {
        return Err(format!(
            "golden {name}: max_tolerance_bps {max_tolerance_bps} > manifest max_fp32_drift_bps {max_allowed_tol_bps}"
        ));
    }
    Ok(())
}

fn validate_calibration_corpus(
    calib_bytes: &[u8],
    verified_models: &BTreeMap<String, (String, u32, u16, u16)>,
) -> Result<u32, String> {
    let corpus: CalibrationCorpus = serde_json::from_slice(calib_bytes)
        .map_err(|e| format!("failed parsing calibration_corpus.json: {e}"))?;
    if corpus.schema_version != EXPECTED_SCHEMA_VERSION {
        return Err(format!(
            "calibration_corpus.json: unsupported schema_version '{}' (expected '{EXPECTED_SCHEMA_VERSION}')",
            corpus.schema_version
        ));
    }
    if corpus.temperature_q16 == 0 {
        return Err("calibration_corpus.json: temperature_q16 must be > 0".to_owned());
    }
    if corpus.samples_per_class == 0 {
        return Err("calibration_corpus.json: samples_per_class must be > 0".to_owned());
    }
    if corpus.empirical_fpr_bps > MAX_ALLOWED_FPR_BPS {
        return Err(format!(
            "calibration_corpus.json: empirical_fpr_bps {} exceeds {MAX_ALLOWED_FPR_BPS}",
            corpus.empirical_fpr_bps
        ));
    }
    if corpus.max_fp32_drift_bps > MAX_ALLOWED_DRIFT_BPS {
        return Err(format!(
            "calibration_corpus.json: max_fp32_drift_bps {} exceeds {MAX_ALLOWED_DRIFT_BPS}",
            corpus.max_fp32_drift_bps
        ));
    }
    for (model_id, (onnx_sha, temp_q16, max_fpr, max_drift)) in verified_models {
        if corpus.temperature_q16 != *temp_q16 {
            return Err(format!(
                "calibration_corpus.json: temperature_q16 {} != manifest {model_id} temperature_q16 {temp_q16}",
                corpus.temperature_q16
            ));
        }
        if corpus.empirical_fpr_bps > *max_fpr {
            return Err(format!(
                "calibration_corpus.json: empirical_fpr_bps {} > manifest {model_id} max_fpr_bps {max_fpr}",
                corpus.empirical_fpr_bps
            ));
        }
        if corpus.max_fp32_drift_bps > *max_drift {
            return Err(format!(
                "calibration_corpus.json: max_fp32_drift_bps {} > manifest {model_id} max_fp32_drift_bps {max_drift}",
                corpus.max_fp32_drift_bps
            ));
        }
        match corpus.models.get(model_id) {
            Some(pinned) if pinned == onnx_sha => {}
            other => {
                return Err(format!(
                    "calibration_corpus.json: model '{model_id}' digest mismatch (expected {onnx_sha}, got {other:?})"
                ));
            }
        }
    }
    Ok(corpus.samples_per_class)
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden under models/: {}",
            path.display()
        ));
    }
    Ok(())
}

fn collect_model_files(
    dir: &Path,
    workspace_root: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path: PathBuf = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden under models/: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_model_files(&path, workspace_root, out)?;
        } else if meta.is_file() {
            let rel_path = path
                .strip_prefix(workspace_root)
                .map_err(|e| format!("strip_prefix failed: {e}"))?;
            let mut parts = Vec::new();
            for comp in rel_path.components() {
                let Component::Normal(os) = comp else {
                    return Err(format!(
                        "unexpected non-normal path component in {}",
                        path.display()
                    ));
                };
                let seg = os.to_str().ok_or_else(|| {
                    format!("non-UTF-8 path forbidden under models/: {}", path.display())
                })?;
                if seg.contains('\\') {
                    return Err(format!(
                        "backslash forbidden under models/: {}",
                        path.display()
                    ));
                }
                parts.push(seg);
            }
            let rel = parts.join("/");
            if rel == MANIFEST_REL_PATH {
                continue;
            }
            if !out.insert(rel.clone()) {
                return Err(format!("duplicate normalized path under models/: {rel}"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::run;
    use crate::scratch::Scratch;

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    fn copy_models_into(scratch: &Scratch) {
        let src_models = workspace_root().join("models");
        let files = [
            "models/manifest.toml",
            "models/fixtures/tier_a_sentinel_v1.onnx",
            "models/fixtures/tier_b_sentinel_v1.onnx",
            "models/fixtures/golden_vectors.json",
            "models/fixtures/calibration_corpus.json",
        ];
        for rel in files {
            let src = src_models.parent().unwrap().join(rel);
            let bytes = fs::read(&src).unwrap();
            let dst = scratch.root().join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&dst, bytes).unwrap();
        }
    }

    #[test]
    fn verify_models_passes_on_workspace() {
        let summary = run(&workspace_root()).unwrap();
        assert!(summary.starts_with("verify-models PASS"), "{summary}");
        assert!(summary.contains("2 pinned models"), "{summary}");
        assert!(summary.contains("4 artifact files"), "{summary}");
    }

    #[test]
    fn verify_models_rejects_tampered_onnx_digest() {
        let scratch = Scratch::new("verify-models-tampered-onnx");
        copy_models_into(&scratch);
        let path = scratch
            .root()
            .join("models/fixtures/tier_a_sentinel_v1.onnx");
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(0xff);
        fs::write(&path, bytes).unwrap();

        let err = run(scratch.root()).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
    }

    #[test]
    fn verify_models_rejects_unreferenced_file_on_disk() {
        let scratch = Scratch::new("verify-models-extra-file");
        copy_models_into(&scratch);
        scratch.write("models/fixtures/rogue.onnx", "rogue");

        let err = run(scratch.root()).unwrap_err();
        assert!(err.contains("disk parity mismatch"), "{err}");
    }

    #[test]
    fn verify_models_rejects_fpr_drift_and_shape_violations() {
        let scratch = Scratch::new("verify-models-fpr");
        copy_models_into(&scratch);
        let manifest_path = scratch.root().join("models/manifest.toml");
        let orig = fs::read_to_string(&manifest_path).unwrap();

        fs::write(
            &manifest_path,
            orig.replacen("max_fpr_bps = 5", "max_fpr_bps = 6", 1),
        )
        .unwrap();
        let err = run(scratch.root()).unwrap_err();
        assert!(err.contains("max_fpr_bps 6 exceeds SPEC-14 limit"), "{err}");

        fs::write(
            &manifest_path,
            orig.replacen("max_fp32_drift_bps = 15", "max_fp32_drift_bps = 16", 1),
        )
        .unwrap();
        let err = run(scratch.root()).unwrap_err();
        assert!(
            err.contains("max_fp32_drift_bps 16 exceeds SPEC-14 limit"),
            "{err}"
        );

        fs::write(
            &manifest_path,
            orig.replacen(
                "calldata_tokens = [1, 1024]",
                "calldata_tokens = [1, 512]",
                1,
            ),
        )
        .unwrap();
        let err = run(scratch.root()).unwrap_err();
        assert!(
            err.contains("input 'calldata_tokens' shape mismatch"),
            "{err}"
        );

        fs::write(&manifest_path, orig.replacen("opset = 21", "opset = 18", 1)).unwrap();
        let err = run(scratch.root()).unwrap_err();
        assert!(err.contains("opset 18 outside permitted range"), "{err}");
    }

    #[test]
    fn verify_models_shared_artifact_cache_dedups_and_rejects_mismatched_tier_digest() {
        let scratch = Scratch::new("verify-models-shared-cache");
        copy_models_into(&scratch);
        let root = scratch.root();

        let raw = fs::read_to_string(root.join("models/manifest.toml")).unwrap();
        let manifest: super::ModelManifestFile = toml::from_str(&raw).unwrap();
        let mut acc = super::EntryAccumulator::default();
        for entry in &manifest.models {
            super::verify_single_entry(root, entry, &mut acc).unwrap();
        }
        // Calibration corpus + golden vectors are shared by Tier A and Tier B -> 2 disk reads total!
        assert_eq!(acc.shared_cache.disk_reads, 2);

        // Tampering Tier B's pinned golden_vectors_sha256 on the SAME cached path MUST fail closed!
        let mut tampered_manifest: super::ModelManifestFile = toml::from_str(&raw).unwrap();
        if let Some(tier_b) = tampered_manifest.models.get_mut(1) {
            tier_b.golden_vectors_sha256 = "f".repeat(64);
        }
        let mut acc2 = super::EntryAccumulator::default();
        assert_eq!(tampered_manifest.models.len(), 2);
        if let [tier_a, tier_b] = tampered_manifest.models.as_slice() {
            super::verify_single_entry(root, tier_a, &mut acc2).unwrap();
            let err = super::verify_single_entry(root, tier_b, &mut acc2)
                .expect_err("divergent SHA-256 on shared cached path must fail closed");
            assert!(err.contains("SHA-256 mismatch"), "{err}");
        }
        // Must reject directly from cached digest without re-reading disk!
        assert_eq!(acc2.shared_cache.disk_reads, 2);
    }
}
