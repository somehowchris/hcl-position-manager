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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ModelTier {
    #[default]
    TierA,
    TierB,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RolloutMode {
    #[default]
    Shadow,
    AlertOnly,
    PolicyAssisted,
}

#[derive(Debug, Default, Deserialize)]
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
    let manifest = parse_manifest_toml(&raw_toml)?;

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
    if let Some(rest) = raw.strip_prefix("models/")
        && !rest.is_empty()
        && raw != MANIFEST_REL_PATH
        && !raw.as_bytes().contains(&b'\\')
        && rest
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
    {
        return Ok(String::from(raw));
    }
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
    if !verify_models_fast::is_64_lower_hex(digest_hex.as_bytes()) {
        return Err(format!(
            "{model_id}: {field} '{digest_hex}' must be 64 lowercase hex characters"
        ));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(digest_hex, &mut out)
        .map_err(|e| format!("{model_id}: invalid hex in {field}: {e}"))?;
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
    if let Some(counts) =
        verify_models_fast::try_validate_golden_vectors_fast(golden_bytes, max_allowed_tol_bps)
    {
        return Ok(counts);
    }
    validate_golden_vectors_fallback(golden_bytes, max_allowed_tol_bps)
}

fn validate_golden_vectors_fallback(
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
    if let Some(samples) =
        verify_models_fast::try_validate_calibration_corpus_fast(calib_bytes, verified_models)
    {
        return Ok(samples);
    }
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

fn parse_manifest_toml(raw_toml: &str) -> Result<ModelManifestFile, String> {
    if let Some(parsed) = verify_models_fast::try_parse_manifest_toml_fast(raw_toml) {
        return Ok(parsed);
    }
    toml::from_str(raw_toml).map_err(|e| format!("failed parsing {MANIFEST_REL_PATH}: {e}"))
}

/// Zero-allocation SWAR JSON/hex validators and single-pass canonical TOML parser for
/// `verify-models`. Any escape, non-canonical syntax, unknown/duplicate key, or schema violation
/// returns `None` so callers fall back seamlessly to `serde_json` / `toml` with identical errors.
mod verify_models_fast {
    use std::collections::BTreeMap;

    use super::{
        BPS_TOTAL, CANONICAL_CLASS_LABELS, EXPECTED_SCHEMA_VERSION, GoldenCounts,
        MAX_ALLOWED_DRIFT_BPS, MAX_ALLOWED_FPR_BPS, ModelManifestEntry, ModelManifestFile,
        ModelTier, NUM_CLASSES, RolloutMode, TIER_A_META_LEN, TIER_B_FRAME_META_LEN,
        TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN,
    };

    const HI: u64 = 0x8080_8080_8080_8080;

    #[inline]
    const fn swar_all_hex<const LOWER_ONLY: bool>(w: u64) -> bool {
        if (w & HI) != 0 {
            return false;
        }
        let wh = w | HI;
        let dec = wh.wrapping_sub(0x3030_3030_3030_3030) & !wh.wrapping_sub(0x3a3a_3a3a_3a3a_3a3a);
        let aw = if LOWER_ONLY {
            wh
        } else {
            wh | 0x2020_2020_2020_2020
        };
        let alpha =
            aw.wrapping_sub(0x6161_6161_6161_6161) & !aw.wrapping_sub(0x6767_6767_6767_6767);
        ((dec | alpha) & HI) == HI
    }

    pub(super) fn is_64_lower_hex(bytes: &[u8]) -> bool {
        if bytes.len() != 64 {
            return false;
        }
        let (chunks, rem) = bytes.as_chunks::<8>();
        rem.is_empty()
            && chunks
                .iter()
                .all(|&c| swar_all_hex::<true>(u64::from_ne_bytes(c)))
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

    #[inline]
    const fn claim_bit(mask: &mut u16, bit: u16) -> Option<()> {
        if (*mask & bit) != 0 {
            return None;
        }
        *mask |= bit;
        Some(())
    }

    struct JsonCursor<'a>(&'a [u8]);

    impl<'a> JsonCursor<'a> {
        #[inline]
        fn eat(&mut self, lit: &[u8]) -> bool {
            self.0.strip_prefix(lit).is_some_and(|rest| {
                self.0 = rest;
                true
            })
        }

        #[inline]
        fn expect(&mut self, lit: &[u8]) -> Option<()> {
            self.eat(lit).then_some(())
        }

        #[inline]
        const fn skip_ws(&mut self) {
            if let Some((&b'\n', rest)) = self.0.split_first() {
                self.0 = rest;
            }
            while let Some((chunk, rest)) = self.0.split_first_chunk::<8>() {
                if u64::from_ne_bytes(*chunk) != 0x2020_2020_2020_2020 {
                    break;
                }
                self.0 = rest;
            }
            while let Some((&b, rest)) = self.0.split_first() {
                if !matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    break;
                }
                self.0 = rest;
            }
        }

        /// Reads an unescaped pure-ASCII JSON string slice without UTF-8 re-scanning.
        #[inline]
        fn read_ascii_bytes(&mut self) -> Option<&'a [u8]> {
            self.expect(b"\"")?;
            let mut off = 0usize;
            let (chunks, _) = self.0.as_chunks::<8>();
            for &c in chunks {
                if swar_ascii_str_stop(u64::from_ne_bytes(c)) {
                    break;
                }
                off = off.checked_add(8)?;
            }
            for &b in self.0.get(off..)? {
                if b == b'"' {
                    let slice = self.0.get(..off)?;
                    self.0 = self.0.get(off.checked_add(1)?..)?;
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
        fn validate_hex_str(&mut self) -> Option<()> {
            self.expect(b"\"")?;
            let mut off = 0usize;
            let (chunks, _) = self.0.as_chunks::<8>();
            for &c in chunks {
                if !swar_all_hex::<false>(u64::from_ne_bytes(c)) {
                    break;
                }
                off = off.checked_add(8)?;
            }
            for &b in self.0.get(off..)? {
                if b == b'"' {
                    off.is_multiple_of(2).then_some(())?;
                    self.0 = self.0.get(off.checked_add(1)?..)?;
                    return Some(());
                }
                b.is_ascii_hexdigit().then_some(())?;
                off = off.checked_add(1)?;
            }
            None
        }

        #[inline]
        fn read_u64(&mut self) -> Option<u64> {
            let first = *self.0.first()?;
            first.is_ascii_digit().then_some(())?;
            let (mut val, mut idx) = (u64::from(first.saturating_sub(b'0')), 1usize);
            if first == b'0' {
                let bad = self
                    .0
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                (!bad).then_some(())?;
            } else {
                while let Some(&b) = self.0.get(idx) {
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
            self.0 = self.0.get(idx..)?;
            Some(val)
        }

        #[inline]
        fn read_int<T: TryFrom<u64>>(&mut self) -> Option<T> {
            T::try_from(self.read_u64()?).ok()
        }

        #[inline]
        fn read_i32(&mut self) -> Option<i32> {
            let neg = self.eat(b"-");
            let mag = self.read_u64()?;
            if !neg {
                i32::try_from(mag).ok()
            } else if mag == 0x8000_0000 {
                Some(i32::MIN)
            } else {
                i32::try_from(mag).ok()?.checked_neg()
            }
        }

        fn skip_scalar(&mut self) -> Option<()> {
            match *self.0.first()? {
                b'"' => self.read_ascii_bytes().map(|_| ()),
                b'-' | b'0'..=b'9' => {
                    let _ = self.eat(b"-");
                    self.read_u64().map(|_| ())
                }
                b't' => self.expect(b"true"),
                b'f' => self.expect(b"false"),
                b'n' => self.expect(b"null"),
                _ => None,
            }
        }

        #[inline]
        fn parse_object(
            &mut self,
            mut on_kv: impl FnMut(&mut Self, &'a [u8]) -> Option<()>,
        ) -> Option<()> {
            self.skip_ws();
            self.expect(b"{")?;
            self.skip_ws();
            if self.eat(b"}") {
                return Some(());
            }
            loop {
                let k = self.read_ascii_bytes()?;
                self.skip_ws();
                self.expect(b":")?;
                self.skip_ws();
                on_kv(self, k)?;
                self.skip_ws();
                if !self.eat(b",") {
                    return self.expect(b"}");
                }
                self.skip_ws();
            }
        }

        #[inline]
        fn parse_array(
            &mut self,
            mut on_elem: impl FnMut(&mut Self) -> Option<()>,
        ) -> Option<usize> {
            self.expect(b"[")?;
            self.skip_ws();
            if self.eat(b"]") {
                return Some(0);
            }
            let mut count = 0usize;
            loop {
                on_elem(self)?;
                count = count.saturating_add(1);
                self.skip_ws();
                if !self.eat(b",") {
                    self.expect(b"]")?;
                    return Some(count);
                }
                self.skip_ws();
            }
        }

        fn validate_i32_array(&mut self, expected_len: usize) -> Option<()> {
            let mut n = 0usize;
            let total = self.parse_array(|c| {
                let _ = c.read_i32()?;
                n = n.saturating_add(1);
                (n <= expected_len).then_some(())
            })?;
            (total == expected_len).then_some(())
        }

        fn validate_tier_b_frame(&mut self) -> Option<()> {
            let mut mask = 0u16;
            self.parse_object(|c, k| {
                let bit = match k {
                    b"frame_index" => (c.read_int::<usize>()? < TIER_B_MAX_FRAMES).then_some(1)?,
                    b"calldata_hex" => c.validate_hex_str().map(|()| 1 << 1)?,
                    b"frame_meta" => c
                        .validate_i32_array(TIER_B_FRAME_META_LEN)
                        .map(|()| 1 << 2)?,
                    _ => return None,
                };
                claim_bit(&mut mask, bit)
            })?;
            (mask == 0b111).then_some(())
        }

        fn validate_golden_item(&mut self, tier: ModelTier, max_tol: u16) -> Option<()> {
            let is_tier_a = tier == ModelTier::TierA;
            let mut mask = 0u16;
            self.parse_object(|c, k| {
                let bit = match k {
                    b"name" => c
                        .read_ascii_bytes()?
                        .iter()
                        .any(|b| !b.is_ascii_whitespace())
                        .then_some(1 << 0)?,
                    b"expected_top_class" => {
                        let cls = c.read_ascii_bytes()?;
                        CANONICAL_CLASS_LABELS
                            .iter()
                            .any(|l| l.as_bytes() == cls)
                            .then_some(1 << 1)?
                    }
                    b"expected_class_probs_bps" => {
                        let mut sum = 0u32;
                        let n = c.parse_array(|c| {
                            sum = sum.checked_add(u32::from(c.read_int::<u16>()?))?;
                            Some(())
                        })?;
                        (n == NUM_CLASSES && sum == BPS_TOTAL).then_some(1 << 2)?
                    }
                    b"expected_uncertainty_bps" => {
                        (u32::from(c.read_int::<u16>()?) <= BPS_TOTAL).then_some(1 << 3)?
                    }
                    b"expected_top_frame_indices" => {
                        let n = c.parse_array(|c| {
                            let v = c.read_int::<u8>()?;
                            ((is_tier_a && v == 0)
                                || (!is_tier_a && usize::from(v) < TIER_B_MAX_FRAMES))
                                .then_some(())
                        })?;
                        (n == 4).then_some(1 << 4)?
                    }
                    b"max_tolerance_bps" => (c.read_int::<u16>()? <= max_tol).then_some(1 << 5)?,
                    b"calldata_hex" if is_tier_a => c.validate_hex_str().map(|()| 1 << 6)?,
                    b"target_code_hex" if is_tier_a => c.validate_hex_str().map(|()| 1 << 7)?,
                    b"tier_a_meta" if is_tier_a => {
                        c.validate_i32_array(TIER_A_META_LEN).map(|()| 1 << 8)?
                    }
                    b"frames" if !is_tier_a => {
                        c.parse_array(Self::validate_tier_b_frame).map(|_| 1 << 6)?
                    }
                    b"state_diff_features" if !is_tier_a => c
                        .validate_i32_array(TIER_B_STATE_DIFF_LEN)
                        .map(|()| 1 << 7)?,
                    _ => return None,
                };
                claim_bit(&mut mask, bit)
            })?;
            (mask == if is_tier_a { 0x1ff } else { 0xff }).then_some(())
        }
    }

    pub(super) fn try_validate_golden_vectors_fast(
        bytes: &[u8],
        max_tol: u16,
    ) -> Option<GoldenCounts> {
        let mut c = JsonCursor(bytes);
        let (mut mask, mut tier_a, mut tier_b) = (0u16, 0usize, 0usize);
        c.parse_object(|c, k| {
            let bit = match k {
                b"schema_version" => (c.read_ascii_bytes()? == EXPECTED_SCHEMA_VERSION.as_bytes())
                    .then_some(1 << 0)?,
                b"class_labels" => {
                    let mut idx = 0usize;
                    let n = c.parse_array(|c| {
                        let exp = CANONICAL_CLASS_LABELS.get(idx)?.as_bytes();
                        (c.read_ascii_bytes()? == exp).then_some(())?;
                        idx = idx.saturating_add(1);
                        Some(())
                    })?;
                    (n == NUM_CLASSES).then_some(1 << 1)?
                }
                b"tier_a" => {
                    tier_a =
                        c.parse_array(|c| c.validate_golden_item(ModelTier::TierA, max_tol))?;
                    (tier_a > 0).then_some(1 << 2)?
                }
                b"tier_b" => {
                    tier_b =
                        c.parse_array(|c| c.validate_golden_item(ModelTier::TierB, max_tol))?;
                    (tier_b > 0).then_some(1 << 3)?
                }
                _ => return None,
            };
            claim_bit(&mut mask, bit)
        })?;
        c.skip_ws();
        (mask == 0b1111 && c.0.is_empty()).then_some(GoldenCounts { tier_a, tier_b })
    }

    pub(super) fn try_validate_calibration_corpus_fast(
        bytes: &[u8],
        verified_models: &BTreeMap<String, (String, u32, u16, u16)>,
    ) -> Option<u32> {
        let mut c = JsonCursor(bytes);
        let (mut mask, mut temp_q16, mut samples, mut fpr, mut drift) =
            (0u16, 0u32, 0u32, 0u16, 0u16);
        let (mut matched_models, mut seen_len, mut seen_keys) =
            (0usize, 0usize, [b"".as_slice(); 16]);
        c.parse_object(|c, k| {
            let bit = match k {
                b"schema_version" => (c.read_ascii_bytes()? == EXPECTED_SCHEMA_VERSION.as_bytes())
                    .then_some(1 << 0)?,
                b"temperature_q16" => {
                    temp_q16 = c.read_int::<u32>().filter(|&v| v > 0)?;
                    1 << 1
                }
                b"samples_per_class" => {
                    samples = c.read_int::<u32>().filter(|&v| v > 0)?;
                    1 << 2
                }
                b"empirical_fpr_bps" => {
                    fpr = c.read_int::<u16>().filter(|&v| v <= MAX_ALLOWED_FPR_BPS)?;
                    1 << 3
                }
                b"max_fp32_drift_bps" => {
                    drift = c
                        .read_int::<u16>()
                        .filter(|&v| v <= MAX_ALLOWED_DRIFT_BPS)?;
                    1 << 4
                }
                b"models" => {
                    c.parse_object(|c, mk| {
                        let mv = c.read_ascii_bytes()?;
                        (!seen_keys.get(..seen_len)?.contains(&mk)).then_some(())?;
                        *seen_keys.get_mut(seen_len)? = mk;
                        seen_len = seen_len.saturating_add(1);
                        if let Some((sha, _, _, _)) =
                            verified_models.get(core::str::from_utf8(mk).ok()?)
                        {
                            (sha.as_bytes() == mv).then_some(())?;
                            matched_models = matched_models.saturating_add(1);
                        }
                        Some(())
                    })?;
                    1 << 5
                }
                _ => return c.skip_scalar(),
            };
            claim_bit(&mut mask, bit)
        })?;
        c.skip_ws();
        (mask == 0x3f
            && c.0.is_empty()
            && matched_models == verified_models.len()
            && verified_models
                .values()
                .all(|(_, t, mf, md)| temp_q16 == *t && fpr <= *mf && drift <= *md))
        .then_some(samples)
    }

    #[inline]
    fn trim_toml_ws(s: &str) -> &str {
        s.trim_matches(|c| c == ' ' || c == '\t')
    }

    #[inline]
    fn parse_toml_str(s: &str) -> Option<&str> {
        let inner = s.strip_prefix('"')?.strip_suffix('"')?;
        (!inner.as_bytes().contains(&b'"') && !inner.as_bytes().contains(&b'\t')).then_some(inner)
    }

    #[inline]
    fn parse_toml_int<T: TryFrom<u64>>(s: &str) -> Option<T> {
        let mut c = JsonCursor(s.as_bytes());
        let n = c.read_int::<T>()?;
        c.0.is_empty().then_some(n)
    }

    fn parse_toml_shapes(s: &str) -> Option<BTreeMap<String, Vec<usize>>> {
        let mut c = JsonCursor(s.as_bytes());
        c.expect(b"{")?;
        c.skip_ws();
        let mut map = BTreeMap::new();
        if !c.eat(b"}") {
            loop {
                let k_end =
                    c.0.iter()
                        .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        .count();
                let key = core::str::from_utf8(c.0.get(..k_end).filter(|s| !s.is_empty())?).ok()?;
                c.0 = c.0.get(k_end..)?;
                c.skip_ws();
                c.expect(b"=")?;
                c.skip_ws();
                let mut dims = Vec::with_capacity(3);
                let _ = c.parse_array(|c| {
                    dims.push(c.read_int::<usize>()?);
                    Some(())
                })?;
                map.insert(String::from(key), dims)
                    .is_none()
                    .then_some(())?;
                c.skip_ws();
                if !c.eat(b",") {
                    c.expect(b"}")?;
                    break;
                }
                c.skip_ws();
            }
        }
        c.skip_ws();
        c.0.is_empty().then_some(map)
    }

    fn apply_entry_kv(e: &mut ModelManifestEntry, mask: &mut u16, k: &str, v: &str) -> Option<()> {
        if let Some((slot, bit)) = match k {
            "model_id" => Some((&mut e.model_id, 1 << 0)),
            "onnx_path" => Some((&mut e.onnx_path, 1 << 2)),
            "onnx_sha256" => Some((&mut e.onnx_sha256, 1 << 3)),
            "quantization" => Some((&mut e.quantization, 1 << 5)),
            "calibration_corpus_path" => Some((&mut e.calibration_corpus_path, 1 << 9)),
            "calibration_corpus_sha256" => Some((&mut e.calibration_corpus_sha256, 1 << 10)),
            "golden_vectors_path" => Some((&mut e.golden_vectors_path, 1 << 11)),
            "golden_vectors_sha256" => Some((&mut e.golden_vectors_sha256, 1 << 12)),
            _ => None,
        } {
            *slot = String::from(parse_toml_str(v)?);
            return claim_bit(mask, bit);
        }
        let bit = match k {
            "tier" => {
                e.tier = match parse_toml_str(v)? {
                    "tier_a" => ModelTier::TierA,
                    "tier_b" => ModelTier::TierB,
                    _ => return None,
                };
                1 << 1
            }
            "opset" => (e.opset = parse_toml_int(v)?, 1 << 4).1,
            "input_shapes" => (e.input_shapes = parse_toml_shapes(v)?, 1 << 6).1,
            "class_labels" => {
                let mut c = JsonCursor(v.as_bytes());
                let mut labels = Vec::with_capacity(NUM_CLASSES);
                let _ = c.parse_array(|c| {
                    labels.push(String::from(
                        core::str::from_utf8(c.read_ascii_bytes()?).ok()?,
                    ));
                    Some(())
                })?;
                c.skip_ws();
                c.0.is_empty().then_some(())?;
                e.class_labels = labels;
                1 << 7
            }
            "temperature_q16" => (e.temperature_q16 = parse_toml_int(v)?, 1 << 8).1,
            "max_fpr_bps" => (e.max_fpr_bps = parse_toml_int(v)?, 1 << 13).1,
            "max_fp32_drift_bps" => (e.max_fp32_drift_bps = parse_toml_int(v)?, 1 << 14).1,
            "rollout_mode" => {
                e.rollout_mode = match parse_toml_str(v)? {
                    "shadow" => RolloutMode::Shadow,
                    "alert_only" => RolloutMode::AlertOnly,
                    "policy_assisted" => RolloutMode::PolicyAssisted,
                    _ => return None,
                };
                1 << 15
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
            if clean.is_empty() || clean.starts_with('#') {
                (!line
                    .as_bytes()
                    .iter()
                    .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f))
                .then_some(())?;
                continue;
            }
            (!line
                .as_bytes()
                .iter()
                .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f || b == b'#' || b == b'\\'))
            .then_some(())?;
            if clean == "[[models]]" {
                if let Some((prev, mask)) = cur.take() {
                    (mask == u16::MAX).then_some(())?;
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
                schema_version = Some(String::from(parse_toml_str(v)?));
            } else {
                return None;
            }
        }
        if let Some((last, mask)) = cur {
            (mask == u16::MAX).then_some(())?;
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

    #[test]
    fn verify_models_fast_manifest_toml_parity_and_strict_fallbacks() {
        let raw = fs::read_to_string(workspace_root().join("models/manifest.toml")).unwrap();
        let ref_parsed: super::ModelManifestFile = toml::from_str(&raw).unwrap();
        let fast = super::verify_models_fast::try_parse_manifest_toml_fast(&raw)
            .expect("canonical workspace manifest must hit fast TOML path");
        assert_eq!(fast.schema_version, ref_parsed.schema_version);
        assert_eq!(fast.models.len(), ref_parsed.models.len());
        for (a, b) in fast.models.iter().zip(&ref_parsed.models) {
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

        // Valid CRLF manifest hits fast path cleanly.
        let crlf = raw.replace('\n', "\r\n");
        let fast_crlf = super::verify_models_fast::try_parse_manifest_toml_fast(&crlf)
            .expect("CRLF manifest must hit fast path");
        assert_eq!(fast_crlf.models.len(), ref_parsed.models.len());

        // Invalid TOML edge cases MUST NOT be accepted by fast path and MUST fail parse_manifest_toml.
        let vtab = char::from(0x0b);
        let del = char::from(0x7f);
        let invalid_cases = [
            format!("{raw}\r"),
            raw.replacen("opset = 21", "opset = 021", 1),
            raw.replacen("[[models]]", &format!("{vtab}[[models]]"), 1),
            raw.replacen(
                "schema_version = \"1.0.0\"",
                &format!("schema_version = \"1.0.0{del}\""),
                1,
            ),
            "schema_version = \"1.0.0\"\n".to_owned(),
        ];
        for bad in &invalid_cases {
            assert_ne!(bad, &raw);
            assert!(
                super::verify_models_fast::try_parse_manifest_toml_fast(bad).is_none(),
                "fast path must reject non-canonical/invalid TOML"
            );
            assert!(
                super::parse_manifest_toml(bad).is_err(),
                "invalid TOML must error via toml fallback"
            );
            assert!(toml::from_str::<super::ModelManifestFile>(bad).is_err());
        }

        // Valid non-canonical TOML (TOML 1.1 trailing inline-table comma, +int, inline comment)
        // falls back seamlessly to `toml::from_str`.
        for valid_fallback in [
            raw.replacen("opset = 21", "opset = +21 # pinned", 1),
            raw.replacen("tier_a_meta = [1, 32] }", "tier_a_meta = [1, 32], }", 1),
        ] {
            assert_ne!(valid_fallback, raw);
            assert!(
                super::verify_models_fast::try_parse_manifest_toml_fast(&valid_fallback).is_none()
            );
            let fallback = super::parse_manifest_toml(&valid_fallback).unwrap();
            assert_eq!(fallback.models.len(), ref_parsed.models.len());
        }
    }

    #[test]
    fn verify_models_fast_golden_vectors_parity_and_edge_cases() {
        let bytes = fs::read(workspace_root().join("models/fixtures/golden_vectors.json")).unwrap();
        let fast = super::verify_models_fast::try_validate_golden_vectors_fast(&bytes, 15)
            .expect("canonical workspace golden_vectors.json must hit fast path");
        let full = super::validate_golden_vectors(&bytes, 15).unwrap();
        assert_eq!((fast.tier_a, fast.tier_b), (full.tier_a, full.tier_b));

        let raw = String::from_utf8(bytes).unwrap();
        // Uppercase hex and negative i32::MIN hit fast path.
        let tweaked = raw
            .replacen("        100,\n", "        -2147483648,\n", 1)
            .replacen(
                "\"calldata_hex\": \"38ed1739",
                "\"calldata_hex\": \"38ED1739",
                1,
            );
        assert_ne!(tweaked, raw);
        assert!(
            super::verify_models_fast::try_validate_golden_vectors_fast(tweaked.as_bytes(), 15)
                .is_some()
        );

        // Escaped string falls back to serde_json and still succeeds.
        let escaped = raw.replacen("\"name\": \"", "\"name\": \"ok\\t", 1);
        assert_ne!(escaped, raw);
        assert!(
            super::verify_models_fast::try_validate_golden_vectors_fast(escaped.as_bytes(), 15)
                .is_none()
        );
        let fallback = super::validate_golden_vectors(escaped.as_bytes(), 15).unwrap();
        assert_eq!(
            (fallback.tier_a, fallback.tier_b),
            (full.tier_a, full.tier_b)
        );

        // Malformed inputs MUST fall back and fail closed.
        let bad_cases = [
            raw.replacen("\"calldata_hex\": \"", "\"calldata_hex\": \"a", 1),
            raw.replacen("\"calldata_hex\": \"", "\"calldata_hex\": \"0x", 1),
            raw.replacen(
                "\"expected_top_frame_indices\": [\n        0,",
                "\"expected_top_frame_indices\": [\n        1,",
                1,
            ),
            raw.replacen("\"frame_index\": 0", "\"frame_index\": 32", 1),
            format!("{raw} {{}}"),
        ];
        for bad in &bad_cases {
            assert_ne!(bad, &raw);
            assert!(
                super::verify_models_fast::try_validate_golden_vectors_fast(bad.as_bytes(), 15)
                    .is_none()
            );
            assert!(super::validate_golden_vectors(bad.as_bytes(), 15).is_err());
        }
    }

    #[test]
    fn verify_models_fast_calibration_corpus_parity_and_edge_cases() {
        use std::collections::BTreeMap;

        let root = workspace_root();
        let raw_toml = fs::read_to_string(root.join("models/manifest.toml")).unwrap();
        let manifest: super::ModelManifestFile = toml::from_str(&raw_toml).unwrap();
        let mut verified = BTreeMap::new();
        for m in &manifest.models {
            verified.insert(
                m.model_id.clone(),
                (
                    m.onnx_sha256.clone(),
                    m.temperature_q16,
                    m.max_fpr_bps,
                    m.max_fp32_drift_bps,
                ),
            );
        }

        let bytes = fs::read(root.join("models/fixtures/calibration_corpus.json")).unwrap();
        let fast =
            super::verify_models_fast::try_validate_calibration_corpus_fast(&bytes, &verified)
                .expect("canonical calibration_corpus.json must hit fast path");
        assert_eq!(
            fast,
            super::validate_calibration_corpus(&bytes, &verified).unwrap()
        );

        let raw = String::from_utf8(bytes).unwrap();
        // Ignored extra scalar fields still hit fast path.
        let with_scalars = raw.replacen(
            '{',
            "{\"extra_s\":\"ok\",\"extra_b\":true,\"extra_i\":-7,\"extra_n\":null,",
            1,
        );
        assert_eq!(
            super::verify_models_fast::try_validate_calibration_corpus_fast(
                with_scalars.as_bytes(),
                &verified
            ),
            Some(fast)
        );

        // Ignored nested object falls back cleanly to serde_json.
        let with_nested = raw.replacen('{', "{\"extra_obj\":{\"k\":1},", 1);
        assert!(
            super::verify_models_fast::try_validate_calibration_corpus_fast(
                with_nested.as_bytes(),
                &verified
            )
            .is_none()
        );
        assert_eq!(
            super::validate_calibration_corpus(with_nested.as_bytes(), &verified).unwrap(),
            fast
        );

        // Mismatched FPR or zero temperature fails closed.
        let bad_fpr = raw.replacen(
            "\"empirical_fpr_bps\":",
            "\"empirical_fpr_bps\": 6, \"_old\":",
            1,
        );
        assert!(
            super::verify_models_fast::try_validate_calibration_corpus_fast(
                bad_fpr.as_bytes(),
                &verified
            )
            .is_none()
        );
        assert!(super::validate_calibration_corpus(bad_fpr.as_bytes(), &verified).is_err());

        // Duplicate model key falls back to serde_json (last-key-wins parity).
        let (first_id, (first_sha, _, _, _)) = verified.iter().next().unwrap();
        let needle = format!("\"{first_id}\": \"{first_sha}\"");
        let dup = raw.replacen(&needle, &format!("\"{first_id}\": \"bad\", {needle}"), 1);
        assert!(
            super::verify_models_fast::try_validate_calibration_corpus_fast(
                dup.as_bytes(),
                &verified
            )
            .is_none()
        );
        assert_eq!(
            super::validate_calibration_corpus(dup.as_bytes(), &verified).unwrap(),
            fast
        );
    }

    #[test]
    fn verify_models_fast_sha256_and_rel_path_edge_cases() {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let decoded = super::parse_pinned_sha256("m", "sha", valid).unwrap();
        assert_eq!(decoded[0], 0x01);
        assert_eq!(decoded[31], 0xef);

        for bad in [
            "0".repeat(64),
            valid.to_uppercase(),
            "a".repeat(63),
            "a".repeat(65),
            format!("g{}", "a".repeat(63)),
            format!("/{}", "a".repeat(63)),
            format!(":{}", "a".repeat(63)),
            format!("`{}", "a".repeat(63)),
        ] {
            assert!(
                super::parse_pinned_sha256("m", "sha", &bad).is_err(),
                "{bad}"
            );
        }

        assert_eq!(
            super::validate_models_rel_path("m", "p", "models/fixtures/a.onnx").unwrap(),
            "models/fixtures/a.onnx"
        );
        assert_eq!(
            super::validate_models_rel_path("m", "p", "models/fixtures//a.onnx").unwrap(),
            "models/fixtures/a.onnx"
        );
        assert_eq!(
            super::validate_models_rel_path("m", "p", "models/./a.onnx").unwrap(),
            "models/a.onnx"
        );
        for bad in [
            "",
            "models/manifest.toml",
            "models/../secret",
            "./models/a.onnx",
            "models/a\\b.onnx",
            "/models/a.onnx",
            "other/a.onnx",
        ] {
            assert!(
                super::validate_models_rel_path("m", "p", bad).is_err(),
                "{bad}"
            );
        }
    }
}
