//! Two-tier raw-bytes ONNX tensor encoder, fail-safe `HPMX` UDS client, and `INV-SENT-07`
//! policy-clamped probability modulator (`SPEC-14 §4.1–§4.3`, `E9120..=E9122`, `W9150`, `W9151`,
//! `W9155`).
//!
//! Strictly ZERO floating-point arithmetic (`f32`/`f64`), ZERO `unsafe`, ZERO `dyn`:
//! - **Tier A (`TierAInferenceRequest`, `6,272` B):** Dual-window raw `calldata_tokens` (`768`
//!   head + `TRUNC_SEP` + `255` tail), raw `target_code_tokens` (`1536` head + `TRUNC_SEP` +
//!   `511` tail), and 32 deterministic integer + 18-opcode features (catching empty-calldata `0x`
//!   fresh wrapper exploits!).
//! - **Tier B (`TierBInferenceRequest`, `18,688` B):** Deterministically prioritized top-32
//!   internal `HpmInspector::CallFrame` raw payloads (`192` head + `TRUNC_SEP` + `63` tail),
//!   16-integer per-frame metadata (with lossless `i32::from_be_bytes` 4-byte selectors), and
//!   64 aggregated `StateDiffSummary` + economic integers (defeating thin wrappers & middle-padding
//!   evasion!).
//! - **Fail-Safe UDS Client:** Hard deadlines (`1.0 ms` Tier A, `3.0 ms` Tier B) over safe
//!   `tokio::net::UnixStream` `HPMX`; any timeout or disconnect degrades gracefully via `W9151`
//!   to deterministic Bloom + `evm2` + 7-trigger mode without ever stalling `FinishedHeight`!
//! - **`INV-SENT-07`:** ONNX verdicts NEVER synthesize calldata, alter recipients/bounds, or
//!   bypass `evm2`, `hpm_kernel::protection_math`, `hpm-exec::gate`, or `HpmPostConditionGuardV2`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{CanonicalWriter, Chain};
use hpm_exex_core::{
    DEFAULT_ONNX_SOCKET_PATH, ExExCoreError, HPMX_FLAG_ERROR, HPMX_FLAG_REQUEST, HpmxFrameReader,
    HpmxHeader, MAX_ONNX_FRAME_BYTES, MAX_TIER_A_BATCH_SIZE, ONNX_LANE_HEALTH, ONNX_LANE_TIER_A,
    ONNX_LANE_TIER_A_BATCH, ONNX_LANE_TIER_B, OnnxVerdict, PeerUidAllowlist, SidecarHealthRequest,
    SidecarHealthResponse, TIER_A_CALLDATA_HEAD, TIER_A_CALLDATA_TAIL, TIER_A_CODE_HEAD,
    TIER_A_CODE_LEN, TIER_A_CODE_TAIL, TIER_B_FRAME_CALLDATA_HEAD, TIER_B_FRAME_CALLDATA_TAIL,
    TIER_B_MAX_FRAMES, TierABatchInferenceRequest, TierAInferenceRequest, TierBInferenceRequest,
    decode_onnx_tier_a_batch_verdicts_slice, decode_onnx_verdict_slice,
    decode_sidecar_error_response_slice, decode_sidecar_health_response_slice,
    encode_head_tail_into, rkyv_to_aligned_bytes, verify_peer_cred, write_hpmx_frame_with_buf,
};
use hpm_sim::{CallFrame, CallFrameKind};
use tokio::net::UnixStream;

use crate::error::{OnnxTierLabel, SentinelError, SentinelWarning};
use crate::policy::{
    MIN_ONNX_SHADOW_BLOCKS, MIN_ONNX_SHADOW_DAYS, OnnxAssistConfig, OnnxAssistMode,
};
use crate::prefilter::WRAPPER_PROMOTION_MAX_AGE_BLOCKS;
use crate::simulator::StructuralDiffSignals;

/// Default hard wall-clock deadline for Tier-A pre-execution ONNX inference (`1.0 ms`, `SPEC-14 §4.1`).
pub const DEFAULT_TIER_A_TIMEOUT: Duration = Duration::from_micros(1_000);

/// Default hard wall-clock deadline for Tier-B post-`evm2` ONNX inference (`3.0 ms`, `SPEC-14 §4.1`).
pub const DEFAULT_TIER_B_TIMEOUT: Duration = Duration::from_micros(3_000);

/// Default hard wall-clock deadline for sidecar health/manifest verification probes (`50 ms`).
pub const DEFAULT_ONNX_HEALTH_TIMEOUT: Duration = Duration::from_millis(50);

/// Default bounded LIFO idle UDS connection pool capacity on [`OnnxSidecarClient`].
///
/// Sized safely below `hpm-onnx-sidecar`'s `DEFAULT_MAX_CONCURRENT_CONNS = 64` so concurrent
/// callers reuse warm sockets without triggering connect/close storms or peer drops while
/// leaving dedicated headroom for `/health` probes and graceful peer drains.
pub const DEFAULT_ONNX_POOL_CAPACITY: usize = 48;

/// Default maximum concurrent in-flight inference requests permitted by [`OnnxSidecarClient`].
///
/// Enforces client-side backpressure under 64+ caller spikes so slow waiters degrade cleanly at
/// their per-request deadline instead of saturating the sidecar's 64-connection ceiling.
pub const DEFAULT_ONNX_MAX_CONCURRENT_REQUESTS: usize = 48;

/// Dedicated concurrency ceiling for sidecar `/health` probes so liveness checks never queue
/// behind saturated inference permits while keeping total open sockets strictly below `64`.
const DEFAULT_ONNX_MAX_CONCURRENT_HEALTH: usize = 4;

/// Pinned SHA-256 digest of `models/fixtures/tier_a_sentinel_v1.onnx` from `models/manifest.toml`.
pub const PINNED_TIER_A_MODEL_SHA256: [u8; 32] = [
    0x52, 0xe0, 0x68, 0x62, 0xc7, 0x9c, 0x78, 0x7e, 0x60, 0xf1, 0xc0, 0xe1, 0xbe, 0xda, 0xab, 0x09,
    0xe4, 0x86, 0xdc, 0xc5, 0xc3, 0x63, 0x82, 0xdc, 0xd3, 0x8b, 0xca, 0x16, 0x68, 0xf4, 0xb8, 0x17,
];

/// Pinned SHA-256 digest of `models/fixtures/tier_b_sentinel_v1.onnx` from `models/manifest.toml`.
pub const PINNED_TIER_B_MODEL_SHA256: [u8; 32] = [
    0xd2, 0xc2, 0x68, 0xf8, 0xf5, 0x1d, 0xfc, 0xa8, 0x71, 0x24, 0x4a, 0x55, 0xbe, 0x4b, 0xcc, 0xdc,
    0x58, 0x7d, 0x0e, 0x91, 0x2b, 0xe6, 0xe9, 0xc6, 0x44, 0xa9, 0x26, 0xc7, 0x9f, 0x61, 0x76, 0xb9,
];

/// Default maximum false-positive rate in basis points pinned in `models/manifest.toml` (`5 bps`).
pub const DEFAULT_ONNX_MAX_FPR_BPS: u16 = 5;

/// Rollout stage declared in `models/manifest.toml` (`SPEC-14 §4.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed three-stage ONNX rollout ontology matching models/manifest.toml"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OnnxRolloutStage {
    /// Shadow telemetry only: ML verdicts NEVER alter transaction routing or `p_material_bps`.
    #[default]
    Shadow,
    /// Advisory alert / uncertainty-clamp stage (ML never elevates automated exit odds).
    AdvisoryClamp,
    /// Qualified production policy-gated stage (still strictly bounded by `INV-SENT-07`).
    PolicyGated,
}

/// Pinned Tier-A and Tier-B SHA-256 digests and rollout modes parsed from `models/manifest.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedOnnxModelManifest {
    /// Pinned SHA-256 digest of the Tier-A `.onnx` artifact.
    pub tier_a_sha256: [u8; 32],
    /// Pinned SHA-256 digest of the Tier-B `.onnx` artifact.
    pub tier_b_sha256: [u8; 32],
    /// Declared rollout stage for Tier-A.
    pub tier_a_rollout_mode: OnnxRolloutStage,
    /// Declared rollout stage for Tier-B.
    pub tier_b_rollout_mode: OnnxRolloutStage,
    /// Maximum allowable false-positive rate in basis points across both tiers.
    pub max_fpr_bps: u16,
}

impl PinnedOnnxModelManifest {
    /// Returns the compile-time pinned manifest matching `models/manifest.toml`.
    #[must_use]
    pub const fn canonical_default() -> Self {
        Self {
            tier_a_sha256: PINNED_TIER_A_MODEL_SHA256,
            tier_b_sha256: PINNED_TIER_B_MODEL_SHA256,
            tier_a_rollout_mode: OnnxRolloutStage::Shadow,
            tier_b_rollout_mode: OnnxRolloutStage::Shadow,
            max_fpr_bps: DEFAULT_ONNX_MAX_FPR_BPS,
        }
    }

    /// Returns the most conservative (lowest-privilege) rollout stage across Tier A and Tier B.
    #[must_use]
    pub const fn effective_rollout_stage(&self) -> OnnxRolloutStage {
        match (self.tier_a_rollout_mode, self.tier_b_rollout_mode) {
            (OnnxRolloutStage::Shadow, _) | (_, OnnxRolloutStage::Shadow) => {
                OnnxRolloutStage::Shadow
            }
            (OnnxRolloutStage::AdvisoryClamp, _) | (_, OnnxRolloutStage::AdvisoryClamp) => {
                OnnxRolloutStage::AdvisoryClamp
            }
            (OnnxRolloutStage::PolicyGated, OnnxRolloutStage::PolicyGated) => {
                OnnxRolloutStage::PolicyGated
            }
        }
    }
}

/// Per-chain shadow qualification record required before `PolicyGated` may activate when the
/// manifest's `rollout_mode` is `"shadow"` (`SPEC-14 §4.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnnxChainQualification {
    /// Chain on which the shadow soak was measured.
    pub chain: Chain,
    /// Pinned Tier-A model digest that completed the shadow soak.
    pub tier_a_sha256: [u8; 32],
    /// Pinned Tier-B model digest that completed the shadow soak.
    pub tier_b_sha256: [u8; 32],
    /// Total canonical blocks observed in shadow mode.
    pub shadow_blocks_observed: u64,
    /// Total calendar days observed in shadow mode.
    pub shadow_days_observed: u64,
    /// Observed false-positive rate in basis points.
    pub observed_fpr_bps: u16,
    /// Maximum allowed false-positive rate in basis points from `models/manifest.toml`.
    pub max_fpr_bps: u16,
}

impl OnnxChainQualification {
    /// Returns `true` iff this record qualifies `(chain, expected_tier_a, expected_tier_b)` for
    /// promotion beyond `"shadow"` rollout mode.
    #[must_use]
    pub fn is_qualified(
        &self,
        chain: Chain,
        expected_tier_a: [u8; 32],
        expected_tier_b: [u8; 32],
    ) -> bool {
        if is_zero_sha256(expected_tier_a) || is_zero_sha256(expected_tier_b) {
            return false;
        }
        self.chain == chain
            && self.tier_a_sha256 == expected_tier_a
            && self.tier_b_sha256 == expected_tier_b
            && self.shadow_blocks_observed >= MIN_ONNX_SHADOW_BLOCKS
            && self.shadow_days_observed >= MIN_ONNX_SHADOW_DAYS
            && self.max_fpr_bps > 0
            && self.observed_fpr_bps <= self.max_fpr_bps
    }
}

/// Resolves the effective [`OnnxAssistMode`] after enforcing manifest rollout stage and per-chain
/// qualification (`SPEC-14 §4.3`).
///
/// Guarantees that HCL `mode = "policy_gated"` CANNOT activate `PolicyGated` when the manifest
/// rollout stage is [`OnnxRolloutStage::Shadow`] without a valid matching
/// [`OnnxChainQualification`] record and non-zero pinned Tier-A/Tier-B SHA-256 digests.
#[must_use]
pub fn resolve_effective_onnx_mode(
    requested: OnnxAssistMode,
    rollout_stage: OnnxRolloutStage,
    qualification: Option<&OnnxChainQualification>,
    chain: Chain,
    expected_tier_a: Option<[u8; 32]>,
    expected_tier_b: Option<[u8; 32]>,
) -> OnnxAssistMode {
    match requested {
        OnnxAssistMode::Disabled => OnnxAssistMode::Disabled,
        OnnxAssistMode::Shadow => OnnxAssistMode::Shadow,
        OnnxAssistMode::AdvisoryClamp | OnnxAssistMode::PolicyGated => {
            let (Some(pin_a), Some(pin_b)) = (expected_tier_a, expected_tier_b) else {
                return OnnxAssistMode::Shadow;
            };
            if is_zero_sha256(pin_a) || is_zero_sha256(pin_b) {
                return OnnxAssistMode::Shadow;
            }
            let qualified = qualification.is_some_and(|q| q.is_qualified(chain, pin_a, pin_b));
            match rollout_stage {
                OnnxRolloutStage::Shadow => {
                    if qualified {
                        requested
                    } else {
                        OnnxAssistMode::Shadow
                    }
                }
                OnnxRolloutStage::AdvisoryClamp => {
                    if requested == OnnxAssistMode::PolicyGated && !qualified {
                        OnnxAssistMode::AdvisoryClamp
                    } else {
                        requested
                    }
                }
                OnnxRolloutStage::PolicyGated => requested,
            }
        }
    }
}

/// Loads and parses `models/manifest.toml` without external TOML dependencies.
///
/// Fails closed with [`SentinelError::OnnxManifestMismatch`] (`E9121`) if Tier-A or Tier-B
/// SHA-256 digests are missing, malformed, or all-zero.
///
/// # Errors
///
/// Returns [`SentinelError::OnnxManifestMismatch`] (`E9121`) if the manifest cannot be read or
/// lacks valid non-zero Tier-A and Tier-B SHA-256 entries.
pub fn load_pinned_model_manifest(path: &Path) -> Result<PinnedOnnxModelManifest, SentinelError> {
    let raw = std::fs::read_to_string(path).map_err(|err| {
        SentinelError::OnnxManifestMismatch(format!(
            "failed to read ONNX model manifest {}: {err}",
            path.display()
        ))
    })?;
    parse_pinned_model_manifest(&raw)
}

#[derive(Default)]
struct ManifestEntryAcc {
    tier: Option<String>,
    sha256: Option<[u8; 32]>,
    rollout_mode: Option<OnnxRolloutStage>,
    max_fpr_bps: Option<u16>,
}

type TierEntrySlot = Option<([u8; 32], OnnxRolloutStage, u16)>;

fn flush_manifest_entry(
    acc: ManifestEntryAcc,
    tier_a: &mut TierEntrySlot,
    tier_b: &mut TierEntrySlot,
) -> Result<(), SentinelError> {
    let Some(tier) = acc.tier else {
        return Ok(());
    };
    let digest = acc.sha256.ok_or_else(|| {
        SentinelError::OnnxManifestMismatch(format!(
            "manifest entry for tier '{tier}' missing onnx_sha256"
        ))
    })?;
    if is_zero_sha256(digest) {
        return Err(SentinelError::OnnxManifestMismatch(format!(
            "manifest entry for tier '{tier}' has all-zero onnx_sha256"
        )));
    }
    let stage = acc.rollout_mode.unwrap_or(OnnxRolloutStage::Shadow);
    let max_fpr = acc.max_fpr_bps.unwrap_or(DEFAULT_ONNX_MAX_FPR_BPS);
    match tier.as_str() {
        "tier_a" => *tier_a = Some((digest, stage, max_fpr)),
        "tier_b" => *tier_b = Some((digest, stage, max_fpr)),
        _ => {}
    }
    Ok(())
}

fn apply_manifest_kv(
    acc: &mut ManifestEntryAcc,
    key: &str,
    val: &str,
) -> Result<(), SentinelError> {
    match key {
        "tier" => acc.tier = unquote_toml_str(val).map(str::to_owned),
        "onnx_sha256" => {
            let hex_str = unquote_toml_str(val).ok_or_else(|| {
                SentinelError::OnnxManifestMismatch(
                    "onnx_sha256 must be a quoted 64-hex-char string".to_owned(),
                )
            })?;
            acc.sha256 = Some(decode_sha256_hex(hex_str)?);
        }
        "rollout_mode" => {
            let mode_str = unquote_toml_str(val).ok_or_else(|| {
                SentinelError::OnnxManifestMismatch(
                    "rollout_mode must be a quoted string".to_owned(),
                )
            })?;
            acc.rollout_mode = Some(parse_rollout_stage(mode_str)?);
        }
        "max_fpr_bps" => {
            let parsed = val.parse::<u16>().map_err(|err| {
                SentinelError::OnnxManifestMismatch(format!("invalid max_fpr_bps '{val}': {err}"))
            })?;
            acc.max_fpr_bps = Some(parsed);
        }
        _ => {}
    }
    Ok(())
}

/// Parses pinned Tier-A/Tier-B digests and rollout stages from raw `models/manifest.toml` text.
///
/// # Errors
///
/// Returns [`SentinelError::OnnxManifestMismatch`] (`E9121`) if either tier is absent, has a
/// malformed/zero SHA-256 digest, or has an unrecognized `rollout_mode`.
pub fn parse_pinned_model_manifest(raw: &str) -> Result<PinnedOnnxModelManifest, SentinelError> {
    let mut tier_a: TierEntrySlot = None;
    let mut tier_b: TierEntrySlot = None;
    let mut current: Option<ManifestEntryAcc> = None;

    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[models]]" {
            if let Some(prev) = current.take() {
                flush_manifest_entry(prev, &mut tier_a, &mut tier_b)?;
            }
            current = Some(ManifestEntryAcc::default());
            continue;
        }
        if let Some(acc) = current.as_mut()
            && let Some((key_raw, val_raw)) = trimmed.split_once('=')
        {
            apply_manifest_kv(acc, key_raw.trim(), val_raw.trim())?;
        }
    }
    if let Some(last) = current.take() {
        flush_manifest_entry(last, &mut tier_a, &mut tier_b)?;
    }

    let (first_digest, first_stage, fpr_a) = tier_a.ok_or_else(|| {
        SentinelError::OnnxManifestMismatch("manifest missing tier_a model entry".to_owned())
    })?;
    let (second_digest, second_stage, fpr_b) = tier_b.ok_or_else(|| {
        SentinelError::OnnxManifestMismatch("manifest missing tier_b model entry".to_owned())
    })?;
    Ok(PinnedOnnxModelManifest {
        tier_a_sha256: first_digest,
        tier_b_sha256: second_digest,
        tier_a_rollout_mode: first_stage,
        tier_b_rollout_mode: second_stage,
        max_fpr_bps: fpr_a.min(fpr_b),
    })
}

fn is_zero_sha256(digest: [u8; 32]) -> bool {
    digest == [0u8; 32]
}

fn unquote_toml_str(raw: &str) -> Option<&str> {
    raw.strip_prefix('"')?.strip_suffix('"')
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], SentinelError> {
    let bytes = hex::decode(hex_str).map_err(|err| {
        SentinelError::OnnxManifestMismatch(format!("invalid onnx_sha256 hex '{hex_str}': {err}"))
    })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        SentinelError::OnnxManifestMismatch(format!(
            "onnx_sha256 length {} != 32 bytes",
            bytes.len()
        ))
    })
}

fn parse_rollout_stage(s: &str) -> Result<OnnxRolloutStage, SentinelError> {
    match s {
        "shadow" => Ok(OnnxRolloutStage::Shadow),
        "advisory_clamp" => Ok(OnnxRolloutStage::AdvisoryClamp),
        "policy_gated" => Ok(OnnxRolloutStage::PolicyGated),
        other => Err(SentinelError::OnnxManifestMismatch(format!(
            "unsupported manifest rollout_mode '{other}'"
        ))),
    }
}

/// 64-entry exact fixed-point Q16 lookup table for `floor(65536 * log2(1 + i / 64))` (`i = 0..64`).
/// Used by zero-float [`integer_log2_q8`] and [`integer_shannon_entropy_bps`].
const LOG2_FRAC_Q16_LUT: [u16; 64] = [
    0, 1_466, 2_909, 4_331, 5_732, 7_113, 8_474, 9_816, 11_139, 12_444, 13_731, 15_002, 16_256,
    17_494, 18_716, 19_922, 21_114, 22_291, 23_454, 24_603, 25_739, 26_861, 27_970, 29_067, 30_152,
    31_224, 32_285, 33_334, 34_372, 35_399, 36_415, 37_421, 38_416, 39_401, 40_376, 41_341, 42_297,
    43_243, 44_180, 45_108, 46_027, 46_938, 47_840, 48_734, 49_619, 50_497, 51_366, 52_228, 53_082,
    53_929, 54_768, 55_600, 56_425, 57_243, 58_054, 58_858, 59_655, 60_446, 61_230, 62_007, 62_779,
    63_544, 64_303, 65_055,
];

/// Computes deterministic zero-float `floor(log2(val) * 65536)` for `val > 0` (`0` for `val == 0`).
#[must_use]
fn integer_log2_q16_u64(val: u64) -> u64 {
    if val <= 1 {
        return 0;
    }
    let msb = 63u32.saturating_sub(val.leading_zeros());
    let frac_idx = if msb >= 6 {
        let shifted = val >> msb.saturating_sub(6);
        usize::try_from(shifted & 63).unwrap_or(0)
    } else {
        let shifted = val << 6u32.saturating_sub(msb);
        usize::try_from(shifted & 63).unwrap_or(0)
    };
    let frac = u64::from(LOG2_FRAC_Q16_LUT.get(frac_idx).copied().unwrap_or(0));
    u64::from(msb).saturating_mul(65_536).saturating_add(frac)
}

/// Computes deterministic zero-float `floor(log2(val) * 256)` (`Q8`) over a full `U256`.
#[must_use]
pub fn integer_log2_q8_u256(val: U256) -> i32 {
    if val <= U256::from(1u64) {
        return 0;
    }
    let bit_len = val.bit_len();
    let msb = bit_len.saturating_sub(1);
    let frac_idx = if msb >= 6 {
        let shifted = val.checked_shr(msb.saturating_sub(6)).unwrap_or(U256::ZERO);
        usize::try_from(shifted & U256::from(63u64)).unwrap_or(0)
    } else {
        let shifted = val
            .checked_shl(6usize.saturating_sub(msb))
            .unwrap_or(U256::ZERO);
        usize::try_from(shifted & U256::from(63u64)).unwrap_or(0)
    };
    let frac_q16 = u32::from(LOG2_FRAC_Q16_LUT.get(frac_idx).copied().unwrap_or(0));
    let frac_q8 = frac_q16 >> 8;
    let msb_u32 = u32::try_from(msb).unwrap_or(255);
    let total = msb_u32.saturating_mul(256).saturating_add(frac_q8);
    i32::try_from(total).unwrap_or(i32::MAX)
}

/// Computes deterministic zero-float `floor(log2(val) * 256)` (`Q8`) for a `u64`.
#[must_use]
pub fn integer_log2_q8_u64(val: u64) -> i32 {
    let q16 = integer_log2_q16_u64(val);
    i32::try_from(q16 >> 8).unwrap_or(i32::MAX)
}

/// Precomputed `c * integer_log2_q16_u64(c)` table for byte counts `0..256` (`0` for `c <= 1`;
/// maximum entry at `c = 255` is `133_570_755 << u32::MAX`).
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time LUT construction with loop indices strictly bounded by array length"
)]
const C_LOG2_Q16_LUT: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut c_idx: usize = 2;
    let mut c_u32: u32 = 2;
    while c_idx < 256 {
        let msb = 31u32.saturating_sub(c_u32.leading_zeros());
        let frac_idx = if msb >= 6 {
            (c_idx >> msb.saturating_sub(6)) & 63
        } else {
            (c_idx << 6u32.saturating_sub(msb)) & 63
        };
        let [lo, hi] = LOG2_FRAC_Q16_LUT[frac_idx].to_le_bytes();
        let frac = u32::from_le_bytes([lo, hi, 0, 0]);
        let log_q16 = msb.saturating_mul(65_536).saturating_add(frac);
        table[c_idx] = c_u32.saturating_mul(log_q16);
        c_idx += 1;
        c_u32 += 1;
    }
    table
};

#[inline]
fn weighted_c_log2_q16(c: u32) -> u64 {
    if let Some(&w) = C_LOG2_Q16_LUT.get(usize::try_from(c).unwrap_or(usize::MAX)) {
        u64::from(w)
    } else {
        let c64 = u64::from(c);
        c64.wrapping_mul(integer_log2_q16_u64(c64))
    }
}

/// Computes deterministic zero-float Shannon byte entropy (`0..=80_000`) AND non-zero byte ratio
/// (`0..=10_000` bps) in a **single pass** over `bytes`.
#[must_use]
pub fn calldata_entropy_and_nonzero_bps(bytes: &[u8]) -> (i32, i32) {
    let n_usize = bytes.len();
    if n_usize == 0 {
        return (0, 0);
    }
    if n_usize == 1 {
        let nonzero = i32::from(bytes.first().copied().unwrap_or(0) != 0).saturating_mul(10_000);
        return (0, nonzero);
    }

    let Ok(n_u32) = u32::try_from(n_usize) else {
        return calldata_entropy_and_nonzero_bps_large(bytes);
    };
    let n = u64::from(n_u32);
    let log2_n_q16 = integer_log2_q16_u64(n);

    let (zero_count, weighted_sum) = if n_usize <= 255 {
        histogram_u8_entropy_sum(bytes)
    } else if n_usize < 1_024 {
        histogram_u16_single_entropy_sum(bytes)
    } else if u16::try_from(n_usize).is_ok() {
        histogram_u16_wide_entropy_sum(bytes)
    } else {
        histogram_u32_wide_entropy_sum(bytes)
    };

    let nonzero_count = n.saturating_sub(u64::from(zero_count));
    let nonzero_ratio_bps = {
        let num = nonzero_count.saturating_mul(10_000);
        i32::try_from(num.checked_div(n.max(1)).unwrap_or(0)).unwrap_or(10_000)
    };

    // Exact in u64 for all n <= u32::MAX: max sum <= n * log2_q16(n) <= 2^32 * 2^21 = 2^53 << u64::MAX.
    let avg_c_log_q16 = weighted_sum.checked_div(n).unwrap_or(0);
    let entropy_q16 = log2_n_q16.saturating_sub(avg_c_log_q16);
    let bps = entropy_q16.saturating_mul(10_000) >> 16;
    let clamped = bps.min(80_000);
    (i32::try_from(clamped).unwrap_or(80_000), nonzero_ratio_bps)
}

/// Compact 256-byte `u8` histogram for short calldata (`<= 255` B): skips zero 8-byte words and
/// checks 8 buckets per cycle via `0xfefe_fefe_fefe_fefe` mask.
fn histogram_u8_entropy_sum(bytes: &[u8]) -> (u32, u64) {
    let mut counts = [0u8; 256];
    let mut zero_words: u8 = 0;

    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        if u64::from_ne_bytes(chunk) == 0 {
            zero_words = zero_words.wrapping_add(1);
            continue;
        }
        for b in chunk {
            if let Some(s) = counts.get_mut(usize::from(b)) {
                *s = s.wrapping_add(1);
            }
        }
    }
    for &b in rem {
        if let Some(s) = counts.get_mut(usize::from(b)) {
            *s = s.wrapping_add(1);
        }
    }
    counts[0] = counts[0].wrapping_add(zero_words.wrapping_mul(8));

    let mut weighted_sum: u64 = 0;
    let (groups, _) = counts.as_chunks::<8>();
    for &group in groups {
        if (u64::from_ne_bytes(group) & 0xfefe_fefe_fefe_fefe) == 0 {
            continue;
        }
        for c in group {
            weighted_sum = weighted_sum.wrapping_add(u64::from(
                C_LOG2_Q16_LUT.get(usize::from(c)).copied().unwrap_or(0),
            ));
        }
    }
    (u32::from(counts[0]), weighted_sum)
}

/// Compact 512-byte `u16` histogram for medium calldata (`256..1_024` B): skips zero 8-byte and
/// 4-byte ABI words and checks 8 buckets per cycle via bitwise OR.
fn histogram_u16_single_entropy_sum(bytes: &[u8]) -> (u32, u64) {
    let mut counts = [0u16; 256];
    let mut zero_quads: u16 = 0;

    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        if u64::from_ne_bytes(chunk) == 0 {
            zero_quads = zero_quads.wrapping_add(2);
            continue;
        }
        let lo = [chunk[0], chunk[1], chunk[2], chunk[3]];
        if u32::from_ne_bytes(lo) == 0 {
            zero_quads = zero_quads.wrapping_add(1);
        } else {
            for b in lo {
                if let Some(s) = counts.get_mut(usize::from(b)) {
                    *s = s.wrapping_add(1);
                }
            }
        }
        let hi = [chunk[4], chunk[5], chunk[6], chunk[7]];
        if u32::from_ne_bytes(hi) == 0 {
            zero_quads = zero_quads.wrapping_add(1);
        } else {
            for b in hi {
                if let Some(s) = counts.get_mut(usize::from(b)) {
                    *s = s.wrapping_add(1);
                }
            }
        }
    }
    for &b in rem {
        if let Some(s) = counts.get_mut(usize::from(b)) {
            *s = s.wrapping_add(1);
        }
    }
    counts[0] = counts[0].wrapping_add(zero_quads.wrapping_mul(4));

    let mut weighted_sum: u64 = 0;
    let (groups, _) = counts.as_chunks::<8>();
    for &g in groups {
        if (g[0] | g[1] | g[2] | g[3] | g[4] | g[5] | g[6] | g[7]) <= 1 {
            continue;
        }
        for c in g {
            weighted_sum = weighted_sum.wrapping_add(weighted_c_log2_q16(u32::from(c)));
        }
    }
    (u32::from(counts[0]), weighted_sum)
}

/// 4-way unrolled `u16` histogram (2 KiB stack) with 8-byte & 4-byte zero-word fast-skip for
/// calldata `1_024..=65_535` B.
fn histogram_u16_wide_entropy_sum(bytes: &[u8]) -> (u32, u64) {
    let mut c0 = [0u16; 256];
    let mut c1 = [0u16; 256];
    let mut c2 = [0u16; 256];
    let mut c3 = [0u16; 256];
    let mut zero_quads: u32 = 0;

    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        if u64::from_ne_bytes(chunk) == 0 {
            zero_quads = zero_quads.wrapping_add(2);
            continue;
        }
        if u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) == 0 {
            zero_quads = zero_quads.wrapping_add(1);
        } else {
            if let Some(s) = c0.get_mut(usize::from(chunk[0])) {
                *s = s.wrapping_add(1);
            }
            if let Some(s) = c1.get_mut(usize::from(chunk[1])) {
                *s = s.wrapping_add(1);
            }
            if let Some(s) = c2.get_mut(usize::from(chunk[2])) {
                *s = s.wrapping_add(1);
            }
            if let Some(s) = c3.get_mut(usize::from(chunk[3])) {
                *s = s.wrapping_add(1);
            }
        }
        if u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]) == 0 {
            zero_quads = zero_quads.wrapping_add(1);
        } else {
            if let Some(s) = c0.get_mut(usize::from(chunk[4])) {
                *s = s.wrapping_add(1);
            }
            if let Some(s) = c1.get_mut(usize::from(chunk[5])) {
                *s = s.wrapping_add(1);
            }
            if let Some(s) = c2.get_mut(usize::from(chunk[6])) {
                *s = s.wrapping_add(1);
            }
            if let Some(s) = c3.get_mut(usize::from(chunk[7])) {
                *s = s.wrapping_add(1);
            }
        }
    }
    for &b in rem {
        if let Some(s) = c0.get_mut(usize::from(b)) {
            *s = s.wrapping_add(1);
        }
    }

    let zero_count = u32::from(c0[0])
        .wrapping_add(u32::from(c1[0]))
        .wrapping_add(u32::from(c2[0]))
        .wrapping_add(u32::from(c3[0]))
        .wrapping_add(zero_quads.wrapping_mul(4));
    let mut weighted_sum = weighted_c_log2_q16(zero_count);
    let tail0 = c0.get(1..).unwrap_or_default();
    let tail1 = c1.get(1..).unwrap_or_default();
    let tail2 = c2.get(1..).unwrap_or_default();
    let tail3 = c3.get(1..).unwrap_or_default();
    for (((&a, &b), &c), &d) in tail0.iter().zip(tail1).zip(tail2).zip(tail3) {
        let total = u32::from(a)
            .wrapping_add(u32::from(b))
            .wrapping_add(u32::from(c))
            .wrapping_add(u32::from(d));
        if total > 1 {
            weighted_sum = weighted_sum.wrapping_add(weighted_c_log2_q16(total));
        }
    }
    (zero_count, weighted_sum)
}

/// 4-way unrolled `u32` histogram for large calldata (`> 65_535` B).
fn histogram_u32_wide_entropy_sum(bytes: &[u8]) -> (u32, u64) {
    let mut c0 = [0u32; 256];
    let mut c1 = [0u32; 256];
    let mut c2 = [0u32; 256];
    let mut c3 = [0u32; 256];
    let mut zero_words: u32 = 0;

    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        if u64::from_ne_bytes(chunk) == 0 {
            zero_words = zero_words.wrapping_add(1);
            continue;
        }
        if let Some(s) = c0.get_mut(usize::from(chunk[0])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c1.get_mut(usize::from(chunk[1])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c2.get_mut(usize::from(chunk[2])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c3.get_mut(usize::from(chunk[3])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c0.get_mut(usize::from(chunk[4])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c1.get_mut(usize::from(chunk[5])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c2.get_mut(usize::from(chunk[6])) {
            *s = s.wrapping_add(1);
        }
        if let Some(s) = c3.get_mut(usize::from(chunk[7])) {
            *s = s.wrapping_add(1);
        }
    }
    for &b in rem {
        if let Some(s) = c0.get_mut(usize::from(b)) {
            *s = s.wrapping_add(1);
        }
    }
    c0[0] = c0[0].wrapping_add(zero_words.wrapping_mul(8));

    let zero_count = c0[0]
        .wrapping_add(c1[0])
        .wrapping_add(c2[0])
        .wrapping_add(c3[0]);
    let mut weighted_sum: u64 = 0;
    for (((&a, &b), &c), &d) in c0.iter().zip(&c1).zip(&c2).zip(&c3) {
        let total = a.wrapping_add(b).wrapping_add(c).wrapping_add(d);
        if total > 1 {
            weighted_sum = weighted_sum.wrapping_add(weighted_c_log2_q16(total));
        }
    }
    (zero_count, weighted_sum)
}

/// Saturating `u128` fallback for theoretical buffers exceeding `u32::MAX` bytes.
fn calldata_entropy_and_nonzero_bps_large(bytes: &[u8]) -> (i32, i32) {
    let mut counts = [0u32; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let n_usize = bytes.len();
    let zero_count = usize::try_from(counts[0]).unwrap_or(0);
    let nonzero_count = n_usize.saturating_sub(zero_count);
    let n = u64::try_from(n_usize).unwrap_or(u64::MAX);
    let nonzero_ratio_bps = {
        let num = u64::try_from(nonzero_count)
            .unwrap_or(u64::MAX)
            .saturating_mul(10_000);
        i32::try_from(num.checked_div(n.max(1)).unwrap_or(0)).unwrap_or(10_000)
    };
    let log2_n_q16 = integer_log2_q16_u64(n);
    let mut weighted_sum: u128 = 0;
    for &c in &counts {
        if c > 1 {
            let c64 = u64::from(c);
            weighted_sum = weighted_sum.saturating_add(
                u128::from(c64).saturating_mul(u128::from(integer_log2_q16_u64(c64))),
            );
        }
    }
    let avg_c_log_q16 = weighted_sum.checked_div(u128::from(n)).unwrap_or(0);
    let entropy_q16 = u128::from(log2_n_q16).saturating_sub(avg_c_log_q16);
    let bps = entropy_q16.saturating_mul(10_000) >> 16;
    let clamped = bps.min(80_000);
    (i32::try_from(clamped).unwrap_or(80_000), nonzero_ratio_bps)
}

/// Computes deterministic zero-float Shannon byte entropy scaled to `0..=80_000` (`bits * 10_000`).
///
/// Exact on uniform `[0..=255]` (`80_000`) and single-byte buffers (`0`).
#[must_use]
pub fn integer_shannon_entropy_bps(bytes: &[u8]) -> i32 {
    calldata_entropy_and_nonzero_bps(bytes).0
}

/// Losslessly packs the leading 4-byte function selector into a signed `i32` bit pattern via
/// `i32::from_be_bytes` (`SPEC-14 §4.2`; returns `0` when `input.len() < 4`).
#[must_use]
pub fn pack_selector_i32(input: &[u8]) -> i32 {
    match input.get(..4) {
        Some(&[b0, b1, b2, b3]) => i32::from_be_bytes([b0, b1, b2, b3]),
        _ => 0,
    }
}

/// Compile-time 256-entry branchless EVM opcode-to-feature-slot LUT (`0..18` tracked opcodes,
/// `18..32` distributed dummy sinks for untracked opcodes to eliminate store-to-load forwarding
/// hazards across consecutive untracked instructions).
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time LUT construction with loop index strictly bounded by 256"
)]
const EVM_OPCODE_SLOT_LUT: [u8; 256] = {
    let mut table = [18u8; 256];
    let mut i: usize = 0;
    let mut sink: u8 = 18;
    while i < 256 {
        table[i] = sink;
        sink = if sink == 31 { 18 } else { sink + 1 };
        i += 1;
    }
    table[0xf4] = 0; // DELEGATECALL
    table[0xf2] = 1; // CALLCODE
    table[0xfa] = 2; // STATICCALL
    table[0xf1] = 3; // CALL
    table[0xf0] = 4; // CREATE
    table[0xf5] = 5; // CREATE2
    table[0xff] = 6; // SELFDESTRUCT
    table[0x55] = 7; // SSTORE
    table[0x5d] = 8; // TSTORE
    table[0x54] = 9; // SLOAD
    table[0x3f] = 10; // EXTCODEHASH
    table[0x3a] = 11; // GASPRICE
    table[0x41] = 12; // COINBASE
    table[0x32] = 13; // ORIGIN
    table[0x44] = 14; // PREVRANDAO
    table[0x56] = 15; // JUMP
    table[0x57] = 15; // JUMPI
    table[0x63] = 16; // PUSH4
    table[0xfd] = 17; // REVERT
    table
};

/// Packs 16 lane predicate booleans into a 16-bit bitmask (lowers to SSE2 `pmovmskb` / NEON
/// bitmask extraction with zero `unsafe`).
#[inline]
fn pack_bools_16(flags: [bool; 16]) -> u16 {
    let mut out = 0u16;
    let mut shift: u32 = 0;
    for flag in flags {
        out |= u16::from(flag).wrapping_shl(shift);
        shift = shift.wrapping_add(1);
    }
    out
}

/// Computes the exact 16-bit mask of `PUSH1..=PUSH32` (`0x60..=0x7f`) bytes in a 16-byte lane.
#[inline]
fn push_mask_16(lane: &[u8; 16]) -> u16 {
    let mut flags = [false; 16];
    for (dst, &b) in flags.iter_mut().zip(lane.iter()) {
        *dst = (b & 0xe0) == 0x60;
    }
    pack_bools_16(flags)
}

/// Computes a tight 16-bit superset mask for all 17 tracked non-`PUSH` EVM opcodes in a 16-byte
/// lane (`0x32, 0x3a, 0x3f, 0x41, 0x44, 0x54..=0x57, 0x5d, 0xf0..=0xff`), disjoint from
/// `PUSH1..=PUSH32`. Rare superset non-tracked opcodes (`0x40, 0x45, 0xf3, 0xf6..=0xf9, 0xfb,
/// 0xfc, 0xfe`) map harmlessly to sink slots `18..32` in [`EVM_OPCODE_SLOT_LUT`].
#[inline]
fn cand_mask_16(lane: &[u8; 16]) -> u16 {
    let mut hits = [0u8; 16];
    for (dst, &b) in hits.iter_mut().zip(lane.iter()) {
        *dst = u8::from((b & 0xf0) == 0xf0)
            | u8::from((b & 0xfc) == 0x54)
            | u8::from((b & 0xf7) == 0x32)
            | u8::from((b & 0xfa) == 0x40)
            | u8::from(b == 0x3f)
            | u8::from(b == 0x5d);
    }
    let mut flags = [false; 16];
    for (dst, &hit) in flags.iter_mut().zip(hits.iter()) {
        *dst = hit != 0;
    }
    pack_bools_16(flags)
}

/// Fast SIMD-assisted scanner for bytecodes `<= i32::MAX` bytes (100% of real EVM contracts).
fn scan_evm_opcodes_18_fast(bytecode: &[u8]) -> [i32; 18] {
    // 32-slot u32 counter bank keeps slots 18..32 as harmless sinks for the sparse superset
    // non-tracked opcodes without branches in the candidate drain loop.
    let mut counts = [0u32; 32];
    let mut push4_count: u32 = 0;
    let (chunks, tail) = bytecode.as_chunks::<16>();
    let mut carry_skip: u32 = 0;

    for chunk in chunks {
        if carry_skip >= 16 {
            carry_skip = carry_skip.wrapping_sub(16);
            continue;
        }
        let push_mask = push_mask_16(chunk);
        let mut live_mask = u16::MAX.wrapping_shl(carry_skip);
        let mut pm = push_mask & live_mask;
        carry_skip = 0;

        while pm != 0 {
            let pos = pm.trailing_zeros();
            let pos_idx = usize::try_from(pos).unwrap_or(0);
            let op = chunk.get(pos_idx).copied().unwrap_or(0);
            push4_count = push4_count.wrapping_add(u32::from(op == 0x63));
            // `op` is strictly in `0x60..=0x7f`, so `(pos - 0x5e) + op == pos + (op & 0x1f) + 2`.
            let end = pos.wrapping_sub(0x5e).wrapping_add(u32::from(op));
            let before = pm.isolate_lowest_one().wrapping_sub(1);
            if end < 16 {
                let after = u16::MAX.wrapping_shl(end);
                pm &= after;
                live_mask &= before | after;
            } else {
                live_mask &= before;
                carry_skip = end.wrapping_sub(16);
                break;
            }
        }

        if live_mask != 0 {
            let mut cm = cand_mask_16(chunk) & live_mask;
            while cm != 0 {
                let pos = cm.trailing_zeros();
                cm &= cm.wrapping_sub(1);
                let pos_idx = usize::try_from(pos).unwrap_or(0);
                let op = chunk.get(pos_idx).copied().unwrap_or(0);
                let slot = usize::from(
                    EVM_OPCODE_SLOT_LUT
                        .get(usize::from(op))
                        .copied()
                        .unwrap_or(18)
                        & 31,
                );
                if let Some(c) = counts.get_mut(slot) {
                    *c = c.wrapping_add(1);
                }
            }
        }
    }

    counts[16] = counts[16].wrapping_add(push4_count);

    let mut pc = usize::try_from(carry_skip).unwrap_or(0);
    while let Some(&op) = tail.get(pc) {
        let slot = usize::from(
            EVM_OPCODE_SLOT_LUT
                .get(usize::from(op))
                .copied()
                .unwrap_or(18)
                & 31,
        );
        if let Some(c) = counts.get_mut(slot) {
            *c = c.wrapping_add(1);
        }
        let step = if (op & 0xe0) == 0x60 {
            usize::from(op & 0x1f).wrapping_add(2)
        } else {
            1
        };
        pc = pc.wrapping_add(step);
    }

    let mut out = [0i32; 18];
    for (dst, &src) in out.iter_mut().zip(counts.iter()) {
        *dst = i32::try_from(src).unwrap_or(i32::MAX);
    }
    out
}

/// Scans EVM bytecode skipping `PUSH1..=PUSH32` (`0x60..=0x7f`) immediate bytes and counts the
/// exact 18 security-relevant opcodes corresponding to `tier_a_meta[14..32]` (`SPEC-14 §4.2`).
#[must_use]
pub fn scan_evm_opcodes_18(bytecode: &[u8]) -> [i32; 18] {
    if bytecode.len() <= usize::try_from(i32::MAX).unwrap_or(usize::MAX) {
        return scan_evm_opcodes_18_fast(bytecode);
    }

    let mut counts = [0i32; 32];
    let mut pc: usize = 0;
    while let Some(&op) = bytecode.get(pc) {
        let slot = usize::from(
            EVM_OPCODE_SLOT_LUT
                .get(usize::from(op))
                .copied()
                .unwrap_or(18)
                & 31,
        );
        if let Some(c) = counts.get_mut(slot) {
            *c = c.saturating_add(1);
        }
        let step = if (op & 0xe0) == 0x60 {
            usize::from(op & 0x1f).saturating_add(2)
        } else {
            1
        };
        pc = pc.saturating_add(step);
    }
    let mut out = [0i32; 18];
    if let Some(src) = counts.get(..18) {
        out.copy_from_slice(src);
    }
    out
}

/// Bitflags for Tier-A transaction structural attributes (`tier_a_meta[10..=12]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TierAFlags(u8);

impl TierAFlags {
    /// Transaction is a contract deployment (`to == None`).
    pub const IS_CREATE_TX: u8 = 1 << 0;
    /// Target or sender carries an EIP-7702 (`0xef0100`) delegation designator.
    pub const IS_EIP7702_DELEGATED: u8 = 1 << 1;
    /// Target bytecode hash is manifest-pinned in `contracts/manifest.toml`.
    pub const IS_MANIFEST_PINNED_TARGET: u8 = 1 << 2;

    /// Constructs flags from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x07)
    }

    /// Returns `true` iff `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Complete inputs for deterministic Tier-A raw-bytes encoding ([`encode_tier_a_request`]).
#[derive(Clone, Copy, Debug)]
pub struct TierAFeatureInput<'a> {
    /// Raw `tx.input` calldata bytes (or initcode for `CREATE` transactions).
    pub calldata: &'a [u8],
    /// Target runtime/implementation bytecode (or initcode for `CREATE`).
    pub target_code: &'a [u8],
    /// Native ETH value transferred in wei.
    pub tx_value_wei: U256,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Priority fee ratio relative to base fee in basis points (`priority_fee * 10_000 / base_fee`).
    pub priority_fee_ratio_bps: u32,
    /// Sender transaction nonce.
    pub sender_nonce: u64,
    /// Age of target contract in blocks (capped at `50_000`).
    pub target_age_blocks: u64,
    /// Structural boolean flags (`CREATE`, EIP-7702, manifest-pinned).
    pub flags: TierAFlags,
    /// Bitmask indicating watched pool/vault/oracle/proxy hit flags from Stage-1.
    pub touches_watched_pool_bitmap: u32,
}

const TIER_A_CODE_CACHE_DOMAIN: &str = "hpm.dev/v2.1/tier-a-code-cache";
const MAX_TIER_A_CODE_CACHE_ENTRIES: usize = 256;
/// Maximum bytecode length stored verbatim in [`TierACodeCache::by_bytes`] (`32 KiB`, covering
/// 100% of EIP-170 deployed EVM contracts `<= 24,576` B while bounding worst-case cache memory).
const MAX_INLINE_CACHE_BYTECODE_BYTES: usize = 32_768;

#[derive(Debug)]
struct CachedTierACode {
    opcodes: [i32; 18],
    code_tokens: Box<[u16; TIER_A_CODE_LEN]>,
}

impl CachedTierACode {
    fn compute(target_code: &[u8]) -> Self {
        let mut code_tokens = Box::new([0u16; TIER_A_CODE_LEN]);
        encode_head_tail_into(
            target_code,
            TIER_A_CODE_HEAD,
            TIER_A_CODE_TAIL,
            code_tokens.as_mut_slice(),
        );
        let opcodes = scan_evm_opcodes_18(target_code);
        Self {
            opcodes,
            code_tokens,
        }
    }
}

/// Bounded cache memoizing Tier-A `target_code` dual-window tokens and 18-opcode histogram counts
/// across repeated wrapper invocations targeting identical bytecode.
///
/// Standard EVM contracts (`<= 32 KiB`) are keyed directly by exact byte content via `hashbrown`
/// (`foldhash` + exact equality) to skip per-lookup BLAKE3 hashing; oversized blobs fall back to
/// domain-separated BLAKE3 keys so total memory remains strictly bounded. Storing compact `usize`
/// indices into a dense `entries` arena guarantees a single hash probe per hit even when the cache
/// is at its `256`-entry cap.
#[derive(Debug, Default)]
pub struct TierACodeCache {
    entries: Vec<CachedTierACode>,
    by_bytes: HashMap<Box<[u8]>, usize>,
    by_digest: HashMap<B256, usize>,
}

impl TierACodeCache {
    /// Creates an empty [`TierACodeCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently cached bytecode entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` iff no bytecode entries are cached.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn clear_if_full(&mut self) {
        if self.entries.len() >= MAX_TIER_A_CODE_CACHE_ENTRIES {
            self.entries.clear();
            self.by_bytes.clear();
            self.by_digest.clear();
        }
    }

    fn copy_tokens_and_opcodes(
        &mut self,
        target_code: &[u8],
        code_tokens_dst: &mut [u16; TIER_A_CODE_LEN],
    ) -> [i32; 18] {
        if target_code.len() <= MAX_INLINE_CACHE_BYTECODE_BYTES {
            if let Some(&idx) = self.by_bytes.get(target_code)
                && let Some(entry) = self.entries.get(idx)
            {
                code_tokens_dst.copy_from_slice(entry.code_tokens.as_slice());
                return entry.opcodes;
            }
            self.clear_if_full();
            let computed = CachedTierACode::compute(target_code);
            code_tokens_dst.copy_from_slice(computed.code_tokens.as_slice());
            let opcodes = computed.opcodes;
            let idx = self.entries.len();
            self.entries.push(computed);
            self.by_bytes.insert(Box::<[u8]>::from(target_code), idx);
            return opcodes;
        }

        let mut w = CanonicalWriter::new(TIER_A_CODE_CACHE_DOMAIN);
        w.write_bytes(target_code);
        let key = w.finalize();
        if let Some(&idx) = self.by_digest.get(&key)
            && let Some(entry) = self.entries.get(idx)
        {
            code_tokens_dst.copy_from_slice(entry.code_tokens.as_slice());
            return entry.opcodes;
        }
        self.clear_if_full();
        let computed = CachedTierACode::compute(target_code);
        code_tokens_dst.copy_from_slice(computed.code_tokens.as_slice());
        let opcodes = computed.opcodes;
        let idx = self.entries.len();
        self.entries.push(computed);
        self.by_digest.insert(key, idx);
        opcodes
    }
}

#[inline]
fn boxed_zero_tier_a_request() -> Box<TierAInferenceRequest> {
    Box::new(TierAInferenceRequest {
        calldata_tokens: [0u16; hpm_exex_core::TIER_A_CALLDATA_LEN],
        target_code_tokens: [0u16; TIER_A_CODE_LEN],
        tier_a_meta: [0i32; hpm_exex_core::TIER_A_META_LEN],
    })
}

/// Deterministically encodes a heap-boxed [`TierAInferenceRequest`] (`6,272` B archived).
///
/// Uses a bounded [`TierACodeCache`] to skip redundant opcode disassembly and bytecode tokenizing
/// on repeated target contracts.
#[must_use]
pub fn encode_tier_a_request_cached(
    input: &TierAFeatureInput<'_>,
    cache: &mut TierACodeCache,
) -> Box<TierAInferenceRequest> {
    let mut req = boxed_zero_tier_a_request();
    encode_head_tail_into(
        input.calldata,
        TIER_A_CALLDATA_HEAD,
        TIER_A_CALLDATA_TAIL,
        &mut req.calldata_tokens,
    );
    let opcodes = cache.copy_tokens_and_opcodes(input.target_code, &mut req.target_code_tokens);
    fill_tier_a_meta(input, &opcodes, &mut req.tier_a_meta);
    req
}

/// Deterministically encodes a heap-boxed [`TierAInferenceRequest`] (`6,272` B archived) matching
/// `SPEC-14 §4.2` and `integrations/hpm-onnx-sidecar` verbatim.
///
/// Captures both head+tail calldata (`768 + 1 + 255`) AND head+tail target bytecode
/// (`1536 + 1 + 511`) plus 18 bytecode opcode counts so empty-calldata (`0x`) fresh wrapper
/// contracts carrying `DELEGATECALL`/`SELFDESTRUCT`/`CREATE2` are detected before `evm2`!
#[must_use]
pub fn encode_tier_a_request(input: &TierAFeatureInput<'_>) -> Box<TierAInferenceRequest> {
    let mut req = boxed_zero_tier_a_request();

    encode_head_tail_into(
        input.calldata,
        TIER_A_CALLDATA_HEAD,
        TIER_A_CALLDATA_TAIL,
        &mut req.calldata_tokens,
    );
    encode_head_tail_into(
        input.target_code,
        TIER_A_CODE_HEAD,
        TIER_A_CODE_TAIL,
        &mut req.target_code_tokens,
    );

    let opcodes = scan_evm_opcodes_18(input.target_code);
    fill_tier_a_meta(input, &opcodes, &mut req.tier_a_meta);
    req
}

fn fill_tier_a_meta(input: &TierAFeatureInput<'_>, opcodes: &[i32; 18], meta: &mut [i32; 32]) {
    let (entropy_bps, nonzero_ratio_bps) = calldata_entropy_and_nonzero_bps(input.calldata);
    let age_capped = input
        .target_age_blocks
        .min(WRAPPER_PROMOTION_MAX_AGE_BLOCKS);

    meta[0] = i32::try_from(input.calldata.len()).unwrap_or(i32::MAX);
    meta[1] = nonzero_ratio_bps;
    meta[2] = entropy_bps;
    meta[3] = pack_selector_i32(input.calldata);
    meta[4] = integer_log2_q8_u256(input.tx_value_wei);
    meta[5] = integer_log2_q8_u64(input.gas_limit);
    meta[6] = i32::try_from(input.priority_fee_ratio_bps).unwrap_or(i32::MAX);
    meta[7] = integer_log2_q8_u64(input.sender_nonce);
    meta[8] = i32::try_from(input.target_code.len()).unwrap_or(i32::MAX);
    meta[9] = i32::try_from(age_capped).unwrap_or(50_000);
    meta[10] = i32::from(input.flags.contains(TierAFlags::IS_CREATE_TX));
    meta[11] = i32::from(input.flags.contains(TierAFlags::IS_EIP7702_DELEGATED));
    meta[12] = i32::from(input.flags.contains(TierAFlags::IS_MANIFEST_PINNED_TARGET));
    meta[13] = i32::try_from(input.touches_watched_pool_bitmap).unwrap_or(i32::MAX);

    for (idx, &cnt) in opcodes.iter().enumerate() {
        if let Some(dst) = meta.get_mut(14usize.saturating_add(idx)) {
            *dst = cnt;
        }
    }
}

/// Economic impact metrics derived from Stage-2 counterfactual `evm2` simulation for Tier-B
/// `state_diff_features[18..=25]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TierBEconomicSignals {
    /// Maximum observed pool reserve drop across watched pools in basis points.
    pub max_watched_pool_reserve_drop_bps: u32,
    /// Observed spot-vs-TWAP divergence in basis points.
    pub spot_twap_divergence_bps: u32,
    /// Signed ERC-4626 share-rate change in basis points (negative = share-price drop).
    pub erc4626_share_rate_delta_bps: i32,
    /// Lending health-factor drop in basis points.
    pub lending_hf_drop_bps: u32,
    /// Estimated net attacker profit ratio in basis points.
    pub net_attacker_profit_ratio_bps: i32,
    /// Watched position NAV loss (`delta_loss / V_pre`) in basis points.
    pub watched_position_delta_loss_bps: u32,
}

/// Complete inputs for deterministic Tier-B deep call-frame & state-diff encoding
/// ([`encode_tier_b_request`]).
#[derive(Clone, Copy, Debug)]
pub struct TierBFeatureInput<'a> {
    /// Recorded internal call/create frames from `HpmInspector`.
    pub call_frames: &'a [CallFrame],
    /// Structural security diff signals extracted from `ReplayTxOutcome`.
    pub structural: &'a StructuralDiffSignals,
    /// Quantitative economic impact metrics from Stage-2 probes.
    pub economic: TierBEconomicSignals,
    /// Active watched protocol/pool/vault/oracle/proxy addresses.
    pub watched_addresses: &'a HashSet<Address>,
    /// Manifest-pinned verified runtime codehashes.
    pub pinned_codehashes: &'a HashSet<B256>,
    /// Recently deployed / unverified contract addresses (`age <= 50_000`).
    pub fresh_contracts: &'a HashSet<Address>,
    /// Known proxy contract addresses.
    pub proxy_addresses: &'a HashSet<Address>,
    /// Whether `HpmInspector` hit its `max_call_frames` budget.
    pub budget_exceeded: bool,
    /// Committed log counts keyed by emitting contract address.
    pub emitted_logs_by_address: &'a HashMap<Address, u32>,
}

/// Maximum retained bucket capacity of the thread-local Tier-B address stats table
/// (`(target_hits, reverted_child_hits)`) so anomalous trace bursts never retain unbounded memory.
const MAX_RETAINED_ADDR_STATS_CAP: usize = 4_096;

thread_local! {
    static TIER_B_ADDR_STATS: core::cell::RefCell<HashMap<Address, (u32, u32)>> =
        core::cell::RefCell::new(HashMap::new());
}

/// Deterministically encodes a heap-boxed [`TierBInferenceRequest`] (`18,688` B archived)
/// matching `SPEC-14 §4.2` and `integrations/hpm-onnx-sidecar` verbatim.
///
/// Prioritizes up to `32` internal `CallFrame`s touching watched protocols, unpinned
/// `DELEGATECALL`/`CREATE2`, and deep nested frames so thin-wrapper and middle-padding evasion
/// both expose the true inner exploit frame cleanly!
#[must_use]
pub fn encode_tier_b_request(input: &TierBFeatureInput<'_>) -> Box<TierBInferenceRequest> {
    let mut req = TierBInferenceRequest::boxed_empty();

    if !input.call_frames.is_empty() {
        TIER_B_ADDR_STATS.with(|cell| {
            if let Ok(mut guard) = cell.try_borrow_mut() {
                encode_tier_b_frames(input, &mut guard, &mut req);
                guard.clear();
                if guard.capacity() > MAX_RETAINED_ADDR_STATS_CAP {
                    *guard = HashMap::new();
                }
            } else {
                let mut fallback = HashMap::with_capacity(
                    input.call_frames.len().min(MAX_RETAINED_ADDR_STATS_CAP),
                );
                encode_tier_b_frames(input, &mut fallback, &mut req);
            }
        });
    }

    encode_state_diff_features(input, &mut req.state_diff_features);
    req
}

fn encode_tier_b_frames(
    input: &TierBFeatureInput<'_>,
    addr_stats: &mut HashMap<Address, (u32, u32)>,
    req: &mut TierBInferenceRequest,
) {
    addr_stats.clear();
    for frame in input.call_frames {
        let target_entry = addr_stats.entry(frame.target).or_insert((0, 0));
        target_entry.0 = target_entry.0.saturating_add(1);
        if !frame.succeeded {
            if frame.caller == frame.target {
                target_entry.1 = target_entry.1.saturating_add(1);
            } else {
                let caller_entry = addr_stats.entry(frame.caller).or_insert((0, 0));
                caller_entry.1 = caller_entry.1.saturating_add(1);
            }
        }
    }

    let (top, top_len) = select_top_tier_b_frames(input, addr_stats);
    for (slot_idx, &(_, frame_idx)) in top.iter().take(top_len).enumerate() {
        let Some(frame) = input.call_frames.get(frame_idx) else {
            continue;
        };
        if let Some(tok_dst) = req.frame_calldata_tokens.get_mut(slot_idx) {
            encode_head_tail_into(
                frame.input.as_ref(),
                TIER_B_FRAME_CALLDATA_HEAD,
                TIER_B_FRAME_CALLDATA_TAIL,
                tok_dst,
            );
        }
        if let Some(meta_dst) = req.frame_meta.get_mut(slot_idx) {
            encode_frame_meta_row(frame, input, addr_stats, meta_dst);
        }
    }
}

fn select_top_tier_b_frames(
    input: &TierBFeatureInput<'_>,
    addr_stats: &HashMap<Address, (u32, u32)>,
) -> ([(u32, usize); TIER_B_MAX_FRAMES], usize) {
    let mut top = [(0_u32, 0_usize); TIER_B_MAX_FRAMES];
    let mut top_len = 0_usize;

    let has_watched = !input.watched_addresses.is_empty();
    let has_pinned = !input.pinned_codehashes.is_empty();
    let watched_upper: u32 = if has_watched { 1_000 } else { 0 };
    let reentrant_upper: u32 = if input.call_frames.len() >= 2 { 250 } else { 0 };

    for (idx, frame) in input.call_frames.iter().enumerate() {
        let is_delegate = matches!(
            frame.kind,
            CallFrameKind::DelegateCall | CallFrameKind::CallCode
        );
        let mut base: u32 = 0;
        if matches!(frame.kind, CallFrameKind::Create | CallFrameKind::Create2) {
            base = base.saturating_add(300);
        }
        if is_delegate && !has_pinned {
            base = base.saturating_add(500);
        }
        if !frame.input.is_empty() {
            base = base.saturating_add(100);
        }
        if !frame.value.is_zero() {
            base = base.saturating_add(50);
        }
        base = base.saturating_add(frame.depth.min(64));

        let delegate_upper: u32 = if is_delegate && has_pinned { 500 } else { 0 };
        let full = top_len == TIER_B_MAX_FRAMES;
        let min_score = if full {
            top.get(TIER_B_MAX_FRAMES - 1).map_or(0, |&(s, _)| s)
        } else {
            0
        };

        // Exact branch-and-bound upper bound: true score is strictly <= base + watched_upper +
        // delegate_upper + reentrant_upper (max 2_264 << u32::MAX, so saturating_add is exact).
        // Because `idx` is strictly increasing, a candidate can replace `top[31]` under
        // `b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))` iff `score > min_score`.
        if full
            && base
                .saturating_add(watched_upper)
                .saturating_add(delegate_upper)
                .saturating_add(reentrant_upper)
                <= min_score
        {
            continue;
        }

        let mut score = base;
        if has_watched && input.watched_addresses.contains(&frame.target) {
            score = score.saturating_add(1_000);
        }
        if full
            && score
                .saturating_add(delegate_upper)
                .saturating_add(reentrant_upper)
                <= min_score
        {
            continue;
        }

        if delegate_upper > 0 && !input.pinned_codehashes.contains(&frame.codehash) {
            score = score.saturating_add(500);
        }
        if full && score.saturating_add(reentrant_upper) <= min_score {
            continue;
        }

        if reentrant_upper > 0
            && addr_stats
                .get(&frame.target)
                .is_some_and(|&(hits, _)| hits >= 2)
        {
            score = score.saturating_add(250);
        }
        if full && score <= min_score {
            continue;
        }

        let mut pos = if full {
            TIER_B_MAX_FRAMES - 1
        } else {
            let p = top_len;
            top_len = top_len.saturating_add(1);
            p
        };
        while pos > 0 {
            let prev_idx = pos.saturating_sub(1);
            let prev = top.get(prev_idx).copied().unwrap_or((0, 0));
            if prev.0 >= score {
                break;
            }
            if let Some(dst) = top.get_mut(pos) {
                *dst = prev;
            }
            pos = prev_idx;
        }
        if let Some(dst) = top.get_mut(pos) {
            *dst = (score, idx);
        }
    }

    (top, top_len)
}

fn encode_frame_meta_row(
    frame: &CallFrame,
    input: &TierBFeatureInput<'_>,
    addr_stats: &HashMap<Address, (u32, u32)>,
    meta_dst: &mut [i32; 16],
) {
    let kind_id = match frame.kind {
        CallFrameKind::Call => 0i32,
        CallFrameKind::StaticCall => 1i32,
        CallFrameKind::DelegateCall => 2i32,
        CallFrameKind::CallCode => 3i32,
        CallFrameKind::Create => 4i32,
        CallFrameKind::Create2 => 5i32,
    };
    let gas_ratio_bps = if frame.gas_limit == 0 {
        0
    } else {
        let ratio = u128::from(frame.gas_used)
            .saturating_mul(10_000)
            .checked_div(u128::from(frame.gas_limit))
            .unwrap_or(0)
            .min(10_000);
        i32::try_from(ratio).unwrap_or(10_000)
    };
    let (target_hits, reverted_child_hits) =
        addr_stats.get(&frame.target).copied().unwrap_or((0, 0));
    let is_reentrant = target_hits >= 2;
    let is_unpinned_delegatecall = matches!(
        frame.kind,
        CallFrameKind::DelegateCall | CallFrameKind::CallCode
    ) && frame.codehash != KECCAK256_EMPTY
        && !frame.codehash.is_zero()
        && !input.pinned_codehashes.contains(&frame.codehash);

    meta_dst[0] = i32::try_from(frame.depth).unwrap_or(i32::MAX);
    meta_dst[1] = kind_id;
    meta_dst[2] = i32::try_from(frame.input.len()).unwrap_or(i32::MAX);
    meta_dst[3] = i32::try_from(frame.output.len()).unwrap_or(i32::MAX);
    meta_dst[4] = integer_log2_q8_u256(frame.value);
    meta_dst[5] = gas_ratio_bps;
    meta_dst[6] = i32::from(frame.succeeded);
    meta_dst[7] = i32::from(frame.committed);
    meta_dst[8] = i32::from(is_reentrant);
    meta_dst[9] = i32::from(is_unpinned_delegatecall);
    meta_dst[10] = i32::from(input.watched_addresses.contains(&frame.target));
    meta_dst[11] = pack_selector_i32(frame.input.as_ref());
    meta_dst[12] = i32::from(input.fresh_contracts.contains(&frame.caller));
    meta_dst[13] = i32::from(input.proxy_addresses.contains(&frame.target));
    meta_dst[14] = i32::try_from(
        input
            .emitted_logs_by_address
            .get(&frame.target)
            .copied()
            .unwrap_or(0),
    )
    .unwrap_or(i32::MAX);
    meta_dst[15] = i32::try_from(reverted_child_hits).unwrap_or(i32::MAX);
}

fn encode_state_diff_features(input: &TierBFeatureInput<'_>, dst: &mut [i32; 64]) {
    let s = input.structural;
    let e = input.economic;
    dst[0] = i32::try_from(s.total_frames).unwrap_or(i32::MAX);
    dst[1] = i32::try_from(s.max_call_depth).unwrap_or(i32::MAX);
    dst[2] = i32::try_from(s.max_reentrancy_cycle_depth).unwrap_or(i32::MAX);
    dst[3] = i32::try_from(s.unique_touched_contracts).unwrap_or(i32::MAX);
    dst[4] = i32::try_from(s.create_count).unwrap_or(i32::MAX);
    dst[5] = i32::try_from(s.create2_count).unwrap_or(i32::MAX);
    dst[6] = i32::try_from(s.selfdestruct_count).unwrap_or(i32::MAX);
    dst[7] = i32::try_from(s.unpinned_delegatecall_count).unwrap_or(i32::MAX);
    dst[8] = i32::try_from(s.safe_module_failures_count).unwrap_or(i32::MAX);
    dst[9] = i32::from(input.budget_exceeded);
    dst[10] = i32::from(s.eip1967_impl_write());
    dst[11] = i32::from(s.eip1967_admin_write());
    dst[12] = i32::from(s.eip1967_beacon_write());
    dst[13] = i32::from(s.diamond_cut_emitted());
    dst[14] = i32::from(s.eip7702_delegation_write());
    dst[15] = i32::try_from(s.unlimited_erc20_approval_count).unwrap_or(i32::MAX);
    dst[16] = i32::try_from(s.set_approval_for_all_true_count).unwrap_or(i32::MAX);
    dst[17] = i32::from(s.paused_event_emitted());
    dst[18] = i32::try_from(e.max_watched_pool_reserve_drop_bps).unwrap_or(i32::MAX);
    dst[19] = i32::try_from(e.spot_twap_divergence_bps).unwrap_or(i32::MAX);
    dst[20] = e.erc4626_share_rate_delta_bps;
    dst[21] = i32::try_from(e.lending_hf_drop_bps).unwrap_or(i32::MAX);
    dst[22] = i32::from(s.same_tx_flashloan_cycle());
    dst[23] = i32::from(s.multi_pool_cyclic_swap());
    dst[24] = e.net_attacker_profit_ratio_bps;
    dst[25] = i32::try_from(e.watched_position_delta_loss_bps).unwrap_or(i32::MAX);
}

#[cfg(test)]
mod tier_b_encoder_tests {
    use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
    use hashbrown::{HashMap, HashSet};
    use hpm_exex_core::{
        TIER_B_FRAME_CALLDATA_HEAD, TIER_B_FRAME_CALLDATA_TAIL, TIER_B_MAX_FRAMES,
        TierBInferenceRequest, encode_head_tail_into,
    };
    use hpm_sim::{CallFrame, CallFrameKind};

    use super::{
        MAX_RETAINED_ADDR_STATS_CAP, TIER_B_ADDR_STATS, TierBEconomicSignals, TierBFeatureInput,
        encode_state_diff_features, encode_tier_b_request, integer_log2_q8_u256, pack_selector_i32,
    };
    use crate::simulator::StructuralDiffSignals;

    fn reference_priority_score(
        frame: &CallFrame,
        watched_addresses: &HashSet<Address>,
        pinned_codehashes: &HashSet<B256>,
        target_counts: &HashMap<Address, u32>,
    ) -> u32 {
        let mut score: u32 = 0;
        if watched_addresses.contains(&frame.target) {
            score = score.saturating_add(1_000);
        }
        let is_unpinned_delegate = matches!(
            frame.kind,
            CallFrameKind::DelegateCall | CallFrameKind::CallCode
        ) && !pinned_codehashes.contains(&frame.codehash);
        if is_unpinned_delegate {
            score = score.saturating_add(500);
        }
        if matches!(frame.kind, CallFrameKind::Create | CallFrameKind::Create2) {
            score = score.saturating_add(300);
        }
        if target_counts.get(&frame.target).copied().unwrap_or(0) >= 2 {
            score = score.saturating_add(250);
        }
        if !frame.input.is_empty() {
            score = score.saturating_add(100);
        }
        if !frame.value.is_zero() {
            score = score.saturating_add(50);
        }
        score.saturating_add(frame.depth.min(64))
    }

    fn reference_encode_tier_b_request(
        input: &TierBFeatureInput<'_>,
    ) -> Box<TierBInferenceRequest> {
        let mut req = TierBInferenceRequest::boxed_empty();
        let mut target_counts: HashMap<Address, u32> = HashMap::new();
        let mut reverted_child_counts: HashMap<Address, u32> = HashMap::new();
        for frame in input.call_frames {
            let entry = target_counts.entry(frame.target).or_insert(0);
            *entry = entry.saturating_add(1);
            if !frame.succeeded {
                let rev = reverted_child_counts.entry(frame.caller).or_insert(0);
                *rev = rev.saturating_add(1);
            }
        }
        let mut scored: Vec<(u32, usize)> = input
            .call_frames
            .iter()
            .enumerate()
            .map(|(idx, frame)| {
                let score = reference_priority_score(
                    frame,
                    input.watched_addresses,
                    input.pinned_codehashes,
                    &target_counts,
                );
                (score, idx)
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        for (slot_idx, &(_, frame_idx)) in scored.iter().take(TIER_B_MAX_FRAMES).enumerate() {
            let Some(frame) = input.call_frames.get(frame_idx) else {
                continue;
            };
            if let Some(tok_dst) = req.frame_calldata_tokens.get_mut(slot_idx) {
                encode_head_tail_into(
                    frame.input.as_ref(),
                    TIER_B_FRAME_CALLDATA_HEAD,
                    TIER_B_FRAME_CALLDATA_TAIL,
                    tok_dst,
                );
            }
            if let Some(meta_dst) = req.frame_meta.get_mut(slot_idx) {
                let kind_id = match frame.kind {
                    CallFrameKind::Call => 0i32,
                    CallFrameKind::StaticCall => 1i32,
                    CallFrameKind::DelegateCall => 2i32,
                    CallFrameKind::CallCode => 3i32,
                    CallFrameKind::Create => 4i32,
                    CallFrameKind::Create2 => 5i32,
                };
                let gas_ratio_bps = if frame.gas_limit == 0 {
                    0
                } else {
                    let ratio = u128::from(frame.gas_used)
                        .saturating_mul(10_000)
                        .checked_div(u128::from(frame.gas_limit))
                        .unwrap_or(0)
                        .min(10_000);
                    i32::try_from(ratio).unwrap_or(10_000)
                };
                let is_reentrant = target_counts.get(&frame.target).copied().unwrap_or(0) >= 2;
                let is_unpinned_delegatecall = matches!(
                    frame.kind,
                    CallFrameKind::DelegateCall | CallFrameKind::CallCode
                ) && frame.codehash != KECCAK256_EMPTY
                    && !frame.codehash.is_zero()
                    && !input.pinned_codehashes.contains(&frame.codehash);
                meta_dst[0] = i32::try_from(frame.depth).unwrap_or(i32::MAX);
                meta_dst[1] = kind_id;
                meta_dst[2] = i32::try_from(frame.input.len()).unwrap_or(i32::MAX);
                meta_dst[3] = i32::try_from(frame.output.len()).unwrap_or(i32::MAX);
                meta_dst[4] = integer_log2_q8_u256(frame.value);
                meta_dst[5] = gas_ratio_bps;
                meta_dst[6] = i32::from(frame.succeeded);
                meta_dst[7] = i32::from(frame.committed);
                meta_dst[8] = i32::from(is_reentrant);
                meta_dst[9] = i32::from(is_unpinned_delegatecall);
                meta_dst[10] = i32::from(input.watched_addresses.contains(&frame.target));
                meta_dst[11] = pack_selector_i32(frame.input.as_ref());
                meta_dst[12] = i32::from(input.fresh_contracts.contains(&frame.caller));
                meta_dst[13] = i32::from(input.proxy_addresses.contains(&frame.target));
                meta_dst[14] = i32::try_from(
                    input
                        .emitted_logs_by_address
                        .get(&frame.target)
                        .copied()
                        .unwrap_or(0),
                )
                .unwrap_or(i32::MAX);
                meta_dst[15] = i32::try_from(
                    reverted_child_counts
                        .get(&frame.target)
                        .copied()
                        .unwrap_or(0),
                )
                .unwrap_or(i32::MAX);
            }
        }
        encode_state_diff_features(input, &mut req.state_diff_features);
        req
    }

    fn addr_from_u32(n: u32) -> Address {
        let mut raw = [0_u8; 20];
        let bytes = n.to_be_bytes();
        if let Some(tail) = raw.get_mut(16..20) {
            tail.copy_from_slice(&bytes);
        }
        Address::from(raw)
    }

    fn make_frame(
        idx: usize,
        kind: CallFrameKind,
        depth: u32,
        caller: Address,
        target: Address,
    ) -> CallFrame {
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        let input_bytes = if idx.is_multiple_of(5) {
            Bytes::new()
        } else {
            Bytes::from(vec![
                u8::try_from((idx_u32 >> 8) & 0xFF).unwrap_or(0),
                u8::try_from(idx_u32 & 0xFF).unwrap_or(0),
                0xCA,
                0xFE,
                u8::try_from((idx_u32.wrapping_mul(17)) & 0xFF).unwrap_or(0),
            ])
        };
        CallFrame {
            depth,
            kind,
            caller,
            target,
            bytecode_address: target,
            codehash: B256::repeat_byte(u8::try_from(idx % 7).unwrap_or(0)),
            value: if idx.is_multiple_of(3) {
                U256::from(1_000_000_u64.saturating_add(u64::from(idx_u32)))
            } else {
                U256::ZERO
            },
            gas_limit: 500_000,
            gas_used: 100_000_u64.saturating_add(u64::from(idx_u32 % 50_000)),
            input: input_bytes,
            output: Bytes::from_static(&[0x01, 0x02]),
            succeeded: !idx.is_multiple_of(4),
            committed: !idx.is_multiple_of(4),
        }
    }

    fn assert_tier_b_parity(input: &TierBFeatureInput<'_>, label: &str) {
        let fast = encode_tier_b_request(input);
        let reference = reference_encode_tier_b_request(input);
        assert_eq!(
            fast.frame_calldata_tokens, reference.frame_calldata_tokens,
            "calldata tokens mismatch on {label}"
        );
        assert_eq!(
            fast.frame_meta, reference.frame_meta,
            "frame_meta mismatch on {label}"
        );
        assert_eq!(
            fast.state_diff_features, reference.state_diff_features,
            "state_diff_features mismatch on {label}"
        );
    }

    #[test]
    fn differential_parity_empty_and_small_1_to_64_traces() {
        let structural = StructuralDiffSignals::default();
        let economic = TierBEconomicSignals::default();
        let mut watched = HashSet::new();
        watched.insert(addr_from_u32(7));
        watched.insert(addr_from_u32(42));
        let mut pinned = HashSet::new();
        pinned.insert(B256::repeat_byte(2));
        pinned.insert(B256::repeat_byte(5));
        let mut fresh = HashSet::new();
        fresh.insert(addr_from_u32(3));
        let mut proxies = HashSet::new();
        proxies.insert(addr_from_u32(42));
        let mut logs = HashMap::new();
        logs.insert(addr_from_u32(7), 19_u32);
        logs.insert(addr_from_u32(42), 3_u32);

        let kinds = [
            CallFrameKind::Call,
            CallFrameKind::StaticCall,
            CallFrameKind::DelegateCall,
            CallFrameKind::CallCode,
            CallFrameKind::Create,
            CallFrameKind::Create2,
        ];

        for count in 0_usize..=64 {
            let frames: Vec<CallFrame> = (0..count)
                .map(|i| {
                    let kind = kinds
                        .get(i % kinds.len())
                        .copied()
                        .unwrap_or(CallFrameKind::Call);
                    let caller = addr_from_u32(u32::try_from(i % 13).unwrap_or(0));
                    let target =
                        addr_from_u32(u32::try_from((i.wrapping_mul(5)) % 50).unwrap_or(0));
                    let depth = u32::try_from(i.saturating_mul(3) % 90).unwrap_or(0);
                    make_frame(i, kind, depth, caller, target)
                })
                .collect();
            let input = TierBFeatureInput {
                call_frames: &frames,
                structural: &structural,
                economic,
                watched_addresses: &watched,
                pinned_codehashes: &pinned,
                fresh_contracts: &fresh,
                proxy_addresses: &proxies,
                budget_exceeded: count > 40,
                emitted_logs_by_address: &logs,
            };
            assert_tier_b_parity(&input, &format!("mixed count={count}"));
        }
    }

    #[test]
    fn differential_parity_equal_and_monotonic_score_traces() {
        let structural = StructuralDiffSignals::default();
        let economic = TierBEconomicSignals::default();
        let watched = HashSet::new();
        let pinned = HashSet::new();
        let fresh = HashSet::new();
        let proxies = HashSet::new();
        let logs = HashMap::new();

        // All-equal scores (exact ascending index tie-break across 128 frames).
        let equal_frames: Vec<CallFrame> = (0_usize..128)
            .map(|i| {
                let mut f = make_frame(
                    i,
                    CallFrameKind::Call,
                    5,
                    addr_from_u32(100),
                    addr_from_u32(200),
                );
                f.value = U256::ZERO;
                f.input = Bytes::from(vec![0xAA, 0xBB, 0xCC, u8::try_from(i).unwrap_or(0)]);
                f.succeeded = true;
                f
            })
            .collect();
        let equal_input = TierBFeatureInput {
            call_frames: &equal_frames,
            structural: &structural,
            economic,
            watched_addresses: &watched,
            pinned_codehashes: &pinned,
            fresh_contracts: &fresh,
            proxy_addresses: &proxies,
            budget_exceeded: false,
            emitted_logs_by_address: &logs,
        };
        assert_tier_b_parity(&equal_input, "all-equal-scores-128");

        // Strictly-increasing and strictly-decreasing depths (0..128, including depth > 64).
        let inc_frames: Vec<CallFrame> = (0_usize..128)
            .map(|i| {
                let mut f = make_frame(
                    i,
                    CallFrameKind::StaticCall,
                    u32::try_from(i).unwrap_or(u32::MAX),
                    addr_from_u32(1),
                    addr_from_u32(u32::try_from(1_000_usize.saturating_add(i)).unwrap_or(0)),
                );
                f.value = U256::ZERO;
                f.input = Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]);
                f
            })
            .collect();
        let dec_frames: Vec<CallFrame> = inc_frames.iter().rev().cloned().collect();
        for (label, frames) in [
            ("increasing-128", &inc_frames),
            ("decreasing-128", &dec_frames),
        ] {
            let input = TierBFeatureInput {
                call_frames: frames,
                structural: &structural,
                economic,
                watched_addresses: &watched,
                pinned_codehashes: &pinned,
                fresh_contracts: &fresh,
                proxy_addresses: &proxies,
                budget_exceeded: false,
                emitted_logs_by_address: &logs,
            };
            assert_tier_b_parity(&input, label);
        }
    }

    #[test]
    fn differential_parity_1024_and_4096_adversarial_reentrancy_and_cap() {
        let structural = StructuralDiffSignals::default();
        let economic = TierBEconomicSignals::default();
        let mut watched = HashSet::new();
        watched.insert(addr_from_u32(99_001));
        let empty_watched = HashSet::new();
        let mut pinned = HashSet::new();
        pinned.insert(B256::repeat_byte(1));
        let empty_pinned = HashSet::new();
        let fresh = HashSet::new();
        let proxies = HashSet::new();
        let logs = HashMap::new();

        // 1,024-frame stress trace with self-call reverts, repeated hits, empty/non-empty sets,
        // and high-priority late frames defeating middle-padding.
        let mut stress_frames: Vec<CallFrame> = (0_usize..1_024)
            .map(|i| {
                let target = if i >= 990 {
                    addr_from_u32(99_001)
                } else {
                    addr_from_u32(u32::try_from(i % 250).unwrap_or(0))
                };
                let caller = if i.is_multiple_of(9) {
                    target
                } else {
                    addr_from_u32(u32::try_from(i.saturating_add(1) % 250).unwrap_or(0))
                };
                let kind = match i % 6 {
                    0 => CallFrameKind::Call,
                    1 => CallFrameKind::DelegateCall,
                    2 => CallFrameKind::CallCode,
                    3 => CallFrameKind::Create,
                    4 => CallFrameKind::Create2,
                    _ => CallFrameKind::StaticCall,
                };
                let depth = if i == 1_023 {
                    u32::MAX
                } else {
                    u32::try_from(i % 80).unwrap_or(0)
                };
                make_frame(i, kind, depth, caller, target)
            })
            .collect();

        for (label, w, p) in [
            ("stress-1024-full", &watched, &pinned),
            ("stress-1024-empty-watched", &empty_watched, &pinned),
            ("stress-1024-empty-pinned", &watched, &empty_pinned),
            ("stress-1024-both-empty", &empty_watched, &empty_pinned),
        ] {
            let input = TierBFeatureInput {
                call_frames: &stress_frames,
                structural: &structural,
                economic,
                watched_addresses: w,
                pinned_codehashes: p,
                fresh_contracts: &fresh,
                proxy_addresses: &proxies,
                budget_exceeded: true,
                emitted_logs_by_address: &logs,
            };
            assert_tier_b_parity(&input, label);
        }

        // Exercise re-entrancy fallback by holding the thread-local borrow simultaneously.
        TIER_B_ADDR_STATS.with(|cell| {
            let _guard = cell.borrow_mut();
            let input = TierBFeatureInput {
                call_frames: &stress_frames,
                structural: &structural,
                economic,
                watched_addresses: &watched,
                pinned_codehashes: &pinned,
                fresh_contracts: &fresh,
                proxy_addresses: &proxies,
                budget_exceeded: true,
                emitted_logs_by_address: &logs,
            };
            assert_tier_b_parity(&input, "reentrancy-fallback");
        });

        // 5,000 unique targets exceed MAX_RETAINED_ADDR_STATS_CAP (4,096): verifies both parity
        // and that the oversized TLS map is dropped rather than retained forever.
        stress_frames.clear();
        for i in 0_usize..5_000 {
            let addr = addr_from_u32(u32::try_from(100_000_usize.saturating_add(i)).unwrap_or(0));
            stress_frames.push(make_frame(i, CallFrameKind::Call, 4, addr, addr));
        }
        let burst_input = TierBFeatureInput {
            call_frames: &stress_frames,
            structural: &structural,
            economic,
            watched_addresses: &watched,
            pinned_codehashes: &pinned,
            fresh_contracts: &fresh,
            proxy_addresses: &proxies,
            budget_exceeded: true,
            emitted_logs_by_address: &logs,
        };
        assert_tier_b_parity(&burst_input, "burst-5000-unique-targets");
        TIER_B_ADDR_STATS.with(|cell| {
            let cap = cell.borrow().capacity();
            assert!(
                cap <= MAX_RETAINED_ADDR_STATS_CAP,
                "retained TLS addr_stats capacity {cap} exceeded cap {MAX_RETAINED_ADDR_STATS_CAP}"
            );
        });
    }
}

/// Configuration for [`OnnxSidecarClient`] over `/run/hpm/onnx-sidecar.sock`.
#[derive(Clone, Debug)]
pub struct OnnxClientConfig {
    /// Unix domain socket path for `integrations/hpm-onnx-sidecar`.
    pub socket_path: PathBuf,
    /// Hard wall-clock timeout for Tier-A pre-execution inference (default `1.0 ms`).
    pub tier_a_timeout: Duration,
    /// Hard wall-clock timeout for Tier-B post-`evm2` inference (default `3.0 ms`).
    pub tier_b_timeout: Duration,
    /// Hard wall-clock timeout for sidecar health/manifest probes (default `50 ms`).
    pub health_timeout: Duration,
    /// Optional `SO_PEERCRED` peer UID allowlist verified on every connected UDS stream.
    pub allowed_peer_uids: Option<PeerUidAllowlist>,
    /// Optional expected SHA-256 digest of the Tier-A `.onnx` model (`E9121` on mismatch).
    pub expected_tier_a_sha256: Option<[u8; 32]>,
    /// Optional expected SHA-256 digest of the Tier-B `.onnx` model (`E9121` on mismatch).
    pub expected_tier_b_sha256: Option<[u8; 32]>,
}

impl Default for OnnxClientConfig {
    fn default() -> Self {
        let allowlist = PeerUidAllowlist::same_effective_uid()
            .unwrap_or_else(|_| PeerUidAllowlist::from_uids(Vec::new()));
        Self {
            socket_path: PathBuf::from(DEFAULT_ONNX_SOCKET_PATH),
            tier_a_timeout: DEFAULT_TIER_A_TIMEOUT,
            tier_b_timeout: DEFAULT_TIER_B_TIMEOUT,
            health_timeout: DEFAULT_ONNX_HEALTH_TIMEOUT,
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some(PINNED_TIER_A_MODEL_SHA256),
            expected_tier_b_sha256: Some(PINNED_TIER_B_MODEL_SHA256),
        }
    }
}

impl OnnxClientConfig {
    /// Builds a validated configuration targeting [`DEFAULT_ONNX_SOCKET_PATH`] with fail-closed
    /// `SO_PEERCRED` peer UID authentication and canonical SHA-256 model digests from
    /// `models/manifest.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxSidecarProtocol`] (`E9120`) if effective UID resolution fails,
    /// or [`SentinelError::OnnxManifestMismatch`] (`E9121`) if pinned digests are invalid.
    pub fn with_default_socket() -> Result<Self, SentinelError> {
        let allowlist = PeerUidAllowlist::same_effective_uid()
            .map_err(|err| SentinelError::OnnxSidecarProtocol(err.to_string()))?;
        let cfg = Self {
            socket_path: PathBuf::from(DEFAULT_ONNX_SOCKET_PATH),
            tier_a_timeout: DEFAULT_TIER_A_TIMEOUT,
            tier_b_timeout: DEFAULT_TIER_B_TIMEOUT,
            health_timeout: DEFAULT_ONNX_HEALTH_TIMEOUT,
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some(PINNED_TIER_A_MODEL_SHA256),
            expected_tier_b_sha256: Some(PINNED_TIER_B_MODEL_SHA256),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads pinned Tier-A and Tier-B SHA-256 digests from `manifest_path` (`models/manifest.toml`)
    /// and enables `SO_PEERCRED` verification for the current effective UID.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxManifestMismatch`] (`E9121`) if the manifest cannot be parsed
    /// or lacks valid non-zero digests, or [`SentinelError::OnnxSidecarProtocol`] (`E9120`) if the
    /// effective UID cannot be resolved.
    pub fn from_manifest_file(
        socket_path: PathBuf,
        manifest_path: &Path,
    ) -> Result<(Self, PinnedOnnxModelManifest), SentinelError> {
        let manifest = load_pinned_model_manifest(manifest_path)?;
        let allowlist = PeerUidAllowlist::same_effective_uid()
            .map_err(|err| SentinelError::OnnxSidecarProtocol(err.to_string()))?;
        let cfg = Self {
            socket_path,
            tier_a_timeout: DEFAULT_TIER_A_TIMEOUT,
            tier_b_timeout: DEFAULT_TIER_B_TIMEOUT,
            health_timeout: DEFAULT_ONNX_HEALTH_TIMEOUT,
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some(manifest.tier_a_sha256),
            expected_tier_b_sha256: Some(manifest.tier_b_sha256),
        };
        cfg.validate()?;
        Ok((cfg, manifest))
    }

    /// Validates that `SO_PEERCRED` peer UID allowlist and non-zero Tier-A/Tier-B SHA-256 digests
    /// are pinned before active inference.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxSidecarProtocol`] (`E9120`) if `allowed_peer_uids` is missing,
    /// or [`SentinelError::OnnxManifestMismatch`] (`E9121`) if either pinned SHA-256 digest is
    /// missing or all-zero.
    pub fn validate(&self) -> Result<(), SentinelError> {
        if self.allowed_peer_uids.is_none() {
            return Err(SentinelError::OnnxSidecarProtocol(
                "ONNX client requires SO_PEERCRED allowed_peer_uids".to_owned(),
            ));
        }
        match self.expected_tier_a_sha256 {
            Some(d) if !is_zero_sha256(d) => {}
            _ => {
                return Err(SentinelError::OnnxManifestMismatch(
                    "ONNX client requires non-zero pinned expected_tier_a_sha256".to_owned(),
                ));
            }
        }
        match self.expected_tier_b_sha256 {
            Some(d) if !is_zero_sha256(d) => {}
            _ => {
                return Err(SentinelError::OnnxManifestMismatch(
                    "ONNX client requires non-zero pinned expected_tier_b_sha256".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Non-blocking outcome of a single ONNX sidecar inference call.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-outcome fail-safe ONNX call result (Verdict vs Degraded W9151)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnnxCallOutcome {
    /// Validated (`sum == 10_000`) ONNX sidecar verdict.
    Verdict(OnnxVerdict),
    /// Sidecar timed out, refused connection, or closed pipe; degraded cleanly via `W9151`.
    Degraded(SentinelWarning),
}

/// Non-blocking outcome of a batched Tier-A ONNX sidecar inference call (`ONNX_LANE_TIER_A_BATCH`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-outcome fail-safe batched ONNX call result (Verdicts vs Degraded W9151)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnnxBatchCallOutcome {
    /// Ordered validated (`sum == 10_000`) ONNX verdicts matching request indices 1:1.
    Verdicts(Vec<OnnxVerdict>),
    /// Sidecar timed out, refused connection, or closed pipe; degraded cleanly via `W9151`.
    Degraded(SentinelWarning),
}

struct PooledOnnxConn {
    stream: UnixStream,
    reader: HpmxFrameReader,
    write_buf: Vec<u8>,
}

impl std::fmt::Debug for PooledOnnxConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledOnnxConn")
            .field("read_buf_cap", &self.reader.capacity())
            .field("write_buf_cap", &self.write_buf.capacity())
            .finish_non_exhaustive()
    }
}

/// Safe-Rust fail-safe UDS client streaming `HPMX` Tier-A / Tier-A Batch / Tier-B / Health
/// requests to `integrations/hpm-onnx-sidecar` (`SPEC-14 §4.1`).
///
/// Maintains a bounded LIFO pool of `SO_PEERCRED`-verified [`UnixStream`] connections paired
/// with reusable 16-byte-aligned read buffers, reusable coalesced write buffers, and a bounded
/// concurrency semaphore so concurrent callers avoid connect/close storms and server peer drops
/// while preserving hard per-request deadlines and single transparent reconnect on stale sockets.
#[derive(Clone, Debug)]
pub struct OnnxSidecarClient {
    config: OnnxClientConfig,
    pool: Arc<tokio::sync::Mutex<Vec<PooledOnnxConn>>>,
    permits: Arc<tokio::sync::Semaphore>,
    health_permits: Arc<tokio::sync::Semaphore>,
    max_pool_size: usize,
    max_concurrent_requests: usize,
}

impl OnnxSidecarClient {
    /// Creates an [`OnnxSidecarClient`] with `config` and default bounded pool & concurrency
    /// limits ([`DEFAULT_ONNX_POOL_CAPACITY`], [`DEFAULT_ONNX_MAX_CONCURRENT_REQUESTS`]).
    #[must_use]
    pub fn new(config: OnnxClientConfig) -> Self {
        Self::with_pool_limits(
            config,
            DEFAULT_ONNX_POOL_CAPACITY,
            DEFAULT_ONNX_MAX_CONCURRENT_REQUESTS,
        )
    }

    /// Creates an [`OnnxSidecarClient`] with explicit LIFO idle pool capacity and maximum
    /// concurrent in-flight inference permits (both clamped to `>= 1`).
    #[must_use]
    pub fn with_pool_limits(
        config: OnnxClientConfig,
        max_pool_size: usize,
        max_concurrent_requests: usize,
    ) -> Self {
        let clamped_pool = max_pool_size.max(1);
        let clamped_concurrency = max_concurrent_requests.max(1);
        Self {
            config,
            pool: Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(clamped_pool))),
            permits: Arc::new(tokio::sync::Semaphore::new(clamped_concurrency)),
            health_permits: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_ONNX_MAX_CONCURRENT_HEALTH,
            )),
            max_pool_size: clamped_pool,
            max_concurrent_requests: clamped_concurrency,
        }
    }

    /// Returns a reference to the client's [`OnnxClientConfig`].
    #[must_use]
    pub const fn config(&self) -> &OnnxClientConfig {
        &self.config
    }

    /// Returns the bounded LIFO idle connection pool capacity.
    #[must_use]
    pub const fn max_pool_size(&self) -> usize {
        self.max_pool_size
    }

    /// Returns the maximum concurrent in-flight inference requests allowed by this client.
    #[must_use]
    pub const fn max_concurrent_requests(&self) -> usize {
        self.max_concurrent_requests
    }

    /// Returns the current number of idle warm UDS connections retained in the LIFO pool.
    pub async fn idle_connection_count(&self) -> usize {
        self.pool.lock().await.len()
    }

    /// Executes a Tier-A pre-execution inference call with hard `tier_a_timeout` (`1.0 ms` default).
    ///
    /// Validates token vocabulary (`0..=257`) before transmitting. Timeouts and transport
    /// disconnects degrade cleanly to `Ok(OnnxCallOutcome::Degraded(W9151))`.
    /// Malformed verdicts (`sum != 10_000` -> `E9122`), manifest digest mismatches (`E9121`), or
    /// protocol errors (`E9120`) fail closed as `Err(SentinelError)`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_a(
        &self,
        request: &TierAInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        request.validate_vocab()?;
        self.infer_tier_a_encoded(request).await
    }

    /// Fast path for internally encoded [`TierAInferenceRequest`]s produced by
    /// [`encode_tier_a_request`] or [`encode_tier_a_request_cached`] (where vocabulary `0..=257`
    /// is upheld by construction), skipping redundant token validation scans.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_a_encoded(
        &self,
        request: &TierAInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        let payload = request.to_rkyv_bytes()?;
        self.infer_raw_verdict(
            OnnxTierLabel::TierA,
            ONNX_LANE_TIER_A,
            payload.as_slice(),
            self.config.tier_a_timeout,
            self.config.expected_tier_a_sha256,
        )
        .await
    }

    /// Executes a batched Tier-A pre-execution inference call (`1..=32` requests in one `HPMX`
    /// UDS frame on `ONNX_LANE_TIER_A_BATCH`) with hard `tier_a_timeout`.
    ///
    /// Validates batch bounds and token vocabulary (`0..=257`) before transmitting. Timeouts and
    /// transport disconnects degrade cleanly to `Ok(OnnxBatchCallOutcome::Degraded(W9151))`.
    /// Malformed verdicts (`E9122`), manifest digest mismatches (`E9121`), or protocol errors
    /// (`E9120`) fail closed as `Err(SentinelError)`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_a_batch(
        &self,
        request: &TierABatchInferenceRequest,
    ) -> Result<OnnxBatchCallOutcome, SentinelError> {
        request.validate_vocab().map_err(map_core_onnx_error)?;
        self.infer_tier_a_batch_encoded(request).await
    }

    /// Fast path for internally encoded [`TierABatchInferenceRequest`]s where token vocabulary
    /// (`0..=257`) is guaranteed by construction.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_a_batch_encoded(
        &self,
        request: &TierABatchInferenceRequest,
    ) -> Result<OnnxBatchCallOutcome, SentinelError> {
        let batch_len = request.requests.len();
        if batch_len == 0 || batch_len > MAX_TIER_A_BATCH_SIZE {
            return Err(SentinelError::OnnxSidecarProtocol(format!(
                "ONNX tier_a batch length {batch_len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
            )));
        }
        let expected = match self.config.expected_tier_a_sha256 {
            Some(digest) if !is_zero_sha256(digest) => digest,
            _ => {
                return Err(SentinelError::OnnxManifestMismatch(
                    "ONNX tier_a active batch inference requires non-zero pinned model_sha256"
                        .to_owned(),
                ));
            }
        };
        if self.config.allowed_peer_uids.is_none() {
            return Err(SentinelError::OnnxSidecarProtocol(
                "ONNX client requires SO_PEERCRED allowed_peer_uids".to_owned(),
            ));
        }

        let payload = request.to_rkyv_bytes()?;
        let deadline = self.config.tier_a_timeout;
        let outcome = self
            .exchange_inference_with_deadline(
                OnnxTierLabel::TierA,
                ONNX_LANE_TIER_A_BATCH,
                payload.as_slice(),
                deadline,
            )
            .await?;
        let (permit, conn, header) = match outcome {
            Ok(triple) => triple,
            Err(warning) => return Ok(OnnxBatchCallOutcome::Degraded(warning)),
        };

        if (header.flags & HPMX_FLAG_ERROR) != 0 {
            let err_resp = decode_sidecar_error_response_slice(conn.reader.current_payload())?;
            drop(conn);
            drop(permit);
            return Err(map_core_onnx_error(err_resp.into_error()));
        }
        if header.lane_id != ONNX_LANE_TIER_A_BATCH {
            drop(conn);
            drop(permit);
            return Err(SentinelError::OnnxSidecarProtocol(format!(
                "sidecar response lane {} != requested batch lane {ONNX_LANE_TIER_A_BATCH}",
                header.lane_id
            )));
        }

        let batch = match decode_onnx_tier_a_batch_verdicts_slice(conn.reader.current_payload()) {
            Ok(decoded) => decoded,
            Err(err) => {
                drop(conn);
                drop(permit);
                return Err(map_core_onnx_error(err));
            }
        };
        // Return warm connection to the LIFO pool BEFORE releasing the concurrency permit so
        // waiting callers immediately reuse it instead of dialing duplicate sockets.
        self.return_to_pool(conn).await;
        drop(permit);

        if batch.verdicts.len() != batch_len {
            return Err(SentinelError::OnnxSidecarProtocol(format!(
                "ONNX tier_a batch returned {} verdicts for {batch_len} requests",
                batch.verdicts.len()
            )));
        }
        for verdict in &batch.verdicts {
            if verdict.model_sha256 != expected {
                return Err(SentinelError::OnnxManifestMismatch(
                    "ONNX tier_a batch verdict model_sha256 mismatch".to_owned(),
                ));
            }
        }

        Ok(OnnxBatchCallOutcome::Verdicts(batch.verdicts))
    }

    /// Executes a Tier-B post-`evm2` inference call with hard `tier_b_timeout` (`3.0 ms` default).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_b(
        &self,
        request: &TierBInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        request.validate_vocab()?;
        self.infer_tier_b_encoded(request).await
    }

    /// Fast path for internally encoded [`TierBInferenceRequest`]s produced by
    /// [`encode_tier_b_request`], skipping redundant token validation scans.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_b_encoded(
        &self,
        request: &TierBInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        let payload = request.to_rkyv_bytes()?;
        self.infer_raw_verdict(
            OnnxTierLabel::TierB,
            ONNX_LANE_TIER_B,
            payload.as_slice(),
            self.config.tier_b_timeout,
            self.config.expected_tier_b_sha256,
        )
        .await
    }

    async fn connect_verified_stream(&self) -> Result<UnixStream, ExExCoreError> {
        let Some(allowlist) = &self.config.allowed_peer_uids else {
            return Err(ExExCoreError::OnnxProtocol(
                "ONNX client requires SO_PEERCRED allowed_peer_uids".to_owned(),
            ));
        };
        let stream = UnixStream::connect(&self.config.socket_path).await?;
        verify_peer_cred(&stream, allowlist)?;
        Ok(stream)
    }

    async fn exchange_once(
        conn: &mut PooledOnnxConn,
        lane_id: u8,
        payload: &[u8],
    ) -> Result<HpmxHeader, ExExCoreError> {
        write_hpmx_frame_with_buf(
            &mut conn.stream,
            &mut conn.write_buf,
            lane_id,
            HPMX_FLAG_REQUEST,
            payload,
            MAX_ONNX_FRAME_BYTES,
        )
        .await?;
        conn.reader
            .read_next(&mut conn.stream, MAX_ONNX_FRAME_BYTES)
            .await
    }

    async fn return_to_pool(&self, mut conn: PooledOnnxConn) {
        conn.reader.reset();
        conn.write_buf.clear();
        let evicted = {
            let mut guard = self.pool.lock().await;
            if guard.len() < self.max_pool_size {
                guard.push(conn);
                None
            } else {
                Some(conn)
            }
        };
        drop(evicted);
    }

    async fn acquire_and_exchange_pooled(
        &self,
        semaphore: &Arc<tokio::sync::Semaphore>,
        lane_id: u8,
        payload: &[u8],
    ) -> Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            PooledOnnxConn,
            HpmxHeader,
        ),
        ExExCoreError,
    > {
        let permit = Arc::clone(semaphore)
            .acquire_owned()
            .await
            .map_err(|_| ExExCoreError::OnnxProtocol("ONNX client semaphore closed".to_owned()))?;
        let (conn, header) = self.exchange_pooled(lane_id, payload).await?;
        Ok((permit, conn, header))
    }

    async fn exchange_pooled(
        &self,
        lane_id: u8,
        payload: &[u8],
    ) -> Result<(PooledOnnxConn, HpmxHeader), ExExCoreError> {
        let pooled = self.pool.lock().await.pop();
        if let Some(mut existing) = pooled {
            match Self::exchange_once(&mut existing, lane_id, payload).await {
                Ok(hdr) => Ok((existing, hdr)),
                Err(err) if is_retryable_stale_onnx_conn(&err) => {
                    // Close the dead peer stream before dialing a replacement so we never
                    // temporarily hold two fds against the server's max_concurrent_conns limit.
                    let PooledOnnxConn {
                        stream: dead_stream,
                        mut reader,
                        write_buf,
                    } = existing;
                    drop(dead_stream);
                    reader.reset();
                    let stream = self.connect_verified_stream().await?;
                    let mut fresh = PooledOnnxConn {
                        stream,
                        reader,
                        write_buf,
                    };
                    let hdr = Self::exchange_once(&mut fresh, lane_id, payload).await?;
                    Ok((fresh, hdr))
                }
                Err(err) => Err(err),
            }
        } else {
            let stream = self.connect_verified_stream().await?;
            let mut fresh = PooledOnnxConn {
                stream,
                reader: HpmxFrameReader::with_read_window(2_048),
                write_buf: Vec::with_capacity(256),
            };
            let hdr = Self::exchange_once(&mut fresh, lane_id, payload).await?;
            Ok((fresh, hdr))
        }
    }

    /// Queries sidecar health and pinned Tier-A/Tier-B SHA-256 digests (`ONNX_LANE_HEALTH`).
    ///
    /// Uses a dedicated lightweight permit pool so liveness probes stay responsive even when
    /// inference permits are saturated, while still reusing warm LIFO pool sockets when idle.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxManifestMismatch`] (`E9121`),
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`), or [`SentinelError::Io`].
    pub async fn health_check(&self, nonce: u64) -> Result<SidecarHealthResponse, SentinelError> {
        self.config.validate()?;
        let expected_a = self.config.expected_tier_a_sha256.ok_or_else(|| {
            SentinelError::OnnxManifestMismatch("missing pinned Tier-A SHA-256".to_owned())
        })?;
        let expected_b = self.config.expected_tier_b_sha256.ok_or_else(|| {
            SentinelError::OnnxManifestMismatch("missing pinned Tier-B SHA-256".to_owned())
        })?;
        let req = SidecarHealthRequest { nonce };
        let payload = rkyv_to_aligned_bytes(&req)?;
        let fut = async {
            let (permit, conn, header) = self
                .acquire_and_exchange_pooled(
                    &self.health_permits,
                    ONNX_LANE_HEALTH,
                    payload.as_slice(),
                )
                .await
                .map_err(map_core_onnx_error)?;
            if (header.flags & HPMX_FLAG_ERROR) != 0 {
                let err_resp = decode_sidecar_error_response_slice(conn.reader.current_payload())?;
                drop(conn);
                drop(permit);
                return Err(map_core_onnx_error(err_resp.into_error()));
            }
            if header.lane_id != ONNX_LANE_HEALTH {
                drop(conn);
                drop(permit);
                return Err(SentinelError::OnnxSidecarProtocol(format!(
                    "expected health lane {ONNX_LANE_HEALTH}, got {}",
                    header.lane_id
                )));
            }
            let resp = match decode_sidecar_health_response_slice(conn.reader.current_payload()) {
                Ok(decoded) => decoded,
                Err(err) => {
                    drop(conn);
                    drop(permit);
                    return Err(map_core_onnx_error(err));
                }
            };
            self.return_to_pool(conn).await;
            drop(permit);
            if resp.nonce != nonce {
                return Err(SentinelError::OnnxSidecarProtocol(format!(
                    "sidecar health nonce mismatch: expected {nonce}, got {}",
                    resp.nonce
                )));
            }
            if resp.tier_a_model_sha256 != expected_a {
                return Err(SentinelError::OnnxManifestMismatch(
                    "sidecar Tier-A model SHA-256 mismatch".to_owned(),
                ));
            }
            if resp.tier_b_model_sha256 != expected_b {
                return Err(SentinelError::OnnxManifestMismatch(
                    "sidecar Tier-B model SHA-256 mismatch".to_owned(),
                ));
            }
            Ok(resp)
        };

        tokio::time::timeout(self.config.health_timeout, fut)
            .await
            .map_err(|_| {
                SentinelError::OnnxSidecarProtocol("ONNX sidecar health probe timed out".to_owned())
            })?
    }

    async fn exchange_inference_with_deadline(
        &self,
        tier: OnnxTierLabel,
        lane_id: u8,
        payload: &[u8],
        deadline: Duration,
    ) -> Result<
        Result<
            (
                tokio::sync::OwnedSemaphorePermit,
                PooledOnnxConn,
                HpmxHeader,
            ),
            SentinelWarning,
        >,
        SentinelError,
    > {
        match tokio::time::timeout(
            deadline,
            self.acquire_and_exchange_pooled(&self.permits, lane_id, payload),
        )
        .await
        {
            Err(_) => Ok(Err(SentinelWarning::OnnxSidecarDegraded {
                tier,
                reason: format!(
                    "inference exceeded hard {} us deadline",
                    deadline.as_micros()
                ),
            })),
            Ok(Err(ExExCoreError::Io(err))) => Ok(Err(SentinelWarning::OnnxSidecarDegraded {
                tier,
                reason: format!("sidecar UDS transport unavailable: {err}"),
            })),
            Ok(Err(ExExCoreError::PeerClosed)) => Ok(Err(SentinelWarning::OnnxSidecarDegraded {
                tier,
                reason: "sidecar closed connection before returning verdict".to_owned(),
            })),
            Ok(Err(other)) => Err(map_core_onnx_error(other)),
            Ok(Ok(triple)) => Ok(Ok(triple)),
        }
    }

    async fn infer_raw_verdict(
        &self,
        tier: OnnxTierLabel,
        lane_id: u8,
        payload: &[u8],
        deadline: Duration,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        let expected = match expected_sha256 {
            Some(digest) if !is_zero_sha256(digest) => digest,
            _ => {
                return Err(SentinelError::OnnxManifestMismatch(format!(
                    "ONNX {} active inference requires non-zero pinned model_sha256",
                    tier.as_str()
                )));
            }
        };
        if self.config.allowed_peer_uids.is_none() {
            return Err(SentinelError::OnnxSidecarProtocol(
                "ONNX client requires SO_PEERCRED allowed_peer_uids".to_owned(),
            ));
        }

        let outcome = self
            .exchange_inference_with_deadline(tier, lane_id, payload, deadline)
            .await?;
        let (permit, conn, header) = match outcome {
            Ok(triple) => triple,
            Err(warning) => return Ok(OnnxCallOutcome::Degraded(warning)),
        };

        if (header.flags & HPMX_FLAG_ERROR) != 0 {
            let err_resp = decode_sidecar_error_response_slice(conn.reader.current_payload())?;
            drop(conn);
            drop(permit);
            return Err(map_core_onnx_error(err_resp.into_error()));
        }
        if header.lane_id != lane_id {
            drop(conn);
            drop(permit);
            return Err(SentinelError::OnnxSidecarProtocol(format!(
                "sidecar response lane {} != requested lane {lane_id}",
                header.lane_id
            )));
        }

        let verdict = match decode_onnx_verdict_slice(conn.reader.current_payload()) {
            Ok(decoded) => decoded,
            Err(err) => {
                drop(conn);
                drop(permit);
                return Err(map_core_onnx_error(err));
            }
        };
        // Return warm connection to the LIFO pool BEFORE releasing the concurrency permit so
        // waiting callers immediately reuse it instead of dialing duplicate sockets.
        self.return_to_pool(conn).await;
        drop(permit);

        if verdict.model_sha256 != expected {
            return Err(SentinelError::OnnxManifestMismatch(format!(
                "ONNX {} verdict model_sha256 mismatch",
                tier.as_str()
            )));
        }

        Ok(OnnxCallOutcome::Verdict(verdict))
    }
}

fn is_retryable_stale_onnx_conn(err: &ExExCoreError) -> bool {
    match err {
        ExExCoreError::PeerClosed => true,
        ExExCoreError::Io(io_err) => matches!(
            io_err.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

fn map_core_onnx_error(err: ExExCoreError) -> SentinelError {
    match err {
        ExExCoreError::OnnxProtocol(msg) => SentinelError::OnnxSidecarProtocol(msg),
        ExExCoreError::OnnxManifestMismatch(msg) => SentinelError::OnnxManifestMismatch(msg),
        ExExCoreError::OnnxInvalidVerdict(msg) => SentinelError::OnnxInvalidVerdict(msg),
        ExExCoreError::PeerUnauthorized { peer_uid, peer_gid } => {
            SentinelError::OnnxSidecarProtocol(format!(
                "unauthorized ONNX sidecar peer uid={peer_uid} gid={peer_gid}"
            ))
        }
        other => SentinelError::Core(other),
    }
}

/// Closed zero-`dyn` ONNX inference backend embedded inside [`crate::engine::SentinelEngine`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static enum ONNX inference backend ontology (Disabled vs UdsSidecar)"
)]
#[derive(Clone, Debug, Default)]
pub enum OnnxInferenceBackend {
    /// Deterministic-only mode: ONNX sidecar is never contacted.
    #[default]
    Disabled,
    /// Live safe-Rust `HPMX` UDS client targeting `integrations/hpm-onnx-sidecar`.
    UdsSidecar(Box<OnnxSidecarClient>),
}

/// Bounded `INV-SENT-07` policy effect computed from an [`OnnxVerdict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnnxPolicyEffect {
    /// Final `p_material_bps` passed into `hpm-kernel::protection_math` (strictly unchanged in
    /// `Disabled`/`Shadow`/`AdvisoryClamp` or on high uncertainty; strictly clamped to
    /// `[p_material_floor_bps, p_material_ceil_bps]` in `PolicyGated`).
    pub effective_p_material_bps: u16,
    /// `true` iff `malicious_prob_bps >= cfg.tier_b_alert_bps`.
    pub alert_triggered: bool,
    /// `true` iff high uncertainty (`W9155`) forced the ML path to `AlertOnly`.
    pub forced_alert_only: bool,
    /// Optional non-blocking warning (`W9150` in `Shadow`, `W9155` on high uncertainty).
    pub warning: Option<SentinelWarning>,
}

/// Applies `INV-SENT-07` policy gating and probability clamping to a validated [`OnnxVerdict`].
///
/// Guarantees:
/// - `Disabled`: ignores verdict and returns `base_p_material_bps` untouched.
/// - `Shadow`: returns `base_p_material_bps` untouched and emits `W9150` shadow alert telemetry
///   when `malicious_prob_bps >= tier_b_alert_bps`.
/// - `AdvisoryClamp`: computes alerts without modifying `base_p_material_bps` (ML NEVER elevates
///   automated exits).
/// - `PolicyGated`:
///   - If `verdict.uncertainty_bps > cfg.max_uncertainty_bps`: returns `base_p_material_bps`
///     untouched, sets `forced_alert_only = true`, and emits `W9155` (`HighUncertaintyAlertOnly`).
///   - Otherwise clamps `verdict.malicious_prob_bps()` strictly inside
///     `[cfg.p_material_floor_bps, cfg.p_material_ceil_bps]`.
///
/// # Errors
///
/// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`) if `verdict.validate_sum_10000()` fails.
pub fn apply_onnx_verdict_policy(
    cfg: &OnnxAssistConfig,
    verdict: &OnnxVerdict,
    base_p_material_bps: u16,
    policy_label: &str,
    position_key: B256,
) -> Result<OnnxPolicyEffect, SentinelError> {
    verdict.validate_sum_10000().map_err(map_core_onnx_error)?;
    let malicious_bps = verdict.malicious_prob_bps();
    let alert_triggered = malicious_bps >= cfg.tier_b_alert_bps;

    match cfg.mode {
        OnnxAssistMode::Disabled => Ok(OnnxPolicyEffect {
            effective_p_material_bps: base_p_material_bps,
            alert_triggered: false,
            forced_alert_only: false,
            warning: None,
        }),
        OnnxAssistMode::Shadow => {
            let (top_class, top_prob) = verdict.top_class();
            let warning = if alert_triggered {
                Some(SentinelWarning::ShadowModeAlert {
                    policy_label: policy_label.to_owned(),
                    position_key,
                    summary: format!(
                        "ONNX shadow verdict class={} prob={}bps malicious={}bps uncertainty={}bps",
                        top_class.label(),
                        top_prob,
                        malicious_bps,
                        verdict.uncertainty_bps
                    ),
                })
            } else {
                None
            };
            Ok(OnnxPolicyEffect {
                effective_p_material_bps: base_p_material_bps,
                alert_triggered,
                forced_alert_only: false,
                warning,
            })
        }
        OnnxAssistMode::AdvisoryClamp => {
            let warning = if verdict.uncertainty_bps > cfg.max_uncertainty_bps {
                Some(SentinelWarning::HighUncertaintyAlertOnly {
                    uncertainty_bps: verdict.uncertainty_bps,
                    max_uncertainty_bps: cfg.max_uncertainty_bps,
                })
            } else {
                None
            };
            Ok(OnnxPolicyEffect {
                effective_p_material_bps: base_p_material_bps,
                alert_triggered,
                forced_alert_only: verdict.uncertainty_bps > cfg.max_uncertainty_bps,
                warning,
            })
        }
        OnnxAssistMode::PolicyGated => {
            if verdict.uncertainty_bps > cfg.max_uncertainty_bps {
                return Ok(OnnxPolicyEffect {
                    effective_p_material_bps: base_p_material_bps,
                    alert_triggered,
                    forced_alert_only: true,
                    warning: Some(SentinelWarning::HighUncertaintyAlertOnly {
                        uncertainty_bps: verdict.uncertainty_bps,
                        max_uncertainty_bps: cfg.max_uncertainty_bps,
                    }),
                });
            }
            let clamped = malicious_bps.clamp(cfg.p_material_floor_bps, cfg.p_material_ceil_bps);
            Ok(OnnxPolicyEffect {
                effective_p_material_bps: clamped,
                alert_triggered,
                forced_alert_only: false,
                warning: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, address};
    use hpm_domain::DiagCode;
    use hpm_exex_core::{
        BYTE_VOCAB_PAD, BYTE_VOCAB_TRUNC_SEP, HPMX_FLAG_RESPONSE, SecureUdsListener,
        TIER_A_CALLDATA_LEN, TIER_A_CODE_LEN, read_hpmx_frame, write_hpmx_rkyv,
    };

    use super::*;

    #[test]
    fn tier_a_encodes_empty_calldata_fresh_wrapper_bytecode_and_opcodes() {
        // Fresh wrapper contract invoked with empty calldata (`0x`), containing PUSH1 0x00,
        // DELEGATECALL (0xf4), CREATE2 (0xf5), SELFDESTRUCT (0xff), and PUSH2 0xffff (whose
        // immediate bytes must NOT be miscounted as SELFDESTRUCT!).
        let wrapper_code = [
            0x60, 0x00, // PUSH1 0x00
            0xf4, // DELEGATECALL
            0xf5, // CREATE2
            0x61, 0xff, 0xff, // PUSH2 0xffff (immediates must be skipped!)
            0xff, // SELFDESTRUCT
        ];
        let req = encode_tier_a_request(&TierAFeatureInput {
            calldata: &[],
            target_code: &wrapper_code,
            tx_value_wei: U256::ZERO,
            gas_limit: 500_000,
            priority_fee_ratio_bps: 12_000,
            sender_nonce: 0,
            target_age_blocks: 0,
            flags: TierAFlags::from_bits(0),
            touches_watched_pool_bitmap: 0,
        });

        req.validate_vocab().expect("all tokens in 0..258");
        assert!(req.calldata_tokens.iter().all(|&t| t == BYTE_VOCAB_PAD));
        assert_eq!(req.calldata_tokens.len(), TIER_A_CALLDATA_LEN);
        assert_eq!(req.target_code_tokens.len(), TIER_A_CODE_LEN);
        assert_eq!(req.target_code_tokens[0], 0x60);
        assert_eq!(req.target_code_tokens[2], 0xf4);
        assert_eq!(req.tier_a_meta[0], 0); // calldata_len == 0
        assert_eq!(req.tier_a_meta[8], 8); // target_code_len == 8
        assert_eq!(req.tier_a_meta[9], 0); // fresh age == 0
        assert_eq!(req.tier_a_meta[14], 1); // DELEGATECALL count
        assert_eq!(req.tier_a_meta[19], 1); // CREATE2 count
        assert_eq!(req.tier_a_meta[20], 1); // SELFDESTRUCT count (NOT 3!)
    }

    #[test]
    fn tier_b_encodes_depth3_internal_frame_with_head_tail_anti_middle_padding() {
        let watched_pool = address!("0x1111111111111111111111111111111111111111");
        let wrapper = address!("0x2222222222222222222222222222222222222222");

        // Build an oversized 600-byte depth-3 payload with recognizable head selector and tail marker.
        let mut deep_payload = vec![0x00u8; 600];
        if let Some(head) = deep_payload.get_mut(0..4) {
            head.copy_from_slice(&[0x36, 0x59, 0xcf, 0xe6]); // upgradeTo selector
        }
        if let Some(tail) = deep_payload.get_mut(599) {
            *tail = 0xee;
        }

        let frames = vec![
            CallFrame {
                depth: 0,
                kind: CallFrameKind::Call,
                caller: address!("0x9999999999999999999999999999999999999999"),
                target: wrapper,
                bytecode_address: wrapper,
                codehash: B256::repeat_byte(0x01),
                value: U256::ZERO,
                gas_limit: 500_000,
                gas_used: 400_000,
                input: Bytes::new(), // empty outer calldata!
                output: Bytes::new(),
                succeeded: true,
                committed: true,
            },
            CallFrame {
                depth: 3,
                kind: CallFrameKind::DelegateCall,
                caller: wrapper,
                target: watched_pool,
                bytecode_address: address!("0x3333333333333333333333333333333333333333"),
                codehash: B256::repeat_byte(0x99),
                value: U256::ZERO,
                gas_limit: 200_000,
                gas_used: 150_000,
                input: Bytes::from(deep_payload),
                output: Bytes::new(),
                succeeded: true,
                committed: true,
            },
        ];

        let mut watched = HashSet::new();
        watched.insert(watched_pool);
        let structural = StructuralDiffSignals {
            total_frames: 2,
            max_call_depth: 3,
            unpinned_delegatecall_count: 1,
            flags: crate::simulator::StructuralSignalFlags::from_bits(
                crate::simulator::StructuralSignalFlags::EIP1967_IMPL_WRITE,
            ),
            ..StructuralDiffSignals::default()
        };

        let req = encode_tier_b_request(&TierBFeatureInput {
            call_frames: &frames,
            structural: &structural,
            economic: TierBEconomicSignals {
                watched_position_delta_loss_bps: 4_000,
                ..TierBEconomicSignals::default()
            },
            watched_addresses: &watched,
            pinned_codehashes: &HashSet::new(),
            fresh_contracts: &HashSet::new(),
            proxy_addresses: &watched,
            budget_exceeded: false,
            emitted_logs_by_address: &HashMap::new(),
        });

        req.validate_vocab().expect("valid Tier B tokens");
        // Watched depth-3 DELEGATECALL frame must be prioritized into slot 0!
        assert_eq!(req.frame_meta[0][0], 3); // depth 3
        assert_eq!(req.frame_meta[0][1], 2); // DelegateCall
        assert_eq!(req.frame_meta[0][9], 1); // unpinned delegatecall
        assert_eq!(req.frame_meta[0][10], 1); // watched protocol
        assert_eq!(
            req.frame_meta[0][11],
            i32::from_be_bytes([0x36, 0x59, 0xcf, 0xe6])
        );
        // Verify head + TRUNC_SEP + tail preserved both selector and tail byte 0xee!
        assert_eq!(req.frame_calldata_tokens[0][0], 0x36);
        assert_eq!(
            req.frame_calldata_tokens[0][TIER_B_FRAME_CALLDATA_HEAD],
            BYTE_VOCAB_TRUNC_SEP
        );
        assert_eq!(req.frame_calldata_tokens[0][255], 0xee);
        assert_eq!(req.state_diff_features[10], 1); // eip1967_impl_write
        assert_eq!(req.state_diff_features[25], 4_000); // watched_position_delta_loss_bps
    }

    #[test]
    fn inv_sent_07_clamps_policy_gated_and_enforces_shadow_and_uncertainty_rules() {
        let pos = B256::repeat_byte(0x77);
        let malicious = OnnxVerdict {
            class_probs_bps: [200, 9_800, 0, 0, 0, 0, 0, 0], // 9_800 malicious > 9_500 ceil
            uncertainty_bps: 400,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };

        // PolicyGated clamps strictly into [2_500, 9_500]
        let cfg_gated = OnnxAssistConfig {
            mode: OnnxAssistMode::PolicyGated,
            ..OnnxAssistConfig::default()
        };
        let eff = apply_onnx_verdict_policy(&cfg_gated, &malicious, 5_000, "p", pos)
            .expect("valid verdict");
        assert_eq!(eff.effective_p_material_bps, 9_500);
        assert!(!eff.forced_alert_only);

        // Low malicious probability clamps strictly to floor 2_500
        let benign = OnnxVerdict {
            class_probs_bps: [9_900, 100, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 100,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };
        let eff_floor =
            apply_onnx_verdict_policy(&cfg_gated, &benign, 5_000, "p", pos).expect("valid");
        assert_eq!(eff_floor.effective_p_material_bps, 2_500);

        // High uncertainty forces AlertOnly + W9155 and preserves base_p_material_bps
        let uncertain = OnnxVerdict {
            class_probs_bps: [1_000, 9_000, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 3_500, // > 2_500 max
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };
        let eff_unc =
            apply_onnx_verdict_policy(&cfg_gated, &uncertain, 5_000, "p", pos).expect("valid");
        assert_eq!(eff_unc.effective_p_material_bps, 5_000);
        assert!(eff_unc.forced_alert_only);
        assert_eq!(eff_unc.warning.expect("W9155").diag_code(), DiagCode::W9155);

        // Shadow mode emits W9150 without changing base_p_material_bps
        let cfg_shadow = OnnxAssistConfig {
            mode: OnnxAssistMode::Shadow,
            ..OnnxAssistConfig::default()
        };
        let eff_shadow = apply_onnx_verdict_policy(&cfg_shadow, &malicious, 5_000, "p", pos)
            .expect("valid shadow");
        assert_eq!(eff_shadow.effective_p_material_bps, 5_000);
        assert_eq!(
            eff_shadow.warning.expect("W9150").diag_code(),
            DiagCode::W9150
        );

        // Bad sum rejects with E9122
        let bad_sum = OnnxVerdict {
            class_probs_bps: [5_000, 4_000, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 100,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };
        assert_eq!(
            apply_onnx_verdict_policy(&cfg_gated, &bad_sum, 5_000, "p", pos)
                .expect_err("bad sum")
                .diag_code(),
            DiagCode::E9122
        );
    }

    #[tokio::test]
    async fn uds_onnx_client_degrades_on_timeout_w9151_and_rejects_bad_sum_e9122() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-sidecar.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind mock onnx uds");

        // Synchronize connection 1 close and connection 2 slow-stall release deterministically
        // instead of burning fixed 60ms wall-clock sleeps after the client already degraded.
        let s1_closed = Arc::new(tokio::sync::Notify::new());
        let s1_closed_srv = Arc::clone(&s1_closed);
        let release_slow = Arc::new(tokio::sync::Notify::new());
        let release_slow_srv = Arc::clone(&release_slow);

        // Spawn mock sidecar handling 3 connections:
        // 1) valid verdict, 2) slow timeout (> 5ms), 3) invalid sum != 10_000.
        let server = tokio::spawn(async move {
            // Connection 1: valid Tier A verdict
            let (mut s1, _) = listener.accept_verified().await.expect("accept 1");
            let frame1 = read_hpmx_frame(&mut s1, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read req 1");
            assert_eq!(frame1.header.lane_id, ONNX_LANE_TIER_A);
            let ok_verdict = OnnxVerdict {
                class_probs_bps: [1_500, 8_500, 0, 0, 0, 0, 0, 0],
                uncertainty_bps: 300,
                top_frame_indices: [0; 4],
                model_sha256: [0x42; 32],
                inference_us: 95,
            };
            write_hpmx_rkyv(
                &mut s1,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &ok_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write ok verdict");
            drop(s1);
            s1_closed_srv.notify_one();

            // Connection 2: stall past client deadline to trigger W9151 fail-safe degradation
            // (handled in a spawned task so the mock server immediately accepts connection 3).
            let (mut s2, _) = listener.accept_verified().await.expect("accept 2");
            let slow_task = tokio::spawn(async move {
                let _ = read_hpmx_frame(&mut s2, MAX_ONNX_FRAME_BYTES).await;
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), release_slow_srv.notified()).await;
            });

            // Connection 3: corrupt sum != 10_000 -> E9122
            let (mut s3, _) = listener.accept_verified().await.expect("accept 3");
            let _ = read_hpmx_frame(&mut s3, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read req 3");
            let bad_verdict = OnnxVerdict {
                class_probs_bps: [1_000, 1_000, 0, 0, 0, 0, 0, 0],
                uncertainty_bps: 100,
                top_frame_indices: [0; 4],
                model_sha256: [0x42; 32],
                inference_us: 50,
            };
            write_hpmx_rkyv(
                &mut s3,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &bad_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write bad verdict");
            let _ = slow_task.await;
        });

        let client = OnnxSidecarClient::new(OnnxClientConfig {
            socket_path: sock_path,
            tier_a_timeout: Duration::from_millis(50),
            tier_b_timeout: Duration::from_millis(50),
            health_timeout: Duration::from_millis(50),
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some([0x42; 32]),
            expected_tier_b_sha256: None,
        });

        let req = TierAInferenceRequest::boxed_empty();

        // 1) Valid verdict
        let out1 = client.infer_tier_a(&req).await.expect("call 1 ok");
        assert!(matches!(
            out1,
            OnnxCallOutcome::Verdict(v) if v.malicious_prob_bps() == 8_500
        ));
        s1_closed.notified().await;

        // 2) Timeout degrades gracefully via W9151 (never fails!)
        let timeout_client = OnnxSidecarClient {
            config: OnnxClientConfig {
                tier_a_timeout: Duration::from_millis(5),
                ..client.config().clone()
            },
            ..client.clone()
        };
        let out2 = timeout_client
            .infer_tier_a(&req)
            .await
            .expect("call 2 degrades");
        assert!(matches!(
            out2,
            OnnxCallOutcome::Degraded(w) if w.diag_code() == DiagCode::W9151
        ));
        release_slow.notify_one();

        // 3) Bad sum fails closed with E9122
        let err3 = client.infer_tier_a(&req).await.expect_err("call 3 bad sum");
        assert_eq!(err3.diag_code(), DiagCode::E9122);

        server.await.expect("mock server clean exit");
    }

    #[tokio::test]
    async fn uds_onnx_client_reuses_persistent_connection_across_multiple_calls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-persistent.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind persistent mock");

        let server = tokio::spawn(async move {
            // Accept EXACTLY ONE connection and serve 4 sequential frames on it.
            let (mut stream, _) = listener.accept_verified().await.expect("accept single");
            for idx in 0u32..4 {
                let frame = read_hpmx_frame(&mut stream, MAX_ONNX_FRAME_BYTES)
                    .await
                    .expect("read frame");
                assert_eq!(frame.header.lane_id, ONNX_LANE_TIER_A);
                let verdict = OnnxVerdict {
                    class_probs_bps: [2_000, 8_000, 0, 0, 0, 0, 0, 0],
                    uncertainty_bps: 100,
                    top_frame_indices: [0; 4],
                    model_sha256: [0x77; 32],
                    inference_us: 40u32.saturating_add(idx),
                };
                write_hpmx_rkyv(
                    &mut stream,
                    ONNX_LANE_TIER_A,
                    HPMX_FLAG_RESPONSE,
                    &verdict,
                    MAX_ONNX_FRAME_BYTES,
                )
                .await
                .expect("write verdict");
            }
        });

        let client = OnnxSidecarClient::new(OnnxClientConfig {
            socket_path: sock_path,
            tier_a_timeout: Duration::from_millis(100),
            tier_b_timeout: Duration::from_millis(100),
            health_timeout: Duration::from_millis(100),
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some([0x77; 32]),
            expected_tier_b_sha256: None,
        });
        let req = TierAInferenceRequest::boxed_empty();
        for idx in 0u32..4 {
            let out = client.infer_tier_a_encoded(&req).await.expect("call ok");
            assert!(matches!(
                out,
                OnnxCallOutcome::Verdict(v) if v.inference_us == 40u32.saturating_add(idx)
            ));
        }
        server.await.expect("persistent server clean exit");
    }

    #[test]
    fn default_onnx_config_enforces_peer_uid_and_matches_repo_models_manifest() {
        let manifest_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/manifest.toml");
        let manifest =
            load_pinned_model_manifest(&manifest_path).expect("load models/manifest.toml");
        assert_eq!(manifest.tier_a_sha256, PINNED_TIER_A_MODEL_SHA256);
        assert_eq!(manifest.tier_b_sha256, PINNED_TIER_B_MODEL_SHA256);
        assert_eq!(manifest.tier_a_rollout_mode, OnnxRolloutStage::Shadow);
        assert_eq!(manifest.tier_b_rollout_mode, OnnxRolloutStage::Shadow);
        assert_eq!(manifest.max_fpr_bps, DEFAULT_ONNX_MAX_FPR_BPS);

        let expected_uids = PeerUidAllowlist::same_effective_uid().expect("current euid");
        let default_cfg = OnnxClientConfig::default();
        default_cfg
            .validate()
            .expect("default config must be valid");
        assert_eq!(default_cfg.allowed_peer_uids, Some(expected_uids.clone()));
        assert_eq!(
            default_cfg.expected_tier_a_sha256,
            Some(PINNED_TIER_A_MODEL_SHA256)
        );
        assert_eq!(
            default_cfg.expected_tier_b_sha256,
            Some(PINNED_TIER_B_MODEL_SHA256)
        );

        let socket_cfg =
            OnnxClientConfig::with_default_socket().expect("with_default_socket valid");
        assert_eq!(socket_cfg.allowed_peer_uids, Some(expected_uids));
    }

    #[tokio::test]
    async fn active_inference_fails_closed_without_pinned_digest_or_peer_uid() {
        let req = TierAInferenceRequest::boxed_empty();

        let no_digest = OnnxSidecarClient::new(OnnxClientConfig {
            expected_tier_a_sha256: None,
            ..OnnxClientConfig::default()
        });
        let err_missing = no_digest
            .infer_tier_a(&req)
            .await
            .expect_err("missing Tier-A digest must fail closed");
        assert_eq!(err_missing.diag_code(), DiagCode::E9121);

        let zero_digest = OnnxSidecarClient::new(OnnxClientConfig {
            expected_tier_a_sha256: Some([0u8; 32]),
            ..OnnxClientConfig::default()
        });
        let err_zero = zero_digest
            .infer_tier_a(&req)
            .await
            .expect_err("all-zero Tier-A digest must fail closed");
        assert_eq!(err_zero.diag_code(), DiagCode::E9121);

        let no_uids = OnnxSidecarClient::new(OnnxClientConfig {
            allowed_peer_uids: None,
            ..OnnxClientConfig::default()
        });
        let err_uids = no_uids
            .infer_tier_a(&req)
            .await
            .expect_err("missing peer UID allowlist must fail closed");
        assert_eq!(err_uids.diag_code(), DiagCode::E9120);
    }

    #[test]
    fn shadow_rollout_blocks_hcl_policy_gated_until_explicit_chain_qualification() {
        // Without qualification, HCL PolicyGated is strictly capped to Shadow when rollout=Shadow.
        assert_eq!(
            resolve_effective_onnx_mode(
                OnnxAssistMode::PolicyGated,
                OnnxRolloutStage::Shadow,
                None,
                Chain::Base,
                Some(PINNED_TIER_A_MODEL_SHA256),
                Some(PINNED_TIER_B_MODEL_SHA256),
            ),
            OnnxAssistMode::Shadow
        );

        // Insufficient shadow blocks or excessive FPR stays in Shadow.
        let short_soak = OnnxChainQualification {
            chain: Chain::Base,
            tier_a_sha256: PINNED_TIER_A_MODEL_SHA256,
            tier_b_sha256: PINNED_TIER_B_MODEL_SHA256,
            shadow_blocks_observed: MIN_ONNX_SHADOW_BLOCKS - 1,
            shadow_days_observed: MIN_ONNX_SHADOW_DAYS,
            observed_fpr_bps: 2,
            max_fpr_bps: 5,
        };
        assert_eq!(
            resolve_effective_onnx_mode(
                OnnxAssistMode::PolicyGated,
                OnnxRolloutStage::Shadow,
                Some(&short_soak),
                Chain::Base,
                Some(PINNED_TIER_A_MODEL_SHA256),
                Some(PINNED_TIER_B_MODEL_SHA256),
            ),
            OnnxAssistMode::Shadow
        );

        // Valid chain + digest + soak qualification unlocks PolicyGated!
        let qualified = OnnxChainQualification {
            shadow_blocks_observed: MIN_ONNX_SHADOW_BLOCKS,
            ..short_soak
        };
        assert_eq!(
            resolve_effective_onnx_mode(
                OnnxAssistMode::PolicyGated,
                OnnxRolloutStage::Shadow,
                Some(&qualified),
                Chain::Base,
                Some(PINNED_TIER_A_MODEL_SHA256),
                Some(PINNED_TIER_B_MODEL_SHA256),
            ),
            OnnxAssistMode::PolicyGated
        );

        // Qualification for Base does NOT unlock Arbitrum.
        assert_eq!(
            resolve_effective_onnx_mode(
                OnnxAssistMode::PolicyGated,
                OnnxRolloutStage::Shadow,
                Some(&qualified),
                Chain::ArbitrumOne,
                Some(PINNED_TIER_A_MODEL_SHA256),
                Some(PINNED_TIER_B_MODEL_SHA256),
            ),
            OnnxAssistMode::Shadow
        );
    }

    fn spawn_capped_verdict_mock_server(
        listener: SecureUdsListener,
        max_conns: usize,
        sha: [u8; 32],
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let accepted = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let acc_srv = Arc::clone(&accepted);
        let rej_srv = Arc::clone(&rejected);
        let sem = Arc::new(tokio::sync::Semaphore::new(max_conns));
        let verdict = OnnxVerdict {
            class_probs_bps: [2_000, 8_000, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 120,
            top_frame_indices: [0; 4],
            model_sha256: sha,
            inference_us: 25,
        };
        let shared_payload = Arc::new(verdict.to_rkyv_bytes().expect("verdict rkyv"));
        let handle = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;

            let mut framed_tier_a = Vec::with_capacity(shared_payload.len().saturating_add(32));
            let mut scratch = Vec::with_capacity(shared_payload.len().saturating_add(32));
            write_hpmx_frame_with_buf(
                &mut framed_tier_a,
                &mut scratch,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                shared_payload.as_slice(),
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("pre-frame Tier-A verdict");
            let shared_tier_a_frame = Arc::new(framed_tier_a);
            loop {
                let Ok((mut stream, _)) = listener.accept_verified().await else {
                    break;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    rej_srv.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                acc_srv.fetch_add(1, Ordering::Relaxed);
                let payload = Arc::clone(&shared_payload);
                let tier_a_frame = Arc::clone(&shared_tier_a_frame);
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut reader = HpmxFrameReader::with_read_window(8_192);
                    let mut write_buf = Vec::new();
                    while let Ok(header) = reader.read_next(&mut stream, MAX_ONNX_FRAME_BYTES).await
                    {
                        let write_res = if header.lane_id == ONNX_LANE_TIER_A {
                            stream
                                .write_all(tier_a_frame.as_slice())
                                .await
                                .map_err(|_| ())
                        } else {
                            write_hpmx_frame_with_buf(
                                &mut stream,
                                &mut write_buf,
                                header.lane_id,
                                HPMX_FLAG_RESPONSE,
                                payload.as_slice(),
                                MAX_ONNX_FRAME_BYTES,
                            )
                            .await
                            .map_err(|_| ())
                        };
                        if write_res.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (accepted, rejected, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifo_pool_reuses_connections_across_32_concurrent_waves_and_64_callers_zero_drops() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-lifo-pool.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind lifo mock");
        let (accepted_count, rejected_over_64, server) =
            spawn_capped_verdict_mock_server(listener, 64, [0x55; 32]);

        let client = Arc::new(OnnxSidecarClient::new(OnnxClientConfig {
            socket_path: sock_path,
            tier_a_timeout: Duration::from_millis(200),
            tier_b_timeout: Duration::from_millis(200),
            health_timeout: Duration::from_millis(200),
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some([0x55; 32]),
            expected_tier_b_sha256: Some([0x55; 32]),
        }));

        // Phase 1: 32 concurrent callers x 8 synchronized waves = 256 requests -> at most 32 connects!
        let req_a = Arc::new(TierAInferenceRequest::boxed_empty());
        let barrier = Arc::new(tokio::sync::Barrier::new(32));
        let mut wave_handles = Vec::with_capacity(32);
        for _ in 0..32 {
            let c = Arc::clone(&client);
            let r = Arc::clone(&req_a);
            let bar = Arc::clone(&barrier);
            wave_handles.push(tokio::spawn(async move {
                for _ in 0..8 {
                    bar.wait().await;
                    let out = c.infer_tier_a_encoded(&r).await.expect("wave call ok");
                    assert!(
                        matches!(out, OnnxCallOutcome::Verdict(v) if v.malicious_prob_bps() == 8_000),
                        "expected valid verdict on wave call"
                    );
                }
            }));
        }
        for h in wave_handles {
            h.await.expect("wave join");
        }
        let connects_after_waves = accepted_count.load(Ordering::Relaxed);
        assert!(
            connects_after_waves <= 32,
            "LIFO pool must retain warm sockets across 32-wide waves: observed {connects_after_waves} connects"
        );
        assert!(
            client.idle_connection_count().await <= client.max_pool_size(),
            "idle pool must stay within bounded capacity"
        );

        // Phase 2: 64 concurrent callers x 4 requests = 256 requests against a 64-conn server cap.
        let mut burst_handles = Vec::with_capacity(64);
        for _ in 0..64 {
            let c = Arc::clone(&client);
            let r = Arc::clone(&req_a);
            burst_handles.push(tokio::spawn(async move {
                for _ in 0..4 {
                    let out = c.infer_tier_a_encoded(&r).await.expect("64-conc call ok");
                    assert!(
                        matches!(out, OnnxCallOutcome::Verdict(_)),
                        "64 concurrent callers must experience ZERO peer drops or degradations"
                    );
                }
            }));
        }
        for h in burst_handles {
            h.await.expect("64-conc join");
        }
        assert_eq!(
            rejected_over_64.load(Ordering::Relaxed),
            0,
            "client semaphore backpressure must never exceed server 64-conn ceiling"
        );
        assert!(
            accepted_count.load(Ordering::Relaxed) <= client.max_concurrent_requests(),
            "total connects must stay bounded by max_concurrent_requests"
        );

        server.abort();
    }

    struct BrokenPipeSlowSync {
        s1_closed: Arc<tokio::sync::Notify>,
        slow_in_flight: Arc<tokio::sync::Notify>,
        release_slow: Arc<tokio::sync::Notify>,
    }

    fn spawn_broken_pipe_and_slow_mock(
        listener: SecureUdsListener,
        conn_seq: Arc<std::sync::atomic::AtomicUsize>,
        sync: BrokenPipeSlowSync,
    ) -> tokio::task::JoinHandle<()> {
        use std::sync::atomic::Ordering;
        tokio::spawn(async move {
            let ok_verdict = OnnxVerdict {
                class_probs_bps: [1_000, 9_000, 0, 0, 0, 0, 0, 0],
                uncertainty_bps: 100,
                top_frame_indices: [0; 4],
                model_sha256: [0x66; 32],
                inference_us: 10,
            };
            // Conn 1: serves 1 response then closes so next pooled checkout hits EOF/broken pipe.
            let (mut s1, _) = listener.accept_verified().await.expect("accept 1");
            conn_seq.fetch_add(1, Ordering::Relaxed);
            let _ = read_hpmx_frame(&mut s1, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read 1");
            write_hpmx_rkyv(
                &mut s1,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &ok_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write 1");
            drop(s1);
            sync.s1_closed.notify_one();

            // Conn 2: serves 1st call cleanly, then stalls until the waiter degrades via W9151.
            let (mut s2, _) = listener.accept_verified().await.expect("accept 2");
            conn_seq.fetch_add(1, Ordering::Relaxed);
            let _ = read_hpmx_frame(&mut s2, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read 2a");
            write_hpmx_rkyv(
                &mut s2,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &ok_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write 2a");
            let _ = read_hpmx_frame(&mut s2, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read 2b");
            sync.slow_in_flight.notify_one();
            let _ =
                tokio::time::timeout(Duration::from_secs(5), sync.release_slow.notified()).await;
            let _ = write_hpmx_rkyv(
                &mut s2,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &ok_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await;
        })
    }

    #[tokio::test]
    async fn concurrency_backpressure_waiters_respect_deadline_and_broken_pipe_recovers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-backpressure-broken.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener = SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind mock");
        let conn_seq = Arc::new(AtomicUsize::new(0));
        let s1_closed = Arc::new(tokio::sync::Notify::new());
        let slow_in_flight = Arc::new(tokio::sync::Notify::new());
        let release_slow = Arc::new(tokio::sync::Notify::new());
        let server = spawn_broken_pipe_and_slow_mock(
            listener,
            Arc::clone(&conn_seq),
            BrokenPipeSlowSync {
                s1_closed: Arc::clone(&s1_closed),
                slow_in_flight: Arc::clone(&slow_in_flight),
                release_slow: Arc::clone(&release_slow),
            },
        );

        let client = Arc::new(OnnxSidecarClient::with_pool_limits(
            OnnxClientConfig {
                socket_path: sock_path,
                tier_a_timeout: Duration::from_millis(120),
                tier_b_timeout: Duration::from_millis(120),
                health_timeout: Duration::from_millis(100),
                allowed_peer_uids: Some(allowlist),
                expected_tier_a_sha256: Some([0x66; 32]),
                expected_tier_b_sha256: Some([0x66; 32]),
            },
            1,
            1,
        ));
        let req = Arc::new(TierAInferenceRequest::boxed_empty());

        let out1 = client.infer_tier_a_encoded(&req).await.expect("call 1 ok");
        assert!(
            matches!(out1, OnnxCallOutcome::Verdict(_)),
            "call 1 verdict"
        );
        s1_closed.notified().await;

        // Call 2 transparently recovers from closed Conn 1 by reconnecting on Conn 2.
        let out2 = client.infer_tier_a_encoded(&req).await.expect("call 2 ok");
        assert!(
            matches!(out2, OnnxCallOutcome::Verdict(_)),
            "call 2 must transparently recover from stale/closed pooled socket"
        );
        assert_eq!(conn_seq.load(Ordering::Relaxed), 2);

        // Occupy the single permit until released; a 5ms-deadline waiter must degrade cleanly
        // strictly BEFORE we release the in-flight holder.
        let c_slow = Arc::clone(&client);
        let r_slow = Arc::clone(&req);
        let slow_holder = tokio::spawn(async move { c_slow.infer_tier_a_encoded(&r_slow).await });
        slow_in_flight.notified().await;

        let waiter_client = OnnxSidecarClient {
            config: OnnxClientConfig {
                tier_a_timeout: Duration::from_millis(5),
                ..client.config().clone()
            },
            ..(*client).clone()
        };
        let t0 = std::time::Instant::now();
        let waiter_out = waiter_client
            .infer_tier_a_encoded(&req)
            .await
            .expect("waiter degrades cleanly");
        let elapsed = t0.elapsed();
        release_slow.notify_one();
        assert!(
            matches!(waiter_out, OnnxCallOutcome::Degraded(w) if w.diag_code() == DiagCode::W9151),
            "slow permit waiter must degrade via W9151"
        );
        assert!(
            elapsed < Duration::from_millis(75),
            "permit waiter must respect 5ms deadline without waiting on in-flight holder (elapsed={elapsed:?})"
        );

        let slow_out = slow_holder.await.expect("slow join").expect("slow ok");
        assert!(
            matches!(slow_out, OnnxCallOutcome::Verdict(_)),
            "in-flight holder completes cleanly"
        );
        server.await.expect("mock server exit");
    }

    fn spawn_batch_mock_server(listener: SecureUdsListener) -> tokio::task::JoinHandle<()> {
        use hpm_exex_core::{
            ONNX_LANE_TIER_A_BATCH, TierABatchVerdictResponse, access_tier_a_batch_request,
        };
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept_verified().await.expect("accept batch");
            let f1 = read_hpmx_frame(&mut stream, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read batch 1");
            assert_eq!(f1.header.lane_id, ONNX_LANE_TIER_A_BATCH);
            let archived = access_tier_a_batch_request(&f1.payload).expect("valid batch req");
            assert_eq!(archived.requests.len(), 3);
            let verdicts: Vec<OnnxVerdict> = (0u16..3)
                .map(|idx| OnnxVerdict {
                    class_probs_bps: [
                        9_000u16.saturating_sub(idx.saturating_mul(1_000)),
                        1_000u16.saturating_add(idx.saturating_mul(1_000)),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    uncertainty_bps: 100,
                    top_frame_indices: [0; 4],
                    model_sha256: [0x88; 32],
                    inference_us: 55,
                })
                .collect();
            write_hpmx_rkyv(
                &mut stream,
                ONNX_LANE_TIER_A_BATCH,
                HPMX_FLAG_RESPONSE,
                &TierABatchVerdictResponse { verdicts },
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write batch 1");

            let _ = read_hpmx_frame(&mut stream, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read batch 2");
            let bad_sha = TierABatchVerdictResponse {
                verdicts: vec![OnnxVerdict {
                    class_probs_bps: [10_000, 0, 0, 0, 0, 0, 0, 0],
                    uncertainty_bps: 0,
                    top_frame_indices: [0; 4],
                    model_sha256: [0x99; 32],
                    inference_us: 10,
                }],
            };
            write_hpmx_rkyv(
                &mut stream,
                ONNX_LANE_TIER_A_BATCH,
                HPMX_FLAG_RESPONSE,
                &bad_sha,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write batch 2");
        })
    }

    #[tokio::test]
    async fn uds_onnx_client_batched_tier_a_roundtrip_and_fail_closed_checks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-batch.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind batch mock");
        let server = spawn_batch_mock_server(listener);

        let client = OnnxSidecarClient::new(OnnxClientConfig {
            socket_path: sock_path,
            tier_a_timeout: Duration::from_millis(100),
            tier_b_timeout: Duration::from_millis(100),
            health_timeout: Duration::from_millis(100),
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some([0x88; 32]),
            expected_tier_b_sha256: Some([0x88; 32]),
        });

        let req3 = TierABatchInferenceRequest {
            requests: vec![
                *TierAInferenceRequest::boxed_empty(),
                *TierAInferenceRequest::boxed_empty(),
                *TierAInferenceRequest::boxed_empty(),
            ],
        };
        let out = client.infer_tier_a_batch(&req3).await.expect("batch 3 ok");
        assert!(
            matches!(out, OnnxBatchCallOutcome::Verdicts(_)),
            "expected batch verdicts outcome"
        );
        if let OnnxBatchCallOutcome::Verdicts(verdicts) = out {
            assert_eq!(verdicts.len(), 3);
            assert_eq!(
                verdicts.first().map(OnnxVerdict::malicious_prob_bps),
                Some(1_000)
            );
            assert_eq!(
                verdicts.get(2).map(OnnxVerdict::malicious_prob_bps),
                Some(3_000)
            );
        }

        // Wrong SHA-256 fails closed with E9121.
        let req1 = TierABatchInferenceRequest {
            requests: vec![*TierAInferenceRequest::boxed_empty()],
        };
        let err_sha = client
            .infer_tier_a_batch(&req1)
            .await
            .expect_err("wrong sha must fail closed");
        assert_eq!(err_sha.diag_code(), DiagCode::E9121);

        // Empty batch fails closed locally with E9120.
        let err_empty = client
            .infer_tier_a_batch(&TierABatchInferenceRequest {
                requests: Vec::new(),
            })
            .await
            .expect_err("empty batch must fail closed");
        assert_eq!(err_empty.diag_code(), DiagCode::E9120);

        server.await.expect("batch mock exit");
    }

    #[test]
    fn c_log2_q16_lut_matches_integer_log2_for_all_bytes() {
        for c in 0u32..256 {
            let expected = if c <= 1 {
                0u64
            } else {
                u64::from(c).saturating_mul(integer_log2_q16_u64(u64::from(c)))
            };
            assert_eq!(
                u64::from(
                    C_LOG2_Q16_LUT
                        .get(usize::try_from(c).unwrap())
                        .copied()
                        .unwrap()
                ),
                expected,
                "C_LOG2_Q16_LUT mismatch at c={c}"
            );
        }
    }

    #[test]
    fn calldata_entropy_differential_parity_across_all_tiers_and_boundaries() {
        let reference = |bytes: &[u8]| -> (i32, i32) {
            if bytes.is_empty() {
                return (0, 0);
            }
            let mut counts = [0u32; 256];
            for &b in bytes {
                if let Some(slot) = counts.get_mut(usize::from(b)) {
                    *slot = slot.saturating_add(1);
                }
            }
            let n_usize = bytes.len();
            let zero_count = usize::try_from(counts[0]).unwrap();
            let nonzero_count = n_usize.saturating_sub(zero_count);
            let n = u64::try_from(n_usize).unwrap();
            let nonzero_bps =
                i32::try_from(u64::try_from(nonzero_count).unwrap().saturating_mul(10_000) / n)
                    .unwrap();
            if n_usize == 1 {
                return (0, nonzero_bps);
            }
            let log2_n = integer_log2_q16_u64(n);
            let mut weighted: u128 = 0;
            for &c in &counts {
                if c > 1 {
                    let c64 = u64::from(c);
                    weighted += u128::from(c64) * u128::from(integer_log2_q16_u64(c64));
                }
            }
            let avg = weighted / u128::from(n);
            let ent = u128::from(log2_n).saturating_sub(avg);
            let bps = ((ent * 10_000) >> 16).min(80_000);
            (i32::try_from(bps).unwrap(), nonzero_bps)
        };

        let sizes = [
            0usize, 1, 2, 3, 7, 8, 9, 15, 16, 68, 254, 255, 256, 257, 260, 511, 512, 1_023, 1_024,
            1_025, 4_096, 65_535, 65_536, 66_000,
        ];
        for &len in &sizes {
            // All zeros.
            let zeros = vec![0u8; len];
            assert_eq!(
                calldata_entropy_and_nonzero_bps(&zeros),
                reference(&zeros),
                "all-zero mismatch at len={len}"
            );
            // All 0xFF (hits c == len max-count boundary in u8/u16/u32 tiers).
            let ones = vec![0xffu8; len];
            assert_eq!(
                calldata_entropy_and_nonzero_bps(&ones),
                reference(&ones),
                "all-0xff mismatch at len={len}"
            );
            // Uniform / cyclic bytes.
            let cyclic: Vec<u8> = (0..len).map(|i| u8::try_from(i & 0xff).unwrap()).collect();
            assert_eq!(
                calldata_entropy_and_nonzero_bps(&cyclic),
                reference(&cyclic),
                "cyclic mismatch at len={len}"
            );
            // Sparse ABI-like buffer (zeros + non-zero tail in 32-byte words).
            let mut abi = vec![0u8; len];
            for (idx, b) in abi.iter_mut().enumerate() {
                if idx % 32 >= 20 {
                    *b = u8::try_from(((idx.wrapping_mul(37)) % 251) + 1).unwrap();
                }
            }
            assert_eq!(
                calldata_entropy_and_nonzero_bps(&abi),
                reference(&abi),
                "abi-sparse mismatch at len={len}"
            );
        }

        // Single non-zero byte at every alignment offset inside 16-byte buffer.
        for pos in 0..16 {
            let mut buf = [0u8; 16];
            if let Some(slot) = buf.get_mut(pos) {
                *slot = 0x42;
            }
            assert_eq!(
                calldata_entropy_and_nonzero_bps(&buf),
                reference(&buf),
                "single-nonzero alignment mismatch at pos={pos}"
            );
        }
    }

    #[test]
    fn scan_evm_opcodes_18_differential_parity_and_push_edges() {
        let reference = |bytecode: &[u8]| -> [i32; 18] {
            let mut counts = [0i32; 18];
            let mut pc: usize = 0;
            while let Some(&op) = bytecode.get(pc) {
                let slot = match op {
                    0xf4 => Some(0),
                    0xf2 => Some(1),
                    0xfa => Some(2),
                    0xf1 => Some(3),
                    0xf0 => Some(4),
                    0xf5 => Some(5),
                    0xff => Some(6),
                    0x55 => Some(7),
                    0x5d => Some(8),
                    0x54 => Some(9),
                    0x3f => Some(10),
                    0x3a => Some(11),
                    0x41 => Some(12),
                    0x32 => Some(13),
                    0x44 => Some(14),
                    0x56 | 0x57 => Some(15),
                    0x63 => Some(16),
                    0xfd => Some(17),
                    _ => None,
                };
                if let Some(s) = slot
                    && let Some(c) = counts.get_mut(s)
                {
                    *c = c.saturating_add(1);
                }
                if (0x60..=0x7f).contains(&op) {
                    let imm_len = usize::from(op - 0x5f);
                    pc = pc.saturating_add(1usize.saturating_add(imm_len));
                } else {
                    pc = pc.saturating_add(1);
                }
            }
            counts
        };

        assert_eq!(scan_evm_opcodes_18(&[]), reference(&[]));
        // Every single 1-byte opcode 0x00..=0xff.
        for op in 0u8..=255 {
            assert_eq!(
                scan_evm_opcodes_18(&[op]),
                reference(&[op]),
                "single opcode mismatch for 0x{op:02x}"
            );
        }
        // Every PUSH1..PUSH32 carrying tracked opcodes (0xf4/0xff/0x63) inside immediates.
        for push_op in 0x60u8..=0x7f {
            let imm_len = usize::from(push_op - 0x5f);
            let mut code = Vec::with_capacity(imm_len + 3);
            code.push(push_op);
            code.extend(std::iter::repeat_n(0xf4u8, imm_len));
            code.push(0xfd); // REVERT right after immediate must be counted.
            assert_eq!(
                scan_evm_opcodes_18(&code),
                reference(&code),
                "push immediate skip mismatch for 0x{push_op:02x}"
            );
            // Truncated immediate at EOF.
            let truncated = code.get(..code.len().saturating_sub(2)).unwrap_or_default();
            assert_eq!(
                scan_evm_opcodes_18(truncated),
                reference(truncated),
                "truncated push mismatch for 0x{push_op:02x}"
            );
        }
        // Pseudo-random 24 KiB bytecode.
        let mut x: u64 = 0xdead_beef_cafe_babe;
        let mut code = Vec::with_capacity(24_576);
        for _ in 0..24_576 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            code.push(u8::try_from((x >> 56) & 0xff).unwrap());
        }
        assert_eq!(scan_evm_opcodes_18(&code), reference(&code));
    }

    #[test]
    fn tier_a_code_cache_inline_oversized_and_full_cap_semantics() {
        let base_input = TierAFeatureInput {
            calldata: &[0x38, 0xed, 0x17, 0x39, 0x00, 0x00, 0x00, 0x01],
            target_code: &[],
            tx_value_wei: U256::from(100u64),
            gas_limit: 210_000,
            priority_fee_ratio_bps: 500,
            sender_nonce: 7,
            target_age_blocks: 100,
            flags: TierAFlags::default(),
            touches_watched_pool_bitmap: 1,
        };
        let mut cache = TierACodeCache::new();
        assert!(cache.is_empty());

        // Empty bytecode, exact 32 KiB inline boundary, and 32 KiB + 1 B BLAKE3 fallback.
        let code_32k = vec![0x54u8; MAX_INLINE_CACHE_BYTECODE_BYTES];
        let mut code_32k_plus_1 = vec![0x54u8; MAX_INLINE_CACHE_BYTECODE_BYTES + 1];
        if let Some(last) = code_32k_plus_1.get_mut(MAX_INLINE_CACHE_BYTECODE_BYTES) {
            *last = 0xf4;
        }
        for code in [&[][..], &code_32k[..], &code_32k_plus_1[..]] {
            let input = TierAFeatureInput {
                target_code: code,
                ..base_input
            };
            let expected = encode_tier_a_request(&input);
            let miss = encode_tier_a_request_cached(&input, &mut cache);
            let hit = encode_tier_a_request_cached(&input, &mut cache);
            assert_eq!(miss, expected, "cache miss parity len={}", code.len());
            assert_eq!(hit, expected, "cache hit parity len={}", code.len());
        }
        assert_eq!(cache.len(), 3);

        // Fill to exact 256-entry cap, verify steady-state hit does NOT evict, and 257th entry clears.
        let mut filler = vec![0x60u8; 32];
        for i in 0..253u16 {
            if let Some(head) = filler.get_mut(0..2) {
                head.copy_from_slice(&i.to_le_bytes());
            }
            let input = TierAFeatureInput {
                target_code: &filler,
                ..base_input
            };
            let _ = encode_tier_a_request_cached(&input, &mut cache);
        }
        assert_eq!(cache.len(), MAX_TIER_A_CODE_CACHE_ENTRIES);

        // Hitting existing inline and oversized entries at full cap must preserve len == 256.
        let hit_inline = encode_tier_a_request_cached(
            &TierAFeatureInput {
                target_code: &code_32k,
                ..base_input
            },
            &mut cache,
        );
        assert_eq!(
            hit_inline,
            encode_tier_a_request(&TierAFeatureInput {
                target_code: &code_32k,
                ..base_input
            })
        );
        assert_eq!(cache.len(), MAX_TIER_A_CODE_CACHE_ENTRIES);

        let hit_oversized = encode_tier_a_request_cached(
            &TierAFeatureInput {
                target_code: &code_32k_plus_1,
                ..base_input
            },
            &mut cache,
        );
        assert_eq!(
            hit_oversized,
            encode_tier_a_request(&TierAFeatureInput {
                target_code: &code_32k_plus_1,
                ..base_input
            })
        );
        assert_eq!(cache.len(), MAX_TIER_A_CODE_CACHE_ENTRIES);

        // 257th distinct bytecode clears both maps and inserts cleanly.
        let fresh = vec![0xf5u8; 64];
        let input_fresh = TierAFeatureInput {
            target_code: &fresh,
            ..base_input
        };
        let evicted = encode_tier_a_request_cached(&input_fresh, &mut cache);
        assert_eq!(evicted, encode_tier_a_request(&input_fresh));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn scan_evm_opcodes_18_simd_matches_scalar_oracle_across_all_boundaries_and_opcodes() {
        fn scalar_oracle(bytecode: &[u8]) -> [i32; 18] {
            let mut out = [0i32; 18];
            let mut pc: usize = 0;
            while let Some(&op) = bytecode.get(pc) {
                match op {
                    0xf4 => out[0] += 1,
                    0xf2 => out[1] += 1,
                    0xfa => out[2] += 1,
                    0xf1 => out[3] += 1,
                    0xf0 => out[4] += 1,
                    0xf5 => out[5] += 1,
                    0xff => out[6] += 1,
                    0x55 => out[7] += 1,
                    0x5d => out[8] += 1,
                    0x54 => out[9] += 1,
                    0x3f => out[10] += 1,
                    0x3a => out[11] += 1,
                    0x41 => out[12] += 1,
                    0x32 => out[13] += 1,
                    0x44 => out[14] += 1,
                    0x56 | 0x57 => out[15] += 1,
                    0x63 => out[16] += 1,
                    0xfd => out[17] += 1,
                    _ => {}
                }
                let step = if (op & 0xe0) == 0x60 {
                    usize::from(op & 0x1f) + 2
                } else {
                    1
                };
                pc += step;
            }
            out
        }

        // 1. Empty & every single-byte opcode (all 18 tracked + superset non-tracked + PUSH1..32).
        assert_eq!(scan_evm_opcodes_18(&[]), [0i32; 18]);
        for op in 0u8..=u8::MAX {
            let single = [op];
            assert_eq!(
                scan_evm_opcodes_18(&single),
                scalar_oracle(&single),
                "single-byte opcode 0x{op:02x} mismatch"
            );
            // Repeat 32 times across two 16-byte SIMD lanes to exercise both chunk & tail paths.
            let repeated = [op; 37];
            assert_eq!(
                scan_evm_opcodes_18(&repeated),
                scalar_oracle(&repeated),
                "repeated opcode 0x{op:02x} mismatch"
            );
        }

        // 2. Exhaustive 16-byte lane boundary crossings: every PUSH1..=PUSH32 at offsets 0..=31
        //    with immediates poisoned with tracked opcodes (`0xf4`, `0x63`, `0x57`, `0x7f`) and
        //    truncated / exact / overhanging tails (including `carry_skip >= 16` full-chunk skip).
        let poison_imms = [0xf4u8, 0x63, 0x57, 0x7f, 0xff, 0x55, 0x3f, 0x5d];
        for push_op in 0x60u8..=0x7f {
            let imm_len = usize::from(push_op & 0x1f) + 1;
            for offset in 0..=31 {
                for total_len in [
                    offset + 1,
                    offset + 1 + imm_len / 2,
                    offset + 1 + imm_len,
                    offset + 1 + imm_len + 1,
                    offset + 1 + imm_len + 17,
                ] {
                    let mut buf = vec![0x54u8; total_len]; // SLOAD before & after PUSH
                    if let Some(slot) = buf.get_mut(offset) {
                        *slot = push_op;
                    }
                    for j in 0..imm_len {
                        let idx = offset + 1 + j;
                        if let Some(slot) = buf.get_mut(idx) {
                            *slot = poison_imms
                                .get(j % poison_imms.len())
                                .copied()
                                .unwrap_or(0xf4);
                        }
                    }
                    assert_eq!(
                        scan_evm_opcodes_18(&buf),
                        scalar_oracle(&buf),
                        "boundary mismatch for push=0x{push_op:02x} offset={offset} len={total_len}"
                    );
                }
            }
        }

        // 3. Deterministic PRNG fuzz across 512 lengths (0..=1024) plus a 24 KiB contract blob.
        let mut s: u64 = 0x5a17_c0de_f00d_cafe;
        let mut next_u8 = || -> u8 {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u8::try_from((s >> 56) & 0xff).unwrap()
        };
        for len in 0..=512 {
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            assert_eq!(
                scan_evm_opcodes_18(&buf),
                scalar_oracle(&buf),
                "PRNG fuzz mismatch at len={len}"
            );
        }
        let large: Vec<u8> = (0..24_576).map(|_| next_u8()).collect();
        assert_eq!(scan_evm_opcodes_18(&large), scalar_oracle(&large));
    }
}
