//! Deterministic probability normalization, Hamilton exact-`10_000` bps quantization,
//! predictive entropy uncertainty, and top-`4` frame index ranking.
//!
//! Floating-point softmax/entropy math is strictly confined inside this isolated sidecar
//! module; only exact validated integer basis points cross the `HPMX` UDS boundary (`SPEC-14 §4.2`).

use crate::error::SidecarError;
use crate::wire::{BPS_TOTAL, NUM_CLASSES, TIER_B_MAX_FRAMES};

/// Fixed-point Q16.16 unit (`1.0 == 65_536`).
pub const TEMPERATURE_Q16_ONE: u32 = 65_536;

/// Converts raw model `class_logits` (`[f32; 8]`) with Q16.16 temperature scaling into:
/// - `class_probs_bps: [u16; 8]` whose elements deterministically sum to **exact `10_000`** via
///   largest-remainder (Hamilton) apportionment with deterministic tie-breaking by ascending class index;
/// - `uncertainty_bps: u16` (`0..=10_000`) equal to normalized Shannon entropy `H(p) / ln(8)`.
///
/// # Errors
///
/// Returns [`SidecarError::InvalidVerdict`] (`E9122`) if `temperature_q16 == 0`, any logit is
/// non-finite (`NaN`/`Inf`), or the softmax denominator is non-finite or non-positive.
pub fn logits_to_bps_and_uncertainty(
    logits: &[f32; NUM_CLASSES],
    temperature_q16: u32,
) -> Result<([u16; NUM_CLASSES], u16), SidecarError> {
    if temperature_q16 == 0 {
        return Err(SidecarError::InvalidVerdict(
            "temperature_q16 must be > 0".to_owned(),
        ));
    }

    let mut logits_f64 = [0.0f64; NUM_CLASSES];
    let mut max_logit = f64::NEG_INFINITY;
    for (dst, &val) in logits_f64.iter_mut().zip(logits.iter()) {
        let v = f64::from(val);
        if !v.is_finite() {
            return Err(SidecarError::InvalidVerdict(format!(
                "non-finite model logit encountered: {val}"
            )));
        }
        *dst = v;
        if v > max_logit {
            max_logit = v;
        }
    }

    let temperature = f64::from(temperature_q16) / f64::from(TEMPERATURE_Q16_ONE);
    let mut exps = [0.0f64; NUM_CLASSES];
    let mut sum_exp = 0.0f64;
    for (dst, &l) in exps.iter_mut().zip(logits_f64.iter()) {
        let e = ((l - max_logit) / temperature).exp();
        if !e.is_finite() {
            return Err(SidecarError::InvalidVerdict(
                "non-finite softmax exponential".to_owned(),
            ));
        }
        *dst = e;
        sum_exp += e;
    }

    if !sum_exp.is_finite() || sum_exp <= 0.0 {
        return Err(SidecarError::InvalidVerdict(
            "invalid softmax denominator".to_owned(),
        ));
    }

    let mut probs = [0.0f64; NUM_CLASSES];
    for (dst, &e) in probs.iter_mut().zip(exps.iter()) {
        *dst = e / sum_exp;
    }

    let class_probs_bps = quantize_probs_hamilton_bps(&probs)?;
    let uncertainty_bps = normalized_entropy_bps(&probs);
    Ok((class_probs_bps, uncertainty_bps))
}

/// Largest-remainder (Hamilton) quantization guaranteeing `sum == 10_000` deterministically.
fn quantize_probs_hamilton_bps(
    probs: &[f64; NUM_CLASSES],
) -> Result<[u16; NUM_CLASSES], SidecarError> {
    let mut floors = [0u16; NUM_CLASSES];
    let mut fracs = [(0.0f64, 0usize); NUM_CLASSES];
    let mut floor_sum: u32 = 0;

    for (idx, &p) in probs.iter().enumerate() {
        let scaled = (p * f64::from(BPS_TOTAL)).clamp(0.0, f64::from(BPS_TOTAL));
        let floored = scaled.floor();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "floored is clamped to integer range 0.0..=10_000.0 which fits losslessly in u16"
        )]
        let floor_u16 = floored as u16;
        if let Some(slot) = floors.get_mut(idx) {
            *slot = floor_u16;
        }
        if let Some(slot) = fracs.get_mut(idx) {
            *slot = (scaled - floored, idx);
        }
        floor_sum = floor_sum.saturating_add(u32::from(floor_u16));
    }

    let total_u32 = u32::from(BPS_TOTAL);
    if floor_sum > total_u32 {
        return Err(SidecarError::InvalidVerdict(format!(
            "quantized floor sum {floor_sum} exceeds {BPS_TOTAL}"
        )));
    }
    let remainder = usize::try_from(total_u32.saturating_sub(floor_sum))
        .map_err(|_| SidecarError::InvalidVerdict("remainder overflow".to_owned()))?;

    // Sort by descending fractional remainder, deterministic tie-break by ascending class index.
    fracs.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    for &(_, class_idx) in fracs.iter().take(remainder) {
        if let Some(slot) = floors.get_mut(class_idx) {
            *slot = slot.saturating_add(1);
        }
    }

    let final_sum: u32 = floors.iter().map(|&v| u32::from(v)).sum();
    if final_sum != total_u32 {
        return Err(SidecarError::InvalidVerdict(format!(
            "post-quantization sum {final_sum} != {BPS_TOTAL}"
        )));
    }

    Ok(floors)
}

/// Computes normalized predictive Shannon entropy in `[0, 10_000]` bps (`H(p) / ln(8)`).
fn normalized_entropy_bps(probs: &[f64; NUM_CLASSES]) -> u16 {
    let mut entropy = 0.0f64;
    for &p in probs {
        if p > 0.0 {
            entropy -= p * p.ln();
        }
    }
    #[expect(clippy::cast_precision_loss, reason = "NUM_CLASSES is 8, exact in f64")]
    let max_entropy = (NUM_CLASSES as f64).ln();
    let normalized = (entropy / max_entropy).clamp(0.0, 1.0);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "normalized is clamped to 0.0..=1.0 so scaled value is in 0.0..=10_000.0"
    )]
    let bps = (normalized * f64::from(BPS_TOTAL)).round() as u16;
    bps.min(BPS_TOTAL)
}

/// Extracts the top-4 frame indices ranked by descending anomaly score (deterministic tie-break
/// by ascending frame index).
///
/// # Errors
///
/// Returns [`SidecarError::InvalidVerdict`] (`E9122`) if any score is non-finite.
pub fn top_4_frame_indices(scores: &[f32; TIER_B_MAX_FRAMES]) -> Result<[u8; 4], SidecarError> {
    let mut ranked = [(0.0f32, 0u8); TIER_B_MAX_FRAMES];
    for (idx, &score) in scores.iter().enumerate() {
        if !score.is_finite() {
            return Err(SidecarError::InvalidVerdict(format!(
                "non-finite frame score at index {idx}: {score}"
            )));
        }
        let idx_u8 = u8::try_from(idx)
            .map_err(|_| SidecarError::InvalidVerdict("frame index exceeds u8".to_owned()))?;
        if let Some(slot) = ranked.get_mut(idx) {
            *slot = (score, idx_u8);
        }
    }

    ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    Ok([ranked[0].1, ranked[1].1, ranked[2].1, ranked[3].1])
}

/// Returns the maximum absolute per-class basis-point drift between two probability vectors.
pub fn max_abs_bps_drift(a: &[u16; NUM_CLASSES], b: &[u16; NUM_CLASSES]) -> u16 {
    let mut max_diff = 0u16;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let diff = x.abs_diff(y);
        if diff > max_diff {
            max_diff = diff;
        }
    }
    max_diff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_logits_produce_exact_10000_sum_and_max_entropy() -> Result<(), SidecarError> {
        let logits = [0.0f32; NUM_CLASSES];
        let (probs, unc) = logits_to_bps_and_uncertainty(&logits, TEMPERATURE_Q16_ONE)?;
        assert_eq!(probs, [1_250; NUM_CLASSES]);
        assert_eq!(probs.iter().map(|&p| u32::from(p)).sum::<u32>(), 10_000);
        assert_eq!(unc, 10_000);
        Ok(())
    }

    #[test]
    fn skewed_and_tied_logits_always_sum_to_10000_deterministically() -> Result<(), SidecarError> {
        // 3 equal dominant classes -> 3333.333... each -> remainder distributed deterministically to lowest indices
        let logits = [50.0, 50.0, 50.0, -50.0, -50.0, -50.0, -50.0, -50.0];
        let (probs, unc) = logits_to_bps_and_uncertainty(&logits, TEMPERATURE_Q16_ONE)?;
        assert_eq!(probs, [3_334, 3_333, 3_333, 0, 0, 0, 0, 0]);
        assert_eq!(probs.iter().map(|&p| u32::from(p)).sum::<u32>(), 10_000);
        assert!(unc > 5_000 && unc < 6_000);
        Ok(())
    }

    #[test]
    fn extreme_logits_do_not_overflow_and_nan_fails_closed() -> Result<(), SidecarError> {
        let extreme = [1_000.0, -1_000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let (probs, unc) = logits_to_bps_and_uncertainty(&extreme, TEMPERATURE_Q16_ONE)?;
        assert_eq!(probs, [10_000, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(unc, 0);

        let nan_logits = [f32::NAN, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        assert!(matches!(
            logits_to_bps_and_uncertainty(&nan_logits, TEMPERATURE_Q16_ONE),
            Err(SidecarError::InvalidVerdict(_))
        ));

        let inf_logits = [f32::INFINITY, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        assert!(matches!(
            logits_to_bps_and_uncertainty(&inf_logits, TEMPERATURE_Q16_ONE),
            Err(SidecarError::InvalidVerdict(_))
        ));
        Ok(())
    }

    #[test]
    fn top_4_frame_indices_ranks_descending_with_stable_tiebreak() -> Result<(), SidecarError> {
        let mut scores = [0.0f32; TIER_B_MAX_FRAMES];
        scores[3] = 9.5;
        scores[11] = 4.2;
        scores[7] = 4.2;
        scores[1] = 1.0;
        let top = top_4_frame_indices(&scores)?;
        assert_eq!(top, [3, 7, 11, 1]);
        Ok(())
    }
}
