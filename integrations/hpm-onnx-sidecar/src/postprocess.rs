//! Deterministic probability normalization, Hamilton exact-`10_000` bps quantization,
//! predictive entropy uncertainty, and top-`4` frame index ranking.
//!
//! Floating-point softmax/entropy math is strictly confined inside this isolated sidecar
//! module; only exact validated integer basis points cross the `HPMX` UDS boundary (`SPEC-14 §4.2`).

use crate::error::SidecarError;
use crate::wire::{BPS_TOTAL, NUM_CLASSES, TIER_B_MAX_FRAMES};

/// Fixed-point Q16.16 unit (`1.0 == 65_536`).
pub const TEMPERATURE_Q16_ONE: u32 = 65_536;

/// Compile-time reciprocal of `ln(NUM_CLASSES)` (`1 / ln(8) = 1 / (3 * ln(2))`).
const INV_LN_NUM_CLASSES: f64 = 1.0 / (3.0 * core::f64::consts::LN_2);

const _: () = assert!(NUM_CLASSES == 8);

/// Maps any IEEE-754 `f32` bit pattern monotonically to `u32` matching `f32::total_cmp`
/// across all values (`-NaN < -inf < ... < -0.0 < +0.0 < ... < +inf < +NaN`).
#[inline]
const fn f32_total_order_key(v: f32) -> u32 {
    let bits = v.to_bits();
    let mask = (bits >> 31).wrapping_neg() | 0x8000_0000;
    bits ^ mask
}

/// Maps any IEEE-754 `f64` bit pattern monotonically to `u64` matching `f64::total_cmp`.
#[inline]
const fn f64_total_order_key(v: f64) -> u64 {
    let bits = v.to_bits();
    let mask = (bits >> 63).wrapping_neg() | (1u64 << 63);
    bits ^ mask
}

/// Packs `(f32_total_order_key, idx)` into a single `u64` such that:
/// - `0u64` is strictly less than every possible `(f32, u8)` pair (including `-NaN` at index 255);
/// - higher `f32::total_cmp` score sorts greater, with deterministic tie-break by ascending `idx`.
#[inline]
fn pack_score_index(score: f32, idx: u8) -> u64 {
    let key = f32_total_order_key(score);
    ((u64::from(key) << 8) | u64::from(u8::MAX - idx)) + 1
}

/// Decodes the original frame index from a packed score key without `as` casts.
#[inline]
const fn unpack_index(packed: u64) -> u8 {
    let [inv, ..] = packed.wrapping_sub(1).to_le_bytes();
    u8::MAX - inv
}

/// Inserts `packed` into the 4 descending scalar registers `(k0, k1, k2, k3)` using
/// `cmov`-friendly compare-and-swap (zero inner branch mispredictions).
#[inline]
fn insert_top_4(packed: u64, k0: &mut u64, k1: &mut u64, k2: &mut u64, k3: &mut u64) {
    if packed > *k3 {
        *k3 = packed;
        if *k3 > *k2 {
            core::mem::swap(k3, k2);
        }
        if *k2 > *k1 {
            core::mem::swap(k2, k1);
        }
        if *k1 > *k0 {
            core::mem::swap(k1, k0);
        }
    }
}

/// Extracts the top-4 indices from any 32 `f32` values using full IEEE-754 total order and
/// 4 scalar registers (zero heap allocations, zero array indexing, zero `sort_by`).
#[cfg(test)]
fn rank_top_4_total_order(scores: &[f32; TIER_B_MAX_FRAMES]) -> [u8; 4] {
    let mut k0: u64 = 0;
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;
    let mut k3: u64 = 0;
    let mut idx_u8: u8 = 0;

    for &score in scores {
        insert_top_4(
            pack_score_index(score, idx_u8),
            &mut k0,
            &mut k1,
            &mut k2,
            &mut k3,
        );
        idx_u8 = idx_u8.wrapping_add(1);
    }

    [
        unpack_index(k0),
        unpack_index(k1),
        unpack_index(k2),
        unpack_index(k3),
    ]
}

#[cold]
fn non_finite_frame_error(idx: usize, score: f32) -> SidecarError {
    SidecarError::InvalidVerdict(format!("non-finite frame score at index {idx}: {score}"))
}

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
    let mut weighted_z_sum = 0.0f64;
    for (dst, &l) in exps.iter_mut().zip(logits_f64.iter()) {
        let z = (l - max_logit) / temperature;
        let e = z.exp();
        if !e.is_finite() {
            return Err(SidecarError::InvalidVerdict(
                "non-finite softmax exponential".to_owned(),
            ));
        }
        *dst = e;
        sum_exp += e;
        if e > 0.0 {
            weighted_z_sum += e * z;
        }
    }

    if !sum_exp.is_finite() || sum_exp <= 0.0 {
        return Err(SidecarError::InvalidVerdict(
            "invalid softmax denominator".to_owned(),
        ));
    }

    let class_probs_bps = quantize_exps_hamilton_bps(&exps, sum_exp)?;
    let uncertainty_bps = normalized_entropy_bps_from_sum(sum_exp, weighted_z_sum);
    Ok((class_probs_bps, uncertainty_bps))
}

/// Largest-remainder (Hamilton) quantization guaranteeing `sum == 10_000` deterministically
/// via sort-free linear argmax passes (`remainder <= 7`).
fn quantize_exps_hamilton_bps(
    exps: &[f64; NUM_CLASSES],
    sum_exp: f64,
) -> Result<[u16; NUM_CLASSES], SidecarError> {
    let mut floors = [0u16; NUM_CLASSES];
    let mut frac_keys = [0u64; NUM_CLASSES];
    let mut floor_sum: u32 = 0;

    for ((&e, floor_slot), key_slot) in exps.iter().zip(floors.iter_mut()).zip(frac_keys.iter_mut())
    {
        let p = e / sum_exp;
        let scaled = (p * f64::from(BPS_TOTAL)).clamp(0.0, f64::from(BPS_TOTAL));
        let floored = scaled.floor();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "floored is clamped to integer range 0.0..=10_000.0 which fits losslessly in u16"
        )]
        let floor_u16 = floored as u16;
        *floor_slot = floor_u16;
        // Every non-negative finite remainder maps to key >= 0x8000_0000_0000_0000 > 0,
        // so `0u64` serves as a strict consumed sentinel.
        *key_slot = f64_total_order_key(scaled - floored);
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

    for _ in 0..remainder {
        let mut best_idx = 0usize;
        let mut best_key = 0u64;
        for (idx, &key) in frac_keys.iter().enumerate() {
            // Strict `>` preserves deterministic tie-breaking by ascending class index.
            if key > best_key {
                best_key = key;
                best_idx = idx;
            }
        }
        if let Some(slot) = floors.get_mut(best_idx) {
            *slot = slot.saturating_add(1);
        }
        if let Some(key_slot) = frac_keys.get_mut(best_idx) {
            *key_slot = 0;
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

/// Computes normalized predictive Shannon entropy in `[0, 10_000]` bps using the exact single-`ln`
/// softmax identity `H(p) = ln(Z) - (sum_{e_i > 0} e_i * z_i) / Z`.
#[inline]
fn normalized_entropy_bps_from_sum(sum_exp: f64, weighted_z_sum: f64) -> u16 {
    let entropy = sum_exp.ln() - (weighted_z_sum / sum_exp);
    let normalized = (entropy * INV_LN_NUM_CLASSES).clamp(0.0, 1.0);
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
    let mut k0: u64 = 0;
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;
    let mut k3: u64 = 0;
    let mut idx_u8: u8 = 0;

    for (idx, &score) in scores.iter().enumerate() {
        if !score.is_finite() {
            return Err(non_finite_frame_error(idx, score));
        }
        insert_top_4(
            pack_score_index(score, idx_u8),
            &mut k0,
            &mut k1,
            &mut k2,
            &mut k3,
        );
        idx_u8 = idx_u8.wrapping_add(1);
    }

    Ok([
        unpack_index(k0),
        unpack_index(k1),
        unpack_index(k2),
        unpack_index(k3),
    ])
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
    use super::{
        BPS_TOTAL, NUM_CLASSES, SidecarError, TEMPERATURE_Q16_ONE, TIER_B_MAX_FRAMES,
        logits_to_bps_and_uncertainty, rank_top_4_total_order, top_4_frame_indices,
    };

    fn reference_top_4_total_order(scores: &[f32; TIER_B_MAX_FRAMES]) -> Result<[u8; 4], String> {
        let mut ranked = [(0.0f32, 0u8); TIER_B_MAX_FRAMES];
        for (idx, (&score, slot)) in scores.iter().zip(ranked.iter_mut()).enumerate() {
            let idx_u8 = u8::try_from(idx).map_err(|e| e.to_string())?;
            *slot = (score, idx_u8);
        }
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let [a, b, c, d, ..] = ranked;
        Ok([a.1, b.1, c.1, d.1])
    }

    fn reference_logits_to_bps_and_uncertainty(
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
            *dst = e;
            sum_exp += e;
        }
        let mut probs = [0.0f64; NUM_CLASSES];
        for (dst, &e) in probs.iter_mut().zip(exps.iter()) {
            *dst = e / sum_exp;
        }

        let mut floors = [0u16; NUM_CLASSES];
        let mut fracs = [(0.0f64, 0usize); NUM_CLASSES];
        let mut floor_sum = 0u32;
        for (idx, &p) in probs.iter().enumerate() {
            let scaled = (p * f64::from(BPS_TOTAL)).clamp(0.0, f64::from(BPS_TOTAL));
            let floored = scaled.floor();
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "bounded 0.0..=10_000.0"
            )]
            let f_u16 = floored as u16;
            if let Some(slot) = floors.get_mut(idx) {
                *slot = f_u16;
            }
            if let Some(slot) = fracs.get_mut(idx) {
                *slot = (scaled - floored, idx);
            }
            floor_sum = floor_sum.saturating_add(u32::from(f_u16));
        }
        let remainder = usize::try_from(u32::from(BPS_TOTAL).saturating_sub(floor_sum))
            .map_err(|_| SidecarError::InvalidVerdict("remainder".to_owned()))?;
        fracs.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for &(_, class_idx) in fracs.iter().take(remainder) {
            if let Some(slot) = floors.get_mut(class_idx) {
                *slot = slot.saturating_add(1);
            }
        }

        let mut entropy = 0.0f64;
        for &p in &probs {
            if p > 0.0 {
                entropy -= p * p.ln();
            }
        }
        #[expect(clippy::cast_precision_loss, reason = "NUM_CLASSES is 8")]
        let max_entropy = (NUM_CLASSES as f64).ln();
        let normalized = (entropy / max_entropy).clamp(0.0, 1.0);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "bounded 0.0..=10_000.0"
        )]
        let unc = ((normalized * f64::from(BPS_TOTAL)).round() as u16).min(BPS_TOTAL);
        Ok((floors, unc))
    }

    fn lcg_next(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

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

        // Underflowing e = 0.0 with z = -inf (f32::MAX spread at temperature_q16 = 1) must not NaN.
        let huge = [f32::MAX, -f32::MAX, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let (huge_probs, huge_unc) = logits_to_bps_and_uncertainty(&huge, 1)?;
        assert_eq!(huge_probs, [10_000, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(huge_unc, 0);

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
        if let Some(slot) = scores.get_mut(3) {
            *slot = 9.5;
        }
        if let Some(slot) = scores.get_mut(11) {
            *slot = 4.2;
        }
        if let Some(slot) = scores.get_mut(7) {
            *slot = 4.2;
        }
        if let Some(slot) = scores.get_mut(1) {
            *slot = 1.0;
        }
        let top = top_4_frame_indices(&scores)?;
        assert_eq!(top, [3, 7, 11, 1]);
        Ok(())
    }

    #[test]
    fn top_4_handles_all_ieee754_edge_cases_and_monotonic_orders() -> Result<(), String> {
        // 1. Public API rejects NaN, +inf, -inf fail-closed.
        for bad in [f32::NAN, -f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut scores = [0.0f32; TIER_B_MAX_FRAMES];
            if let Some(slot) = scores.get_mut(17) {
                *slot = bad;
            }
            assert!(matches!(
                top_4_frame_indices(&scores),
                Err(SidecarError::InvalidVerdict(_))
            ));
        }

        // 2. -0.0 vs +0.0 total_cmp ordering (+0.0 strictly beats -0.0, ties break by ascending idx).
        let mut signed_zeros = [-0.0f32; TIER_B_MAX_FRAMES];
        if let Some(slot) = signed_zeros.get_mut(25) {
            *slot = 0.0;
        }
        if let Some(slot) = signed_zeros.get_mut(9) {
            *slot = 0.0;
        }
        let got_zeros = top_4_frame_indices(&signed_zeros).map_err(|e| e.to_string())?;
        assert_eq!(got_zeros, reference_top_4_total_order(&signed_zeros)?);
        assert_eq!(got_zeros, [9, 25, 0, 1]);

        // 3. Strictly ascending and strictly descending finite arrays.
        let mut asc = [0.0f32; TIER_B_MAX_FRAMES];
        let mut desc = [0.0f32; TIER_B_MAX_FRAMES];
        for (i, (a, d)) in asc.iter_mut().zip(desc.iter_mut()).enumerate() {
            let v = f32::from(u16::try_from(i).map_err(|e| e.to_string())?);
            *a = v - 16.0;
            *d = 16.0 - v;
        }
        assert_eq!(
            top_4_frame_indices(&asc).map_err(|e| e.to_string())?,
            [31, 30, 29, 28]
        );
        assert_eq!(
            top_4_frame_indices(&desc).map_err(|e| e.to_string())?,
            [0, 1, 2, 3]
        );

        // 4. All-equal negative extreme (-f32::MAX) and subnormals.
        let all_neg_max = [-f32::MAX; TIER_B_MAX_FRAMES];
        assert_eq!(
            top_4_frame_indices(&all_neg_max).map_err(|e| e.to_string())?,
            [0, 1, 2, 3]
        );

        // 5. Full IEEE-754 bit-pattern total_cmp parity on rank_top_4_total_order including
        //    -NaN (0xFFFF_FFFF), -inf, -0.0, +0.0, +inf, +NaN (0x7FFF_FFFF) — proving 0u64 sentinel
        //    never collides with any IEEE-754 bit pattern.
        let mut all_neg_nan = [f32::from_bits(u32::MAX); TIER_B_MAX_FRAMES];
        assert_eq!(
            rank_top_4_total_order(&all_neg_nan),
            reference_top_4_total_order(&all_neg_nan)?
        );
        assert_eq!(rank_top_4_total_order(&all_neg_nan), [0, 1, 2, 3]);

        if let Some(slot) = all_neg_nan.get_mut(31) {
            *slot = f32::NEG_INFINITY;
        }
        if let Some(slot) = all_neg_nan.get_mut(20) {
            *slot = f32::INFINITY;
        }
        if let Some(slot) = all_neg_nan.get_mut(12) {
            *slot = f32::from_bits(0x7FFF_FFFF);
        }
        if let Some(slot) = all_neg_nan.get_mut(5) {
            *slot = -0.0;
        }
        if let Some(slot) = all_neg_nan.get_mut(2) {
            *slot = 0.0;
        }
        assert_eq!(
            rank_top_4_total_order(&all_neg_nan),
            reference_top_4_total_order(&all_neg_nan)?
        );
        Ok(())
    }

    #[test]
    fn differential_parity_against_reference_sort_and_8x_ln() -> Result<(), String> {
        let mut seed = 0x5EED_CAFE_BABE_1234u64;
        for case_idx in 0..5_000usize {
            let mut logits = [0.0f32; NUM_CLASSES];
            match case_idx % 5 {
                0 => {
                    for slot in &mut logits {
                        let raw = u16::try_from(lcg_next(&mut seed) & 0xFFFF)
                            .map_err(|e| e.to_string())?;
                        *slot = (f32::from(raw) - 32_768.0) * 0.002;
                    }
                }
                1 => {
                    for slot in &mut logits {
                        let raw = u16::try_from(lcg_next(&mut seed) % 2_001)
                            .map_err(|e| e.to_string())?;
                        *slot = f32::from(raw) - 1_000.0;
                    }
                }
                2 => {
                    let raw =
                        u16::try_from(lcg_next(&mut seed) % 200).map_err(|e| e.to_string())?;
                    let v = f32::from(raw) - 100.0;
                    logits = [v, v, v, v - 1.0, v - 1.0, -50.0, -50.0, -50.0];
                }
                3 => {
                    for (k, slot) in logits.iter_mut().enumerate() {
                        *slot = if (case_idx.wrapping_add(k)) % 2 == 0 {
                            -0.0
                        } else {
                            0.0
                        };
                    }
                }
                _ => {
                    for slot in &mut logits {
                        let raw =
                            u16::try_from(lcg_next(&mut seed) & 0xFF).map_err(|e| e.to_string())?;
                        *slot = f32::from(raw) * 1e-6;
                    }
                }
            }
            let temp = match case_idx % 5 {
                0 => TEMPERATURE_Q16_ONE,
                1 => 16_384,
                2 => 262_144,
                3 => 1_000,
                _ => 65_537,
            };
            let got = logits_to_bps_and_uncertainty(&logits, temp).map_err(|e| e.to_string())?;
            let want = reference_logits_to_bps_and_uncertainty(&logits, temp)
                .map_err(|e| e.to_string())?;
            assert_eq!(got.0, want.0);
            assert_eq!(got.1, want.1);

            let mut scores = [0.0f32; TIER_B_MAX_FRAMES];
            for (k, slot) in scores.iter_mut().enumerate() {
                *slot = match (case_idx.wrapping_add(k)) % 6 {
                    0 => -0.0,
                    1 => 0.0,
                    2 => {
                        let raw =
                            u16::try_from(lcg_next(&mut seed) % 5).map_err(|e| e.to_string())?;
                        f32::from(raw) - 2.0
                    }
                    _ => {
                        let raw = u16::try_from(lcg_next(&mut seed) & 0xFFFF)
                            .map_err(|e| e.to_string())?;
                        (f32::from(raw) - 32_768.0) * 0.01
                    }
                };
            }
            let got_top = top_4_frame_indices(&scores).map_err(|e| e.to_string())?;
            let want_top = reference_top_4_total_order(&scores)?;
            assert_eq!(got_top, want_top);
        }
        Ok(())
    }
}
