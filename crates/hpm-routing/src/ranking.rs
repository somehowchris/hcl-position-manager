//! Stage 5 — Top-$M$ Candidate Ranking, Local REVM Re-Ranking Hook, and Pure External-Quote
//! Parity & Scoring Primitives (`SPEC-06 §5.5 & §7`).
//!
//! ZERO HTTP or RPC calls exist in this module. External 1inch v6 REVM receipt minting and
//! winner selection are sealed exclusively inside `hpm-sim` directly beside the local REVM 42
//! executor so no external caller can forge a `SimulationReport` or verified quote receipt.

use alloy_primitives::{B256, I256, U256};

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::types::{
    CandidateValidation, CandidateValidationOutcome, CandidateValidationStatus,
    EMPTY_CALLDATA_KECCAK256, ExternalQuoteSubmission, RevmVerificationState, RouteCandidate,
    SwapDemandKind, SwapRouter,
};

const DEDUP_HASH_THRESHOLD: usize = 8;
const DEDUP_TABLE_LEN: usize = 512;
const DEDUP_TABLE_MASK: usize = 511;

/// Places the validation for 0-based `index` (`analytical_rank == index + 1`) into slot `index`
/// via in-place cycle swaps, rejecting zero, out-of-range, or duplicate analytical ranks.
#[inline]
fn place_validation_at_index(
    validations: &mut [CandidateValidation],
    index: usize,
) -> Result<(), RoutingError> {
    let len = validations.len();
    loop {
        let Some(current) = validations.get(index) else {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        };
        let rank = usize::from(current.analytical_rank);
        let Some(target) = rank.checked_sub(1) else {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        };
        if target == index {
            return Ok(());
        }
        if target >= len {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        }
        if validations
            .get(target)
            .is_some_and(|existing| usize::from(existing.analytical_rank) == rank)
        {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        }
        validations.swap(index, target);
    }
}

#[inline]
fn finalist_slot_hash(id: &B256) -> usize {
    const FIB_MULT: u64 = 0x9E37_79B9_7F4A_7C15;
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
        b20,
        b21,
        b22,
        b23,
        b24,
        b25,
        b26,
        b27,
        b28,
        b29,
        b30,
        b31,
    ] = id.0;
    let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let w2 = u64::from_le_bytes([b16, b17, b18, b19, b20, b21, b22, b23]);
    let w3 = u64::from_le_bytes([b24, b25, b26, b27, b28, b29, b30, b31]);
    // Additive mixing with odd rotations avoids XOR cancellation on symmetric IDs (e.g. repeat_byte).
    let mixed = w0
        .wrapping_add(w1.rotate_left(13))
        .wrapping_add(w2.rotate_left(29))
        .wrapping_add(w3.rotate_left(47));
    usize::try_from(mixed.wrapping_mul(FIB_MULT) >> 55).unwrap_or(0)
}

#[inline]
fn insert_unique_finalist(
    seen_slots: &mut [u16; DEDUP_TABLE_LEN],
    finalists: &[B256],
    index: usize,
    expected_id: &B256,
) -> bool {
    let mut slot = finalist_slot_hash(expected_id);
    for _ in 0..DEDUP_TABLE_LEN {
        let Some(entry) = seen_slots.get_mut(slot) else {
            return false;
        };
        if *entry == 0 {
            *entry = u16::try_from(index.saturating_add(1)).unwrap_or(u16::MAX);
            return true;
        }
        let prev_index = usize::from(*entry).saturating_sub(1);
        if finalists.get(prev_index) == Some(expected_id) {
            return false;
        }
        slot = slot.wrapping_add(1) & DEDUP_TABLE_MASK;
    }
    false
}

#[inline]
fn score_validation_entry(
    kind: SwapDemandKind,
    result: &mut CandidateValidation,
) -> Result<Option<I256>, RoutingError> {
    if result.status != CandidateValidationStatus::Verified {
        return Ok(None);
    }
    let (Some(input), Some(output), Some(_), Some(_)) = (
        result.observed_in,
        result.observed_out,
        result.execution_id,
        result.gas_used,
    ) else {
        return Err(RoutingError::InvalidRequest(
            "verified candidate is missing execution observations",
        ));
    };
    if let SwapDemandKind::CoverDeficit { amount_out } = kind
        && output < amount_out
    {
        result.status = CandidateValidationStatus::FloorMissed;
        result.failure_detail.get_or_insert_with(|| {
            format!("measured output {output} is below exact-output target {amount_out}")
        });
        return Ok(None);
    }
    let fee = result.total_fee_in_score_units;
    let score = match kind {
        SwapDemandKind::SpendBucket => signed_difference(output, fee)?,
        SwapDemandKind::CoverDeficit { .. } => signed_difference(
            U256::ZERO,
            input.checked_add(fee).ok_or(RoutingError::MathOverflow)?,
        )?,
    };
    result.signed_score = score;
    Ok(Some(score))
}

fn score_placed_validations_linear(
    kind: SwapDemandKind,
    finalists: &[B256],
    validations: &mut [CandidateValidation],
) -> Result<Option<(usize, I256)>, RoutingError> {
    let mut winner: Option<(usize, I256)> = None;
    for (index, expected_id) in finalists.iter().enumerate() {
        place_validation_at_index(validations, index)?;
        let Some(result) = validations.get_mut(index) else {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        };
        if result.candidate_id != *expected_id
            || finalists
                .get(..index)
                .is_some_and(|prev| prev.contains(expected_id))
        {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        }
        if let Some(score) = score_validation_entry(kind, result)?
            && winner.is_none_or(|(_, best)| score > best)
        {
            winner = Some((index, score));
        }
    }
    Ok(winner)
}

#[inline(never)]
fn score_placed_validations_hashed(
    kind: SwapDemandKind,
    finalists: &[B256],
    validations: &mut [CandidateValidation],
) -> Result<Option<(usize, I256)>, RoutingError> {
    let mut seen_slots = [0u16; DEDUP_TABLE_LEN];
    let mut winner: Option<(usize, I256)> = None;
    for (index, expected_id) in finalists.iter().enumerate() {
        place_validation_at_index(validations, index)?;
        let Some(result) = validations.get_mut(index) else {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        };
        if result.candidate_id != *expected_id
            || !insert_unique_finalist(&mut seen_slots, finalists, index, expected_id)
        {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        }
        if let Some(score) = score_validation_entry(kind, result)?
            && winner.is_none_or(|(_, best)| score > best)
        {
            winner = Some((index, score));
        }
    }
    Ok(winner)
}

fn score_ranked_validations_fallback(
    kind: SwapDemandKind,
    finalists: &[B256],
    validations: &mut [CandidateValidation],
) -> Result<Option<(usize, I256)>, RoutingError> {
    validations.sort_by_key(|result| result.analytical_rank);
    let mut winner: Option<(usize, I256)> = None;
    for (index, (result, expected_id)) in validations.iter_mut().zip(finalists).enumerate() {
        if usize::from(result.analytical_rank) != index.saturating_add(1)
            || result.candidate_id != *expected_id
            || finalists
                .get(..index)
                .is_some_and(|prev| prev.contains(expected_id))
        {
            return Err(RoutingError::InvalidRequest(
                "validation does not match the analytical shortlist",
            ));
        }
        if let Some(score) = score_validation_entry(kind, result)?
            && winner.is_none_or(|(_, best)| score > best)
        {
            winner = Some((index, score));
        }
    }
    Ok(winner)
}

/// Selects by measured signed output less fees, or by smallest measured input plus fees.
///
/// `finalists` contains stable IDs in analytical rank order. Observations for a portfolio
/// must already share a common score currency. Diagnostics are returned in analytical order.
///
/// # Errors
///
/// Returns an invalid request error for missing, duplicate or inconsistent validation
/// records, and a math error if a score does not fit its checked representation.
pub fn rank_candidate_validations<'a>(
    kind: SwapDemandKind,
    finalists: &[B256],
    validations: &'a mut [CandidateValidation],
) -> Result<CandidateValidationOutcome<'a>, RoutingError> {
    if finalists.is_empty() || finalists.len() != validations.len() {
        return Err(RoutingError::InvalidRequest(
            "every finalist requires one terminal validation",
        ));
    }
    let len = finalists.len();
    let winner = if len > usize::from(u8::MAX) {
        // `analytical_rank` is `u8`, so any shortlist longer than 255 cannot satisfy
        // `rank == index + 1` past index 254; preserve exact standard-path behavior.
        score_ranked_validations_fallback(kind, finalists, validations)?
    } else if len <= DEDUP_HASH_THRESHOLD {
        score_placed_validations_linear(kind, finalists, validations)?
    } else {
        score_placed_validations_hashed(kind, finalists, validations)?
    };
    Ok(winner.and_then(|(index, _)| validations.get(index)).map_or(
        CandidateValidationOutcome::NoPassingCandidate {
            diagnostics: validations,
        },
        |winner| CandidateValidationOutcome::Winner {
            winner,
            diagnostics: validations,
        },
    ))
}

fn signed_difference(lhs: U256, rhs: U256) -> Result<I256, RoutingError> {
    if lhs >= rhs {
        I256::try_from(lhs.saturating_sub(rhs)).map_err(|_| RoutingError::MathOverflow)
    } else {
        let magnitude = rhs.saturating_sub(lhs);
        if magnitude == I256::MIN.unsigned_abs() {
            return Ok(I256::MIN);
        }
        I256::try_from(magnitude)
            .ok()
            .and_then(I256::checked_neg)
            .ok_or(RoutingError::MathOverflow)
    }
}

/// Re-ranks Stage-5 finalists strictly by local REVM-observed net-of-gas value in `base_currency`
/// (`SPEC-06 §5.5`), rejecting unverified or reverted candidates fail-closed.
///
/// Intended to be called by `hpm-runtime` after simulating each finalist from
/// [`crate::RoutingResult::finalists`] in `hpm-sim` (REVM 42) on the pinned snapshot block.
///
/// # Errors
///
/// Returns [`RoutingError::ExternalQuoteUnverified`] if any finalist is pending or
/// if no finalist passed. Use [`rank_candidate_validations`] for signed measured scores.
pub fn rerank_candidates_with_revm(
    candidates: &mut [RouteCandidate],
) -> Result<&RouteCandidate, RoutingError> {
    if candidates
        .iter()
        .any(|candidate| candidate.revm_verified == RevmVerificationState::PendingSimulation)
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "every finalist requires a terminal verification",
        ));
    }
    if !candidates
        .iter()
        .any(|c| matches!(c.revm_verified, RevmVerificationState::Verified { .. }))
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "no route candidate passed local REVM verification",
        ));
    }

    candidates.sort_by(|a, b| match (a.revm_verified, b.revm_verified) {
        (
            RevmVerificationState::Verified {
                observed_net_value_base: val_a,
                observed_net_out: out_a,
                observed_gas_used: gas_a,
            },
            RevmVerificationState::Verified {
                observed_net_value_base: val_b,
                observed_net_out: out_b,
                observed_gas_used: gas_b,
            },
        ) => val_b
            .cmp(&val_a)
            .then_with(|| out_b.cmp(&out_a))
            .then_with(|| gas_a.cmp(&gas_b))
            .then_with(|| a.rank.cmp(&b.rank)),
        (RevmVerificationState::Verified { .. }, _) => core::cmp::Ordering::Less,
        (_, RevmVerificationState::Verified { .. }) => core::cmp::Ordering::Greater,
        _ => a.rank.cmp(&b.rank),
    });

    for (idx, cand) in candidates.iter_mut().enumerate() {
        cand.rank = u8::try_from(idx.saturating_add(1)).unwrap_or(u8::MAX);
    }

    candidates
        .first()
        .ok_or(RoutingError::ExternalQuoteUnverified(
            "empty candidate slice after REVM re-ranking",
        ))
}

/// Validates pure single-pair `(snapshot_block_hash, target, calldata_hash, token_in, token_out,
/// amount_in)` parity between a local convex finalist and an [`ExternalQuoteSubmission`].
///
/// Pure offline helper consumed by `hpm-sim`'s sealed REVM-backed external-quote comparator.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] on any missing/zero pin, empty calldata hash,
/// multi-pair local plan, or token/amount mismatch.
pub fn validate_external_quote_submission_parity(
    local: &RouteCandidate,
    external: &ExternalQuoteSubmission,
) -> Result<(), RoutingError> {
    if external.source != SwapRouter::ExternalOneInchV6 {
        return Err(RoutingError::InvalidRequest(
            "external quote submission must have source ExternalOneInchV6",
        ));
    }
    if local.plan.snapshot_block_hash.is_zero() || external.snapshot_block_hash.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "snapshot_block_hash must be non-zero for external quote comparison",
        ));
    }
    if external.snapshot_block_hash != local.plan.snapshot_block_hash {
        return Err(RoutingError::InvalidRequest(
            "external quote snapshot_block_hash does not match local pinned snapshot block",
        ));
    }
    if external.target.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "external quote submission target must be non-zero",
        ));
    }
    if external.calldata_hash.is_zero() || external.calldata_hash == EMPTY_CALLDATA_KECCAK256 {
        return Err(RoutingError::InvalidRequest(
            "external quote submission calldata_hash must bind non-empty calldata",
        ));
    }
    if local.plan.net_in_by_token.len() != 1 || local.plan.net_out_by_token.len() != 1 {
        return Err(RoutingError::InvalidRequest(
            "local route plan must be a single-pair swap for external quote comparison",
        ));
    }
    let &(local_token_in, local_amount_in) =
        local
            .plan
            .net_in_by_token
            .first()
            .ok_or(RoutingError::InvalidRequest(
                "local route plan missing net_in_by_token",
            ))?;
    let &(local_token_out, _) =
        local
            .plan
            .net_out_by_token
            .first()
            .ok_or(RoutingError::InvalidRequest(
                "local route plan missing net_out_by_token",
            ))?;
    if external.token_in != local_token_in || external.token_out != local_token_out {
        return Err(RoutingError::InvalidRequest(
            "external quote token pair does not match local route plan",
        ));
    }
    if external.amount_in != local_amount_in {
        return Err(RoutingError::InvalidRequest(
            "external quote amount_in does not match local route plan",
        ));
    }
    Ok(())
}

/// Computes signed integer basis-point advantage `(local - external) * 10_000 / external` (ZERO floats).
#[must_use]
pub fn signed_bps_delta(local_net: U256, external_net: U256) -> i64 {
    if external_net.is_zero() {
        return if local_net.is_zero() { 0 } else { i64::MAX };
    }
    let bps_scale = U256::from(10_000u32);
    if local_net >= external_net {
        let diff = local_net.saturating_sub(external_net);
        let mag = u256_mul_div_floor(diff, bps_scale, external_net).unwrap_or(U256::ZERO);
        i64::try_from(mag).unwrap_or(i64::MAX)
    } else {
        let diff = external_net.saturating_sub(local_net);
        let mag = u256_mul_div_floor(diff, bps_scale, external_net).unwrap_or(U256::ZERO);
        let mag_i64 = i64::try_from(mag).unwrap_or(i64::MAX);
        mag_i64.saturating_neg()
    }
}

#[cfg(test)]
mod tests {
    use hpm_domain::ExecutionId;

    use super::*;

    #[test]
    fn measured_fee_rank_promotes_the_best_passing_finalist_even_with_negative_net() {
        let ids = [1, 2, 3, 4, 5].map(B256::repeat_byte);
        let observation = |rank: u8, status, output: u64, fee: u64| CandidateValidation {
            candidate_id: B256::repeat_byte(rank),
            analytical_rank: rank,
            execution_id: Some(ExecutionId(B256::repeat_byte(rank))),
            status,
            quoted_in: U256::from(99),
            quoted_out: U256::from(100),
            observed_in: Some(U256::from(99)),
            observed_out: Some(U256::from(output)),
            gas_used: Some(21_000),
            execution_fee_wei: U256::from(fee),
            da_fee_wei: U256::ZERO,
            operator_fee_wei: U256::ZERO,
            total_fee_in_score_units: U256::from(fee),
            signed_score: I256::ZERO,
            failure_detail: None,
        };
        let mut attempts = [
            observation(5, CandidateValidationStatus::Verified, 100, 120),
            observation(1, CandidateValidationStatus::Reverted, 0, 1000),
            observation(2, CandidateValidationStatus::FloorMissed, 10, 100),
            observation(3, CandidateValidationStatus::Verified, 120, 121),
            observation(4, CandidateValidationStatus::Verified, 130, 135),
        ];
        assert!(
            rank_candidate_validations(SwapDemandKind::SpendBucket, &ids, &mut attempts[..4])
                .is_err()
        );
        let result = rank_candidate_validations(SwapDemandKind::SpendBucket, &ids, &mut attempts)
            .expect("complete shortlist");
        assert!(
            matches!(result, CandidateValidationOutcome::Winner { .. }),
            "passing finalists"
        );
        let CandidateValidationOutcome::Winner {
            winner,
            diagnostics,
        } = result
        else {
            return;
        };
        assert_eq!(winner.analytical_rank, 3);
        assert_eq!(winner.signed_score, I256::MINUS_ONE);
        assert_eq!(diagnostics.len(), 5);
        for attempt in &mut attempts {
            attempt.status = CandidateValidationStatus::Reverted;
        }
        assert!(matches!(
            rank_candidate_validations(SwapDemandKind::SpendBucket, &ids, &mut attempts),
            Ok(CandidateValidationOutcome::NoPassingCandidate { diagnostics }) if diagnostics.len() == 5
        ));
    }

    fn reference_rank_candidate_validations(
        kind: SwapDemandKind,
        finalists: &[B256],
        validations: &mut [CandidateValidation],
    ) -> Result<Option<(usize, I256)>, RoutingError> {
        use std::collections::BTreeSet;

        if finalists.is_empty() || finalists.len() != validations.len() {
            return Err(RoutingError::InvalidRequest(
                "every finalist requires one terminal validation",
            ));
        }
        validations.sort_by_key(|result| result.analytical_rank);
        let mut seen = BTreeSet::new();
        let mut winner: Option<(usize, I256)> = None;
        for (index, (result, expected_id)) in validations.iter_mut().zip(finalists).enumerate() {
            if usize::from(result.analytical_rank) != index.saturating_add(1)
                || result.candidate_id != *expected_id
                || !seen.insert(*expected_id)
            {
                return Err(RoutingError::InvalidRequest(
                    "validation does not match the analytical shortlist",
                ));
            }
            if result.status != CandidateValidationStatus::Verified {
                continue;
            }
            let (Some(input), Some(output), Some(_), Some(_)) = (
                result.observed_in,
                result.observed_out,
                result.execution_id,
                result.gas_used,
            ) else {
                return Err(RoutingError::InvalidRequest(
                    "verified candidate is missing execution observations",
                ));
            };
            if let SwapDemandKind::CoverDeficit { amount_out } = kind
                && output < amount_out
            {
                result.status = CandidateValidationStatus::FloorMissed;
                result.failure_detail.get_or_insert_with(|| {
                    format!("measured output {output} is below exact-output target {amount_out}")
                });
                continue;
            }
            let fee = result.total_fee_in_score_units;
            let score = match kind {
                SwapDemandKind::SpendBucket => signed_difference(output, fee)?,
                SwapDemandKind::CoverDeficit { .. } => signed_difference(
                    U256::ZERO,
                    input.checked_add(fee).ok_or(RoutingError::MathOverflow)?,
                )?,
            };
            result.signed_score = score;
            if winner.is_none_or(|(_, best)| score > best) {
                winner = Some((index, score));
            }
        }
        Ok(winner)
    }

    fn make_synthetic_id(idx: usize) -> B256 {
        let mut bytes = [0u8; 32];
        let seed = u64::try_from(idx).unwrap_or(0);
        let (w0, rest) = bytes.split_at_mut(8);
        let (w1, rest) = rest.split_at_mut(8);
        let (w2, w3) = rest.split_at_mut(8);
        w0.copy_from_slice(&seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        w1.copy_from_slice(&seed.wrapping_mul(0xBF58_476D_1CE4_E5B9).to_le_bytes());
        w2.copy_from_slice(&seed.wrapping_add(1337).to_be_bytes());
        w3.copy_from_slice(&(seed ^ 0xDEAD_BEEF_CAFE_BABE).to_le_bytes());
        B256::new(bytes)
    }

    fn make_validation(
        rank: u8,
        candidate_id: B256,
        status: CandidateValidationStatus,
        input: u64,
        output: u64,
        fee: u64,
    ) -> CandidateValidation {
        CandidateValidation {
            candidate_id,
            analytical_rank: rank,
            execution_id: Some(ExecutionId(candidate_id)),
            status,
            quoted_in: U256::from(input),
            quoted_out: U256::from(output),
            observed_in: Some(U256::from(input)),
            observed_out: Some(U256::from(output)),
            gas_used: Some(120_000),
            execution_fee_wei: U256::from(fee),
            da_fee_wei: U256::ZERO,
            operator_fee_wei: U256::ZERO,
            total_fee_in_score_units: U256::from(fee),
            signed_score: I256::ZERO,
            failure_detail: None,
        }
    }

    fn assert_rank_parity(
        kind: SwapDemandKind,
        finalists: &[B256],
        template: &[CandidateValidation],
    ) {
        let mut got_buf = template.to_vec();
        let mut ref_buf = template.to_vec();
        let got = rank_candidate_validations(kind, finalists, &mut got_buf);
        let expected = reference_rank_candidate_validations(kind, finalists, &mut ref_buf);
        match (got, expected) {
            (
                Ok(CandidateValidationOutcome::Winner {
                    winner,
                    diagnostics,
                }),
                Ok(Some((ref_idx, ref_score))),
            ) => {
                let ref_winner = ref_buf.get(ref_idx).expect("reference winner index");
                assert_eq!(winner, ref_winner, "winner mismatch");
                assert_eq!(winner.signed_score, ref_score, "winner score mismatch");
                assert_eq!(diagnostics, ref_buf.as_slice(), "diagnostics mismatch");
            }
            (Ok(CandidateValidationOutcome::NoPassingCandidate { diagnostics }), Ok(None)) => {
                assert_eq!(diagnostics, ref_buf.as_slice(), "no-passing diagnostics");
            }
            (Err(got_err), Err(ref_err)) => {
                assert_eq!(
                    format!("{got_err}"),
                    format!("{ref_err}"),
                    "error message mismatch"
                );
            }
            (got_other, ref_other) => {
                assert_eq!(
                    format!("{got_other:?}"),
                    format!("{ref_other:?}"),
                    "parity mismatch between optimized and reference ranking"
                );
            }
        }
    }

    #[test]
    fn rank_candidate_validations_differential_parity_across_sizes_and_orders() {
        // N = 0
        assert_rank_parity(SwapDemandKind::SpendBucket, &[], &[]);

        for n in [1usize, 4, 8, 9, 64, 250, 255] {
            let ids: Vec<B256> = (0..n).map(make_synthetic_id).collect();
            let build = |tie_all: bool| -> Vec<CandidateValidation> {
                ids.iter()
                    .enumerate()
                    .map(|(i, &id)| {
                        let rank = u8::try_from(i.saturating_add(1)).expect("rank <= 255");
                        let status = if i % 11 == 0 {
                            CandidateValidationStatus::Reverted
                        } else if i % 13 == 0 {
                            CandidateValidationStatus::FloorMissed
                        } else {
                            CandidateValidationStatus::Verified
                        };
                        let output = if tie_all {
                            1_000u64
                        } else {
                            1_000u64.saturating_add(
                                u64::try_from(i.wrapping_mul(37) % 251).unwrap_or(0),
                            )
                        };
                        let fee = if tie_all {
                            200u64
                        } else {
                            100u64.saturating_add(u64::try_from(i % 29).unwrap_or(0))
                        };
                        make_validation(rank, id, status, 500, output, fee)
                    })
                    .collect()
            };

            for kind in [
                SwapDemandKind::SpendBucket,
                SwapDemandKind::CoverDeficit {
                    amount_out: U256::from(1_050u64),
                },
            ] {
                // Sorted
                let sorted = build(false);
                assert_rank_parity(kind, &ids, &sorted);

                // Reverse-sorted
                let mut rev = sorted.clone();
                rev.reverse();
                assert_rank_parity(kind, &ids, &rev);

                // Deterministic multi-cycle shuffle
                let mut shuffled = sorted;
                let mut seed = 0x517C_C1B7_2722_0A95u64;
                for i in (1..n).rev() {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let j = usize::try_from(seed % u64::try_from(i.saturating_add(1)).unwrap_or(1))
                        .unwrap_or(0);
                    shuffled.swap(i, j);
                }
                assert_rank_parity(kind, &ids, &shuffled);

                // Exact tie-breaking parity (all Verified candidates share identical score)
                let mut tied = build(true);
                tied.reverse();
                assert_rank_parity(kind, &ids, &tied);
            }
        }
    }

    #[test]
    fn rank_candidate_validations_handles_invalid_ranks_and_above_255() {
        // 1. N = 256 and N = 300 (beyond u8::MAX = 255) fall back cleanly without panicking.
        for n in [256usize, 300usize] {
            let ids: Vec<B256> = (0..n).map(make_synthetic_id).collect();
            let mut vals: Vec<CandidateValidation> = ids
                .iter()
                .enumerate()
                .map(|(i, &id)| {
                    let rank = u8::try_from(i.saturating_add(1).min(usize::from(u8::MAX)))
                        .unwrap_or(u8::MAX);
                    make_validation(rank, id, CandidateValidationStatus::Verified, 100, 200, 10)
                })
                .collect();
            vals.reverse();
            assert_rank_parity(SwapDemandKind::SpendBucket, &ids, &vals);
            let err = rank_candidate_validations(SwapDemandKind::SpendBucket, &ids, &mut vals)
                .expect_err("shortlist > 255 cannot satisfy u8 analytical_rank == index + 1");
            assert!(
                matches!(err, RoutingError::InvalidRequest(_)),
                "expected InvalidRequest for N={n}, got {err}"
            );
        }

        // 2. analytical_rank == 0, analytical_rank > N, and duplicate analytical_rank across small & large N.
        for n in [1usize, 4, 16, 250] {
            let ids: Vec<B256> = (0..n).map(make_synthetic_id).collect();
            let base: Vec<CandidateValidation> = ids
                .iter()
                .enumerate()
                .map(|(i, &id)| {
                    let rank = u8::try_from(i.saturating_add(1)).expect("rank <= 255");
                    make_validation(rank, id, CandidateValidationStatus::Verified, 100, 200, 10)
                })
                .collect();

            // rank == 0
            let mut zero_rank = base.clone();
            if let Some(first) = zero_rank.first_mut() {
                first.analytical_rank = 0;
            }
            zero_rank.reverse();
            assert_rank_parity(SwapDemandKind::SpendBucket, &ids, &zero_rank);

            // rank > N
            let mut over_rank = base.clone();
            if let Some(last) = over_rank.last_mut() {
                last.analytical_rank = u8::try_from(n.saturating_add(1)).expect("<= 251");
            }
            over_rank.reverse();
            assert_rank_parity(SwapDemandKind::SpendBucket, &ids, &over_rank);

            // duplicate analytical_rank (for n >= 2)
            if n >= 2 {
                let mut dup_rank = base;
                if let Some(last) = dup_rank.last_mut() {
                    last.analytical_rank = 1;
                }
                dup_rank.reverse();
                assert_rank_parity(SwapDemandKind::SpendBucket, &ids, &dup_rank);
            }
        }
    }

    #[test]
    fn rank_candidate_validations_handles_dedup_collisions_and_symmetric_ids() {
        // 1. Duplicate finalist IDs & forced hash-slot collisions in the 512-slot stack table.
        let mut colliding_ids: Vec<B256> = Vec::new();
        let target_slot = finalist_slot_hash(&make_synthetic_id(0));
        let mut probe = 0usize;
        while colliding_ids.len() < 24 {
            let cand = make_synthetic_id(probe);
            if finalist_slot_hash(&cand) == target_slot {
                colliding_ids.push(cand);
            }
            probe = probe.saturating_add(1);
        }
        // All 24 distinct IDs land in the exact same hash bucket -> must succeed and match reference.
        let mut colliding_vals: Vec<CandidateValidation> = colliding_ids
            .iter()
            .enumerate()
            .map(|(i, &id)| {
                let rank = u8::try_from(i.saturating_add(1)).expect("<= 24");
                make_validation(
                    rank,
                    id,
                    CandidateValidationStatus::Verified,
                    100,
                    500u64.saturating_add(u64::try_from(i).unwrap_or(0)),
                    50,
                )
            })
            .collect();
        colliding_vals.reverse();
        assert_rank_parity(SwapDemandKind::SpendBucket, &colliding_ids, &colliding_vals);

        // Duplicate the first colliding ID at the last slot -> must reject.
        let dup_id = *colliding_ids.first().expect("non-empty");
        if let Some(last_id) = colliding_ids.last_mut() {
            *last_id = dup_id;
        }
        if let Some(first_val) = colliding_vals.first_mut() {
            // Recall colliding_vals is reversed, so first_val is rank 24 (the last slot).
            first_val.candidate_id = dup_id;
        }
        assert_rank_parity(SwapDemandKind::SpendBucket, &colliding_ids, &colliding_vals);
        let dup_err = rank_candidate_validations(
            SwapDemandKind::SpendBucket,
            &colliding_ids,
            &mut colliding_vals,
        )
        .expect_err("duplicate candidate_id in colliding bucket must be rejected");
        assert!(
            matches!(dup_err, RoutingError::InvalidRequest(_)),
            "expected InvalidRequest for duplicate finalist ID, got {dup_err}"
        );

        // 2. Symmetric `B256::repeat_byte` IDs across N = 250 must all pass with exact parity.
        let sym_ids: Vec<B256> = (1u8..=250).map(B256::repeat_byte).collect();
        let mut sym_vals: Vec<CandidateValidation> = sym_ids
            .iter()
            .enumerate()
            .map(|(i, &id)| {
                let rank = u8::try_from(i.saturating_add(1)).expect("<= 250");
                make_validation(
                    rank,
                    id,
                    CandidateValidationStatus::Verified,
                    100,
                    1_000u64.saturating_add(u64::try_from(i).unwrap_or(0)),
                    100,
                )
            })
            .collect();
        sym_vals.reverse();
        assert_rank_parity(SwapDemandKind::SpendBucket, &sym_ids, &sym_vals);
    }
}
