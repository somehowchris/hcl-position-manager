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
    validations.sort_by_key(|result| result.analytical_rank);
    let mut winner: Option<(usize, I256)> = None;
    for (index, (result, expected_id)) in validations.iter_mut().zip(finalists).enumerate() {
        if usize::from(result.analytical_rank) != index.saturating_add(1)
            || result.candidate_id != *expected_id
            || finalists.iter().take(index).any(|id| id == expected_id)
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
}
