//! Stage 5 — Top-$M$ Candidate Ranking, Local REVM Re-Ranking Hook, and Pure External-Quote
//! Parity & Scoring Primitives (`SPEC-06 §5.5 & §7`).
//!
//! ZERO HTTP or RPC calls exist in this module. External 1inch v6 REVM receipt minting and
//! winner selection are sealed exclusively inside `hpm-sim` directly beside the local REVM 42
//! executor so no external caller can forge a `SimulationReport` or verified quote receipt.

use alloy_primitives::U256;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::types::{
    EMPTY_CALLDATA_KECCAK256, ExternalQuoteSubmission, RevmVerificationState, RouteCandidate,
    SwapRouter,
};

/// Re-ranks Stage-5 finalists strictly by local REVM-observed net-of-gas value in `base_currency`
/// (`SPEC-06 §5.5`), rejecting unverified or reverted candidates fail-closed.
///
/// Intended to be called by `hpm-runtime` after simulating each finalist from
/// [`crate::RoutingResult::finalists`] in `hpm-sim` (REVM 42) on the pinned snapshot block.
///
/// # Errors
///
/// Returns [`RoutingError::ExternalQuoteUnverified`] if zero finalists carry
/// [`RevmVerificationState::Verified`].
pub fn rerank_candidates_with_revm(
    candidates: &mut [RouteCandidate],
) -> Result<&RouteCandidate, RoutingError> {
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
