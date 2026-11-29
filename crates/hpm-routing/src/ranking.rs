//! Stage 5 — Top-$M$ Candidate Ranking, Local REVM Re-Ranking Hook, and Pure-Data Opt-In
//! External Quote Comparison (`SPEC-06 §5.5 & §7`).
//!
//! ZERO HTTP or RPC calls exist in this module. External 1inch v6 comparison is strictly a pure
//! deterministic decision gate enforcing explicit opt-in (`E4021`) and mandatory local REVM
//! verification (`E7004`).

use alloy_primitives::U256;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::types::{
    EMPTY_CALLDATA_KECCAK256, ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission,
    RevmVerificationState, RouteCandidate, SwapRouter, VerifiedExternalQuoteReceipt,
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

/// Pure offline decision & telemetry comparator between a local convex finalist and an opt-in
/// external quote (e.g. 1inch Classic Swap v6) (`SPEC-06 §5.5 & §7`).
///
/// Enforces fail-closed security gates:
/// 1. `opt_in == ExternalQuoteOptIn::Disabled` -> returns [`RoutingError::ExternalQuoteDisabled`] (`E4021`).
/// 2. `external` must bind non-zero `target`, non-empty `calldata_hash`, non-zero
///    `snapshot_block_hash` matching `local.plan.snapshot_block_hash`, and exact single-pair
///    `(token_in, token_out, amount_in)` parity.
/// 3. `local.revm_verified` MUST be [`RevmVerificationState::Verified`] with `observed_gas_used > 0`.
/// 4. `external_receipt` MUST be `Some(receipt)` sealed by
///    [`VerifiedExternalQuoteReceipt::from_verified_simulation`], passing
///    [`VerifiedExternalQuoteReceipt::verify_integrity`], and matching
///    `(external.target, external.calldata_hash, local.plan.snapshot_block_hash, external.token_in, external.token_out, external.amount_in)` —
///    provider-quoted outputs and unverified gas costs are NEVER trusted!
/// 5. Winner is `SwapRouter::ExternalOneInchV6` ONLY IF REVM-observed
///    `receipt.output_amount_credited() - receipt.fee_in_output_units() > local_net_out`.
///
/// # Errors
///
/// Returns [`RoutingError::ExternalQuoteDisabled`], [`RoutingError::ExternalQuoteUnverified`], or
/// [`RoutingError::InvalidRequest`].
pub fn compare_local_vs_external_quote(
    local: &RouteCandidate,
    external: &ExternalQuoteSubmission,
    external_receipt: Option<&VerifiedExternalQuoteReceipt>,
    opt_in: ExternalQuoteOptIn,
) -> Result<ExternalQuoteComparison, RoutingError> {
    if opt_in == ExternalQuoteOptIn::Disabled {
        return Err(RoutingError::ExternalQuoteDisabled);
    }
    validate_external_submission_parity(local, external)?;

    let (local_obs_out, local_obs_gas) = match local.revm_verified {
        RevmVerificationState::Verified {
            observed_net_out,
            observed_gas_used,
            ..
        } if observed_gas_used > 0 => (observed_net_out, observed_gas_used),
        RevmVerificationState::Verified { .. } => {
            return Err(RoutingError::ExternalQuoteUnverified(
                "local candidate REVM observed_gas_used must be > 0",
            ));
        }
        RevmVerificationState::PendingSimulation | RevmVerificationState::Rejected { .. } => {
            return Err(RoutingError::ExternalQuoteUnverified(
                "local candidate must be REVM-verified before external quote comparison",
            ));
        }
    };

    let receipt = external_receipt.ok_or(RoutingError::ExternalQuoteUnverified(
        "external 1inch quote requires a bound local REVM VerifiedExternalQuoteReceipt",
    ))?;
    validate_external_receipt_binding(local, external, receipt)?;

    let local_net_out = local_obs_out.saturating_sub(local.plan.gas_cost_out_token);
    let external_net_out = receipt
        .output_amount_credited()
        .saturating_sub(receipt.fee_in_output_units());
    let net_bps_delta = signed_bps_delta(local_net_out, external_net_out);

    let selected_winner = if external_net_out > local_net_out {
        SwapRouter::ExternalOneInchV6
    } else {
        SwapRouter::LocalConvex
    };

    Ok(ExternalQuoteComparison {
        external_source: external.source,
        selected_winner,
        snapshot_block_hash: local.plan.snapshot_block_hash,
        token_in: external.token_in,
        token_out: external.token_out,
        amount_in: external.amount_in,
        local_gross_out: local_obs_out,
        local_gas_units: local_obs_gas,
        local_net_out,
        local_solve_us: local.plan.telemetry.total_solve_us,
        external_gross_out: receipt.output_amount_credited(),
        external_gas_units: receipt.revm_gas_used(),
        external_net_out,
        external_quote_latency_us: external.quote_latency_us,
        external_block_delta: external.block_delta,
        net_bps_delta,
        external_receipt: *receipt,
        revm_verified: receipt.to_revm_verification_state(),
    })
}

fn validate_external_submission_parity(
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

fn validate_external_receipt_binding(
    local: &RouteCandidate,
    external: &ExternalQuoteSubmission,
    receipt: &VerifiedExternalQuoteReceipt,
) -> Result<(), RoutingError> {
    receipt.verify_integrity()?;
    if receipt.quoted_target() != external.target {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM receipt target does not match submission target",
        ));
    }
    if receipt.quoted_calldata_hash() != external.calldata_hash {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM receipt calldata_hash does not match submission calldata_hash",
        ));
    }
    if receipt.snapshot_block_hash() != local.plan.snapshot_block_hash {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM receipt snapshot_block_hash does not match local pinned snapshot",
        ));
    }
    if receipt.input_token() != external.token_in || receipt.output_token() != external.token_out {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM receipt token pair does not match submission pair",
        ));
    }
    if receipt.input_amount_debited() != external.amount_in {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM receipt input_amount_debited does not match submission amount_in",
        ));
    }
    if !local.plan.gas_cost_out_token.is_zero()
        && (receipt.fee_in_output_units().is_zero()
            || receipt.revm_total_native_fee_wei().is_zero())
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM receipt understated fee_in_output_units as zero on a non-zero gas block",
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
