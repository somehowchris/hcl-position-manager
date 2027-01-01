//! Certify a cumulative return curve from eight running moments of deposit times.
//! Abandon the entire shortcut on the first uncertain prefix, leaving the ordinary
//! solver's initial conditions and warm starts untouched.

use super::{
    FP_SCALE_I128, HistoricalCheckpointInput, MwrOutcome, U256, fp_mul_div, u_scaled_to_bps,
};

const FACTORIALS: [i128; 8] = [1, 1, 2, 6, 24, 120, 720, 5040];

pub(super) fn try_curve(
    checkpoints: &[HistoricalCheckpointInput],
    out: &mut Vec<MwrOutcome>,
) -> Option<()> {
    let (first, rest) = checkpoints.split_first()?;
    // For short or sparse series a direct solve can be cheaper.
    if checkpoints.len() < 64
        || rest
            .iter()
            .filter(|cp| !cp.external_cashflow_base.is_zero())
            .nth(31)
            .is_none()
    {
        return None;
    }
    let opening = first.onchain_mark_base.or(first.swap_realizable_base)?;
    check_deposits(opening, first.block_ref.timestamp, rest)?;

    // A common power of two keeps division errors small even for small balances.
    let scale = U256::from(
        1u64.checked_shl(u32::try_from(52usize.saturating_sub(opening.bit_len())).ok()?)?,
    );
    let mut moments = [U256::ZERO; 8];
    let mut prev = first.block_ref.timestamp;
    let mut deposit = opening.checked_mul(scale)?;
    out.push(MwrOutcome::InsufficientData);
    for cp in rest {
        let ts = cp.block_ref.timestamp;
        let nav = cp.onchain_mark_base.or(cp.swap_realizable_base)?;
        let current = cp.external_cashflow_base.magnitude();
        let closing = i128::try_from(nav.checked_sub(current)?.checked_mul(scale)?).ok()?;

        // Add the PREVIOUS deposit. This checkpoint's own deposit cancels
        // against the same-time NAV and has zero exposure until the next step.
        let time = U256::from(prev.checked_sub(first.block_ref.timestamp)?);
        let span = U256::from(ts.checked_sub(first.block_ref.timestamp)?);
        let mut power = U256::ONE;
        let mut coeff = [0i128; 8];
        for (order, ((sum, term), factorial)) in moments
            .iter_mut()
            .zip(&mut coeff)
            .zip(FACTORIALS)
            .enumerate()
        {
            if order != 0 {
                deposit = deposit.checked_mul(time)?;
                power = power.checked_mul(span)?;
            }
            *sum = sum.checked_add(deposit)?;
            let moment = i128::try_from(sum.checked_div(power)?).ok()?;
            *term = closing.checked_sub(moment)?.checked_div(factorial)?;
        }
        let principal = i128::try_from(*moments.first()?).ok()?;
        let bps = certify(&coeff, closing.checked_add(principal)?)?;
        out.push(MwrOutcome::Solved(bps));
        deposit = current.checked_mul(scale)?;
        prev = ts;
    }
    Some(())
}

// Rule out late jumps before calculating any moments. A deposit at the
// current timestamp has no exposure, so compare the net NAV to prior deposits.
fn check_deposits(opening: U256, mut prev: u64, rest: &[HistoricalCheckpointInput]) -> Option<()> {
    if opening.is_zero() {
        return None;
    }
    let mut principal = opening;
    for cp in rest {
        if cp.block_ref.timestamp <= prev || cp.external_cashflow_base.is_negative() {
            return None;
        }
        let current = cp.external_cashflow_base.magnitude();
        let nav = cp.onchain_mark_base.or(cp.swap_realizable_base)?;
        if !within_return_bounds(principal, nav.checked_sub(current)?) {
            return None;
        }
        principal = principal.checked_add(current)?;
        prev = cp.block_ref.timestamp;
    }
    Some(())
}

// At a root, closing / principal is a weighted average of exp(u * exposure)
// with exposures in [0, 1]. For |u| <= 1/8 these factors lie strictly between
// 7/8 and 8/7 since exp(-1/8) > 1 - 1/8. Comparing the difference to one
// eighth of the larger value avoids multiplying wide amounts.
fn within_return_bounds(principal: U256, closing: U256) -> bool {
    let larger = principal.max(closing);
    larger.saturating_sub(principal.min(closing)) <= larger.wrapping_shr(3)
}

// At u = ln(1 + r), F(u) = B exp(-u) - sum A_i exp(-u t_i/T).
// Multiplying by exp(u) gives a strictly decreasing function because A_i >= 0,
// t_i < T and the opening deposit is positive. A sign change isolates the only
// root. For negative u the usual solver uses this same positive rescaling.
//
// Evaluate the degree-seven Taylor polynomial at -u. On |u| <= 1/8, each
// exponential remainder is at most exp(1/8) / (8^8 * 8!) < 2e-12.
// Each coefficient division loses <2 scaled units and Horner loses <1 per
// step. Even 32 units plus 1e-11 of the gross amount leaves ample room for
// the ordinary solver's 27-digit factor rounding and 1e-20 tolerance.
fn certify(coeff: &[i128; 8], gross: i128) -> Option<i64> {
    const FRAC_BITS: u32 = 40;
    const UNIT: i128 = 1 << FRAC_BITS;
    const LIMIT: i128 = UNIT >> 3;
    // No coefficient may require a right shift in the full solver.
    if gross >= 1 << 120 {
        return None;
    }
    let eval = |u: i128| {
        coeff.iter().rev().try_fold(0i128, |acc, &c| {
            c.checked_sub(acc.checked_mul(u)?.checked_shr(FRAC_BITS)?)
        })
    };
    // Bisection only proposes endpoints. Accept them only after proving
    // opposite signs outside the error bound and identical bps rounding.
    let mut lo = -LIMIT;
    let mut hi = LIMIT;
    for _ in 0..31 {
        let mid = lo.midpoint(hi);
        if eval(mid)? > 0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let left = lo.checked_sub(256)?.max(-LIMIT);
    let right = hi.checked_add(256)?.min(LIMIT);
    let bound = gross.checked_div(100_000_000_000)?.checked_add(32)?;
    if eval(left)? <= bound || eval(right)? >= bound.checked_neg()? {
        return None;
    }
    // Widen by one binary unit before conversion to 27 decimal places.
    let bps = u_scaled_to_bps(fp_mul_div(left.checked_sub(1)?, FP_SCALE_I128, UNIT)?)?;
    let upper = u_scaled_to_bps(fp_mul_div(right.checked_add(1)?, FP_SCALE_I128, UNIT)?)?;
    (bps == upper).then_some(bps)
}

#[cfg(test)]
mod tests {
    use super::certify;

    #[test]
    fn bracket_rejects_half_basis_point_ties_in_both_directions() {
        // One opening deposit and one terminal value. F(u) = B exp(-u) - A.
        let opening = 100_000_000_000_000i128;
        for direction in [-1i128, 1] {
            for (delta, expected) in [
                (-1_000_000, Some(0)),
                (0, None),
                (1_000_000, Some(i64::try_from(direction).unwrap())),
            ] {
                let movement = direction * (opening / 20_000 + delta);
                let closing = opening + movement;
                let coeff = [
                    movement,
                    closing,
                    closing / 2,
                    closing / 6,
                    closing / 24,
                    closing / 120,
                    closing / 720,
                    closing / 5040,
                ];
                assert_eq!(certify(&coeff, opening + closing), expected);
            }
        }
    }

    #[test]
    fn late_jump_is_rejected_before_writing_any_prefix() {
        use super::{HistoricalCheckpointInput, U256, try_curve};
        use crate::SignedU256;
        use alloy_primitives::B256;
        use hpm_domain::{BlockRef, Chain, ValuationCompleteness};

        let mut series: Vec<_> = (0..64u64)
            .map(|t| HistoricalCheckpointInput {
                block_ref: BlockRef {
                    chain: Chain::Base,
                    number: t,
                    timestamp: t,
                    hash: B256::ZERO,
                    parent_hash: B256::ZERO,
                    state_root: B256::ZERO,
                },
                onchain_mark_base: Some(U256::from(1_000 + t + u64::from(t != 0))),
                swap_realizable_base: None,
                external_cashflow_base: SignedU256::from_i128(i128::from(t != 0)),
                principal_base: SignedU256::ZERO,
                native_yield_base: SignedU256::ZERO,
                swap_fees_base: SignedU256::ZERO,
                incentives_base: SignedU256::ZERO,
                protocol_fees_base: SignedU256::ZERO,
                gas_fees_base: SignedU256::ZERO,
                realized_pnl_base: SignedU256::ZERO,
                unrealized_pnl_base: SignedU256::ZERO,
                completeness: ValuationCompleteness::Complete,
                position_layers: Vec::new(),
            })
            .collect();
        // A large final deposit must neither trigger rejection on its own
        // nor hide a 50% gain or loss on the 1,062 units already invested.
        for (closing, accepted) in [(1_063u64, true), (1_593, false), (531, false)] {
            let last = series.last_mut().unwrap();
            last.external_cashflow_base = SignedU256::from_i128(10_000);
            last.onchain_mark_base = Some(U256::from(10_000 + closing));
            let mut out = Vec::new();
            assert_eq!(try_curve(&series, &mut out).is_some(), accepted);
            assert_eq!(out.len(), if accepted { series.len() } else { 0 });
        }
    }
}
