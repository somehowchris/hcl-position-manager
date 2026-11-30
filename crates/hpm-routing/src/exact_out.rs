//! Exact-output solving by monotone bisection over exact-input replay (design §5.5).
//!
//! A `CoverDeficit` demand needs a known output, not a known input. For one split route the
//! replayed output does not decrease as the input grows, so the least input that covers the
//! target is found by bisecting on the input and replaying each probe exactly. The solve takes
//! at most [`MAX_BISECTION_ITERATIONS`] steps and stops as soon as the surplus over the target is
//! at most [`MAX_SURPLUS_BPS`] of the target. No quoter is consulted: every probe is a replay.

use alloy_primitives::U256;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;

/// Most bisection steps one exact-output solve takes.
pub const MAX_BISECTION_ITERATIONS: u32 = 128;

/// Surplus over the target, in basis points of the target, at which the bisection stops.
pub const MAX_SURPLUS_BPS: u16 = 1;

const BPS_DENOMINATOR: u64 = 10_000;

/// Input found for an exact-output target, with the replayed output it buys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactOutSolution {
    /// Exact input to spend; never above the spend ceiling.
    pub amount_in: U256,
    /// Replayed output of `amount_in`; never below the target.
    pub amount_out: U256,
    /// Bisection steps taken; at most [`MAX_BISECTION_ITERATIONS`].
    pub iterations: u32,
}

impl ExactOutSolution {
    /// Output beyond `target` (zero when the solution meets it exactly).
    #[must_use]
    pub const fn surplus(&self, target: U256) -> U256 {
        self.amount_out.saturating_sub(target)
    }
}

/// Finds an input in `1..=max_amount_in` whose replayed output covers `amount_out`, spending as
/// little as the surplus tolerance allows.
///
/// `replay_out` maps an input to the output of an exact-input replay and must not decrease as the
/// input grows. A probe it rejects with a trade-local error (too small to produce output, for
/// example) counts as not covering the target. The upper end of the search bracket always covers
/// the target, so the result does too; the bisection stops when the surplus is at most
/// [`MAX_SURPLUS_BPS`] of `amount_out`, when the bracket has closed on the least covering input,
/// or after [`MAX_BISECTION_ITERATIONS`] steps. A ceiling inside the 128-bit planning range always
/// lets the bracket close within those steps; if a single input unit already moves the output by
/// more than the tolerance, the least covering input is returned with that unavoidable surplus.
///
/// # Errors
///
/// - [`RoutingError::InvalidRequest`] if `amount_out` or `max_amount_in` is zero.
/// - [`RoutingError::CoverUnreachable`] if the whole of `max_amount_in` buys less than
///   `amount_out`.
/// - Any error of `replay_out` at `max_amount_in`, and any probe error that is not
///   [trade-local](RoutingError::is_trade_local).
pub fn solve_exact_in_for_out<F>(
    amount_out: U256,
    max_amount_in: U256,
    mut replay_out: F,
) -> Result<ExactOutSolution, RoutingError>
where
    F: FnMut(U256) -> Result<U256, RoutingError>,
{
    if amount_out.is_zero() || max_amount_in.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "exact-output target and spend ceiling must be non-zero",
        ));
    }
    let ceiling_out = replay_out(max_amount_in)?;
    if ceiling_out < amount_out {
        return Err(RoutingError::CoverUnreachable {
            amount_out,
            max_out: ceiling_out,
        });
    }

    let tolerance = surplus_tolerance(amount_out);
    // Invariant: `covering` covers the target; every input at or below `short` does not.
    let mut short = U256::ZERO;
    let mut covering = ExactOutSolution {
        amount_in: max_amount_in,
        amount_out: ceiling_out,
        iterations: 0,
    };
    while covering.iterations < MAX_BISECTION_ITERATIONS
        && covering.surplus(amount_out) > tolerance
        && covering.amount_in.saturating_sub(short) > U256::from(1u64)
    {
        let probe = midpoint(short, covering.amount_in);
        covering.iterations = covering.iterations.saturating_add(1);
        match replay_out(probe) {
            Ok(out) if out >= amount_out => {
                covering.amount_in = probe;
                covering.amount_out = out;
            }
            Ok(_) => short = probe,
            Err(err) if err.is_trade_local() => short = probe,
            Err(err) => return Err(err),
        }
    }
    Ok(covering)
}

/// Largest surplus accepted for `target`: [`MAX_SURPLUS_BPS`] of it, rounded down.
fn surplus_tolerance(target: U256) -> U256 {
    u256_mul_div_floor(
        target,
        U256::from(MAX_SURPLUS_BPS),
        U256::from(BPS_DENOMINATOR),
    )
    .unwrap_or(U256::ZERO)
}

/// Midpoint of `low < high`, rounded down, without overflow.
const fn midpoint(low: U256, high: U256) -> U256 {
    let half_gap = high.saturating_sub(low).wrapping_shr(1);
    low.saturating_add(half_gap)
}

#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "test oracles use plain U256 and u32 operators on bounded values"
)]
mod tests {
    use core::cell::Cell;

    use proptest::prelude::{ProptestConfig, proptest};

    use super::*;

    /// Constant-product output of `amount_in` with a 30 bp fee.
    fn constant_product_out(reserve_in: U256, reserve_out: U256, amount_in: U256) -> U256 {
        let fee_in = amount_in * U256::from(9_970u64);
        fee_in * reserve_out / (reserve_in * U256::from(10_000u64) + fee_in)
    }

    #[test]
    fn exact_out_bisection_finds_the_least_covering_input_of_a_linear_replay() {
        // out = 3 * in / 2: the least input covering 3_000_000 is 2_000_000.
        let target = U256::from(3_000_000u64);
        let solution = solve_exact_in_for_out(target, U256::from(1_000_000_000u64), |x| {
            Ok(x * U256::from(3u64) / U256::from(2u64))
        })
        .expect("covered");
        assert!(solution.amount_out >= target, "covers the target");
        assert!(
            solution.surplus(target) <= target / U256::from(10_000u64),
            "1 bp"
        );
        assert!(solution.iterations <= MAX_BISECTION_ITERATIONS);
        assert!(
            solution.amount_in <= U256::from(2_000_200u64),
            "within 1 bp of 2e6"
        );
    }

    #[test]
    fn exact_out_bisection_covers_120k_within_one_bp_on_a_pool() {
        // 6-decimal stable pool, 20M deep on each side: cover 120,000 with at most 12 surplus.
        let reserve = U256::from(20_000_000u64) * U256::from(1_000_000u64);
        let target = U256::from(120_000u64) * U256::from(1_000_000u64);
        let ceiling = U256::from(1_000_000u64) * U256::from(1_000_000u64);
        let solution = solve_exact_in_for_out(target, ceiling, |x| {
            Ok(constant_product_out(reserve, reserve, x))
        })
        .expect("covered");
        assert!(solution.amount_out >= target, "covers the target");
        assert!(
            solution.surplus(target) <= U256::from(12_000_000u64),
            "at most 12 units of surplus"
        );
        assert!(solution.amount_in <= ceiling, "never above the ceiling");
        assert!(solution.iterations <= MAX_BISECTION_ITERATIONS);
    }

    #[test]
    fn exact_out_bisection_closes_within_128_steps_on_a_128_bit_ceiling() {
        let target = U256::from(10u64).pow(U256::from(30u64));
        let calls = Cell::new(0u32);
        let solution = solve_exact_in_for_out(target, U256::from(u128::MAX), |x| {
            calls.set(calls.get() + 1);
            Ok(x)
        })
        .expect("covered");
        assert!(solution.iterations <= MAX_BISECTION_ITERATIONS);
        assert_eq!(
            calls.get(),
            solution.iterations + 1,
            "one replay per step plus the ceiling"
        );
        assert!(solution.amount_out >= target);
        assert!(solution.surplus(target) <= target / U256::from(10_000u64));
    }

    #[test]
    fn exact_out_bisection_never_exceeds_128_steps_beyond_the_planning_range() {
        // A ceiling of 2^252 against a 2^133 target needs more halvings than the cap allows:
        // the solve still stops at 128 steps with an input that covers the target.
        let target = U256::from(10u64).pow(U256::from(40u64));
        let solution = solve_exact_in_for_out(target, U256::MAX >> 4, Ok).expect("covered");
        assert_eq!(solution.iterations, MAX_BISECTION_ITERATIONS);
        assert!(solution.amount_out >= target);
    }

    #[test]
    fn exact_out_bisection_returns_the_least_input_when_one_unit_exceeds_the_tolerance() {
        // Each input unit buys 1_000 output: the tolerance (0) cannot be met, so the bracket
        // closes on the least covering input.
        let target = U256::from(5_500u64);
        let solution = solve_exact_in_for_out(target, U256::from(1_000u64), |x| {
            Ok(x * U256::from(1_000u64))
        })
        .expect("covered");
        assert_eq!(solution.amount_in, U256::from(6u64));
        assert_eq!(solution.amount_out, U256::from(6_000u64));
    }

    #[test]
    fn exact_out_bisection_treats_trade_local_probe_errors_as_short() {
        // Inputs below 100 produce no output and are rejected, as a zero-output replay is.
        let target = U256::from(150u64);
        let solution = solve_exact_in_for_out(target, U256::from(1_000u64), |x| {
            if x < U256::from(100u64) {
                Err(RoutingError::Infeasible("zero output".to_owned()))
            } else {
                Ok(x)
            }
        })
        .expect("covered");
        assert_eq!(solution.amount_in, target);
    }

    #[test]
    fn exact_out_bisection_propagates_request_faults_and_rejects_bad_inputs() {
        let fatal = solve_exact_in_for_out(U256::from(10u64), U256::from(1_000u64), |x| {
            if x < U256::from(1_000u64) {
                Err(RoutingError::InvalidSnapshot("corrupt"))
            } else {
                Ok(x)
            }
        })
        .expect_err("a snapshot fault is not a short probe");
        assert!(matches!(fatal, RoutingError::InvalidSnapshot(_)), "{fatal}");

        let unreachable = solve_exact_in_for_out(U256::from(2_000u64), U256::from(1_000u64), Ok)
            .expect_err("the ceiling buys too little");
        assert!(
            matches!(unreachable, RoutingError::CoverUnreachable { .. }),
            "{unreachable}"
        );
        assert!(unreachable.is_trade_local());

        for (target, ceiling) in [(0u64, 1u64), (1, 0)] {
            let err = solve_exact_in_for_out(U256::from(target), U256::from(ceiling), Ok)
                .expect_err("zero target or ceiling");
            assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_exact_out_bisection_converges_within_128_steps_and_one_bp(
            reserve_in in 1_000_000u128..u128::from(u64::MAX),
            reserve_out in 1_000_000u128..u128::from(u64::MAX),
            target_permyriad in 1u64..5_000u64,
            ceiling_scale in 1u64..64u64,
        ) {
            let (r_in, r_out) = (U256::from(reserve_in), U256::from(reserve_out));
            // Targets up to half the output reserve; a ceiling up to 64 times the input reserve.
            let target = r_out * U256::from(target_permyriad) / U256::from(10_000u64);
            let ceiling = r_in * U256::from(ceiling_scale);
            let replay = |x| Ok(constant_product_out(r_in, r_out, x));
            match solve_exact_in_for_out(target, ceiling, replay) {
                Ok(solution) => {
                    assert!(solution.iterations <= MAX_BISECTION_ITERATIONS, "{solution:?}");
                    assert!(solution.amount_in <= ceiling, "{solution:?}");
                    assert!(solution.amount_out >= target, "{solution:?}");
                    let least = solution.amount_in - U256::from(1u64);
                    let tolerance = target / U256::from(10_000u64);
                    assert!(
                        solution.surplus(target) <= tolerance
                            || constant_product_out(r_in, r_out, least) < target,
                        "within 1 bp, or the least covering input: {solution:?}"
                    );
                }
                Err(err) => {
                    assert!(matches!(err, RoutingError::CoverUnreachable { .. }), "{err}");
                    assert!(constant_product_out(r_in, r_out, ceiling) < target);
                }
            }
        }
    }
}
