//! Week-aligned vote-escrow term arithmetic (archetype math, design §5.6 and DD-21).
//!
//! A vote escrow rounds every unlock time down to a whole week and refuses an unlock time later
//! than `inclusion time + max term`. A lock duration of `w` weeks sent at inclusion time `t`
//! therefore ends at `week_floor(t + w·W)` (`W` = [`WEEK_SECS`]) and is accepted iff that end is at
//! most `t + max_term`. These functions let recipe builtins choose a week count that stays valid
//! for every inclusion time up to a deadline (DD-29).
//!
//! The maximum term is always a parameter, never a constant here: a provider pins it together with
//! the escrow's codehash. This module is proptested, not mirrored in `verification/creusot/`.

use crate::fixed_point::KernelMathError;

/// Seconds in one week: the unlock-time granularity of a vote escrow.
pub const WEEK_SECS: u64 = 604_800;

/// Rounds `t` down to the start of its week: `⌊t / W⌋·W`.
///
/// Weeks start at multiples of [`WEEK_SECS`] since the Unix epoch.
#[must_use]
pub const fn week_floor(t: u64) -> u64 {
    // `t % W <= t`, so this subtraction never wraps.
    t.wrapping_sub(t % WEEK_SECS)
}

/// Unlock time of a lock of `weeks` weeks included at `t`: `week_floor(t + weeks·W)`.
///
/// Computed as `week_floor(t) + weeks·W`, which is equal because the duration is a whole number
/// of weeks, so it overflows only when the end itself does not fit.
///
/// # Errors
///
/// Returns [`KernelMathError::Overflow`] if the end `week_floor(t) + weeks·W` exceeds `u64::MAX`.
pub fn ve_end_for_weeks(t: u64, weeks: u64) -> Result<u64, KernelMathError> {
    let duration = weeks
        .checked_mul(WEEK_SECS)
        .ok_or(KernelMathError::Overflow)?;
    week_floor(t)
        .checked_add(duration)
        .ok_or(KernelMathError::Overflow)
}

/// Largest week count `w` such that a lock of `w` weeks is accepted at every inclusion time
/// `t ∈ [now, deadline]`, i.e. `week_floor(t + w·W) <= t + max_term_secs` for all such `t`.
///
/// Because `week_floor(t + w·W) = week_floor(t) + w·W`, a single `t` admits
/// `⌊(t mod W + max_term) / W⌋` weeks. The interval's binding inclusion time is the one with the
/// smallest offset into its week: a week boundary when the interval contains one (the result is
/// then `⌊max_term / W⌋`), otherwise `now`.
///
/// The result may be `0` (no whole week fits, for instance when `max_term_secs < W` and the
/// interval contains a boundary); whether an extension is worth sending is the caller's decision.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidInput`] if `deadline < now`, or
/// [`KernelMathError::Overflow`] if `deadline + max_term_secs` exceeds `u64::MAX` (so every end
/// this count yields for an inclusion time up to `deadline` fits in a `u64`).
pub const fn ve_extension_weeks(
    now: u64,
    deadline: u64,
    max_term_secs: u64,
) -> Result<u64, KernelMathError> {
    if deadline < now {
        return Err(KernelMathError::InvalidInput);
    }
    if deadline.checked_add(max_term_secs).is_none() {
        return Err(KernelMathError::Overflow);
    }
    // `min_week_offset <= now <= deadline` and `deadline + max_term_secs` fits, so this never wraps.
    let budget = min_week_offset(now, deadline).wrapping_add(max_term_secs);
    Ok(budget / WEEK_SECS)
}

/// Smallest `t - week_floor(t)` over `t ∈ [now, deadline]` (requires `now <= deadline`): zero when
/// the interval contains a week boundary, otherwise the offset of `now` into its week.
const fn min_week_offset(now: u64, deadline: u64) -> u64 {
    if week_floor(deadline) >= now {
        0
    } else {
        now % WEEK_SECS
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, proptest};
    use std::vec::Vec;

    use super::{
        KernelMathError, WEEK_SECS, min_week_offset, ve_end_for_weeks, ve_extension_weeks,
        week_floor,
    };

    /// A four-year maximum term (`4·365` days), a common escrow setting; a fixture, not a pin.
    const FOUR_YEARS_SECS: u64 = 126_144_000;
    /// Thursday 2025-12-18 00:00 UTC (`2_920·W`), the start of an escrow week.
    const WEEK_START: u64 = 1_766_016_000;

    /// Defining predicate: a `weeks` lock included at `t` ends no later than `t + max_term`.
    fn accepted_at(t: u64, weeks: u64, max_term: u64) -> bool {
        match (ve_end_for_weeks(t, weeks), t.checked_add(max_term)) {
            (Ok(end), Some(limit)) => end <= limit,
            _ => false,
        }
    }

    /// Every inclusion time where the offset into the week is smallest: `now` and each week
    /// boundary inside `[now, deadline]` (bounded so a proptest case stays cheap).
    fn binding_times(now: u64, deadline: u64) -> Vec<u64> {
        let mut times = Vec::from([now]);
        let mut boundary = week_floor(now);
        while times.len() < 64 {
            let Some(next) = boundary.checked_add(WEEK_SECS) else {
                break;
            };
            boundary = next;
            if boundary > deadline {
                break;
            }
            times.push(boundary);
        }
        times
    }

    /// Reference by search: the largest `w` accepted at every binding time, found from the
    /// trivially safe upper bound `⌊(W - 1 + max_term) / W⌋` downwards.
    fn reference_extension_weeks(now: u64, deadline: u64, max_term: u64) -> u64 {
        let times = binding_times(now, deadline);
        let upper = max_term
            .checked_add(WEEK_SECS.saturating_sub(1))
            .map_or(0, |v| v / WEEK_SECS);
        let mut weeks = upper;
        while weeks > 0
            && !times
                .iter()
                .all(|&inclusion| accepted_at(inclusion, weeks, max_term))
        {
            weeks = weeks.saturating_sub(1);
        }
        weeks
    }

    #[test]
    fn archetype_week_floor_at_and_around_boundaries() {
        assert_eq!(WEEK_START % WEEK_SECS, 0, "fixture must start a week");
        assert_eq!(week_floor(0), 0);
        assert_eq!(week_floor(WEEK_SECS - 1), 0);
        assert_eq!(week_floor(WEEK_SECS), WEEK_SECS);
        assert_eq!(week_floor(WEEK_START), WEEK_START);
        assert_eq!(week_floor(WEEK_START + 1), WEEK_START);
        assert_eq!(week_floor(WEEK_START - 1), WEEK_START - WEEK_SECS);
        assert_eq!(week_floor(u64::MAX), u64::MAX - u64::MAX % WEEK_SECS);
    }

    #[test]
    fn archetype_ve_end_for_weeks_rounds_down_and_refuses_overflow() {
        assert_eq!(ve_end_for_weeks(WEEK_START, 0), Ok(WEEK_START));
        assert_eq!(
            ve_end_for_weeks(WEEK_START, 208),
            Ok(WEEK_START + 208 * WEEK_SECS)
        );
        // Mid-week inclusion: the end falls back to the start of the target week.
        assert_eq!(
            ve_end_for_weeks(WEEK_START + 3_600, 2),
            Ok(WEEK_START + 2 * WEEK_SECS)
        );
        assert_eq!(
            ve_end_for_weeks(WEEK_START - 1, 1),
            Ok(WEEK_START),
            "one second before a boundary, one week ends at that boundary"
        );
        assert_eq!(
            ve_end_for_weeks(0, u64::MAX / WEEK_SECS + 1),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(
            ve_end_for_weeks(u64::MAX, 1),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(
            ve_end_for_weeks(u64::MAX, 0),
            Ok(week_floor(u64::MAX)),
            "zero weeks never overflows"
        );
    }

    #[test]
    fn archetype_extension_weeks_at_named_edges() {
        // At a week start a four-year term admits 208 whole weeks (208.57 rounded down).
        assert_eq!(
            ve_extension_weeks(WEEK_START, WEEK_START, FOUR_YEARS_SECS),
            Ok(208)
        );
        // Mid-week (0.6 W in), the offset buys one more week: ⌊(362_880 + 126_144_000) / W⌋.
        let mid_week = WEEK_START + 362_880;
        assert_eq!(
            ve_extension_weeks(mid_week, mid_week + 3_600, FOUR_YEARS_SECS),
            Ok(209)
        );
        assert!(accepted_at(mid_week, 209, FOUR_YEARS_SECS));
        assert!(!accepted_at(mid_week, 210, FOUR_YEARS_SECS));
        // An interval that crosses the next boundary falls back to ⌊max_term / W⌋.
        let next_week = WEEK_START + WEEK_SECS;
        assert_eq!(
            ve_extension_weeks(mid_week, next_week, FOUR_YEARS_SECS),
            Ok(208)
        );
        assert_eq!(
            ve_extension_weeks(next_week - 60, next_week + 60, FOUR_YEARS_SECS),
            Ok(208)
        );
        assert_eq!(
            ve_extension_weeks(next_week - 60, next_week - 1, FOUR_YEARS_SECS),
            Ok(209),
            "an interval ending one second before the boundary does not cross it"
        );
        // A term shorter than a week admits no whole week across a boundary.
        assert_eq!(
            ve_extension_weeks(WEEK_START, WEEK_START, WEEK_SECS - 1),
            Ok(0)
        );
        assert_eq!(ve_extension_weeks(WEEK_START, WEEK_START, 0), Ok(0));
        assert_eq!(
            ve_extension_weeks(WEEK_START + WEEK_SECS - 1, WEEK_START + WEEK_SECS - 1, 1),
            Ok(1),
            "the last second of a week plus one second reaches the next boundary"
        );
    }

    #[test]
    fn archetype_extension_weeks_rejects_bad_intervals_and_overflow() {
        assert_eq!(
            ve_extension_weeks(WEEK_START + 1, WEEK_START, FOUR_YEARS_SECS),
            Err(KernelMathError::InvalidInput)
        );
        assert_eq!(
            ve_extension_weeks(0, u64::MAX, 1),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(
            ve_extension_weeks(0, u64::MAX - FOUR_YEARS_SECS, FOUR_YEARS_SECS),
            Ok(208),
            "the largest deadline whose limit fits is accepted"
        );
        assert_eq!(
            ve_extension_weeks(0, u64::MAX - FOUR_YEARS_SECS + 1, FOUR_YEARS_SECS),
            Err(KernelMathError::Overflow)
        );
    }

    #[test]
    fn archetype_end_for_weeks_composes_with_extension_weeks_at_the_u64_edge() {
        // Regression: a count `ve_extension_weeks` accepts must give an end that fits, even where
        // the unrounded `t + weeks·W` would not.
        const LAST_WEEK: u64 = week_floor(u64::MAX);
        const LATE: u64 = LAST_WEEK - 1;
        const DEADLINE: u64 = week_floor(u64::MAX - 10 * WEEK_SECS) + WEEK_SECS - 1;
        const MAX_TERM: u64 = u64::MAX - DEADLINE;
        const END: u64 = week_floor(DEADLINE) + 10 * WEEK_SECS;

        assert_eq!(
            LATE % WEEK_SECS,
            WEEK_SECS - 1,
            "fixture is the last second of a week"
        );
        assert_eq!(ve_extension_weeks(LATE, LATE, 1), Ok(1));
        assert_eq!(ve_end_for_weeks(LATE, 1), Ok(LAST_WEEK));
        assert_eq!(ve_extension_weeks(DEADLINE, DEADLINE, MAX_TERM), Ok(10));
        assert_eq!(ve_end_for_weeks(DEADLINE, 10), Ok(END));
        assert!(accepted_at(DEADLINE, 10, MAX_TERM));
    }

    #[test]
    fn archetype_extension_weeks_exhaustive_around_a_boundary() {
        // Every one-second inclusion time of a window that crosses a boundary, and of one that
        // stops just short of it, checked against the defining predicate.
        let boundary = WEEK_START + WEEK_SECS;
        for (now, deadline) in [
            (boundary - 90, boundary + 90),
            (boundary - 90, boundary - 1),
        ] {
            let weeks = ve_extension_weeks(now, deadline, FOUR_YEARS_SECS).expect("valid interval");
            for t in now..=deadline {
                assert!(
                    accepted_at(t, weeks, FOUR_YEARS_SECS),
                    "{weeks} weeks must be accepted at t = {t}"
                );
            }
            assert!(
                (now..=deadline).any(|t| !accepted_at(t, weeks + 1, FOUR_YEARS_SECS)),
                "{} weeks must be refused somewhere in [{now}, {deadline}]",
                weeks + 1
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn archetype_prop_week_floor_is_idempotent_and_tight(t in any::<u64>()) {
            let floor = week_floor(t);
            assert_eq!(week_floor(floor), floor, "week_floor must be idempotent");
            assert_eq!(floor % WEEK_SECS, 0, "week_floor must land on a boundary");
            assert!(floor <= t, "week_floor must not exceed t");
            assert!(
                t.checked_sub(floor).is_some_and(|gap| gap < WEEK_SECS),
                "week_floor must be the latest boundary at or before t"
            );
        }

        // Inputs are bounded so that wrapping arithmetic in the assertions is exact.
        #[test]
        fn archetype_prop_ve_end_for_weeks_lands_on_boundaries(
            t in 0u64..(1u64 << 40),
            weeks in 0u64..2_000,
        ) {
            let end = ve_end_for_weeks(t, weeks).expect("no overflow in range");
            let duration = weeks.wrapping_mul(WEEK_SECS);
            let unrounded = t.wrapping_add(duration);
            assert_eq!(end % WEEK_SECS, 0, "an end is always a week boundary");
            assert!(
                end <= unrounded && unrounded.wrapping_sub(end) < WEEK_SECS,
                "the end rounds down to the latest boundary"
            );
            let on_boundary = week_floor(t);
            assert_eq!(end, on_boundary.wrapping_add(duration), "whole weeks shift the floor");
            assert_eq!(
                ve_end_for_weeks(on_boundary, weeks),
                Ok(on_boundary.wrapping_add(duration)),
                "from a boundary the end is exact"
            );
            assert_eq!(
                ve_end_for_weeks(t, weeks.wrapping_add(1)),
                Ok(end.wrapping_add(WEEK_SECS)),
                "one more week moves the end by exactly one week"
            );
        }

        #[test]
        fn archetype_prop_extension_weeks_valid_for_every_inclusion_time(
            now in 0u64..(1u64 << 40),
            span in 0u64..(4 * WEEK_SECS),
            max_term in 0u64..(300 * WEEK_SECS),
            probe in any::<u64>(),
        ) {
            let deadline = now.wrapping_add(span);
            let weeks = ve_extension_weeks(now, deadline, max_term).expect("valid interval");
            assert_eq!(
                weeks,
                reference_extension_weeks(now, deadline, max_term),
                "must equal the search reference"
            );

            let probe_offset = probe.checked_rem(span.wrapping_add(1)).unwrap_or(0);
            let probe_t = now.wrapping_add(probe_offset);
            let mut checked = binding_times(now, deadline);
            checked.extend([deadline, probe_t]);
            for &t in &checked {
                assert!(
                    accepted_at(t, weeks, max_term),
                    "{weeks} weeks must be accepted at t = {t}"
                );
            }

            let crosses = week_floor(deadline) >= now;
            let binding = if crosses { week_floor(deadline) } else { now };
            let one_more = weeks.wrapping_add(1);
            assert!(
                !accepted_at(binding, one_more, max_term),
                "{one_more} weeks must be refused at the binding time {binding}"
            );
            if crosses {
                assert_eq!(weeks, max_term / WEEK_SECS, "a crossing interval gives ⌊max_term / W⌋");
            } else {
                assert_eq!(
                    Ok(weeks),
                    ve_extension_weeks(now, now, max_term),
                    "an interval inside one week gives the value at now"
                );
            }
        }

        #[test]
        fn archetype_prop_extension_weeks_errors_iff_bad_input(
            now in any::<u64>(),
            deadline in any::<u64>(),
            max_term in any::<u64>(),
        ) {
            let result = ve_extension_weeks(now, deadline, max_term);
            if deadline < now {
                assert_eq!(result, Err(KernelMathError::InvalidInput));
            } else if deadline.checked_add(max_term).is_none() {
                assert_eq!(result, Err(KernelMathError::Overflow));
            } else {
                let weeks = result.expect("in-range inputs succeed");
                let budget = min_week_offset(now, deadline).checked_add(max_term);
                assert_eq!(Some(weeks), budget.map(|b| b / WEEK_SECS));
                for t in [now, deadline] {
                    assert!(
                        accepted_at(t, weeks, max_term),
                        "{weeks} weeks must be accepted at t = {t}"
                    );
                }
            }
        }

        // At the top of the `u64` range: `now` lies `weeks_back` weeks below the last week
        // boundary at any offset into its week, and `deadline + max_term` ends `gap` below
        // `u64::MAX`, so the accepted count reaches exactly that last boundary. An end computed
        // from the unrounded `t + weeks·W` would overflow there whenever `t mod W > u64::MAX mod W`.
        #[test]
        fn archetype_prop_extension_weeks_composes_at_the_u64_edge(
            weeks_back in 1u64..300,
            offset in 0u64..WEEK_SECS,
            span in 0u64..64,
            gap in 0u64..64,
        ) {
            let now = week_floor(u64::MAX)
                .wrapping_sub(weeks_back.wrapping_mul(WEEK_SECS))
                .wrapping_add(offset);
            let deadline = now.wrapping_add(span);
            let max_term = u64::MAX.wrapping_sub(gap).wrapping_sub(deadline);
            let weeks = ve_extension_weeks(now, deadline, max_term).expect("the limit fits");
            let mut checked = binding_times(now, deadline);
            checked.push(deadline);
            for &t in &checked {
                assert!(
                    accepted_at(t, weeks, max_term),
                    "{weeks} weeks must give an end that fits and is accepted at t = {t}"
                );
            }
        }

        #[test]
        fn archetype_prop_extension_weeks_shrinks_as_the_deadline_grows(
            now in 0u64..(1u64 << 40),
            span in 0u64..(4 * WEEK_SECS),
            extra in 0u64..(4 * WEEK_SECS),
            max_term in 0u64..(300 * WEEK_SECS),
        ) {
            let near_deadline = now.wrapping_add(span);
            let far_deadline = near_deadline.wrapping_add(extra);
            let near = ve_extension_weeks(now, near_deadline, max_term).expect("valid");
            let far = ve_extension_weeks(now, far_deadline, max_term).expect("valid");
            assert!(far <= near, "a later deadline can only constrain the week count");
        }
    }
}
