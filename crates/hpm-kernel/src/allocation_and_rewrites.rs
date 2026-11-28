//! Allocation conservation, anti-double-counting tree NAV aggregation, and flow-rewrite validation.
//!
//! Pure, allocation-free routines matching `SPEC-04 §5` Kernel B & Kernel C netting contracts.

use crate::fixed_point::{KernelMathError, Rounding, checked_mul_div_u128};

/// Distinguishes outermost actually held custody roots from decomposed inner look-through layers.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed accounting custody-node classification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodyNodeMode {
    /// Held outermost receipt or unconsumed residual counted toward portfolio NAV.
    Held,
    /// Decomposed underlying exposure layer; MUST NEVER be summed into held portfolio NAV.
    LookThroughOnly,
}

/// Flat node representation for nested position-tree NAV aggregation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlatTreeNode {
    /// Node net asset value in smallest units of `base_currency`.
    pub nav_base: u128,
    /// Whether this layer is held or look-through decomposition only.
    pub custody_mode: CustodyNodeMode,
}

/// Result of cancelling opposing token supply and demand within a single custody domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NettingResult {
    /// Amount netted internally at zero DEX fee (`min(supply, demand)`).
    pub netted: u128,
    /// Residual external supply (`supply - netted`).
    pub remaining_supply: u128,
    /// Residual external demand (`demand - netted`).
    pub remaining_demand: u128,
}

/// Verifies that `sum(attributions) <= observed_claim` and returns the exact non-negative
/// unallocated residual `observed_claim - sum(attributions)`.
///
/// # Errors
///
/// Returns [`KernelMathError::Overflow`] if summing `attributions` overflows `u128`, or
/// [`KernelMathError::Underflow`] if `sum(attributions) > observed_claim`.
pub fn verify_claim_attribution(
    observed_claim: u128,
    attributions: &[u128],
) -> Result<u128, KernelMathError> {
    let mut total: u128 = 0;
    for &item in attributions {
        total = total.checked_add(item).ok_or(KernelMathError::Overflow)?;
    }
    observed_claim
        .checked_sub(total)
        .ok_or(KernelMathError::Underflow)
}

/// Deterministically allocates `total` pro-rata across `weights` using floor rounding, writing each
/// share into `out` and returning the exact non-negative remainder `total - sum(out)`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidInput`] if `weights.len() != out.len()` or `weights` is empty,
/// [`KernelMathError::DivisionByZero`] if `sum(weights) == 0`, or [`KernelMathError::Overflow`] on
/// weight-sum overflow.
pub fn pro_rata_allocate_u128(
    total: u128,
    weights: &[u128],
    out: &mut [u128],
) -> Result<u128, KernelMathError> {
    if weights.is_empty() || weights.len() != out.len() {
        return Err(KernelMathError::InvalidInput);
    }
    let mut weight_sum: u128 = 0;
    for &w in weights {
        weight_sum = weight_sum.checked_add(w).ok_or(KernelMathError::Overflow)?;
    }
    if weight_sum == 0 {
        return Err(KernelMathError::DivisionByZero);
    }

    let mut allocated: u128 = 0;
    for (&w, slot) in weights.iter().zip(out.iter_mut()) {
        let share = checked_mul_div_u128(total, w, weight_sum, Rounding::Down)?;
        *slot = share;
        allocated = allocated
            .checked_add(share)
            .ok_or(KernelMathError::Overflow)?;
    }

    total
        .checked_sub(allocated)
        .ok_or(KernelMathError::Underflow)
}

/// Sums held portfolio NAV across a flattened nested position tree, strictly excluding
/// [`CustodyNodeMode::LookThroughOnly`] nodes so wrapped layers can never be double-counted.
///
/// # Errors
///
/// Returns [`KernelMathError::Overflow`] if the held NAV sum exceeds `u128::MAX`.
pub fn aggregate_tree_nav(nodes: &[FlatTreeNode]) -> Result<u128, KernelMathError> {
    let mut acc: u128 = 0;
    for node in nodes {
        if node.custody_mode == CustodyNodeMode::Held {
            acc = acc
                .checked_add(node.nav_base)
                .ok_or(KernelMathError::Overflow)?;
        }
    }
    Ok(acc)
}

/// Maximally nets opposing supply and demand while preserving raw-unit conservation.
///
/// Postconditions:
/// - `netted == min(supply, demand)`
/// - `remaining_supply + netted == supply`
/// - `remaining_demand + netted == demand`
/// - `remaining_supply == 0 || remaining_demand == 0`
#[must_use]
pub const fn net_opposing_flows(supply: u128, demand: u128) -> NettingResult {
    if supply <= demand {
        NettingResult {
            netted: supply,
            remaining_supply: 0,
            remaining_demand: demand.wrapping_sub(supply),
        }
    } else {
        NettingResult {
            netted: demand,
            remaining_supply: supply.wrapping_sub(demand),
            remaining_demand: 0,
        }
    }
}

/// Validates a multi-position flow-graph rewrite witness (`SPEC-02 §2.2`, `FLOW-002`):
/// 1. Signed raw-unit conservation:
///    `sum(external_in) + sum(position_outflows) == sum(external_out) + sum(position_inflows)`
///    (rearranged purely over unsigned `u128` to prevent negative wrap!).
/// 2. Individual child fairness: every child's allocated output satisfies
///    `child_outputs[i] >= child_mins[i]` (never just the aggregate sum!).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidInput`] if `child_outputs.len() != child_mins.len()`, if
/// conservation fails, or if any child receives less than its guaranteed minimum; returns
/// [`KernelMathError::Overflow`] if any sum overflows `u128`.
pub fn verify_flow_rewrite(
    external_in: &[u128],
    external_out: &[u128],
    position_inflows: &[u128],
    position_outflows: &[u128],
    child_outputs: &[u128],
    child_mins: &[u128],
) -> Result<(), KernelMathError> {
    if child_outputs.len() != child_mins.len() {
        return Err(KernelMathError::InvalidInput);
    }

    let mut lhs: u128 = 0;
    for &v in external_in {
        lhs = lhs.checked_add(v).ok_or(KernelMathError::Overflow)?;
    }
    for &v in position_outflows {
        lhs = lhs.checked_add(v).ok_or(KernelMathError::Overflow)?;
    }

    let mut rhs: u128 = 0;
    for &v in external_out {
        rhs = rhs.checked_add(v).ok_or(KernelMathError::Overflow)?;
    }
    for &v in position_inflows {
        rhs = rhs.checked_add(v).ok_or(KernelMathError::Overflow)?;
    }

    if lhs != rhs {
        return Err(KernelMathError::InvalidInput);
    }

    for (&actual, &minimum) in child_outputs.iter().zip(child_mins.iter()) {
        if actual < minimum {
            return Err(KernelMathError::Underflow);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, proptest};

    use super::{
        CustodyNodeMode, FlatTreeNode, KernelMathError, aggregate_tree_nav, net_opposing_flows,
        pro_rata_allocate_u128, verify_claim_attribution, verify_flow_rewrite,
    };

    #[test]
    fn attribution_and_pro_rata_conservation() {
        assert_eq!(verify_claim_attribution(1_000, &[400, 350, 200]), Ok(50));
        assert_eq!(
            verify_claim_attribution(1_000, &[600, 500]),
            Err(KernelMathError::Underflow)
        );

        let mut out = [0u128; 3];
        let rem = pro_rata_allocate_u128(100, &[1, 1, 1], &mut out).unwrap();
        assert_eq!(out, [33, 33, 33]);
        assert_eq!(rem, 1);
        assert_eq!(verify_claim_attribution(100, &out), Ok(1));
    }

    #[test]
    fn nested_tree_nav_excludes_look_through_layers() {
        let nodes = [
            // Layer 0 WETH, Layer 1 wstETH, Layer 2 Aero CLM (look-through only)
            FlatTreeNode {
                nav_base: 10_000,
                custody_mode: CustodyNodeMode::LookThroughOnly,
            },
            FlatTreeNode {
                nav_base: 10_000,
                custody_mode: CustodyNodeMode::LookThroughOnly,
            },
            FlatTreeNode {
                nav_base: 10_000,
                custody_mode: CustodyNodeMode::LookThroughOnly,
            },
            // Layer 3 held Pendle LP + unconsumed wallet dust
            FlatTreeNode {
                nav_base: 9_850,
                custody_mode: CustodyNodeMode::Held,
            },
            FlatTreeNode {
                nav_base: 150,
                custody_mode: CustodyNodeMode::Held,
            },
        ];
        assert_eq!(aggregate_tree_nav(&nodes), Ok(10_000));
    }

    #[test]
    fn flow_rewrite_enforces_conservation_and_child_minimums() {
        // Position A supplies 50_000, Position B demands 35_000, external net sells 15_000.
        // external_in (0) + position_outflows (50_000) == external_out (15_000) + position_inflows (35_000)
        assert_eq!(
            verify_flow_rewrite(
                &[],
                &[15_000],
                &[35_000],
                &[50_000],
                &[35_000, 15_000],
                &[35_000, 14_900]
            ),
            Ok(())
        );
        // Cross-subsidy violation: child 1 falls below min despite valid sum.
        assert_eq!(
            verify_flow_rewrite(
                &[],
                &[15_000],
                &[35_000],
                &[50_000],
                &[35_100, 14_900],
                &[35_000, 15_000]
            ),
            Err(KernelMathError::Underflow)
        );
        // Conservation violation.
        assert_eq!(
            verify_flow_rewrite(&[], &[14_999], &[35_000], &[50_000], &[35_000], &[35_000]),
            Err(KernelMathError::InvalidInput)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn prop_net_opposing_flows_conservation(supply in any::<u128>(), demand in any::<u128>()) {
            let res = net_opposing_flows(supply, demand);
            assert_eq!(res.netted, supply.min(demand));
            assert_eq!(res.remaining_supply.checked_add(res.netted), Some(supply));
            assert_eq!(res.remaining_demand.checked_add(res.netted), Some(demand));
            assert!(
                res.remaining_supply == 0 || res.remaining_demand == 0,
                "maximal netting must zero at least one side"
            );
        }
    }
}
