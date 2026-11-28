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

/// Closed reward-checkpoint attestation verified by [`verify_netting_rewrite`] (`FC-06`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed FC-06 reward-checkpoint verification ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CheckpointAttestation {
    /// Affected positions have zero onchain reward-checkpoint sensitivity.
    NotSensitive,
    /// Affected positions have checkpoint sensitivity AND carry a non-zero 32-byte cryptographic
    /// commitment proving each affected child's checkpoint is preserved.
    PreservedWithCommitment {
        /// Non-zero 32-byte commitment binding checkpoint preservation evidence for all affected
        /// children.
        proof_commitment: [u8; 32],
    },
    /// At least one affected position requires an onchain checkpoint without preservation evidence.
    Unpreserved,
}

/// Authenticated before/after ledger input validated by [`verify_netting_rewrite`] (`FC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewriteProofInput<'a> {
    /// Claimed internally netted quantity (must be `> 0` and equal exact pre-to-post reductions).
    pub netted_amount: u128,
    /// Pre-rewrite gross supply obligations extracted from authenticated graph nodes.
    pub pre_supply: &'a [u128],
    /// Pre-rewrite gross demand obligations extracted from authenticated graph nodes.
    pub pre_demand: &'a [u128],
    /// Post-rewrite residual external supply obligations remaining after netting.
    pub post_external_out: &'a [u128],
    /// Post-rewrite residual external demand obligations remaining after netting.
    pub post_external_in: &'a [u128],
    /// Realized output allocated to each participating child after the rewrite.
    pub child_outputs: &'a [u128],
    /// Individual guaranteed minimum output for each participating child.
    pub child_mins: &'a [u128],
    /// Non-zero 32-byte commitment binding the shared custody domain and entitlement class.
    pub entitlement_commitment: [u8; 32],
    /// Verified reward-checkpoint attestation across all affected children.
    pub checkpoint: CheckpointAttestation,
}

fn checked_sum_u128(values: &[u128]) -> Result<u128, KernelMathError> {
    let mut total: u128 = 0;
    for &v in values {
        total = total.checked_add(v).ok_or(KernelMathError::Overflow)?;
    }
    Ok(total)
}

/// Validates a multi-position flow-graph rewrite witness (`SPEC-02 §2.2`, `FLOW-002`):
/// 1. Non-degenerate ledger: rejects empty ledgers, zero total flow, and empty child lists.
/// 2. Signed raw-unit conservation:
///    `sum(external_in) + sum(position_outflows) == sum(external_out) + sum(position_inflows)`
///    (rearranged purely over unsigned `u128` to prevent negative wrap!).
/// 3. Individual child fairness: every child's allocated output satisfies
///    `child_outputs[i] >= child_mins[i]` (never just the aggregate sum!).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidInput`] if ledgers are empty or zero-flow, if
/// `child_outputs.is_empty()`, if `child_outputs.len() != child_mins.len()`, or if conservation
/// fails; returns [`KernelMathError::Underflow`] if any child receives less than its guaranteed
/// minimum; returns [`KernelMathError::Overflow`] if any sum overflows `u128`.
pub fn verify_flow_rewrite(
    external_in: &[u128],
    external_out: &[u128],
    position_inflows: &[u128],
    position_outflows: &[u128],
    child_outputs: &[u128],
    child_mins: &[u128],
) -> Result<(), KernelMathError> {
    if child_outputs.is_empty()
        || child_outputs.len() != child_mins.len()
        || (position_inflows.is_empty() && position_outflows.is_empty())
    {
        return Err(KernelMathError::InvalidInput);
    }

    let ext_in_sum = checked_sum_u128(external_in)?;
    let pos_out_sum = checked_sum_u128(position_outflows)?;
    let lhs = ext_in_sum
        .checked_add(pos_out_sum)
        .ok_or(KernelMathError::Overflow)?;

    let ext_out_sum = checked_sum_u128(external_out)?;
    let pos_in_sum = checked_sum_u128(position_inflows)?;
    let rhs = ext_out_sum
        .checked_add(pos_in_sum)
        .ok_or(KernelMathError::Overflow)?;

    if lhs == 0 || lhs != rhs {
        return Err(KernelMathError::InvalidInput);
    }

    for (&actual, &minimum) in child_outputs.iter().zip(child_mins.iter()) {
        if actual < minimum {
            return Err(KernelMathError::Underflow);
        }
    }

    Ok(())
}

/// Validates a complete `FC-06` opposing-flow netting witness against authenticated ledgers.
///
/// Enforces:
/// 1. Rejects zero `netted_amount`, empty before ledgers, or empty/mismatched child arrays.
/// 2. Rejects zero/unbound `entitlement_commitment` and unpreserved or zero-commitment
///    [`CheckpointAttestation`].
/// 3. Verifies exact pre-to-post balance reductions:
///    - `sum(pre_supply) - sum(post_external_out) == netted_amount`
///    - `sum(pre_demand) - sum(post_external_in) == netted_amount`
/// 4. Verifies raw-unit conservation via [`verify_flow_rewrite`] and validates that realized
///    `child_outputs` are non-zero, do not exceed total pre-rewrite obligations, and satisfy every
///    child's individual minimum (`child_outputs[i] >= child_mins[i]`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidInput`] on degenerate ledgers, mismatched reductions, unbound
/// entitlement/checkpoint commitments, or over-allocated outputs; [`KernelMathError::Underflow`]
/// if any child output falls below its minimum or post exceeds pre; [`KernelMathError::Overflow`]
/// if any sum overflows `u128`.
pub fn verify_netting_rewrite(input: &RewriteProofInput<'_>) -> Result<(), KernelMathError> {
    if input.netted_amount == 0
        || input.pre_supply.is_empty()
        || input.pre_demand.is_empty()
        || input.child_outputs.is_empty()
        || input.child_outputs.len() != input.child_mins.len()
    {
        return Err(KernelMathError::InvalidInput);
    }

    if input.entitlement_commitment == [0u8; 32] {
        return Err(KernelMathError::InvalidInput);
    }

    match input.checkpoint {
        CheckpointAttestation::NotSensitive => {}
        CheckpointAttestation::PreservedWithCommitment { proof_commitment } => {
            if proof_commitment == [0u8; 32] {
                return Err(KernelMathError::InvalidInput);
            }
        }
        CheckpointAttestation::Unpreserved => {
            return Err(KernelMathError::InvalidInput);
        }
    }

    let total_pre_supply = checked_sum_u128(input.pre_supply)?;
    let total_pre_demand = checked_sum_u128(input.pre_demand)?;
    let total_post_out = checked_sum_u128(input.post_external_out)?;
    let total_post_in = checked_sum_u128(input.post_external_in)?;

    if total_pre_supply == 0 || total_pre_demand == 0 {
        return Err(KernelMathError::InvalidInput);
    }

    let supply_reduction = total_pre_supply
        .checked_sub(total_post_out)
        .ok_or(KernelMathError::Underflow)?;
    let demand_reduction = total_pre_demand
        .checked_sub(total_post_in)
        .ok_or(KernelMathError::Underflow)?;

    if supply_reduction != input.netted_amount || demand_reduction != input.netted_amount {
        return Err(KernelMathError::InvalidInput);
    }

    let total_child_outputs = checked_sum_u128(input.child_outputs)?;
    let total_pre_obligations = total_pre_supply
        .checked_add(total_pre_demand)
        .ok_or(KernelMathError::Overflow)?;
    if total_child_outputs == 0 || total_child_outputs > total_pre_obligations {
        return Err(KernelMathError::InvalidInput);
    }

    verify_flow_rewrite(
        input.post_external_in,
        input.post_external_out,
        input.pre_demand,
        input.pre_supply,
        input.child_outputs,
        input.child_mins,
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, proptest};

    use super::{
        CheckpointAttestation, CustodyNodeMode, FlatTreeNode, KernelMathError, RewriteProofInput,
        aggregate_tree_nav, net_opposing_flows, pro_rata_allocate_u128, verify_claim_attribution,
        verify_flow_rewrite, verify_netting_rewrite,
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
        // Degenerate empty ledgers MUST fail closed!
        assert_eq!(
            verify_flow_rewrite(&[], &[], &[], &[], &[], &[]),
            Err(KernelMathError::InvalidInput)
        );
        assert_eq!(
            verify_flow_rewrite(&[], &[], &[0], &[0], &[0], &[0]),
            Err(KernelMathError::InvalidInput)
        );
    }

    #[test]
    fn fc06_netting_rewrite_rejects_degenerate_and_unbound_witnesses() {
        let ent_commit = [0xABu8; 32];
        let chk_commit = [0xCDu8; 32];

        // Valid authenticated netting: supply 50_000, demand 35_000 -> netted 35_000,
        // remaining external_out 15_000, remaining external_in 0.
        let valid = RewriteProofInput {
            netted_amount: 35_000,
            pre_supply: &[50_000],
            pre_demand: &[35_000],
            post_external_out: &[15_000],
            post_external_in: &[],
            child_outputs: &[50_000, 35_000],
            child_mins: &[49_500, 35_000],
            entitlement_commitment: ent_commit,
            checkpoint: CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: chk_commit,
            },
        };
        assert_eq!(verify_netting_rewrite(&valid), Ok(()));

        // 1. Degenerate witness with empty before/after ledgers claiming netted_amount > 0 MUST fail!
        let empty_ledgers = RewriteProofInput {
            netted_amount: 35_000,
            pre_supply: &[],
            pre_demand: &[],
            post_external_out: &[],
            post_external_in: &[],
            child_outputs: &[35_000],
            child_mins: &[35_000],
            entitlement_commitment: ent_commit,
            checkpoint: CheckpointAttestation::NotSensitive,
        };
        assert_eq!(
            verify_netting_rewrite(&empty_ledgers),
            Err(KernelMathError::InvalidInput)
        );

        // 2. Claimed netted_amount disagrees with actual pre-to-post reduction -> REJECT!
        let wrong_netted = RewriteProofInput {
            netted_amount: 34_000,
            ..valid
        };
        assert_eq!(
            verify_netting_rewrite(&wrong_netted),
            Err(KernelMathError::InvalidInput)
        );

        // 3. Unbound zero entitlement commitment -> REJECT!
        let zero_ent = RewriteProofInput {
            entitlement_commitment: [0u8; 32],
            ..valid
        };
        assert_eq!(
            verify_netting_rewrite(&zero_ent),
            Err(KernelMathError::InvalidInput)
        );

        // 4. Unpreserved or zero-commitment checkpoint tag -> REJECT!
        let unpreserved_chk = RewriteProofInput {
            checkpoint: CheckpointAttestation::Unpreserved,
            ..valid
        };
        assert_eq!(
            verify_netting_rewrite(&unpreserved_chk),
            Err(KernelMathError::InvalidInput)
        );
        let zero_chk = RewriteProofInput {
            checkpoint: CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: [0u8; 32],
            },
            ..valid
        };
        assert_eq!(
            verify_netting_rewrite(&zero_chk),
            Err(KernelMathError::InvalidInput)
        );

        // 5. Over-allocated child outputs exceeding total pre obligations -> REJECT!
        let inflated_children = RewriteProofInput {
            child_outputs: &[50_000, 35_001],
            ..valid
        };
        assert_eq!(
            verify_netting_rewrite(&inflated_children),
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
