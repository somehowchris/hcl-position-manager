//! Kernel B — Allocation Conservation, Nested Tree NAV Aggregation & Flow Rewrites (`SPEC-04 §5`).
//!
//! Mirrors `crates/hpm-kernel/src/allocation_and_rewrites.rs` with complete Pearlite contracts
//! (`#[requires]`, `#[ensures]`, `#[invariant]`, `#[variant]`, `#[logic]`, `#[predicate]`) and
//! ZERO `#[trusted]` escapes (`ACCT-004`, `FLOW-002`, `FC-06`).

use creusot_contracts::prelude::*;

use crate::kernel_a_fixed_point_guards::{KernelMathError, Rounding, checked_mul_div_u128};

/// Distinguishes outermost actually held custody roots from decomposed inner look-through layers.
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

/// Closed reward-checkpoint attestation verified by [`verify_netting_rewrite`] (`FC-06`).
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

/// Unbounded mathematical sum of a sequence of `u128` values.
#[logic(open)]
#[variant(slice.len())]
pub fn sum_seq(slice: Seq<u128>) -> Int {
    pearlite! {
        if slice.len() == 0 {
            0
        } else {
            slice[0]@ + sum_seq(slice.subsequence(1, slice.len()))
        }
    }
}

/// Unbounded held-only NAV specification: strictly ignores `LookThroughOnly` nodes.
#[logic(open)]
#[variant(nodes.len())]
pub fn held_nav_spec(nodes: Seq<FlatTreeNode>) -> Int {
    pearlite! {
        if nodes.len() == 0 {
            0
        } else {
            let head = match nodes[0].custody_mode {
                CustodyNodeMode::Held => nodes[0].nav_base@,
                CustodyNodeMode::LookThroughOnly => 0,
            };
            head + held_nav_spec(nodes.subsequence(1, nodes.len()))
        }
    }
}

/// Predicate asserting every participating child meets its individual guaranteed minimum.
#[logic(open)]
pub fn all_children_meet_min(outputs: Seq<u128>, mins: Seq<u128>, limit: Int) -> bool {
    pearlite! {
        forall<k: Int> 0 <= k && k < limit ==> outputs[k]@ >= mins[k]@
    }
}

/// Predicate asserting a 32-byte commitment is strictly non-zero.
#[logic(open)]
pub fn is_nonzero_commitment(bytes: [u8; 32]) -> bool {
    pearlite! { bytes != [0u8; 32] }
}

/// Predicate asserting a [`CheckpointAttestation`] satisfies `FC-06`.
#[logic(open)]
pub fn checkpoint_preserved(att: CheckpointAttestation) -> bool {
    pearlite! {
        match att {
            CheckpointAttestation::NotSensitive => true,
            CheckpointAttestation::PreservedWithCommitment { proof_commitment } =>
                is_nonzero_commitment(proof_commitment),
            CheckpointAttestation::Unpreserved => false,
        }
    }
}

/// Helper: checked `u128` slice sum with exact prefix invariant.
#[ensures(match result {
    Ok(total) => total@ == sum_seq(values@),
    Err(KernelMathError::Overflow) => sum_seq(values@) > u128::MAX@,
    Err(_) => false,
})]
fn checked_sum_u128(values: &[u128]) -> Result<u128, KernelMathError> {
    let mut total: u128 = 0;
    let mut i: usize = 0;

    #[invariant(i@ <= values@.len())]
    #[invariant(total@ == sum_seq(values@.subsequence(0, i@)))]
    #[variant(values@.len() - i@)]
    while i < values.len() {
        let Some(&v) = values.get(i) else {
            return Err(KernelMathError::Overflow);
        };
        total = total.checked_add(v).ok_or(KernelMathError::Overflow)?;
        i += 1;
    }
    Ok(total)
}

/// Verifies `sum(attributions) <= observed_claim` and returns the exact non-negative residual
/// `observed_claim - sum(attributions)` (zero double-counting, zero overflow).
#[ensures(match result {
    Ok(residual) =>
        sum_seq(attributions@) <= u128::MAX@
        && sum_seq(attributions@) <= observed_claim@
        && sum_seq(attributions@) + residual@ == observed_claim@,
    Err(KernelMathError::Overflow) => sum_seq(attributions@) > u128::MAX@,
    Err(KernelMathError::Underflow) =>
        sum_seq(attributions@) <= u128::MAX@
        && sum_seq(attributions@) > observed_claim@,
    Err(_) => false,
})]
pub fn verify_claim_attribution(
    observed_claim: u128,
    attributions: &[u128],
) -> Result<u128, KernelMathError> {
    let mut total: u128 = 0;
    let mut i: usize = 0;

    #[invariant(i@ <= attributions@.len())]
    #[invariant(total@ == sum_seq(attributions@.subsequence(0, i@)))]
    #[variant(attributions@.len() - i@)]
    while i < attributions.len() {
        let Some(&item) = attributions.get(i) else {
            return Err(KernelMathError::Overflow);
        };
        total = total.checked_add(item).ok_or(KernelMathError::Overflow)?;
        i += 1;
    }
    observed_claim
        .checked_sub(total)
        .ok_or(KernelMathError::Underflow)
}

/// Deterministically allocates `total` pro-rata across `weights` using floor rounding, writing each
/// share into `out` and returning the exact non-negative remainder `total - sum(out)`.
#[ensures((^out)@.len() == out@.len())]
#[ensures(match result {
    Ok(residual) =>
        weights@.len() > 0
        && weights@.len() == out@.len()
        && sum_seq(weights@) > 0
        && sum_seq(weights@) <= u128::MAX@
        && sum_seq((^out)@) + residual@ == total@
        && 0 <= residual@
        && residual@ < weights@.len()
        && forall<k: Int> 0 <= k && k < weights@.len() ==>
            (^out)@[k]@ * sum_seq(weights@) <= total@ * weights@[k]@
            && total@ * weights@[k]@ < ((^out)@[k]@ + 1) * sum_seq(weights@),
    Err(KernelMathError::InvalidInput) => weights@.len() == 0 || weights@.len() != out@.len(),
    Err(KernelMathError::DivisionByZero) =>
        weights@.len() > 0 && weights@.len() == out@.len() && sum_seq(weights@) == 0,
    Err(KernelMathError::Overflow) => sum_seq(weights@) > u128::MAX@,
    Err(_) => false,
})]
pub fn pro_rata_allocate_u128(
    total: u128,
    weights: &[u128],
    out: &mut [u128],
) -> Result<u128, KernelMathError> {
    if weights.is_empty() || weights.len() != out.len() {
        return Err(KernelMathError::InvalidInput);
    }
    let mut weight_sum: u128 = 0;
    let mut w_idx: usize = 0;

    #[invariant(w_idx@ <= weights@.len())]
    #[invariant(weight_sum@ == sum_seq(weights@.subsequence(0, w_idx@)))]
    #[variant(weights@.len() - w_idx@)]
    while w_idx < weights.len() {
        let Some(&w) = weights.get(w_idx) else {
            return Err(KernelMathError::Overflow);
        };
        weight_sum = weight_sum.checked_add(w).ok_or(KernelMathError::Overflow)?;
        w_idx += 1;
    }
    if weight_sum == 0 {
        return Err(KernelMathError::DivisionByZero);
    }

    let mut allocated: u128 = 0;
    let mut i: usize = 0;

    #[invariant(i@ <= weights@.len())]
    #[invariant(out@.len() == weights@.len())]
    #[invariant(allocated@ == sum_seq(out@.subsequence(0, i@)))]
    #[invariant(allocated@ * weight_sum@ <= total@ * sum_seq(weights@.subsequence(0, i@)))]
    #[invariant(total@ * sum_seq(weights@.subsequence(0, i@)) - allocated@ * weight_sum@ <= i@ * (weight_sum@ - 1))]
    #[invariant(forall<k: Int> 0 <= k && k < i@ ==>
        out@[k]@ * weight_sum@ <= total@ * weights@[k]@
        && total@ * weights@[k]@ < (out@[k]@ + 1) * weight_sum@)]
    #[variant(weights@.len() - i@)]
    while i < weights.len() {
        let Some(&w) = weights.get(i) else {
            return Err(KernelMathError::InvalidInput);
        };
        let Some(slot) = out.get_mut(i) else {
            return Err(KernelMathError::InvalidInput);
        };
        let share = checked_mul_div_u128(total, w, weight_sum, Rounding::Down)?;
        *slot = share;
        allocated = allocated
            .checked_add(share)
            .ok_or(KernelMathError::Overflow)?;
        i += 1;
    }

    total
        .checked_sub(allocated)
        .ok_or(KernelMathError::Underflow)
}

/// Sums held portfolio NAV across a flattened nested position tree, strictly excluding
/// [`CustodyNodeMode::LookThroughOnly`] nodes so wrapped layers can never be double-counted.
#[ensures(match result {
    Ok(nav) => nav@ == held_nav_spec(nodes@),
    Err(KernelMathError::Overflow) => held_nav_spec(nodes@) > u128::MAX@,
    Err(_) => false,
})]
pub fn aggregate_tree_nav(nodes: &[FlatTreeNode]) -> Result<u128, KernelMathError> {
    let mut acc: u128 = 0;
    let mut i: usize = 0;

    #[invariant(i@ <= nodes@.len())]
    #[invariant(acc@ == held_nav_spec(nodes@.subsequence(0, i@)))]
    #[variant(nodes@.len() - i@)]
    while i < nodes.len() {
        let Some(node) = nodes.get(i) else {
            return Err(KernelMathError::Overflow);
        };
        if node.custody_mode == CustodyNodeMode::Held {
            acc = acc
                .checked_add(node.nav_base)
                .ok_or(KernelMathError::Overflow)?;
        }
        i += 1;
    }
    Ok(acc)
}

/// Maximally nets opposing supply and demand while preserving exact raw-unit conservation.
#[ensures(result.netted@ == if supply@ <= demand@ { supply@ } else { demand@ })]
#[ensures(result.remaining_supply@ + result.netted@ == supply@)]
#[ensures(result.remaining_demand@ + result.netted@ == demand@)]
#[ensures(result.remaining_supply@ == 0 || result.remaining_demand@ == 0)]
#[ensures(result.remaining_supply@ - result.remaining_demand@ == supply@ - demand@)]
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
/// non-degenerate ledger, exact signed raw-unit conservation, and per-child fairness.
#[ensures(match result {
    Ok(()) =>
        child_outputs@.len() > 0
        && child_outputs@.len() == child_mins@.len()
        && (position_inflows@.len() > 0 || position_outflows@.len() > 0)
        && sum_seq(external_in@) + sum_seq(position_outflows@) > 0
        && sum_seq(external_in@) + sum_seq(position_outflows@) <= u128::MAX@
        && sum_seq(external_in@) + sum_seq(position_outflows@)
            == sum_seq(external_out@) + sum_seq(position_inflows@)
        && all_children_meet_min(child_outputs@, child_mins@, child_outputs@.len()),
    Err(KernelMathError::Underflow) =>
        exists<k: Int> 0 <= k && k < child_outputs@.len() && child_outputs@[k]@ < child_mins@[k]@,
    Err(KernelMathError::Overflow) =>
        sum_seq(external_in@) + sum_seq(position_outflows@) > u128::MAX@
        || sum_seq(external_out@) + sum_seq(position_inflows@) > u128::MAX@,
    Err(KernelMathError::InvalidInput) =>
        child_outputs@.len() == 0
        || child_outputs@.len() != child_mins@.len()
        || (position_inflows@.len() == 0 && position_outflows@.len() == 0)
        || sum_seq(external_in@) + sum_seq(position_outflows@) == 0
        || sum_seq(external_in@) + sum_seq(position_outflows@)
            != sum_seq(external_out@) + sum_seq(position_inflows@),
    Err(_) => false,
})]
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

    let mut i: usize = 0;
    #[invariant(i@ <= child_outputs@.len())]
    #[invariant(all_children_meet_min(child_outputs@, child_mins@, i@))]
    #[variant(child_outputs@.len() - i@)]
    while i < child_outputs.len() {
        let Some(&actual) = child_outputs.get(i) else {
            return Err(KernelMathError::InvalidInput);
        };
        let Some(&minimum) = child_mins.get(i) else {
            return Err(KernelMathError::InvalidInput);
        };
        if actual < minimum {
            return Err(KernelMathError::Underflow);
        }
        i += 1;
    }

    Ok(())
}

/// Validates a complete `FC-06` opposing-flow netting witness against authenticated ledgers.
#[ensures(match result {
    Ok(()) =>
        input.netted_amount@ > 0
        && input.pre_supply@.len() > 0
        && input.pre_demand@.len() > 0
        && input.child_outputs@.len() > 0
        && input.child_outputs@.len() == input.child_mins@.len()
        && is_nonzero_commitment(input.entitlement_commitment)
        && checkpoint_preserved(input.checkpoint)
        && sum_seq(input.pre_supply@) - sum_seq(input.post_external_out@) == input.netted_amount@
        && sum_seq(input.pre_demand@) - sum_seq(input.post_external_in@) == input.netted_amount@
        && sum_seq(input.post_external_in@) + sum_seq(input.pre_supply@)
            == sum_seq(input.post_external_out@) + sum_seq(input.pre_demand@)
        && sum_seq(input.child_outputs@) > 0
        && sum_seq(input.child_outputs@)
            <= sum_seq(input.pre_supply@) + sum_seq(input.pre_demand@)
        && all_children_meet_min(
            input.child_outputs@,
            input.child_mins@,
            input.child_outputs@.len()
        ),
    Err(_) => true,
})]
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
