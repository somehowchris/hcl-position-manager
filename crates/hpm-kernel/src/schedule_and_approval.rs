//! DAG topological acyclicity certificate, `ExecutionId` + receipt-gate approval validator, and
//! gate-block freshness before each signature of an approved plan.
//!
//! Mirrors `SPEC-04 §5` Kernel C contracts with zero boolean parameters (`max-fn-params-bools = 0`).

/// Availability status of any `AfterReceipt` dependency required by a candidate execution bundle.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed receipt-gating state machine ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReceiptGate {
    /// Candidate bundle has no upstream `AfterReceipt` async dependency.
    NotRequired,
    /// Upstream cross-chain bridge or receipt boundary has NOT settled yet (MUST block).
    Pending,
    /// Upstream cross-chain bridge or receipt boundary is RPC-verified and reserved at most once.
    Settled,
}

/// Detailed outcome of evaluating a candidate bundle against its human-approved execution digest.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed approval-gate outcome ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApprovalCheckResult {
    /// Candidate bytes match approved `ExecutionId`, approval is unexpired, and receipt gate passed.
    Approved,
    /// Candidate `ExecutionId` differs from the user-approved `ExecutionId` (`FC-01` violation).
    DigestMismatch,
    /// Approval timestamp has expired (`now_secs > expires_at_secs`).
    Expired,
    /// Upstream `AfterReceipt` dependency is still [`ReceiptGate::Pending`] (`FC-07` violation).
    PendingReceipt,
}

/// Freshness of the gate block pinned before signing the next executable of an approved plan.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed gate-freshness outcome ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GateFreshness {
    /// The gate block is at or after the plan block, and its timestamp is within
    /// `max_gate_age_secs` of the local clock.
    Fresh,
    /// The gate block precedes the plan block, so its state is older than what was approved.
    BeforePlanBlock,
    /// The gate block's timestamp is more than `max_gate_age_secs` away from the local clock:
    /// behind it (an old block), or ahead of it (a lagging clock or a block from the future).
    Stale,
}

/// Verifies that a proposed topological rank assignment proves strict acyclicity across all DAG
/// edges: `forall (u, v) in edges: u < rank.len() && v < rank.len() && rank[u] < rank[v]`.
///
/// Panic-free: all index conversions and slice accesses are bounds-checked.
#[must_use]
pub fn verify_topo_order(edges: &[(u32, u32)], rank: &[u32]) -> bool {
    for &(from, to) in edges {
        let Ok(from_idx) = usize::try_from(from) else {
            return false;
        };
        let Ok(to_idx) = usize::try_from(to) else {
            return false;
        };
        let (Some(&r_from), Some(&r_to)) = (rank.get(from_idx), rank.get(to_idx)) else {
            return false;
        };
        if r_from >= r_to {
            return false;
        }
    }
    true
}

/// Evaluates whether a candidate execution bundle is authorized for broadcast, returning the exact
/// rejection reason on failure.
#[must_use]
pub fn evaluate_approval_gate(
    candidate_exec_id: [u8; 32],
    approved_exec_id: [u8; 32],
    now_secs: u64,
    expires_at_secs: u64,
    receipt_gate: ReceiptGate,
) -> ApprovalCheckResult {
    if candidate_exec_id != approved_exec_id {
        return ApprovalCheckResult::DigestMismatch;
    }
    if now_secs > expires_at_secs {
        return ApprovalCheckResult::Expired;
    }
    if receipt_gate == ReceiptGate::Pending {
        return ApprovalCheckResult::PendingReceipt;
    }
    ApprovalCheckResult::Approved
}

/// Evaluates whether gate block `gate_block` (timestamp `gate_ts`) may gate the next signature of
/// a plan approved at `plan_block`.
///
/// [`GateFreshness::BeforePlanBlock`] if `gate_block < plan_block`; otherwise
/// [`GateFreshness::Stale`] if `|now_secs − gate_ts| > max_gate_age_secs`; otherwise
/// [`GateFreshness::Fresh`]. The bound is symmetric so that clock skew fails closed: a gate
/// timestamp far ahead of a lagging local clock is as untrustworthy as one far behind it.
#[must_use]
pub const fn evaluate_gate_freshness(
    plan_block: u64,
    gate_block: u64,
    gate_ts: u64,
    now_secs: u64,
    max_gate_age_secs: u64,
) -> GateFreshness {
    if gate_block < plan_block {
        return GateFreshness::BeforePlanBlock;
    }
    if now_secs.abs_diff(gate_ts) > max_gate_age_secs {
        return GateFreshness::Stale;
    }
    GateFreshness::Fresh
}

/// Boolean predicate form matching the Pearlite postcondition in `SPEC-04 §5`.
#[must_use]
pub fn verify_approval_gate(
    candidate_exec_id: [u8; 32],
    approved_exec_id: [u8; 32],
    now_secs: u64,
    expires_at_secs: u64,
    receipt_gate: ReceiptGate,
) -> bool {
    evaluate_approval_gate(
        candidate_exec_id,
        approved_exec_id,
        now_secs,
        expires_at_secs,
        receipt_gate,
    ) == ApprovalCheckResult::Approved
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};

    use super::{
        ApprovalCheckResult, GateFreshness, ReceiptGate, evaluate_approval_gate,
        evaluate_gate_freshness, verify_approval_gate, verify_topo_order,
    };

    #[test]
    fn topo_order_accepts_valid_dag_and_rejects_cycles_or_oob() {
        let edges = [(0, 1), (1, 2), (0, 2)];
        assert!(verify_topo_order(&edges, &[0, 1, 2]));
        // Reversed edge violates acyclicity rank
        assert!(!verify_topo_order(&[(0, 1), (1, 0)], &[0, 1]));
        // Self-loop rejected
        assert!(!verify_topo_order(&[(0, 0)], &[0]));
        // Out-of-bounds node rejected safely without panic
        assert!(!verify_topo_order(&[(0, 99)], &[0, 1]));
    }

    #[test]
    fn approval_gate_blocks_mismatch_expiry_and_pending_receipt() {
        let id = [0xAB; 32];
        let other = [0xCD; 32];

        assert!(verify_approval_gate(
            id,
            id,
            100,
            200,
            ReceiptGate::NotRequired
        ));
        assert!(verify_approval_gate(id, id, 200, 200, ReceiptGate::Settled));
        assert_eq!(
            evaluate_approval_gate(other, id, 100, 200, ReceiptGate::Settled),
            ApprovalCheckResult::DigestMismatch
        );
        assert_eq!(
            evaluate_approval_gate(id, id, 201, 200, ReceiptGate::Settled),
            ApprovalCheckResult::Expired
        );
        assert_eq!(
            evaluate_approval_gate(id, id, 100, 200, ReceiptGate::Pending),
            ApprovalCheckResult::PendingReceipt
        );
    }

    #[test]
    fn gate_freshness_edges() {
        const MAX_AGE: u64 = 120;
        let (plan, ts) = (64_184_800u64, 1_793_905_200u64);
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts + MAX_AGE, MAX_AGE),
            GateFreshness::Fresh
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan + 1, ts, ts, MAX_AGE),
            GateFreshness::Fresh
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts + MAX_AGE + 1, MAX_AGE),
            GateFreshness::Stale
        );
        // The plan block bound takes precedence over age.
        assert_eq!(
            evaluate_gate_freshness(plan, plan - 1, ts, ts, MAX_AGE),
            GateFreshness::BeforePlanBlock
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan - 1, ts, ts + MAX_AGE + 1, MAX_AGE),
            GateFreshness::BeforePlanBlock
        );
        // The bound is symmetric: a gate timestamp ahead of a lagging local clock is fresh
        // within the bound and stale beyond it.
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts - 30, MAX_AGE),
            GateFreshness::Fresh
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts - MAX_AGE, MAX_AGE),
            GateFreshness::Fresh
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts - MAX_AGE - 1, MAX_AGE),
            GateFreshness::Stale
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts + 31_536_000, ts, MAX_AGE),
            GateFreshness::Stale
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts, 0),
            GateFreshness::Fresh
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts, ts + 1, 0),
            GateFreshness::Stale
        );
        assert_eq!(
            evaluate_gate_freshness(plan, plan, ts + 1, ts, 0),
            GateFreshness::Stale
        );
        assert_eq!(
            evaluate_gate_freshness(0, u64::MAX, 0, u64::MAX, u64::MAX),
            GateFreshness::Fresh
        );
        assert_eq!(
            evaluate_gate_freshness(0, u64::MAX, u64::MAX, 0, u64::MAX - 1),
            GateFreshness::Stale
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn gate_freshness_matches_signed_age_reference(
            plan_block in any::<u64>(),
            gate_block in any::<u64>(),
            gate_ts in any::<u64>(),
            now_secs in any::<u64>(),
            max_gate_age_secs in any::<u64>(),
        ) {
            let age = i128::from(now_secs)
                .checked_sub(i128::from(gate_ts))
                .unwrap();
            let expected = if gate_block < plan_block {
                GateFreshness::BeforePlanBlock
            } else if age.unsigned_abs() > u128::from(max_gate_age_secs) {
                GateFreshness::Stale
            } else {
                GateFreshness::Fresh
            };
            prop_assert_eq!(
                evaluate_gate_freshness(plan_block, gate_block, gate_ts, now_secs, max_gate_age_secs),
                expected
            );
        }

        #[test]
        fn gate_freshness_band_is_symmetric_around_the_clock(
            plan_block in any::<u64>(),
            gate_ts in 1_000u64..=(u64::MAX - 1_000),
            skew in -300i64..=300,
            max_gate_age_secs in 0u64..=200,
        ) {
            // The local clock reads `gate_ts + skew`: fresh iff the skew is within the bound.
            let now_secs = gate_ts.checked_add_signed(skew).unwrap();
            let expected = if skew.unsigned_abs() > max_gate_age_secs {
                GateFreshness::Stale
            } else {
                GateFreshness::Fresh
            };
            prop_assert_eq!(
                evaluate_gate_freshness(plan_block, plan_block, gate_ts, now_secs, max_gate_age_secs),
                expected
            );
        }
    }
}
