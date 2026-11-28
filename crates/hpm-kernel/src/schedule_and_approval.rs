//! DAG topological acyclicity certificate and `ExecutionId` + receipt-gate approval validator.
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
    use super::{
        ApprovalCheckResult, ReceiptGate, evaluate_approval_gate, verify_approval_gate,
        verify_topo_order,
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
}
