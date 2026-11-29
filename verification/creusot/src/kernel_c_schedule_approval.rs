//! Kernel C — DAG Topological Acyclicity Certificate & Approval Gate (`SPEC-04 §5`).
//!
//! Mirrors `crates/hpm-kernel/src/schedule_and_approval.rs` with complete Pearlite contracts
//! (`#[ensures]`, `#[invariant]`, `#[variant]`, `#[predicate]`) and ZERO `#[trusted]` escapes
//! (`ACCT-004`, `FC-01`, `FC-07`).

use creusot_contracts::prelude::*;

/// Availability status of any `AfterReceipt` dependency required by a candidate execution bundle.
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

/// Predicate asserting the first `limit` edges are in-bounds and strictly rank-increasing.
#[logic(open)]
pub fn edges_strictly_ranked(edges: Seq<(u32, u32)>, rank: Seq<u32>, limit: Int) -> bool {
    pearlite! {
        forall<k: Int> 0 <= k && k < limit ==>
            edges[k].0@ < rank.len()
            && edges[k].1@ < rank.len()
            && rank[edges[k].0@]@ < rank[edges[k].1@]@
    }
}

/// Predicate specifying exact `FC-01` + `FC-07` authorization requirements.
#[logic(open)]
pub fn approval_authorized_spec(
    candidate_exec_id: [u8; 32],
    approved_exec_id: [u8; 32],
    now_secs: u64,
    expires_at_secs: u64,
    receipt_gate: ReceiptGate,
) -> bool {
    pearlite! {
        candidate_exec_id == approved_exec_id
        && now_secs@ <= expires_at_secs@
        && receipt_gate != ReceiptGate::Pending
    }
}

/// Verifies that a proposed topological rank assignment proves strict acyclicity across all DAG
/// edges: `forall (u, v) in edges: u < rank.len() && v < rank.len() && rank[u] < rank[v]`.
#[ensures(result == edges_strictly_ranked(edges@, rank@, edges@.len()))]
#[must_use]
pub fn verify_topo_order(edges: &[(u32, u32)], rank: &[u32]) -> bool {
    let mut i: usize = 0;

    #[invariant(i@ <= edges@.len())]
    #[invariant(edges_strictly_ranked(edges@, rank@, i@))]
    #[variant(edges@.len() - i@)]
    while i < edges.len() {
        let Some(&(from, to)) = edges.get(i) else {
            return false;
        };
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
        i += 1;
    }
    true
}

/// Evaluates whether a candidate execution bundle is authorized for broadcast, returning the exact
/// rejection reason on failure (`FC-01` & `FC-07`).
#[ensures(match result {
    ApprovalCheckResult::Approved => approval_authorized_spec(
        candidate_exec_id,
        approved_exec_id,
        now_secs,
        expires_at_secs,
        receipt_gate,
    ),
    ApprovalCheckResult::DigestMismatch => candidate_exec_id != approved_exec_id,
    ApprovalCheckResult::Expired =>
        candidate_exec_id == approved_exec_id && now_secs@ > expires_at_secs@,
    ApprovalCheckResult::PendingReceipt =>
        candidate_exec_id == approved_exec_id
        && now_secs@ <= expires_at_secs@
        && receipt_gate == ReceiptGate::Pending,
})]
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
#[ensures(result == approval_authorized_spec(
    candidate_exec_id,
    approved_exec_id,
    now_secs,
    expires_at_secs,
    receipt_gate,
))]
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
