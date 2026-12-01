//! Sorted-pair Keccak Merkle proof verification shared by on-chain integrations.

use alloy_primitives::{B256, keccak256};

/// Hashes the two nodes in lexicographic byte order.
#[must_use]
pub fn hash_sorted_pair(a: B256, b: B256) -> B256 {
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    let mut pair = [0_u8; 64];
    let (left_bytes, right_bytes) = pair.split_at_mut(32);
    left_bytes.copy_from_slice(left.as_slice());
    right_bytes.copy_from_slice(right.as_slice());
    keccak256(pair)
}

/// Reconstructs a sorted-pair root from a leaf and its siblings in leaf-to-root order.
#[must_use]
pub fn compute_merkle_root_from_proof(leaf: B256, proof: &[B256]) -> B256 {
    proof.iter().copied().fold(leaf, hash_sorted_pair)
}

/// Checks that a sorted-pair proof reconstructs the expected root.
#[must_use]
pub fn verify_merkle_proof(leaf: B256, proof: &[B256], expected_root: B256) -> bool {
    compute_merkle_root_from_proof(leaf, proof) == expected_root
}
