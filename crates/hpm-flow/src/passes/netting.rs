//! Pass 2 — Intra-Portfolio Opposing-Flow Netting (`SPEC-02 §2.2`, `FLOW-002`, `FC-06`).
//!
//! Every single netting rewrite is validated through [`hpm_kernel::verify_flow_rewrite`] via an
//! authenticated [`RewriteWitness`] binding actual before/after obligation balances, entitlement,
//! and non-zero per-child checkpoint preservation proofs. Opposing flows with distinct share
//! minima, incompatible entitlements, or unverified reward checkpoints are NEVER blindly netted.

use std::collections::{BTreeMap, VecDeque};

use alloy_primitives::B256;
use hpm_domain::{
    AssetId, Chain, DependencyKind, DiagCode, Diagnostic, GraphIdx, NettedFlowRecord, NodeStateDto,
    PositionId, Severity,
};
use hpm_kernel::{
    CheckpointAttestation, RewriteProofInput, Rounding, apply_bps_u128, checked_mul_div_u128,
    net_opposing_flows, verify_netting_rewrite,
};

use crate::dag::{
    CheckpointInvarianceProof, CheckpointSensitivity, EntitlementClass, FlowDagArena,
    FlowDirection, FlowGraphEdge, FlowNodePayload, FlowVertex, MakinaLockStatus,
    ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::{
    AvailabilityKey, CustodyKeyRef, FlowPlannerConfig, OptimizationAccumulator, RewriteWitness,
    TopologyChange,
};

/// Estimated EVM gas units saved per netted opposing flow pair (avoids one external DEX swap).
const GAS_SAVED_PER_NETTED_PAIR: u64 = 95_000;

/// Two-variant switch controlling whether [`validate_rewrite_witness_with_mode`] recomputes the
/// canonical BLAKE3 digest (external validation) or skips it when the caller computes the digest
/// once immediately after live verification succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestVerification {
    Verify,
    SkipAlreadyComputed,
}

/// Minimal `Copy` snapshot of the fields mutated by Pass 2 netting (`apply_residual`), eliminating
/// full `FlowVertex::clone()` calls during live verification and rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ObligationSnapshot {
    amount: u128,
    min_child_output: u128,
    entitlement: EntitlementClass,
    checkpoint: CheckpointSensitivity,
    state: NodeStateDto,
}

/// Validates an already-constructed [`RewriteWitness`] against:
/// 1. Strict non-degeneracy (`netted_amount > 0`, non-empty before ledgers, exact pre/post balance
///    conservation matching `before - netted == after` and `external_in/out`);
/// 2. `hpm_kernel::verify_flow_rewrite` conservation & child-minimum floors;
/// 3. `FC-06` checkpoint-preservation rules requiring non-zero per-child proof evidence whenever
///    `RewardCheckpointed` or non-zero `VaultShare` minima apply;
/// 4. Exact canonical BLAKE3 `witness_digest` match over ALL fields.
///
/// # Errors
///
/// Returns [`FlowGraphError::RewriteWitnessRejected`] on any conservation, floor, non-degeneracy,
/// checkpoint-evidence, or digest failure.
pub fn validate_rewrite_witness(witness: &RewriteWitness) -> Result<(), FlowGraphError> {
    validate_rewrite_witness_with_mode(witness, DigestVerification::Verify)
}

fn validate_rewrite_witness_with_mode(
    witness: &RewriteWitness,
    digest_check: DigestVerification,
) -> Result<(), FlowGraphError> {
    validate_witness_non_degeneracy(witness)?;
    validate_witness_fc06_evidence(witness)?;

    let checkpoint = match witness.checkpoint_status {
        CheckpointSensitivity::Insensitive => CheckpointAttestation::NotSensitive,
        CheckpointSensitivity::PreservedByWitness { proof } => {
            CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: proof.canonical_digest().0,
            }
        }
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. } => {
            CheckpointAttestation::Unpreserved
        }
    };
    let proof_input = RewriteProofInput {
        netted_amount: witness.netted_amount,
        pre_supply: &witness.position_outflows,
        pre_demand: &witness.position_inflows,
        post_external_out: &witness.external_out,
        post_external_in: &witness.external_in,
        child_outputs: &witness.child_outputs,
        child_mins: &witness.child_mins,
        entitlement_commitment: witness.entitlement_commitment(),
        checkpoint,
    };
    verify_netting_rewrite(&proof_input).map_err(|err| FlowGraphError::RewriteWitnessRejected {
        asset: witness.asset,
        reason: format!("kernel verify_netting_rewrite failed: {err}"),
    })?;

    if digest_check == DigestVerification::Verify {
        let expected_digest = witness.compute_digest();
        if witness.witness_digest != expected_digest {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset: witness.asset,
                reason: "witness digest mismatch".to_owned(),
            });
        }
    }

    Ok(())
}

/// Authenticates a [`RewriteWitness`] directly against actual before/after [`FlowVertex`] graph
/// nodes, preventing witnesses fabricated from unchecked self-claims (`FC-06`).
///
/// # Errors
///
/// Returns [`FlowGraphError::RewriteWitnessRejected`] if node amounts, positions, assets, or
/// entitlements diverge from `witness`.
pub fn validate_rewrite_witness_against_nodes(
    before_supplier: &FlowVertex,
    before_consumer: &FlowVertex,
    after_supplier: &FlowVertex,
    after_consumer: &FlowVertex,
    witness: &RewriteWitness,
) -> Result<(), FlowGraphError> {
    let before_s = extract_obligation_snapshot(before_supplier, witness.asset)?;
    let before_c = extract_obligation_snapshot(before_consumer, witness.asset)?;
    let after_s = extract_obligation_snapshot(after_supplier, witness.asset)?;
    let after_c = extract_obligation_snapshot(after_consumer, witness.asset)?;
    validate_rewrite_witness_against_snapshots(
        before_s,
        before_c,
        after_s,
        after_c,
        witness,
        DigestVerification::Verify,
    )
}

fn validate_rewrite_witness_against_snapshots(
    before_s: ObligationSnapshot,
    before_c: ObligationSnapshot,
    after_s: ObligationSnapshot,
    after_c: ObligationSnapshot,
    witness: &RewriteWitness,
    digest_check: DigestVerification,
) -> Result<(), FlowGraphError> {
    if before_s.entitlement != witness.entitlement || before_c.entitlement != witness.entitlement {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "node entitlement does not match witness entitlement".to_owned(),
        });
    }
    if before_s.amount != witness.before_supplier_amount
        || before_c.amount != witness.before_consumer_amount
        || after_s.amount != witness.after_supplier_amount
        || after_c.amount != witness.after_consumer_amount
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "witness before/after balances do not match authenticated graph nodes"
                .to_owned(),
        });
    }
    if witness.child_mins.as_slice() != [before_s.min_child_output, before_c.min_child_output] {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "witness child_mins do not match authenticated graph nodes".to_owned(),
        });
    }
    if extract_checkpoint_evidence(before_s.checkpoint) != witness.supplier_checkpoint_evidence
        || extract_checkpoint_evidence(before_c.checkpoint) != witness.consumer_checkpoint_evidence
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "witness checkpoint evidence does not match authenticated graph nodes"
                .to_owned(),
        });
    }

    validate_rewrite_witness_with_mode(witness, digest_check)
}

fn validate_witness_non_degeneracy(witness: &RewriteWitness) -> Result<(), FlowGraphError> {
    if witness.netted_amount == 0 {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "degenerate witness: netted_amount must be > 0".to_owned(),
        });
    }
    if witness.position_inflows.is_empty() || witness.position_outflows.is_empty() {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "degenerate witness: position inflows/outflows cannot be empty when netted_amount > 0"
                .to_owned(),
        });
    }
    let expected_after_s = witness
        .before_supplier_amount
        .checked_sub(witness.netted_amount)
        .ok_or_else(|| FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "netted_amount exceeds before_supplier_amount".to_owned(),
        })?;
    let expected_after_c = witness
        .before_consumer_amount
        .checked_sub(witness.netted_amount)
        .ok_or_else(|| FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "netted_amount exceeds before_consumer_amount".to_owned(),
        })?;
    if expected_after_s != witness.after_supplier_amount
        || expected_after_c != witness.after_consumer_amount
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "after balances do not equal before balances minus netted_amount".to_owned(),
        });
    }
    let ext_out_sum = sum_checked(&witness.external_out, witness.asset)?;
    let ext_in_sum = sum_checked(&witness.external_in, witness.asset)?;
    let pos_out_sum = sum_checked(&witness.position_outflows, witness.asset)?;
    let pos_in_sum = sum_checked(&witness.position_inflows, witness.asset)?;
    if ext_out_sum != witness.after_supplier_amount
        || ext_in_sum != witness.after_consumer_amount
        || pos_out_sum != witness.before_supplier_amount
        || pos_in_sum != witness.before_consumer_amount
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "external/position ledger vectors disagree with authenticated pre/post amounts"
                .to_owned(),
        });
    }
    let realized_supplier = witness
        .after_supplier_amount
        .checked_add(witness.netted_amount)
        .ok_or_else(|| FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "supplier realized output overflow".to_owned(),
        })?;
    let realized_consumer = witness
        .after_consumer_amount
        .checked_add(witness.netted_amount)
        .ok_or_else(|| FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "consumer realized output overflow".to_owned(),
        })?;
    if witness.child_outputs.len() != 2
        || witness.child_outputs.first().copied() != Some(realized_supplier)
        || witness.child_outputs.get(1).copied() != Some(realized_consumer)
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "child_outputs must equal actual realized post-rewrite allocations".to_owned(),
        });
    }
    Ok(())
}

fn validate_witness_fc06_evidence(witness: &RewriteWitness) -> Result<(), FlowGraphError> {
    if matches!(
        witness.checkpoint_status,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "FC-06: opposing flow requires an onchain reward checkpoint without a preserving witness"
                .to_owned(),
        });
    }

    let s_min = witness.child_mins.first().copied().unwrap_or(0);
    let c_min = witness.child_mins.get(1).copied().unwrap_or(0);
    let s_realized = witness.child_outputs.first().copied().unwrap_or(0);
    let c_realized = witness.child_outputs.get(1).copied().unwrap_or(0);

    match witness.entitlement {
        EntitlementClass::FungibleWallet | EntitlementClass::ProtocolClaim { .. } => {}
        EntitlementClass::RewardCheckpointed {
            gauge,
            checkpoint_id,
        } => {
            let CheckpointSensitivity::PreservedByWitness {
                proof:
                    CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                        gauge: pg,
                        checkpoint_id: pcid,
                        ..
                    },
            } = witness.checkpoint_status
            else {
                return Err(FlowGraphError::RewriteWitnessRejected {
                    asset: witness.asset,
                    reason: "FC-06: RewardCheckpointed netting requires a verified ScheduledOnchainCheckpoint proof"
                        .to_owned(),
                });
            };
            if pg != gauge || pcid != checkpoint_id {
                return Err(FlowGraphError::RewriteWitnessRejected {
                    asset: witness.asset,
                    reason: "FC-06: ScheduledOnchainCheckpoint gauge/checkpoint_id mismatch"
                        .to_owned(),
                });
            }
            if witness.supplier_checkpoint_evidence.is_zero()
                || witness.consumer_checkpoint_evidence.is_zero()
            {
                return Err(FlowGraphError::RewriteWitnessRejected {
                    asset: witness.asset,
                    reason: "FC-06: RewardCheckpointed netting requires verified checkpoint evidence for BOTH children"
                        .to_owned(),
                });
            }
        }
        EntitlementClass::VaultShare { vault } => {
            if s_min > 0 || c_min > 0 {
                let CheckpointSensitivity::PreservedByWitness { proof } = witness.checkpoint_status
                else {
                    return Err(FlowGraphError::RewriteWitnessRejected {
                        asset: witness.asset,
                        reason: "FC-06: VaultShare netting with non-zero share minimum requires a verified Erc4626ExactShareRate proof"
                            .to_owned(),
                    });
                };
                verify_erc4626_share_rate_proof(
                    witness.asset,
                    vault,
                    proof,
                    s_realized,
                    s_min,
                    c_realized,
                    c_min,
                )?;
                if (s_min > 0 && witness.supplier_checkpoint_evidence.is_zero())
                    || (c_min > 0 && witness.consumer_checkpoint_evidence.is_zero())
                {
                    return Err(FlowGraphError::RewriteWitnessRejected {
                        asset: witness.asset,
                        reason: "FC-06: VaultShare netting requires per-child share-rate evidence for every side with a non-zero minimum"
                            .to_owned(),
                    });
                }
            }
        }
    }

    if let CheckpointSensitivity::PreservedByWitness { proof } = witness.checkpoint_status {
        let proof_digest = proof.canonical_digest();
        let valid_match = witness.supplier_checkpoint_evidence == proof_digest
            || witness.consumer_checkpoint_evidence == proof_digest;
        if proof_digest.is_zero() || !valid_match {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset: witness.asset,
                reason: "FC-06: checkpoint_status proof digest does not match child evidence"
                    .to_owned(),
            });
        }
    }

    Ok(())
}

fn verify_erc4626_share_rate_proof(
    asset: AssetId,
    expected_vault: alloy_primitives::Address,
    proof: CheckpointInvarianceProof,
    s_realized: u128,
    s_min: u128,
    c_realized: u128,
    c_min: u128,
) -> Result<(), FlowGraphError> {
    let CheckpointInvarianceProof::Erc4626ExactShareRate {
        vault,
        snapshot_block_hash,
        total_assets,
        total_shares,
    } = proof
    else {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset,
            reason: "FC-06: VaultShare requires Erc4626ExactShareRate invariance proof".to_owned(),
        });
    };
    if vault != expected_vault
        || snapshot_block_hash.is_zero()
        || total_assets == 0
        || total_shares == 0
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset,
            reason: "FC-06: Erc4626ExactShareRate has mismatched vault, zero block hash, or zero supply/assets"
                .to_owned(),
        });
    }
    if s_min > 0 {
        let s_down = checked_mul_div_u128(s_realized, total_shares, total_assets, Rounding::Down)?;
        let s_up = checked_mul_div_u128(s_realized, total_shares, total_assets, Rounding::Up)?;
        if s_down != s_up {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset,
                reason: "FC-06: supplier ERC-4626 conversion has non-zero rounding drift (M9)"
                    .to_owned(),
            });
        }
        if s_down < s_min {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset,
                reason: "FC-06: supplier realized vault shares fall below min_child_output"
                    .to_owned(),
            });
        }
    }
    if c_min > 0 {
        let c_down = checked_mul_div_u128(c_realized, total_shares, total_assets, Rounding::Down)?;
        let c_up = checked_mul_div_u128(c_realized, total_shares, total_assets, Rounding::Up)?;
        if c_down != c_up {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset,
                reason: "FC-06: consumer ERC-4626 conversion has non-zero rounding drift (M9)"
                    .to_owned(),
            });
        }
        if c_down < c_min {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset,
                reason: "FC-06: consumer realized vault shares fall below min_child_output"
                    .to_owned(),
            });
        }
    }
    let netted = s_realized.min(c_realized);
    let n_down = checked_mul_div_u128(netted, total_shares, total_assets, Rounding::Down)?;
    let n_up = checked_mul_div_u128(netted, total_shares, total_assets, Rounding::Up)?;
    if n_down != n_up {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset,
            reason: "FC-06: netted ERC-4626 slice has non-zero share-rounding drift (M9)"
                .to_owned(),
        });
    }
    Ok(())
}

fn sum_checked(values: &[u128], asset: AssetId) -> Result<u128, FlowGraphError> {
    let mut total: u128 = 0;
    for &v in values {
        total = total
            .checked_add(v)
            .ok_or_else(|| FlowGraphError::RewriteWitnessRejected {
                asset,
                reason: "witness ledger sum overflow".to_owned(),
            })?;
    }
    Ok(total)
}

fn extract_obligation_snapshot(
    vertex: &FlowVertex,
    expected_asset: AssetId,
) -> Result<ObligationSnapshot, FlowGraphError> {
    if let FlowNodePayload::TokenObligation {
        asset,
        amount,
        min_child_output,
        entitlement,
        checkpoint,
        ..
    } = vertex.payload
        && asset == expected_asset
    {
        Ok(ObligationSnapshot {
            amount,
            min_child_output,
            entitlement,
            checkpoint,
            state: vertex.state,
        })
    } else {
        Err(FlowGraphError::RewriteWitnessRejected {
            asset: expected_asset,
            reason: format!(
                "vertex {:?} does not carry a matching TokenObligation for {expected_asset}",
                vertex.idx
            ),
        })
    }
}

/// Runs Pass 2 (Intra-Portfolio Opposing-Flow Netting) over `arena`.
///
/// Keyed strictly by `(chain, custody_domain, asset, entitlement, availability_epoch, wave)`.
///
/// # Errors
///
/// Returns [`FlowGraphError`] on graph corruption or kernel arithmetic errors.
pub fn run_pass2_netting(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let _ = run_pass2_netting_tracked(arena, config, acc)?;
    Ok(())
}

/// Runs Pass 2 and reports whether any `TokenFlow` netting edges were added to `arena`.
pub(crate) fn run_pass2_netting_tracked(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    let buckets: Vec<(BucketContext, Vec<GraphIdx>, Vec<GraphIdx>)> = {
        type NettingKey<'a> = (
            Chain,
            CustodyKeyRef<'a>,
            AssetId,
            EntitlementClass,
            AvailabilityKey,
            u16,
        );

        let mut grouped: BTreeMap<NettingKey<'_>, (Vec<GraphIdx>, Vec<GraphIdx>)> = BTreeMap::new();

        for vertex in arena.vertices() {
            if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::TokenObligation {
                asset,
                direction,
                amount,
                entitlement,
                ..
            } = vertex.payload
            {
                if amount == 0 {
                    continue;
                }
                let key = (
                    vertex.chain,
                    CustodyKeyRef::from_vertex(vertex),
                    asset,
                    entitlement,
                    AvailabilityKey::from(vertex.availability),
                    vertex.wave,
                );
                let (sups, dems) = grouped.entry(key).or_default();
                match direction {
                    FlowDirection::Supply => sups.push(vertex.idx),
                    FlowDirection::Demand => dems.push(vertex.idx),
                }
            }
        }

        let mut matched = Vec::new();
        for (key, (mut sup_list, mut dem_list)) in grouped {
            if sup_list.is_empty() || dem_list.is_empty() {
                continue;
            }
            if !sup_list.is_sorted() {
                sup_list.sort_unstable();
            }
            if !dem_list.is_sorted() {
                dem_list.sort_unstable();
            }
            matched.push((
                BucketContext {
                    chain: key.0,
                    asset: key.2,
                    entitlement: key.3,
                },
                sup_list,
                dem_list,
            ));
        }
        matched
    };

    if buckets.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }

    let mut graph = Pass2GraphState::new(arena);
    let mut mutated = TopologyChange::Unchanged;

    for (ctx, sup_list, dem_list) in buckets {
        if net_compatible_bucket(arena, &mut graph, config, acc, ctx, &sup_list, &dem_list)?
            == TopologyChange::Mutated
        {
            mutated = TopologyChange::Mutated;
        }
    }

    Ok(mutated)
}

/// Reusable generation-stamped reachability cone (`O(visited)` per bucket, zero heap churn)
/// used for `sup_anc` (backward cone from `sup_list`, invariant under all `s -> c` netting edges
/// within the bucket) and `dem_cone` (`dem_reach ∩ sup_anc`).
#[derive(Default)]
struct EpochCone {
    stamps: Vec<u32>,
    epoch: u32,
    queue: VecDeque<usize>,
}

impl EpochCone {
    fn next_epoch(&mut self, n: usize) {
        if self.stamps.len() < n {
            self.stamps.resize(n, 0);
        }
        if self.epoch == u32::MAX {
            self.stamps.fill(0);
            self.epoch = 1;
        } else {
            self.epoch = self.epoch.saturating_add(1);
        }
    }

    #[inline]
    fn is_marked(&self, idx: usize) -> bool {
        self.stamps.get(idx).copied() == Some(self.epoch)
    }

    fn mark_multi_source_confined(
        &mut self,
        adj: &[smallvec::SmallVec<[usize; 4]>],
        seeds: &[GraphIdx],
        edge_flags: &[u8],
        sup_anc: &ReachabilityScratch,
    ) -> bool {
        let any_seed = seeds.iter().any(|&idx| {
            usize::try_from(idx.0).is_ok_and(|u| {
                edge_flags
                    .get(u)
                    .copied()
                    .is_some_and(|f| (f & EDGE_HAS_OUT) != 0)
                    && sup_anc.is_aux_marked(u)
            })
        });
        if !any_seed {
            return false;
        }
        self.next_epoch(adj.len());
        self.queue.clear();
        for &idx in seeds {
            if let Ok(u) = usize::try_from(idx.0)
                && edge_flags
                    .get(u)
                    .copied()
                    .is_some_and(|f| (f & EDGE_HAS_OUT) != 0)
                && sup_anc.is_aux_marked(u)
                && let Some(slot) = self.stamps.get_mut(u)
                && *slot != self.epoch
            {
                *slot = self.epoch;
                self.queue.push_back(u);
            }
        }
        self.drain_confined(adj, sup_anc);
        true
    }

    fn extend_confined(
        &mut self,
        adj: &[smallvec::SmallVec<[usize; 4]>],
        start: usize,
        sup_anc: &ReachabilityScratch,
    ) {
        if !sup_anc.is_aux_marked(start) {
            return;
        }
        if self.stamps.len() < adj.len() {
            self.stamps.resize(adj.len(), 0);
        }
        if let Some(slot) = self.stamps.get_mut(start)
            && *slot != self.epoch
        {
            *slot = self.epoch;
            self.queue.clear();
            self.queue.push_back(start);
            self.drain_confined(adj, sup_anc);
        }
    }

    fn drain_confined(
        &mut self,
        adj: &[smallvec::SmallVec<[usize; 4]>],
        sup_anc: &ReachabilityScratch,
    ) {
        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = adj.get(u) {
                for &v in nbrs {
                    if !sup_anc.is_aux_marked(v) {
                        continue;
                    }
                    if let Some(slot) = self.stamps.get_mut(v)
                        && *slot != self.epoch
                    {
                        *slot = self.epoch;
                        self.queue.push_back(v);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AncExtResult {
    /// `prev_s` is an ancestor of `start`: existing `anc_reach` stamps were preserved and extended
    /// in-place, so monotonic `marked_cursor` remains valid without resetting to `d_cursor`.
    Extended,
    /// `prev_s` is not an ancestor of `start`: `anc_reach` was rebuilt cleanly for `start`, so
    /// `marked_cursor` must reset to `d_cursor`.
    Rebuilt,
}

/// Generation-stamped pruned reverse-ancestor BFS scratchpad that explores only predecessors
/// inside `dem_cone = dem_reach ∩ sup_anc` and supports arbitrary-hop incremental extension.
#[derive(Default)]
struct PrunedAncReach {
    stamps: Vec<u32>,
    epoch: u32,
    queue: VecDeque<usize>,
    probe_stamps: Vec<u32>,
    probe_epoch: u32,
    newly_visited: Vec<usize>,
    hit_boundary: Vec<usize>,
}

impl PrunedAncReach {
    fn next_epoch(&mut self, n: usize) {
        if self.stamps.len() < n {
            self.stamps.resize(n, 0);
        }
        if self.epoch == u32::MAX {
            self.stamps.fill(0);
            self.epoch = 1;
        } else {
            self.epoch = self.epoch.saturating_add(1);
        }
    }

    fn next_probe_epoch(&mut self, n: usize) {
        if self.probe_stamps.len() < n {
            self.probe_stamps.resize(n, 0);
        }
        if self.probe_epoch == u32::MAX {
            self.probe_stamps.fill(0);
            self.probe_epoch = 1;
        } else {
            self.probe_epoch = self.probe_epoch.saturating_add(1);
        }
    }

    fn mark_pruned(
        &mut self,
        in_adj: &[smallvec::SmallVec<[usize; 4]>],
        start: usize,
        allowed: &EpochCone,
    ) {
        self.next_epoch(in_adj.len());
        if let Some(slot) = self.stamps.get_mut(start) {
            *slot = self.epoch;
        } else {
            return;
        }
        if in_adj.get(start).is_none_or(smallvec::SmallVec::is_empty) {
            return;
        }
        self.queue.clear();
        self.queue.push_back(start);
        self.drain_reverse_pruned(in_adj, allowed);
    }

    /// Runs a stop-at-marked reverse BFS from `start` inside `allowed`:
    /// - If `prev_s` is reached on the existing `anc_reach` boundary, every previously marked node
    ///   is an ancestor of `start`, so we merge `newly_visited` into the current epoch in
    ///   `O(|Anc(start) \ Anc(prev_s)|)` and preserve monotonic `marked_cursor`.
    /// - Otherwise, we advance the epoch, reuse `newly_visited` directly without re-traversing it,
    ///   and continue reverse BFS strictly from `hit_boundary`.
    fn extend_or_mark_pruned(
        &mut self,
        in_adj: &[smallvec::SmallVec<[usize; 4]>],
        start: usize,
        prev_s: usize,
        allowed: &EpochCone,
    ) -> AncExtResult {
        let n = in_adj.len();
        if self.stamps.len() < n {
            self.stamps.resize(n, 0);
        }
        if self.stamps.get(start).copied() == Some(self.epoch) {
            self.mark_pruned(in_adj, start, allowed);
            return AncExtResult::Rebuilt;
        }
        let hit_prev_s = self.probe_until_marked(in_adj, start, prev_s, allowed);
        if hit_prev_s {
            for &u in &self.newly_visited {
                if let Some(slot) = self.stamps.get_mut(u) {
                    *slot = self.epoch;
                }
            }
            return AncExtResult::Extended;
        }
        self.next_epoch(n);
        for &u in &self.newly_visited {
            if let Some(slot) = self.stamps.get_mut(u) {
                *slot = self.epoch;
            }
        }
        self.queue.clear();
        for &b in &self.hit_boundary {
            if let Some(slot) = self.stamps.get_mut(b) {
                *slot = self.epoch;
            }
            self.queue.push_back(b);
        }
        self.drain_reverse_pruned(in_adj, allowed);
        AncExtResult::Rebuilt
    }

    fn probe_until_marked(
        &mut self,
        in_adj: &[smallvec::SmallVec<[usize; 4]>],
        start: usize,
        prev_s: usize,
        allowed: &EpochCone,
    ) -> bool {
        self.next_probe_epoch(in_adj.len());
        if self.newly_visited.capacity() == 0 {
            self.newly_visited.reserve(32);
        }
        if self.hit_boundary.capacity() == 0 {
            self.hit_boundary.reserve(16);
        }
        self.newly_visited.clear();
        self.hit_boundary.clear();
        self.queue.clear();
        let Some(ps) = self.probe_stamps.get_mut(start) else {
            return false;
        };
        *ps = self.probe_epoch;
        self.newly_visited.push(start);
        self.queue.push_back(start);

        let mut hit_prev_s = false;
        let old_epoch = self.epoch;
        while let Some(u) = self.queue.pop_front() {
            if let Some(preds) = in_adj.get(u) {
                for &pred in preds {
                    if !allowed.is_marked(pred) {
                        continue;
                    }
                    if self.stamps.get(pred).copied() == Some(old_epoch) {
                        if pred == prev_s {
                            hit_prev_s = true;
                        }
                        if let Some(ps) = self.probe_stamps.get_mut(pred)
                            && *ps != self.probe_epoch
                        {
                            *ps = self.probe_epoch;
                            self.hit_boundary.push(pred);
                        }
                        continue;
                    }
                    if let Some(ps) = self.probe_stamps.get_mut(pred)
                        && *ps != self.probe_epoch
                    {
                        *ps = self.probe_epoch;
                        self.newly_visited.push(pred);
                        self.queue.push_back(pred);
                    }
                }
            }
        }
        hit_prev_s
    }

    fn drain_reverse_pruned(
        &mut self,
        in_adj: &[smallvec::SmallVec<[usize; 4]>],
        allowed: &EpochCone,
    ) {
        while let Some(u) = self.queue.pop_front() {
            if let Some(preds) = in_adj.get(u) {
                for &pred in preds {
                    if !allowed.is_marked(pred) {
                        continue;
                    }
                    if let Some(stamp) = self.stamps.get_mut(pred)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        self.queue.push_back(pred);
                    }
                }
            }
        }
    }

    #[inline]
    fn is_marked(&self, idx: usize) -> bool {
        self.stamps.get(idx).copied() == Some(self.epoch)
    }
}

const EDGE_HAS_OUT: u8 = 1;
const EDGE_HAS_IN: u8 = 2;

/// Lazily initialized adjacency & reachability caches shared across all Pass 2 buckets.
///
/// - `edge_flags` tracks per-vertex `EDGE_HAS_OUT` and `EDGE_HAS_IN` bits in one O(E) scan so
///   buckets whose demands have no outgoing edges OR whose supplies have no incoming edges skip
///   building both `in_adj` and `out_adj` and perform zero reachability traversals.
/// - `sup_anc` (in `scratch`'s aux buffer) computes the backward cone from `sup_list` over
///   `in_adj` once per bucket; because every netting edge added in the bucket has the form
///   `s -> c` with `s ∈ sup_list`, `sup_anc` is strictly invariant across the entire bucket.
/// - `dem_cone` builds `out_adj` lazily and confines forward demand reachability to `sup_anc`;
///   if zero demands lie in `sup_anc`, `out_adj` is not even needed (`DemReachMode::Inactive`).
/// - `scratch`'s primary epoch buffer caches forward reachability from the active
///   `ScheduledOnchainCheckpoint` node (`cached_checkpoint_node`), turning `O(S * D * (V + E))`
///   checkpoint reachability checks into O(1) lookups with O(V + E) incremental edge updates.
struct Pass2GraphState {
    forward: bool,
    edge_flags: Vec<u8>,
    in_adj: Vec<smallvec::SmallVec<[usize; 4]>>,
    out_adj: Vec<smallvec::SmallVec<[usize; 4]>>,
    scratch: ReachabilityScratch,
    dem_cone: EpochCone,
    anc_reach: PrunedAncReach,
    cached_checkpoint_node: Option<usize>,
}

impl Pass2GraphState {
    fn new(arena: &FlowDagArena) -> Self {
        let mut edge_flags = vec![0_u8; arena.node_count()];
        let mut forward = true;
        for edge in arena.edges() {
            forward &= edge.from < edge.to;
            if let Ok(from) = usize::try_from(edge.from.0)
                && let Some(slot) = edge_flags.get_mut(from)
            {
                *slot |= EDGE_HAS_OUT;
            }
            if let Ok(to) = usize::try_from(edge.to.0)
                && let Some(slot) = edge_flags.get_mut(to)
            {
                *slot |= EDGE_HAS_IN;
            }
        }
        Self {
            forward,
            edge_flags,
            in_adj: Vec::new(),
            out_adj: Vec::new(),
            scratch: ReachabilityScratch::default(),
            dem_cone: EpochCone::default(),
            anc_reach: PrunedAncReach::default(),
            cached_checkpoint_node: None,
        }
    }

    #[inline]
    fn has_out(&self, idx: usize) -> bool {
        self.edge_flags
            .get(idx)
            .copied()
            .is_some_and(|f| (f & EDGE_HAS_OUT) != 0)
    }

    #[inline]
    fn has_in(&self, idx: usize) -> bool {
        self.edge_flags
            .get(idx)
            .copied()
            .is_some_and(|f| (f & EDGE_HAS_IN) != 0)
    }

    fn ensure_in_adj(&mut self, arena: &FlowDagArena) {
        if self.in_adj.is_empty() {
            self.in_adj = arena.build_in_adjacency();
        }
    }

    fn ensure_out_adj(&mut self, arena: &FlowDagArena) {
        if self.out_adj.is_empty() {
            self.out_adj = arena.build_out_adjacency();
        }
    }

    fn seed_dem_cone(
        &mut self,
        arena: &FlowDagArena,
        sup_list: &[GraphIdx],
        dem_list: &[GraphIdx],
    ) -> bool {
        self.ensure_in_adj(arena);
        let mut seeded_sup = false;
        for &s_idx in sup_list {
            let Ok(s_i) = usize::try_from(s_idx.0) else {
                continue;
            };
            if !self.has_in(s_i) {
                continue;
            }
            if seeded_sup {
                self.scratch.extend_reachable_aux(&self.in_adj, s_i);
            } else {
                self.scratch.mark_reachable_aux(&self.in_adj, s_i);
                seeded_sup = true;
            }
        }
        if !seeded_sup {
            return false;
        }
        let any_dem_in_sup_anc = dem_list.iter().any(|&c_idx| {
            usize::try_from(c_idx.0).is_ok_and(|u| self.has_out(u) && self.scratch.is_aux_marked(u))
        });
        if !any_dem_in_sup_anc {
            return false;
        }
        self.ensure_out_adj(arena);
        self.dem_cone.mark_multi_source_confined(
            &self.out_adj,
            dem_list,
            &self.edge_flags,
            &self.scratch,
        )
    }

    fn checkpoint_reaches(&mut self, chk_i: usize, s_i: usize, c_i: usize) -> bool {
        if chk_i == s_i || chk_i == c_i {
            return false;
        }
        if chk_i >= self.out_adj.len() || s_i >= self.out_adj.len() || c_i >= self.out_adj.len() {
            return false;
        }
        if self.cached_checkpoint_node != Some(chk_i) {
            self.scratch.mark_reachable(&self.out_adj, chk_i);
            self.cached_checkpoint_node = Some(chk_i);
        }
        self.scratch.is_marked(s_i) && self.scratch.is_marked(c_i)
    }

    /// Updates live adjacency and reachability caches after pushing `s_i -> c_i`, returning
    /// [`TargetOutEdges::Present`] iff `c_i` can reach a supply in the active bucket (i.e.
    /// `has_out(c_i) && sup_anc(c_i)`), which is the exact condition under which `s_i -> c_i` can
    /// alter ancestor sets of remaining supplies in this bucket.
    fn on_edge_added(&mut self, s_i: usize, c_i: usize, dem_reach: DemReachMode) -> TargetOutEdges {
        self.forward &= s_i < c_i;
        let target_can_reach_supply = dem_reach == DemReachMode::Active
            && self.has_out(c_i)
            && self.scratch.is_aux_marked(c_i);
        if let Some(slot) = self.edge_flags.get_mut(s_i) {
            *slot |= EDGE_HAS_OUT;
        }
        if let Some(slot) = self.edge_flags.get_mut(c_i) {
            *slot |= EDGE_HAS_IN;
        }
        if let Some(preds) = self.in_adj.get_mut(c_i) {
            preds.push(s_i);
        }
        if let Some(nbrs) = self.out_adj.get_mut(s_i) {
            nbrs.push(c_i);
        }
        if self.cached_checkpoint_node.is_some()
            && self.scratch.is_marked(s_i)
            && !self.scratch.is_marked(c_i)
        {
            self.scratch.extend_reachable(&self.out_adj, c_i);
        }
        if target_can_reach_supply && self.dem_cone.is_marked(s_i) && !self.dem_cone.is_marked(c_i)
        {
            self.dem_cone
                .extend_confined(&self.out_adj, c_i, &self.scratch);
        }
        if target_can_reach_supply {
            TargetOutEdges::Present
        } else {
            TargetOutEdges::None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DemReachMode {
    Inactive,
    Active,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetOutEdges {
    None,
    Present,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fc06Mode {
    Trivial,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AncestorSet {
    Empty,
    MarkedInAncReach,
}

fn classify_bucket_fc06(
    arena: &FlowDagArena,
    ctx: BucketContext,
    sup_list: &[GraphIdx],
    dem_list: &[GraphIdx],
) -> Fc06Mode {
    if !matches!(
        ctx.entitlement,
        EntitlementClass::FungibleWallet | EntitlementClass::ProtocolClaim { .. }
    ) {
        return Fc06Mode::Full;
    }
    let all_insensitive = sup_list.iter().chain(dem_list.iter()).all(|&idx| {
        arena.get(idx).is_some_and(|v| {
            matches!(
                v.payload,
                FlowNodePayload::TokenObligation {
                    checkpoint: CheckpointSensitivity::Insensitive,
                    ..
                }
            )
        })
    });
    if all_insensitive {
        Fc06Mode::Trivial
    } else {
        Fc06Mode::Full
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "internal bucket netter maintaining O(V + E) demand-cone pruning and hub ancestor reuse"
)]
fn net_compatible_bucket(
    arena: &mut FlowDagArena,
    graph: &mut Pass2GraphState,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    ctx: BucketContext,
    sup_list: &[GraphIdx],
    dem_list: &[GraphIdx],
) -> Result<TopologyChange, FlowGraphError> {
    let mut dem_remaining: Vec<u128> = dem_list
        .iter()
        .map(|&idx| active_obligation_amount(arena, idx))
        .collect();
    let fc06_mode = classify_bucket_fc06(arena, ctx, sup_list, dem_list);
    let mut d_cursor: usize = 0;
    let mut mutated = TopologyChange::Unchanged;

    // With only forward edges and every supply before every demand, no demand
    // can reach a supply. All new edges in this sorted bucket preserve that order.
    let supplies_first = graph.forward
        && sup_list
            .last()
            .zip(dem_list.first())
            .is_some_and(|(s, d)| s < d);
    let any_dem_has_out = !supplies_first
        && dem_list
            .iter()
            .any(|&c_idx| usize::try_from(c_idx.0).is_ok_and(|i| graph.has_out(i)));
    let any_sup_has_in = any_dem_has_out
        && sup_list
            .iter()
            .any(|&s_idx| usize::try_from(s_idx.0).is_ok_and(|i| graph.has_in(i)));
    if matches!(ctx.entitlement, EntitlementClass::RewardCheckpointed { .. }) {
        graph.ensure_out_adj(arena);
    }
    let dem_reach_mode = if any_sup_has_in && graph.seed_dem_cone(arena, sup_list, dem_list) {
        DemReachMode::Active
    } else {
        DemReachMode::Inactive
    };

    let mut dem_out_edge_epoch: u64 = 0;
    let mut last_marked_sup: Option<(usize, u64)> = None;
    let mut last_marked_single_pred: Option<(usize, u64)> = None;
    let mut last_marked_exact_preds: Option<(usize, u64)> = None;
    let mut marked_cursor = 0;

    for &s_idx in sup_list {
        while dem_remaining.get(d_cursor).copied() == Some(0) {
            d_cursor = d_cursor.saturating_add(1);
        }
        if d_cursor >= dem_list.len() {
            break;
        }
        let mut s_rem = active_obligation_amount(arena, s_idx);
        if s_rem == 0 {
            continue;
        }
        let Ok(s_i) = usize::try_from(s_idx.0) else {
            continue;
        };

        // Mark only ancestors of `s_i` that lie inside `dem_cone = dem_reach ∩ sup_anc`. When
        // no demand lies in `sup_anc` (`Inactive`), or `s_i` is outside `dem_cone`, zero demands
        // can reach `s_i` -> O(1) `AncestorSet::Empty`.
        let anc_set = if dem_reach_mode == DemReachMode::Inactive || !graph.dem_cone.is_marked(s_i)
        {
            AncestorSet::Empty
        } else {
            let mut dem_pred_count: usize = 0;
            let mut first_dem_pred: usize = 0;
            if let Some(preds) = graph.in_adj.get(s_i) {
                for &p in preds {
                    if graph.dem_cone.is_marked(p) {
                        if dem_pred_count == 0 {
                            first_dem_pred = p;
                        }
                        dem_pred_count = dem_pred_count.saturating_add(1);
                    }
                }
            }
            if dem_pred_count == 0 {
                AncestorSet::Empty
            } else if dem_pred_count == 1
                && last_marked_single_pred == Some((first_dem_pred, dem_out_edge_epoch))
            {
                AncestorSet::MarkedInAncReach
            } else if dem_pred_count >= 2
                && let Some((prev_exact, ep)) = last_marked_exact_preds
                && ep == dem_out_edge_epoch
                && graph.in_adj.get(s_i) == graph.in_adj.get(prev_exact)
            {
                AncestorSet::MarkedInAncReach
            } else if let Some((prev_s, ep)) = last_marked_sup
                && ep == dem_out_edge_epoch
            {
                let ext = graph.anc_reach.extend_or_mark_pruned(
                    &graph.in_adj,
                    s_i,
                    prev_s,
                    &graph.dem_cone,
                );
                if ext == AncExtResult::Rebuilt {
                    marked_cursor = d_cursor;
                }
                last_marked_sup = Some((s_i, dem_out_edge_epoch));
                last_marked_single_pred =
                    (dem_pred_count == 1).then_some((first_dem_pred, dem_out_edge_epoch));
                last_marked_exact_preds = Some((s_i, dem_out_edge_epoch));
                AncestorSet::MarkedInAncReach
            } else {
                graph
                    .anc_reach
                    .mark_pruned(&graph.in_adj, s_i, &graph.dem_cone);
                marked_cursor = d_cursor;
                last_marked_sup = Some((s_i, dem_out_edge_epoch));
                last_marked_single_pred =
                    (dem_pred_count == 1).then_some((first_dem_pred, dem_out_edge_epoch));
                last_marked_exact_preds = Some((s_i, dem_out_edge_epoch));
                AncestorSet::MarkedInAncReach
            }
        };

        // Only the two same-epoch mark reuse paths can inherit a blocked prefix. Stop at
        // the first live candidate even if its rewrite fails or leaves a partial demand.
        // Full FC-06 checks can emit diagnostics even for path-blocked pairs.
        let scan_start =
            if fc06_mode == Fc06Mode::Trivial && anc_set == AncestorSet::MarkedInAncReach {
                marked_cursor = marked_cursor.max(d_cursor);
                while let Some(&idx) = dem_list.get(marked_cursor) {
                    if dem_remaining.get(marked_cursor) != Some(&0)
                        && !usize::try_from(idx.0).is_ok_and(|i| graph.anc_reach.is_marked(i))
                    {
                        break;
                    }
                    marked_cursor = marked_cursor.saturating_add(1);
                }
                marked_cursor
            } else {
                d_cursor
            };

        for j in scan_start..dem_list.len() {
            if dem_remaining.get(j).copied().unwrap_or(0) == 0 {
                continue;
            }
            let Some(&c_idx) = dem_list.get(j) else {
                break;
            };
            if s_idx == c_idx {
                continue;
            }
            let Ok(c_i) = usize::try_from(c_idx.0) else {
                continue;
            };
            let blocked_by_path =
                anc_set == AncestorSet::MarkedInAncReach && graph.anc_reach.is_marked(c_i);
            if fc06_mode == Fc06Mode::Trivial && blocked_by_path {
                continue;
            }
            let pair_ctx = NetPairContext {
                ctx,
                fc06_mode,
                s_idx,
                c_idx,
                s_i,
                c_i,
                path_status: if blocked_by_path {
                    PathStatus::Blocked
                } else {
                    PathStatus::Clear
                },
            };
            if let Some(net_res) =
                try_net_pair(arena, graph, config, acc, pair_ctx, dem_reach_mode)?
            {
                mutated = TopologyChange::Mutated;
                if net_res.target_out_edges == TargetOutEdges::Present {
                    dem_out_edge_epoch = dem_out_edge_epoch.saturating_add(1);
                }
                s_rem = net_res.result.remaining_supply;
                if let Some(slot) = dem_remaining.get_mut(j) {
                    *slot = net_res.result.remaining_demand;
                }
                if s_rem == 0 {
                    break;
                }
            }
        }
    }
    Ok(mutated)
}

#[derive(Clone, Copy)]
struct NetPairOutcome {
    result: hpm_kernel::NettingResult,
    target_out_edges: TargetOutEdges,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathStatus {
    Clear,
    Blocked,
}

#[derive(Clone, Copy)]
struct NetPairContext {
    ctx: BucketContext,
    fc06_mode: Fc06Mode,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    s_i: usize,
    c_i: usize,
    path_status: PathStatus,
}

fn active_obligation_amount(arena: &FlowDagArena, idx: GraphIdx) -> u128 {
    let Some(node) = arena.get(idx) else {
        return 0;
    };
    if !node.is_active() {
        return 0;
    }
    match node.payload {
        FlowNodePayload::TokenObligation { amount, .. } => amount,
        _ => 0,
    }
}

#[derive(Clone, Copy)]
struct BucketContext {
    chain: Chain,
    asset: AssetId,
    entitlement: EntitlementClass,
}

fn try_net_pair(
    arena: &mut FlowDagArena,
    graph: &mut Pass2GraphState,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    pair: NetPairContext,
    dem_reach_mode: DemReachMode,
) -> Result<Option<NetPairOutcome>, FlowGraphError> {
    let Some((s_amt, s_min, s_chk)) = extract_obligation_fields(arena, pair.s_idx) else {
        return Ok(None);
    };
    let Some((c_amt, c_min, c_chk)) = extract_obligation_fields(arena, pair.c_idx) else {
        return Ok(None);
    };
    if s_amt == 0 || c_amt == 0 {
        return Ok(None);
    }

    let combined_chk = if pair.fc06_mode == Fc06Mode::Trivial {
        CheckpointSensitivity::Insensitive
    } else {
        let Some(chk) = check_fc06_compatibility(
            arena,
            graph,
            config,
            pair.ctx,
            pair.s_idx,
            pair.c_idx,
            (s_amt, s_min, s_chk),
            (c_amt, c_min, c_chk),
            acc,
        ) else {
            return Ok(None);
        };
        chk
    };

    if pair.path_status == PathStatus::Blocked {
        return Ok(None);
    }

    // A rewrite realizes each child's original raw amount (residual plus netted).
    // The kernel rejects any smaller-than-minimum child or overflowing output sum.
    // Preserve the FC-06 diagnostics above even when no witness can pass.
    if s_amt < s_min || c_amt < c_min || s_amt.checked_add(c_amt).is_none() {
        return Ok(None);
    }

    let net_res = net_opposing_flows(s_amt, c_amt);
    if net_res.netted == 0 {
        return Ok(None);
    }

    let Some(s_pos) = resolve_position_id(arena, pair.s_idx) else {
        return Ok(None);
    };
    let Some(c_pos) = resolve_position_id(arena, pair.c_idx) else {
        return Ok(None);
    };

    let mut witness = build_netting_witness(
        pair.ctx,
        pair.s_idx,
        pair.c_idx,
        &s_pos,
        &c_pos,
        (s_amt, s_min, s_chk),
        (c_amt, c_min, c_chk),
        net_res,
        combined_chk,
    );

    // M9: Snapshot mutated obligation scalars, apply residuals, and authenticate the witness
    // DIRECTLY against live pre- and post-mutation arena nodes (rolling back on any error!).
    if !apply_and_verify_live_netting(arena, pair.s_idx, pair.c_idx, net_res, &witness) {
        return Ok(None);
    }
    witness.witness_digest = witness.compute_digest();

    arena.push_edge(FlowGraphEdge {
        from: pair.s_idx,
        to: pair.c_idx,
        kind: DependencyKind::TokenFlow,
        asset: Some(pair.ctx.asset),
        amount_raw: Some(net_res.netted),
        base_value_raw: None,
    })?;
    let target_out_edges = graph.on_edge_added(pair.s_i, pair.c_i, dem_reach_mode);

    acc.netted_flows.push(NettedFlowRecord {
        chain: pair.ctx.chain,
        asset: pair.ctx.asset,
        netted_amount_raw: net_res.netted.to_string(),
        supplier_position: s_pos,
        consumer_position: c_pos,
    });
    acc.rewrite_witnesses.push(witness);
    acc.estimated_gas_saved_units = acc
        .estimated_gas_saved_units
        .saturating_add(GAS_SAVED_PER_NETTED_PAIR);

    let saved_base = compute_netting_slippage_saved_base(config, pair.ctx.asset, net_res.netted)?;
    acc.estimated_slippage_saved_base =
        acc.estimated_slippage_saved_base.saturating_add(saved_base);
    Ok(Some(NetPairOutcome {
        result: net_res,
        target_out_edges,
    }))
}

fn compute_netting_slippage_saved_base(
    config: &FlowPlannerConfig,
    asset: AssetId,
    netted: u128,
) -> Result<u128, FlowGraphError> {
    // Convert netted volume into `base_currency` smallest units before adding to
    // `estimated_slippage_saved_base` — NEVER sum raw heterogeneous native token amounts!
    if asset == config.base_currency {
        Ok(apply_bps_u128(
            netted,
            config.assumed_netting_fee_bps,
            Rounding::Down,
        )?)
    } else if let Some(&(base_num, asset_den)) = config.asset_base_prices.get(&asset)
        && asset_den > 0
    {
        let netted_in_base = checked_mul_div_u128(netted, base_num, asset_den, Rounding::Down)?;
        Ok(apply_bps_u128(
            netted_in_base,
            config.assumed_netting_fee_bps,
            Rounding::Down,
        )?)
    } else {
        Ok(0)
    }
}

fn apply_and_verify_live_netting(
    arena: &mut FlowDagArena,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    net_res: hpm_kernel::NettingResult,
    witness: &RewriteWitness,
) -> bool {
    let (Some(before_s), Some(before_c)) = (
        arena
            .get(s_idx)
            .and_then(|v| extract_obligation_snapshot(v, witness.asset).ok()),
        arena
            .get(c_idx)
            .and_then(|v| extract_obligation_snapshot(v, witness.asset).ok()),
    ) else {
        return false;
    };

    apply_residual(arena, s_idx, net_res.remaining_supply, net_res.netted);
    apply_residual(arena, c_idx, net_res.remaining_demand, net_res.netted);

    let live_valid = match (
        arena
            .get(s_idx)
            .and_then(|v| extract_obligation_snapshot(v, witness.asset).ok()),
        arena
            .get(c_idx)
            .and_then(|v| extract_obligation_snapshot(v, witness.asset).ok()),
    ) {
        (Some(after_s), Some(after_c)) => validate_rewrite_witness_against_snapshots(
            before_s,
            before_c,
            after_s,
            after_c,
            witness,
            DigestVerification::SkipAlreadyComputed,
        )
        .is_ok(),
        _ => false,
    };
    if !live_valid {
        restore_obligation_snapshot(arena, s_idx, before_s);
        restore_obligation_snapshot(arena, c_idx, before_c);
    }
    live_valid
}

fn restore_obligation_snapshot(arena: &mut FlowDagArena, idx: GraphIdx, snap: ObligationSnapshot) {
    if let Some(node) = arena.get_mut(idx) {
        if let FlowNodePayload::TokenObligation {
            amount,
            min_child_output,
            ..
        } = &mut node.payload
        {
            *amount = snap.amount;
            *min_child_output = snap.min_child_output;
        }
        node.state = snap.state;
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal constructor assembling RewriteWitness without extra wrapper allocation"
)]
fn build_netting_witness(
    ctx: BucketContext,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    s_pos: &PositionId,
    c_pos: &PositionId,
    supplier: (u128, u128, CheckpointSensitivity),
    consumer: (u128, u128, CheckpointSensitivity),
    net_res: hpm_kernel::NettingResult,
    combined_chk: CheckpointSensitivity,
) -> RewriteWitness {
    let (s_amt, s_min, s_chk) = supplier;
    let (c_amt, c_min, c_chk) = consumer;
    let realized_supplier = net_res.remaining_supply.saturating_add(net_res.netted);
    let realized_consumer = net_res.remaining_demand.saturating_add(net_res.netted);
    RewriteWitness {
        chain: ctx.chain,
        asset: ctx.asset,
        supplier_node: s_idx,
        consumer_node: c_idx,
        supplier_position: s_pos.clone(),
        consumer_position: c_pos.clone(),
        before_supplier_amount: s_amt,
        before_consumer_amount: c_amt,
        after_supplier_amount: net_res.remaining_supply,
        after_consumer_amount: net_res.remaining_demand,
        netted_amount: net_res.netted,
        external_in: if net_res.remaining_demand > 0 {
            vec![net_res.remaining_demand]
        } else {
            Vec::new()
        },
        external_out: if net_res.remaining_supply > 0 {
            vec![net_res.remaining_supply]
        } else {
            Vec::new()
        },
        position_inflows: vec![c_amt],
        position_outflows: vec![s_amt],
        child_outputs: vec![realized_supplier, realized_consumer],
        child_mins: vec![s_min, c_min],
        remainder_allocated: 0,
        entitlement: ctx.entitlement,
        checkpoint_status: combined_chk,
        supplier_checkpoint_evidence: extract_checkpoint_evidence(s_chk),
        consumer_checkpoint_evidence: extract_checkpoint_evidence(c_chk),
        witness_digest: B256::ZERO,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal FC-06 live-graph checkpoint and vault-share invariance guard"
)]
fn check_fc06_compatibility(
    arena: &FlowDagArena,
    graph: &mut Pass2GraphState,
    config: &FlowPlannerConfig,
    ctx: BucketContext,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    supplier: (u128, u128, CheckpointSensitivity),
    consumer: (u128, u128, CheckpointSensitivity),
    acc: &mut OptimizationAccumulator,
) -> Option<CheckpointSensitivity> {
    let (s_amt, s_min, s_chk) = supplier;
    let (c_amt, c_min, c_chk) = consumer;

    if matches!(
        s_chk,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) || matches!(
        c_chk,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) {
        let s_pos = display_position_label(arena, s_idx);
        let c_pos = display_position_label(arena, c_idx);
        push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate execution for {} between `{s_pos}` and `{c_pos}`: reward checkpoint sensitivity requires verifiable invariance proof",
                ctx.asset
            ),
        );
        return None;
    }

    match ctx.entitlement {
        EntitlementClass::FungibleWallet | EntitlementClass::ProtocolClaim { .. } => {
            Some(CheckpointSensitivity::Insensitive)
        }
        EntitlementClass::RewardCheckpointed {
            gauge,
            checkpoint_id,
        } => {
            let (
                CheckpointSensitivity::PreservedByWitness { proof: p1 },
                CheckpointSensitivity::PreservedByWitness { proof: p2 },
            ) = (s_chk, c_chk)
            else {
                let s_pos = display_position_label(arena, s_idx);
                let c_pos = display_position_label(arena, c_idx);
                push_fc06_note(
                    acc,
                    format!(
                        "FC-06 guard preserved separate checkpointed flows for {} between `{s_pos}` and `{c_pos}`: both children require live ScheduledOnchainCheckpoint proofs",
                        ctx.asset
                    ),
                );
                return None;
            };
            if p1 != p2
                || !verify_live_scheduled_checkpoint(
                    arena,
                    graph,
                    ctx.chain,
                    gauge,
                    checkpoint_id,
                    s_idx,
                    c_idx,
                    p1,
                )
            {
                let s_pos = display_position_label(arena, s_idx);
                let c_pos = display_position_label(arena, c_idx);
                push_fc06_note(
                    acc,
                    format!(
                        "FC-06 guard preserved separate checkpointed flows for {} between `{s_pos}` and `{c_pos}`: scheduled on-chain checkpoint node is not a verified causal ancestor for the same custody account",
                        ctx.asset
                    ),
                );
                return None;
            }
            Some(CheckpointSensitivity::PreservedByWitness { proof: p1 })
        }
        EntitlementClass::VaultShare { vault } => check_vault_share_fc06(
            arena,
            config,
            ctx,
            vault,
            s_idx,
            c_idx,
            (s_amt, s_min, s_chk),
            (c_amt, c_min, c_chk),
            acc,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal FC-06 pinned ERC-4626 vault-rate verifier"
)]
fn check_vault_share_fc06(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    ctx: BucketContext,
    vault: alloy_primitives::Address,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    supplier: (u128, u128, CheckpointSensitivity),
    consumer: (u128, u128, CheckpointSensitivity),
    acc: &mut OptimizationAccumulator,
) -> Option<CheckpointSensitivity> {
    let (s_amt, s_min, s_chk) = supplier;
    let (c_amt, c_min, c_chk) = consumer;
    if s_min == 0 && c_min == 0 {
        return Some(CheckpointSensitivity::Insensitive);
    }
    let active_proof = match (s_chk, c_chk) {
        (
            CheckpointSensitivity::PreservedByWitness { proof: p1 },
            CheckpointSensitivity::PreservedByWitness { proof: p2 },
        ) if p1 == p2 => Some(p1),
        (
            CheckpointSensitivity::PreservedByWitness { proof },
            CheckpointSensitivity::Insensitive,
        ) if c_min == 0 => Some(proof),
        (
            CheckpointSensitivity::Insensitive,
            CheckpointSensitivity::PreservedByWitness { proof },
        ) if s_min == 0 => Some(proof),
        _ => None,
    };
    let Some(proof) = active_proof else {
        let s_pos = display_position_label(arena, s_idx);
        let c_pos = display_position_label(arena, c_idx);
        push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate vault-share flows for {} between `{s_pos}` and `{c_pos}`: every side with a non-zero share minimum requires a matching Erc4626ExactShareRate proof",
                ctx.asset
            ),
        );
        return None;
    };

    // M9: Never trust unverified caller-supplied rates in the proof — require a matching
    // pinned on-chain snapshot rate in `config.pinned_vault_rates` AND zero rounding drift!
    let Some(pinned) = config.pinned_vault_rates.get(&(ctx.chain, vault)) else {
        let s_pos = display_position_label(arena, s_idx);
        let c_pos = display_position_label(arena, c_idx);
        push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate vault-share flows for {} between `{s_pos}` and `{c_pos}`: vault {vault} lacks a pinned snapshot rate in config.pinned_vault_rates (M9)",
                ctx.asset
            ),
        );
        return None;
    };
    let proof_matches_pinned = matches!(
        proof,
        CheckpointInvarianceProof::Erc4626ExactShareRate {
            vault: pv,
            snapshot_block_hash,
            total_assets,
            total_shares,
        } if pv == vault
            && !snapshot_block_hash.is_zero()
            && snapshot_block_hash == pinned.snapshot_block_hash
            && total_assets > 0
            && total_assets == pinned.total_assets
            && total_shares > 0
            && total_shares == pinned.total_shares
    );
    if !proof_matches_pinned
        || verify_erc4626_share_rate_proof(ctx.asset, vault, proof, s_amt, s_min, c_amt, c_min)
            .is_err()
    {
        let s_pos = display_position_label(arena, s_idx);
        let c_pos = display_position_label(arena, c_idx);
        push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate vault-share flows for {} between `{s_pos}` and `{c_pos}`: ERC-4626 pinned share-rate or zero-drift floor failed verification (M9)",
                ctx.asset
            ),
        );
        return None;
    }
    Some(CheckpointSensitivity::PreservedByWitness { proof })
}

fn push_fc06_note(acc: &mut OptimizationAccumulator, msg: String) {
    let mut note = Diagnostic::new(DiagCode::E4020, msg);
    note.severity = Severity::Note;
    acc.diagnostics.push(note);
}

#[expect(
    clippy::too_many_arguments,
    reason = "verifies scheduled on-chain checkpoint node directly against live arena"
)]
fn verify_live_scheduled_checkpoint(
    arena: &FlowDagArena,
    graph: &mut Pass2GraphState,
    chain: Chain,
    expected_gauge: alloy_primitives::Address,
    expected_checkpoint_id: u64,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    proof: CheckpointInvarianceProof,
) -> bool {
    let CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
        gauge,
        checkpoint_id,
        checkpoint_node,
    } = proof
    else {
        return false;
    };
    if gauge != expected_gauge || checkpoint_id != expected_checkpoint_id {
        return false;
    }
    let Some(chk_v) = arena.get(checkpoint_node) else {
        return false;
    };
    // M9: ScheduledOnchainCheckpoint MUST be an active, executable on-chain Transaction action
    // (strictly rejecting GaugeClaim payloads attached to OffchainRead, CompilePure, ExternalQuote,
    // Assert, or non-Transaction vertices that will never execute on-chain!).
    if !chk_v.is_active()
        || !chk_v.is_executable_onchain_action()
        || !chk_v.is_onchain_write()
        || chk_v.stage != hpm_domain::Stage::Transaction
        || chk_v.chain != chain
    {
        return false;
    }
    let matches_gauge = matches!(
        chk_v.payload,
        FlowNodePayload::GaugeClaim { gauge: g, .. } if g == expected_gauge
    );
    if !matches_gauge {
        return false;
    }
    // M9: Verify the GaugeClaim belongs to the SAME custody account as both netted legs!
    let (Some(s_v), Some(c_v)) = (arena.get(s_idx), arena.get(c_idx)) else {
        return false;
    };
    let chk_custody = CustodyKeyRef::from_vertex(chk_v);
    if chk_custody != CustodyKeyRef::from_vertex(s_v)
        || chk_custody != CustodyKeyRef::from_vertex(c_v)
    {
        return false;
    }
    let (Ok(s_i), Ok(c_i), Ok(chk_i)) = (
        usize::try_from(s_idx.0),
        usize::try_from(c_idx.0),
        usize::try_from(checkpoint_node.0),
    ) else {
        return false;
    };
    // M9: Require strict directed causal DAG reachability (GaugeClaim strictly precedes BOTH legs),
    // rejecting unordered/parallel claims and downstream claims!
    graph.checkpoint_reaches(chk_i, s_i, c_i)
}

fn extract_checkpoint_evidence(status: CheckpointSensitivity) -> B256 {
    match status {
        CheckpointSensitivity::PreservedByWitness { proof } => proof.canonical_digest(),
        CheckpointSensitivity::Insensitive
        | CheckpointSensitivity::RequiresOnchainCheckpoint { .. } => B256::ZERO,
    }
}

/// Zero-copy borrowed display helper for FC-06 diagnostic notes (no `PositionId` clone).
enum BorrowedPosLabel<'a> {
    Existing(&'a str),
    Fallback(u32),
}

impl core::fmt::Display for BorrowedPosLabel<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Existing(s) => f.write_str(s),
            Self::Fallback(idx) => write!(f, "node_{idx}"),
        }
    }
}

fn display_position_label(arena: &FlowDagArena, idx: GraphIdx) -> BorrowedPosLabel<'_> {
    arena
        .get(idx)
        .and_then(|node| node.position_id.as_ref())
        .map_or(BorrowedPosLabel::Fallback(idx.0), |pos| {
            BorrowedPosLabel::Existing(pos.as_str())
        })
}

fn extract_obligation_fields(
    arena: &FlowDagArena,
    idx: GraphIdx,
) -> Option<(u128, u128, CheckpointSensitivity)> {
    let node = arena.get(idx)?;
    if !node.is_active() {
        return None;
    }
    if let FlowNodePayload::TokenObligation {
        amount,
        min_child_output,
        checkpoint,
        ..
    } = node.payload
    {
        Some((amount, min_child_output, checkpoint))
    } else {
        None
    }
}

fn resolve_position_id(arena: &FlowDagArena, idx: GraphIdx) -> Option<PositionId> {
    let node = arena.get(idx)?;
    node.position_id
        .clone()
        .or_else(|| PositionId::new(format!("node_{}", idx.0)).ok())
}

fn apply_residual(arena: &mut FlowDagArena, idx: GraphIdx, remaining: u128, netted: u128) {
    if let Some(node) = arena.get_mut(idx) {
        if let FlowNodePayload::TokenObligation {
            amount,
            min_child_output,
            ..
        } = &mut node.payload
        {
            *amount = remaining;
            *min_child_output = min_child_output.saturating_sub(netted);
        }
        if remaining == 0 && matches!(node.kind, hpm_domain::FlowNodeKind::ConvexSwap) {
            node.state = NodeStateDto::OptimizedAway;
        }
    }
}

#[cfg(test)]
mod pass2_reachability_tests {
    use alloy_primitives::{Address, address};
    use hpm_domain::{
        AssetId, Availability, BatchId, Chain, DependencyKind, ExecutionTarget, FlowNodeKind,
        GraphIdx, NodeStateDto, PositionId, ProtocolId, Stage,
    };
    use hpm_execution_ir::CustodyDomain;
    use smallvec::SmallVec;

    use super::run_pass2_netting;
    use crate::dag::{
        CheckpointInvarianceProof, CheckpointSensitivity, EntitlementClass, FlowDagArena,
        FlowDirection, FlowGraphEdge, FlowNodePayload, FlowVertex, MakinaLockStatus,
        PreAsyncSafetyFlags,
    };
    use crate::passes::{FlowPlannerConfig, OptimizationAccumulator};

    const OWNER: Address = address!("1111111111111111111111111111111111111111");
    const EXEC: Address = address!("3333333333333333333333333333333333333333");
    const GAUGE_A: Address = address!("5555555555555555555555555555555555555555");
    const GAUGE_B: Address = address!("6666666666666666666666666666666666666666");
    const USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const WETH: Address = address!("4200000000000000000000000000000000000006");

    fn mk_node(
        label: &str,
        kind: FlowNodeKind,
        pos: Option<&str>,
        payload: FlowNodePayload,
    ) -> FlowVertex {
        FlowVertex {
            idx: GraphIdx(0),
            label: label.to_owned(),
            kind,
            chain: Chain::Base,
            position_id: pos.and_then(|p| PositionId::new(p).ok()),
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender: OWNER,
            executor: EXEC,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: Some(CustodyDomain {
                chain: Chain::Base,
                owner: OWNER,
                scope_tag: "treasury".to_owned(),
            }),
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            token_in: SmallVec::new(),
            token_out: SmallVec::new(),
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload,
            source_span: None,
        }
    }

    fn link(arena: &mut FlowDagArena, from: GraphIdx, to: GraphIdx) {
        assert!(
            arena
                .push_edge(FlowGraphEdge {
                    from,
                    to,
                    kind: DependencyKind::ResourceOrder,
                    asset: None,
                    amount_raw: None,
                    base_value_raw: None,
                })
                .is_ok()
        );
    }

    fn mk_obligation(
        label: &str,
        asset: AssetId,
        direction: FlowDirection,
        amount: u128,
        min_child_output: u128,
        entitlement: EntitlementClass,
        checkpoint: CheckpointSensitivity,
    ) -> FlowVertex {
        let kind = match direction {
            FlowDirection::Supply => FlowNodeKind::Withdraw,
            FlowDirection::Demand => FlowNodeKind::Deposit,
        };
        mk_node(
            label,
            kind,
            Some(label),
            FlowNodePayload::TokenObligation {
                asset,
                direction,
                amount,
                min_child_output,
                entitlement,
                checkpoint,
            },
        )
    }

    #[test]
    fn ordered_supply_shortcut_expires_after_a_backward_netting_edge() {
        let asset = |tag| AssetId::erc20(Chain::Base, Address::repeat_byte(tag));
        let cfg = FlowPlannerConfig::new(asset(1));
        let mut arena = FlowDagArena::new();
        let mut add = |label: &str, tag, direction| {
            arena
                .push_vertex(mk_obligation(
                    label,
                    asset(tag),
                    direction,
                    100,
                    0,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("obligation")
        };
        let first_sup = add("first_sup", 1, FlowDirection::Supply);
        let first_dem = add("first_dem", 1, FlowDirection::Demand);
        let next_dem = add("next_dem", 2, FlowDirection::Demand);
        let last_sup = add("last_sup", 3, FlowDirection::Supply);
        let last_dem = add("last_dem", 3, FlowDirection::Demand);
        let next_sup = add("next_sup", 2, FlowDirection::Supply);
        link(&mut arena, first_sup, first_dem);
        link(&mut arena, first_dem, next_dem);
        link(&mut arena, next_dem, last_sup);
        link(&mut arena, last_dem, next_sup);

        // The first bucket is entirely forward. The second adds next_sup -> next_dem,
        // making last_dem an ancestor of last_sup despite their original slot order.
        let acc = assert_pass2_parity(arena, &cfg);
        let pairs: Vec<_> = acc
            .rewrite_witnesses
            .iter()
            .map(|w| (w.supplier_node, w.consumer_node))
            .collect();
        assert_eq!(pairs, [(first_sup, first_dem), (next_sup, next_dem)]);
    }

    #[test]
    fn dynamic_transitive_cycle_and_multi_bucket_lazy_adj_stay_acyclic() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let weth = AssetId::erc20(Chain::Base, WETH);
        let cfg = FlowPlannerConfig::new(usdc);
        let mut arena = FlowDagArena::with_capacity(16, 16);
        let fw = EntitlementClass::FungibleWallet;
        let ins = CheckpointSensitivity::Insensitive;

        // Bucket 1 (WETH, sorts before USDC): leaf demands only (Fast Path A -> lazy adj not built yet).
        let w_sup = arena
            .push_vertex(mk_obligation(
                "w_sup",
                weth,
                FlowDirection::Supply,
                500,
                400,
                fw,
                ins,
            ))
            .expect("w_sup");
        let w_dem = arena
            .push_vertex(mk_obligation(
                "w_dem",
                weth,
                FlowDirection::Demand,
                500,
                400,
                fw,
                ins,
            ))
            .expect("w_dem");

        // Bucket 2 (USDC): c_a -> s_0 and c_b -> s_1. Netting s_0 -> c_b creates path
        // c_a -> s_0 -> c_b -> s_1, which MUST invalidate ancestor cache and block s_1 -> c_a!
        let c_a = arena
            .push_vertex(mk_obligation(
                "c_a",
                usdc,
                FlowDirection::Demand,
                1_000,
                900,
                fw,
                ins,
            ))
            .expect("c_a");
        let c_b = arena
            .push_vertex(mk_obligation(
                "c_b",
                usdc,
                FlowDirection::Demand,
                1_000,
                900,
                fw,
                ins,
            ))
            .expect("c_b");
        let s_0 = arena
            .push_vertex(mk_obligation(
                "s_0",
                usdc,
                FlowDirection::Supply,
                1_000,
                900,
                fw,
                ins,
            ))
            .expect("s_0");
        let s_1 = arena
            .push_vertex(mk_obligation(
                "s_1",
                usdc,
                FlowDirection::Supply,
                1_000,
                900,
                fw,
                ins,
            ))
            .expect("s_1");
        link(&mut arena, c_a, s_0);
        link(&mut arena, c_b, s_1);
        link(&mut arena, w_dem, c_a);

        let mut acc = OptimizationAccumulator::default();
        assert!(run_pass2_netting(&mut arena, &cfg, &mut acc).is_ok());
        assert!(
            arena.topo_order_verified().is_ok(),
            "resulting DAG must stay strictly acyclic"
        );
        // WETH nets (w_sup -> w_dem) and USDC nets ONLY (s_0 -> c_b); s_1 -> c_a must be blocked.
        assert_eq!(acc.netted_flows.len(), 2);
        assert!(
            arena
                .edges()
                .iter()
                .any(|e| e.from == w_sup && e.to == w_dem)
        );
        assert!(arena.edges().iter().any(|e| e.from == s_0 && e.to == c_b));
        assert!(!arena.edges().iter().any(|e| e.from == s_1 && e.to == c_a));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "sets up two distinct RewardCheckpointed gauges with cross-bucket reachability extension"
    )]
    fn reward_checkpoint_cache_switches_and_extends_across_gauges() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(usdc);
        let mut arena = FlowDagArena::with_capacity(16, 16);

        let chk_a = arena
            .push_vertex(mk_node(
                "chk_a",
                FlowNodeKind::Claim,
                Some("chk_a"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_A,
                    reward_asset: usdc,
                },
            ))
            .expect("chk_a");
        let chk_b = arena
            .push_vertex(mk_node(
                "chk_b",
                FlowNodeKind::Claim,
                Some("chk_b"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_B,
                    reward_asset: usdc,
                },
            ))
            .expect("chk_b");

        let proof_a = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_A,
                checkpoint_id: 1,
                checkpoint_node: chk_a,
            },
        };
        let ent_a = EntitlementClass::RewardCheckpointed {
            gauge: GAUGE_A,
            checkpoint_id: 1,
        };
        let proof_b = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_B,
                checkpoint_id: 2,
                checkpoint_node: chk_b,
            },
        };
        let ent_b = EntitlementClass::RewardCheckpointed {
            gauge: GAUGE_B,
            checkpoint_id: 2,
        };

        let sa = arena
            .push_vertex(mk_obligation(
                "sa",
                usdc,
                FlowDirection::Supply,
                800,
                700,
                ent_a,
                proof_a,
            ))
            .expect("sa");
        let da_unlinked = arena
            .push_vertex(mk_obligation(
                "da_unlinked",
                usdc,
                FlowDirection::Demand,
                800,
                700,
                ent_a,
                proof_a,
            ))
            .expect("da_unlinked");
        let da_ok = arena
            .push_vertex(mk_obligation(
                "da_ok",
                usdc,
                FlowDirection::Demand,
                800,
                700,
                ent_a,
                proof_a,
            ))
            .expect("da_ok");
        let sb = arena
            .push_vertex(mk_obligation(
                "sb",
                usdc,
                FlowDirection::Supply,
                600,
                500,
                ent_b,
                proof_b,
            ))
            .expect("sb");
        let db = arena
            .push_vertex(mk_obligation(
                "db",
                usdc,
                FlowDirection::Demand,
                600,
                500,
                ent_b,
                proof_b,
            ))
            .expect("db");

        // chk_a precedes sa & da_ok (not da_unlinked); chk_b precedes sb, and da_ok precedes db
        // via sa -> da_ok added during bucket A!
        link(&mut arena, chk_a, sa);
        link(&mut arena, chk_a, da_ok);
        link(&mut arena, chk_b, sa);
        link(&mut arena, chk_b, sb);
        link(&mut arena, da_ok, db);

        let mut acc = OptimizationAccumulator::default();
        assert!(run_pass2_netting(&mut arena, &cfg, &mut acc).is_ok());
        assert!(arena.topo_order_verified().is_ok());
        // Bucket A nets sa -> da_ok (skipping da_unlinked); Bucket B nets sb -> db via
        // incremental extension chk_b -> sa -> da_ok -> db!
        assert_eq!(acc.netted_flows.len(), 2);
        assert!(arena.edges().iter().any(|e| e.from == sa && e.to == da_ok));
        assert!(arena.edges().iter().any(|e| e.from == sb && e.to == db));
        assert!(!arena.edges().iter().any(|e| e.to == da_unlinked));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers empty, singleton/zero-amount, and same-bucket multi-checkpoint transitive extension"
    )]
    fn empty_singleton_zero_amount_and_same_bucket_multi_checkpoint_transitive_extension() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(usdc);

        // 1. Empty arena -> unchanged.
        let mut empty_arena = FlowDagArena::with_capacity(0, 0);
        let mut empty_acc = OptimizationAccumulator::default();
        assert!(run_pass2_netting(&mut empty_arena, &cfg, &mut empty_acc).is_ok());
        assert_eq!(empty_acc.netted_flows.len(), 0);

        // 2. Singleton + zero-amount obligations -> unchanged.
        let mut tiny_arena = FlowDagArena::with_capacity(4, 4);
        let fw = EntitlementClass::FungibleWallet;
        let ins = CheckpointSensitivity::Insensitive;
        let _ = tiny_arena.push_vertex(mk_obligation(
            "z_sup",
            usdc,
            FlowDirection::Supply,
            0,
            0,
            fw,
            ins,
        ));
        let _ = tiny_arena.push_vertex(mk_obligation(
            "z_dem",
            usdc,
            FlowDirection::Demand,
            500,
            400,
            fw,
            ins,
        ));
        let mut tiny_acc = OptimizationAccumulator::default();
        assert!(run_pass2_netting(&mut tiny_arena, &cfg, &mut tiny_acc).is_ok());
        assert_eq!(tiny_acc.netted_flows.len(), 0);

        // 3. Same RewardCheckpointed bucket with TWO distinct checkpoint nodes (`chk1`, `chk2`):
        //    - `chk1 -> s0`, `chk1 -> d0` (nets `s0 -> d0`), and `d0 -> d1`, `chk1 -> s1`
        //      so adding `s0 -> d0` transitively makes `chk1` reach `d1` inside the SAME bucket!
        //    - `chk2 -> s2`, `chk2 -> d2` tests switching `cached_checkpoint_node` mid-bucket.
        let mut arena = FlowDagArena::with_capacity(12, 12);
        let ent = EntitlementClass::RewardCheckpointed {
            gauge: GAUGE_A,
            checkpoint_id: 7,
        };
        let chk1 = arena
            .push_vertex(mk_node(
                "chk1",
                FlowNodeKind::Claim,
                Some("chk1"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_A,
                    reward_asset: usdc,
                },
            ))
            .expect("chk1");
        let chk2 = arena
            .push_vertex(mk_node(
                "chk2",
                FlowNodeKind::Claim,
                Some("chk2"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_A,
                    reward_asset: usdc,
                },
            ))
            .expect("chk2");
        let p1 = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_A,
                checkpoint_id: 7,
                checkpoint_node: chk1,
            },
        };
        let p2 = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_A,
                checkpoint_id: 7,
                checkpoint_node: chk2,
            },
        };
        let s0 = arena
            .push_vertex(mk_obligation(
                "s0",
                usdc,
                FlowDirection::Supply,
                300,
                200,
                ent,
                p1,
            ))
            .expect("s0");
        let d0 = arena
            .push_vertex(mk_obligation(
                "d0",
                usdc,
                FlowDirection::Demand,
                300,
                200,
                ent,
                p1,
            ))
            .expect("d0");
        let s1 = arena
            .push_vertex(mk_obligation(
                "s1",
                usdc,
                FlowDirection::Supply,
                400,
                300,
                ent,
                p1,
            ))
            .expect("s1");
        let d1 = arena
            .push_vertex(mk_obligation(
                "d1",
                usdc,
                FlowDirection::Demand,
                400,
                300,
                ent,
                p1,
            ))
            .expect("d1");
        let s2 = arena
            .push_vertex(mk_obligation(
                "s2",
                usdc,
                FlowDirection::Supply,
                500,
                400,
                ent,
                p2,
            ))
            .expect("s2");
        let d2 = arena
            .push_vertex(mk_obligation(
                "d2",
                usdc,
                FlowDirection::Demand,
                500,
                400,
                ent,
                p2,
            ))
            .expect("d2");

        // `d1` is NOT initially reachable from `chk1`; it becomes reachable only after `s0 -> d0`!
        link(&mut arena, chk1, s0);
        link(&mut arena, chk1, s1);
        link(&mut arena, chk1, d0);
        link(&mut arena, d0, d1);
        link(&mut arena, chk2, s2);
        link(&mut arena, chk2, d2);

        let acc = assert_pass2_parity(arena, &cfg);
        assert_eq!(acc.netted_flows.len(), 3);
    }

    fn bf_reaches(arena: &FlowDagArena, src: GraphIdx, dst: GraphIdx) -> bool {
        if src == dst {
            return true;
        }
        let n = arena.node_count();
        let mut vis = vec![false; n];
        let mut queue = std::collections::VecDeque::new();
        if let Ok(si) = usize::try_from(src.0)
            && let Some(slot) = vis.get_mut(si)
        {
            *slot = true;
            queue.push_back(src);
        }
        while let Some(u) = queue.pop_front() {
            for edge in arena.edges() {
                if edge.from != u {
                    continue;
                }
                if edge.to == dst {
                    return true;
                }
                if let Ok(vi) = usize::try_from(edge.to.0)
                    && let Some(slot) = vis.get_mut(vi)
                    && !*slot
                {
                    *slot = true;
                    queue.push_back(edge.to);
                }
            }
        }
        false
    }

    #[expect(
        clippy::too_many_lines,
        reason = "independent unoptimized brute-force BFS Pass 2 oracle for differential parity"
    )]
    fn reference_bruteforce_pass2(
        arena: &mut FlowDagArena,
        cfg: &FlowPlannerConfig,
        acc: &mut OptimizationAccumulator,
    ) {
        use std::collections::BTreeMap;

        use super::{
            BucketContext, CheckpointSensitivity, EntitlementClass, apply_and_verify_live_netting,
            build_netting_witness, compute_netting_slippage_saved_base, display_position_label,
            extract_obligation_fields, push_fc06_note, resolve_position_id,
        };
        use crate::passes::{AvailabilityKey, CustodyKeyRef};

        type OracleKey<'a> = (
            Chain,
            CustodyKeyRef<'a>,
            AssetId,
            EntitlementClass,
            AvailabilityKey,
            u16,
        );

        let mut grouped: BTreeMap<OracleKey<'_>, (Vec<GraphIdx>, Vec<GraphIdx>)> = BTreeMap::new();
        for v in arena.vertices() {
            if !v.is_active() || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::TokenObligation {
                asset,
                direction,
                amount,
                entitlement,
                ..
            } = v.payload
                && amount > 0
            {
                let key = (
                    v.chain,
                    CustodyKeyRef::from_vertex(v),
                    asset,
                    entitlement,
                    AvailabilityKey::from(v.availability),
                    v.wave,
                );
                let (s, d) = grouped.entry(key).or_default();
                match direction {
                    FlowDirection::Supply => s.push(v.idx),
                    FlowDirection::Demand => d.push(v.idx),
                }
            }
        }
        let buckets: Vec<_> = grouped
            .into_iter()
            .filter_map(|(k, (mut s, mut d))| {
                if s.is_empty() || d.is_empty() {
                    return None;
                }
                s.sort_unstable();
                d.sort_unstable();
                Some((
                    BucketContext {
                        chain: k.0,
                        asset: k.2,
                        entitlement: k.3,
                    },
                    s,
                    d,
                ))
            })
            .collect();

        for (ctx, sups, dems) in buckets {
            for &s_idx in &sups {
                for &c_idx in &dems {
                    if s_idx == c_idx {
                        continue;
                    }
                    let Some((s_amt, s_min, s_chk)) = extract_obligation_fields(arena, s_idx)
                    else {
                        continue;
                    };
                    let Some((c_amt, c_min, c_chk)) = extract_obligation_fields(arena, c_idx)
                    else {
                        continue;
                    };
                    if s_amt == 0 || c_amt == 0 {
                        continue;
                    }
                    let combined_chk = match ctx.entitlement {
                        EntitlementClass::FungibleWallet
                        | EntitlementClass::ProtocolClaim { .. } => {
                            if matches!(
                                s_chk,
                                CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
                            ) || matches!(
                                c_chk,
                                CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
                            ) {
                                let sp = display_position_label(arena, s_idx);
                                let cp = display_position_label(arena, c_idx);
                                push_fc06_note(
                                    acc,
                                    format!(
                                        "FC-06 guard preserved separate execution for {} between `{sp}` and `{cp}`: reward checkpoint sensitivity requires verifiable invariance proof",
                                        ctx.asset
                                    ),
                                );
                                continue;
                            }
                            CheckpointSensitivity::Insensitive
                        }
                        EntitlementClass::RewardCheckpointed {
                            gauge,
                            checkpoint_id,
                        } => {
                            let (
                                CheckpointSensitivity::PreservedByWitness { proof: p1 },
                                CheckpointSensitivity::PreservedByWitness { proof: p2 },
                            ) = (s_chk, c_chk)
                            else {
                                let sp = display_position_label(arena, s_idx);
                                let cp = display_position_label(arena, c_idx);
                                push_fc06_note(
                                    acc,
                                    format!(
                                        "FC-06 guard preserved separate checkpointed flows for {} between `{sp}` and `{cp}`: both children require live ScheduledOnchainCheckpoint proofs",
                                        ctx.asset
                                    ),
                                );
                                continue;
                            };
                            let ok = p1 == p2
                                && matches!(
                                    p1,
                                    CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                                        gauge: pg,
                                        checkpoint_id: pc,
                                        checkpoint_node,
                                    } if pg == gauge
                                        && pc == checkpoint_id
                                        && checkpoint_node != s_idx
                                        && checkpoint_node != c_idx
                                        && bf_reaches(arena, checkpoint_node, s_idx)
                                        && bf_reaches(arena, checkpoint_node, c_idx)
                                );
                            if !ok {
                                let sp = display_position_label(arena, s_idx);
                                let cp = display_position_label(arena, c_idx);
                                push_fc06_note(
                                    acc,
                                    format!(
                                        "FC-06 guard preserved separate checkpointed flows for {} between `{sp}` and `{cp}`: scheduled on-chain checkpoint node is not a verified causal ancestor for the same custody account",
                                        ctx.asset
                                    ),
                                );
                                continue;
                            }
                            CheckpointSensitivity::PreservedByWitness { proof: p1 }
                        }
                        EntitlementClass::VaultShare { .. } => continue,
                    };
                    if bf_reaches(arena, c_idx, s_idx) {
                        continue;
                    }
                    let net_res = hpm_kernel::net_opposing_flows(s_amt, c_amt);
                    let (Some(s_pos), Some(c_pos)) = (
                        resolve_position_id(arena, s_idx),
                        resolve_position_id(arena, c_idx),
                    ) else {
                        continue;
                    };
                    let mut witness = build_netting_witness(
                        ctx,
                        s_idx,
                        c_idx,
                        &s_pos,
                        &c_pos,
                        (s_amt, s_min, s_chk),
                        (c_amt, c_min, c_chk),
                        net_res,
                        combined_chk,
                    );
                    if !apply_and_verify_live_netting(arena, s_idx, c_idx, net_res, &witness) {
                        continue;
                    }
                    witness.witness_digest = witness.compute_digest();
                    assert!(
                        arena
                            .push_edge(FlowGraphEdge {
                                from: s_idx,
                                to: c_idx,
                                kind: DependencyKind::TokenFlow,
                                asset: Some(ctx.asset),
                                amount_raw: Some(net_res.netted),
                                base_value_raw: None,
                            })
                            .is_ok()
                    );
                    acc.netted_flows.push(hpm_domain::NettedFlowRecord {
                        chain: ctx.chain,
                        asset: ctx.asset,
                        netted_amount_raw: net_res.netted.to_string(),
                        supplier_position: s_pos,
                        consumer_position: c_pos,
                    });
                    acc.rewrite_witnesses.push(witness);
                    acc.estimated_gas_saved_units = acc
                        .estimated_gas_saved_units
                        .saturating_add(super::GAS_SAVED_PER_NETTED_PAIR);
                    let saved = compute_netting_slippage_saved_base(cfg, ctx.asset, net_res.netted)
                        .expect("slippage");
                    acc.estimated_slippage_saved_base =
                        acc.estimated_slippage_saved_base.saturating_add(saved);
                    if net_res.remaining_supply == 0 {
                        break;
                    }
                }
            }
        }
    }

    #[track_caller]
    fn assert_pass2_parity(
        mut arena: FlowDagArena,
        cfg: &FlowPlannerConfig,
    ) -> OptimizationAccumulator {
        let mut reference = arena.clone();
        let mut expected = OptimizationAccumulator::default();
        reference_bruteforce_pass2(&mut reference, cfg, &mut expected);

        let mut acc = OptimizationAccumulator::default();
        let change = super::run_pass2_netting_tracked(&mut arena, cfg, &mut acc).expect("pass 2");
        assert_eq!(
            change == super::TopologyChange::Mutated,
            !expected.netted_flows.is_empty()
        );
        assert!(arena.topo_order_verified().is_ok());
        assert_eq!(arena, reference);
        assert_eq!(acc, expected);
        acc
    }

    #[test]
    fn rejected_child_bounds_keep_later_nettings_and_checkpoint_notes() {
        let asset = AssetId::native(Chain::Base);
        let cfg = FlowPlannerConfig::new(asset);
        let mut arena = FlowDagArena::new();
        let mut add = |label: &str, direction, amount, floor, checkpoint| {
            arena
                .push_vertex(mk_obligation(
                    label,
                    asset,
                    direction,
                    amount,
                    floor,
                    EntitlementClass::FungibleWallet,
                    checkpoint,
                ))
                .expect("obligation")
        };
        let plain = CheckpointSensitivity::Insensitive;
        let supply = add("supply", FlowDirection::Supply, 10, 10, plain);
        let demand = FlowDirection::Demand;
        add("floor", demand, 10, 11, plain);
        add("overflow", demand, u128::MAX - 9, 0, plain);
        add(
            "checkpoint",
            demand,
            10,
            11,
            CheckpointSensitivity::RequiresOnchainCheckpoint {
                checkpoint_tag: alloy_primitives::B256::repeat_byte(1),
            },
        );
        let exact = add("exact", demand, u128::MAX - 10, 0, plain);

        let acc = assert_pass2_parity(arena, &cfg);
        assert_eq!(acc.diagnostics.len(), 1);
        assert_eq!(acc.rewrite_witnesses.len(), 1);
        let witness = acc.rewrite_witnesses.first().expect("inclusive sum limit");
        assert_eq!(witness.supplier_node, supply);
        assert_eq!(witness.consumer_node, exact);
        assert_eq!(witness.netted_amount, 10);
    }

    #[test]
    fn shared_barrier_retries_failed_and_partial_pairs_and_preserves_fc06_notes() {
        let asset = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(asset);
        let mut arena = FlowDagArena::new();
        let mut add = |name: &str, dir, amount, min| {
            arena
                .push_vertex(mk_obligation(
                    name,
                    asset,
                    dir,
                    amount,
                    min,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("obligation")
        };
        let blocked = add("blocked", FlowDirection::Demand, 5, 0);
        let partial = add("partial", FlowDirection::Demand, 7, 0);
        let tail = add("tail", FlowDirection::Demand, 5, 0);
        let rejected = add("rejected", FlowDirection::Supply, 2, 3);
        let small = add("small", FlowDirection::Supply, 3, 0);
        let large = add("large", FlowDirection::Supply, 9, 0);
        let stranded = add("stranded", FlowDirection::Supply, 1, 0);
        let free = add("free", FlowDirection::Supply, 5, 0);
        for supplier in [rejected, small, large, stranded] {
            link(&mut arena, blocked, supplier);
        }

        // Identical multi-predecessor barriers can exhaust the scan without any rewrite.
        let mut all_blocked = arena.clone();
        link(&mut all_blocked, blocked, free);
        for supplier in [rejected, small, large, stranded, free] {
            link(&mut all_blocked, partial, supplier);
            link(&mut all_blocked, tail, supplier);
        }
        assert_eq!(
            assert_pass2_parity(all_blocked, &cfg),
            OptimizationAccumulator::default()
        );

        // The rejected supplier fails its child floor. The free supplier must still see
        // the blocked demand even after the marked suppliers reach the end of the list.
        let acc = assert_pass2_parity(arena.clone(), &cfg);
        let pairs: Vec<_> = acc
            .rewrite_witnesses
            .iter()
            .map(|w| (w.supplier_node, w.consumer_node, w.netted_amount))
            .collect();
        assert_eq!(
            pairs,
            [
                (small, partial, 3),
                (large, partial, 4),
                (large, tail, 5),
                (free, blocked, 5)
            ]
        );

        // In Full mode each supplier must emit its own note before the path check.
        if let FlowNodePayload::TokenObligation { checkpoint, .. } =
            &mut arena.get_mut(blocked).expect("blocked").payload
        {
            *checkpoint = CheckpointSensitivity::RequiresOnchainCheckpoint {
                checkpoint_tag: alloy_primitives::B256::repeat_byte(1),
            };
        }
        let acc = assert_pass2_parity(arena, &cfg);
        assert_eq!(acc.diagnostics.len(), 5);
    }

    fn test_rng(seed: u64) -> impl FnMut() -> u64 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        }
    }

    #[test]
    fn randomized_shared_and_changing_barriers_match_bruteforce() {
        let asset = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(asset);
        for seed in 1..=100 {
            let mut next = test_rng(seed);
            let mut arena = FlowDagArena::new();
            let [left, right] = ["left", "right"].map(|name| {
                arena
                    .push_vertex(mk_node(
                        name,
                        FlowNodeKind::Update,
                        None,
                        FlowNodePayload::Generic,
                    ))
                    .expect("hub")
            });
            for i in 0..20 {
                let dir = if i < 8 {
                    FlowDirection::Demand
                } else {
                    FlowDirection::Supply
                };
                let amount = u128::from(next() % 9 + 1);
                let idx = arena
                    .push_vertex(mk_obligation(
                        &format!("o{i}"),
                        asset,
                        dir,
                        amount,
                        amount / 2,
                        EntitlementClass::FungibleWallet,
                        CheckpointSensitivity::Insensitive,
                    ))
                    .expect("obligation");
                if i < 8 {
                    // Netting into a demand feeding the other hub can create a new
                    // transitive barrier, invalidating the previously marked prefix.
                    match next() % 4 {
                        0 => link(&mut arena, idx, left),
                        1 => link(&mut arena, idx, right),
                        _ => {}
                    }
                } else {
                    // Runs of identical single and multiple predecessors, then a
                    // changed barrier and finally suppliers with no ancestors.
                    if i < 14 {
                        link(&mut arena, left, idx);
                    }
                    if (11..17).contains(&i) {
                        link(&mut arena, right, idx);
                    }
                }
            }
            assert_pass2_parity(arena, &cfg);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "builds randomized multi-bucket DAG with hubs, cross-bucket links, and multi-checkpoint proofs"
    )]
    fn build_random_multi_bucket_dag(seed: u64) -> FlowDagArena {
        let mut next = test_rng(seed);
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let weth = AssetId::erc20(Chain::Base, WETH);
        let mut arena = FlowDagArena::with_capacity(40, 80);

        let claim_alpha = arena
            .push_vertex(mk_node(
                "chk_a1",
                FlowNodeKind::Claim,
                Some("chk_a1"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_A,
                    reward_asset: usdc,
                },
            ))
            .expect("chk_a1");
        let claim_beta = arena
            .push_vertex(mk_node(
                "chk_a2",
                FlowNodeKind::Claim,
                Some("chk_a2"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_A,
                    reward_asset: usdc,
                },
            ))
            .expect("chk_a2");
        let claim_gamma = arena
            .push_vertex(mk_node(
                "chk_b1",
                FlowNodeKind::Claim,
                Some("chk_b1"),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE_B,
                    reward_asset: weth,
                },
            ))
            .expect("chk_b1");

        let hub_left = arena
            .push_vertex(mk_node(
                "hub_a",
                FlowNodeKind::CompilePure,
                None,
                FlowNodePayload::Generic,
            ))
            .expect("hub_a");
        let hub_right = arena
            .push_vertex(mk_node(
                "hub_b",
                FlowNodeKind::CompilePure,
                None,
                FlowNodePayload::Generic,
            ))
            .expect("hub_b");

        let mut nodes = vec![claim_alpha, claim_beta, claim_gamma, hub_left, hub_right];
        let ent_alpha = EntitlementClass::RewardCheckpointed {
            gauge: GAUGE_A,
            checkpoint_id: 1,
        };
        let ent_gamma = EntitlementClass::RewardCheckpointed {
            gauge: GAUGE_B,
            checkpoint_id: 2,
        };
        let proof_alpha = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_A,
                checkpoint_id: 1,
                checkpoint_node: claim_alpha,
            },
        };
        let proof_beta = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_A,
                checkpoint_id: 1,
                checkpoint_node: claim_beta,
            },
        };
        let proof_gamma = CheckpointSensitivity::PreservedByWitness {
            proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: GAUGE_B,
                checkpoint_id: 2,
                checkpoint_node: claim_gamma,
            },
        };

        for idx in 0_u32..24 {
            let bucket_kind = next() % 4;
            let dir = if next().is_multiple_of(2) {
                FlowDirection::Supply
            } else {
                FlowDirection::Demand
            };
            let amt = if next().is_multiple_of(11) {
                0
            } else {
                u128::from((next() % 5).saturating_add(1)).saturating_mul(100)
            };
            let (asset, ent, chk) = match bucket_kind {
                0 => (
                    usdc,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ),
                1 => (
                    weth,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ),
                2 => (
                    usdc,
                    ent_alpha,
                    if next().is_multiple_of(2) {
                        proof_alpha
                    } else {
                        proof_beta
                    },
                ),
                _ => (weth, ent_gamma, proof_gamma),
            };
            let v = arena
                .push_vertex(mk_obligation(
                    &format!("n{idx}"),
                    asset,
                    dir,
                    amt,
                    amt / 2,
                    ent,
                    chk,
                ))
                .expect("obligation");
            nodes.push(v);
        }

        // Add strictly forward DAG edges (`u < v`) including hub fan-in/fan-out and cross-bucket links.
        for j in 0..nodes.len() {
            for k in j.saturating_add(1)..nodes.len() {
                if next().is_multiple_of(6)
                    && let (Some(&u), Some(&v)) = (nodes.get(j), nodes.get(k))
                {
                    link(&mut arena, u, v);
                }
            }
        }
        arena
    }

    #[test]
    fn randomized_multi_bucket_differential_parity_against_bruteforce_oracle() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(usdc);
        for seed in 1_u64..=40 {
            assert_pass2_parity(build_random_multi_bucket_dag(seed), &cfg);
        }
    }

    #[test]
    fn multihop_supply_chain_and_branch_rebuild_match_bruteforce_oracle() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(usdc);
        let mut arena = FlowDagArena::with_capacity(48, 64);
        let mk_d = |arena: &mut FlowDagArena, label: &str, amt: u128| {
            arena
                .push_vertex(mk_obligation(
                    label,
                    usdc,
                    FlowDirection::Demand,
                    amt,
                    amt / 2,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("demand")
        };
        let mk_s = |arena: &mut FlowDagArena, label: &str, amt: u128| {
            arena
                .push_vertex(mk_obligation(
                    label,
                    usdc,
                    FlowDirection::Supply,
                    amt,
                    amt / 2,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("supply")
        };
        let mk_op = |arena: &mut FlowDagArena, label: &str| {
            arena
                .push_vertex(mk_node(
                    label,
                    FlowNodeKind::CompilePure,
                    None,
                    FlowNodePayload::Generic,
                ))
                .expect("op")
        };

        let d_up0 = mk_d(&mut arena, "d_up0", 100);
        let d_up1 = mk_d(&mut arena, "d_up1", 100);
        let d_side = mk_d(&mut arena, "d_side", 100);
        let d_branch = mk_d(&mut arena, "d_branch", 100);
        let hub = mk_op(&mut arena, "hub");
        link(&mut arena, d_up0, hub);
        link(&mut arena, d_up1, hub);

        // Multi-hop chain: hub -> s0 -> hop1 -> s1 -> hop2 -> s2 (with extra side demand into hop2)
        // followed by a sibling branch `hub -> b_hop -> s3` (forcing `AncExtResult::Rebuilt`).
        let s0 = mk_s(&mut arena, "s0", 100);
        let hop1 = mk_op(&mut arena, "hop1");
        let s1 = mk_s(&mut arena, "s1", 100);
        let hop2 = mk_op(&mut arena, "hop2");
        let s2 = mk_s(&mut arena, "s2", 100);
        let b_hop = mk_op(&mut arena, "b_hop");
        let s3 = mk_s(&mut arena, "s3", 100);
        link(&mut arena, hub, s0);
        link(&mut arena, s0, hop1);
        link(&mut arena, hop1, s1);
        link(&mut arena, s1, hop2);
        link(&mut arena, d_side, hop2);
        link(&mut arena, hop2, s2);
        link(&mut arena, hub, b_hop);
        link(&mut arena, d_branch, b_hop);
        link(&mut arena, b_hop, s3);

        // Downstream independent demands + sink-edged demands.
        let _d_indep0 = mk_d(&mut arena, "d_indep0", 150);
        let d_sink = mk_d(&mut arena, "d_sink", 150);
        let sink_dep = mk_op(&mut arena, "sink_dep");
        link(&mut arena, d_sink, sink_dep);

        assert_pass2_parity(arena, &cfg);
    }

    #[test]
    fn sink_edged_demands_outside_sup_anc_match_bruteforce_oracle() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(usdc);
        let mut arena = FlowDagArena::with_capacity(32, 48);
        let sink = arena
            .push_vertex(mk_node(
                "sink",
                FlowNodeKind::Deposit,
                None,
                FlowNodePayload::Generic,
            ))
            .expect("sink");
        for i in 0_u32..6 {
            let _s = arena
                .push_vertex(mk_obligation(
                    &format!("s{i}"),
                    usdc,
                    FlowDirection::Supply,
                    100,
                    50,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("s");
            let d = arena
                .push_vertex(mk_obligation(
                    &format!("d{i}"),
                    usdc,
                    FlowDirection::Demand,
                    100,
                    50,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("d");
            let mid = arena
                .push_vertex(mk_node(
                    &format!("mid{i}"),
                    FlowNodeKind::CompilePure,
                    None,
                    FlowNodePayload::Generic,
                ))
                .expect("mid");
            link(&mut arena, d, mid);
            link(&mut arena, mid, sink);
        }
        assert_pass2_parity(arena, &cfg);
    }

    #[test]
    fn mixed_sup_anc_netting_edge_invalidation_matches_bruteforce_oracle() {
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let cfg = FlowPlannerConfig::new(usdc);
        let mut arena = FlowDagArena::with_capacity(32, 48);
        let mk_d = |arena: &mut FlowDagArena, label: &str, amt: u128| {
            arena
                .push_vertex(mk_obligation(
                    label,
                    usdc,
                    FlowDirection::Demand,
                    amt,
                    amt / 2,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("demand")
        };
        let mk_s = |arena: &mut FlowDagArena, label: &str, amt: u128| {
            arena
                .push_vertex(mk_obligation(
                    label,
                    usdc,
                    FlowDirection::Supply,
                    amt,
                    amt / 2,
                    EntitlementClass::FungibleWallet,
                    CheckpointSensitivity::Insensitive,
                ))
                .expect("supply")
        };
        let mk_op = |arena: &mut FlowDagArena, label: &str| {
            arena
                .push_vertex(mk_node(
                    label,
                    FlowNodeKind::CompilePure,
                    None,
                    FlowNodePayload::Generic,
                ))
                .expect("op")
        };

        // `d_in_cone` feeds `s1`, so netting `s0 -> d_in_cone` creates `d0 -> s0 -> d_in_cone -> s1`
        // and MUST invalidate `dem_out_edge_epoch` (preventing a cycle `s1 -> d0`!).
        let d0 = mk_d(&mut arena, "d0", 200);
        let d_in_cone = mk_d(&mut arena, "d_in_cone", 100);
        let d_sink = mk_d(&mut arena, "d_sink", 100);
        let sink = mk_op(&mut arena, "sink");
        let s0 = mk_s(&mut arena, "s0", 150);
        let hop = mk_op(&mut arena, "hop");
        let s1 = mk_s(&mut arena, "s1", 200);
        link(&mut arena, d0, s0);
        link(&mut arena, d_in_cone, hop);
        link(&mut arena, hop, s1);
        link(&mut arena, d_sink, sink);

        assert_pass2_parity(arena, &cfg);
    }
}
