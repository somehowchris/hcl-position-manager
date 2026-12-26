//! Pass 2 — Intra-Portfolio Opposing-Flow Netting (`SPEC-02 §2.2`, `FLOW-002`, `FC-06`).
//!
//! Every single netting rewrite is validated through [`hpm_kernel::verify_flow_rewrite`] via an
//! authenticated [`RewriteWitness`] binding actual before/after obligation balances, entitlement,
//! and non-zero per-child checkpoint preservation proofs. Opposing flows with distinct share
//! minima, incompatible entitlements, or unverified reward checkpoints are NEVER blindly netted.

use std::collections::BTreeMap;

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

        let mut suppliers: BTreeMap<NettingKey<'_>, Vec<GraphIdx>> = BTreeMap::new();
        let mut consumers: BTreeMap<NettingKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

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
                match direction {
                    FlowDirection::Supply => suppliers.entry(key).or_default().push(vertex.idx),
                    FlowDirection::Demand => consumers.entry(key).or_default().push(vertex.idx),
                }
            }
        }

        let mut matched = Vec::new();
        for (key, mut sup_list) in suppliers {
            let Some(mut dem_list) = consumers.remove(&key) else {
                continue;
            };
            sup_list.sort_unstable();
            dem_list.sort_unstable();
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

    let mut in_adj = arena.build_in_adjacency();
    let needs_out_adj = buckets
        .iter()
        .any(|(ctx, _, _)| matches!(ctx.entitlement, EntitlementClass::RewardCheckpointed { .. }));
    let mut out_adj = if needs_out_adj {
        arena.build_out_adjacency()
    } else {
        Vec::new()
    };
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());
    let mut mutated = TopologyChange::Unchanged;

    for (ctx, sup_list, dem_list) in buckets {
        if net_compatible_bucket(
            arena,
            &mut in_adj,
            &mut out_adj,
            &mut scratch,
            config,
            acc,
            ctx,
            &sup_list,
            &dem_list,
        )? == TopologyChange::Mutated
        {
            mutated = TopologyChange::Mutated;
        }
    }

    Ok(mutated)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fc06Mode {
    Trivial,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AncestorSet {
    Empty,
    MarkedInAux,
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
    clippy::too_many_arguments,
    reason = "internal helper threading bucket context and live scratch buffers cleanly"
)]
fn net_compatible_bucket(
    arena: &mut FlowDagArena,
    in_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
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
    let mut last_marked_sup: Option<usize> = None;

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

        // Mark every ancestor `c` that can reach `s_i` ONCE per supplier using reverse `in_adj`,
        // turning every inner-loop `has_path(c_i -> s_i)` check into O(1). Adding outgoing edges
        // `s_i -> c_i` (with `c_i ∉ Anc(s_i)`) never changes `Anc(s_i)`.
        let anc_set = if in_adj.get(s_i).is_none_or(smallvec::SmallVec::is_empty) {
            last_marked_sup = None;
            AncestorSet::Empty
        } else {
            if let Some(prev_s) = last_marked_sup
                && in_adj.get(s_i).is_some_and(|ins| ins.contains(&prev_s))
                && !scratch.is_aux_marked(s_i)
            {
                scratch.extend_reachable_aux(in_adj, s_i);
            } else {
                scratch.mark_reachable_aux(in_adj, s_i);
            }
            last_marked_sup = Some(s_i);
            AncestorSet::MarkedInAux
        };

        for j in d_cursor..dem_list.len() {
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
            let blocked_by_path = anc_set == AncestorSet::MarkedInAux && scratch.is_aux_marked(c_i);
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
                try_net_pair(arena, in_adj, out_adj, scratch, config, acc, pair_ctx)?
            {
                mutated = TopologyChange::Mutated;
                s_rem = net_res.remaining_supply;
                if let Some(slot) = dem_remaining.get_mut(j) {
                    *slot = net_res.remaining_demand;
                }
                if s_rem == 0 {
                    break;
                }
            }
        }
    }
    Ok(mutated)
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
    in_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    pair: NetPairContext,
) -> Result<Option<hpm_kernel::NettingResult>, FlowGraphError> {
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
            out_adj,
            scratch,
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
    if let Some(preds) = in_adj.get_mut(pair.c_i) {
        preds.push(pair.s_i);
    }
    if let Some(nbrs) = out_adj.get_mut(pair.s_i) {
        nbrs.push(pair.c_i);
    }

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
    Ok(Some(net_res))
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
    out_adj: &[smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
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
                    out_adj,
                    scratch,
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
    out_adj: &[smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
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
    chk_i != s_i
        && chk_i != c_i
        && scratch.has_path(out_adj, chk_i, s_i)
        && scratch.has_path(out_adj, chk_i, c_i)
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
