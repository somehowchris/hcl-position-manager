//! Pass 2 — Intra-Portfolio Opposing-Flow Netting (`SPEC-02 §2.2`, `FLOW-002`, `FC-06`).
//!
//! Every single netting rewrite is validated through [`hpm_kernel::verify_flow_rewrite`] via an
//! explicit [`RewriteWitness`]. Opposing flows with distinct share minima, incompatible
//! entitlements, or unverified reward checkpoints are NEVER blindly netted (`FC-06`).

use std::collections::BTreeMap;

use alloy_primitives::B256;
use hpm_domain::{
    AssetId, CanonicalWriter, Chain, DependencyKind, DiagCode, Diagnostic, GraphIdx,
    NettedFlowRecord, NodeStateDto, PositionId, Severity,
};
use hpm_kernel::{Rounding, apply_bps_u128, net_opposing_flows, verify_flow_rewrite};

use crate::dag::{
    CheckpointSensitivity, EntitlementClass, FlowDagArena, FlowDirection, FlowGraphEdge,
    FlowNodePayload, MakinaLockStatus, ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::{
    AvailabilityKey, CustodyKey, FlowPlannerConfig, OptimizationAccumulator, RewriteWitness,
};

/// Estimated EVM gas units saved per netted opposing flow pair (avoids one external DEX swap).
const GAS_SAVED_PER_NETTED_PAIR: u64 = 95_000;

/// Validates an already-constructed [`RewriteWitness`] against both `hpm_kernel::verify_flow_rewrite`
/// AND the `FC-06` checkpoint-preservation rule.
///
/// # Errors
///
/// Returns [`FlowGraphError::RewriteWitnessRejected`] if conservation fails, any child output
/// falls below its guaranteed minimum, or an unverified reward checkpoint would be disrupted.
pub fn validate_rewrite_witness(witness: &RewriteWitness) -> Result<(), FlowGraphError> {
    if matches!(
        witness.checkpoint_status,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "FC-06: opposing flow requires an onchain reward checkpoint without a preserving witness".to_owned(),
        });
    }

    verify_flow_rewrite(
        &witness.external_in,
        &witness.external_out,
        &witness.position_inflows,
        &witness.position_outflows,
        &witness.child_outputs,
        &witness.child_mins,
    )
    .map_err(|err| FlowGraphError::RewriteWitnessRejected {
        asset: witness.asset,
        reason: format!("kernel verify_flow_rewrite failed: {err}"),
    })?;

    let expected_digest = witness.compute_digest();
    if witness.witness_digest != expected_digest {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: witness.asset,
            reason: "witness digest mismatch".to_owned(),
        });
    }

    Ok(())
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
    type NettingKey = (
        Chain,
        CustodyKey,
        AssetId,
        EntitlementClass,
        AvailabilityKey,
        u16,
    );

    let mut suppliers: BTreeMap<NettingKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut consumers: BTreeMap<NettingKey, Vec<GraphIdx>> = BTreeMap::new();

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
                CustodyKey::from_vertex(vertex),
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

    let mut out_adj = arena.build_out_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

    for (key, mut sup_list) in suppliers {
        let Some(mut dem_list) = consumers.remove(&key) else {
            continue;
        };
        sup_list.sort_unstable();
        dem_list.sort_unstable();
        net_compatible_bucket(
            arena,
            &mut out_adj,
            &mut scratch,
            config,
            acc,
            key.0,
            key.2,
            key.3,
            &sup_list,
            &dem_list,
        )?;
    }

    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading bucket key components cleanly without allocating wrapper"
)]
fn net_compatible_bucket(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    chain: Chain,
    asset: AssetId,
    entitlement: EntitlementClass,
    sup_list: &[GraphIdx],
    dem_list: &[GraphIdx],
) -> Result<(), FlowGraphError> {
    let ctx = BucketContext {
        chain,
        asset,
        entitlement,
    };
    for &s_idx in sup_list {
        for &c_idx in dem_list {
            if s_idx != c_idx {
                try_net_pair(arena, out_adj, scratch, config, acc, ctx, s_idx, c_idx)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct BucketContext {
    chain: Chain,
    asset: AssetId,
    entitlement: EntitlementClass,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal pair netting helper avoiding extra heap allocation"
)]
fn try_net_pair(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    ctx: BucketContext,
    s_idx: GraphIdx,
    c_idx: GraphIdx,
) -> Result<(), FlowGraphError> {
    let Some((s_amt, s_min, s_chk, s_pos)) = extract_obligation(arena, s_idx) else {
        return Ok(());
    };
    let Some((c_amt, c_min, c_chk, c_pos)) = extract_obligation(arena, c_idx) else {
        return Ok(());
    };
    if s_amt == 0 || c_amt == 0 {
        return Ok(());
    }

    let Some(combined_chk) = check_fc06_compatibility(
        ctx.asset,
        ctx.entitlement,
        s_min,
        c_min,
        s_chk,
        c_chk,
        &s_pos,
        &c_pos,
        acc,
    ) else {
        return Ok(());
    };

    let (Ok(s_i), Ok(c_i)) = (usize::try_from(s_idx.0), usize::try_from(c_idx.0)) else {
        return Ok(());
    };
    if scratch.has_path(out_adj, c_i, s_i) {
        return Ok(());
    }

    let net_res = net_opposing_flows(s_amt, c_amt);
    if net_res.netted == 0 {
        return Ok(());
    }

    let mut witness = RewriteWitness {
        chain: ctx.chain,
        asset: ctx.asset,
        supplier_node: s_idx,
        consumer_node: c_idx,
        supplier_position: s_pos.clone(),
        consumer_position: c_pos.clone(),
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
        child_outputs: vec![s_amt, c_amt],
        child_mins: vec![s_min, c_min],
        remainder_allocated: 0,
        entitlement: ctx.entitlement,
        checkpoint_status: combined_chk,
        witness_digest: B256::ZERO,
    };
    witness.witness_digest = witness.compute_digest();

    if validate_rewrite_witness(&witness).is_err() {
        return Ok(());
    }

    apply_residual(arena, s_idx, net_res.remaining_supply, net_res.netted);
    apply_residual(arena, c_idx, net_res.remaining_demand, net_res.netted);

    arena.push_edge(FlowGraphEdge {
        from: s_idx,
        to: c_idx,
        kind: DependencyKind::TokenFlow,
        asset: Some(ctx.asset),
        amount_raw: Some(net_res.netted),
        base_value_raw: None,
    })?;
    if let Some(nbrs) = out_adj.get_mut(s_i) {
        nbrs.push(c_i);
    }

    acc.netted_flows.push(NettedFlowRecord {
        chain: ctx.chain,
        asset: ctx.asset,
        netted_amount_raw: net_res.netted.to_string(),
        supplier_position: s_pos,
        consumer_position: c_pos,
    });
    acc.rewrite_witnesses.push(witness);
    acc.estimated_gas_saved_units = acc
        .estimated_gas_saved_units
        .saturating_add(GAS_SAVED_PER_NETTED_PAIR);

    let saved = apply_bps_u128(
        net_res.netted,
        config.assumed_netting_fee_bps,
        Rounding::Down,
    )?;
    acc.estimated_slippage_saved_base = acc.estimated_slippage_saved_base.saturating_add(saved);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal FC-06 checkpoint and vault-share compatibility guard"
)]
fn check_fc06_compatibility(
    asset: AssetId,
    entitlement: EntitlementClass,
    s_min: u128,
    c_min: u128,
    s_chk: CheckpointSensitivity,
    c_chk: CheckpointSensitivity,
    s_pos: &PositionId,
    c_pos: &PositionId,
    acc: &mut OptimizationAccumulator,
) -> Option<CheckpointSensitivity> {
    if matches!(
        s_chk,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) || matches!(
        c_chk,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) {
        let mut note = Diagnostic::new(
            DiagCode::E4020,
            format!(
                "FC-06 guard preserved separate execution for {asset} between `{s_pos}` and `{c_pos}`: reward checkpoint sensitivity requires explicit preserving witness"
            ),
        );
        note.severity = Severity::Note;
        acc.diagnostics.push(note);
        return None;
    }

    // FC-06: For VaultShare flows, EVERY side carrying a non-zero share minimum MUST carry its own
    // `PreservedByWitness`; a witness on one side may NEVER waive the opposing side's share minimum.
    let s_has_witness = matches!(s_chk, CheckpointSensitivity::PreservedByWitness { .. });
    let c_has_witness = matches!(c_chk, CheckpointSensitivity::PreservedByWitness { .. });
    if matches!(entitlement, EntitlementClass::VaultShare { .. })
        && ((s_min > 0 && !s_has_witness) || (c_min > 0 && !c_has_witness))
    {
        let mut note = Diagnostic::new(
            DiagCode::E4020,
            format!(
                "FC-06 guard preserved separate vault-share flows for {asset} between `{s_pos}` and `{c_pos}`: every side with a non-zero share minimum requires a verified preserving witness"
            ),
        );
        note.severity = Severity::Note;
        acc.diagnostics.push(note);
        return None;
    }

    Some(combine_checkpoint_status(s_chk, c_chk))
}

fn extract_obligation(
    arena: &FlowDagArena,
    idx: GraphIdx,
) -> Option<(u128, u128, CheckpointSensitivity, PositionId)> {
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
        let pos_id = node
            .position_id
            .clone()
            .or_else(|| PositionId::new(format!("node_{}", idx.0)).ok())?;
        Some((amount, min_child_output, checkpoint, pos_id))
    } else {
        None
    }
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

fn combine_checkpoint_status(
    a: CheckpointSensitivity,
    b: CheckpointSensitivity,
) -> CheckpointSensitivity {
    match (a, b) {
        (
            CheckpointSensitivity::PreservedByWitness { proof_digest: d1 },
            CheckpointSensitivity::PreservedByWitness { proof_digest: d2 },
        ) => {
            if d1 == d2 {
                CheckpointSensitivity::PreservedByWitness { proof_digest: d1 }
            } else {
                let mut w = CanonicalWriter::new("hpm.dev/v1/fc06-combined-witness");
                w.write_b256(d1).write_b256(d2);
                CheckpointSensitivity::PreservedByWitness {
                    proof_digest: w.finalize(),
                }
            }
        }
        (CheckpointSensitivity::RequiresOnchainCheckpoint { checkpoint_tag }, _)
        | (_, CheckpointSensitivity::RequiresOnchainCheckpoint { checkpoint_tag }) => {
            CheckpointSensitivity::RequiresOnchainCheckpoint { checkpoint_tag }
        }
        (
            CheckpointSensitivity::PreservedByWitness { proof_digest },
            CheckpointSensitivity::Insensitive,
        )
        | (
            CheckpointSensitivity::Insensitive,
            CheckpointSensitivity::PreservedByWitness { proof_digest },
        ) => CheckpointSensitivity::PreservedByWitness { proof_digest },
        (CheckpointSensitivity::Insensitive, CheckpointSensitivity::Insensitive) => {
            CheckpointSensitivity::Insensitive
        }
    }
}
