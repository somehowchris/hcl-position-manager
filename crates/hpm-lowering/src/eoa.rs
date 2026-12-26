//! Lowering for a sequential holder (an EOA): one executable per call, sent one at a time behind
//! receipts (design §5.8 "EOA", INV-DS-07).
//!
//! Step `k` is `EoaTx { from: holder, nonce: first_nonce + k }` carrying call `k`'s exact bytes,
//! with every bound assigned a mode by [`assign_enforcement`]. Three round rules hold across
//! steps: no step spends an asset an earlier step yields without an enforced amount (`E7101`),
//! an `Allowance` mode is backed by the approval it names, and no ERC-20 approval exceeds what
//! its consumers may spend (DD-43). There is no blanket refusal of plain calldata and no
//! unguarded-sequence policy on this path: each step's bounds are its own. The allowlists a
//! [`LoweringPolicy`] sets are enforced (`E5005`).
//!
//! The gas ceiling of every executable is left at zero: the runtime sets it from simulation
//! (DD-28), and it is not part of the executable id. `code_pins` stays empty: on an EOA every
//! pin is a `CodeIdentity` step bound that carries the whole [`CodeIdentity`] (a clone, an
//! attestation or a precompile class has no single runtime code hash a `SealedCodePin` could
//! hold); a gate that re-checks code reads the identities from those bounds.
//!
//! [`CodeIdentity`]: hpm_execution_ir::model::CodeIdentity
//! [`assign_enforcement`]: crate::enforcement::assign_enforcement

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, HashMap};
use std::iter;

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{AssetId, ExecutableId};
use hpm_execution_ir::model::{
    ApprovalSpec, BoundCall, BoundKind, Envelope, EoaTx, IntentIndex, SealedExecutable, StepBound,
    YieldClass, YieldClassMap,
};

use crate::enforcement::{
    assign_atomic, assign_eoa, verify_allowance_caps, verify_exact_approvals, yields_for_call,
};
use crate::guard::SnapshotPostConditionBundle;
use crate::multicall3::ERC20_APPROVE_SELECTOR;
use crate::seal::v2::compute_executable_id;
use crate::spec::LoweringPolicy;
use crate::v2::{ChainSubject, PolicyRule, RoundLoweringError, RoundLoweringRequest};

/// Lowers a round for the EOA `holder`: one sealed executable per call, in nonce order.
///
/// Reached through [`crate::v2::lower_round`], which dispatches on the account stack.
///
/// # Errors
///
/// Returns [`RoundLoweringError`]: `E2109` for a call, bound or plan block on another chain,
/// `E8103` for a call out of position, `E3004` for an approval whose calldata is not its spec,
/// `E5005` outside a policy allowlist, `E7101` and `E7100` from the round rules and
/// enforcement, and `E8020` when a nonce overflows.
pub(crate) fn lower_eoa_round(
    req: &RoundLoweringRequest<'_>,
    holder: Address,
) -> Result<Vec<SealedExecutable>, RoundLoweringError> {
    let assigned = assign_ordered_round(req, holder, BTreeMap::new())?;
    req.calls
        .iter()
        .zip(assigned.bounds)
        .map(|(call, bounds)| seal_step(req, holder, call, bounds))
        .collect()
}

pub(crate) struct AssignedRound {
    pub(crate) bounds: Vec<Vec<StepBound>>,
    pub(crate) guards: BTreeMap<u16, SnapshotPostConditionBundle>,
}

pub(crate) fn assign_ordered_round(
    req: &RoundLoweringRequest<'_>,
    holder: Address,
    mut routed_bounds: BTreeMap<u16, Vec<StepBound>>,
) -> Result<AssignedRound, RoundLoweringError> {
    if req.plan_block.chain != req.chain {
        return Err(RoundLoweringError::WrongChain {
            subject: ChainSubject::PlanBlock,
            expected: req.chain,
            found: req.plan_block.chain,
        });
    }
    for (position, call) in req.calls.iter().enumerate() {
        check_call_shape(req, position, call)?;
        if crate::approval::unsafe_approval_calldata(call.target, holder, &call.calldata) {
            return Err(RoundLoweringError::PolicyRefused {
                call: call.index,
                rule: PolicyRule::Spender,
            });
        }
        check_policy(req.policy, call)?;
    }
    refuse_unenforced_spends(req.calls, req.classes)?;
    let mut guards = BTreeMap::new();
    let assigned = req
        .calls
        .iter()
        .map(|call| {
            if let Some(bounds) = routed_bounds.remove(&call.index) {
                return Ok(bounds);
            }
            let shape = req.call_shapes.get(&call.index);
            if req.atomic.is_some() {
                let (bounds, guard) =
                    assign_atomic(holder, call, shape, req.classes, req.deadline)?;
                if !guard.snapshotMaxSpends.is_empty() || !guard.snapshotBalanceDeltas.is_empty() {
                    guards.insert(call.index, guard);
                }
                Ok(bounds)
            } else {
                assign_eoa(holder, call, shape, req.classes, req.deadline)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    verify_allowance_caps(req.calls, &assigned)?;
    verify_exact_approvals(req.calls)?;
    Ok(AssignedRound {
        bounds: assigned,
        guards,
    })
}

/// The transaction that cancels an expired step: a zero-value self-send at its nonce (DD-42).
///
/// It is sent under the approval's cancel fee ceiling once the step is still pending at the
/// approval's expiry; whichever of the two lands consumes the nonce.
#[must_use]
pub const fn build_cancel(holder: Address, nonce: u64) -> EoaTx {
    EoaTx {
        from: holder,
        nonce,
        to: holder,
        value: U256::ZERO,
        data: Bytes::new(),
    }
}

/// Position, chain (of the call and of every bounded asset) and approval shape of one call.
pub(crate) fn check_call_shape(
    req: &RoundLoweringRequest<'_>,
    position: usize,
    call: &BoundCall,
) -> Result<(), RoundLoweringError> {
    if usize::from(call.index) != position {
        return Err(RoundLoweringError::OutOfOrder {
            position,
            index: call.index,
        });
    }
    let foreign = |subject, found| RoundLoweringError::WrongChain {
        subject,
        expected: req.chain,
        found,
    };
    if call.chain != req.chain {
        return Err(foreign(ChainSubject::Call(call.index), call.chain));
    }
    if let Some(asset) = call
        .bounds
        .iter()
        .filter_map(|declared| bounded_asset(&declared.kind))
        .find(|asset| asset.chain != call.chain)
    {
        return Err(foreign(ChainSubject::Bound(call.index), asset.chain));
    }
    let is_approve = call.calldata.first_chunk::<4>() == Some(&ERC20_APPROVE_SELECTOR);
    let consistent = call
        .approval
        .as_ref()
        .map_or(!is_approve, |spec| is_exact_approval(call, spec));
    if consistent {
        Ok(())
    } else {
        Err(RoundLoweringError::ApprovalMismatch { call: call.index })
    }
}

/// The asset a bound is about, if any.
const fn bounded_asset(bound: &BoundKind) -> Option<AssetId> {
    match bound {
        BoundKind::MaxSpent { asset, .. } | BoundKind::MinReceived { asset, .. } => Some(*asset),
        BoundKind::Deadline { .. }
        | BoundKind::Recipient { .. }
        | BoundKind::CodeIdentity { .. } => None,
    }
}

/// Whether `call` is exactly `spec.token.approve(spec.spender, spec.amount)` with no value.
///
/// ERC-20 and ERC-721 share the `approve(address,uint256)` encoding; the spec's standard says
/// whether the second word is an amount or a token id.
fn is_exact_approval(call: &BoundCall, spec: &ApprovalSpec) -> bool {
    let Some((selector, args)) = call.calldata.split_first_chunk::<4>() else {
        return false;
    };
    let (&[spender, amount], []) = args.as_chunks::<32>() else {
        return false;
    };
    call.target == spec.token
        && call.value.is_zero()
        && *selector == ERC20_APPROVE_SELECTOR
        && spender == spec.spender.into_word().0
        && amount == spec.amount.to_be_bytes::<32>()
}

/// Refuses a call outside an allowlist the policy sets (`E5005`): its selector, the spender of
/// its approval, and every recipient it bounds.
fn check_policy(policy: &LoweringPolicy, call: &BoundCall) -> Result<(), RoundLoweringError> {
    let outside = |allowlist: Option<bool>| allowlist == Some(false);
    let selector = policy.allowed_selectors.as_ref().map(|allowed| {
        call.calldata
            .first_chunk::<4>()
            .is_some_and(|selector| allowed.contains(selector))
    });
    let spender = policy
        .allowed_spenders
        .as_ref()
        .zip(call.approval.as_ref())
        .map(|(allowed, spec)| allowed.contains(&spec.spender));
    let recipients = policy.allowed_recipients.as_ref().map(|allowed| {
        call.bounds.iter().all(|declared| match declared.kind {
            BoundKind::Recipient { address } => allowed.contains(&address),
            _ => true,
        })
    });
    let rule = if outside(selector) {
        Some(PolicyRule::Selector)
    } else if outside(spender) {
        Some(PolicyRule::Spender)
    } else if outside(recipients) {
        Some(PolicyRule::Recipient)
    } else {
        None
    };
    rule.map_or(Ok(()), |rule| {
        Err(RoundLoweringError::PolicyRefused {
            call: call.index,
            rule,
        })
    })
}

/// Refuses a step that spends an asset an earlier step of the round yields without an enforced
/// amount (`E7101`).
///
/// A yield is unenforced when its class is discovered: rewards and fees whose amount only the
/// receipt tells. On a sequential holder such a credit is spent in the next round, once settled.
/// The rule reads the declared bounds, so it runs before enforcement assignment.
fn refuse_unenforced_spends(
    calls: &[BoundCall],
    classes: &YieldClassMap,
) -> Result<(), RoundLoweringError> {
    let mut unenforced: HashMap<AssetId, u16> = HashMap::new();
    for call in calls {
        if !unenforced.is_empty()
            && let Some((asset, producer)) = spent_assets(call)
                .find_map(|asset| unenforced.get(&asset).map(|&producer| (asset, producer)))
        {
            return Err(RoundLoweringError::UnenforcedCreditSpent {
                call: call.index,
                producer,
                asset,
            });
        }
        for asset in discovered_yields(call, classes) {
            unenforced.entry(asset).or_insert(call.index);
        }
    }
    Ok(())
}

/// Assets a step may spend: every declared max-spent asset, the native asset when it sends
/// value, and the token whose contract it calls (an approval or a transfer of that token needs
/// no declared bound to move it).
fn spent_assets(call: &BoundCall) -> impl Iterator<Item = AssetId> + '_ {
    let native = (!call.value.is_zero()).then(|| AssetId::native(call.chain));
    call.bounds
        .iter()
        .filter_map(|declared| match declared.kind {
            BoundKind::MaxSpent { asset, .. } => Some(asset),
            _ => None,
        })
        .chain(native)
        .chain(iter::once(AssetId::erc20(call.chain, call.target)))
}

/// Assets a step yields with the discovered class, from the class map and its declared bounds.
fn discovered_yields<'a>(
    call: &'a BoundCall,
    classes: &'a YieldClassMap,
) -> impl Iterator<Item = AssetId> + 'a {
    let classified = yields_for_call(classes, call.index)
        .filter(|&(_, &(class, _))| class == YieldClass::Discovered)
        .map(|(&(_, asset), _)| asset);
    let declared = call.bounds.iter().filter_map(|b| match b.kind {
        BoundKind::MinReceived {
            asset,
            class: YieldClass::Discovered,
            ..
        } => Some(asset),
        _ => None,
    });
    classified.chain(declared)
}

/// Seals call `call` as step `call.index` of the holder.
pub(crate) fn seal_step(
    req: &RoundLoweringRequest<'_>,
    holder: Address,
    call: &BoundCall,
    bounds: Vec<StepBound>,
) -> Result<SealedExecutable, RoundLoweringError> {
    seal_step_with_intents(req, holder, call, bounds, vec![call.intent])
}

/// Seals call `call` as step `call.index` of the holder with caller-supplied `intents`,
/// computing [`compute_executable_id`] exactly once.
pub(crate) fn seal_step_with_intents(
    req: &RoundLoweringRequest<'_>,
    holder: Address,
    call: &BoundCall,
    bounds: Vec<StepBound>,
    intents: Vec<IntentIndex>,
) -> Result<SealedExecutable, RoundLoweringError> {
    let nonce = req.first_nonce.checked_add(u64::from(call.index)).ok_or(
        RoundLoweringError::NonceOverflow {
            first_nonce: req.first_nonce,
            step: call.index,
        },
    )?;
    let mut executable = SealedExecutable {
        id: ExecutableId(B256::ZERO),
        step: call.index,
        chain: req.chain,
        envelope: Envelope::Eoa(EoaTx {
            from: holder,
            nonce,
            to: call.target,
            value: call.value,
            data: Bytes::clone(&call.calldata),
        }),
        bounds,
        code_pins: Vec::new(),
        gas_ceiling: 0,
        deadline: req.deadline,
        verify: call.verify.clone(),
        intents,
    };
    executable.id = compute_executable_id(&executable, req.plan_block);
    Ok(executable)
}
