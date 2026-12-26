//! Per-attribute rules of the typed diff (design §5.4.1; DD-30).
//!
//! Pure functions over one desired position and its observation. A differing identity
//! attribute is found here and replaced by the lifecycle table, which decides whether the new
//! position may be created (DD-40); a quantity, weights, exact or term target converges by its
//! own rule; `policy` attributes are skipped, because their policy owns them. The tolerance math
//! is Kernel D's (`hpm_kernel::policy_math`), which works in `u128`, so every amount it compares
//! is narrowed first and one that does not fit blocks the position with `E6112`.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::U256;
use hpm_domain::{Bps, UnavailableReason};
use hpm_execution_ir::model::{
    Accrual, AttrKind, AttrName, AttrRole, AttrValue, BindingRecord, ChangeReason, CustomDrift,
    DesiredResource, IdentityKind, MinChange, Observed, ObservedAttr, ObservedWeights,
    RequestQuantity, ResourceObservation, ResourceSpec, TransitionKey, WeightMap,
};
use hpm_kernel::{KernelMathError, deviation_exceeds, share_within_tolerance, split_exact_u128};
use smallvec::SmallVec;

use crate::error::{Amount, AttrProblem, DiffError, ShapeProblem};

/// One transition the diff asks for, before it is addressed to its position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Change {
    /// The provider action.
    pub(super) transition: TransitionKey,
    /// Why it is asked for.
    pub(super) reason: ChangeReason,
    /// How much.
    pub(super) quantity: RequestQuantity,
}

impl Change {
    /// A create of an absent position.
    pub(super) const fn create(quantity: RequestQuantity) -> Self {
        Self {
            transition: TransitionKey::Create,
            reason: ChangeReason::Create,
            quantity,
        }
    }

    /// A destroy of a position the strategy no longer declares.
    pub(super) const fn destroy(quantity: RequestQuantity) -> Self {
        Self {
            transition: TransitionKey::Destroy,
            reason: ChangeReason::Destroy,
            quantity,
        }
    }

    /// One half of a replace for identity attribute `attr`: its destroy or its create.
    pub(super) fn replace(
        attr: &AttrName,
        transition: TransitionKey,
        quantity: RequestQuantity,
    ) -> Self {
        Self {
            transition,
            reason: ChangeReason::Replace { attr: attr.clone() },
            quantity,
        }
    }
}

/// What the diff decides for one position that no rule blocks as a whole. A rule that does
/// block it is the `Err` of a `Result<Outcome, DiffError>` instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Outcome {
    /// Transitions: the quantity's first, then the other targets in attribute order; a
    /// replace's destroy before its create.
    pub(super) changes: Vec<Change>,
    /// Updates that a provider's `drift` verdict blocks (`E6103`), one per attribute; the
    /// position's other changes still go ahead.
    pub(super) drift_blocked: Vec<DiffError>,
    /// The principal basis to write back, when it changes (DD-30).
    pub(super) basis: Option<U256>,
}

impl Outcome {
    /// An outcome of one change.
    pub(super) fn single(change: Change) -> Self {
        Self {
            changes: vec![change],
            ..Self::default()
        }
    }
}

/// The quantity target of a resource: its one `role = "target"` attribute of kind `quantity`,
/// the amount `plan.amount` of every create, increase and decrease and `plan.observed` of a
/// destroy refer to.
#[derive(Clone, Copy, Debug)]
struct Quantity<'a> {
    /// The attribute.
    name: &'a AttrName,
    /// Drift tolerance.
    tolerance_bps: Bps,
    /// Smallest change worth a transaction.
    min_change: MinChange,
    /// Whether the amount grows by itself.
    accrual: Accrual,
}

/// The resource's quantity target, if it declares one.
///
/// A resource has one amount per action (`plan.amount`), so a schema with two quantity targets
/// is refused (`E3107`).
fn quantity_target(spec: &ResourceSpec) -> Result<Option<Quantity<'_>>, DiffError> {
    let mut targets = spec
        .attrs
        .iter()
        .filter_map(|(name, attr)| match (attr.role, &attr.kind) {
            (
                AttrRole::Target,
                &AttrKind::Quantity {
                    tolerance_bps,
                    min_change,
                    accrual,
                },
            ) => Some(Quantity {
                name,
                tolerance_bps,
                min_change,
                accrual,
            }),
            _ => None,
        });
    match (targets.next(), targets.next()) {
        (first, None) => Ok(first),
        (_, Some(second)) => Err(shape(second.name, ShapeProblem::SecondQuantityTarget)),
    }
}

/// What a create of the declared position is funded with: its `initial` amount, else, for a
/// derived position, its non-zero quantity target. `None` when neither exists: the diff then
/// creates nothing (a policy leg may fund a derived position; a bound one must be imported).
pub(super) fn create_quantity(
    desired: &DesiredResource,
    spec: &ResourceSpec,
) -> Result<Option<RequestQuantity>, DiffError> {
    if let Some(initial) = desired.initial {
        return Ok(Some(RequestQuantity::Initial(initial.amount)));
    }
    if spec.identity == IdentityKind::Bound {
        return Ok(None);
    }
    let Some(quantity) = quantity_target(spec)? else {
        return Ok(None);
    };
    match desired.attrs.get(quantity.name) {
        None => Ok(None),
        Some(AttrValue::Quantity(target)) if target.is_zero() => Ok(None),
        Some(AttrValue::Quantity(target)) => Ok(Some(RequestQuantity::Delta(*target))),
        Some(_) => Err(shape(quantity.name, ShapeProblem::DeclaredNotQuantity)),
    }
}

/// The whole observed amount a destroy withdraws (`plan.observed`): the observed quantity
/// target, or no amount for a resource without one.
pub(super) fn whole(
    spec: &ResourceSpec,
    observation: &ResourceObservation,
) -> Result<RequestQuantity, DiffError> {
    let Some(quantity) = quantity_target(spec)? else {
        return Ok(RequestQuantity::None);
    };
    match known_attr(observation, quantity.name)? {
        ObservedAttr::Quantity(amount) => Ok(RequestQuantity::Whole(*amount)),
        ObservedAttr::Weights(_) | ObservedAttr::Exact(_) | ObservedAttr::Custom(_) => {
            Err(shape(quantity.name, ShapeProblem::ObservedNotQuantity))
        }
    }
}

/// The basis of a managed, accruing position the chain no longer holds: its balance is zero,
/// so `min(basis, observed)` is zero (DD-30). `None` when that changes nothing.
pub(super) fn absent_basis(
    spec: &ResourceSpec,
    binding: &BindingRecord,
) -> Result<Option<U256>, DiffError> {
    let accrues = quantity_target(spec)?.is_some_and(|quantity| quantity.accrual == Accrual::Up);
    Ok((accrues && binding.basis != Some(U256::ZERO)).then_some(U256::ZERO))
}

/// Blocks a `Create` with `E6101` if any declared attribute of `desired` was observed
/// `Unavailable(CodePin)` (for example a named pool whose code failed its manifest pin, which
/// needs no bound id to read; design §5.4.1, R5.1-15).
///
/// Missing attributes and other unavailability reasons do not block `Create` here, because
/// before a position exists its reads may require an id that has not been minted yet.
pub(super) fn create_code_pin_block(
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
) -> Result<(), DiffError> {
    for name in spec.attrs.keys() {
        if desired.attrs.contains_key(name)
            && matches!(
                observation.attrs.get(name),
                Some(Observed::Unavailable(UnavailableReason::CodePin))
            )
        {
            return Err(attr_error(name, AttrProblem::CodePin));
        }
    }
    Ok(())
}

/// The per-attribute diff of one managed position that the chain holds and whose identity
/// matches the declared one ([`identity_mismatch`] found no differing attribute).
///
/// The quantity target converges first, then every other target in attribute order. An
/// attribute observed unavailable blocks its own transition (`E6101` for `CodePin`, else
/// `E6001`) and every action whose `followed_by` names it, while other attributes still diff
/// normally (design §5.4.1, R5.1-01).
pub(super) fn converge(
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
    binding: &BindingRecord,
) -> Result<Outcome, DiffError> {
    let mut outcome = Outcome::default();
    let mut unavailable: BTreeMap<&AttrName, bool> = BTreeMap::new();
    if let Some(quantity) = quantity_target(spec)?
        && let Some(declared) = desired.attrs.get(quantity.name)
    {
        let AttrValue::Quantity(target) = declared else {
            return Err(shape(quantity.name, ShapeProblem::DeclaredNotQuantity));
        };
        match observation.attrs.get(quantity.name) {
            Some(Observed::Known(ObservedAttr::Quantity(amount))) => {
                let decimals = desired.quantity_decimals.get(quantity.name).copied();
                let min_change = quantity
                    .min_change
                    .resolve(decimals)
                    .ok_or_else(|| shape(quantity.name, ShapeProblem::MissingQuantityDecimals))?;
                let step =
                    converge_quantity(quantity, min_change, *target, *amount, binding.basis)?;
                outcome.changes.extend(step.change);
                outcome.basis = step.basis;
            }
            Some(Observed::Known(_)) => {
                return Err(shape(quantity.name, ShapeProblem::ObservedNotQuantity));
            }
            Some(Observed::Unavailable(UnavailableReason::CodePin)) => {
                unavailable.insert(quantity.name, true);
                outcome
                    .drift_blocked
                    .push(attr_error(quantity.name, AttrProblem::CodePin));
            }
            Some(Observed::Unavailable(_)) | None => {
                unavailable.insert(quantity.name, false);
                outcome.drift_blocked.push(unobserved(quantity.name));
            }
        }
    }
    for (name, attr) in &spec.attrs {
        if attr.role != AttrRole::Target || matches!(attr.kind, AttrKind::Quantity { .. }) {
            continue;
        }
        let Some(declared) = desired.attrs.get(name) else {
            continue;
        };
        let observed = match observation.attrs.get(name) {
            Some(Observed::Known(value)) => value,
            Some(Observed::Unavailable(UnavailableReason::CodePin)) => {
                unavailable.insert(name, true);
                outcome
                    .drift_blocked
                    .push(attr_error(name, AttrProblem::CodePin));
                continue;
            }
            Some(Observed::Unavailable(_)) | None => {
                unavailable.insert(name, false);
                outcome.drift_blocked.push(unobserved(name));
                continue;
            }
        };
        match (&attr.kind, declared, observed) {
            (
                AttrKind::Weights { tolerance_bps, .. },
                AttrValue::Weights(weights),
                ObservedAttr::Weights(observed),
            ) => {
                if weights_drift(name, *tolerance_bps, weights, observed)? {
                    outcome.changes.push(update(name));
                }
            }
            (AttrKind::Exact | AttrKind::Term, _, ObservedAttr::Custom(drift)) => {
                custom_drift(name, drift, &mut outcome);
            }
            (AttrKind::Exact, declared, ObservedAttr::Exact(observed)) => {
                if observed != declared {
                    outcome.changes.push(update(name));
                }
            }
            _ => return Err(shape(name, ShapeProblem::KindMismatch)),
        }
    }
    if !unavailable.is_empty() {
        filter_followed_by_unavailable(&mut outcome, &spec.followed_by, &unavailable);
    }
    Ok(outcome)
}

/// Suppresses any transition in `outcome.changes` whose `followed_by` chain names an unavailable
/// attribute, recording the corresponding blocked entry with that attribute's code (`E6101` or
/// `E6001`).
fn filter_followed_by_unavailable<'a>(
    outcome: &mut Outcome,
    followed_by: &'a BTreeMap<TransitionKey, Vec<AttrName>>,
    unavailable: &BTreeMap<&'a AttrName, bool>,
) {
    let update_deps: BTreeMap<&'a AttrName, &'a [AttrName]> = followed_by
        .iter()
        .filter_map(|(key, deps)| match key {
            TransitionKey::Update(name) => Some((name, deps.as_slice())),
            _ => None,
        })
        .collect();
    let changes = core::mem::take(&mut outcome.changes);
    let mut kept = Vec::with_capacity(changes.len());
    for change in changes {
        if let Some((dependency, code_pin)) =
            followed_by_unavailable(&change.transition, followed_by, &update_deps, unavailable)
        {
            let blocked_attr = match change.reason {
                ChangeReason::Drift { attr } | ChangeReason::Replace { attr } => attr,
                _ => match change.transition {
                    TransitionKey::Update(attr) => attr,
                    _ => dependency.clone(),
                },
            };
            outcome.drift_blocked.push(DiffError::Attr {
                attr: blocked_attr,
                problem: AttrProblem::FollowedByUnavailable {
                    dependency: dependency.clone(),
                    code_pin,
                },
            });
        } else {
            kept.push(change);
        }
    }
    outcome.changes = kept;
}

/// Returns the first unavailable attribute reachable from `transition` via `followed_by`
/// (preferring a `CodePin` failure if multiple unreachable attributes exist).
fn followed_by_unavailable<'a>(
    transition: &TransitionKey,
    followed_by: &'a BTreeMap<TransitionKey, Vec<AttrName>>,
    update_deps: &BTreeMap<&'a AttrName, &'a [AttrName]>,
    unavailable: &BTreeMap<&'a AttrName, bool>,
) -> Option<(&'a AttrName, bool)> {
    let mut visited: BTreeSet<&'a AttrName> = BTreeSet::new();
    let mut stack: Vec<&'a AttrName> = followed_by
        .get(transition)
        .map_or_default(|deps| deps.iter().collect());
    let mut first_unobserved: Option<&'a AttrName> = None;
    while let Some(dep) = stack.pop() {
        if !visited.insert(dep) {
            continue;
        }
        if let Some(&is_code_pin) = unavailable.get(dep) {
            if is_code_pin {
                return Some((dep, true));
            }
            first_unobserved.get_or_insert(dep);
        }
        if let Some(&next_deps) = update_deps.get(dep) {
            stack.extend(next_deps.iter());
        }
    }
    first_unobserved.map(|dep| (dep, false))
}

/// The first identity attribute, in attribute order, whose observed value differs from the
/// declared one. Every identity value the observation reports must be known and exact first.
///
/// An identity attribute the observation does not report selects the instance instead of
/// describing it, so it cannot differ.
pub(super) fn identity_mismatch<'a>(
    desired: &DesiredResource,
    spec: &'a ResourceSpec,
    observation: &ResourceObservation,
) -> Result<Option<&'a AttrName>, DiffError> {
    let mut mismatch = None;
    for (name, attr) in &spec.attrs {
        if attr.role != AttrRole::Identity {
            continue;
        }
        let (Some(declared), Some(observed)) =
            (desired.attrs.get(name), observation.attrs.get(name))
        else {
            continue;
        };
        match observed {
            Observed::Known(ObservedAttr::Exact(value)) => {
                if value != declared {
                    mismatch.get_or_insert(name);
                }
            }
            Observed::Known(
                ObservedAttr::Quantity(_) | ObservedAttr::Weights(_) | ObservedAttr::Custom(_),
            ) => return Err(shape(name, ShapeProblem::IdentityNotExact)),
            Observed::Unavailable(UnavailableReason::CodePin) => {
                return Err(attr_error(name, AttrProblem::CodePin));
            }
            Observed::Unavailable(_) => return Err(unobserved(name)),
        }
    }
    Ok(mismatch)
}

/// What one quantity rule decides.
#[derive(Debug)]
struct QuantityStep {
    /// The increase or decrease, if the amount drifted.
    change: Option<Change>,
    /// The principal basis to write back, if it changes.
    basis: Option<U256>,
}

/// Converges one quantity target with Kernel D's `deviation_exceeds`.
///
/// - `accrual = "none"`: increase or decrease by the deviation, both ways.
/// - `accrual = "up"` (DD-30): the basis is lowered to `basis' = min(basis, observed)`; increase
///   by `target − observed` iff the observed amount is below the target beyond the tolerance,
///   and decrease by `basis' − target` iff `basis'` is above it beyond the tolerance, so accrued
///   interest never triggers a withdrawal. A binding that records no basis takes the observed
///   amount as its basis and decreases nothing until that basis is written back.
fn converge_quantity(
    quantity: Quantity<'_>,
    min_change: U256,
    target: U256,
    observed: U256,
    basis: Option<U256>,
) -> Result<QuantityStep, DiffError> {
    match quantity.accrual {
        Accrual::None => {
            let change = if !deviates(quantity, min_change, Amount::Observed, observed, target)? {
                None
            } else if observed < target {
                Some(drift(
                    quantity.name,
                    TransitionKey::Increase,
                    target,
                    observed,
                ))
            } else {
                Some(drift(
                    quantity.name,
                    TransitionKey::Decrease,
                    observed,
                    target,
                ))
            };
            Ok(QuantityStep {
                change,
                basis: None,
            })
        }
        Accrual::Up => {
            let lowered = basis.map_or(observed, |basis| basis.min(observed));
            let change = if observed < target
                && deviates(quantity, min_change, Amount::Observed, observed, target)?
            {
                Some(drift(
                    quantity.name,
                    TransitionKey::Increase,
                    target,
                    observed,
                ))
            } else if basis.is_some()
                && lowered > target
                && deviates(quantity, min_change, Amount::Basis, lowered, target)?
            {
                Some(drift(
                    quantity.name,
                    TransitionKey::Decrease,
                    lowered,
                    target,
                ))
            } else {
                None
            };
            Ok(QuantityStep {
                change,
                basis: (basis != Some(lowered)).then_some(lowered),
            })
        }
    }
}

/// Kernel D's `deviation_exceeds(amount, target, tolerance_bps, min_change)`.
///
/// The kernel's first test, a change of zero or below `min_change`, runs here on the full
/// 256-bit amounts, so a converged amount or a `min_change` beyond the 128-bit range never
/// blocks. Only then are `amount` (of kind `kind`) and `target` narrowed to `u128` (`E6112`).
fn deviates(
    quantity: Quantity<'_>,
    min_change: U256,
    kind: Amount,
    amount: U256,
    target: U256,
) -> Result<bool, DiffError> {
    let change = amount.abs_diff(target);
    if change.is_zero() || change < min_change {
        return Ok(false);
    }
    let amount = narrow(quantity.name, kind, amount)?;
    let target = narrow(quantity.name, Amount::Target, target)?;
    // `min_change <= change`, and two `u128` amounts differ by at most `u128::MAX`.
    let min_change = u128::try_from(min_change).unwrap_or(u128::MAX);
    deviation_exceeds(amount, target, quantity.tolerance_bps.raw(), min_change)
        .map_err(|error| kernel(quantity.name, error))
}

/// Whether a weights target drifts (design §5.4.1, R4-14): a declared key is missing, an amount
/// is idle (`unassigned`), an amount sits on a key the strategy does not declare (`foreign`, or
/// an undeclared key in `entries`), or a declared key's amount is neither the engine's exact
/// split of the total (`split_exact_u128` over the shares in ascending key order, the amounts
/// the engine itself writes) nor inside its band (`share_within_tolerance`). The exact-split arm
/// makes the rule converge when the band is narrower than the split's rounding.
fn weights_drift(
    attr: &AttrName,
    tolerance_bps: Bps,
    declared: &WeightMap,
    observed: &ObservedWeights,
) -> Result<bool, DiffError> {
    let decl_entries = declared.entries();
    if !observed.unassigned.is_zero()
        || !observed.foreign.is_empty()
        || observed.entries.len() > decl_entries.len()
        || has_undeclared_weight_key(decl_entries, &observed.entries)
    {
        return Ok(true);
    }
    let total = narrow(attr, Amount::WeightsTotal, observed.total)?;
    let mut shares: SmallVec<[u128; 16]> = SmallVec::with_capacity(decl_entries.len());
    for &(_, share) in decl_entries {
        shares.push(u128::from(share.raw()));
    }
    let mut split: SmallVec<[u128; 16]> = SmallVec::with_capacity(shares.len());
    split.resize(shares.len(), 0_u128);
    split_exact_u128(total, &shares, &mut split).map_err(|error| kernel(attr, error))?;
    let mut obs_iter = observed.entries.iter().peekable();
    for (&(key, share), &exact) in decl_entries.iter().zip(&split) {
        let Some((_, &amount)) = obs_iter.next_if(|&(obs_key, _)| *obs_key == key) else {
            return Ok(true);
        };
        let amount = narrow(attr, Amount::Weight, amount)?;
        let in_band = amount == exact
            || share_within_tolerance(amount, total, share.raw(), tolerance_bps.raw())
                .map_err(|error| kernel(attr, error))?;
        if !in_band {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` when `observed` contains any key absent from the sorted `declared` slice.
fn has_undeclared_weight_key<K: Ord, V>(declared: &[(K, V)], observed: &BTreeMap<K, U256>) -> bool {
    let mut decl_iter = declared.iter().map(|(k, _)| k);
    for obs_key in observed.keys() {
        let matched = loop {
            match decl_iter.next() {
                Some(dk) if dk < obs_key => {}
                Some(dk) if dk == obs_key => break true,
                _ => break false,
            }
        };
        if !matched {
            return true;
        }
    }
    false
}

/// Applies a provider `drift` verdict (design §5.4.1, "`CustomDrift.blocked` → `Blocked(E6103,
/// reason)`; `due` → `Update(attr)`"): a blocked verdict blocks the update (`E6103`) whether or
/// not one is due, and leaves the position's other changes alone; a due one asks for the update.
///
/// `blocked` is checked first and alone: a provider states with it that the declared value can
/// never be reached (for example, a lock mode the engine never switches), which is exactly when
/// it reports no update as due, so reading it only beside `due` would hide the block.
fn custom_drift(attr: &AttrName, verdict: &CustomDrift, outcome: &mut Outcome) {
    match &verdict.blocked {
        Some(reason) => outcome
            .drift_blocked
            .push(attr_error(attr, AttrProblem::DriftBlocked(reason.clone()))),
        None if verdict.due => outcome.changes.push(update(attr)),
        None => {}
    }
}

/// The known observed value of `attr`; `E6101` when its code pin failed, else `E6001` when
/// missing or unavailable.
fn known_attr<'o>(
    observation: &'o ResourceObservation,
    attr: &AttrName,
) -> Result<&'o ObservedAttr, DiffError> {
    match observation.attrs.get(attr) {
        Some(Observed::Known(value)) => Ok(value),
        Some(Observed::Unavailable(UnavailableReason::CodePin)) => {
            Err(attr_error(attr, AttrProblem::CodePin))
        }
        Some(Observed::Unavailable(_)) | None => Err(unobserved(attr)),
    }
}

/// An increase or decrease of `attr` by `high − low`.
fn drift(attr: &AttrName, transition: TransitionKey, high: U256, low: U256) -> Change {
    Change {
        transition,
        reason: drifted(attr),
        quantity: RequestQuantity::Delta(high.abs_diff(low)),
    }
}

/// An `update "<attr>"` for a drifted attribute.
fn update(attr: &AttrName) -> Change {
    Change {
        transition: TransitionKey::Update(attr.clone()),
        reason: drifted(attr),
        quantity: RequestQuantity::None,
    }
}

/// The reason of a change for drifted attribute `attr`.
fn drifted(attr: &AttrName) -> ChangeReason {
    ChangeReason::Drift { attr: attr.clone() }
}

/// `value` as a `u128`; `E6112` names the attribute and the amount when it does not fit.
fn narrow(attr: &AttrName, amount: Amount, value: U256) -> Result<u128, DiffError> {
    u128::try_from(value).map_err(|_| attr_error(attr, AttrProblem::OutOfRange(amount)))
}

/// A Kernel D error of `attr`'s tolerance math.
fn kernel(attr: &AttrName, error: KernelMathError) -> DiffError {
    attr_error(attr, AttrProblem::Kernel(error))
}

/// `E3107`: a value of `attr`, or its schema, does not have the shape the rule needs.
fn shape(attr: &AttrName, problem: ShapeProblem) -> DiffError {
    attr_error(attr, AttrProblem::Shape(problem))
}

/// `E6001`: the observed value of `attr` is missing or unavailable.
fn unobserved(attr: &AttrName) -> DiffError {
    attr_error(attr, AttrProblem::Unobserved)
}

/// A block of attribute `attr`.
fn attr_error(attr: &AttrName, problem: AttrProblem) -> DiffError {
    DiffError::Attr {
        attr: attr.clone(),
        problem,
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod weights_drift_tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, U256};
    use hpm_domain::Bps;
    use hpm_execution_ir::model::{AttrName, ObservedWeights, WeightMap};

    use super::weights_drift;
    use crate::error::{Amount, AttrProblem, DiffError};

    fn gauge(id: u64) -> Address {
        let mut bytes = [0u8; 20];
        if let Some(tail) = bytes.get_mut(12..20) {
            tail.copy_from_slice(&id.to_be_bytes());
        }
        Address::from(bytes)
    }

    fn bps(raw: u32) -> Result<Bps, String> {
        Bps::new(raw).map_err(|e| format!("{e:?}"))
    }

    fn attr(name: &str) -> Result<AttrName, String> {
        AttrName::new(name).map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn weights_drift_boundary_and_smallvec_spill_cases() -> Result<(), String> {
        let name = attr("votes")?;
        let g1 = gauge(10);
        let g2 = gauge(20);
        let g3 = gauge(30);
        let declared = WeightMap::new(vec![(g1, bps(3_000)?), (g2, bps(7_000)?)])
            .map_err(|e| format!("{e:?}"))?;

        // 1. Pigeonhole extra observed key + error precedence: must return Ok(true) BEFORE
        //    narrowing an overflowing `observed.total`.
        let extra = ObservedWeights {
            total: U256::MAX,
            entries: BTreeMap::from([
                (g1, U256::from(300u64)),
                (g2, U256::from(700u64)),
                (g3, U256::from(1u64)),
            ]),
            unassigned: U256::ZERO,
            foreign: BTreeMap::new(),
        };
        assert_eq!(weights_drift(&name, bps(10)?, &declared, &extra), Ok(true));

        // 2. Undeclared key strictly before, between, and after declared keys (same cardinality).
        for undeclared in [gauge(5), gauge(15), gauge(35)] {
            let obs = ObservedWeights {
                total: U256::MAX,
                entries: BTreeMap::from([
                    (g1, U256::from(300u64)),
                    (undeclared, U256::from(700u64)),
                ]),
                unassigned: U256::ZERO,
                foreign: BTreeMap::new(),
            };
            assert_eq!(weights_drift(&name, bps(10)?, &declared, &obs), Ok(true));
        }

        // 3. Missing declared key after an in-range key returns Ok(true).
        let missing_second = ObservedWeights {
            total: U256::from(1_000u64),
            entries: BTreeMap::from([(g1, U256::from(300u64))]),
            unassigned: U256::ZERO,
            foreign: BTreeMap::new(),
        };
        assert_eq!(
            weights_drift(&name, bps(10)?, &declared, &missing_second),
            Ok(true)
        );

        // 4. Missing second declared key after an overflowing first key still reports OutOfRange.
        let overflow_before_missing = ObservedWeights {
            total: U256::from(1_000u64),
            entries: BTreeMap::from([(g1, U256::MAX)]),
            unassigned: U256::ZERO,
            foreign: BTreeMap::new(),
        };
        assert_eq!(
            weights_drift(&name, bps(10)?, &declared, &overflow_before_missing),
            Err(DiffError::Attr {
                attr: name.clone(),
                problem: AttrProblem::OutOfRange(Amount::Weight),
            })
        );

        // 5. SmallVec<[u128; 16]> heap spill path (25 gauges -> 400 bps each).
        let mut pairs = Vec::with_capacity(25);
        let mut entries = BTreeMap::new();
        for idx in 1u64..=25 {
            let g = gauge(idx);
            pairs.push((g, bps(400)?));
            entries.insert(g, U256::from(40_000u64));
        }
        let wide_declared = WeightMap::new(pairs).map_err(|e| format!("{e:?}"))?;
        let wide_converged = ObservedWeights {
            total: U256::from(1_000_000u64),
            entries: entries.clone(),
            unassigned: U256::ZERO,
            foreign: BTreeMap::new(),
        };
        assert_eq!(
            weights_drift(&name, bps(0)?, &wide_declared, &wide_converged),
            Ok(false)
        );

        let mut drifted_entries = entries;
        drifted_entries.insert(gauge(25), U256::from(39_000u64));
        let wide_drifted = ObservedWeights {
            total: U256::from(1_000_000u64),
            entries: drifted_entries,
            unassigned: U256::ZERO,
            foreign: BTreeMap::new(),
        };
        assert_eq!(
            weights_drift(&name, bps(1)?, &wide_declared, &wide_drifted),
            Ok(true)
        );
        Ok(())
    }
}
