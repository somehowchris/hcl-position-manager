//! Per-attribute rules of the typed diff (design §5.4.1; DD-30).
//!
//! Pure functions over one desired position and its observation. A differing identity
//! attribute is found here and replaced by the lifecycle table, which decides whether the new
//! position may be created (DD-40); a quantity, weights, exact or term target converges by its
//! own rule; `policy` attributes are skipped, because their policy owns them. The tolerance math
//! is Kernel D's (`hpm_kernel::policy_math`), which works in `u128`, so every amount it compares
//! is narrowed first and one that does not fit blocks the position with `E6112`.

use std::collections::{BTreeMap, HashMap};

use alloy_primitives::U256;
use hpm_domain::{Bps, ResourceTypeRef, UnavailableReason};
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
pub(super) fn converge<'a>(
    desired: &DesiredResource,
    spec: &'a ResourceSpec,
    observation: &ResourceObservation,
    binding: &BindingRecord,
    followed_by_cache: &mut HashMap<&'a ResourceTypeRef, FollowedByGraph<'a>>,
) -> Result<Outcome, DiffError> {
    let mut outcome = Outcome::default();
    let mut unavailable: SmallVec<[(&'a AttrName, bool); 4]> = SmallVec::new();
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
                unavailable.push((quantity.name, true));
                outcome
                    .drift_blocked
                    .push(attr_error(quantity.name, AttrProblem::CodePin));
            }
            Some(Observed::Unavailable(_)) | None => {
                unavailable.push((quantity.name, false));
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
                unavailable.push((name, true));
                outcome
                    .drift_blocked
                    .push(attr_error(name, AttrProblem::CodePin));
                continue;
            }
            Some(Observed::Unavailable(_)) | None => {
                unavailable.push((name, false));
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
    if !unavailable.is_empty() && !outcome.changes.is_empty() && !spec.followed_by.is_empty() {
        let graph = followed_by_cache
            .entry(&spec.type_ref)
            .or_insert_with(|| FollowedByGraph::build(&spec.followed_by));
        graph.filter_unavailable(&mut outcome, &unavailable);
    }
    Ok(outcome)
}

const UNAVAIL_OK: u8 = 0;
const UNAVAIL_UNOBSERVED: u8 = 1;
const UNAVAIL_CODE_PIN: u8 = 2;
const NON_UPDATE_SLOTS: usize = 5;

const fn non_update_slot(transition: &TransitionKey) -> Option<usize> {
    match transition {
        TransitionKey::Create => Some(0),
        TransitionKey::Increase => Some(1),
        TransitionKey::Decrease => Some(2),
        TransitionKey::Harvest => Some(3),
        TransitionKey::Destroy => Some(4),
        TransitionKey::Update(_) => None,
    }
}

#[derive(Clone, Copy, Debug)]
enum MemoState {
    Visiting,
    Cyclic,
    Done(Option<(usize, bool)>),
}

#[derive(Clone, Copy, Debug)]
struct MemoFrame {
    node: usize,
    next_rev_idx: usize,
    best_unobserved: Option<usize>,
}

/// Dense CSR index and reusable scratch buffers for one `ResourceSpec`'s `followed_by` graph.
///
/// Built lazily at most once per `ResourceSpec` across an entire [`super::diff`] pass when an
/// attribute is observed unavailable. Evaluates acyclic `followed_by` subgraphs in `O(V + E)`
/// via iterative post-order memoization (preserving exact DFS `CodePin` and first-`Unobserved`
/// priority), falling back to an exact generation-stamped dense DFS if a cycle is encountered.
#[derive(Debug)]
pub(super) struct FollowedByGraph<'a> {
    attr_ids: HashMap<&'a AttrName, usize>,
    names: Vec<&'a AttrName>,
    non_update_ranges: [(usize, usize); NON_UPDATE_SLOTS],
    update_ranges: Vec<(usize, usize)>,
    edges: Vec<usize>,
    unavail_state: Vec<u8>,
    touched_unavail: Vec<usize>,
    memo_gen: Vec<u32>,
    memo_val: Vec<MemoState>,
    memo_gen_cur: u32,
    visited_gen: Vec<u32>,
    visited_gen_cur: u32,
    dfs_stack: Vec<MemoFrame>,
    exact_stack: Vec<usize>,
}

impl<'a> FollowedByGraph<'a> {
    fn build(followed_by: &'a BTreeMap<TransitionKey, Vec<AttrName>>) -> Self {
        let mut attr_ids: HashMap<&'a AttrName, usize> = HashMap::new();
        let mut names: Vec<&'a AttrName> = Vec::new();
        let mut edge_count: usize = 0;

        let mut intern = |name: &'a AttrName| -> usize {
            if let Some(&id) = attr_ids.get(name) {
                id
            } else {
                let id = names.len();
                attr_ids.insert(name, id);
                names.push(name);
                id
            }
        };

        for (key, deps) in followed_by {
            if let TransitionKey::Update(name) = key {
                let _ = intern(name);
            }
            for dep in deps {
                let _ = intern(dep);
            }
            edge_count = edge_count.saturating_add(deps.len());
        }

        let node_count = names.len();
        let mut non_update_ranges = [(0usize, 0usize); NON_UPDATE_SLOTS];
        let mut update_ranges = vec![(0usize, 0usize); node_count];
        let mut edges = Vec::with_capacity(edge_count);

        for (key, deps) in followed_by {
            if deps.is_empty() {
                continue;
            }
            let start = edges.len();
            for dep in deps {
                if let Some(&dep_id) = attr_ids.get(dep) {
                    edges.push(dep_id);
                }
            }
            let end = edges.len();
            match key {
                TransitionKey::Update(name) => {
                    if let Some(&id) = attr_ids.get(name)
                        && let Some(range) = update_ranges.get_mut(id)
                    {
                        *range = (start, end);
                    }
                }
                other => {
                    if let Some(slot) = non_update_slot(other)
                        && let Some(range) = non_update_ranges.get_mut(slot)
                    {
                        *range = (start, end);
                    }
                }
            }
        }

        Self {
            attr_ids,
            names,
            non_update_ranges,
            update_ranges,
            edges,
            unavail_state: vec![UNAVAIL_OK; node_count],
            touched_unavail: Vec::new(),
            memo_gen: vec![0; node_count],
            memo_val: vec![MemoState::Done(None); node_count],
            memo_gen_cur: 0,
            visited_gen: vec![0; node_count],
            visited_gen_cur: 0,
            dfs_stack: Vec::new(),
            exact_stack: Vec::new(),
        }
    }

    /// Suppresses any transition in `outcome.changes` whose `followed_by` chain reaches an
    /// unavailable attribute, recording each blocked entry in place.
    fn filter_unavailable(&mut self, outcome: &mut Outcome, unavailable: &[(&AttrName, bool)]) {
        self.touched_unavail.clear();
        for &(name, is_code_pin) in unavailable {
            if let Some(&id) = self.attr_ids.get(name)
                && let Some(slot) = self.unavail_state.get_mut(id)
            {
                let next_state = if is_code_pin {
                    UNAVAIL_CODE_PIN
                } else {
                    UNAVAIL_UNOBSERVED
                };
                if *slot == UNAVAIL_OK {
                    self.touched_unavail.push(id);
                }
                if next_state > *slot {
                    *slot = next_state;
                }
            }
        }
        if self.touched_unavail.is_empty() {
            return;
        }

        self.bump_memo_gen();

        let len = outcome.changes.len();
        let mut write_idx: usize = 0;
        for read_idx in 0..len {
            let blocked_dep = outcome
                .changes
                .get(read_idx)
                .and_then(|change| self.lookup_transition(&change.transition));
            if let Some((dependency, code_pin)) = blocked_dep {
                if let Some(slot) = outcome.changes.get_mut(read_idx) {
                    let change = core::mem::replace(slot, Change::destroy(RequestQuantity::None));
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
                }
            } else {
                if write_idx != read_idx {
                    outcome.changes.swap(write_idx, read_idx);
                }
                write_idx = write_idx.saturating_add(1);
            }
        }
        outcome.changes.truncate(write_idx);

        for &id in &self.touched_unavail {
            if let Some(slot) = self.unavail_state.get_mut(id) {
                *slot = UNAVAIL_OK;
            }
        }
        self.touched_unavail.clear();
    }

    fn direct_range(&self, transition: &TransitionKey) -> (usize, usize) {
        match transition {
            TransitionKey::Update(name) => self
                .attr_ids
                .get(name)
                .and_then(|&id| self.update_ranges.get(id).copied())
                .unwrap_or((0, 0)),
            other => non_update_slot(other)
                .and_then(|slot| self.non_update_ranges.get(slot).copied())
                .unwrap_or((0, 0)),
        }
    }

    fn lookup_transition(&mut self, transition: &TransitionKey) -> Option<(&'a AttrName, bool)> {
        let (start, end) = self.direct_range(transition);
        if start >= end {
            return None;
        }
        let mut first_unobserved: Option<usize> = None;
        let mut edge_idx = end;
        while edge_idx > start {
            edge_idx = edge_idx.saturating_sub(1);
            let Some(&dep_id) = self.edges.get(edge_idx) else {
                continue;
            };
            match self.eval_node(dep_id) {
                MemoState::Done(Some((found, true))) => {
                    return self.names.get(found).copied().map(|name| (name, true));
                }
                MemoState::Done(Some((found, false))) => {
                    first_unobserved.get_or_insert(found);
                }
                MemoState::Done(None) => {}
                MemoState::Visiting | MemoState::Cyclic => {
                    return self.dfs_exact_range(start, end);
                }
            }
        }
        first_unobserved.and_then(|found| self.names.get(found).copied().map(|name| (name, false)))
    }

    fn eval_node(&mut self, start: usize) -> MemoState {
        if let Some(cached) = self.memo_get(start) {
            return cached;
        }
        let start_unavail = self.unavail_state.get(start).copied().unwrap_or(UNAVAIL_OK);
        if start_unavail == UNAVAIL_CODE_PIN {
            let done = MemoState::Done(Some((start, true)));
            self.memo_set(start, done);
            return done;
        }

        self.dfs_stack.clear();
        self.memo_set(start, MemoState::Visiting);
        let (_, start_end) = self.update_ranges.get(start).copied().unwrap_or((0, 0));
        self.dfs_stack.push(MemoFrame {
            node: start,
            next_rev_idx: start_end,
            best_unobserved: (start_unavail == UNAVAIL_UNOBSERVED).then_some(start),
        });

        let mut completed: Option<MemoState> = None;
        loop {
            while let Some(res) = completed {
                let Some(parent) = self.dfs_stack.last_mut() else {
                    return res;
                };
                match res {
                    MemoState::Cyclic | MemoState::Visiting => {
                        let node = parent.node;
                        let _ = self.dfs_stack.pop();
                        self.memo_set(node, MemoState::Cyclic);
                        completed = Some(MemoState::Cyclic);
                    }
                    MemoState::Done(Some((dep, true))) => {
                        let node = parent.node;
                        let _ = self.dfs_stack.pop();
                        let done = MemoState::Done(Some((dep, true)));
                        self.memo_set(node, done);
                        completed = Some(done);
                    }
                    MemoState::Done(Some((dep, false))) => {
                        parent.best_unobserved.get_or_insert(dep);
                        completed = None;
                    }
                    MemoState::Done(None) => {
                        completed = None;
                    }
                }
            }

            let Some(&frame) = self.dfs_stack.last() else {
                return MemoState::Done(None);
            };
            let (edge_start, _) = self
                .update_ranges
                .get(frame.node)
                .copied()
                .unwrap_or((0, 0));
            if frame.next_rev_idx <= edge_start {
                let _ = self.dfs_stack.pop();
                let res = MemoState::Done(frame.best_unobserved.map(|dep| (dep, false)));
                self.memo_set(frame.node, res);
                completed = Some(res);
                continue;
            }

            let edge_pos = frame.next_rev_idx.saturating_sub(1);
            if let Some(top) = self.dfs_stack.last_mut() {
                top.next_rev_idx = edge_pos;
            }
            let Some(&child) = self.edges.get(edge_pos) else {
                continue;
            };
            if let Some(child_state) = self.memo_get(child) {
                completed = Some(child_state);
                continue;
            }
            let child_unavail = self.unavail_state.get(child).copied().unwrap_or(UNAVAIL_OK);
            if child_unavail == UNAVAIL_CODE_PIN {
                let done = MemoState::Done(Some((child, true)));
                self.memo_set(child, done);
                completed = Some(done);
                continue;
            }
            self.memo_set(child, MemoState::Visiting);
            let (_, child_end) = self.update_ranges.get(child).copied().unwrap_or((0, 0));
            self.dfs_stack.push(MemoFrame {
                node: child,
                next_rev_idx: child_end,
                best_unobserved: (child_unavail == UNAVAIL_UNOBSERVED).then_some(child),
            });
        }
    }

    fn dfs_exact_range(&mut self, start: usize, end: usize) -> Option<(&'a AttrName, bool)> {
        self.bump_visited_gen();
        let gen_id = self.visited_gen_cur;
        self.exact_stack.clear();
        if let Some(slice) = self.edges.get(start..end) {
            self.exact_stack.extend_from_slice(slice);
        }
        let mut first_unobserved: Option<usize> = None;
        while let Some(dep_id) = self.exact_stack.pop() {
            let Some(vslot) = self.visited_gen.get_mut(dep_id) else {
                continue;
            };
            if *vslot == gen_id {
                continue;
            }
            *vslot = gen_id;

            let state = self
                .unavail_state
                .get(dep_id)
                .copied()
                .unwrap_or(UNAVAIL_OK);
            if state == UNAVAIL_CODE_PIN {
                return self.names.get(dep_id).copied().map(|name| (name, true));
            }
            if state == UNAVAIL_UNOBSERVED {
                first_unobserved.get_or_insert(dep_id);
            }
            if let Some(&(s, e)) = self.update_ranges.get(dep_id)
                && s < e
                && let Some(next_deps) = self.edges.get(s..e)
            {
                self.exact_stack.extend_from_slice(next_deps);
            }
        }
        first_unobserved.and_then(|found| self.names.get(found).copied().map(|name| (name, false)))
    }

    fn bump_memo_gen(&mut self) {
        if let Some(next) = self.memo_gen_cur.checked_add(1) {
            self.memo_gen_cur = next;
        } else {
            self.memo_gen.fill(0);
            self.memo_gen_cur = 1;
        }
    }

    fn bump_visited_gen(&mut self) {
        if let Some(next) = self.visited_gen_cur.checked_add(1) {
            self.visited_gen_cur = next;
        } else {
            self.visited_gen.fill(0);
            self.visited_gen_cur = 1;
        }
    }

    fn memo_get(&self, node: usize) -> Option<MemoState> {
        let gen_id = self.memo_gen.get(node).copied()?;
        if gen_id == self.memo_gen_cur {
            self.memo_val.get(node).copied()
        } else {
            None
        }
    }

    fn memo_set(&mut self, node: usize, state: MemoState) {
        if let Some(gen_slot) = self.memo_gen.get_mut(node) {
            *gen_slot = self.memo_gen_cur;
        }
        if let Some(val_slot) = self.memo_val.get_mut(node) {
            *val_slot = state;
        }
    }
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

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod followed_by_parity_tests {
    use core::num::NonZeroUsize;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::collections::{BTreeMap, BTreeSet};

    use hpm_execution_ir::model::{AttrName, ChangeReason, RequestQuantity, TransitionKey};

    use super::{Change, FollowedByGraph, Outcome};
    use crate::error::{AttrProblem, DiffError};

    const MAX_PARITY_WORKERS: usize = 12;

    struct RandomGraphTrial {
        n: usize,
        update_edges: Vec<(usize, Vec<usize>)>,
        inc_edges: Vec<usize>,
        masks: [Vec<(usize, bool)>; 3],
    }

    fn verify_random_trial(pool: &[AttrName], trial: &RandomGraphTrial) -> Result<(), String> {
        let mut followed_by: BTreeMap<TransitionKey, Vec<AttrName>> = BTreeMap::new();
        for (src, dsts) in &trial.update_edges {
            let mut deps = Vec::with_capacity(dsts.len());
            for &dst in dsts {
                if let Some(dname) = pool.get(dst) {
                    deps.push(dname.clone());
                }
            }
            if !deps.is_empty()
                && let Some(sname) = pool.get(*src)
            {
                followed_by.insert(TransitionKey::Update(sname.clone()), deps);
            }
        }
        if !trial.inc_edges.is_empty() {
            let mut inc_deps = Vec::with_capacity(trial.inc_edges.len());
            for &dst in &trial.inc_edges {
                if let Some(dname) = pool.get(dst) {
                    inc_deps.push(dname.clone());
                }
            }
            if !inc_deps.is_empty() {
                followed_by.insert(TransitionKey::Increase, inc_deps);
            }
        }

        let mut graph = FollowedByGraph::build(&followed_by);
        let active_attrs = pool.get(..trial.n).unwrap_or_default();
        let changes = make_all_changes(active_attrs);

        for mask in &trial.masks {
            let mut unavail = Vec::with_capacity(mask.len());
            for &(idx, code_pin) in mask {
                if let Some(name) = active_attrs.get(idx) {
                    unavail.push((name, code_pin));
                }
            }
            let mut ref_outcome = Outcome {
                changes: changes.clone(),
                ..Outcome::default()
            };
            let mut opt_outcome = ref_outcome.clone();
            let unavail_map: BTreeMap<&AttrName, bool> = unavail.iter().copied().collect();
            reference_filter(&mut ref_outcome, &followed_by, &unavail_map);
            graph.filter_unavailable(&mut opt_outcome, &unavail);
            if opt_outcome != ref_outcome {
                return Err(format!(
                    "parity mismatch: opt={opt_outcome:?}, ref={ref_outcome:?}"
                ));
            }
        }
        Ok(())
    }

    fn attr(name: &str) -> Result<AttrName, String> {
        AttrName::new(name).map_err(|e| format!("{e:?}"))
    }

    /// Verbatim reference implementation of the original `BTreeMap`/`BTreeSet` DFS filter.
    fn reference_filter<'a>(
        outcome: &mut Outcome,
        followed_by: &'a BTreeMap<TransitionKey, Vec<AttrName>>,
        unavailable: &BTreeMap<&AttrName, bool>,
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
            let mut visited: BTreeSet<&'a AttrName> = BTreeSet::new();
            let mut stack: Vec<&'a AttrName> = followed_by
                .get(&change.transition)
                .map_or_default(|deps| deps.iter().collect());
            let mut first_unobserved: Option<&'a AttrName> = None;
            let mut found = None;
            while let Some(dep) = stack.pop() {
                if !visited.insert(dep) {
                    continue;
                }
                if let Some(&is_code_pin) = unavailable.get(dep) {
                    if is_code_pin {
                        found = Some((dep, true));
                        break;
                    }
                    first_unobserved.get_or_insert(dep);
                }
                if let Some(&next_deps) = update_deps.get(dep) {
                    stack.extend(next_deps.iter());
                }
            }
            if found.is_none() {
                found = first_unobserved.map(|dep| (dep, false));
            }
            if let Some((dependency, code_pin)) = found {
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

    fn make_update_changes(attrs: &[AttrName]) -> Vec<Change> {
        attrs
            .iter()
            .map(|a| Change {
                transition: TransitionKey::Update(a.clone()),
                reason: ChangeReason::Drift { attr: a.clone() },
                quantity: RequestQuantity::None,
            })
            .collect()
    }

    fn make_all_changes(attrs: &[AttrName]) -> Vec<Change> {
        let mut out = Vec::new();
        if let Some(first) = attrs.first() {
            out.push(Change {
                transition: TransitionKey::Increase,
                reason: ChangeReason::Drift {
                    attr: first.clone(),
                },
                quantity: RequestQuantity::None,
            });
        }
        out.push(Change::create(RequestQuantity::None));
        out.push(Change::destroy(RequestQuantity::None));
        out.extend(make_update_changes(attrs));
        out
    }

    fn assert_parity(
        graph: &mut FollowedByGraph<'_>,
        followed_by: &BTreeMap<TransitionKey, Vec<AttrName>>,
        unavailable_pairs: &[(&AttrName, bool)],
        changes: &[Change],
    ) {
        let mut ref_outcome = Outcome {
            changes: changes.to_vec(),
            ..Outcome::default()
        };
        let mut opt_outcome = ref_outcome.clone();
        let unavail_map: BTreeMap<&AttrName, bool> = unavailable_pairs.iter().copied().collect();
        reference_filter(&mut ref_outcome, followed_by, &unavail_map);
        graph.filter_unavailable(&mut opt_outcome, unavailable_pairs);
        assert_eq!(opt_outcome, ref_outcome);
    }

    #[test]
    fn cycles_diamonds_duplicate_edges_and_generation_wrap_match_reference_exactly()
    -> Result<(), String> {
        let names: Vec<AttrName> = (0..8)
            .map(|i| attr(&format!("a{i}")))
            .collect::<Result<_, _>>()?;
        let a = |i: usize| -> Result<AttrName, String> {
            names
                .get(i)
                .cloned()
                .ok_or_else(|| "index out of bounds".to_owned())
        };

        // Mix of self-loop, 2-cycle, 3-cycle, diamond, duplicate deps, and non-Update roots.
        let followed_by = BTreeMap::from([
            (TransitionKey::Increase, vec![a(0)?, a(3)?, a(0)?]),
            (TransitionKey::Create, vec![a(4)?]),
            (TransitionKey::Destroy, vec![a(6)?, a(7)?]),
            (TransitionKey::Update(a(0)?), vec![a(1)?, a(2)?]),
            (TransitionKey::Update(a(1)?), vec![a(0)?, a(5)?]),
            (TransitionKey::Update(a(2)?), vec![a(3)?, a(5)?, a(2)?]),
            (TransitionKey::Update(a(3)?), vec![a(4)?, a(1)?]),
            (TransitionKey::Update(a(4)?), vec![a(5)?, a(6)?]),
            (TransitionKey::Update(a(5)?), vec![a(7)?]),
            (TransitionKey::Update(a(6)?), vec![a(7)?]),
        ]);

        let mut graph = FollowedByGraph::build(&followed_by);
        let changes = make_all_changes(&names);

        // Multiple consecutive calls with shifting unavailable sets (tests state cleanup + reuse).
        let unreferenced = attr("unrelated_attr")?;
        let scenarios: [Vec<(&AttrName, bool)>; 6] = [
            vec![(&unreferenced, true)],
            vec![(names.get(7).ok_or("n7")?, false)],
            vec![
                (names.get(5).ok_or("n5")?, false),
                (names.get(7).ok_or("n7")?, true),
            ],
            vec![
                (names.get(1).ok_or("n1")?, false),
                (names.get(6).ok_or("n6")?, true),
                (names.get(2).ok_or("n2")?, false),
            ],
            vec![
                (names.first().ok_or("n0")?, true),
                (names.get(4).ok_or("n4")?, false),
            ],
            vec![(names.get(2).ok_or("n2")?, true)],
        ];
        for scen in &scenarios {
            assert_parity(&mut graph, &followed_by, scen, &changes);
        }

        // Force u32::MAX generation wrap-around on both memo and visited counters.
        graph.memo_gen_cur = u32::MAX;
        graph.visited_gen_cur = u32::MAX;
        for scen in &scenarios {
            assert_parity(&mut graph, &followed_by, scen, &changes);
        }
        Ok(())
    }

    #[test]
    fn randomized_500_graphs_match_reference_verbatim() -> Result<(), String> {
        let pool: Vec<AttrName> = (0..14)
            .map(|i| attr(&format!("n{i:02}")))
            .collect::<Result<_, _>>()?;
        let mut seed: u64 = 0x5EED_CAFE_BABE_1234;
        let mut next_u64 = || -> u64 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            seed
        };

        let mut trials = Vec::with_capacity(500);
        for trial in 0..500usize {
            let n = usize::try_from(next_u64() % 11)
                .unwrap_or(0)
                .saturating_add(3);
            let mut update_edges = Vec::with_capacity(n);
            let dag_only = trial % 2 == 0;
            for src in 0..n {
                let deg = usize::try_from(next_u64() % 4).unwrap_or(0);
                let mut deps = Vec::with_capacity(deg);
                for _ in 0..deg {
                    let dst = if dag_only && src.saturating_add(1) < n {
                        let span = n.saturating_sub(src.saturating_add(1));
                        src.saturating_add(1)
                            .saturating_add(usize::try_from(next_u64()).unwrap_or(0) % span)
                    } else {
                        usize::try_from(next_u64()).unwrap_or(0) % n
                    };
                    deps.push(dst);
                }
                if !deps.is_empty() {
                    update_edges.push((src, deps));
                }
            }
            let inc_deg = usize::try_from(next_u64() % 3).unwrap_or(0);
            let mut inc_edges = Vec::with_capacity(inc_deg);
            for _ in 0..inc_deg {
                inc_edges.push(usize::try_from(next_u64()).unwrap_or(0) % n);
            }
            let masks = core::array::from_fn(|_| {
                let mut unavail = Vec::new();
                for idx in 0..n {
                    match next_u64() % 7 {
                        0 => unavail.push((idx, true)),
                        1 | 2 => unavail.push((idx, false)),
                        _ => {}
                    }
                }
                unavail
            });
            trials.push(RandomGraphTrial {
                n,
                update_edges,
                inc_edges,
                masks,
            });
        }

        let workers = std::thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_PARITY_WORKERS)
            .min(trials.len().max(1));
        let next_idx = AtomicUsize::new(0);
        let pool_ref = pool.as_slice();
        let trials_ref = trials.as_slice();
        let run_worker = || -> Result<(), String> {
            loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                let Some(trial) = trials_ref.get(idx) else {
                    break;
                };
                verify_random_trial(pool_ref, trial)?;
            }
            Ok(())
        };
        let first_err: Option<String> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 1..workers {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut err = run_worker().err();
            for handle in handles {
                match handle.join() {
                    Ok(Err(e)) if err.is_none() => err = Some(e),
                    Err(_) if err.is_none() => {
                        err = Some("followed_by parity worker panicked".to_owned());
                    }
                    Ok(Ok(()) | Err(_)) | Err(_) => {}
                }
            }
            err
        });
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    #[test]
    fn deep_chain_2000_nodes_is_stack_safe_and_exact() -> Result<(), String> {
        let len = 2_000usize;
        let names: Vec<AttrName> = (0..len)
            .map(|i| attr(&format!("d{i:04}")))
            .collect::<Result<_, _>>()?;
        let mut followed_by = BTreeMap::new();
        for i in 0..len.saturating_sub(1) {
            if let (Some(src), Some(dst)) = (names.get(i), names.get(i.saturating_add(1))) {
                followed_by.insert(TransitionKey::Update(src.clone()), vec![dst.clone()]);
            }
        }
        let mut graph = FollowedByGraph::build(&followed_by);
        let tail = names.last().ok_or("empty chain")?;
        let mut outcome = Outcome {
            changes: make_update_changes(names.get(..len.saturating_sub(1)).unwrap_or_default()),
            ..Outcome::default()
        };
        graph.filter_unavailable(&mut outcome, &[(tail, true)]);
        assert_eq!(outcome.changes, Vec::new());
        assert_eq!(outcome.drift_blocked.len(), len.saturating_sub(1));
        assert!(outcome.drift_blocked.iter().all(|err| {
            matches!(
                err,
                DiffError::Attr {
                    problem: AttrProblem::FollowedByUnavailable {
                        dependency,
                        code_pin: true
                    },
                    ..
                } if dependency == tail
            )
        }));
        Ok(())
    }
}
