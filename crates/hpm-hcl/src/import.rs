//! Pure import-verdict evaluator for schema-2.0.0 resources (design §5.1 "Seam").
//!
//! Evaluates a provider resource's `import { owned, refuse ... }` block against an already
//! observed [`ResourceObservation`] at the pinned block. Zero I/O, zero `dyn`, zero `unsafe`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256};
use hpm_domain::{BlockRef, Bps, ResourceAddress};
use hpm_execution_ir::model::{
    AttrName, DesiredResource, Observed, ReadValues, ResourceObservation,
};
use smallvec::SmallVec;

use crate::observe::{attr_value_to_recipe, holder_address};
use crate::provider::{CompiledProvider, ProviderObservation};
use crate::recipe::{Node, RecipeValue, Scope, Slot, TypedExpr, eval};
use crate::v2::CompiledStrategy;

/// Outcome of evaluating a provider's `import` block against a [`ResourceObservation`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed import verdict outcomes (design §5.1)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportVerdict {
    /// The position is owned by the strategy's holder and passes every `refuse` check.
    Owned,
    /// The position is not owned by the strategy's holder (or ownership could not be verified).
    NotOwned,
    /// The position is owned, but a provider `import.refuse` rule rejects importing it.
    Refused {
        /// Refusal rule label.
        name: String,
        /// Human-readable refusal reason.
        reason: String,
    },
}

/// Zero-allocation fast check: returns `true` iff `expr` references any lazy scope slot
/// (`self.*`, `contract.*`, `deployment.*`, or `vars.*`). Expressions that only inspect
/// `read.*`, `account`, `block`, or literals skip `SlotRefs` / `VarMask` setup entirely.
fn expr_uses_lazy_slot(expr: &TypedExpr) -> bool {
    match &expr.node {
        Node::Literal(_) | Node::Local(_) => false,
        Node::Slot(slot) => matches!(
            slot,
            Slot::Attr(_) | Slot::Contract(_) | Slot::Deployment(_) | Slot::Var(_)
        ),
        Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
            expr_uses_lazy_slot(base)
        }
        Node::Binary { lhs, rhs, .. }
        | Node::Index {
            base: lhs,
            key: rhs,
        } => expr_uses_lazy_slot(lhs) || expr_uses_lazy_slot(rhs),
        Node::Conditional {
            condition,
            then,
            otherwise,
        } => {
            expr_uses_lazy_slot(condition)
                || expr_uses_lazy_slot(then)
                || expr_uses_lazy_slot(otherwise)
        }
        Node::List(items) | Node::Builtin { args: items, .. } | Node::Call { args: items, .. } => {
            items.iter().any(expr_uses_lazy_slot)
        }
        Node::Tuple(fields) => fields.iter().any(|(_, val)| expr_uses_lazy_slot(val)),
        Node::For(comp) => {
            expr_uses_lazy_slot(&comp.collection)
                || comp.key.as_ref().is_some_and(expr_uses_lazy_slot)
                || expr_uses_lazy_slot(&comp.value)
                || comp.filter.as_ref().is_some_and(expr_uses_lazy_slot)
        }
    }
}

/// Stack-inline deduplicated set of slot names referenced by an expression or its transitive
/// `observe.vars` dependency cone.
#[derive(Default)]
struct SlotRefs<'a> {
    attrs: SmallVec<[&'a str; 8]>,
    contracts: SmallVec<[&'a str; 8]>,
    deployments: SmallVec<[&'a str; 8]>,
    vars: SmallVec<[&'a str; 8]>,
}

#[inline]
fn contains_str(list: &[&str], target: &str) -> bool {
    list.contains(&target)
}

#[inline]
fn push_unique<'a>(list: &mut SmallVec<[&'a str; 8]>, name: &'a str) {
    if !contains_str(list, name) {
        list.push(name);
    }
}

fn collect_slot_refs<'a>(expr: &'a TypedExpr, refs: &mut SlotRefs<'a>) {
    match &expr.node {
        Node::Literal(_) | Node::Local(_) => {}
        Node::Slot(slot) => match slot {
            Slot::Attr(name) => push_unique(&mut refs.attrs, name.as_str()),
            Slot::Contract(name) => push_unique(&mut refs.contracts, name.as_str()),
            Slot::Deployment(name) => push_unique(&mut refs.deployments, name.as_str()),
            Slot::Var(name) => push_unique(&mut refs.vars, name.as_str()),
            _ => {}
        },
        Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
            collect_slot_refs(base, refs);
        }
        Node::Binary { lhs, rhs, .. }
        | Node::Index {
            base: lhs,
            key: rhs,
        } => {
            collect_slot_refs(lhs, refs);
            collect_slot_refs(rhs, refs);
        }
        Node::Conditional {
            condition,
            then,
            otherwise,
        } => {
            collect_slot_refs(condition, refs);
            collect_slot_refs(then, refs);
            collect_slot_refs(otherwise, refs);
        }
        Node::List(items) | Node::Builtin { args: items, .. } | Node::Call { args: items, .. } => {
            for item in items {
                collect_slot_refs(item, refs);
            }
        }
        Node::Tuple(fields) => {
            for (_, val) in fields {
                collect_slot_refs(val, refs);
            }
        }
        Node::For(comp) => {
            collect_slot_refs(&comp.collection, refs);
            if let Some(key) = &comp.key {
                collect_slot_refs(key, refs);
            }
            collect_slot_refs(&comp.value, refs);
            if let Some(filter) = &comp.filter {
                collect_slot_refs(filter, refs);
            }
        }
    }
}

/// Zero-allocation bitmask for up to 128 `observe.vars` entries, spilling to a heap `Vec<u64>`
/// only when a resource declares more than 128 variables.
#[derive(Default)]
struct VarMask {
    low: u128,
    extra: Vec<u64>,
}

impl VarMask {
    #[inline]
    fn contains(&self, idx: usize) -> bool {
        if idx < 128 {
            u32::try_from(idx)
                .ok()
                .and_then(|shift| 1u128.checked_shl(shift))
                .is_some_and(|bit| (self.low & bit) != 0)
        } else {
            let offset = idx.saturating_sub(128);
            let word = offset >> 6;
            let bit = u32::try_from(offset & 63).unwrap_or(0);
            self.extra
                .get(word)
                .and_then(|&w| 1u64.checked_shl(bit).map(|m| (w & m) != 0))
                .unwrap_or(false)
        }
    }

    #[inline]
    fn insert(&mut self, idx: usize) {
        if idx < 128 {
            if let Some(bit) = u32::try_from(idx)
                .ok()
                .and_then(|shift| 1u128.checked_shl(shift))
            {
                self.low |= bit;
            }
        } else {
            let offset = idx.saturating_sub(128);
            let word = offset >> 6;
            let bit = u32::try_from(offset & 63).unwrap_or(0);
            if self.extra.len() <= word {
                self.extra.resize(word.saturating_add(1), 0);
            }
            if let Some(slot) = self.extra.get_mut(word)
                && let Some(mask) = 1u64.checked_shl(bit)
            {
                *slot |= mask;
            }
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.low == 0 && self.extra.iter().all(|&word| word == 0)
    }

    fn for_each_set(&self, mut f: impl FnMut(usize)) {
        let mut rem = self.low;
        while rem != 0 {
            let tz = usize::try_from(rem.trailing_zeros()).unwrap_or(0);
            f(tz);
            rem &= rem.wrapping_sub(1);
        }
        for (word_idx, &word) in self.extra.iter().enumerate() {
            let mut rem_word = word;
            let base = 128usize.saturating_add(word_idx.saturating_mul(64));
            while rem_word != 0 {
                let tz = usize::try_from(rem_word.trailing_zeros()).unwrap_or(0);
                f(base.saturating_add(tz));
                rem_word &= rem_word.wrapping_sub(1);
            }
        }
    }
}

struct LazyImportScope<'a> {
    holder: Address,
    block: &'a BlockRef,
    max_slippage_bps: Bps,
    desired: &'a DesiredResource,
    provider: &'a CompiledProvider,
    obs_recipe: Option<&'a ProviderObservation>,
    reads: &'a ReadValues,
    attrs: Option<BTreeMap<String, RecipeValue>>,
    contracts: Option<BTreeMap<String, Address>>,
    deployments: Option<BTreeMap<String, Address>>,
    vars: Option<BTreeMap<String, RecipeValue>>,
    evaluated_vars: VarMask,
}

impl<'a> LazyImportScope<'a> {
    #[inline]
    fn ensure_for_expr(&mut self, expr: &'a TypedExpr) {
        if expr_uses_lazy_slot(expr) {
            self.ensure_for_expr_slow(expr);
        }
    }

    #[inline(never)]
    fn ensure_for_expr_slow(&mut self, expr: &'a TypedExpr) {
        let mut req = SlotRefs::default();
        collect_slot_refs(expr, &mut req);

        // Drop variables already populated by an earlier expression in this evaluation; every
        // definition of a populated variable (and its transitive cone) was already evaluated.
        if let Some(existing_vars) = &self.vars {
            req.vars.retain(|name| !existing_vars.contains_key(*name));
        }

        // Single backward pass over `obs_recipe.vars` computes the exact transitive dependency
        // cone of referenced variables: sequential evaluation means entry `i` can only observe
        // variables defined at indices `< i`, and keeping matched names in `req.vars` preserves
        // exact shadowing-on-error semantics if a name ever repeats.
        let mut need_vars = VarMask::default();
        if !req.vars.is_empty()
            && let Some(obs_recipe) = self.obs_recipe
        {
            for (idx, (name, var_expr)) in obs_recipe.vars.iter().enumerate().rev() {
                if self.evaluated_vars.contains(idx) {
                    continue;
                }
                if !contains_str(&req.vars, name.as_str()) {
                    continue;
                }
                need_vars.insert(idx);
                collect_slot_refs(var_expr, &mut req);
            }
        }

        if !req.attrs.is_empty() {
            self.populate_attrs(&req.attrs);
        }
        if !req.contracts.is_empty() {
            self.populate_contracts(&req.contracts);
        }
        if !req.deployments.is_empty() {
            self.populate_deployments(&req.deployments);
        }
        if !need_vars.is_empty()
            && let Some(obs_recipe) = self.obs_recipe
        {
            let mut vars = self.vars.take().unwrap_or_default();
            need_vars.for_each_set(|idx| {
                if let Some((name, var_expr)) = obs_recipe.vars.get(idx) {
                    self.evaluated_vars.insert(idx);
                    let scope = self.scope_with_vars(Some(&vars));
                    if let Ok(val) = eval(var_expr, &scope) {
                        vars.insert(String::from(name.as_str()), val);
                    }
                }
            });
            self.vars = Some(vars);
        }
    }

    fn populate_attrs(&mut self, names: &[&str]) {
        let attrs = self.attrs.get_or_insert_with(BTreeMap::new);
        let mut missing: SmallVec<[&str; 8]> = SmallVec::new();
        for &name in names {
            if !attrs.contains_key(name) {
                missing.push(name);
            }
        }
        if missing.is_empty() {
            return;
        }
        if self.desired.attrs.len() <= 64 {
            let mut remaining = missing.len();
            for (attr_name, attr_val) in &self.desired.attrs {
                let key = attr_name.as_str();
                if contains_str(&missing, key) {
                    attrs.insert(String::from(key), attr_value_to_recipe(attr_val));
                    remaining = remaining.saturating_sub(1);
                    if remaining == 0 {
                        break;
                    }
                }
            }
        } else {
            for &name in &missing {
                if let Ok(key) = AttrName::new(name)
                    && let Some(attr_val) = self.desired.attrs.get(&key)
                {
                    attrs.insert(String::from(name), attr_value_to_recipe(attr_val));
                }
            }
        }
    }

    fn populate_contracts(&mut self, names: &[&str]) {
        let contracts = self.contracts.get_or_insert_with(BTreeMap::new);
        for &name in names {
            if !contracts.contains_key(name)
                && let Some(contract) = self.provider.namespaces.contract(name)
                && contract.chain == self.desired.chain
            {
                contracts.insert(String::from(name), contract.address);
            }
        }
    }

    fn populate_deployments(&mut self, names: &[&str]) {
        let deployments = self.deployments.get_or_insert_with(BTreeMap::new);
        for &name in names {
            if !deployments.contains_key(name)
                && let Some(contract) = self
                    .provider
                    .namespaces
                    .deployment(name, self.desired.chain)
            {
                deployments.insert(String::from(name), contract.address);
            }
        }
    }

    const fn scope_with_vars<'s>(
        &'s self,
        vars: Option<&'s BTreeMap<String, RecipeValue>>,
    ) -> Scope<'s> {
        let mut scope =
            Scope::new(self.holder, self.block, self.max_slippage_bps).with_reads(self.reads);
        if let Some(attrs) = &self.attrs {
            scope = scope.with_attrs(attrs);
        }
        if let Some(contracts) = &self.contracts {
            scope = scope.with_contracts(contracts);
        }
        if let Some(deployments) = &self.deployments {
            scope = scope.with_deployments(deployments);
        }
        if let Some(vars_map) = vars {
            scope = scope.with_vars(vars_map);
        }
        if let Some(initial) = self.desired.initial {
            scope = scope.with_initial(initial);
        }
        scope
    }

    const fn scope(&self) -> Scope<'_> {
        self.scope_with_vars(self.vars.as_ref())
    }
}

/// Evaluates whether the observed position at `addr` may be imported into state records.
///
/// Fails closed: missing strategy metadata, unavailable ownership reads, or type mismatches
/// yield [`ImportVerdict::NotOwned`]; an owned position whose refusal predicate cannot be
/// evaluated yields [`ImportVerdict::Refused`] rather than silently bypassing the safety guard.
#[must_use]
pub fn evaluate_import(
    strategy: &CompiledStrategy,
    addr: &ResourceAddress,
    obs: &ResourceObservation,
) -> ImportVerdict {
    let Ok(mandate) = strategy.mandate() else {
        return ImportVerdict::NotOwned;
    };
    let Some(desired) = strategy.desired.resources.get(addr) else {
        return ImportVerdict::NotOwned;
    };
    let Some(provider) = strategy
        .providers
        .provider_for_source(desired.type_ref.module_source.as_str())
    else {
        return ImportVerdict::NotOwned;
    };
    let Some(resource) = strategy.providers.resource(&desired.type_ref) else {
        return ImportVerdict::NotOwned;
    };
    let Some(holder) = holder_address(&strategy.desired, desired.account.as_str()) else {
        return ImportVerdict::NotOwned;
    };

    let Some(import_spec) = resource.imports.get(&desired.chain) else {
        return match obs.present {
            Observed::Known(true) => ImportVerdict::Owned,
            Observed::Known(false) | Observed::Unavailable(_) => ImportVerdict::NotOwned,
        };
    };

    let synthetic_block = BlockRef {
        chain: desired.chain,
        number: 0,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 0,
    };
    let mut lazy = LazyImportScope {
        holder,
        block: &synthetic_block,
        max_slippage_bps: mandate.max_slippage_bps(),
        desired,
        provider,
        obs_recipe: resource.observation(desired.chain),
        reads: &obs.reads,
        attrs: None,
        contracts: None,
        deployments: None,
        vars: None,
        evaluated_vars: VarMask::default(),
    };

    lazy.ensure_for_expr(&import_spec.owned);
    match eval(&import_spec.owned, &lazy.scope()) {
        Ok(RecipeValue::Bool(true)) => {}
        Ok(_) | Err(_) => return ImportVerdict::NotOwned,
    }

    for rule in &import_spec.refuses {
        lazy.ensure_for_expr(&rule.when);
        match eval(&rule.when, &lazy.scope()) {
            Ok(RecipeValue::Bool(false)) => {}
            Ok(RecipeValue::Bool(true)) => {
                lazy.ensure_for_expr(&rule.reason);
                let reason = match eval(&rule.reason, &lazy.scope()) {
                    Ok(RecipeValue::Text(text)) => text,
                    _ => String::from(rule.name.as_str()),
                };
                return ImportVerdict::Refused {
                    name: String::from(rule.name.as_str()),
                    reason,
                };
            }
            Ok(_) | Err(_) => {
                return ImportVerdict::Refused {
                    name: String::from(rule.name.as_str()),
                    reason: format!(
                        "import refusal rule `{}` could not be evaluated at the pinned block",
                        rule.name
                    ),
                };
            }
        }
    }

    ImportVerdict::Owned
}

#[cfg(test)]
mod tests {
    use hpm_domain::{FileId, SourceSpan};

    use super::*;
    use crate::recipe::{BinaryOp, Literal, RecipeType};

    fn dummy_expr(node: Node, ty: RecipeType) -> TypedExpr {
        TypedExpr {
            node,
            ty,
            span: SourceSpan::new(FileId(0), 0, 0),
        }
    }

    #[test]
    fn collect_slot_refs_detects_only_referenced_names() {
        let read_only = dummy_expr(
            Node::Binary {
                op: BinaryOp::Eq,
                lhs: Box::new(dummy_expr(
                    Node::Slot(Slot::Read(String::from("owner"))),
                    RecipeType::Uint,
                )),
                rhs: Box::new(dummy_expr(Node::Slot(Slot::Account), RecipeType::Uint)),
            },
            RecipeType::Bool,
        );
        let mut refs = SlotRefs::default();
        collect_slot_refs(&read_only, &mut refs);
        assert!(refs.attrs.is_empty());
        assert!(refs.contracts.is_empty());
        assert!(refs.deployments.is_empty());
        assert!(refs.vars.is_empty());

        let with_var_and_attr = dummy_expr(
            Node::Conditional {
                condition: Box::new(dummy_expr(
                    Node::Slot(Slot::Var(String::from("flag"))),
                    RecipeType::Bool,
                )),
                then: Box::new(dummy_expr(
                    Node::Slot(Slot::Attr(String::from("vault"))),
                    RecipeType::Uint,
                )),
                otherwise: Box::new(dummy_expr(
                    Node::Literal(Literal::Bool(false)),
                    RecipeType::Bool,
                )),
            },
            RecipeType::Uint,
        );
        let mut refs2 = SlotRefs::default();
        collect_slot_refs(&with_var_and_attr, &mut refs2);
        assert_eq!(refs2.attrs.as_slice(), &["vault"]);
        assert_eq!(refs2.vars.as_slice(), &["flag"]);
        assert!(refs2.contracts.is_empty());
        assert!(refs2.deployments.is_empty());

        let with_contract_and_dep = dummy_expr(
            Node::Binary {
                op: BinaryOp::Eq,
                lhs: Box::new(dummy_expr(
                    Node::Slot(Slot::Contract(String::from("pool"))),
                    RecipeType::Uint,
                )),
                rhs: Box::new(dummy_expr(
                    Node::Slot(Slot::Deployment(String::from("router"))),
                    RecipeType::Uint,
                )),
            },
            RecipeType::Bool,
        );
        let mut refs3 = SlotRefs::default();
        collect_slot_refs(&with_contract_and_dep, &mut refs3);
        assert_eq!(refs3.contracts.as_slice(), &["pool"]);
        assert_eq!(refs3.deployments.as_slice(), &["router"]);
        assert!(refs3.attrs.is_empty());
        assert!(refs3.vars.is_empty());
    }

    #[test]
    fn var_mask_handles_inline_and_overflow_indices_in_ascending_order() {
        let mut mask = VarMask::default();
        assert!(mask.is_empty());
        let indices = [0usize, 1, 63, 64, 127, 128, 129, 191, 192, 255];
        for &idx in indices.iter().rev() {
            assert!(!mask.contains(idx));
            mask.insert(idx);
            assert!(mask.contains(idx));
        }
        assert!(!mask.is_empty());
        let mut seen = Vec::new();
        mask.for_each_set(|idx| seen.push(idx));
        assert_eq!(seen, indices);
    }
}
