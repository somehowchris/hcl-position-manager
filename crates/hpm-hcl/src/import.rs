//! Pure import-verdict evaluator for schema-2.0.0 resources (design §5.1 "Seam").
//!
//! Evaluates a provider resource's `import { owned, refuse ... }` block against an already
//! observed [`ResourceObservation`] at the pinned block. Zero I/O, zero `dyn`, zero `unsafe`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256};
use hpm_domain::{BlockRef, Bps, ResourceAddress};
use hpm_execution_ir::model::{DesiredResource, Observed, ReadValues, ResourceObservation};

use crate::observe::{
    build_contract_maps, desired_attrs_to_recipe, expr_all_nodes, holder_address,
};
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SlotNeeds(u8);

impl SlotNeeds {
    const ATTRS: u8 = 1 << 0;
    const CONTRACT_MAPS: u8 = 1 << 1;
    const VARS: u8 = 1 << 2;
    const ALL: u8 = Self::ATTRS | Self::CONTRACT_MAPS | Self::VARS;

    const fn needs_attrs(self) -> bool {
        (self.0 & Self::ATTRS) != 0
    }

    const fn needs_contract_maps(self) -> bool {
        (self.0 & Self::CONTRACT_MAPS) != 0
    }

    const fn needs_vars(self) -> bool {
        (self.0 & Self::VARS) != 0
    }
}

fn collect_slot_needs(expr: &TypedExpr, needs: &mut SlotNeeds) {
    let _ = expr_all_nodes(expr, &mut |node| {
        if let Node::Slot(slot) = node {
            match slot {
                Slot::Attr(_) => needs.0 |= SlotNeeds::ATTRS,
                Slot::Contract(_) | Slot::Deployment(_) => needs.0 |= SlotNeeds::CONTRACT_MAPS,
                Slot::Var(_) => needs.0 |= SlotNeeds::VARS,
                _ => {}
            }
        }
        needs.0 != SlotNeeds::ALL
    });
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
    contract_maps: Option<(BTreeMap<String, Address>, BTreeMap<String, Address>)>,
    vars: Option<BTreeMap<String, RecipeValue>>,
}

impl LazyImportScope<'_> {
    fn ensure_for_expr(&mut self, expr: &TypedExpr) {
        let mut needs = SlotNeeds::default();
        collect_slot_needs(expr, &mut needs);

        let build_vars = needs.needs_vars() && self.vars.is_none();
        if build_vars && let Some(obs_recipe) = self.obs_recipe {
            for (_, var_expr) in &obs_recipe.vars {
                collect_slot_needs(var_expr, &mut needs);
            }
        }
        if needs.needs_attrs() && self.attrs.is_none() {
            self.attrs = Some(desired_attrs_to_recipe(&self.desired.attrs));
        }
        if needs.needs_contract_maps() && self.contract_maps.is_none() {
            self.contract_maps = Some(build_contract_maps(self.provider, self.desired.chain));
        }
        if build_vars {
            let mut vars = BTreeMap::new();
            if let Some(obs_recipe) = self.obs_recipe {
                for (name, var_expr) in &obs_recipe.vars {
                    let scope = self.scope_with_vars(Some(&vars));
                    if let Ok(val) = eval(var_expr, &scope) {
                        vars.insert(String::from(name.as_str()), val);
                    }
                }
            }
            self.vars = Some(vars);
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
        if let Some((contracts, deployments)) = &self.contract_maps {
            scope = scope
                .with_contracts(contracts)
                .with_deployments(deployments);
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
        contract_maps: None,
        vars: None,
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
    fn collect_slot_needs_detects_only_referenced_roots() {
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
        let mut needs = SlotNeeds::default();
        collect_slot_needs(&read_only, &mut needs);
        assert_eq!(needs, SlotNeeds::default());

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
        let mut needs2 = SlotNeeds::default();
        collect_slot_needs(&with_var_and_attr, &mut needs2);
        assert_eq!(needs2, SlotNeeds(SlotNeeds::ATTRS | SlotNeeds::VARS));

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
        let mut needs3 = SlotNeeds::default();
        collect_slot_needs(&with_contract_and_dep, &mut needs3);
        assert_eq!(needs3, SlotNeeds(SlotNeeds::CONTRACT_MAPS));
    }
}
