//! Pure import-verdict evaluator for schema-2.0.0 resources (design §5.1 "Seam").
//!
//! Evaluates a provider resource's `import { owned, refuse ... }` block against an already
//! observed [`ResourceObservation`] at the pinned block. Zero I/O, zero `dyn`, zero `unsafe`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use alloy_primitives::B256;
use hpm_domain::{BlockRef, ResourceAddress};
use hpm_execution_ir::model::{Observed, ResourceObservation};

use crate::observe::{build_contract_maps, desired_attrs_to_recipe, holder_address};
use crate::recipe::{RecipeValue, Scope, eval};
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
    let attrs = desired_attrs_to_recipe(&desired.attrs);
    let (contracts, deployments) = build_contract_maps(provider, desired.chain);

    let mut vars = BTreeMap::new();
    if let Some(obs_recipe) = resource.observation(desired.chain) {
        for (name, expr) in &obs_recipe.vars {
            let mut scope = Scope::new(holder, &synthetic_block, mandate.max_slippage_bps())
                .with_attrs(&attrs)
                .with_reads(&obs.reads)
                .with_contracts(&contracts)
                .with_deployments(&deployments)
                .with_vars(&vars);
            if let Some(initial) = desired.initial {
                scope = scope.with_initial(initial);
            }
            if let Ok(val) = eval(expr, &scope) {
                vars.insert(String::from(name.as_str()), val);
            }
        }
    }

    let mut scope = Scope::new(holder, &synthetic_block, mandate.max_slippage_bps())
        .with_attrs(&attrs)
        .with_reads(&obs.reads)
        .with_contracts(&contracts)
        .with_deployments(&deployments)
        .with_vars(&vars);
    if let Some(initial) = desired.initial {
        scope = scope.with_initial(initial);
    }

    match eval(&import_spec.owned, &scope) {
        Ok(RecipeValue::Bool(true)) => {}
        Ok(_) | Err(_) => return ImportVerdict::NotOwned,
    }

    for rule in &import_spec.refuses {
        match eval(&rule.when, &scope) {
            Ok(RecipeValue::Bool(false)) => {}
            Ok(RecipeValue::Bool(true)) => {
                let reason = match eval(&rule.reason, &scope) {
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
