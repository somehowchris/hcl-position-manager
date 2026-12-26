//! Provider call namespaces backed by the verified contract registry.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use alloy_json_abi::JsonAbi;
use alloy_primitives::B256;
use hpm_domain::{
    Chain, ContractId, DiagCode, Diagnostic, DiagnosticEnvelope, MetamorphicPolicy, SourceSpan,
};
use hpm_registry::ContractRegistry;

use super::{contract_ref, error, required_attr, string};
use crate::ast::{AstArena, BlockKind, BlockNode};
use crate::contracts::{
    CompiledContract, ContractResolveCtx, ContractSource, compile_contract_block,
};
use crate::eval::{EvalEnv, EvalScope};
use crate::recipe::{Env, Site};
use crate::schema::{
    BlockLabel, check_allowed_attributes, parse_b256_literal, require_single_label,
};

/// All manifest-backed names declared by one provider. A name has only one meaning.
#[derive(Clone, Debug, Default)]
pub struct ProviderNamespaces {
    interfaces: BTreeMap<String, Interface>,
    contracts: BTreeMap<String, CompiledContract>,
    contracts_by_id: BTreeMap<Chain, BTreeMap<String, String>>,
    deployments: BTreeMap<String, BTreeMap<Chain, String>>,
}

#[derive(Clone, Debug)]
struct Interface {
    sha256: B256,
    abi: std::sync::Arc<JsonAbi>,
}

/// The ABI and target a namespace selects on the resource's chain.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static and interface call targets"
)]
#[derive(Clone, Copy, Debug)]
pub enum CallNamespace<'a> {
    /// Address and code pin supplied by the manifest.
    Contract(&'a CompiledContract),
    /// The caller must supply a target and an inclusion-time pin.
    Interface {
        /// SHA-256 digest of the admitted ABI.
        sha256: B256,
        /// ABI from the verified contract registry.
        abi: &'a JsonAbi,
    },
}

impl<'a> CallNamespace<'a> {
    /// ABI used to resolve the exact overload.
    #[must_use]
    pub fn abi(self) -> &'a JsonAbi {
        match self {
            Self::Contract(contract) => contract.abi_ref(),
            Self::Interface { abi, .. } => abi,
        }
    }
}

impl ProviderNamespaces {
    /// Number of verified manifest `contract` bindings declared in this provider module.
    #[must_use]
    pub fn contract_count(&self) -> usize {
        self.contracts.len()
    }

    /// Returns a compiled contract by its provider-local alias.
    #[must_use]
    pub fn contract(&self, alias: &str) -> Option<&CompiledContract> {
        self.contracts.get(alias)
    }

    /// Resolves a deployment name on `chain` to its compiled contract.
    #[must_use]
    pub fn deployment(&self, name: &str, chain: Chain) -> Option<&CompiledContract> {
        let alias = self.deployments.get(name)?.get(&chain)?;
        self.contracts.get(alias.as_str())
    }

    /// Looks up a compiled contract on `chain` by its manifest [`ContractId`].
    #[must_use]
    pub fn contract_by_id(&self, id: &ContractId, chain: Chain) -> Option<&CompiledContract> {
        self.contract_by_id_str(id.as_str(), chain)
    }

    /// Looks up a compiled contract on `chain` by its manifest contract id string.
    #[must_use]
    pub(crate) fn contract_by_id_str(&self, id: &str, chain: Chain) -> Option<&CompiledContract> {
        let alias = self.contracts_by_id.get(&chain)?.get(id)?;
        self.contracts.get(alias.as_str())
    }

    /// Iterates `(alias, address)` for every `contract` declared on `chain`.
    pub fn contract_addresses_on(
        &self,
        chain: Chain,
    ) -> impl Iterator<Item = (&str, alloy_primitives::Address)> {
        self.contracts
            .iter()
            .filter(move |(_, c)| c.chain == chain)
            .map(|(alias, c)| (alias.as_str(), c.address))
    }

    /// Iterates `(name, address)` for every `deployment` bound on `chain`.
    pub fn deployment_addresses_on(
        &self,
        chain: Chain,
    ) -> impl Iterator<Item = (&str, alloy_primitives::Address)> {
        self.deployments.iter().filter_map(move |(name, map)| {
            let alias = map.get(&chain)?;
            let contract = self.contracts.get(alias.as_str())?;
            Some((name.as_str(), contract.address))
        })
    }

    /// Starts a type-checking environment with this provider's names available on the chain.
    #[must_use]
    pub fn recipe_env(&self, chain: Chain, site: Site) -> Env {
        let mut env = Env::new(site);
        env.contracts.extend(
            self.contracts
                .iter()
                .filter(|(_, contract)| contract.chain == chain)
                .map(|(name, _)| String::from(name.as_str())),
        );
        env.deployments.extend(
            self.deployments
                .iter()
                .filter(|(_, bindings)| bindings.contains_key(&chain))
                .map(|(name, _)| String::from(name.as_str())),
        );
        env
    }

    pub(super) fn local_contract_id(
        &self,
        alias: &str,
        chain: Chain,
        span: SourceSpan,
    ) -> Result<ContractId, Diagnostic> {
        let contract = self.contracts.get(alias).ok_or_else(|| {
            error(
                DiagCode::E3106,
                span,
                format!("unknown manifest contract alias `{alias}`"),
            )
        })?;
        if contract.chain != chain {
            return Err(error(
                DiagCode::E2108,
                span,
                format!(
                    "pin contract `{alias}` is on {}, not {chain}",
                    contract.chain
                ),
            ));
        }
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return Err(error(
                DiagCode::E3106,
                span,
                "pin requires a manifest contract",
            ));
        };
        Ok(contract_id.clone())
    }

    /// Resolves a contract, a chain-specific deployment, or an interface.
    ///
    /// # Errors
    ///
    /// Returns E2108 when a static contract or deployment is unavailable on the resource's
    /// chain, and E3102 when the namespace was never declared.
    pub fn resolve(
        &self,
        name: &str,
        chain: Chain,
        span: SourceSpan,
    ) -> Result<CallNamespace<'_>, Diagnostic> {
        if let Some(interface) = self.interfaces.get(name) {
            return Ok(CallNamespace::Interface {
                sha256: interface.sha256,
                abi: &interface.abi,
            });
        }
        let alias = match self.deployments.get(name) {
            Some(deployment) => deployment.get(&chain).map(String::as_str).ok_or_else(|| {
                error(
                    DiagCode::E2108,
                    span,
                    format!("deployment `{name}` has no contract on {chain}"),
                )
            })?,
            None => name,
        };
        let contract = self.contracts.get(alias).ok_or_else(|| {
            error(
                DiagCode::E3102,
                span,
                format!("unknown call namespace `{name}`"),
            )
        })?;
        if contract.chain != chain {
            return Err(error(
                DiagCode::E2108,
                span,
                format!("contract `{alias}` is on {}, not {chain}", contract.chain),
            ));
        }
        Ok(CallNamespace::Contract(contract))
    }
}

pub(super) fn compile(
    arena: &AstArena,
    registry: &ContractRegistry,
    diagnostics: &mut DiagnosticEnvelope,
) -> ProviderNamespaces {
    let mut names = BTreeSet::new();
    let mut results = ProviderNamespaces::default();
    let mut pending_deployments = Vec::new();
    let scope = EvalEnv::default();
    let contract_options = ContractResolveCtx {
        registry: Some(registry),
        contracts_dir: None,
        metamorphic_policy: MetamorphicPolicy::RejectSelfDestruct,
    };
    for block in arena.blocks(&arena.top_blocks) {
        let kind = match block.kind {
            BlockKind::Contract => "contract",
            BlockKind::Interface => "interface",
            BlockKind::Deployment => "deployment",
            _ => continue,
        };
        let Some((name, span)) = require_single_label(arena, block, kind, diagnostics) else {
            continue;
        };
        if !names.insert(name) {
            diagnostics.push(error(
                DiagCode::E2105,
                span,
                format!("provider namespace `{name}` is declared more than once"),
            ));
            continue;
        }
        match block.kind {
            BlockKind::Contract => {
                let scope = EvalScope::from_env(&scope);
                if let Some(contract) =
                    compile_contract_block(arena, block, scope, &contract_options, diagnostics)
                {
                    if matches!(contract.source, ContractSource::VerifiedHash { .. }) {
                        results.contracts.insert(String::from(name), contract);
                    } else {
                        diagnostics.push(error(
                            DiagCode::E3106,
                            span,
                            "provider contracts require manifest pins",
                        ));
                    }
                }
            }
            BlockKind::Deployment => pending_deployments.push((name, block)),
            BlockKind::Interface => {
                check_allowed_attributes(
                    arena,
                    block,
                    BlockLabel::Plain(kind),
                    &["abi", "abi_sha256"],
                    diagnostics,
                );
                match compile_interface(arena, block, registry, diagnostics) {
                    Ok(Some(interface)) => {
                        results.interfaces.insert(String::from(name), interface);
                    }
                    Ok(None) => {}
                    Err(diag) => diagnostics.push(diag),
                }
            }
            _ => {}
        }
    }
    for (alias, contract) in &results.contracts {
        if let ContractSource::VerifiedHash { contract_id, .. } = &contract.source {
            results
                .contracts_by_id
                .entry(contract.chain)
                .or_default()
                .entry(String::from(contract_id.as_str()))
                .or_insert_with(|| String::from(alias.as_str()));
        }
    }
    for (name, block) in pending_deployments {
        let contracts = compile_deployment(arena, block, &results.contracts, diagnostics);
        results.deployments.insert(String::from(name), contracts);
    }
    results
}

fn compile_interface(
    arena: &AstArena,
    block: &BlockNode,
    registry: &ContractRegistry,
    diagnostics: &mut DiagnosticEnvelope,
) -> Result<Option<Interface>, Diagnostic> {
    let id = required_attr(arena, block, "abi")?;
    let (id, span) = string(arena, id, block.ident_span)?;
    let abi_path = format!("abis/{id}.json");
    let (sha256, abi) = registry.abi_arc(&abi_path).ok_or_else(|| {
        error(
            DiagCode::E3106,
            span,
            format!("ABI `{id}` is absent from the contract manifest"),
        )
    })?;
    if let Some(attr) = arena.find_attr(block, "abi_sha256") {
        let (text, span) = string(arena, attr.value, attr.span)?;
        let Some(pin) = parse_b256_literal(text, "abi_sha256", span, diagnostics) else {
            return Ok(None);
        };
        if pin != sha256 {
            return Err(error(
                DiagCode::E3106,
                span,
                format!("ABI pin for `{id}` differs from the contract manifest"),
            ));
        }
    }
    Ok(Some(Interface { sha256, abi }))
}

fn compile_deployment(
    arena: &AstArena,
    block: &BlockNode,
    contracts: &BTreeMap<String, CompiledContract>,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<Chain, String> {
    let mut entries = BTreeMap::new();
    for attr in arena
        .child_attrs(block.attrs)
        .iter()
        .filter_map(|&id| arena.get_attr(id))
    {
        let Some(chain) = arena
            .resolve(attr.key)
            .and_then(|text| Chain::from_slug(text).ok())
        else {
            diagnostics.push(error(
                DiagCode::E2108,
                attr.key_span,
                "deployment key must name a supported chain",
            ));
            continue;
        };
        let Some((alias, contract)) = contract_ref(arena, attr.value)
            .and_then(|alias| contracts.get(alias).map(|contract| (alias, contract)))
        else {
            diagnostics.push(error(
                DiagCode::E3106,
                attr.span,
                "deployment requires a local, manifest-pinned contract reference",
            ));
            continue;
        };
        if contract.chain != chain {
            diagnostics.push(error(
                DiagCode::E2108,
                attr.span,
                format!("contract `{alias}` is on {}, not {chain}", contract.chain),
            ));
            continue;
        }
        match entries.entry(chain) {
            Entry::Vacant(entry) => {
                entry.insert(String::from(alias));
            }
            Entry::Occupied(_) => diagnostics.push(error(
                DiagCode::E2105,
                attr.span,
                format!("deployment declares {chain} more than once"),
            )),
        }
    }
    if entries.is_empty() && block.attrs.is_empty() {
        diagnostics.push(error(
            DiagCode::E2108,
            block.ident_span,
            "deployment requires at least one chain",
        ));
    }
    entries
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use hpm_domain::{Chain, ContractId, FileId, SourceFile};
    use hpm_registry::ContractRegistry;

    use crate::provider::compile_provider_namespaces;

    #[test]
    fn contract_by_id_str_matches_lexicographical_alias_order_and_chain() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let registry =
            ContractRegistry::load_from_dir(&root.join("contracts")).expect("load registry");
        let weth_base = registry
            .get_by_id(&ContractId::new("weth_base").expect("weth_base"))
            .expect("weth_base entry");
        let weth_eth = registry
            .get_by_id(&ContractId::new("weth_eth").expect("weth_eth"))
            .expect("weth_eth entry");

        // Declare alias `z_alias` BEFORE `a_alias` for the same manifest contract id:
        // indexed lookup must still pick `a_alias` (lexicographically first in `contracts`).
        let src = format!(
            r#"
contract "z_alias" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "weth_base"
  verified_hash = "{:#x}"
}}

contract "a_alias" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "weth_base"
  verified_hash = "{:#x}"
}}

contract "eth_only" {{
  chain         = "mainnet"
  address       = "{}"
  registry_ref  = "weth_eth"
  verified_hash = "{:#x}"
}}
"#,
            weth_base.address.to_checksum(None),
            weth_base.codehash,
            weth_base.address.to_checksum(None),
            weth_base.codehash,
            weth_eth.address.to_checksum(None),
            weth_eth.codehash,
        );

        let sf = SourceFile::new(FileId(1), "ns.hcl", src).expect("source");
        let ns = compile_provider_namespaces(&sf, &registry).expect("namespaces compile");

        let found_base = ns
            .contract_by_id_str("weth_base", Chain::Base)
            .expect("weth_base found on Base");
        assert_eq!(
            found_base.alias, "a_alias",
            "contracts_by_id index must preserve lexicographical alias precedence"
        );
        assert!(
            ns.contract_by_id_str("weth_base", Chain::EthereumMainnet)
                .is_none(),
            "chain mismatch must return None"
        );
        let found_eth = ns
            .contract_by_id_str("weth_eth", Chain::EthereumMainnet)
            .expect("weth_eth found on Ethereum");
        assert_eq!(found_eth.alias, "eth_only");
        assert!(
            ns.contract_by_id_str("nonexistent", Chain::Base).is_none(),
            "unknown contract id must return None"
        );
    }
}
