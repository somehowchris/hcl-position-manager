//! Provider call namespaces backed by the verified contract registry.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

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

const CHAIN_SLOTS: usize = 4;

#[inline]
const fn chain_slot(chain: Chain) -> usize {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

/// Deterministic zero-syscall 64-bit string hasher for immutable provider namespace tables.
#[derive(Default)]
struct FastStrHasher {
    state: u64,
}

impl Hasher for FastStrHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.state;
        let (chunks, tail) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        let mut rem = 0u64;
        if let Some((&[b0, b1, b2, b3], rest)) = tail.split_first_chunk::<4>() {
            rem = u64::from(u32::from_le_bytes([b0, b1, b2, b3]));
            for (idx, &byte) in rest.iter().enumerate() {
                let shift = u32::try_from(idx.saturating_mul(8).saturating_add(32)).unwrap_or(32);
                rem |= u64::from(byte) << shift;
            }
            h = (h.rotate_left(5) ^ rem).wrapping_mul(K);
        } else if !tail.is_empty() {
            for (idx, &byte) in tail.iter().enumerate() {
                let shift = u32::try_from(idx.saturating_mul(8)).unwrap_or(0);
                rem |= u64::from(byte) << shift;
            }
            h = (h.rotate_left(5) ^ rem).wrapping_mul(K);
        }
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.state = (h.rotate_left(5) ^ len_u64).wrapping_mul(K);
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.state = (self.state.rotate_left(5) ^ u64::from(i)).wrapping_mul(K);
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastStrHasher>>;
type FastHashSet<K> = HashSet<K, BuildHasherDefault<FastStrHasher>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NamespaceEntry {
    Interface(u32),
    Contract(u32),
    Deployment(u32),
}

#[derive(Clone, Debug)]
struct CompiledDeployment {
    name: String,
    /// Dense `Chain -> contract index` lookup table (`None` if unbound on that chain).
    by_chain: [Option<u32>; CHAIN_SLOTS],
}

/// All manifest-backed names declared by one provider. A name has only one meaning.
#[derive(Clone, Debug, Default)]
pub struct ProviderNamespaces {
    interfaces: Vec<Interface>,
    /// Contracts sorted lexicographically by `alias` (matches canonical `BTreeMap` order).
    contracts: Vec<CompiledContract>,
    /// Deployments sorted lexicographically by `name` (matches canonical `BTreeMap` order).
    deployments: Vec<CompiledDeployment>,
    /// Unified single-probe O(1) index across interfaces, contracts, and deployments.
    by_name: FastHashMap<String, NamespaceEntry>,
    /// Per-chain O(1) manifest `ContractId -> contract slot` index (first lexicographical alias).
    contracts_by_id: [FastHashMap<String, u32>; CHAIN_SLOTS],
    /// Per-chain sorted contract slot indices (in `alias` lexicographical order).
    contracts_on_chain: [Vec<u32>; CHAIN_SLOTS],
    /// Per-chain sorted `(deployment_idx, contract_idx)` pairs (in `name` lexicographical order).
    deployments_on_chain: [Vec<(u32, u32)>; CHAIN_SLOTS],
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

/// Scratch space for a single provider compilation. Only the chain-specific name
/// sets are immutable across recipes. Start every other field fresh, including
/// after an error in a previous resource.
pub(super) struct RecipeEnvs<'a> {
    pub(super) namespaces: &'a ProviderNamespaces,
    by_chain: BTreeMap<Chain, Env>,
}

impl<'a> RecipeEnvs<'a> {
    pub(super) const fn new(namespaces: &'a ProviderNamespaces) -> Self {
        Self {
            namespaces,
            by_chain: BTreeMap::new(),
        }
    }

    pub(super) fn start(&mut self, chain: Chain, site: Site) -> &mut Env {
        let env = self
            .by_chain
            .entry(chain)
            .or_insert_with(|| self.namespaces.recipe_env(chain, Site::Observe));
        *env = Env {
            contracts: std::mem::take(&mut env.contracts),
            deployments: std::mem::take(&mut env.deployments),
            ..Env::new(site)
        };
        env
    }
}

impl ProviderNamespaces {
    /// Number of verified manifest `contract` bindings declared in this provider module.
    #[must_use]
    pub const fn contract_count(&self) -> usize {
        self.contracts.len()
    }

    #[inline]
    fn contract_at(&self, idx: u32) -> Option<&CompiledContract> {
        usize::try_from(idx)
            .ok()
            .and_then(|slot| self.contracts.get(slot))
    }

    /// Returns a compiled contract by its provider-local alias.
    #[must_use]
    pub fn contract(&self, alias: &str) -> Option<&CompiledContract> {
        match self.by_name.get(alias)? {
            &NamespaceEntry::Contract(idx) => self.contract_at(idx),
            NamespaceEntry::Interface(_) | NamespaceEntry::Deployment(_) => None,
        }
    }

    /// Resolves a deployment name on `chain` to its compiled contract.
    #[must_use]
    pub fn deployment(&self, name: &str, chain: Chain) -> Option<&CompiledContract> {
        let &NamespaceEntry::Deployment(dep_idx) = self.by_name.get(name)? else {
            return None;
        };
        let dep = usize::try_from(dep_idx)
            .ok()
            .and_then(|slot| self.deployments.get(slot))?;
        let contract_idx = (*dep.by_chain.get(chain_slot(chain))?)?;
        self.contract_at(contract_idx)
    }

    /// Looks up a compiled contract on `chain` by its manifest [`ContractId`].
    #[must_use]
    pub fn contract_by_id(&self, id: &ContractId, chain: Chain) -> Option<&CompiledContract> {
        self.contract_by_id_str(id.as_str(), chain)
    }

    /// Looks up a compiled contract on `chain` by its manifest contract id string.
    #[must_use]
    pub(crate) fn contract_by_id_str(&self, id: &str, chain: Chain) -> Option<&CompiledContract> {
        let &contract_idx = self.contracts_by_id.get(chain_slot(chain))?.get(id)?;
        self.contract_at(contract_idx)
    }

    /// Iterates `(alias, address)` for every `contract` declared on `chain`.
    pub fn contract_addresses_on(
        &self,
        chain: Chain,
    ) -> impl Iterator<Item = (&str, alloy_primitives::Address)> {
        let indices = self
            .contracts_on_chain
            .get(chain_slot(chain))
            .map_or(&[][..], Vec::as_slice);
        indices.iter().filter_map(move |&idx| {
            let contract = self.contract_at(idx)?;
            Some((contract.alias.as_str(), contract.address))
        })
    }

    /// Iterates `(name, address)` for every `deployment` bound on `chain`.
    pub fn deployment_addresses_on(
        &self,
        chain: Chain,
    ) -> impl Iterator<Item = (&str, alloy_primitives::Address)> {
        let pairs = self
            .deployments_on_chain
            .get(chain_slot(chain))
            .map_or(&[][..], Vec::as_slice);
        pairs.iter().filter_map(move |&(dep_idx, contract_idx)| {
            let dep = usize::try_from(dep_idx)
                .ok()
                .and_then(|slot| self.deployments.get(slot))?;
            let contract = self.contract_at(contract_idx)?;
            Some((dep.name.as_str(), contract.address))
        })
    }

    /// Starts a type-checking environment with this provider's names available on the chain.
    #[must_use]
    pub fn recipe_env(&self, chain: Chain, site: Site) -> Env {
        let mut env = Env::new(site);
        let slot = chain_slot(chain);
        if let Some(indices) = self.contracts_on_chain.get(slot) {
            env.contracts.extend(indices.iter().filter_map(|&idx| {
                self.contract_at(idx)
                    .map(|contract| String::from(contract.alias.as_str()))
            }));
        }
        if let Some(pairs) = self.deployments_on_chain.get(slot) {
            env.deployments
                .extend(pairs.iter().filter_map(|&(dep_idx, _)| {
                    usize::try_from(dep_idx)
                        .ok()
                        .and_then(|i| self.deployments.get(i))
                        .map(|dep| String::from(dep.name.as_str()))
                }));
        }
        env
    }

    pub(super) fn local_contract_id(
        &self,
        alias: &str,
        chain: Chain,
        span: SourceSpan,
    ) -> Result<ContractId, Diagnostic> {
        let contract = self.contract(alias).ok_or_else(|| {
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
        let Some(&entry) = self.by_name.get(name) else {
            return Err(error(
                DiagCode::E3102,
                span,
                format!("unknown call namespace `{name}`"),
            ));
        };
        match entry {
            NamespaceEntry::Interface(iface_idx) => {
                let interface = usize::try_from(iface_idx)
                    .ok()
                    .and_then(|slot| self.interfaces.get(slot))
                    .ok_or_else(|| {
                        error(
                            DiagCode::E3102,
                            span,
                            format!("unknown call namespace `{name}`"),
                        )
                    })?;
                Ok(CallNamespace::Interface {
                    sha256: interface.sha256,
                    abi: &interface.abi,
                })
            }
            NamespaceEntry::Deployment(dep_idx) => {
                let dep = usize::try_from(dep_idx)
                    .ok()
                    .and_then(|slot| self.deployments.get(slot))
                    .ok_or_else(|| {
                        error(
                            DiagCode::E3102,
                            span,
                            format!("unknown call namespace `{name}`"),
                        )
                    })?;
                let contract_idx = dep
                    .by_chain
                    .get(chain_slot(chain))
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        error(
                            DiagCode::E2108,
                            span,
                            format!("deployment `{name}` has no contract on {chain}"),
                        )
                    })?;
                let contract = self.contract_at(contract_idx).ok_or_else(|| {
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
                        format!(
                            "contract `{}` is on {}, not {chain}",
                            contract.alias, contract.chain
                        ),
                    ));
                }
                Ok(CallNamespace::Contract(contract))
            }
            NamespaceEntry::Contract(contract_idx) => {
                let contract = self.contract_at(contract_idx).ok_or_else(|| {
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
                        format!(
                            "contract `{}` is on {}, not {chain}",
                            contract.alias, contract.chain
                        ),
                    ));
                }
                Ok(CallNamespace::Contract(contract))
            }
        }
    }
}

pub(super) fn compile(
    arena: &AstArena,
    registry: &ContractRegistry,
    diagnostics: &mut DiagnosticEnvelope,
) -> ProviderNamespaces {
    let mut names = FastHashSet::default();
    let mut results = ProviderNamespaces::default();
    let mut pending_deployments = Vec::new();
    let mut raw_interfaces: Vec<(String, Interface)> = Vec::new();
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
                        results.contracts.push(contract);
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
                        raw_interfaces.push((String::from(name), interface));
                    }
                    Ok(None) => {}
                    Err(diag) => diagnostics.push(diag),
                }
            }
            _ => {}
        }
    }

    // Sort contracts lexicographically by `alias` once so `contracts_by_id` first-alias
    // precedence and per-chain iteration match `BTreeMap` order identically.
    results
        .contracts
        .sort_unstable_by(|a, b| a.alias.cmp(&b.alias));

    index_compiled_namespaces(
        arena,
        &mut results,
        raw_interfaces,
        pending_deployments,
        diagnostics,
    );
    results
}

fn index_compiled_namespaces(
    arena: &AstArena,
    results: &mut ProviderNamespaces,
    raw_interfaces: Vec<(String, Interface)>,
    pending_deployments: Vec<(&str, &BlockNode)>,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let total_entries = raw_interfaces
        .len()
        .saturating_add(results.contracts.len())
        .saturating_add(pending_deployments.len());
    results.by_name.reserve(total_entries);
    results.interfaces.reserve(raw_interfaces.len());
    for (name, interface) in raw_interfaces {
        if let Ok(iface_idx) = u32::try_from(results.interfaces.len()) {
            results.interfaces.push(interface);
            results
                .by_name
                .insert(name, NamespaceEntry::Interface(iface_idx));
        }
    }

    for (idx, contract) in results.contracts.iter().enumerate() {
        let Ok(c_idx) = u32::try_from(idx) else {
            continue;
        };
        let slot = chain_slot(contract.chain);
        results.by_name.insert(
            String::from(contract.alias.as_str()),
            NamespaceEntry::Contract(c_idx),
        );
        if let Some(list) = results.contracts_on_chain.get_mut(slot) {
            list.push(c_idx);
        }
        if let ContractSource::VerifiedHash { contract_id, .. } = &contract.source
            && let Some(id_map) = results.contracts_by_id.get_mut(slot)
        {
            id_map
                .entry(String::from(contract_id.as_str()))
                .or_insert(c_idx);
        }
    }

    // Compile deployments in source order to preserve exact diagnostic ordering, then sort
    // lexicographically by deployment name for deterministic iteration order.
    results.deployments.reserve(pending_deployments.len());
    for (name, block) in pending_deployments {
        let by_chain = compile_deployment(
            arena,
            block,
            &results.by_name,
            &results.contracts,
            diagnostics,
        );
        results.deployments.push(CompiledDeployment {
            name: String::from(name),
            by_chain,
        });
    }
    results
        .deployments
        .sort_unstable_by(|a, b| a.name.cmp(&b.name));

    for (idx, dep) in results.deployments.iter().enumerate() {
        let Ok(d_idx) = u32::try_from(idx) else {
            continue;
        };
        results.by_name.insert(
            String::from(dep.name.as_str()),
            NamespaceEntry::Deployment(d_idx),
        );
        for (slot, maybe_contract) in dep.by_chain.iter().enumerate() {
            if let Some(c_idx) = *maybe_contract
                && let Some(list) = results.deployments_on_chain.get_mut(slot)
            {
                list.push((d_idx, c_idx));
            }
        }
    }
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
    by_name: &FastHashMap<String, NamespaceEntry>,
    contracts: &[CompiledContract],
    diagnostics: &mut DiagnosticEnvelope,
) -> [Option<u32>; CHAIN_SLOTS] {
    let mut entries = [None; CHAIN_SLOTS];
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
        let Some((alias, contract_idx, contract)) =
            contract_ref(arena, attr.value).and_then(|alias| match by_name.get(alias) {
                Some(&NamespaceEntry::Contract(c_idx)) => usize::try_from(c_idx)
                    .ok()
                    .and_then(|i| contracts.get(i))
                    .map(|contract| (alias, c_idx, contract)),
                _ => None,
            })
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
        let slot = chain_slot(chain);
        if let Some(cell) = entries.get_mut(slot) {
            if cell.is_some() {
                diagnostics.push(error(
                    DiagCode::E2105,
                    attr.span,
                    format!("deployment declares {chain} more than once"),
                ));
            } else {
                *cell = Some(contract_idx);
            }
        }
    }
    if entries.iter().all(Option::is_none) && block.attrs.is_empty() {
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

    fn sample_multi_chain_namespaces() -> (
        super::ProviderNamespaces,
        alloy_primitives::Address,
        alloy_primitives::Address,
    ) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let registry =
            ContractRegistry::load_from_dir(&root.join("contracts")).expect("load registry");
        let weth_base = registry
            .get_by_id(&ContractId::new("weth_base").expect("weth_base"))
            .expect("weth_base entry");
        let weth_eth = registry
            .get_by_id(&ContractId::new("weth_eth").expect("weth_eth"))
            .expect("weth_eth entry");
        let src = format!(
            concat!(
                "contract \"z_base_weth\" {{\nchain = \"base\"\naddress = \"{0}\"\nregistry_ref = \"weth_base\"\nverified_hash = \"{1:#x}\"\n}}\n",
                "contract \"a_base_weth\" {{\nchain = \"base\"\naddress = \"{0}\"\nregistry_ref = \"weth_base\"\nverified_hash = \"{1:#x}\"\n}}\n",
                "contract \"m_eth_weth\" {{\nchain = \"mainnet\"\naddress = \"{2}\"\nregistry_ref = \"weth_eth\"\nverified_hash = \"{3:#x}\"\n}}\n",
                "deployment \"z_dep\" {{\nbase = contract.z_base_weth\nmainnet = contract.m_eth_weth\n}}\n",
                "deployment \"a_dep\" {{\nbase = contract.a_base_weth\n}}\n",
            ),
            weth_base.address.to_checksum(None),
            weth_base.codehash,
            weth_eth.address.to_checksum(None),
            weth_eth.codehash,
        );
        let sf = SourceFile::new(FileId(2), "ns_full.hcl", src).expect("source");
        let ns = compile_provider_namespaces(&sf, &registry).expect("namespaces compile");
        (ns, weth_base.address, weth_eth.address)
    }

    #[test]
    fn reused_recipe_environments_only_keep_the_chains_declared_names() {
        use crate::recipe::{ActionPart, RecipeType, Site};
        use hpm_execution_ir::model::{IdentityKind, TransitionKey};

        let (ns, _, _) = sample_multi_chain_namespaces();
        let mut envs = super::RecipeEnvs::new(&ns);
        for chain in [Chain::Base, Chain::EthereumMainnet, Chain::Base] {
            let env = envs.start(chain, Site::Observe);
            assert_eq!(*env, ns.recipe_env(chain, Site::Observe));
            env.attrs.insert(String::from("token"), RecipeType::Uint);
            env.reads.insert(String::from("balance"), RecipeType::Uint);
            env.vars.insert(String::from("amount"), RecipeType::Uint);
            env.identity = IdentityKind::Bound;
            env.each = Some(RecipeType::Bool);

            let action = Site::Action {
                transition: TransitionKey::Increase,
                part: ActionPart::Body,
            };
            let env = envs.start(chain, action.clone());
            assert_eq!(*env, ns.recipe_env(chain, action));
            env.quotes.insert(String::from("rate"), RecipeType::Uint);
            env.log.insert(String::from("fee"), RecipeType::Uint);
        }
    }

    #[test]
    fn flat_hash_and_chain_slot_indices_preserve_deployment_and_iteration_parity() {
        use crate::recipe::Site;

        let (ns, base_addr, eth_addr) = sample_multi_chain_namespaces();
        assert_eq!(ns.contract_count(), 3);
        assert_eq!(
            ns.contract("a_base_weth").map(|c| c.address),
            Some(base_addr)
        );
        assert!(ns.contract("a_dep").is_none());
        assert_eq!(
            ns.deployment("z_dep", Chain::EthereumMainnet)
                .map(|c| c.alias.as_str()),
            Some("m_eth_weth")
        );
        assert!(ns.deployment("a_dep", Chain::EthereumMainnet).is_none());

        let base_contracts: Vec<(&str, _)> = ns.contract_addresses_on(Chain::Base).collect();
        assert_eq!(
            base_contracts,
            vec![("a_base_weth", base_addr), ("z_base_weth", base_addr)]
        );
        let base_deps: Vec<(&str, _)> = ns.deployment_addresses_on(Chain::Base).collect();
        assert_eq!(base_deps, vec![("a_dep", base_addr), ("z_dep", base_addr)]);
        let eth_deps: Vec<(&str, _)> = ns.deployment_addresses_on(Chain::EthereumMainnet).collect();
        assert_eq!(eth_deps, vec![("z_dep", eth_addr)]);

        let env_base = ns.recipe_env(Chain::Base, Site::Observe);
        assert_eq!(
            env_base.contracts.iter().cloned().collect::<Vec<_>>(),
            vec![String::from("a_base_weth"), String::from("z_base_weth")]
        );
        assert_eq!(
            env_base.deployments.iter().cloned().collect::<Vec<_>>(),
            vec![String::from("a_dep"), String::from("z_dep")]
        );
    }

    #[test]
    fn resolve_preserves_chain_and_unknown_namespace_error_parity() {
        use crate::provider::namespaces::CallNamespace;
        use hpm_domain::{DiagCode, SourceSpan};

        let (ns, _, _) = sample_multi_chain_namespaces();
        let span = SourceSpan::new(FileId(2), 0, 1);
        assert!(matches!(
            ns.resolve("z_dep", Chain::Base, span),
            Ok(CallNamespace::Contract(c)) if c.alias == "z_base_weth"
        ));
        assert_eq!(
            ns.resolve("a_dep", Chain::EthereumMainnet, span)
                .unwrap_err()
                .code,
            DiagCode::E2108
        );
        assert_eq!(
            ns.resolve("a_base_weth", Chain::EthereumMainnet, span)
                .unwrap_err()
                .code,
            DiagCode::E2108
        );
        assert_eq!(
            ns.resolve("missing_ns", Chain::Base, span)
                .unwrap_err()
                .code,
            DiagCode::E3102
        );
    }
}
