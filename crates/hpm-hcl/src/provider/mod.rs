//! Schema-v2 provider declarations, manifest-backed call namespaces, and [`ProviderLibrary`].
//!
//! Compiles provider modules (`provider.hcl`) into typed observation, import, valuation, and
//! action recipes (PR-16), enforcing address provenance (`E3108`), bound-path verification
//! (`E3105`), mandatory reversibility (`E1213`), and protocol-independent [`ResourceSpecs`].

#![deny(clippy::arithmetic_side_effects)]

mod action;
mod calls;
mod discover;
mod import;
mod namespaces;
mod observe;
mod receipt;
mod resource;
mod venue;

pub use action::{
    ActionBoundKind, ActionBoundSpec, ActionCallSpec, ApproveRecipe, BoundBySpec, FlowRecipe,
    PreconditionSpec, ProviderAction, ProviderQuote, VerifyExpectation, VerifySpec,
    YieldEnforcementMode, YieldRecipe,
};
pub use calls::{ProviderCall, ProviderPin};
pub use discover::ProviderDiscover;
pub use import::{ImportRefuse, ProviderImport, ProviderValuation};
pub use namespaces::{CallNamespace, ProviderNamespaces};
pub use observe::{ProviderObservation, ProviderRead, ProviderReadKind, ReadRequirement};
pub use receipt::{BindsSpec, YieldAssetForm, YieldsDiscoveredSpec};
pub use resource::{
    ClmmPairFunding, CompiledAbsorbs, CompiledResource, FundingRecipe, QuantityUnit,
    ResourceHeader, SchemaField,
};
pub use venue::{CompiledVenue, PackedPathTemplate, VenueFacts};

pub(crate) fn copy_event(event: &alloy_json_abi::Event) -> alloy_json_abi::Event {
    receipt::copy_event(event)
}

pub(crate) fn copy_venue_spec(spec: &VenueSpec) -> VenueSpec {
    venue::copy_venue_spec(spec)
}

pub(crate) fn copy_abi_shape(
    shape: &hpm_execution_ir::model::AbiShape,
) -> hpm_execution_ir::model::AbiShape {
    venue::copy_abi_shape(shape)
}

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use hpm_domain::{
    BlockRef, CanonicalWriter, Chain, DiagCode, Diagnostic, DiagnosticEnvelope, ResourceTypeRef,
    SourceFile, SourceSpan,
};
use hpm_execution_ir::model::{
    AttrName, AttrSpec, DesiredState, PoolKindSlug, ReadBatch, ReadResult, ResourceSpec,
    ResourceSpecs, TransitionKey, VenueSeeds, VenueSpec,
};
use hpm_registry::ContractRegistry;
use sha2::{Digest, Sha256};

use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind};
use crate::parser::parse_source;
use crate::schema::{FileKind, check_block_tree};

/// Optional `protocol "<slug>"` metadata declared at the top of a provider module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolMetadata {
    /// Canonical protocol slug (matches `risk_mandate.protocols`).
    pub slug: String,
    /// Human-readable display name.
    pub display_name: Option<String>,
    /// Semantic version matched against strategy `module.version` (`E2106`).
    pub version: String,
    /// Optional protocol archetype slug.
    pub archetype: Option<String>,
    /// Chains supported by the protocol.
    pub chains: BTreeSet<Chain>,
    /// Declared yield classification tags.
    pub yield_kinds: BTreeSet<String>,
    /// Whether the protocol requires fungible input.
    pub requires_fungible_input: Option<bool>,
}

/// Complete typed compilation of a single schema-2.0.0 provider module (`provider.hcl`).
#[derive(Clone, Debug)]
pub struct CompiledProvider {
    /// Canonical module source path (`source.path()`).
    pub source: String,
    /// SHA-256 of the raw provider source text.
    pub sha256: B256,
    /// Optional top-level `protocol "<slug>"` metadata.
    pub protocol: Option<ProtocolMetadata>,
    /// Manifest-backed contract, deployment, and interface ABI namespaces.
    pub namespaces: ProviderNamespaces,
    /// Compiled resource declarations keyed by resource name.
    pub resources: BTreeMap<String, CompiledResource>,
    /// Compiled swap venues keyed by `(chain, venue_name)`.
    pub venues: BTreeMap<(Chain, String), CompiledVenue>,
}

/// Immutable, order-invariant library of compiled provider modules (design §5.1).
///
/// The strategy compiler builds one `ProviderLibrary` from every `module` imported by the
/// strategy, and exposes provider-independent [`ResourceSpecs`] to `hpm-flow` alongside full
/// compiled recipes for the observation, resolution, and binding sessions.
#[derive(Clone, Debug)]
pub struct ProviderLibrary {
    specs: ResourceSpecs,
    module_hashes: Vec<(String, B256)>,
    digest: B256,
    providers_by_source: BTreeMap<String, Arc<CompiledProvider>>,
    alias_to_source: BTreeMap<String, String>,
    venues_by_chain: BTreeMap<Chain, Vec<VenueSpec>>,
}

const EMPTY_VENUES: &[VenueSpec] = &[];

impl ProviderLibrary {
    /// Builds a canonical `ProviderLibrary` from `(alias, compiled_provider)` pairs.
    ///
    /// Both `module_hashes()` and `digest()` are sorted by canonical module `source` path, so
    /// the resulting library digest is completely invariant to input module declaration order.
    #[must_use]
    pub fn from_modules(modules: Vec<(String, CompiledProvider)>) -> Self {
        let shared = modules
            .into_iter()
            .map(|(alias, provider)| (alias, Arc::new(provider)))
            .collect();
        Self::from_shared_modules(shared)
    }

    /// Builds a canonical `ProviderLibrary` from `(alias, Arc<CompiledProvider>)` pairs without
    /// deep-cloning compiled provider recipes.
    #[must_use]
    pub fn from_shared_modules(modules: Vec<(String, Arc<CompiledProvider>)>) -> Self {
        Self::from_shared_modules_with_aliases(modules, BTreeMap::new())
    }

    pub(crate) fn from_shared_modules_with_aliases(
        modules: Vec<(String, Arc<CompiledProvider>)>,
        mut alias_to_source: BTreeMap<String, String>,
    ) -> Self {
        let mut providers_by_source: BTreeMap<String, Arc<CompiledProvider>> = BTreeMap::new();

        for (alias, provider) in modules {
            let source_key = String::from(provider.source.as_str());
            if !alias.is_empty() {
                alias_to_source.insert(alias, String::from(source_key.as_str()));
            }
            providers_by_source.insert(source_key, provider);
        }

        let mut specs = ResourceSpecs::new();
        let mut module_hashes = Vec::with_capacity(providers_by_source.len());
        let mut venues_by_chain: BTreeMap<Chain, Vec<VenueSpec>> = BTreeMap::new();
        let mut writer = CanonicalWriter::new("hpm.dev/v2/providers");
        writer.write_len(providers_by_source.len());

        for (source, provider) in &providers_by_source {
            writer.write_str(source);
            writer.write_b256(provider.sha256);
            module_hashes.push((String::from(source.as_str()), provider.sha256));
            for compiled_res in provider.resources.values() {
                let spec_copy = copy_resource_spec(&compiled_res.header.spec);
                let key = copy_type_ref(&compiled_res.header.spec.type_ref);
                specs.insert(key, spec_copy);
            }
            for ((chain, _), compiled_venue) in &provider.venues {
                venues_by_chain
                    .entry(*chain)
                    .or_default()
                    .push(copy_venue_spec(&compiled_venue.spec));
            }
        }

        Self {
            specs,
            module_hashes,
            digest: writer.finalize(),
            providers_by_source,
            alias_to_source,
            venues_by_chain,
        }
    }

    /// Returns an empty `ProviderLibrary`.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_modules(Vec::new())
    }

    /// Provider-independent resource specifications consumed by `hpm-flow`.
    #[must_use]
    pub const fn specs(&self) -> &ResourceSpecs {
        &self.specs
    }

    /// Canonical `(module_source, sha256)` list sorted by `module_source`.
    #[must_use]
    pub fn module_hashes(&self) -> &[(String, B256)] {
        &self.module_hashes
    }

    /// Domain-separated SHA-256 digest (`hpm.dev/v2/providers`) invariant to module ordering.
    #[must_use]
    pub const fn digest(&self) -> B256 {
        self.digest
    }

    /// Looks up a compiled resource by its content-addressed [`ResourceTypeRef`].
    #[must_use]
    pub fn resource(&self, type_ref: &ResourceTypeRef) -> Option<&CompiledResource> {
        let provider = self
            .providers_by_source
            .get(type_ref.module_source.as_str())?;
        if provider.sha256 != type_ref.module_sha256 {
            return None;
        }
        provider.resources.get(type_ref.resource.as_str())
    }

    /// Looks up a compiled resource by strategy module `alias` and resource name.
    #[must_use]
    pub fn resource_by_alias(&self, alias: &str, resource: &str) -> Option<&CompiledResource> {
        let source = self.alias_to_source.get(alias)?;
        self.providers_by_source
            .get(source.as_str())?
            .resources
            .get(resource)
    }

    /// Looks up a compiled provider by strategy module `alias`.
    #[must_use]
    pub fn provider_for_alias(&self, alias: &str) -> Option<&CompiledProvider> {
        let source = self.alias_to_source.get(alias)?;
        self.providers_by_source
            .get(source.as_str())
            .map(Arc::as_ref)
    }

    /// Looks up a compiled provider by canonical module `source` path.
    #[must_use]
    pub fn provider_for_source(&self, source: &str) -> Option<&CompiledProvider> {
        self.providers_by_source.get(source).map(Arc::as_ref)
    }

    /// Returns compiled swap venues for `chain`.
    pub fn venues(&self, chain: Chain) -> core::slice::Iter<'_, VenueSpec> {
        self.venues_by_chain
            .get(&chain)
            .map_or_else(|| EMPTY_VENUES.iter(), |v| v.iter())
    }

    /// Looks up a compiled venue and its owning provider on `chain` by venue name.
    #[must_use]
    pub fn compiled_venue_with_provider(
        &self,
        chain: Chain,
        venue_name: &str,
    ) -> Option<(&CompiledVenue, &CompiledProvider)> {
        for provider in self.providers_by_source.values() {
            if let Some(v) = provider
                .venues
                .iter()
                .find(|((c, n), _)| *c == chain && n.as_str() == venue_name)
                .map(|(_, v)| v)
            {
                return Some((v, Arc::as_ref(provider)));
            }
        }
        None
    }

    /// Collects all compiled venues and their owning providers on `chain` in canonical module order.
    fn compiled_venues_on(&self, chain: Chain) -> Vec<(&CompiledVenue, &CompiledProvider)> {
        let mut out = Vec::new();
        for provider in self.providers_by_source.values() {
            for ((c, _), v) in &provider.venues {
                if *c == chain {
                    out.push((v, Arc::as_ref(provider)));
                }
            }
        }
        out
    }

    /// Returns candidate pool seeds for the pool-state snapshot on `chain` (design §5.1).
    #[must_use]
    pub fn venue_seeds(&self, chain: Chain, desired: &DesiredState) -> VenueSeeds {
        let venues: Vec<&CompiledVenue> = self
            .compiled_venues_on(chain)
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        venue::build_venue_seeds(&venues, chain, desired)
    }

    /// Builds a deduplicated [`ReadBatch`] for eligibility, TWAP, fee caps, and same-block
    /// manifest/proxy/beacon/facet and `clone_of` code pins for `pools` at `block`.
    #[must_use]
    pub fn venue_reads(
        &self,
        block: BlockRef,
        pools: &[(Address, PoolKindSlug)],
        window_secs: u32,
    ) -> ReadBatch {
        let venues = self.compiled_venues_on(block.chain);
        venue::build_venue_reads(&venues, block, pools, window_secs)
    }

    /// Returns any follow-up [`ReadBatch`] required to complete dynamic proxy/beacon/facet
    /// verification against `prior_results` (for manifest proxies whose implementation address is
    /// discovered dynamically at runtime), or `None` when all pin reads are satisfied or failed.
    #[must_use]
    pub fn venue_reads_followup(
        &self,
        block: BlockRef,
        pools: &[(Address, PoolKindSlug)],
        window_secs: u32,
        prior_results: &[ReadResult],
    ) -> Option<ReadBatch> {
        let venues = self.compiled_venues_on(block.chain);
        venue::build_venue_reads_followup(&venues, block, pools, window_secs, prior_results)
    }

    /// Decodes [`ReadResult`]s produced for [`Self::venue_reads`] (and any
    /// [`Self::venue_reads_followup`]) into [`VenueFacts`], failing closed with
    /// [`hpm_domain::UnavailableReason::CodePin`] whenever manifest proxy/beacon/facet or
    /// `clone_of` verification fails or is incomplete.
    #[must_use]
    pub fn decode_venue_reads(
        &self,
        chain: Chain,
        pools: &[(Address, PoolKindSlug)],
        window_secs: u32,
        results: &[ReadResult],
    ) -> VenueFacts {
        let venues = self.compiled_venues_on(chain);
        venue::decode_venue_read_results(&venues, chain, pools, window_secs, results)
    }
}

/// Verified provider declaration and observation pass output (PR-15).
#[derive(Clone, Debug)]
pub struct ProviderDeclarations {
    /// Source identity pinned by a strategy import.
    pub sha256: B256,
    /// The provider's manifest-backed ABI namespaces.
    pub namespaces: ProviderNamespaces,
    /// Resource schemas keyed by their declared names in the module.
    pub resources: BTreeMap<String, ResourceHeader>,
}

/// Fully compiles a schema-2.0.0 provider module (`provider.hcl`) including protocol metadata,
/// ABI namespaces, resource schemas, observations, absorbs, import, valuation, and actions.
///
/// # Errors
///
/// Returns canonical source diagnostics when any block, schema, observation, action, bound, or
/// provenance invariant is violated.
pub fn compile_provider(
    source: &SourceFile,
    registry: &ContractRegistry,
) -> Result<CompiledProvider, DiagnosticEnvelope> {
    let parsed = parse_source(source);
    let sha256 = B256::from(<[u8; 32]>::from(Sha256::digest(source.text().as_bytes())));
    compile_provider_from_parsed(
        source.path(),
        sha256,
        &parsed.arena,
        parsed.diagnostics,
        registry,
    )
}

/// Compiles a pre-parsed provider AST using its already-verified `sha256` digest (skipping
/// duplicate SHA-256 hashing and CST re-parsing).
pub(crate) fn compile_provider_from_parsed(
    source_path: &str,
    sha256: B256,
    arena: &AstArena,
    mut diagnostics: DiagnosticEnvelope,
    registry: &ContractRegistry,
) -> Result<CompiledProvider, DiagnosticEnvelope> {
    check_block_tree(arena, FileKind::Provider, &mut diagnostics);
    let namespaces = namespaces::compile(arena, registry, &mut diagnostics);

    let mut protocol: Option<ProtocolMetadata> = None;
    let mut resources = BTreeMap::new();
    let mut venues = BTreeMap::new();

    for block in arena.blocks(&arena.top_blocks) {
        match block.kind {
            BlockKind::Protocol => match compile_protocol_metadata(arena, block) {
                Ok(meta) => {
                    if protocol.is_some() {
                        diagnostics.push(error(
                            DiagCode::E2105,
                            block.ident_span,
                            "provider module declares more than one `protocol` block",
                        ));
                    } else {
                        protocol = Some(meta);
                    }
                }
                Err(diag) => diagnostics.push(diag),
            },
            BlockKind::Resource => {
                match resource::compile_full(arena, block, source_path, sha256, &namespaces) {
                    Ok(compiled) => {
                        match resources.entry(String::from(
                            compiled.header.spec.type_ref.resource.as_str(),
                        )) {
                            Entry::Vacant(entry) => {
                                entry.insert(compiled);
                            }
                            Entry::Occupied(entry) => diagnostics.push(error(
                                DiagCode::E2105,
                                block.ident_span,
                                format!(
                                    "provider resource {} is declared more than once",
                                    entry.key()
                                ),
                            )),
                        }
                    }
                    Err(diag) => diagnostics.push(diag),
                }
            }
            BlockKind::Venue => match venue::compile_venue(arena, block, &namespaces) {
                Ok(compiled_venues) => {
                    for compiled in compiled_venues {
                        let key = (
                            compiled.spec.chain,
                            String::from(compiled.spec.name.as_str()),
                        );
                        match venues.entry(key) {
                            Entry::Vacant(entry) => {
                                entry.insert(compiled);
                            }
                            Entry::Occupied(entry) => diagnostics.push(error(
                                DiagCode::E2105,
                                block.ident_span,
                                format!(
                                    "provider venue `{}` is declared more than once on {}",
                                    entry.key().1,
                                    entry.key().0
                                ),
                            )),
                        }
                    }
                }
                Err(diag) => diagnostics.push(diag),
            },
            BlockKind::Object => diagnostics.push(error(
                DiagCode::E1212,
                block.ident_span,
                "provider `object` blocks are not supported in this release",
            )),
            _ => {}
        }
    }

    diagnostics.sort_canonical();
    if diagnostics.has_errors() {
        return Err(diagnostics);
    }

    Ok(CompiledProvider {
        source: String::from(source_path),
        sha256,
        protocol,
        namespaces,
        resources,
        venues,
    })
}

/// Validates resource declarations, ABI namespaces and observation recipes in a provider file.
/// A separate pass admits transaction recipes before planning.
///
/// # Errors
///
/// Returns canonical source diagnostics when any declaration or resource schema is invalid.
pub fn compile_provider_declarations(
    source: &SourceFile,
    registry: &ContractRegistry,
) -> Result<ProviderDeclarations, DiagnosticEnvelope> {
    let parsed = parse_source(source);
    let mut diagnostics = parsed.diagnostics;
    let arena = &parsed.arena;
    check_block_tree(arena, FileKind::Provider, &mut diagnostics);
    let namespaces = namespaces::compile(arena, registry, &mut diagnostics);
    let sha256 = B256::from(<[u8; 32]>::from(Sha256::digest(source.text().as_bytes())));
    let mut resources = BTreeMap::new();
    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|block| block.kind == BlockKind::Resource)
    {
        match resource::compile(arena, block, source.path(), sha256, &namespaces) {
            Ok(header) => {
                match resources.entry(String::from(header.spec.type_ref.resource.as_str())) {
                    Entry::Vacant(entry) => {
                        entry.insert(header);
                    }
                    Entry::Occupied(entry) => diagnostics.push(error(
                        DiagCode::E2105,
                        block.ident_span,
                        format!(
                            "provider resource {} is declared more than once",
                            entry.key()
                        ),
                    )),
                }
            }
            Err(diag) => diagnostics.push(diag),
        }
    }
    diagnostics.sort_canonical();
    if diagnostics.has_errors() {
        return Err(diagnostics);
    }
    Ok(ProviderDeclarations {
        sha256,
        namespaces,
        resources,
    })
}

/// Checks a provider's block structure and compiles its ABI namespaces against the manifest.
///
/// # Errors
///
/// Returns source diagnostics for invalid provider blocks, namespace collisions, missing or
/// conflicting ABI pins, and chain mismatches.
pub fn compile_provider_namespaces(
    source: &SourceFile,
    registry: &ContractRegistry,
) -> Result<ProviderNamespaces, DiagnosticEnvelope> {
    let parsed = parse_source(source);
    let mut diagnostics = parsed.diagnostics;
    check_block_tree(&parsed.arena, FileKind::Provider, &mut diagnostics);
    let namespaces = namespaces::compile(&parsed.arena, registry, &mut diagnostics);
    diagnostics.sort_canonical();
    if diagnostics.has_errors() {
        return Err(diagnostics);
    }
    Ok(namespaces)
}

fn compile_protocol_metadata(
    arena: &AstArena,
    block: &BlockNode,
) -> Result<ProtocolMetadata, Diagnostic> {
    let slug = resource::label(arena, block, 0)?;
    resource::validate_fields(
        arena,
        block,
        &[
            "display_name",
            "version",
            "archetype",
            "chains",
            "receipt_standard",
            "yield_kinds",
            "depends_on",
            "requires_fungible_input",
        ],
    )?;
    for child in resource::children(arena, block) {
        if child.kind == BlockKind::Discovery {
            resource::validate_fields(
                arena,
                child,
                &["factories", "events", "probe_kind", "registry_refs"],
            )?;
        } else {
            return Err(error(
                DiagCode::E1001,
                child.ident_span,
                "unexpected child block inside `protocol`",
            ));
        }
    }
    let (version, _) = resource::required_text(arena, block, "version")?;
    let display_name =
        resource::optional_text(arena, block, "display_name")?.map(|(text, _)| String::from(text));
    let archetype =
        resource::optional_text(arena, block, "archetype")?.map(|(text, _)| String::from(text));
    let chains = match arena.find_attr(block, "chains") {
        Some(attr) => resource::chain_set(arena, attr.value, attr.span)?,
        None => BTreeSet::new(),
    };
    let yield_kinds = match arena.find_attr(block, "yield_kinds") {
        Some(attr) => resource::string_set(arena, attr.value, attr.span)?,
        None => BTreeSet::new(),
    };
    let requires_fungible_input = resource::boolean_attr(arena, block, "requires_fungible_input")?;

    Ok(ProtocolMetadata {
        slug: String::from(slug),
        display_name,
        version: String::from(version),
        archetype,
        chains,
        yield_kinds,
        requires_fungible_input,
    })
}

fn copy_type_ref(type_ref: &ResourceTypeRef) -> ResourceTypeRef {
    ResourceTypeRef {
        module_source: String::from(type_ref.module_source.as_str()),
        module_sha256: type_ref.module_sha256,
        resource: String::from(type_ref.resource.as_str()),
    }
}

fn copy_transition_key(key: &TransitionKey) -> Option<TransitionKey> {
    Some(match key {
        TransitionKey::Create => TransitionKey::Create,
        TransitionKey::Increase => TransitionKey::Increase,
        TransitionKey::Decrease => TransitionKey::Decrease,
        TransitionKey::Update(name) => TransitionKey::Update(AttrName::new(name.as_str()).ok()?),
        TransitionKey::Harvest => TransitionKey::Harvest,
        TransitionKey::Destroy => TransitionKey::Destroy,
    })
}

fn copy_resource_spec(spec: &ResourceSpec) -> ResourceSpec {
    let attrs: BTreeMap<AttrName, AttrSpec> = spec
        .attrs
        .iter()
        .filter_map(|(k, v)| {
            let key = AttrName::new(k.as_str()).ok()?;
            Some((
                key,
                AttrSpec {
                    role: v.role,
                    kind: match v.kind {
                        hpm_execution_ir::model::AttrKind::Quantity {
                            tolerance_bps,
                            min_change,
                            accrual,
                        } => hpm_execution_ir::model::AttrKind::Quantity {
                            tolerance_bps,
                            min_change,
                            accrual,
                        },
                        hpm_execution_ir::model::AttrKind::Weights {
                            tolerance_bps,
                            max_items,
                        } => hpm_execution_ir::model::AttrKind::Weights {
                            tolerance_bps,
                            max_items,
                        },
                        hpm_execution_ir::model::AttrKind::Exact => {
                            hpm_execution_ir::model::AttrKind::Exact
                        }
                        hpm_execution_ir::model::AttrKind::Term => {
                            hpm_execution_ir::model::AttrKind::Term
                        }
                    },
                    required: v.required,
                },
            ))
        })
        .collect();
    let transitions = spec
        .transitions
        .iter()
        .filter_map(copy_transition_key)
        .collect();
    let followed_by = spec
        .followed_by
        .iter()
        .filter_map(|(k, list)| {
            let key = copy_transition_key(k)?;
            let names = list
                .iter()
                .filter_map(|n| AttrName::new(n.as_str()).ok())
                .collect();
            Some((key, names))
        })
        .collect();
    ResourceSpec {
        type_ref: copy_type_ref(&spec.type_ref),
        identity: spec.identity,
        fungibility: spec.fungibility,
        chains: spec.chains.iter().copied().collect(),
        attrs,
        transitions,
        followed_by,
        destroy: spec.destroy,
        absorbs: spec.absorbs,
        discovery: spec.discovery,
        initial: spec.initial,
        funding: spec.funding,
    }
}

fn error(code: DiagCode, span: SourceSpan, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(code, message).with_span(span)
}

fn required_attr(arena: &AstArena, block: &BlockNode, name: &str) -> Result<ExprId, Diagnostic> {
    arena
        .find_attr(block, name)
        .map(|attr| attr.value)
        .ok_or_else(|| {
            error(
                DiagCode::E1001,
                block.ident_span,
                format!("missing provider attribute `{name}`"),
            )
        })
}

fn string(
    arena: &AstArena,
    id: ExprId,
    fallback: SourceSpan,
) -> Result<(&str, SourceSpan), Diagnostic> {
    if let Some(expr) = arena.get_expr(id)
        && let ExprKind::String(symbol) = expr.kind
        && let Some(text) = arena.resolve(symbol)
    {
        return Ok((text, expr.span));
    }
    Err(error(
        DiagCode::E3101,
        arena.get_expr(id).map_or(fallback, |expr| expr.span),
        "expected a string literal",
    ))
}

fn contract_ref(arena: &AstArena, id: ExprId) -> Option<&str> {
    let ExprKind::Traversal { root, ops } = arena.get_expr(id)?.kind else {
        return None;
    };
    let ExprKind::Var(symbol) = arena.get_expr(root)?.kind else {
        return None;
    };
    if arena.resolve(symbol)? != "contract" {
        return None;
    }
    let [step] = arena.traversal_ops(ops) else {
        return None;
    };
    let crate::ast::TraversalOpKind::GetAttr(alias) = step.kind else {
        return None;
    };
    arena.resolve(alias)
}
