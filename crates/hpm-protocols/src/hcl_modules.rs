//! Declarative Terraform-style `.hcl` protocol module registry, SHA-256 integrity verifier,
//! dependency-DAG validator, and `hpm-hcl` dogfooding bridge (`SPEC-05`).
//!
//! Instead of hardcoding per-protocol action/calldata builders in Rust, every protocol and
//! archetype lives as a content-addressed `.hcl` module under `protocols/`:
//! - `protocols/archetypes/*.hcl` — reusable archetype templates (`erc4626_vault`, `solidly_dex`,
//!   `clmm_dex`, `clm_wrapper`, `lending_aave`, `lending_compound`, `yield_pt_yt`, etc.)
//! - `protocols/<slug>/protocol.hcl` — concrete protocol declarations, verified contract bindings,
//!   discovery metadata, and composable templates depending on archetypes or other protocols
//! - `protocols/catalog.hcl` — declarative metadata for the full Top-50 `DeFi` + bridge catalog
//! - `protocols/manifest.toml` — SHA-256 content-addressed pin table and `depends_on` DAG.
//!
//! Any user strategy `.hcl` — or any brand-new custom third-party protocol `.hcl` with ZERO Rust
//! adapter code or enum variants — can import these modules via `module` and invoke them via `use`
//! through the pure typed `hpm-hcl` engine (`ADR-013`, ZERO `rhai`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_primitives::Address;
use hpm_domain::{Chain, ContractId, FileId, Severity, SourceFile};
use hpm_hcl::provider::{CompiledProvider, compile_provider};
use hpm_hcl::{
    CompileMode, CompileOptions, CompileOutcome, CompiledProgram, ModuleResolutionPolicy,
    compile_str, extract_module_import_sources,
};
use hpm_registry::ContractRegistry;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::ProtocolError;

/// Canonical schema version expected in `protocols/manifest.toml`.
pub const PROTOCOLS_MANIFEST_SCHEMA_VERSION: &str = "1.0.0";

/// Upper bound on scoped worker threads used by [`ProtocolModuleRegistry::load_from_workspace`]
/// and [`ProtocolModuleRegistry::verify_all_modules`].
const MAX_PROTOCOL_VERIFY_WORKERS: usize = 8;

fn cached_worker_count(item_count: usize) -> usize {
    static PARALLELISM: OnceLock<usize> = OnceLock::new();
    if item_count <= 2 {
        return 1;
    }
    let cores = *PARALLELISM
        .get_or_init(|| std::thread::available_parallelism().map_or(1, NonZeroUsize::get));
    cores.min(MAX_PROTOCOL_VERIFY_WORKERS).min(item_count)
}

/// Lock-free `AtomicUsize` work-stealing scoped mapper returning results in exact `0..items.len()`
/// input order. Runs sequentially for `<= 2` items or single-core hosts.
fn run_scoped_ordered<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let workers = cached_worker_count(items.len());
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let next_idx = AtomicUsize::new(0);
    let next_ref = &next_idx;
    let f_ref = &f;
    let mut buckets: Vec<Vec<(usize, R)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 1..workers {
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    local.push((idx, f_ref(item)));
                }
                local
            }));
        }
        let mut main_local = Vec::new();
        loop {
            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(idx) else {
                break;
            };
            main_local.push((idx, f_ref(item)));
        }
        let mut all = Vec::with_capacity(workers);
        all.push(main_local);
        for handle in handles {
            match handle.join() {
                Ok(local) => all.push(local),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        all
    });
    let mut flat: Vec<(usize, R)> = Vec::with_capacity(items.len());
    for bucket in &mut buckets {
        flat.append(bucket);
    }
    flat.sort_unstable_by_key(|(idx, _)| *idx);
    flat.into_iter().map(|(_, val)| val).collect()
}

struct ModuleVerificationOutcome {
    kind: ProtocolModuleKind,
    protocols_declared: Vec<String>,
    contracts_verified: usize,
    provider_report: Option<ProviderVerificationReport>,
}

/// Classification of a declarative `.hcl` module registered in `protocols/manifest.toml`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-kind classification of declarative protocol HCL modules"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolModuleKind {
    /// Reusable cross-protocol archetype templates (`protocols/archetypes/*.hcl`).
    Archetype,
    /// Concrete v1 protocol definition (`protocols/<slug>/protocol.hcl`).
    Protocol,
    /// Aggregate catalog declarations (`protocols/catalog.hcl`).
    Catalog,
    /// Schema 2.0.0 declarative provider module (`protocols/**/provider.hcl`; imports nothing, DD-33).
    Provider,
}

/// Single content-addressed entry in `protocols/manifest.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolModuleEntry {
    /// Unique stable module identifier (e.g. `"protocol_pendle_v4"`, `"archetype_erc4626_vault"`).
    pub id: String,
    /// Archetype, concrete protocol, or catalog module kind.
    pub kind: ProtocolModuleKind,
    /// Canonical forward-slash workspace-relative path (e.g. `"protocols/pendle_v4/protocol.hcl"`).
    pub path: String,
    /// Semantic version string (`"1.0.0"`).
    pub version: String,
    /// Lowercase 64-character hex SHA-256 digest of the UTF-8 `.hcl` module bytes.
    pub sha256: String,
    /// Canonical paths of modules this module depends on via `module` blocks.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Protocol slugs declared via `protocol "<slug>"` blocks inside this module.
    #[serde(default)]
    pub protocols: Vec<String>,
}

/// Raw TOML representation of `protocols/manifest.toml`.
#[derive(Debug, Deserialize)]
struct RawProtocolsManifest {
    schema_version: String,
    hash_algorithm: String,
    #[serde(default)]
    modules: Vec<ProtocolModuleEntry>,
}

/// Per-provider verification row emitted by [`ProtocolModuleRegistry::verify_all_modules`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderVerificationReport {
    /// Manifest module ID (e.g. `"provider_aave_v3"`).
    pub id: String,
    /// Canonical workspace-relative path (e.g. `"protocols/aave_v3/provider.hcl"`).
    pub path: String,
    /// Declared semantic version string.
    pub version: String,
    /// Number of typed resources declared in this provider module.
    pub resources: usize,
    /// `true` if at least one resource compiles executable onchain `action.call` recipes.
    pub executable: bool,
}

/// Verification summary emitted by [`ProtocolModuleRegistry::verify_all_modules`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolModuleVerificationSummary {
    /// Total `.hcl` modules verified and compiled cleanly (v1 modules + v2 providers).
    pub modules_verified: usize,
    /// Archetype `.hcl` modules verified.
    pub archetypes_verified: usize,
    /// Concrete v1 protocol `.hcl` modules verified (`MIN_PROTOCOL_MODULES` counts these).
    pub protocol_modules_verified: usize,
    /// Catalog `.hcl` modules verified.
    pub catalog_modules_verified: usize,
    /// Schema 2.0.0 provider `.hcl` modules verified (`kind = "provider"`).
    pub providers_verified: usize,
    /// Total typed provider resources compiled across all `Provider` modules.
    pub provider_resources_verified: usize,
    /// Per-provider verification reports in canonical path order.
    pub provider_reports: Vec<ProviderVerificationReport>,
    /// Deduplicated set of all `protocol "<slug>"` declarations compiled across the registry.
    pub protocols_declared: BTreeSet<String>,
    /// Total verified contract declarations compiled across all standalone module compilations.
    pub contracts_verified: usize,
}

/// Discovery factory/registry binding derived directly from a compiled `.hcl` `protocol` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledDiscoveryBinding {
    /// Protocol slug declared in the `.hcl` module (built-in or custom).
    pub protocol_slug: String,
    /// Target chain of the resolved contract.
    pub chain: Chain,
    /// Verified `contracts/manifest.toml` contract ID referenced by `discovery.factories`.
    pub registry_ref: String,
    /// Verified contract address resolved from [`ContractRegistry`].
    pub address: Address,
    /// Optional probe kind hint declared in `discovery.probe_kind`.
    pub probe_kind: Option<String>,
}

/// In-memory registry of verified, content-addressed Terraform-style `.hcl` protocol modules.
#[derive(Debug)]
pub struct ProtocolModuleRegistry {
    entries: BTreeMap<String, ProtocolModuleEntry>,
    sources: Arc<BTreeMap<String, String>>,
    contracts_dir: Option<PathBuf>,
}

impl ProtocolModuleRegistry {
    /// Loads and cryptographically verifies all `.hcl` modules pinned in
    /// `<workspace_root>/protocols/manifest.toml`.
    ///
    /// Enforces:
    /// - Rejects symlinks on `protocols/`, `protocols/manifest.toml`, and every module file.
    /// - Rejects path traversal (`..`, absolute paths, backslashes).
    /// - Verifies exact SHA-256 parity for every module file against `manifest.toml`.
    /// - Validates that `depends_on` references exist and form a strictly acyclic DAG.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleIo`], [`ProtocolError::ProtocolManifestParse`],
    /// [`ProtocolError::ProtocolModuleHashMismatch`], or [`ProtocolError::ProtocolModuleCycle`].
    pub fn load_from_workspace(workspace_root: &Path) -> Result<Self, ProtocolError> {
        let all_entries = parse_manifest_entries(workspace_root)?;
        let registry = load_entries_from_workspace(workspace_root, all_entries)?;
        validate_dependency_dag(&registry.entries)?;
        Ok(registry)
    }

    /// Loads and cryptographically verifies only the transitive closure of `.hcl` modules in
    /// `<workspace_root>/protocols/manifest.toml` referenced by `strategy_source`.
    ///
    /// Enforces the same security invariants as [`Self::load_from_workspace`]:
    /// - Reads `protocols/manifest.toml` and every selected module via `O_NOFOLLOW` confined
    ///   directory-relative opens.
    /// - Validates schema version, path canonicalization, duplicate rejection, and the full
    ///   manifest `depends_on` acyclic DAG before subsetting.
    /// - Verifies exact SHA-256 parity and AST-vs-manifest `depends_on` import edges for every
    ///   loaded module file.
    /// - Falls back to loading all manifest entries when `strategy_source` fails pre-parse or
    ///   uses a non-literal `module.source` expression so compiler diagnostics remain identical.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleIo`], [`ProtocolError::ProtocolManifestParse`],
    /// [`ProtocolError::ProtocolModuleHashMismatch`], [`ProtocolError::ProtocolModuleNotFound`],
    /// or [`ProtocolError::ProtocolModuleCycle`].
    pub fn load_for_strategy_source(
        workspace_root: &Path,
        strategy_source: &str,
    ) -> Result<Self, ProtocolError> {
        let mut all_entries = parse_manifest_entries(workspace_root)?;
        validate_dependency_dag(&all_entries)?;

        let Ok(direct_imports) = extract_module_import_sources("<strategy>", strategy_source)
        else {
            return load_entries_from_workspace(workspace_root, all_entries);
        };

        let needed_paths = collect_transitive_manifest_closure(&all_entries, &direct_imports);
        let mut selected: BTreeMap<String, ProtocolModuleEntry> = BTreeMap::new();
        for path in needed_paths {
            if let Some((key, entry)) = all_entries.remove_entry(path.as_str()) {
                selected.insert(key, entry);
            }
        }
        load_entries_from_workspace(workspace_root, selected)
    }

    /// Registers an additional custom `.hcl` protocol or archetype module in memory with ZERO
    /// Rust adapter code or enum variants required.
    ///
    /// Returns the content-addressed `"sha256:<hex>"` digest string that strategies or other
    /// modules can pin in their `module` block.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleIo`] if `path` contains traversal components or
    /// empty segments.
    pub fn register_custom_module(
        &mut self,
        path: &str,
        source: &str,
    ) -> Result<String, ProtocolError> {
        validate_rel_module_path(path)?;
        let digest = sha256_hex(source.as_bytes());
        let pinned = format!("sha256:{digest}");

        let mut depends_on: Vec<String> = Vec::new();
        if let Ok(imports) = extract_module_import_sources(path, source) {
            for imp in imports {
                if !depends_on.iter().any(|d| d == &imp) {
                    depends_on.push(imp);
                }
            }
        }
        let entry = ProtocolModuleEntry {
            id: format!("custom_{}", path.replace(['/', '.'], "_")),
            kind: ProtocolModuleKind::Protocol,
            path: String::from(path),
            version: String::from("0.0.0-custom"),
            sha256: digest,
            depends_on,
            protocols: Vec::new(),
        };
        Arc::make_mut(&mut self.sources).insert(String::from(path), String::from(source));
        self.entries.insert(String::from(path), entry);
        Ok(pinned)
    }

    /// Returns the total number of registered `.hcl` modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no `.hcl` modules are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the ordered map of registered module metadata keyed by canonical relative path.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<String, ProtocolModuleEntry> {
        &self.entries
    }

    /// Looks up metadata for a module by canonical workspace-relative path.
    #[must_use]
    pub fn get_entry(&self, path: &str) -> Option<&ProtocolModuleEntry> {
        self.entries.get(path)
    }

    /// Returns the verified UTF-8 `.hcl` source of a registered module.
    #[must_use]
    pub fn module_source(&self, path: &str) -> Option<&str> {
        self.sources.get(path).map(String::as_str)
    }

    /// Returns the lowercase hex SHA-256 digest of a registered module.
    #[must_use]
    pub fn module_sha256(&self, path: &str) -> Option<&str> {
        self.entries.get(path).map(|e| e.sha256.as_str())
    }

    /// Builds [`CompileOptions`] with every registered `.hcl` protocol & archetype module mounted
    /// via zero-copy `Arc`-shared `shared_virtual_modules` plus `contracts_dir` wired for Mode-A
    /// ABI file verification.
    #[must_use]
    pub fn build_compile_options(&self, mode: CompileMode) -> CompileOptions {
        CompileOptions {
            mode,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            contracts_dir: self.contracts_dir.as_deref().map(PathBuf::from),
            shared_virtual_modules: Some(Arc::clone(&self.sources)),
            ..CompileOptions::default()
        }
    }

    /// Compiles a single registered `.hcl` protocol or archetype module through `hpm-hcl`
    /// against `registry`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleNotFound`] if `module_path` is not registered, or
    /// [`ProtocolError::HclCompileFailed`] if compilation produces error diagnostics.
    pub fn compile_module(
        &self,
        module_path: &str,
        registry: &ContractRegistry,
    ) -> Result<CompiledProgram, ProtocolError> {
        let src = self.module_source(module_path).ok_or_else(|| {
            ProtocolError::ProtocolModuleNotFound {
                path: String::from(module_path),
            }
        })?;
        let opts = self.build_compile_options(CompileMode::Check);
        let outcome = compile_str(module_path, src, Some(registry), &opts);
        if outcome.diagnostics.has_errors() {
            return Err(format_compile_failure(module_path, &outcome.diagnostics));
        }
        let CompileOutcome {
            program,
            diagnostics,
        } = outcome;
        program.ok_or_else(|| format_compile_failure(module_path, &diagnostics))
    }

    /// Compiles a single registered schema-2.0.0 `Provider` `.hcl` module through
    /// `hpm_hcl::provider::compile_provider` against `registry`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleNotFound`] if `module_path` is not registered, or
    /// [`ProtocolError::HclCompileFailed`] if provider compilation emits any error diagnostic.
    pub fn compile_provider_module(
        &self,
        module_path: &str,
        registry: &ContractRegistry,
    ) -> Result<CompiledProvider, ProtocolError> {
        let src = self.module_source(module_path).ok_or_else(|| {
            ProtocolError::ProtocolModuleNotFound {
                path: String::from(module_path),
            }
        })?;
        let source_file = SourceFile::new(FileId(0), module_path, src).map_err(|err| {
            ProtocolError::ProtocolModuleIo {
                detail: format!("failed indexing provider `{module_path}`: {err}"),
            }
        })?;
        compile_provider(&source_file, registry)
            .map_err(|diagnostics| format_compile_failure(module_path, &diagnostics))
    }

    /// Compiles an arbitrary user strategy `.hcl` source with ALL registered protocol and
    /// archetype modules automatically available for `module` / `use` composition.
    #[must_use]
    pub fn compile_strategy_hcl(
        &self,
        source_name: &str,
        source: &str,
        registry: &ContractRegistry,
        mode: CompileMode,
    ) -> CompileOutcome {
        let opts = self.build_compile_options(mode);
        compile_str(source_name, source, Some(registry), &opts)
    }

    /// Compiles and verifies EVERY `.hcl` module in the registry against `registry`:
    /// - Re-validates the acyclic dependency DAG
    /// - Re-verifies exact SHA-256 digests of every in-memory module source
    /// - Compiles every module cleanly through `hpm-hcl` with zero errors
    /// - Verifies every slug declared in `entry.protocols` appears in `compiled.protocols`.
    ///
    /// # Errors
    ///
    /// Returns the first hash mismatch, cycle error, missing protocol declaration, or `hpm-hcl`
    /// compilation failure encountered.
    pub fn verify_all_modules(
        &self,
        registry: &ContractRegistry,
    ) -> Result<ProtocolModuleVerificationSummary, ProtocolError> {
        validate_dependency_dag(&self.entries)?;

        let work_items: Vec<(&str, &ProtocolModuleEntry)> = self
            .entries
            .iter()
            .map(|(path, entry)| (path.as_str(), entry))
            .collect();
        let outcomes = run_scoped_ordered(&work_items, |&(path, entry)| {
            self.verify_single_module(path, entry, registry)
        });

        let mut summary = ProtocolModuleVerificationSummary {
            modules_verified: 0,
            archetypes_verified: 0,
            protocol_modules_verified: 0,
            catalog_modules_verified: 0,
            providers_verified: 0,
            provider_resources_verified: 0,
            provider_reports: Vec::new(),
            protocols_declared: BTreeSet::new(),
            contracts_verified: 0,
        };

        for outcome_res in outcomes {
            let outcome = outcome_res?;
            for slug in outcome.protocols_declared {
                summary.protocols_declared.insert(slug);
            }
            summary.contracts_verified = summary
                .contracts_verified
                .saturating_add(outcome.contracts_verified);
            summary.modules_verified = summary.modules_verified.saturating_add(1);
            match outcome.kind {
                ProtocolModuleKind::Archetype => {
                    summary.archetypes_verified = summary.archetypes_verified.saturating_add(1);
                }
                ProtocolModuleKind::Protocol => {
                    summary.protocol_modules_verified =
                        summary.protocol_modules_verified.saturating_add(1);
                }
                ProtocolModuleKind::Catalog => {
                    summary.catalog_modules_verified =
                        summary.catalog_modules_verified.saturating_add(1);
                }
                ProtocolModuleKind::Provider => {
                    summary.providers_verified = summary.providers_verified.saturating_add(1);
                    if let Some(report) = outcome.provider_report {
                        summary.provider_resources_verified = summary
                            .provider_resources_verified
                            .saturating_add(report.resources);
                        summary.provider_reports.push(report);
                    }
                }
            }
        }

        Ok(summary)
    }

    fn verify_single_module(
        &self,
        path: &str,
        entry: &ProtocolModuleEntry,
        registry: &ContractRegistry,
    ) -> Result<ModuleVerificationOutcome, ProtocolError> {
        let src = self
            .sources
            .get(path)
            .ok_or_else(|| ProtocolError::ProtocolModuleNotFound {
                path: String::from(path),
            })?;
        let actual_sha = sha256_hex(src.as_bytes());
        if !actual_sha.eq_ignore_ascii_case(entry.sha256.as_str()) {
            return Err(ProtocolError::ProtocolModuleHashMismatch {
                module_id: String::from(entry.id.as_str()),
                expected: String::from(entry.sha256.as_str()),
                actual: actual_sha,
            });
        }
        validate_ast_import_edges_match_manifest(entry, src.as_str())?;

        if entry.kind == ProtocolModuleKind::Provider {
            return self.verify_provider_entry(path, entry, registry);
        }

        let compiled = self.compile_module(path, registry)?;
        for expected_slug in &entry.protocols {
            if !compiled.protocols.contains_key(expected_slug.as_str()) {
                return Err(ProtocolError::ProtocolManifestParse {
                    detail: format!(
                        "module '{}' lists protocol '{expected_slug}' in manifest.toml, but compiled HCL did not declare `protocol \"{expected_slug}\"`",
                        entry.path
                    ),
                });
            }
        }

        let protocols_declared: Vec<String> = compiled
            .protocols
            .keys()
            .map(|slug| String::from(slug.as_str()))
            .collect();
        Ok(ModuleVerificationOutcome {
            kind: entry.kind,
            protocols_declared,
            contracts_verified: compiled.contracts.len(),
            provider_report: None,
        })
    }

    fn verify_provider_entry(
        &self,
        path: &str,
        entry: &ProtocolModuleEntry,
        registry: &ContractRegistry,
    ) -> Result<ModuleVerificationOutcome, ProtocolError> {
        if !entry.depends_on.is_empty() {
            return Err(ProtocolError::ProtocolManifestParse {
                detail: format!(
                    "provider module '{}' must not declare depends_on (DD-33)",
                    entry.path
                ),
            });
        }
        let compiled = self.compile_provider_module(path, registry)?;
        for expected_slug in &entry.protocols {
            let declared_slug = compiled.protocol.as_ref().map(|p| p.slug.as_str());
            if declared_slug != Some(expected_slug.as_str()) {
                return Err(ProtocolError::ProtocolManifestParse {
                    detail: format!(
                        "provider module '{}' lists protocol '{expected_slug}' in manifest.toml, but compiled provider declared {declared_slug:?}",
                        entry.path
                    ),
                });
            }
        }
        let mut protocols_declared = Vec::new();
        if let Some(proto) = &compiled.protocol {
            protocols_declared.push(String::from(proto.slug.as_str()));
        }
        let resource_count = compiled.resources.len();
        let executable = compiled
            .resources
            .values()
            .any(|res| res.actions.values().any(|act| !act.calls.is_empty()));
        Ok(ModuleVerificationOutcome {
            kind: ProtocolModuleKind::Provider,
            protocols_declared,
            contracts_verified: compiled.namespaces.contract_count(),
            provider_report: Some(ProviderVerificationReport {
                id: String::from(entry.id.as_str()),
                path: String::from(entry.path.as_str()),
                version: String::from(entry.version.as_str()),
                resources: resource_count,
                executable,
            }),
        })
    }
}

/// Resolves verified discovery factory bindings directly from a compiled `.hcl` program's
/// `protocol "<slug>" { discovery { factories = [...] } }` declarations against `registry`.
#[must_use]
pub fn derive_discovery_factories_from_compiled(
    program: &CompiledProgram,
    registry: &ContractRegistry,
    chain: Chain,
) -> Vec<CompiledDiscoveryBinding> {
    let mut bindings: Vec<CompiledDiscoveryBinding> = Vec::new();
    for (slug, proto) in &program.protocols {
        if !proto.chains.contains(&chain) {
            continue;
        }
        let Some(disc) = &proto.discovery else {
            continue;
        };
        for factory_ref in &disc.factories {
            let Ok(cid) = ContractId::new(factory_ref.as_str()) else {
                continue;
            };
            if let Some(verified) = registry.get_by_id(&cid)
                && verified.chain_id == chain.chain_id()
            {
                bindings.push(CompiledDiscoveryBinding {
                    protocol_slug: String::from(slug.as_str()),
                    chain,
                    registry_ref: String::from(factory_ref.as_str()),
                    address: verified.address,
                    probe_kind: disc.probe_kind.as_deref().map(String::from),
                });
            }
        }
    }
    bindings
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Reads a workspace-relative UTF-8 regular file without following symlinks (`O_NOFOLLOW`).
///
/// # Errors
///
/// Returns [`ProtocolError::ProtocolModuleIo`] if any path component is invalid, is a symlink,
/// is not a regular file, or cannot be read as UTF-8.
pub fn read_confined_regular_file_utf8(
    workspace_root: &Path,
    rel: &str,
) -> Result<String, ProtocolError> {
    let segments = validate_canonical_rel_module_path(rel)?;
    read_confined_segments_utf8(workspace_root, rel, &segments)
}

#[cfg(unix)]
fn read_confined_segments_utf8(
    workspace_root: &Path,
    rel: &str,
    segments: &[&str],
) -> Result<String, ProtocolError> {
    use std::fs::File;
    use std::io::Read as _;

    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir_fd = openat(CWD, workspace_root, dir_flags, Mode::empty()).map_err(|err| {
        ProtocolError::ProtocolModuleIo {
            detail: format!(
                "failed to open workspace root '{}' without following symlinks: {err}",
                workspace_root.display()
            ),
        }
    })?;

    let Some((leaf, parents)) = segments.split_last() else {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("empty relative module path '{rel}'"),
        });
    };
    for seg in parents {
        dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty()).map_err(|err| {
            ProtocolError::ProtocolModuleIo {
                detail: format!(
                    "confined directory open rejected component '{seg}' while resolving '{rel}': {err}"
                ),
            }
        })?;
    }

    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file_fd = openat(&dir_fd, *leaf, leaf_flags, Mode::empty()).map_err(|err| {
        ProtocolError::ProtocolModuleIo {
            detail: format!("confined file open rejected '{rel}': {err}"),
        }
    })?;
    let stat = fstat(&file_fd).map_err(|err| ProtocolError::ProtocolModuleIo {
        detail: format!("failed to fstat '{rel}': {err}"),
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("protocol module path '{rel}' is not a regular file"),
        });
    }

    let mut file = File::from(file_fd);
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|err| ProtocolError::ProtocolModuleIo {
            detail: format!("failed to read '{rel}': {err}"),
        })?;
    Ok(text)
}

#[cfg(not(unix))]
fn read_confined_segments_utf8(
    _workspace_root: &Path,
    rel: &str,
    _segments: &[&str],
) -> Result<String, ProtocolError> {
    Err(ProtocolError::ProtocolModuleIo {
        detail: format!(
            "cannot read '{rel}': TOCTOU-free O_NOFOLLOW directory-relative open requires Unix; use in-memory RegistryOnly modules on non-Unix targets"
        ),
    })
}

fn validate_ast_import_edges_match_manifest(
    entry: &ProtocolModuleEntry,
    source_text: &str,
) -> Result<(), ProtocolError> {
    let actual_vec =
        extract_module_import_sources(entry.path.as_str(), source_text).map_err(|detail| {
            ProtocolError::ProtocolManifestParse {
                detail: format!(
                    "failed extracting module imports for '{}': {detail}",
                    entry.path
                ),
            }
        })?;
    let mut actual_set: BTreeSet<&str> = BTreeSet::new();
    for imp in &actual_vec {
        actual_set.insert(imp.as_str());
    }
    let mut declared_set: BTreeSet<&str> = BTreeSet::new();
    for dep in &entry.depends_on {
        declared_set.insert(dep.as_str());
    }
    if actual_set != declared_set {
        return Err(ProtocolError::ProtocolManifestParse {
            detail: format!(
                "module '{}' actual HCL `module` imports {actual_set:?} do not match manifest.toml `depends_on` {declared_set:?}",
                entry.path
            ),
        });
    }
    Ok(())
}

fn validate_canonical_rel_module_path(rel: &str) -> Result<Vec<&str>, ProtocolError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("non-canonical relative module path '{rel}'"),
        });
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("absolute module path '{rel}' rejected"),
        });
    }
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ProtocolError::ProtocolModuleIo {
                detail: format!("non-canonical component rejected in module path '{rel}'"),
            });
        }
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ProtocolError::ProtocolModuleIo {
                detail: format!("non-canonical segment '{seg}' rejected in module path '{rel}'"),
            });
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("empty relative module path '{rel}'"),
        });
    }
    Ok(segments)
}

/// Validates that `rel` is a canonical forward-slash workspace-relative path without traversal
/// segments, backslashes, or null bytes.
///
/// # Errors
///
/// Returns [`ProtocolError::ProtocolModuleIo`] if `rel` is malformed.
pub fn validate_rel_module_path(rel: &str) -> Result<(), ProtocolError> {
    let _ = validate_canonical_rel_module_path(rel)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitMark {
    InProgress,
    Done,
}

fn validate_dependency_dag(
    entries: &BTreeMap<String, ProtocolModuleEntry>,
) -> Result<(), ProtocolError> {
    let mut marks: BTreeMap<&str, VisitMark> = BTreeMap::new();
    for path in entries.keys() {
        if !marks.contains_key(path.as_str()) {
            dfs_dag(path.as_str(), entries, &mut marks)?;
        }
    }
    Ok(())
}

fn dfs_dag<'a>(
    node: &'a str,
    entries: &'a BTreeMap<String, ProtocolModuleEntry>,
    marks: &mut BTreeMap<&'a str, VisitMark>,
) -> Result<(), ProtocolError> {
    marks.insert(node, VisitMark::InProgress);
    let Some(entry) = entries.get(node) else {
        return Err(ProtocolError::ProtocolModuleNotFound {
            path: String::from(node),
        });
    };
    for dep in &entry.depends_on {
        if !entries.contains_key(dep.as_str()) {
            return Err(ProtocolError::ProtocolModuleNotFound {
                path: String::from(dep.as_str()),
            });
        }
        match marks.get(dep.as_str()).copied() {
            Some(VisitMark::InProgress) => {
                return Err(ProtocolError::ProtocolModuleCycle {
                    module_path: String::from(dep.as_str()),
                });
            }
            Some(VisitMark::Done) => {}
            None => dfs_dag(dep.as_str(), entries, marks)?,
        }
    }
    marks.insert(node, VisitMark::Done);
    Ok(())
}

fn parse_manifest_entries(
    workspace_root: &Path,
) -> Result<BTreeMap<String, ProtocolModuleEntry>, ProtocolError> {
    let manifest_raw = read_confined_regular_file_utf8(workspace_root, "protocols/manifest.toml")?;

    let parsed: RawProtocolsManifest =
        toml::from_str(&manifest_raw).map_err(|err| ProtocolError::ProtocolManifestParse {
            detail: format!("failed to parse protocols/manifest.toml: {err}"),
        })?;

    if parsed.schema_version != PROTOCOLS_MANIFEST_SCHEMA_VERSION {
        return Err(ProtocolError::ProtocolManifestParse {
            detail: format!(
                "unsupported protocols/manifest.toml schema_version '{}'; expected '{PROTOCOLS_MANIFEST_SCHEMA_VERSION}'",
                parsed.schema_version
            ),
        });
    }
    if parsed.hash_algorithm != "sha256" {
        return Err(ProtocolError::ProtocolManifestParse {
            detail: format!(
                "unsupported protocols/manifest.toml hash_algorithm '{}'; expected 'sha256'",
                parsed.hash_algorithm
            ),
        });
    }

    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut entries: BTreeMap<String, ProtocolModuleEntry> = BTreeMap::new();

    for entry in parsed.modules {
        validate_rel_module_path(&entry.path)?;
        for dep in &entry.depends_on {
            validate_rel_module_path(dep)?;
        }
        if !seen_ids.insert(String::from(entry.id.as_str())) {
            return Err(ProtocolError::ProtocolManifestParse {
                detail: format!(
                    "duplicate module id '{}' in protocols/manifest.toml",
                    entry.id
                ),
            });
        }
        if entries.contains_key(entry.path.as_str()) {
            return Err(ProtocolError::ProtocolManifestParse {
                detail: format!(
                    "duplicate module path '{}' in protocols/manifest.toml",
                    entry.path
                ),
            });
        }

        let path_key = String::from(entry.path.as_str());
        entries.insert(path_key, entry);
    }

    Ok(entries)
}

fn collect_transitive_manifest_closure(
    all_entries: &BTreeMap<String, ProtocolModuleEntry>,
    direct_imports: &[String],
) -> BTreeSet<String> {
    let mut needed: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<&str> = Vec::new();
    for import_path in direct_imports {
        if let Some((canonical_key, _)) = all_entries.get_key_value(import_path.as_str()) {
            stack.push(canonical_key.as_str());
        }
    }
    while let Some(path) = stack.pop() {
        if !needed.insert(String::from(path)) {
            continue;
        }
        if let Some(entry) = all_entries.get(path) {
            for dep in &entry.depends_on {
                if !needed.contains(dep.as_str()) {
                    stack.push(dep.as_str());
                }
            }
        }
    }
    needed
}

fn load_entries_from_workspace(
    workspace_root: &Path,
    entries: BTreeMap<String, ProtocolModuleEntry>,
) -> Result<ProtocolModuleRegistry, ProtocolError> {
    let entry_refs: Vec<&ProtocolModuleEntry> = entries.values().collect();
    let loaded_sources = run_scoped_ordered(&entry_refs, |entry| {
        let source_text = read_confined_regular_file_utf8(workspace_root, entry.path.as_str())?;
        let actual_sha = sha256_hex(source_text.as_bytes());
        if !actual_sha.eq_ignore_ascii_case(entry.sha256.as_str()) {
            return Err(ProtocolError::ProtocolModuleHashMismatch {
                module_id: String::from(entry.id.as_str()),
                expected: String::from(entry.sha256.as_str()),
                actual: actual_sha,
            });
        }
        validate_ast_import_edges_match_manifest(entry, source_text.as_str())?;
        Ok(source_text)
    });

    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    for (path_key, loaded) in entries.keys().zip(loaded_sources) {
        let source_text = loaded?;
        sources.insert(String::from(path_key.as_str()), source_text);
    }

    let contracts_dir = workspace_root.join("contracts");
    Ok(ProtocolModuleRegistry {
        entries,
        sources: Arc::new(sources),
        contracts_dir: contracts_dir.is_dir().then_some(contracts_dir),
    })
}

fn format_compile_failure(
    module_path: &str,
    diagnostics: &hpm_domain::DiagnosticEnvelope,
) -> ProtocolError {
    let mut error_count = 0usize;
    let mut summary = String::new();
    for diag in &diagnostics.diagnostics {
        if diag.severity == Severity::Error {
            if error_count > 0 {
                summary.push_str("; ");
            }
            let _ = write!(summary, "[{}] {}", diag.code, diag.message);
            error_count = error_count.saturating_add(1);
        }
    }
    if summary.is_empty() {
        summary.push_str("compiler returned no CompiledProgram");
    }
    ProtocolError::HclCompileFailed {
        module_path: String::from(module_path),
        error_count,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use hpm_domain::{FileId, SourceFile};
    use hpm_hcl::{CompileMode, CompiledFile, compile_any};
    use hpm_registry::ContractRegistry;

    use super::ProtocolModuleRegistry;
    use crate::error::ProtocolError;

    fn test_workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    #[test]
    fn build_compile_options_shares_virtual_modules_zero_copy_and_cows_on_custom_register() {
        let workspace_root = test_workspace_root();
        let mut reg = ProtocolModuleRegistry::load_from_workspace(&workspace_root).unwrap();

        let opts_a = reg.build_compile_options(CompileMode::Check);
        let opts_b = reg.build_compile_options(CompileMode::Plan);
        assert!(
            opts_a.modules.is_empty(),
            "build_compile_options must leave per-call modules empty"
        );
        let shared_a = opts_a
            .shared_virtual_modules
            .as_ref()
            .expect("shared_virtual_modules must be populated");
        let shared_b = opts_b
            .shared_virtual_modules
            .as_ref()
            .expect("shared_virtual_modules must be populated");
        assert!(
            Arc::ptr_eq(shared_a, shared_b),
            "repeated build_compile_options calls must share the exact same Arc"
        );
        assert_eq!(shared_a.len(), reg.len());

        // Registering a custom module CoWs cleanly without mutating previously built options.
        let custom_path = "protocols/custom_test_mod/protocol.hcl";
        let _digest = reg
            .register_custom_module(custom_path, "protocol \"custom_test_mod\" {}\n")
            .unwrap();
        let opts_c = reg.build_compile_options(CompileMode::Check);
        let shared_c = opts_c.shared_virtual_modules.as_ref().unwrap();
        assert!(
            !shared_a.contains_key(custom_path),
            "prior snapshot Arc must remain immutable"
        );
        assert!(
            shared_c.contains_key(custom_path),
            "new options must include newly registered custom module"
        );
    }

    #[test]
    fn run_scoped_ordered_preserves_exact_order_across_sizes() {
        for n in [0_usize, 1, 2, 3, 17, 64] {
            let inputs: Vec<usize> = (0..n).collect();
            let outputs =
                super::run_scoped_ordered(&inputs, |&x| x.saturating_mul(3).saturating_add(1));
            let expected: Vec<usize> = inputs
                .iter()
                .map(|&x| x.saturating_mul(3).saturating_add(1))
                .collect();
            assert_eq!(outputs, expected, "order mismatch for n={n}");
        }
    }

    #[test]
    fn parallel_load_and_verify_all_modules_are_deterministic_and_sorted() {
        let workspace_root = test_workspace_root();
        let contract_registry = ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
            .expect("load contracts");

        let reg1 = ProtocolModuleRegistry::load_from_workspace(&workspace_root).expect("load 1");
        let reg2 = ProtocolModuleRegistry::load_from_workspace(&workspace_root).expect("load 2");
        assert_eq!(reg1.entries(), reg2.entries());
        for path in reg1.entries().keys() {
            assert_eq!(reg1.module_source(path), reg2.module_source(path));
        }

        let sum1 = reg1
            .verify_all_modules(&contract_registry)
            .expect("verify 1");
        let sum2 = reg2
            .verify_all_modules(&contract_registry)
            .expect("verify 2");
        let sum3 = reg1
            .verify_all_modules(&contract_registry)
            .expect("verify 3");
        assert_eq!(
            sum1, sum2,
            "repeated parallel loads must verify identically"
        );
        assert_eq!(
            sum1, sum3,
            "repeated parallel verifies must match byte-for-byte"
        );
        assert!(
            sum1.provider_reports
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.path < b.path)),
            "provider_reports must remain in canonical lexicographical path order"
        );
    }

    #[test]
    fn load_for_strategy_source_matches_full_registry_across_all_examples() {
        let root = test_workspace_root();
        let contracts = ContractRegistry::load_from_dir(&root.join("contracts")).unwrap();
        let full = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();

        // Check representative transitive closure sizes explicitly.
        let expected_counts = [
            ("examples/06-base-weth-concrete-revm-call.hcl", 2usize),
            ("examples/01-aave-v3-lending.hcl", 4usize),
            (
                "examples/13-multichain-4chain-institutional-treasury.hcl",
                13usize,
            ),
        ];
        for (rel_path, expected_len) in expected_counts {
            let src = fs::read_to_string(root.join(rel_path)).unwrap();
            let on_demand = ProtocolModuleRegistry::load_for_strategy_source(&root, &src).unwrap();
            assert_eq!(
                on_demand.len(),
                expected_len,
                "unexpected transitive closure size for {rel_path}"
            );
            assert!(on_demand.len() < full.len());
        }

        // Verify 100% identical compilation output and diagnostics across all 14 v1 examples.
        let mut example_paths: Vec<PathBuf> = fs::read_dir(root.join("examples"))
            .unwrap()
            .filter_map(|res| res.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("hcl"))
            .collect();
        example_paths.sort();
        assert_eq!(example_paths.len(), 14);

        for path in &example_paths {
            let name = path.display().to_string();
            let src = fs::read_to_string(path).unwrap();
            let on_demand = ProtocolModuleRegistry::load_for_strategy_source(&root, &src).unwrap();
            assert!(
                on_demand.len() < full.len(),
                "{name} should load a strict subset of protocol modules"
            );

            for mode in [CompileMode::Check, CompileMode::Plan] {
                let full_out = full.compile_strategy_hcl(&name, &src, &contracts, mode);
                let partial_out = on_demand.compile_strategy_hcl(&name, &src, &contracts, mode);
                assert_eq!(
                    partial_out.diagnostics, full_out.diagnostics,
                    "diagnostics diverged for {name} in {mode:?}"
                );
                let full_prog = full_out.program.expect("full compile program");
                let partial_prog = partial_out.program.expect("on-demand compile program");
                assert_eq!(partial_prog.program_id, full_prog.program_id, "{name}");
                assert_eq!(
                    partial_prog.positions.len(),
                    full_prog.positions.len(),
                    "{name}"
                );
                assert_eq!(
                    partial_prog.protocols.len(),
                    full_prog.protocols.len(),
                    "{name}"
                );
                assert_eq!(
                    partial_prog.contracts.len(),
                    full_prog.contracts.len(),
                    "{name}"
                );
                assert_eq!(
                    partial_prog.contract_calls.len(),
                    full_prog.contract_calls.len(),
                    "{name}"
                );
                assert_eq!(
                    partial_prog.outputs.len(),
                    full_prog.outputs.len(),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn load_for_strategy_source_matches_full_registry_on_desired_v2_examples() {
        let root = test_workspace_root();
        let contracts = ContractRegistry::load_from_dir(&root.join("contracts")).unwrap();
        let full = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();

        for rel in [
            "examples/desired-state/01-weth-wrap-v2.hcl",
            "examples/desired-state/02-aave-erc4626-treasury-v2.hcl",
            "examples/desired-state/03-uniswap-v3-aave-weth-v2.hcl",
        ] {
            let src = fs::read_to_string(root.join(rel)).unwrap();
            let on_demand = ProtocolModuleRegistry::load_for_strategy_source(&root, &src).unwrap();
            assert!(
                on_demand.len() < full.len(),
                "{rel} should load a strict subset of protocol modules"
            );
            let source_file = SourceFile::new(FileId(0), rel, &src).unwrap();
            let full_any = compile_any(
                &source_file,
                Some(&contracts),
                &full.build_compile_options(CompileMode::Check),
            );
            let partial_any = compile_any(
                &source_file,
                Some(&contracts),
                &on_demand.build_compile_options(CompileMode::Check),
            );
            assert_eq!(partial_any.diagnostics, full_any.diagnostics, "{rel}");
            let full_v2 = match full_any.file {
                Some(CompiledFile::V2(v)) => {
                    Some((v.desired.resources.len(), v.desired.accounts.len()))
                }
                _ => None,
            };
            let partial_v2 = match partial_any.file {
                Some(CompiledFile::V2(v)) => {
                    Some((v.desired.resources.len(), v.desired.accounts.len()))
                }
                _ => None,
            };
            assert!(full_v2.is_some(), "expected CompiledFile::V2 for {rel}");
            assert_eq!(partial_v2, full_v2, "{rel}");
        }
    }

    #[test]
    fn load_for_strategy_source_diagnostic_parity_on_syntax_dynamic_and_unknown_modules() {
        let root = test_workspace_root();
        let contracts = ContractRegistry::load_from_dir(&root.join("contracts")).unwrap();
        let full = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
        let weth_sha = full
            .module_sha256("protocols/weth/protocol.hcl")
            .expect("weth sha256");

        // 1. Syntax error in block 1 followed by valid module block 2 -> falls back to full load.
        let syntax_err_hcl = format!(
            "strategy \"broken\" {{\n  bad_token = @@@\n}}\nmodule \"weth\" {{\n  source = \"protocols/weth/protocol.hcl\"\n  sha256 = \"sha256:{weth_sha}\"\n}}\n"
        );
        let reg_syntax =
            ProtocolModuleRegistry::load_for_strategy_source(&root, &syntax_err_hcl).unwrap();
        assert_eq!(reg_syntax.len(), full.len());
        assert_eq!(
            reg_syntax
                .compile_strategy_hcl(
                    "syntax.hcl",
                    &syntax_err_hcl,
                    &contracts,
                    CompileMode::Check
                )
                .diagnostics,
            full.compile_strategy_hcl(
                "syntax.hcl",
                &syntax_err_hcl,
                &contracts,
                CompileMode::Check
            )
            .diagnostics
        );

        // 2. Non-literal / dynamic `module.source` -> falls back to full load for exact diagnostics.
        let dynamic_src_hcl = format!(
            "locals {{\n  mod_path = \"protocols/weth/protocol.hcl\"\n}}\nmodule \"weth\" {{\n  source = local.mod_path\n  sha256 = \"sha256:{weth_sha}\"\n}}\n"
        );
        let reg_dynamic =
            ProtocolModuleRegistry::load_for_strategy_source(&root, &dynamic_src_hcl).unwrap();
        assert_eq!(reg_dynamic.len(), full.len());
        assert_eq!(
            reg_dynamic
                .compile_strategy_hcl(
                    "dynamic.hcl",
                    &dynamic_src_hcl,
                    &contracts,
                    CompileMode::Check
                )
                .diagnostics,
            full.compile_strategy_hcl(
                "dynamic.hcl",
                &dynamic_src_hcl,
                &contracts,
                CompileMode::Check
            )
            .diagnostics
        );

        // 3. Unknown protocol module -> loads 0 modules without fallback and emits identical E8001.
        let unknown_mod_hcl = "module \"ghost\" {\n  source = \"protocols/does_not_exist/protocol.hcl\"\n  sha256 = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n}\n";
        let reg_unknown =
            ProtocolModuleRegistry::load_for_strategy_source(&root, unknown_mod_hcl).unwrap();
        assert!(reg_unknown.is_empty());
        assert_eq!(
            reg_unknown
                .compile_strategy_hcl(
                    "unknown.hcl",
                    unknown_mod_hcl,
                    &contracts,
                    CompileMode::Check
                )
                .diagnostics,
            full.compile_strategy_hcl(
                "unknown.hcl",
                unknown_mod_hcl,
                &contracts,
                CompileMode::Check
            )
            .diagnostics
        );
    }

    #[test]
    fn load_for_strategy_source_rejects_cyclic_manifest_and_tampered_imported_hash() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hpm_ondemand_sec_{nonce}"));
        let proto_dir = base.join("protocols");
        fs::create_dir_all(&proto_dir).unwrap();

        // Cyclic manifest MUST fail closed even when the strategy imports nothing.
        fs::write(
            proto_dir.join("manifest.toml"),
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "archetype"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
depends_on = ["protocols/b.hcl"]
protocols = []

[[modules]]
id = "mod_b"
kind = "archetype"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
depends_on = ["protocols/a.hcl"]
protocols = []
"#,
        )
        .unwrap();
        assert!(matches!(
            ProtocolModuleRegistry::load_for_strategy_source(&base, ""),
            Err(ProtocolError::ProtocolModuleCycle { .. })
        ));

        // Tampered SHA-256 on a directly imported module MUST fail closed.
        fs::write(proto_dir.join("a.hcl"), "# tampered\n").unwrap();
        fs::write(
            proto_dir.join("manifest.toml"),
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "archetype"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
depends_on = []
protocols = []
"#,
        )
        .unwrap();
        let importing_a = "module \"a\" {\n  source = \"protocols/a.hcl\"\n  sha256 = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n}\n";
        assert!(matches!(
            ProtocolModuleRegistry::load_for_strategy_source(&base, importing_a),
            Err(ProtocolError::ProtocolModuleHashMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn load_for_strategy_source_rejects_tampered_transitive_dep_and_undeclared_import_edge() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hpm_ondemand_trans_{nonce}"));
        let proto_dir = base.join("protocols");
        fs::create_dir_all(&proto_dir).unwrap();

        // Tampered SHA-256 on a TRANSITIVELY imported module (`a.hcl -> b.hcl`) MUST fail closed.
        let b_src_good = "# clean b\n";
        let b_sha_expected = super::sha256_hex(b_src_good.as_bytes());
        let a_src = format!(
            "module \"b\" {{\n  source = \"protocols/b.hcl\"\n  sha256 = \"sha256:{b_sha_expected}\"\n}}\n"
        );
        let a_sha_good = super::sha256_hex(a_src.as_bytes());
        fs::write(proto_dir.join("a.hcl"), &a_src).unwrap();
        fs::write(proto_dir.join("b.hcl"), "# tampered transitive b\n").unwrap();
        fs::write(
            proto_dir.join("manifest.toml"),
            format!(
                r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "protocol"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "{a_sha_good}"
depends_on = ["protocols/b.hcl"]
protocols = []

[[modules]]
id = "mod_b"
kind = "archetype"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "{b_sha_expected}"
depends_on = []
protocols = []
"#
            ),
        )
        .unwrap();
        let importing_valid_a = format!(
            "module \"a\" {{\n  source = \"protocols/a.hcl\"\n  sha256 = \"sha256:{a_sha_good}\"\n}}\n"
        );
        assert!(matches!(
            ProtocolModuleRegistry::load_for_strategy_source(&base, &importing_valid_a),
            Err(ProtocolError::ProtocolModuleHashMismatch { ref module_id, .. }) if module_id == "mod_b"
        ));

        // Undeclared AST import edge on a loaded module MUST fail closed even when SHA-256 matches.
        fs::write(proto_dir.join("b.hcl"), b_src_good).unwrap();
        fs::write(
            proto_dir.join("manifest.toml"),
            format!(
                r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "protocol"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "{a_sha_good}"
depends_on = []
protocols = []

[[modules]]
id = "mod_b"
kind = "archetype"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "{b_sha_expected}"
depends_on = []
protocols = []
"#
            ),
        )
        .unwrap();
        assert!(matches!(
            ProtocolModuleRegistry::load_for_strategy_source(&base, &importing_valid_a),
            Err(ProtocolError::ProtocolManifestParse { .. })
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end 3-hop transitive tamper, O_NOFOLLOW symlink, and eager full-load contrast test"
    )]
    fn load_for_strategy_source_fails_closed_on_deep_transitive_tamper_symlink_and_eager_verify() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hpm_ondemand_deep_sec_{nonce}"));
        let proto_dir = base.join("protocols");
        let sub_dir = proto_dir.join("sub");
        let external_dir = base.join("external_escape");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&external_dir).unwrap();

        let c_good = "# clean leaf c\n";
        let c_sha = super::sha256_hex(c_good.as_bytes());
        let b_good = format!(
            "module \"c\" {{\n  source = \"protocols/sub/c.hcl\"\n  sha256 = \"sha256:{c_sha}\"\n}}\n"
        );
        let b_sha = super::sha256_hex(b_good.as_bytes());
        let a_good = format!(
            "module \"b\" {{\n  source = \"protocols/b.hcl\"\n  sha256 = \"sha256:{b_sha}\"\n}}\n"
        );
        let a_sha = super::sha256_hex(a_good.as_bytes());
        let unimported_good = "# unimported module\n";
        let unimported_sha = super::sha256_hex(unimported_good.as_bytes());

        fs::write(proto_dir.join("a.hcl"), &a_good).unwrap();
        fs::write(proto_dir.join("b.hcl"), &b_good).unwrap();
        fs::write(sub_dir.join("c.hcl"), c_good).unwrap();
        fs::write(proto_dir.join("unimported.hcl"), unimported_good).unwrap();
        fs::write(
            proto_dir.join("manifest.toml"),
            format!(
                r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "protocol"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "{a_sha}"
depends_on = ["protocols/b.hcl"]
protocols = []

[[modules]]
id = "mod_b"
kind = "protocol"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "{b_sha}"
depends_on = ["protocols/sub/c.hcl"]
protocols = []

[[modules]]
id = "mod_c"
kind = "archetype"
path = "protocols/sub/c.hcl"
version = "1.0.0"
sha256 = "{c_sha}"
depends_on = []
protocols = []

[[modules]]
id = "mod_unimported"
kind = "archetype"
path = "protocols/unimported.hcl"
version = "1.0.0"
sha256 = "{unimported_sha}"
depends_on = []
protocols = []
"#
            ),
        )
        .unwrap();

        let strategy_importing_a = format!(
            "module \"a\" {{\n  source = \"protocols/a.hcl\"\n  sha256 = \"sha256:{a_sha}\"\n}}\n"
        );

        // 1. Clean 3-hop transitive closure loads {a, b, sub/c} (3 modules, excluding unimported).
        let loaded =
            ProtocolModuleRegistry::load_for_strategy_source(&base, &strategy_importing_a).unwrap();
        assert_eq!(loaded.len(), 3);
        assert!(loaded.module_source("protocols/sub/c.hcl").is_some());
        assert!(loaded.module_source("protocols/unimported.hcl").is_none());

        // 2. Tampering the 2-hop transitive leaf `sub/c.hcl` MUST fail closed.
        fs::write(sub_dir.join("c.hcl"), "# tampered leaf c\n").unwrap();
        assert!(matches!(
            ProtocolModuleRegistry::load_for_strategy_source(&base, &strategy_importing_a),
            Err(ProtocolError::ProtocolModuleHashMismatch { ref module_id, .. }) if module_id == "mod_c"
        ));

        // 3. Replacing either the transitive leaf file OR its parent directory with a Unix symlink
        //    pointing to identical valid SHA-256 bytes MUST fail closed via O_NOFOLLOW.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let escaped_c = external_dir.join("c.hcl");
            fs::write(&escaped_c, c_good).unwrap();
            fs::remove_file(sub_dir.join("c.hcl")).unwrap();
            symlink(&escaped_c, sub_dir.join("c.hcl")).unwrap();
            assert!(matches!(
                ProtocolModuleRegistry::load_for_strategy_source(&base, &strategy_importing_a),
                Err(ProtocolError::ProtocolModuleIo { .. })
            ));

            fs::remove_dir_all(&sub_dir).unwrap();
            symlink(&external_dir, &sub_dir).unwrap();
            assert!(matches!(
                ProtocolModuleRegistry::load_for_strategy_source(&base, &strategy_importing_a),
                Err(ProtocolError::ProtocolModuleIo { .. })
            ));

            fs::remove_file(&sub_dir).unwrap();
            fs::create_dir_all(&sub_dir).unwrap();
        }
        fs::write(sub_dir.join("c.hcl"), c_good).unwrap();

        // 4. Tampering ONLY an unimported module allows on-demand loading of clean closure,
        //    while eager `load_from_workspace` (backing `hpm protocols --verify` and
        //    `xtask verify-protocols`) MUST still fail closed on the unimported module.
        fs::write(proto_dir.join("unimported.hcl"), "# tampered unimported\n").unwrap();
        let on_demand_ok =
            ProtocolModuleRegistry::load_for_strategy_source(&base, &strategy_importing_a).unwrap();
        assert_eq!(on_demand_ok.len(), 3);
        assert!(matches!(
            ProtocolModuleRegistry::load_from_workspace(&base),
            Err(ProtocolError::ProtocolModuleHashMismatch { ref module_id, .. }) if module_id == "mod_unimported"
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
