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
#[derive(Debug, PartialEq, Eq, Deserialize)]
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

/// Cached, clone-free representation of a [`ProtocolError`] produced during lazy module
/// verification.
#[derive(Debug)]
enum CachedProtocolError {
    ModuleIo(Box<str>),
    ManifestParse(Box<str>),
    HashMismatch {
        module_id: Box<str>,
        expected: Box<str>,
        actual: Box<str>,
    },
}

impl CachedProtocolError {
    fn from_protocol_error(err: ProtocolError) -> Self {
        match err {
            ProtocolError::ProtocolModuleIo { detail } => Self::ModuleIo(detail.into_boxed_str()),
            ProtocolError::ProtocolManifestParse { detail } => {
                Self::ManifestParse(detail.into_boxed_str())
            }
            ProtocolError::ProtocolModuleHashMismatch {
                module_id,
                expected,
                actual,
            } => Self::HashMismatch {
                module_id: module_id.into_boxed_str(),
                expected: expected.into_boxed_str(),
                actual: actual.into_boxed_str(),
            },
            other => Self::ManifestParse(format!("{other}").into_boxed_str()),
        }
    }

    fn to_protocol_error(&self) -> ProtocolError {
        match self {
            Self::ModuleIo(detail) => ProtocolError::ProtocolModuleIo {
                detail: String::from(detail.as_ref()),
            },
            Self::ManifestParse(detail) => ProtocolError::ProtocolManifestParse {
                detail: String::from(detail.as_ref()),
            },
            Self::HashMismatch {
                module_id,
                expected,
                actual,
            } => ProtocolError::ProtocolModuleHashMismatch {
                module_id: String::from(module_id.as_ref()),
                expected: String::from(expected.as_ref()),
                actual: String::from(actual.as_ref()),
            },
        }
    }
}

/// Per-module lazy verification cell deferring `O_NOFOLLOW` disk I/O, SHA-256 hashing, and AST
/// import-edge validation until first access.
#[derive(Debug)]
struct LazyProtocolModule {
    /// Verified UTF-8 source (`O_NOFOLLOW` read + SHA-256 + sound import-edge validation).
    verified_source: OnceLock<Result<Arc<str>, CachedProtocolError>>,
    /// Strict canonical `extract_module_import_sources` (`hpm-hcl` full parser) validation state.
    strict_ast_checked: OnceLock<Result<(), CachedProtocolError>>,
}

impl LazyProtocolModule {
    const fn new_lazy() -> Self {
        Self {
            verified_source: OnceLock::new(),
            strict_ast_checked: OnceLock::new(),
        }
    }

    fn new_preloaded(source: &str) -> Self {
        let verified_source = OnceLock::new();
        let _ = verified_source.set(Ok(Arc::from(source)));
        let strict_ast_checked = OnceLock::new();
        let _ = strict_ast_checked.set(Ok(()));
        Self {
            verified_source,
            strict_ast_checked,
        }
    }

    fn get_or_verify_fast(
        &self,
        workspace_root: Option<&Path>,
        entry: &ProtocolModuleEntry,
    ) -> Result<&str, ProtocolError> {
        let res = self.verified_source.get_or_init(|| {
            let Some(root) = workspace_root else {
                return Err(CachedProtocolError::ModuleIo(
                    format!("missing workspace root for module '{}'", entry.path).into_boxed_str(),
                ));
            };
            let source_text = match read_confined_regular_file_utf8(root, entry.path.as_str()) {
                Ok(text) => text,
                Err(err) => return Err(CachedProtocolError::from_protocol_error(err)),
            };
            if let Err(err) = verify_sha256_hex(
                source_text.as_bytes(),
                entry.sha256.as_str(),
                entry.id.as_str(),
            ) {
                return Err(CachedProtocolError::from_protocol_error(err));
            }
            if let Err(err) = validate_import_edges_fast_or_ast(
                entry,
                source_text.as_str(),
                &self.strict_ast_checked,
            ) {
                return Err(CachedProtocolError::from_protocol_error(err));
            }
            Ok(Arc::from(source_text.as_str()))
        });
        match res {
            Ok(src) => Ok(src.as_ref()),
            Err(err) => Err(err.to_protocol_error()),
        }
    }

    fn get_or_verify_strict(
        &self,
        workspace_root: Option<&Path>,
        entry: &ProtocolModuleEntry,
    ) -> Result<&str, ProtocolError> {
        let src = self.get_or_verify_fast(workspace_root, entry)?;
        let ast_res = self.strict_ast_checked.get_or_init(|| {
            validate_ast_import_edges_match_manifest(entry, src)
                .map_err(CachedProtocolError::from_protocol_error)
        });
        match ast_res {
            Ok(()) => Ok(src),
            Err(err) => Err(err.to_protocol_error()),
        }
    }
}

/// In-memory registry of verified, content-addressed Terraform-style `.hcl` protocol modules.
#[derive(Debug)]
pub struct ProtocolModuleRegistry {
    workspace_root: Option<PathBuf>,
    entries: BTreeMap<String, ProtocolModuleEntry>,
    module_cells: OnceLock<BTreeMap<String, LazyProtocolModule>>,
    shared_sources_cache: OnceLock<Arc<BTreeMap<String, String>>>,
    contracts_dir: Option<PathBuf>,
}

impl ProtocolModuleRegistry {
    fn get_or_init_module_cells(&self) -> &BTreeMap<String, LazyProtocolModule> {
        self.module_cells.get_or_init(|| {
            let mut cells = BTreeMap::new();
            for path_key in self.entries.keys() {
                cells.insert(
                    String::from(path_key.as_str()),
                    LazyProtocolModule::new_lazy(),
                );
            }
            cells
        })
    }
    /// Loads `<workspace_root>/protocols/manifest.toml`, eagerly validates its confinement,
    /// schema, canonical paths, uniqueness, and strictly acyclic `depends_on` DAG, and defers
    /// per-module `O_NOFOLLOW` file reads, SHA-256 verification, and AST import-edge validation
    /// to first access (or eager [`Self::verify_all_modules`] /
    /// [`Self::load_from_workspace_verified`]).
    ///
    /// Enforces:
    /// - Rejects symlinks on `workspace_root`, `protocols/`, `protocols/manifest.toml`, and every
    ///   accessed module file (`O_NOFOLLOW` + `fstat` regular file).
    /// - Rejects path traversal (`..`, absolute paths, backslashes).
    /// - Validates that `depends_on` references exist and form a strictly acyclic DAG.
    /// - Verifies exact SHA-256 parity and AST `module` import-edge parity fail-closed on first
    ///   access to any module.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleIo`], [`ProtocolError::ProtocolManifestParse`],
    /// [`ProtocolError::ProtocolModuleNotFound`], or [`ProtocolError::ProtocolModuleCycle`].
    pub fn load_from_workspace(workspace_root: &Path) -> Result<Self, ProtocolError> {
        let entries = parse_manifest_entries(workspace_root)?;
        validate_dependency_dag(&entries)?;

        let contracts_dir = workspace_root.join("contracts");
        Ok(Self {
            workspace_root: Some(PathBuf::from(workspace_root)),
            entries,
            module_cells: OnceLock::new(),
            shared_sources_cache: OnceLock::new(),
            contracts_dir: contracts_dir.is_dir().then_some(contracts_dir),
        })
    }

    /// Loads and cryptographically verifies only the transitive closure of `.hcl` modules in
    /// `<workspace_root>/protocols/manifest.toml` referenced by `strategy_source`.
    ///
    /// Enforces the same security invariants as [`Self::load_from_workspace_verified`]:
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

    /// Loads `<workspace_root>/protocols/manifest.toml` and eagerly verifies EVERY module's
    /// `O_NOFOLLOW` disk confinement, SHA-256 digest, and canonical AST `module` import edges
    /// fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleIo`], [`ProtocolError::ProtocolManifestParse`],
    /// [`ProtocolError::ProtocolModuleHashMismatch`], [`ProtocolError::ProtocolModuleNotFound`],
    /// or [`ProtocolError::ProtocolModuleCycle`].
    pub fn load_from_workspace_verified(workspace_root: &Path) -> Result<Self, ProtocolError> {
        let registry = Self::load_from_workspace(workspace_root)?;
        registry.verify_all_module_sources()?;
        Ok(registry)
    }

    /// Eagerly verifies EVERY registered module's `O_NOFOLLOW` disk confinement, SHA-256 digest,
    /// and canonical AST `module` import edges without running full `hpm-hcl` compilation.
    ///
    /// # Errors
    ///
    /// Returns the first [`ProtocolError`] encountered across all registered modules.
    pub fn verify_all_module_sources(&self) -> Result<(), ProtocolError> {
        validate_dependency_dag(&self.entries)?;
        let paths: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        let results = run_scoped_ordered(&paths, |&path| self.try_module_source(path).map(|_| ()));
        for res in results {
            res?;
        }
        Ok(())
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
        if let Some(cells) = self.module_cells.get_mut() {
            cells.insert(
                String::from(path),
                LazyProtocolModule::new_preloaded(source),
            );
        } else {
            let mut cells = BTreeMap::new();
            for path_key in self.entries.keys() {
                cells.insert(
                    String::from(path_key.as_str()),
                    LazyProtocolModule::new_lazy(),
                );
            }
            cells.insert(
                String::from(path),
                LazyProtocolModule::new_preloaded(source),
            );
            let _ = self.module_cells.set(cells);
        }
        self.entries.insert(String::from(path), entry);
        // Reset cached shared map so prior `Arc` snapshots remain immutable and the next
        // `build_compile_options` call reflects the newly registered module.
        self.shared_sources_cache = OnceLock::new();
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

    /// Verifies (on first access) a single registered module's `O_NOFOLLOW` confinement, SHA-256
    /// digest, and canonical AST `module` import edges, returning its UTF-8 source text.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleNotFound`] if `path` is not registered, or
    /// [`ProtocolError::ProtocolModuleIo`], [`ProtocolError::ProtocolModuleHashMismatch`], or
    /// [`ProtocolError::ProtocolManifestParse`] if verification fails.
    pub fn try_module_source(&self, path: &str) -> Result<&str, ProtocolError> {
        let entry =
            self.entries
                .get(path)
                .ok_or_else(|| ProtocolError::ProtocolModuleNotFound {
                    path: String::from(path),
                })?;
        let cell = self.get_or_init_module_cells().get(path).ok_or_else(|| {
            ProtocolError::ProtocolModuleNotFound {
                path: String::from(path),
            }
        })?;
        cell.get_or_verify_strict(self.workspace_root.as_deref(), entry)
    }

    /// Returns the verified UTF-8 `.hcl` source of a registered module.
    ///
    /// Returns `None` if `path` is not registered OR if lazy verification fails (fail-closed).
    #[must_use]
    pub fn module_source(&self, path: &str) -> Option<&str> {
        self.try_module_source(path).ok()
    }

    /// Returns the lowercase hex SHA-256 digest of a registered module.
    #[must_use]
    pub fn module_sha256(&self, path: &str) -> Option<&str> {
        self.entries.get(path).map(|e| e.sha256.as_str())
    }

    fn get_or_build_shared_sources(&self) -> &Arc<BTreeMap<String, String>> {
        self.shared_sources_cache.get_or_init(|| {
            let cells = self.get_or_init_module_cells();
            let mut map: BTreeMap<String, String> = BTreeMap::new();
            for (path, entry) in &self.entries {
                if let Some(cell) = cells.get(path.as_str())
                    && let Ok(src) = cell.get_or_verify_fast(self.workspace_root.as_deref(), entry)
                {
                    map.insert(String::from(path.as_str()), String::from(src));
                }
            }
            Arc::new(map)
        })
    }

    /// Builds [`CompileOptions`] with every verified `.hcl` protocol & archetype module mounted
    /// via zero-copy `Arc`-shared `shared_virtual_modules` plus `contracts_dir` wired for Mode-A
    /// ABI file verification.
    ///
    /// Any module failing `O_NOFOLLOW`, SHA-256, or import-edge verification is omitted fail-closed
    /// so `ModuleResolutionPolicy::RegistryOnly` refuses compilation with `E8001`.
    #[must_use]
    pub fn build_compile_options(&self, mode: CompileMode) -> CompileOptions {
        CompileOptions {
            mode,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            contracts_dir: self.contracts_dir.as_deref().map(PathBuf::from),
            shared_virtual_modules: Some(Arc::clone(self.get_or_build_shared_sources())),
            ..CompileOptions::default()
        }
    }

    /// Builds registry-only options for compiling `source` once. A fresh registry mounts only
    /// the strategy's transitive imports when they can be determined cheaply. Otherwise this
    /// uses the full registry, preserving existing snapshots and custom modules.
    ///
    /// As in [`Self::build_compile_options`], failed verification leaves a module unmounted so
    /// the compiler reports the error at the import site.
    #[must_use]
    pub fn into_compile_options_for_strategy(
        mut self,
        mode: CompileMode,
        source: &str,
    ) -> CompileOptions {
        if self.module_cells.get().is_none() {
            // A declaration always contains the literal keyword. Bound the extra parse for
            // generated files. Syntax errors and non-literal imports keep the full registry.
            if !source.contains("module") {
                self.entries.clear();
            } else if source.len() <= 16 * 1024
                && let Ok(imports) = extract_module_import_sources("<strategy>", source)
            {
                let needed = collect_transitive_manifest_closure(&self.entries, &imports);
                self.entries.retain(|path, _| needed.contains(path));
            }
        }
        self.build_compile_options(mode)
    }

    /// Compiles a single registered `.hcl` protocol or archetype module through `hpm-hcl`
    /// against `registry`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ProtocolModuleNotFound`] if `module_path` is not registered,
    /// verification errors on tampering, or [`ProtocolError::HclCompileFailed`] if compilation
    /// produces error diagnostics.
    pub fn compile_module(
        &self,
        module_path: &str,
        registry: &ContractRegistry,
    ) -> Result<CompiledProgram, ProtocolError> {
        let src = self.try_module_source(module_path)?;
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
    /// Returns [`ProtocolError::ProtocolModuleNotFound`] if `module_path` is not registered,
    /// verification errors on tampering, or [`ProtocolError::HclCompileFailed`] if provider
    /// compilation emits any error diagnostic.
    pub fn compile_provider_module(
        &self,
        module_path: &str,
        registry: &ContractRegistry,
    ) -> Result<CompiledProvider, ProtocolError> {
        let src = self.try_module_source(module_path)?;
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

    /// Eagerly verifies EVERY contract ABI in `registry` AND compiles/verifies EVERY `.hcl`
    /// module in this registry:
    /// - Eagerly verifies every ABI SHA-256, `JsonAbi` parse, and entry count in `registry`
    /// - Re-validates the acyclic dependency DAG
    /// - Verifies `O_NOFOLLOW` confinement, exact SHA-256 digests, and canonical AST import edges
    ///   for every module
    /// - Compiles every module cleanly through `hpm-hcl` with zero errors
    /// - Verifies every slug declared in `entry.protocols` appears in `compiled.protocols`.
    ///
    /// # Errors
    ///
    /// Returns the first ABI verification error, hash mismatch, cycle error, AST import edge
    /// mismatch, missing protocol declaration, or `hpm-hcl` compilation failure encountered.
    pub fn verify_all_modules(
        &self,
        registry: &ContractRegistry,
    ) -> Result<ProtocolModuleVerificationSummary, ProtocolError> {
        registry
            .verify_all()
            .map_err(|err| ProtocolError::ProtocolManifestParse {
                detail: format!("ContractRegistry ABI verification failed: {err}"),
            })?;
        self.verify_all_module_sources()?;
        let _ = self.get_or_build_shared_sources();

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
        let src = self.try_module_source(path)?;
        verify_sha256_hex(src.as_bytes(), entry.sha256.as_str(), entry.id.as_str())?;
        validate_ast_import_edges_match_manifest(entry, src)?;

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

/// Verifies `sha256(bytes)` against `expected_hex` (case-insensitive) without heap-allocating a
/// hex `String` on the matching path.
fn verify_sha256_hex(
    bytes: &[u8],
    expected_hex: &str,
    module_id: &str,
) -> Result<(), ProtocolError> {
    let digest = Sha256::digest(bytes);
    let mut expected_bytes = [0u8; 32];
    if hex::decode_to_slice(expected_hex, &mut expected_bytes).is_ok()
        && digest.as_slice() == expected_bytes.as_slice()
    {
        return Ok(());
    }
    Err(ProtocolError::ProtocolModuleHashMismatch {
        module_id: String::from(module_id),
        expected: String::from(expected_hex),
        actual: hex::encode(digest),
    })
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
    validate_rel_module_path(rel)?;
    read_confined_rel_utf8(workspace_root, rel)
}

#[cfg(unix)]
fn read_confined_rel_utf8(workspace_root: &Path, rel: &str) -> Result<String, ProtocolError> {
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

    let mut parts = rel.split('/').peekable();
    let mut leaf: Option<&str> = None;
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            leaf = Some(seg);
            break;
        }
        dir_fd = openat(&dir_fd, seg, dir_flags, Mode::empty()).map_err(|err| {
            ProtocolError::ProtocolModuleIo {
                detail: format!(
                    "confined directory open rejected component '{seg}' while resolving '{rel}': {err}"
                ),
            }
        })?;
    }
    let Some(leaf) = leaf else {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("empty relative module path '{rel}'"),
        });
    };

    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file_fd = openat(&dir_fd, leaf, leaf_flags, Mode::empty()).map_err(|err| {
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
    // Reserve `+ 1` so `read_to_string`'s trailing EOF probe avoids a second realloc.
    let initial_cap = usize::try_from(stat.st_size).unwrap_or(0).saturating_add(1);
    let mut text = String::with_capacity(initial_cap);
    file.read_to_string(&mut text)
        .map_err(|err| ProtocolError::ProtocolModuleIo {
            detail: format!("failed to read '{rel}': {err}"),
        })?;
    Ok(text)
}

#[cfg(not(unix))]
fn read_confined_rel_utf8(_workspace_root: &Path, rel: &str) -> Result<String, ProtocolError> {
    Err(ProtocolError::ProtocolModuleIo {
        detail: format!(
            "cannot read '{rel}': TOCTOU-free O_NOFOLLOW directory-relative open requires Unix; use in-memory RegistryOnly modules on non-Unix targets"
        ),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum FastModuleScan<'a> {
    Imports(Vec<&'a str>),
    Fallback,
}

const fn is_hcl_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_hcl_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn skip_ws_and_comments(bytes: &[u8], mut idx: usize) -> Option<usize> {
    while let Some(&b) = bytes.get(idx) {
        if b.is_ascii_whitespace() {
            idx = idx.saturating_add(1);
            continue;
        }
        if b == b'#' {
            idx = idx.saturating_add(1);
            while let Some(&c) = bytes.get(idx) {
                idx = idx.saturating_add(1);
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }
        if b == b'/' {
            match bytes.get(idx.saturating_add(1)).copied() {
                Some(b'/') => {
                    idx = idx.saturating_add(2);
                    while let Some(&c) = bytes.get(idx) {
                        idx = idx.saturating_add(1);
                        if c == b'\n' {
                            break;
                        }
                    }
                    continue;
                }
                Some(b'*') => {
                    idx = idx.saturating_add(2);
                    let mut closed = false;
                    while let Some(&c) = bytes.get(idx) {
                        if c == b'*' && bytes.get(idx.saturating_add(1)).copied() == Some(b'/') {
                            idx = idx.saturating_add(2);
                            closed = true;
                            break;
                        }
                        idx = idx.saturating_add(1);
                    }
                    if !closed {
                        return None;
                    }
                    continue;
                }
                _ => {}
            }
        }
        break;
    }
    Some(idx)
}

fn scan_plain_hcl_string(text: &str, idx: usize) -> Option<(&str, usize, bool)> {
    let bytes = text.as_bytes();
    if bytes.get(idx).copied() != Some(b'"') {
        return None;
    }
    let start = idx.saturating_add(1);
    let mut i = start;
    let mut has_escape = false;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\\' => {
                has_escape = true;
                i = i.saturating_add(2);
                if i > bytes.len() {
                    return None;
                }
            }
            b'"' => {
                let inner = text.get(start..i)?;
                return Some((inner, i.saturating_add(1), has_escape));
            }
            b'$' | b'%' if bytes.get(i.saturating_add(1)).copied() == Some(b'{') => {
                return None;
            }
            b'\n' | b'\r' => {
                return None;
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }
    None
}

fn scan_hcl_ident(text: &str, idx: usize) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    let first = *bytes.get(idx)?;
    if !is_hcl_ident_start(first) {
        return None;
    }
    let mut end = idx.saturating_add(1);
    while let Some(&b) = bytes.get(end) {
        if is_hcl_ident_continue(b) {
            end = end.saturating_add(1);
        } else {
            break;
        }
    }
    let ident = text.get(idx..end)?;
    Some((ident, end))
}

fn scan_module_block_source(text: &str, after_keyword: usize) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    let mut idx = skip_ws_and_comments(bytes, after_keyword)?;
    // Expect single label: quoted string or bare identifier.
    if bytes.get(idx).copied() == Some(b'"') {
        let (_, next, _) = scan_plain_hcl_string(text, idx)?;
        idx = next;
    } else {
        let (_, next) = scan_hcl_ident(text, idx)?;
        idx = next;
    }
    idx = skip_ws_and_comments(bytes, idx)?;
    if bytes.get(idx).copied() != Some(b'{') {
        return None;
    }
    idx = idx.saturating_add(1);

    let mut found_source: Option<&str> = None;
    loop {
        idx = skip_ws_and_comments(bytes, idx)?;
        match bytes.get(idx).copied()? {
            b'}' => {
                let src = found_source?;
                return Some((src, idx.saturating_add(1)));
            }
            b if is_hcl_ident_start(b) => {
                let (attr_name, next) = scan_hcl_ident(text, idx)?;
                idx = skip_ws_and_comments(bytes, next)?;
                if bytes.get(idx).copied() != Some(b'=') {
                    return None;
                }
                idx = skip_ws_and_comments(bytes, idx.saturating_add(1))?;
                if attr_name == "source" {
                    if found_source.is_some() {
                        return None;
                    }
                    let (src_val, after_str, has_escape) = scan_plain_hcl_string(text, idx)?;
                    if has_escape {
                        return None;
                    }
                    found_source = Some(src_val);
                    idx = after_str;
                } else {
                    idx = skip_simple_module_attr_value(text, idx)?;
                }
            }
            _ => return None,
        }
    }
}

fn skip_simple_module_attr_value(text: &str, idx: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    match bytes.get(idx).copied()? {
        b'"' => {
            let (_, next, _) = scan_plain_hcl_string(text, idx)?;
            Some(next)
        }
        b'{' | b'[' | b'(' | b'\'' => None,
        b'<' if bytes.get(idx.saturating_add(1)).copied() == Some(b'<') => None,
        _ => {
            let mut i = idx;
            while let Some(&b) = bytes.get(i) {
                if b == b'\n' || b == b'\r' || b == b'}' || b == b'#' {
                    break;
                }
                if b == b'/' && matches!(bytes.get(i.saturating_add(1)).copied(), Some(b'/' | b'*'))
                {
                    break;
                }
                if matches!(b, b'"' | b'{' | b'[' | b'(' | b'\'') {
                    return None;
                }
                i = i.saturating_add(1);
            }
            (i > idx).then_some(i)
        }
    }
}

/// Sound single-pass scanner extracting top-level `module "<label>" { source = "..." }` imports.
///
/// Conservatively returns [`FastModuleScan::Fallback`] on any heredoc, template interpolation,
/// escape sequence in `source`, non-literal `source`, nested block inside `module`, or syntax
/// ambiguity so the canonical `hpm-hcl` CST parser runs instead.
fn fast_scan_top_level_module_sources(text: &str) -> FastModuleScan<'_> {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut brace_depth = 0usize;
    let mut imports: Vec<&str> = Vec::new();

    while idx < bytes.len() {
        let Some(next_idx) = skip_ws_and_comments(bytes, idx) else {
            return FastModuleScan::Fallback;
        };
        idx = next_idx;
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        match b {
            b'"' => {
                let Some((_, after_str, _)) = scan_plain_hcl_string(text, idx) else {
                    return FastModuleScan::Fallback;
                };
                idx = after_str;
            }
            b'<' if bytes.get(idx.saturating_add(1)).copied() == Some(b'<') => {
                return FastModuleScan::Fallback;
            }
            b'\'' => return FastModuleScan::Fallback,
            b'{' => {
                brace_depth = brace_depth.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            b'}' => {
                let Some(next_depth) = brace_depth.checked_sub(1) else {
                    return FastModuleScan::Fallback;
                };
                brace_depth = next_depth;
                idx = idx.saturating_add(1);
            }
            _ if brace_depth == 0 && is_hcl_ident_start(b) => {
                let Some((ident, after_ident)) = scan_hcl_ident(text, idx) else {
                    return FastModuleScan::Fallback;
                };
                if ident == "module" {
                    let Some((src_val, after_block)) = scan_module_block_source(text, after_ident)
                    else {
                        return FastModuleScan::Fallback;
                    };
                    imports.push(src_val);
                    idx = after_block;
                } else {
                    idx = after_ident;
                }
            }
            _ => {
                idx = idx.saturating_add(1);
            }
        }
    }

    if brace_depth != 0 {
        return FastModuleScan::Fallback;
    }
    FastModuleScan::Imports(imports)
}

fn validate_import_edges_fast_or_ast(
    entry: &ProtocolModuleEntry,
    source_text: &str,
    strict_ast_checked: &OnceLock<Result<(), CachedProtocolError>>,
) -> Result<(), ProtocolError> {
    if let FastModuleScan::Imports(actual_vec) = fast_scan_top_level_module_sources(source_text) {
        let mut actual_set: BTreeSet<&str> = BTreeSet::new();
        for imp in actual_vec {
            actual_set.insert(imp);
        }
        let mut declared_set: BTreeSet<&str> = BTreeSet::new();
        for dep in &entry.depends_on {
            declared_set.insert(dep.as_str());
        }
        if actual_set == declared_set {
            return Ok(());
        }
    }
    let res = validate_ast_import_edges_match_manifest(entry, source_text);
    let _ = strict_ast_checked.set(match &res {
        Ok(()) => Ok(()),
        Err(err) => Err(CachedProtocolError::ManifestParse(
            format!("{err}").into_boxed_str(),
        )),
    });
    res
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

/// Validates that `rel` is a canonical forward-slash workspace-relative path without traversal
/// segments, backslashes, or null bytes (single-pass, zero heap allocations).
///
/// # Errors
///
/// Returns [`ProtocolError::ProtocolModuleIo`] if `rel` is malformed.
pub fn validate_rel_module_path(rel: &str) -> Result<(), ProtocolError> {
    let bytes = rel.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("non-canonical relative module path '{rel}'"),
        });
    };
    if first == b'/' || last == b'/' {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("non-canonical relative module path '{rel}'"),
        });
    }
    let mut seg_start = 0usize;
    let mut has_colon = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\\' || b == b'\0' {
            return Err(ProtocolError::ProtocolModuleIo {
                detail: format!("non-canonical relative module path '{rel}'"),
            });
        }
        if b == b':' {
            has_colon = true;
        }
        if b == b'/' {
            let seg = rel.get(seg_start..idx).unwrap_or("");
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(ProtocolError::ProtocolModuleIo {
                    detail: format!(
                        "non-canonical segment '{seg}' rejected in module path '{rel}'"
                    ),
                });
            }
            seg_start = idx.saturating_add(1);
        }
    }
    let last_seg = rel.get(seg_start..).unwrap_or("");
    if last_seg.is_empty() || last_seg == "." || last_seg == ".." {
        return Err(ProtocolError::ProtocolModuleIo {
            detail: format!("non-canonical segment '{last_seg}' rejected in module path '{rel}'"),
        });
    }
    // On non-Unix targets (or if a Windows drive prefix `:` appeared), double-check `Path::components`.
    if has_colon || !cfg!(unix) {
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
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitMark {
    Unvisited,
    InProgress,
    Done,
}

fn validate_dependency_dag(
    entries: &BTreeMap<String, ProtocolModuleEntry>,
) -> Result<(), ProtocolError> {
    let nodes: Vec<(&str, &ProtocolModuleEntry)> = entries
        .iter()
        .map(|(path, entry)| (path.as_str(), entry))
        .collect();
    let mut marks: Vec<VisitMark> = vec![VisitMark::Unvisited; nodes.len()];
    for idx in 0..nodes.len() {
        if marks.get(idx).copied() == Some(VisitMark::Unvisited) {
            dfs_dag_indexed(idx, &nodes, &mut marks)?;
        }
    }
    Ok(())
}

fn dfs_dag_indexed(
    idx: usize,
    nodes: &[(&str, &ProtocolModuleEntry)],
    marks: &mut [VisitMark],
) -> Result<(), ProtocolError> {
    if let Some(slot) = marks.get_mut(idx) {
        *slot = VisitMark::InProgress;
    }
    let Some(&(_, entry)) = nodes.get(idx) else {
        return Ok(());
    };
    for dep in &entry.depends_on {
        let Ok(dep_idx) = nodes.binary_search_by_key(&dep.as_str(), |&(k, _)| k) else {
            return Err(ProtocolError::ProtocolModuleNotFound {
                path: String::from(dep.as_str()),
            });
        };
        match marks.get(dep_idx).copied() {
            Some(VisitMark::InProgress) => {
                return Err(ProtocolError::ProtocolModuleCycle {
                    module_path: String::from(dep.as_str()),
                });
            }
            Some(VisitMark::Done) => {}
            Some(VisitMark::Unvisited) | None => dfs_dag_indexed(dep_idx, nodes, marks)?,
        }
    }
    if let Some(slot) = marks.get_mut(idx) {
        *slot = VisitMark::Done;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum FastManifestSection {
    Root,
    Module,
}

#[derive(Default)]
struct FastModuleBuilder {
    id: Option<String>,
    kind: Option<ProtocolModuleKind>,
    path: Option<String>,
    version: Option<String>,
    sha256: Option<String>,
    depends_on: Option<Vec<String>>,
    protocols: Option<Vec<String>>,
}

impl FastModuleBuilder {
    fn build(self) -> Option<ProtocolModuleEntry> {
        Some(ProtocolModuleEntry {
            id: self.id?,
            kind: self.kind?,
            path: self.path?,
            version: self.version?,
            sha256: self.sha256?,
            depends_on: self.depends_on.unwrap_or_default(),
            protocols: self.protocols.unwrap_or_default(),
        })
    }
}

#[inline]
fn trim_toml_ws(s: &str) -> &str {
    let bytes = s.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return "";
    };
    if first != b' ' && first != b'\t' && last != b' ' && last != b'\t' {
        return s;
    }
    let Some(start) = bytes.iter().position(|&b| b != b' ' && b != b'\t') else {
        return "";
    };
    let Some(end) = bytes.iter().rposition(|&b| b != b' ' && b != b'\t') else {
        return "";
    };
    s.get(start..=end).unwrap_or("")
}

#[inline]
fn is_valid_toml_comment(comment: &str) -> bool {
    comment
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

#[inline]
fn is_valid_toml_trailing(trailing: &str) -> bool {
    let trimmed = trim_toml_ws(trailing);
    trimmed.is_empty() || (trimmed.starts_with('#') && is_valid_toml_comment(trimmed))
}

/// Single-pass scanner for a plain TOML basic string (no escapes, no control bytes, not `"""`),
/// returning `(inner, next_byte_offset)` in one pass over the string bytes.
#[inline]
fn scan_plain_toml_str(raw: &str) -> Option<(&str, usize)> {
    let bytes = raw.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    if bytes.get(1).copied() == Some(b'"') && bytes.get(2).copied() == Some(b'"') {
        return None;
    }
    let mut idx = 1usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' {
            let inner = raw.get(1..idx)?;
            return Some((inner, idx.saturating_add(1)));
        }
        if b == b'\\' || b < 0x20 || b == 0x7f {
            return None;
        }
        idx = idx.saturating_add(1);
    }
    None
}

#[inline]
fn parse_toml_basic_str(raw: &str) -> Option<&str> {
    let (inner, after) = scan_plain_toml_str(raw)?;
    let trailing = raw.get(after..)?;
    if trailing.is_empty() || is_valid_toml_trailing(trailing) {
        Some(inner)
    } else {
        None
    }
}

fn parse_toml_str_array(raw: &str) -> Option<Vec<String>> {
    let mut rest = trim_toml_ws(raw.strip_prefix('[')?);
    if let Some(after_close) = rest.strip_prefix(']') {
        return is_valid_toml_trailing(after_close).then(Vec::new);
    }
    // Pre-size exact upper bound from comma count so even multi-dozen arrays allocate once.
    let comma_count = rest.bytes().filter(|&b| b == b',').count();
    let mut items = Vec::with_capacity(comma_count.saturating_add(1));
    loop {
        let (inner, after) = scan_plain_toml_str(rest)?;
        items.push(String::from(inner));
        rest = trim_toml_ws(rest.get(after..)?);
        if let Some(after_close) = rest.strip_prefix(']') {
            return is_valid_toml_trailing(after_close).then_some(items);
        }
        let after_comma = rest.strip_prefix(',')?;
        rest = trim_toml_ws(after_comma);
        if let Some(after_close) = rest.strip_prefix(']') {
            return is_valid_toml_trailing(after_close).then_some(items);
        }
    }
}

#[inline]
fn set_once<T>(slot: &mut Option<T>, val: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(val);
    Some(())
}

#[inline]
fn parse_module_kind(raw: &str) -> Option<ProtocolModuleKind> {
    match raw {
        "archetype" => Some(ProtocolModuleKind::Archetype),
        "protocol" => Some(ProtocolModuleKind::Protocol),
        "catalog" => Some(ProtocolModuleKind::Catalog),
        "provider" => Some(ProtocolModuleKind::Provider),
        _ => None,
    }
}

fn assign_module_field(cur: &mut FastModuleBuilder, key: &str, val: &str) -> Option<()> {
    match key {
        "id" => set_once(&mut cur.id, String::from(parse_toml_basic_str(val)?)),
        "kind" => set_once(
            &mut cur.kind,
            parse_module_kind(parse_toml_basic_str(val)?)?,
        ),
        "path" => set_once(&mut cur.path, String::from(parse_toml_basic_str(val)?)),
        "version" => set_once(&mut cur.version, String::from(parse_toml_basic_str(val)?)),
        "sha256" => set_once(&mut cur.sha256, String::from(parse_toml_basic_str(val)?)),
        "depends_on" => set_once(&mut cur.depends_on, parse_toml_str_array(val)?),
        "protocols" => set_once(&mut cur.protocols, parse_toml_str_array(val)?),
        _ => None,
    }
}

/// Strict single-pass parser for canonical `protocols/manifest.toml` layouts.
///
/// Returns `None` on any non-canonical TOML construct (escapes, literal/multiline strings,
/// multiline arrays, comments inside arrays, unknown/duplicate/missing keys, or syntax errors)
/// so [`parse_protocols_manifest_str`] falls back cleanly to `toml::from_str` with 100%
/// identical parsing and error diagnostics.
fn parse_protocols_manifest_fast(src: &str) -> Option<RawProtocolsManifest> {
    let has_cr = src.as_bytes().contains(&b'\r');
    let mut section = FastManifestSection::Root;
    let mut schema_version: Option<String> = None;
    let mut hash_algorithm: Option<String> = None;
    let mut modules: Vec<ProtocolModuleEntry> = Vec::with_capacity(48);
    let mut cur_module: Option<FastModuleBuilder> = None;

    for raw_line in src.split('\n') {
        let line = if has_cr {
            let stripped = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if stripped.as_bytes().contains(&b'\r') {
                return None;
            }
            stripped
        } else {
            raw_line
        };
        let trimmed = trim_toml_ws(line);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if !is_valid_toml_comment(trimmed) {
                return None;
            }
            continue;
        }
        if trimmed.starts_with('[') {
            let after_header = trimmed.strip_prefix("[[modules]]")?;
            if !is_valid_toml_trailing(after_header) {
                return None;
            }
            if let Some(prev) = cur_module.take() {
                modules.push(prev.build()?);
            }
            cur_module = Some(FastModuleBuilder::default());
            section = FastManifestSection::Module;
            continue;
        }
        let (raw_key, raw_val) = trimmed.split_once('=')?;
        let key = trim_toml_ws(raw_key);
        let val = trim_toml_ws(raw_val);
        match section {
            FastManifestSection::Root => match key {
                "schema_version" => {
                    set_once(
                        &mut schema_version,
                        String::from(parse_toml_basic_str(val)?),
                    )?;
                }
                "hash_algorithm" => {
                    set_once(
                        &mut hash_algorithm,
                        String::from(parse_toml_basic_str(val)?),
                    )?;
                }
                _ => return None,
            },
            FastManifestSection::Module => {
                assign_module_field(cur_module.as_mut()?, key, val)?;
            }
        }
    }

    if let Some(prev) = cur_module.take() {
        modules.push(prev.build()?);
    }

    Some(RawProtocolsManifest {
        schema_version: schema_version?,
        hash_algorithm: hash_algorithm?,
        modules,
    })
}

fn find_first_duplicate_str<'a>(items: &mut [(&'a str, usize)]) -> Option<(&'a str, usize)> {
    if items.len() < 2 {
        return None;
    }
    items.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
    let mut first_dup: Option<(&'a str, usize)> = None;
    for pair in items.windows(2) {
        if let [prev, cur] = pair
            && prev.0 == cur.0
            && first_dup.is_none_or(|(_, best_idx)| cur.1 < best_idx)
        {
            first_dup = Some(*cur);
        }
    }
    first_dup
}

fn parse_protocols_manifest_str(src: &str) -> Result<RawProtocolsManifest, toml::de::Error> {
    if let Some(parsed) = parse_protocols_manifest_fast(src) {
        return Ok(parsed);
    }
    toml::from_str(src)
}

fn parse_manifest_entries_from_str(
    manifest_raw: &str,
) -> Result<BTreeMap<String, ProtocolModuleEntry>, ProtocolError> {
    let parsed = parse_protocols_manifest_str(manifest_raw).map_err(|err| {
        ProtocolError::ProtocolManifestParse {
            detail: format!("failed to parse protocols/manifest.toml: {err}"),
        }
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

    // Validate paths and check duplicate `id` / `path` in exact manifest order without per-entry
    // `String` clones, B-tree node allocations, or `HashSet` `getrandom` syscalls.
    {
        let mut id_refs: Vec<(&str, usize)> = Vec::with_capacity(parsed.modules.len());
        let mut path_refs: Vec<(&str, usize)> = Vec::with_capacity(parsed.modules.len());
        let mut first_path_err: Option<(usize, ProtocolError)> = None;
        for (idx, entry) in parsed.modules.iter().enumerate() {
            if first_path_err.is_none() {
                if let Err(err) = validate_rel_module_path(&entry.path) {
                    first_path_err = Some((idx, err));
                } else {
                    for dep in &entry.depends_on {
                        if let Err(err) = validate_rel_module_path(dep) {
                            first_path_err = Some((idx, err));
                            break;
                        }
                    }
                }
            }
            if first_path_err.is_none() {
                id_refs.push((entry.id.as_str(), idx));
                path_refs.push((entry.path.as_str(), idx));
            }
        }
        let dup_id = find_first_duplicate_str(&mut id_refs);
        let dup_path = find_first_duplicate_str(&mut path_refs);
        if let Some((id, id_idx)) = dup_id
            && dup_path.is_none_or(|(_, path_idx)| id_idx <= path_idx)
        {
            return Err(ProtocolError::ProtocolManifestParse {
                detail: format!("duplicate module id '{id}' in protocols/manifest.toml"),
            });
        }
        if let Some((path, _)) = dup_path {
            return Err(ProtocolError::ProtocolManifestParse {
                detail: format!("duplicate module path '{path}' in protocols/manifest.toml"),
            });
        }
        if let Some((_, err)) = first_path_err {
            return Err(err);
        }
    }

    let mut entries: BTreeMap<String, ProtocolModuleEntry> = BTreeMap::new();
    for entry in parsed.modules {
        let path_key = String::from(entry.path.as_str());
        entries.insert(path_key, entry);
    }

    Ok(entries)
}

fn parse_manifest_entries(
    workspace_root: &Path,
) -> Result<BTreeMap<String, ProtocolModuleEntry>, ProtocolError> {
    let manifest_raw = read_confined_regular_file_utf8(workspace_root, "protocols/manifest.toml")?;
    parse_manifest_entries_from_str(&manifest_raw)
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
    let loaded_sources =
        run_scoped_ordered(&entry_refs, |entry| -> Result<String, ProtocolError> {
            let source_text = read_confined_regular_file_utf8(workspace_root, entry.path.as_str())?;
            verify_sha256_hex(
                source_text.as_bytes(),
                entry.sha256.as_str(),
                entry.id.as_str(),
            )?;
            validate_ast_import_edges_match_manifest(entry, source_text.as_str())?;
            Ok(source_text)
        });

    let mut cells: BTreeMap<String, LazyProtocolModule> = BTreeMap::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    for (path_key, loaded) in entries.keys().zip(loaded_sources) {
        let source_text = loaded?;
        cells.insert(
            String::from(path_key.as_str()),
            LazyProtocolModule::new_preloaded(source_text.as_str()),
        );
        sources.insert(String::from(path_key.as_str()), source_text);
    }

    let module_cells = OnceLock::new();
    let _ = module_cells.set(cells);
    let shared_sources_cache = OnceLock::new();
    let _ = shared_sources_cache.set(Arc::new(sources));
    let contracts_dir = workspace_root.join("contracts");
    Ok(ProtocolModuleRegistry {
        workspace_root: Some(PathBuf::from(workspace_root)),
        entries,
        module_cells,
        shared_sources_cache,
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
    use std::path::Path;
    use std::sync::Arc;

    use hpm_hcl::CompileMode;

    use super::ProtocolModuleRegistry;

    #[test]
    fn single_strategy_options_mount_only_transitive_imports() {
        let root = test_workspace_root();
        let options = |source: &str| {
            ProtocolModuleRegistry::load_from_workspace(&root)
                .expect("workspace registry")
                .into_compile_options_for_strategy(CompileMode::Plan, source)
        };
        let empty = options("locals { amount = 1 }");
        assert_eq!(empty.mode, CompileMode::Plan);
        assert_eq!(
            empty.module_resolution,
            hpm_hcl::ModuleResolutionPolicy::RegistryOnly
        );
        assert_eq!(empty.contracts_dir, Some(root.join("contracts")));
        assert!(empty.shared_virtual_modules.expect("mounted").is_empty());

        let import = r#"module "wrap" { source = "protocols/weth/protocol.hcl" }"#;
        let opts = options(import);
        assert!(opts.get_module("protocols/weth/protocol.hcl").is_some());
        assert!(
            opts.get_module("protocols/archetypes/erc20_wrap.hcl")
                .is_some()
        );
        assert!(opts.get_module("protocols/aave_v3/protocol.hcl").is_none());

        let large = format!("{import}\n#{}", "x".repeat(16 * 1024));
        for source in [
            "module {",
            r#"module "dynamic" { source = input.path }"#,
            r#"module "computed" { source = true ? "protocols/weth/protocol.hcl" : "other.hcl" }"#,
            &large,
        ] {
            let fallback = options(source);
            assert!(
                fallback
                    .get_module("protocols/aave_v3/protocol.hcl")
                    .is_some()
            );
        }
    }

    #[test]
    fn single_strategy_options_preserve_custom_registrations_before_first_mount() {
        let mut registry =
            ProtocolModuleRegistry::load_from_workspace(&test_workspace_root()).unwrap();
        let path = "protocols/custom.hcl";
        registry.register_custom_module(path, "# custom").unwrap();
        let opts = registry.into_compile_options_for_strategy(CompileMode::Plan, "");
        assert_eq!(opts.get_module(path), Some("# custom"));
    }

    #[test]
    fn build_compile_options_shares_virtual_modules_zero_copy_and_cows_on_custom_register() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let mut reg = ProtocolModuleRegistry::load_from_workspace(workspace_root).unwrap();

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
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let contract_registry =
            hpm_registry::ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
                .expect("load contracts");

        let reg1 = ProtocolModuleRegistry::load_from_workspace(workspace_root).expect("load 1");
        let reg2 = ProtocolModuleRegistry::load_from_workspace(workspace_root).expect("load 2");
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
    fn fast_module_scanner_matches_ast_extractor_on_all_workspace_modules_and_falls_back_on_edge_cases()
     {
        use std::collections::BTreeSet;

        use super::{FastModuleScan, fast_scan_top_level_module_sources};
        use hpm_hcl::extract_module_import_sources;

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let reg = ProtocolModuleRegistry::load_from_workspace(workspace_root).unwrap();

        for path in reg.entries().keys() {
            let src = reg.try_module_source(path.as_str()).unwrap();
            let ast_imports: BTreeSet<String> = extract_module_import_sources(path.as_str(), src)
                .unwrap()
                .into_iter()
                .collect();
            let fast_scan = fast_scan_top_level_module_sources(src);
            assert!(
                matches!(fast_scan, FastModuleScan::Imports(_)),
                "expected fast scanner hit on workspace module `{path}`"
            );
            let FastModuleScan::Imports(fast_imports) = fast_scan else {
                continue;
            };
            let fast_set: BTreeSet<String> = fast_imports.into_iter().map(String::from).collect();
            assert_eq!(
                fast_set, ast_imports,
                "fast scanner diverged from AST extractor on `{path}`"
            );
        }

        // Edge cases must either match identically or fall back conservatively to full CST parser.
        assert_eq!(
            fast_scan_top_level_module_sources(
                r#"/* module "decoy" { source = "protocols/decoy.hcl" } */
# module "line_decoy" { source = "protocols/decoy2.hcl" }
// module "slash_decoy" { source = "protocols/decoy3.hcl" }
template "module" {
  label = "module \"nested\" { source = \"fake\" }"
}
module "real" {
  source = "protocols/real.hcl"
  sha256 = "sha256:abc"
}
"#
            ),
            FastModuleScan::Imports(vec!["protocols/real.hcl"])
        );
        assert_eq!(
            fast_scan_top_level_module_sources(
                r#"module "interp" { source = "protocols/${var.x}.hcl" }"#
            ),
            FastModuleScan::Fallback
        );
        assert_eq!(
            fast_scan_top_level_module_sources(
                "x = <<EOF\nhello\nEOF\nmodule \"a\" { source = \"b\" }\n"
            ),
            FastModuleScan::Fallback
        );
        assert_eq!(
            fast_scan_top_level_module_sources(
                r#"module "escaped" { source = "protocols/a\"b.hcl" }"#
            ),
            FastModuleScan::Fallback
        );
        assert_eq!(
            fast_scan_top_level_module_sources("module \"unclosed\" { source = \"a\""),
            FastModuleScan::Fallback
        );
    }

    #[test]
    fn verify_all_modules_fails_closed_when_contract_registry_has_tampered_abi() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use hpm_registry::ContractRegistry;

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_contracts = std::env::temp_dir().join(format!("hpm_proto_tamper_abi_{nonce}"));
        let src_contracts = workspace_root.join("contracts");
        fs::create_dir_all(tmp_contracts.join("abis/standards")).unwrap();
        fs::copy(
            src_contracts.join("manifest.json"),
            tmp_contracts.join("manifest.json"),
        )
        .unwrap();
        // Write tampered ERC20 ABI so ContractRegistry::verify_all fails closed!
        let erc20_raw =
            fs::read_to_string(src_contracts.join("abis/standards/ERC20.json")).unwrap();
        fs::write(
            tmp_contracts.join("abis/standards/ERC20.json"),
            format!("{erc20_raw} "),
        )
        .unwrap();

        let lazy_contracts = ContractRegistry::load_from_dir(&tmp_contracts).unwrap();
        let protocols = ProtocolModuleRegistry::load_from_workspace(workspace_root).unwrap();
        let err = protocols.verify_all_modules(&lazy_contracts).unwrap_err();
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "expected verify_all_modules to reject tampered ContractRegistry ABI, got: {err}"
        );

        let _ = fs::remove_dir_all(&tmp_contracts);
    }

    fn test_workspace_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    fn assert_unmounted_import_diagnostics(root: &Path, source: &str) {
        let load = || ProtocolModuleRegistry::load_from_workspace(root).unwrap();
        let full = load().build_compile_options(CompileMode::Plan);
        let selected = load().into_compile_options_for_strategy(CompileMode::Plan, source);
        let compile = |opts| hpm_hcl::compile_str("strategy.hcl", source, None, opts);
        let outcome = compile(&selected);
        assert!(outcome.program.is_none());
        assert!(
            outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == hpm_domain::DiagCode::E8001)
        );
        assert_eq!(outcome.diagnostics, compile(&full).diagnostics);
    }

    #[test]
    fn load_for_strategy_source_matches_full_registry_across_all_examples() {
        use std::fs;
        use std::path::PathBuf;

        use hpm_registry::ContractRegistry;

        let root = test_workspace_root();
        let contracts = ContractRegistry::load_from_dir(&root.join("contracts")).unwrap();
        let full = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();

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
                let selected = ProtocolModuleRegistry::load_from_workspace(&root)
                    .unwrap()
                    .into_compile_options_for_strategy(mode, &src);
                let selected_out = hpm_hcl::compile_str(&name, &src, Some(&contracts), &selected);
                assert_eq!(selected_out.diagnostics, full_out.diagnostics, "{name}");
                let partial_out = on_demand.compile_strategy_hcl(&name, &src, &contracts, mode);
                assert_eq!(
                    partial_out.diagnostics, full_out.diagnostics,
                    "diagnostics diverged for {name} in {mode:?}"
                );
                let full_prog = full_out.program.expect("full compile program");
                assert_eq!(
                    selected_out.program.unwrap().program_id,
                    full_prog.program_id,
                    "{name}"
                );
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
        use std::fs;

        use hpm_domain::{FileId, SourceFile};
        use hpm_hcl::{CompiledFile, compile_any};
        use hpm_registry::ContractRegistry;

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
        use hpm_registry::ContractRegistry;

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
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use crate::error::ProtocolError;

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
        assert_unmounted_import_diagnostics(&base, importing_a);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn load_for_strategy_source_rejects_tampered_transitive_dep_and_undeclared_import_edge() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use crate::error::ProtocolError;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hpm_ondemand_trans_{nonce}"));
        let proto_dir = base.join("protocols");
        fs::create_dir_all(&proto_dir).unwrap();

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
        assert_unmounted_import_diagnostics(&base, &importing_valid_a);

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
        assert_unmounted_import_diagnostics(&base, &importing_valid_a);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end 3-hop transitive tamper, O_NOFOLLOW symlink, and eager full-load contrast test"
    )]
    fn load_for_strategy_source_fails_closed_on_deep_transitive_tamper_symlink_and_eager_verify() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use crate::error::ProtocolError;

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
        //    while eager `load_from_workspace_verified` and `verify_all_module_sources` (backing
        //    `hpm protocols --verify` and `xtask verify-protocols`) MUST still fail closed.
        fs::write(proto_dir.join("unimported.hcl"), "# tampered unimported\n").unwrap();
        let on_demand_ok =
            ProtocolModuleRegistry::load_for_strategy_source(&base, &strategy_importing_a).unwrap();
        assert_eq!(on_demand_ok.len(), 3);
        assert!(matches!(
            ProtocolModuleRegistry::load_from_workspace_verified(&base),
            Err(ProtocolError::ProtocolModuleHashMismatch { ref module_id, .. }) if module_id == "mod_unimported"
        ));
        let lazy_all = ProtocolModuleRegistry::load_from_workspace(&base).unwrap();
        assert!(matches!(
            lazy_all.verify_all_module_sources(),
            Err(ProtocolError::ProtocolModuleHashMismatch { ref module_id, .. }) if module_id == "mod_unimported"
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fast_protocols_manifest_parser_matches_toml_reference_and_fallbacks() {
        use super::{
            RawProtocolsManifest, parse_protocols_manifest_fast, parse_protocols_manifest_str,
        };

        let root = test_workspace_root();
        let manifest_raw =
            std::fs::read_to_string(root.join("protocols/manifest.toml")).expect("read manifest");

        // 1. Canonical workspace protocols/manifest.toml MUST hit the fast path and match
        //    `toml::from_str` bit-for-bit.
        let fast = parse_protocols_manifest_fast(&manifest_raw)
            .expect("canonical protocols/manifest.toml must hit fast parser");
        let reference: RawProtocolsManifest =
            toml::from_str(&manifest_raw).expect("toml reference parse");
        assert_eq!(fast, reference);
        assert_eq!(
            parse_protocols_manifest_str(&manifest_raw).expect("fast wrapper"),
            reference
        );

        // 2. Trailing commas, inline comments, CRLF, and omitted default arrays work cleanly.
        let canonical_variants = [
            manifest_raw.replace('\n', "\r\n"),
            String::from(concat!(
                "schema_version = \"1.0.0\" # comment\n",
                "hash_algorithm = \"sha256\"\n\n",
                "[[modules]] # entry\n",
                "id = \"m1\"\nkind = \"protocol\"\npath = \"protocols/m1.hcl\"\n",
                "version = \"1.0.0\"\nsha256 = \"00\"\n",
                "depends_on = [\"protocols/a.hcl\",]\n",
                "protocols = [\"p1\",] # trailing\n",
            )),
            String::from(concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"archetype\"\npath = \"protocols/m1.hcl\"\n",
                "version = \"1.0.0\"\nsha256 = \"00\"\n",
            )),
            String::from("schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n"),
        ];
        for sample in &canonical_variants {
            let want: RawProtocolsManifest = toml::from_str(sample).expect("reference valid");
            assert!(
                parse_protocols_manifest_fast(sample).is_some(),
                "expected fast path hit on canonical sample"
            );
            assert_eq!(parse_protocols_manifest_str(sample).expect("parsed"), want);
        }

        // 3. Non-canonical valid TOML MUST return None from fast path and fall back seamlessly.
        let valid_fallbacks = [
            "schema_version = '1.0.0'\nhash_algorithm = 'sha256'\n",
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\nextra_key = 1\n",
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m\\t1\"\nkind = \"catalog\"\npath = \"protocols/m1.hcl\"\n",
                "version = \"1.0.0\"\nsha256 = \"00\"\n",
                "depends_on = [\n  \"protocols/a.hcl\",\n]\n",
                "protocols = [\"p1\" # inline comment\n]\n",
            ),
            "schema_version = \"\"\"1.0.0\"\"\"\nhash_algorithm = \"sha256\"\n",
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"provider\"\npath = \"protocols/m1.hcl\"\n",
                "version = \"1.0.0\"\nsha256 = \"00\"\nextra = true\n",
            ),
        ];
        for sample in valid_fallbacks {
            assert!(
                parse_protocols_manifest_fast(sample).is_none(),
                "non-canonical sample must fall back to toml::from_str"
            );
            let want: RawProtocolsManifest = toml::from_str(sample).expect("reference valid");
            assert_eq!(
                parse_protocols_manifest_str(sample).expect("fallback parsed"),
                want
            );
        }
    }

    #[test]
    fn fast_protocols_manifest_parser_rejects_adversarial_toml_identically() {
        use super::{
            RawProtocolsManifest, parse_protocols_manifest_fast, parse_protocols_manifest_str,
        };

        // Invalid / adversarial TOML MUST return None from fast path and reject with the
        // EXACT error message of `toml::from_str`.
        let invalid_cases = [
            "schema_version = \"1.0.0\"\rhash_algorithm = \"sha256\"\n",
            "schema_version = \"1.0.0\"\nschema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n",
            "schema_version = \"1.0.0\"\n# bad\x07comment\nhash_algorithm = \"sha256\"\n",
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\x0b\n",
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"unknown_kind\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nid = \"m2\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
                "depends_on = []\ndepends_on = []\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]] junk\nid = \"m1\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
                "depends_on = [\"a\" \"b\"]\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
                "depends_on = [\"a\"] trailing\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"m1\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\n",
            ),
            concat!(
                "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n",
                "[[modules]]\nid = \"bad\x7f\"\nkind = \"protocol\"\npath = \"a\"\nversion = \"1\"\nsha256 = \"0\"\n",
            ),
            "schema_version = \"1.0.0\"\n\n[[modules]]\nhash_algorithm = \"sha256\"\n",
        ];
        for bad in invalid_cases {
            assert!(
                parse_protocols_manifest_fast(bad).is_none(),
                "invalid sample must not be accepted by fast parser: {bad:?}"
            );
            let want_err = toml::from_str::<RawProtocolsManifest>(bad)
                .unwrap_err()
                .to_string();
            let got_err = parse_protocols_manifest_str(bad).unwrap_err().to_string();
            assert_eq!(got_err, want_err);
        }
    }
}
