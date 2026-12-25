//! Content-addressed cache for immutable parsed HCL modules (V1 `AstArena`s) and lazily
//! compiled schema-2.0.0 [`CompiledProvider`] artifacts.
//!
//! Eliminates per-keystroke SHA-256 re-hashing, CST re-parsing, and `compile_provider`
//! recompilation across repeated editor analyses while guaranteeing zero stale state whenever
//! callers supply custom per-compile module overrides in [`crate::CompileOptions::modules`] or
//! a different [`ContractRegistry`].

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use alloy_primitives::B256;
use hpm_domain::{DiagnosticEnvelope, FileId, SourceFile};
use hpm_registry::ContractRegistry;
use sha2::{Digest as _, Sha256};

use crate::ast::AstArena;
use crate::parser::parse_source;
use crate::provider::{CompiledProvider, compile_provider_from_parsed};

/// Pre-parsed immutable module AST alongside its verified SHA-256 digest and lock-free lazy
/// schema-2.0.0 compiled provider slot.
#[derive(Debug)]
pub(crate) struct CachedParsedModule {
    pub(crate) sha256: B256,
    pub(crate) arena: Arc<AstArena>,
    compiled_provider: OnceLock<Arc<CompiledProvider>>,
}

impl CachedParsedModule {
    pub(crate) const fn new(sha256: B256, arena: Arc<AstArena>) -> Self {
        Self {
            sha256,
            arena,
            compiled_provider: OnceLock::new(),
        }
    }
}

/// Thread-safe, lock-free content-addressed cache of immutable parsed HCL modules and lazily
/// compiled schema-2.0.0 provider modules.
#[derive(Debug)]
pub struct CompiledModuleCache {
    parsed_modules: BTreeMap<String, CachedParsedModule>,
    registry_digest: Option<[u8; 32]>,
}

impl CompiledModuleCache {
    /// Builds a [`CompiledModuleCache`] by hashing and parsing every clean module in `modules`
    /// once and optionally binding it to `registry` for lazy schema-2.0.0 provider caching.
    #[must_use]
    pub fn build(modules: &BTreeMap<String, String>, registry: Option<&ContractRegistry>) -> Self {
        let mut parsed_modules = BTreeMap::new();
        for (idx, (path, text)) in modules.iter().enumerate() {
            let sha256 = B256::from_slice(&Sha256::digest(text.as_bytes()));
            let file_id = FileId(u32::try_from(idx.saturating_add(1)).unwrap_or(1));
            if let Ok(sf) = SourceFile::new(file_id, path.as_str(), text.as_str()) {
                let parsed = parse_source(&sf);
                if !parsed.diagnostics.has_errors() {
                    parsed_modules.insert(
                        String::from(path.as_str()),
                        CachedParsedModule::new(sha256, Arc::new(parsed.arena)),
                    );
                }
            }
        }
        let registry_digest = registry.map(Self::registry_fingerprint);
        Self::from_parsed_entries(parsed_modules, registry_digest)
    }

    pub(crate) const fn from_parsed_entries(
        parsed_modules: BTreeMap<String, CachedParsedModule>,
        registry_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            parsed_modules,
            registry_digest,
        }
    }

    /// Computes a deterministic 32-byte BLAKE3 fingerprint of `registry` so cached compiled
    /// providers are never served against a mismatched contract/ABI manifest.
    #[must_use]
    pub fn registry_fingerprint(registry: &ContractRegistry) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"hpm.dev/v2/registry-fingerprint");
        let schema = registry.schema_version().as_bytes();
        let schema_len = u64::try_from(schema.len()).unwrap_or(u64::MAX);
        hasher.update(&schema_len.to_le_bytes());
        hasher.update(schema);
        let contract_count = u64::try_from(registry.contract_count()).unwrap_or(u64::MAX);
        let abi_count = u64::try_from(registry.abi_count()).unwrap_or(u64::MAX);
        hasher.update(&contract_count.to_le_bytes());
        hasher.update(&abi_count.to_le_bytes());

        for contract in registry.iter_contracts() {
            let id_bytes = contract.id.as_str().as_bytes();
            let id_len = u64::try_from(id_bytes.len()).unwrap_or(u64::MAX);
            hasher.update(&id_len.to_le_bytes());
            hasher.update(id_bytes);
            hasher.update(&contract.chain_id.0.to_le_bytes());
            hasher.update(contract.address.as_slice());
            hasher.update(contract.abi_sha256.as_slice());
            hasher.update(contract.codehash.as_slice());
        }

        *hasher.finalize().as_bytes()
    }

    /// Returns the bound [`ContractRegistry`] fingerprint, if this cache was built with a registry.
    #[must_use]
    pub const fn registry_digest(&self) -> Option<[u8; 32]> {
        self.registry_digest
    }

    /// Number of pre-parsed immutable modules stored in this cache.
    #[must_use]
    pub fn parsed_module_count(&self) -> usize {
        self.parsed_modules.len()
    }

    /// Number of lazily compiled schema-2.0.0 providers currently cached.
    #[must_use]
    pub fn compiled_provider_count(&self) -> usize {
        self.parsed_modules
            .values()
            .filter(|entry| entry.compiled_provider.get().is_some())
            .count()
    }

    pub(crate) fn get_parsed(&self, source_path: &str) -> Option<&CachedParsedModule> {
        self.parsed_modules.get(source_path)
    }

    /// Resolves a cached or lazily compiled [`CompiledProvider`] for `(source_path, expected_sha)`.
    ///
    /// Returns `None` if `source_path` is not in the pre-parsed cache or its SHA-256 differs from
    /// `expected_sha` (allowing callers to emit canonical `E2011` diagnostics or fall back cleanly).
    pub(crate) fn get_or_compile_provider(
        &self,
        source_path: &str,
        expected_sha: B256,
        registry: &ContractRegistry,
        trusted_registry_digest: Option<[u8; 32]>,
    ) -> Option<Result<Arc<CompiledProvider>, DiagnosticEnvelope>> {
        let parsed = self.parsed_modules.get(source_path)?;
        if parsed.sha256 != expected_sha {
            return None;
        }

        let registry_matches = match (self.registry_digest, trusted_registry_digest) {
            (Some(bound), Some(trusted)) if bound == trusted => true,
            (Some(bound), _) => bound == Self::registry_fingerprint(registry),
            (None, _) => false,
        };

        if registry_matches && let Some(provider) = parsed.compiled_provider.get() {
            return Some(Ok(Arc::clone(provider)));
        }

        let compiled = compile_provider_from_parsed(
            source_path,
            expected_sha,
            &parsed.arena,
            DiagnosticEnvelope::new(),
            registry,
        );

        match compiled {
            Ok(provider) => {
                let shared = Arc::new(provider);
                if registry_matches {
                    let _ = parsed.compiled_provider.set(Arc::clone(&shared));
                }
                Some(Ok(shared))
            }
            Err(diags) => Some(Err(diags)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use hpm_registry::ContractRegistry;
    use sha2::{Digest as _, Sha256};

    use super::CompiledModuleCache;
    use crate::{
        CompileMode, CompileOptions, ModuleResolutionPolicy, compile_any_parsed_with_cache,
        parse_source,
    };

    fn compile_with_cache(
        path: &str,
        text: &str,
        registry: Option<&ContractRegistry>,
        options: &CompileOptions,
        cache: Option<&CompiledModuleCache>,
    ) -> crate::CompileOutcomeAny {
        let sf = hpm_domain::SourceFile::new(hpm_domain::FileId(0), path, text).unwrap();
        let parsed = parse_source(&sf);
        let digest = cache.and_then(CompiledModuleCache::registry_digest);
        compile_any_parsed_with_cache(parsed, registry, options, cache, digest).0
    }

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root")
    }

    #[test]
    fn module_cache_reuses_v2_provider_and_respects_per_call_overrides() {
        let root = workspace_root();
        let registry =
            ContractRegistry::load_from_dir(&root.join("contracts")).expect("load registry");
        let weth_path = "protocols/weth/provider.hcl";
        let weth_text = fs::read_to_string(root.join(weth_path)).expect("read weth provider");
        let weth_sha = hex::encode(Sha256::digest(weth_text.as_bytes()));

        let mut catalog_modules = BTreeMap::new();
        catalog_modules.insert(String::from(weth_path), weth_text);
        let shared_modules = Arc::new(catalog_modules);
        let cache = CompiledModuleCache::build(shared_modules.as_ref(), Some(&registry));
        assert!(cache.registry_digest().is_some());
        assert_eq!(cache.parsed_module_count(), 1);
        assert_eq!(cache.compiled_provider_count(), 0);

        let ex01 = fs::read_to_string(root.join("examples/desired-state/01-weth-wrap-v2.hcl"))
            .expect("read ex01");

        let mut all_v2_mods = BTreeMap::new();
        for rel in [
            "protocols/weth/provider.hcl",
            "protocols/aave_v3/provider.hcl",
        ] {
            all_v2_mods.insert(
                String::from(rel),
                fs::read_to_string(root.join(rel)).expect("read provider"),
            );
        }
        let all_shared = Arc::new(all_v2_mods);
        let full_cache = CompiledModuleCache::build(all_shared.as_ref(), Some(&registry));
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            shared_virtual_modules: Some(Arc::clone(&all_shared)),
            ..CompileOptions::default()
        };

        let ref_out = compile_with_cache("ex01.hcl", &ex01, Some(&registry), &opts, None);
        let hit1 = compile_with_cache("ex01.hcl", &ex01, Some(&registry), &opts, Some(&full_cache));
        let hit2 = compile_with_cache(
            "ex01.hcl",
            &format!("{ex01}\n# keystroke 2\n"),
            Some(&registry),
            &opts,
            Some(&full_cache),
        );
        assert!(ref_out.file.is_some(), "diags: {:?}", ref_out.diagnostics);
        assert!(hit1.file.is_some(), "diags: {:?}", hit1.diagnostics);
        assert!(hit2.file.is_some(), "diags: {:?}", hit2.diagnostics);
        assert!(
            full_cache.compiled_provider_count() >= 1,
            "lazy compiled provider cache must be populated on first compile"
        );

        // Custom per-call override in `options.modules` must bypass `module_cache` so modified
        // in-memory content never sees stale cached providers (triggering E2011 against old pin).
        let mut override_opts = opts;
        override_opts.modules.insert(
            String::from(weth_path),
            format!("# overridden {weth_sha}\n"),
        );
        let overridden = compile_with_cache(
            "ex01.hcl",
            &ex01,
            Some(&registry),
            &override_opts,
            Some(&full_cache),
        );
        assert!(
            overridden.file.is_none(),
            "custom module override must bypass cache and detect SHA-256 mismatch"
        );
        assert!(
            overridden
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == hpm_domain::DiagCode::E2011),
            "expected E2011 on overridden module, got {:?}",
            overridden.diagnostics
        );
    }

    fn v1_program_id(outcome: crate::CompileOutcomeAny) -> Option<hpm_domain::ProgramId> {
        match outcome.file {
            Some(crate::CompiledFile::V1(p)) => Some(p.program_id),
            _ => None,
        }
    }

    #[test]
    fn module_cache_v1_reuses_parsed_ast_and_respects_override() {
        let root = workspace_root();
        let registry =
            ContractRegistry::load_from_dir(&root.join("contracts")).expect("load registry");
        let mut mods = BTreeMap::new();
        for rel in [
            "protocols/weth/protocol.hcl",
            "protocols/archetypes/erc20_wrap.hcl",
        ] {
            mods.insert(
                String::from(rel),
                fs::read_to_string(root.join(rel)).expect("read v1 module"),
            );
        }
        let weth_sha = hex::encode(Sha256::digest(
            mods.get("protocols/weth/protocol.hcl").unwrap().as_bytes(),
        ));
        let shared = Arc::new(mods);
        let cache = Arc::new(CompiledModuleCache::build(shared.as_ref(), Some(&registry)));

        let src = format!(
            r#"workspace "v1_cache_test" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.weth_base
}}
module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}
asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}
position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.weth_base
  layer_kind       = "funding_root"
}}
use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}
"#
        );

        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            shared_virtual_modules: Some(Arc::clone(&shared)),
            ..CompileOptions::default()
        };

        let p1_id = v1_program_id(compile_with_cache(
            "v1.hcl",
            &src,
            Some(&registry),
            &opts,
            None,
        ));
        let p2_id = v1_program_id(compile_with_cache(
            "v1.hcl",
            &src,
            Some(&registry),
            &opts,
            Some(cache.as_ref()),
        ));
        assert!(p1_id.is_some(), "expected V1 compilation to succeed");
        assert_eq!(p1_id, p2_id);

        // Overriding `protocols/weth/protocol.hcl` in `options.modules` must bypass `module_cache`.
        let mut override_opts = opts;
        override_opts.modules.insert(
            String::from("protocols/weth/protocol.hcl"),
            String::from("# modified\n"),
        );
        let r3 = compile_with_cache(
            "v1.hcl",
            &src,
            Some(&registry),
            &override_opts,
            Some(cache.as_ref()),
        );
        assert!(r3.file.is_none());
        assert!(
            r3.diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == hpm_domain::DiagCode::E2011)
        );
    }
}
