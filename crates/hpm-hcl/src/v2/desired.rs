//! Schema 2.0.0 provider loading, `position` compilation, and [`DesiredState`] assembly
//! (design §3.2, §3.6, §5.1, task 17.2).

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, AssetKind, CanonicalWriter, Chain, DiagCode, Diagnostic, DiagnosticEnvelope,
    DiagnosticLabel, FileId, ResourceAddress, ResourceTypeRef, SourceFile, SourceSpan,
};
use hpm_execution_ir::model::{
    AccountDecl, AttrName, AttrRole, AttrValue, DesiredResource, DesiredState, InitialFunding,
    InitialPolicy,
};
use hpm_registry::ContractRegistry;
use sha2::{Digest, Sha256};

use super::CompiledStrategy;
use super::account::{
    AssetDecimalsMap, CompiledAccount, StrategyEnv, V2Workspace, asset_decimals, compile_accounts,
    compile_assets, compile_locals, compile_workspace, eval_const, expect_string_lit,
    parse_asset_amount, parse_v2_address, resolve_account_ref, single_label,
};
use super::mandate::compile_mandates;
use crate::ast::{
    AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind,
};
use crate::compiler::{CompileOptions, ModuleResolutionPolicy};
use crate::eval::{ConstValue, EvalEnv};
use crate::module_cache::CompiledModuleCache;
use crate::parser::parse_source;
use crate::provider::{
    CompiledProvider, CompiledResource, ProviderLibrary, QuantityUnit, SchemaField,
    compile_provider_from_parsed,
};
use crate::template::{
    ModuleAliasDecl, extract_module_alias_map, read_confined_regular_file_bytes,
};

/// Compiles all schema 2.0.0 strategy blocks into a [`CompiledStrategy`] if zero errors occur.
pub(super) fn compile_desired_strategy(
    arena: &AstArena,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
    module_cache: Option<&CompiledModuleCache>,
    trusted_registry_digest: Option<[u8; 32]>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<CompiledStrategy> {
    // 1. Refuse reserved top-level v2 blocks (`policy`, `recipient` -> E1212 until PR-44).
    refuse_reserved_top_blocks(arena, diagnostics);

    // 2. Compile assets and Stage-0 pure locals.
    let mut env = EvalEnv::default();
    let decimals_map = compile_assets(arena, &mut env, diagnostics);
    let env = compile_locals(arena, env, diagnostics);

    // 3. Compile workspace, accounts, and the single risk mandate (E5050).
    let workspace = compile_workspace(arena, &env, diagnostics);
    let accounts = compile_accounts(arena, &env, &decimals_map, diagnostics);
    let ws_span = workspace
        .as_ref()
        .map_or(SourceSpan::new(FileId(0), 0, 0), |w| w.span);
    if let Some(ws) = &workspace
        && let Some(default_acc) = &ws.default_account
        && !accounts.contains_key(default_acc.as_str())
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2102,
                format!("`workspace.account` references unknown account `{default_acc}`"),
            )
            .with_span(ws.span),
        );
    }
    let mandates = compile_mandates(arena, &env, ws_span, diagnostics);

    // 4. Load SHA-256-pinned provider modules and build ProviderLibrary.
    let providers = load_provider_library(
        arena,
        registry,
        options,
        module_cache,
        trusted_registry_digest,
        diagnostics,
    );

    // 5. Compile positions and check single-holder (DD-41) + chain compatibility.
    let mut used_chains_by_account: BTreeMap<String, BTreeSet<Chain>> = BTreeMap::new();
    let resources = compile_positions(
        arena,
        workspace.as_ref(),
        &accounts,
        &providers,
        &env,
        &decimals_map,
        &mut used_chains_by_account,
        diagnostics,
    );

    if diagnostics.has_errors() {
        return None;
    }

    let ws = workspace?;
    let base_currency = ws.base_currency?;

    // Populate default chains on accounts that omitted `chains = [...]` (design §3.2).
    let mut final_accounts: BTreeMap<String, AccountDecl> = BTreeMap::new();
    for (acc_name, acc) in accounts {
        let decl = match acc.decl {
            AccountDecl::Eoa {
                address,
                chains,
                reserves,
                gas_reserve_wei,
            } => {
                let resolved_chains = if acc.explicit_chains.is_some() {
                    chains
                } else {
                    used_chains_by_account
                        .remove(acc_name.as_str())
                        .unwrap_or_default()
                };
                AccountDecl::Eoa {
                    address,
                    chains: resolved_chains,
                    reserves,
                    gas_reserve_wei,
                }
            }
            AccountDecl::Safe { .. } => continue,
        };
        final_accounts.insert(acc_name, decl);
    }

    let desired = DesiredState {
        workspace: ws.name,
        base_currency,
        accounts: final_accounts,
        resources,
        policies: BTreeMap::new(),
        mandates,
    };

    let program_digest = compute_program_digest(&desired, &providers);

    Some(CompiledStrategy {
        desired,
        providers,
        program_digest,
    })
}

/// Computes `H("hpm.dev/v2/program", desired.digest(), providers.digest())` (design §5.1).
fn compute_program_digest(desired: &DesiredState, providers: &ProviderLibrary) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v2/program");
    w.write_b256(desired.digest());
    w.write_b256(providers.digest());
    w.finalize()
}

fn refuse_reserved_top_blocks(arena: &AstArena, diagnostics: &mut DiagnosticEnvelope) {
    for block in arena.blocks(&arena.top_blocks) {
        match block.kind {
            BlockKind::Policy => diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1212,
                    "top-level `policy` blocks are not supported in this release",
                )
                .with_span(block.ident_span),
            ),
            BlockKind::Recipient => diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1212,
                    "top-level `recipient` blocks are not supported in this release",
                )
                .with_span(block.ident_span),
            ),
            _ => {}
        }
    }
}

fn verify_provider_version(
    alias: &str,
    decl: &ModuleAliasDecl,
    compiled: &CompiledProvider,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if let Some((declared_ver, ver_span)) = &decl.version
        && let Some(proto) = &compiled.protocol
        && declared_ver != &proto.version
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2106,
                format!(
                    "module `{alias}` declares version `{declared_ver}`, but provider `{}` declares version `{}`",
                    decl.source, proto.version
                ),
            )
            .with_span(*ver_span),
        );
        return false;
    }
    true
}

enum CachedProviderOutcome {
    Hit(Option<Arc<CompiledProvider>>),
    Fallthrough,
}

fn try_load_cached_provider(
    alias: &str,
    decl: &ModuleAliasDecl,
    reg: &ContractRegistry,
    options: &CompileOptions,
    module_cache: Option<&CompiledModuleCache>,
    trusted_registry_digest: Option<[u8; 32]>,
    diagnostics: &mut DiagnosticEnvelope,
) -> CachedProviderOutcome {
    if options.modules.contains_key(decl.source.as_str()) {
        return CachedProviderOutcome::Fallthrough;
    }
    let Some(cache) = module_cache else {
        return CachedProviderOutcome::Fallthrough;
    };
    let Some(parsed) = cache.get_parsed(decl.source.as_str()) else {
        return CachedProviderOutcome::Fallthrough;
    };
    let Some((pinned_sha, sha_span)) = decl.sha256 else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2011,
                format!("`module \"{alias}\"` requires a `sha256` content pin"),
            )
            .with_span(decl.span),
        );
        return CachedProviderOutcome::Hit(None);
    };
    if parsed.sha256 != pinned_sha {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2011,
                format!(
                    "module `{alias}` (`{}`) SHA-256 mismatch: expected {pinned_sha}, computed {}",
                    decl.source, parsed.sha256
                ),
            )
            .with_span(sha_span),
        );
        return CachedProviderOutcome::Hit(None);
    }
    let Some(result) = cache.get_or_compile_provider(
        decl.source.as_str(),
        pinned_sha,
        reg,
        trusted_registry_digest,
    ) else {
        return CachedProviderOutcome::Fallthrough;
    };
    match result {
        Ok(compiled) => {
            let verified =
                verify_provider_version(alias, decl, &compiled, diagnostics).then_some(compiled);
            CachedProviderOutcome::Hit(verified)
        }
        Err(env_err) => {
            for diag in env_err.diagnostics {
                diagnostics.push(diag);
            }
            CachedProviderOutcome::Hit(None)
        }
    }
}

fn compile_uncached_provider_module(
    alias: &str,
    decl: &ModuleAliasDecl,
    file_id: FileId,
    source_text: String,
    pinned_sha: B256,
    reg: &ContractRegistry,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Arc<CompiledProvider>> {
    let Ok(mod_source) = SourceFile::new(file_id, decl.source.as_str(), source_text) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8003,
                format!("provider module `{}` could not be indexed", decl.source),
            )
            .with_span(decl.source_span),
        );
        return None;
    };

    let parsed = parse_source(&mod_source);
    match compile_provider_from_parsed(
        mod_source.path(),
        pinned_sha,
        &parsed.arena,
        parsed.diagnostics,
        reg,
    ) {
        Ok(compiled) => {
            verify_provider_version(alias, decl, &compiled, diagnostics).then(|| Arc::new(compiled))
        }
        Err(env_err) => {
            for diag in env_err.diagnostics {
                diagnostics.push(diag);
            }
            None
        }
    }
}

fn load_provider_library(
    arena: &AstArena,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
    module_cache: Option<&CompiledModuleCache>,
    trusted_registry_digest: Option<[u8; 32]>,
    diagnostics: &mut DiagnosticEnvelope,
) -> ProviderLibrary {
    let aliases = extract_module_alias_map(arena, diagnostics);
    if aliases.is_empty() {
        return ProviderLibrary::empty();
    }

    let Some(reg) = registry else {
        for decl in aliases.values() {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!(
                        "cannot compile provider module `{}` without a loaded ContractRegistry",
                        decl.source
                    ),
                )
                .with_span(decl.span),
            );
        }
        return ProviderLibrary::empty();
    };

    let mut loaded: Vec<(String, Arc<CompiledProvider>)> = Vec::with_capacity(aliases.len());
    let mut next_file_id: u32 = 1;
    // Only identical aliases of the same immutable mounted source can share
    // a successful compilation. The first validates it. The last supplies
    // the original FileId for every span retained by ProviderLibrary.
    let mut repeats = BTreeMap::new();
    let mut shared_aliases = BTreeMap::new();
    if aliases.len() > 2 {
        for (alias, decl) in &aliases {
            if let Some((pin, _)) = decl.sha256
                && options.get_module(&decl.source).is_some()
            {
                let version = decl.version.as_ref().map(|(version, _)| version.as_str());
                repeats.insert((decl.source.as_str(), pin, version), (alias, false));
            }
        }
    }

    for (alias, decl) in &aliases {
        if let CachedProviderOutcome::Hit(maybe_compiled) = try_load_cached_provider(
            alias.as_str(),
            decl,
            reg,
            options,
            module_cache,
            trusted_registry_digest,
            diagnostics,
        ) {
            if let Some(compiled) = maybe_compiled {
                loaded.push((String::from(alias.as_str()), compiled));
            }
            continue;
        }

        let Some((source_text, pinned_sha)) =
            verified_provider_source(alias, decl, options, diagnostics)
        else {
            continue;
        };

        let file_id = FileId(next_file_id);
        next_file_id = next_file_id.saturating_add(1);
        let version = decl.version.as_ref().map(|(version, _)| version.as_str());
        let repeat = repeats.get_mut(&(decl.source.as_str(), pinned_sha, version));
        if let Some((last, true)) = repeat.as_deref()
            && *last != alias
        {
            if !alias.is_empty() {
                shared_aliases.insert(
                    String::from(alias.as_str()),
                    String::from(decl.source.as_str()),
                );
            }
            continue;
        }
        if let Some(compiled) = compile_uncached_provider_module(
            alias.as_str(),
            decl,
            file_id,
            source_text,
            pinned_sha,
            reg,
            diagnostics,
        ) {
            if let Some((_, compiled_once)) = repeat {
                *compiled_once = true;
            }
            loaded.push((String::from(alias.as_str()), compiled));
        }
    }

    ProviderLibrary::from_shared_modules_with_aliases(loaded, shared_aliases)
}

fn verified_provider_source(
    alias: &str,
    decl: &ModuleAliasDecl,
    options: &CompileOptions,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, B256)> {
    let Some((pinned_sha, sha_span)) = decl.sha256 else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2011,
                format!("`module \"{alias}\"` requires a `sha256` content pin"),
            )
            .with_span(decl.span),
        );
        return None;
    };

    let source_text = read_provider_source(decl, options, diagnostics)?;

    let actual_sha = B256::from(<[u8; 32]>::from(Sha256::digest(source_text.as_bytes())));
    if actual_sha != pinned_sha {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2011,
                format!(
                    "module `{alias}` (`{}`) SHA-256 mismatch: expected {pinned_sha}, computed {actual_sha}",
                    decl.source
                ),
            )
            .with_span(sha_span),
        );
        return None;
    }

    Some((source_text, pinned_sha))
}

fn read_provider_source(
    decl: &ModuleAliasDecl,
    options: &CompileOptions,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<String> {
    if let Some(in_mem) = options.get_module(decl.source.as_str()) {
        return Some(String::from(in_mem));
    }
    if options.module_resolution == ModuleResolutionPolicy::RegistryOnly {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8001,
                format!(
                    "unregistered provider module `{}` rejected under RegistryOnly policy",
                    decl.source
                ),
            )
            .with_span(decl.source_span),
        );
        return None;
    }
    let Some(base_dir) = options.contracts_dir.as_deref() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8001,
                format!(
                    "cannot read provider module `{}` from filesystem without `contracts_dir` confinement",
                    decl.source
                ),
            )
            .with_span(decl.source_span),
        );
        return None;
    };
    match read_confined_regular_file_bytes(Some(base_dir), decl.source.as_str()) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => Some(text),
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E8003,
                        format!(
                            "provider module `{}` is not valid UTF-8: {err}",
                            decl.source
                        ),
                    )
                    .with_span(decl.source_span),
                );
                None
            }
        },
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!("failed to read provider module `{}`: {err}", decl.source),
                )
                .with_span(decl.source_span),
            );
            None
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal pass wiring strategy context without wrapping a one-off struct"
)]
fn compile_positions(
    arena: &AstArena,
    workspace: Option<&V2Workspace>,
    accounts: &BTreeMap<String, CompiledAccount>,
    providers: &ProviderLibrary,
    env: &StrategyEnv,
    decimals_map: &AssetDecimalsMap,
    used_chains_by_account: &mut BTreeMap<String, BTreeSet<Chain>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<ResourceAddress, DesiredResource> {
    let mut resources: BTreeMap<ResourceAddress, DesiredResource> = BTreeMap::new();
    let mut seen_names: BTreeMap<String, SourceSpan> = BTreeMap::new();
    let mut strategy_holder: Option<(String, SourceSpan)> = None;

    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::Position)
    {
        // Schema 1.x positions without `type` were already refused with E1203.
        if arena.find_attr(block, "type").is_none() {
            continue;
        }
        let Some((name, label_span)) = single_label(arena, block) else {
            continue;
        };
        if let Some(&prev) = seen_names.get(name) {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2001, format!("duplicate `position` `{name}`"))
                    .with_span(label_span)
                    .with_label(DiagnosticLabel {
                        span: prev,
                        message: "first declared here".to_owned(),
                        is_primary: false,
                    }),
            );
            continue;
        }
        seen_names.insert(String::from(name), label_span);

        if let Some(fe) = arena.find_attr(block, "for_each") {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1212,
                    "`position.for_each` is not supported in this release",
                )
                .with_span(fe.key_span),
            );
            continue;
        }
        let mut has_reserved_child = false;
        for child in arena.blocks(arena.child_blocks(block.blocks)) {
            if child.kind == BlockKind::Compound {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E1212,
                        "`position.compound` is not supported in this release",
                    )
                    .with_span(child.ident_span),
                );
                has_reserved_child = true;
            }
        }
        if has_reserved_child {
            continue;
        }

        if let Some(res) = compile_one_position(
            arena,
            block,
            name,
            workspace,
            accounts,
            providers,
            env,
            decimals_map,
            &mut strategy_holder,
            used_chains_by_account,
            diagnostics,
        ) {
            let key = ResourceAddress::new(name, None);
            if let Ok(addr) = key {
                resources.insert(addr, res);
            }
        }
    }

    resources
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal single-position compiler carrying shared read-only contexts"
)]
fn compile_one_position(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    workspace: Option<&V2Workspace>,
    accounts: &BTreeMap<String, CompiledAccount>,
    providers: &ProviderLibrary,
    env: &StrategyEnv,
    decimals_map: &AssetDecimalsMap,
    strategy_holder: &mut Option<(String, SourceSpan)>,
    used_chains_by_account: &mut BTreeMap<String, BTreeSet<Chain>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<DesiredResource> {
    let address = match ResourceAddress::new(name, None) {
        Ok(addr) => addr,
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2002, err.to_string()).with_span(block.ident_span),
            );
            return None;
        }
    };

    let compiled_res = resolve_position_type(arena, block, providers, diagnostics)?;
    let spec = compiled_res.spec();

    let (chain, chain_span) = resolve_position_chain(arena, block, name, diagnostics)?;
    if !spec.chains.contains(&chain) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2107,
                format!(
                    "resource `{}` is not available on chain `{}`",
                    spec.type_ref.resource,
                    chain.slug()
                ),
            )
            .with_span(chain_span),
        );
        return None;
    }

    let (account_name, account_span) =
        resolve_position_account(arena, block, name, workspace, accounts, diagnostics)?;
    if let Some(acc) = accounts.get(account_name.as_str())
        && let Some(explicit) = &acc.explicit_chains
        && !explicit.contains(&chain)
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2109,
                format!(
                    "account `{account_name}` does not operate on chain `{}`",
                    chain.slug()
                ),
            )
            .with_span(chain_span),
        );
        return None;
    }

    // DD-41: Every position in a strategy must resolve to one single holder account.
    if !record_single_holder(
        name,
        &account_name,
        account_span,
        strategy_holder,
        diagnostics,
    ) {
        return None;
    }

    used_chains_by_account
        .entry(String::from(account_name.as_str()))
        .or_default()
        .insert(chain);

    let initial = match compile_initial_funding(
        arena,
        block,
        name,
        chain,
        spec.initial,
        env,
        decimals_map,
        diagnostics,
    ) {
        InitialResult::None => None,
        InitialResult::Some(funding) => Some(funding),
        InitialResult::Invalid => return None,
    };

    let (attrs, quantity_decimals) = compile_position_attrs(
        arena,
        block,
        name,
        chain,
        compiled_res,
        env,
        decimals_map,
        diagnostics,
    )?;

    let type_ref = ResourceTypeRef {
        module_source: String::from(spec.type_ref.module_source.as_str()),
        module_sha256: spec.type_ref.module_sha256,
        resource: String::from(spec.type_ref.resource.as_str()),
    };

    Some(DesiredResource {
        address,
        type_ref,
        chain,
        account: account_name,
        attrs,
        quantity_decimals,
        initial,
    })
}

fn record_single_holder(
    pos_name: &str,
    account_name: &str,
    account_span: SourceSpan,
    strategy_holder: &mut Option<(String, SourceSpan)>,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if let Some((first_holder, first_span)) = strategy_holder {
        if first_holder != account_name {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1208,
                    format!(
                        "position `{pos_name}` uses holder account `{account_name}`, but this strategy already uses `{first_holder}` (one holder per strategy)"
                    ),
                )
                .with_span(account_span)
                .with_label(DiagnosticLabel {
                    span: *first_span,
                    message: format!("holder `{first_holder}` first used here"),
                    is_primary: false,
                }),
            );
            return false;
        }
    } else {
        *strategy_holder = Some((String::from(account_name), account_span));
    }
    true
}

fn resolve_position_type<'a>(
    arena: &AstArena,
    block: &BlockNode,
    providers: &'a ProviderLibrary,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<&'a CompiledResource> {
    let type_attr = arena.find_attr(block, "type")?;
    let expr = arena.get_expr(type_attr.value)?;
    if let ExprKind::Traversal { root, ops } = expr.kind
        && let Some(root_expr) = arena.get_expr(root)
        && let ExprKind::Var(mod_sym) = root_expr.kind
        && let Some(mod_alias) = arena.resolve(mod_sym)
        && let [step] = arena.traversal_ops(ops)
        && let TraversalOpKind::GetAttr(res_sym) = step.kind
        && let Some(res_name) = arena.resolve(res_sym)
    {
        if let Some(res) = providers.resource_by_alias(mod_alias, res_name) {
            return Some(res);
        }
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2100,
                format!("unknown resource type `{mod_alias}.{res_name}`"),
            )
            .with_span(expr.span),
        );
        return None;
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2100,
            "`position.type` must be `<module_alias>.<resource>`",
        )
        .with_span(expr.span),
    );
    None
}

fn resolve_position_chain(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(Chain, SourceSpan)> {
    let Some(attr) = arena.find_attr(block, "chain") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`position \"{name}\"` requires `chain`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let (raw, span) = expect_string_lit(arena, attr.value, attr.span, "chain", diagnostics)?;
    let Ok(chain) = Chain::from_slug(raw) else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E2108, format!("unsupported chain `{raw}`")).with_span(span),
        );
        return None;
    };
    Some((chain, span))
}

fn resolve_position_account(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    workspace: Option<&V2Workspace>,
    accounts: &BTreeMap<String, CompiledAccount>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, SourceSpan)> {
    let (acc_name, span) = if let Some(attr) = arena.find_attr(block, "account") {
        let (n, sp) = resolve_account_ref(arena, attr.value, attr.span, diagnostics)?;
        (String::from(n), sp)
    } else if let Some(default_name) = workspace.and_then(|w| w.default_account.as_deref()) {
        (String::from(default_name), block.ident_span)
    } else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2102,
                format!(
                    "`position \"{name}\"` has no `account` and `workspace.account` is not set"
                ),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    if !accounts.contains_key(acc_name.as_str()) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2102,
                format!("position `{name}` references unknown account `{acc_name}`"),
            )
            .with_span(span),
        );
        return None;
    }
    Some((acc_name, span))
}

enum InitialResult {
    None,
    Some(InitialFunding),
    Invalid,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper validating initial funding block"
)]
fn compile_initial_funding(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    chain: Chain,
    policy: InitialPolicy,
    env: &StrategyEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> InitialResult {
    let Some(attr) = arena.find_attr(block, "initial") else {
        return InitialResult::None;
    };
    if policy == InitialPolicy::Refused {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1207,
                format!("position `{name}` sets `initial`, but its resource schema does not accept `initial`"),
            )
            .with_span(attr.key_span),
        );
        return InitialResult::Invalid;
    }
    let Some(funding) =
        parse_initial_object(arena, attr.value, chain, env, decimals_map, diagnostics)
    else {
        return InitialResult::Invalid;
    };
    InitialResult::Some(funding)
}

fn parse_initial_object(
    arena: &AstArena,
    expr_id: ExprId,
    chain: Chain,
    env: &StrategyEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<InitialFunding> {
    let expr = arena.get_expr(expr_id)?;
    let ExprKind::Object(entries) = expr.kind else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1207,
                "`initial` must be an object `{ asset = asset.<name>, amount = \"...\" }`",
            )
            .with_span(expr.span),
        );
        return None;
    };
    let mut asset_expr: Option<ExprId> = None;
    let mut amount_expr: Option<ExprId> = None;
    for entry in arena.object_entries(entries) {
        let key = match entry.key {
            ObjectKeyKind::Ident(sym) => arena.resolve(sym),
            ObjectKeyKind::Expr(k) => arena.get_expr(k).and_then(|e| match e.kind {
                ExprKind::String(sym) => arena.resolve(sym),
                _ => None,
            }),
        };
        match key {
            Some("asset") => asset_expr = Some(entry.value),
            Some("amount") => amount_expr = Some(entry.value),
            Some(other) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E1207,
                        format!("unknown field `{other}` in `initial`"),
                    )
                    .with_span(entry.key_span),
                );
                return None;
            }
            None => {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E1207, "invalid field key in `initial`")
                        .with_span(entry.key_span),
                );
                return None;
            }
        }
    }
    let (Some(a_id), Some(amt_id)) = (asset_expr, amount_expr) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1207,
                "`initial` requires both `asset` and `amount`",
            )
            .with_span(expr.span),
        );
        return None;
    };
    let ConstValue::AssetRef {
        asset_id: asset, ..
    } = eval_const(arena, a_id, env, diagnostics)?
    else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1207,
                "`initial.asset` must reference a declared `asset.<name>`",
            )
            .with_span(expr.span),
        );
        return None;
    };
    if asset.chain != chain {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1207,
                format!(
                    "`initial.asset` `{asset}` is on `{}` instead of position chain `{}`",
                    asset.chain.slug(),
                    chain.slug()
                ),
            )
            .with_span(expr.span),
        );
        return None;
    }
    let amount = parse_asset_amount(
        arena,
        amt_id,
        expr.span,
        asset,
        env,
        decimals_map,
        diagnostics,
    )?;
    Some(InitialFunding { asset, amount })
}

type CompiledAttrs = (BTreeMap<AttrName, AttrValue>, BTreeMap<AttrName, u8>);

fn collect_declared_position_attrs<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    pos_name: &str,
    resource: &CompiledResource,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Vec<(&'a str, ExprId, SourceSpan)>> {
    let spec = resource.spec();
    let mut had_error = false;
    let mut declared: Vec<(&str, ExprId, SourceSpan)> = Vec::new();
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();

    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let Some(key) = arena.resolve(attr.key) else {
            continue;
        };
        if matches!(key, "type" | "chain" | "account" | "initial" | "for_each") {
            continue;
        }
        if !seen_keys.insert(key) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2001,
                    format!("duplicate attribute `{key}` on position `{pos_name}`"),
                )
                .with_span(attr.key_span),
            );
            had_error = true;
            continue;
        }
        let Ok(attr_name) = AttrName::new(key) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1205,
                    format!("unknown attribute `{key}` on position `{pos_name}`"),
                )
                .with_span(attr.key_span),
            );
            had_error = true;
            continue;
        };
        let Some(attr_spec) = spec.attrs.get(&attr_name) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1205,
                    format!(
                        "unknown attribute `{key}` for resource `{}`",
                        spec.type_ref.resource
                    ),
                )
                .with_span(attr.key_span),
            );
            had_error = true;
            continue;
        };
        if attr_spec.role == AttrRole::Policy {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1204,
                    format!(
                        "attribute `{key}` on `{}` is policy-owned (`role = \"policy\"`) and cannot be set literally",
                        spec.type_ref.resource
                    ),
                )
                .with_span(attr.key_span),
            );
            had_error = true;
            continue;
        }
        declared.push((key, attr.value, attr.span));
    }

    for (attr_name, attr_spec) in &spec.attrs {
        if attr_spec.required
            && attr_spec.role != AttrRole::Policy
            && !seen_keys.contains(attr_name.as_str())
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1206,
                    format!(
                        "position `{pos_name}` is missing required attribute `{attr_name}` of `{}`",
                        spec.type_ref.resource
                    ),
                )
                .with_span(block.ident_span),
            );
            had_error = true;
        }
    }

    if had_error { None } else { Some(declared) }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper compiling and typechecking position schema attributes"
)]
fn compile_position_attrs(
    arena: &AstArena,
    block: &BlockNode,
    pos_name: &str,
    chain: Chain,
    resource: &CompiledResource,
    env: &StrategyEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<CompiledAttrs> {
    let declared = collect_declared_position_attrs(arena, block, pos_name, resource, diagnostics)?;
    let fields = &resource.header.fields;
    let mut had_error = false;
    let mut attrs: BTreeMap<AttrName, AttrValue> = BTreeMap::new();
    let mut quantity_decimals: BTreeMap<AttrName, u8> = BTreeMap::new();
    let mut resolved_assets: BTreeMap<String, AssetId> = BTreeMap::new();

    for &(key, expr_id, span) in &declared {
        let Some(field) = fields.get(key) else {
            continue;
        };
        if matches!(field, SchemaField::Quantity { .. }) {
            continue;
        }
        let Some(val) =
            compile_non_quantity_attr(arena, key, expr_id, span, chain, field, env, diagnostics)
        else {
            had_error = true;
            continue;
        };
        if let AttrValue::Asset(id) = &val {
            resolved_assets.insert(String::from(key), *id);
        }
        if let Ok(attr_name) = AttrName::new(key) {
            attrs.insert(attr_name, val);
        }
    }

    for &(key, expr_id, span) in &declared {
        let Some(SchemaField::Quantity { asset, unit }) = fields.get(key) else {
            continue;
        };
        let Some((qty, dec)) = compile_quantity_attr(
            arena,
            key,
            expr_id,
            span,
            asset.as_ref(),
            *unit,
            &resolved_assets,
            env,
            decimals_map,
            diagnostics,
        ) else {
            had_error = true;
            continue;
        };
        if let Ok(attr_name) = AttrName::new(key) {
            attrs.insert(attr_name, AttrValue::Quantity(qty));
            if let Some(d) = dec
                && let Ok(dec_key) = AttrName::new(key)
            {
                quantity_decimals.insert(dec_key, d);
            }
        }
    }

    if had_error {
        return None;
    }

    Some((attrs, quantity_decimals))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal typed attribute compiler"
)]
fn compile_non_quantity_attr(
    arena: &AstArena,
    key: &str,
    expr_id: ExprId,
    span: SourceSpan,
    chain: Chain,
    field: &SchemaField,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AttrValue> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    match field {
        SchemaField::Asset => {
            let ConstValue::AssetRef { asset_id: id, .. } = val else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("attribute `{key}` expects an `asset.<name>` reference"),
                    )
                    .with_span(span),
                );
                return None;
            };
            if id.chain != chain {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3020,
                        format!(
                            "attribute `{key}` asset `{id}` is on `{}` instead of position chain `{}`",
                            id.chain.slug(),
                            chain.slug()
                        ),
                    )
                    .with_span(span),
                );
                return None;
            }
            Some(AttrValue::Asset(id))
        }
        SchemaField::Address => {
            let ConstValue::String(raw) = val else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("attribute `{key}` expects an EVM address string"),
                    )
                    .with_span(span),
                );
                return None;
            };
            let addr = parse_v2_address(&raw, span, diagnostics)?;
            Some(AttrValue::Address(addr))
        }
        SchemaField::Flag => {
            let ConstValue::Bool(flag) = val else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("attribute `{key}` expects a boolean"),
                    )
                    .with_span(span),
                );
                return None;
            };
            Some(AttrValue::Flag(flag))
        }
        SchemaField::Enum(choices) => {
            let ConstValue::String(s) = val else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("attribute `{key}` expects a string enum value"),
                    )
                    .with_span(span),
                );
                return None;
            };
            if !choices.contains(s.as_str()) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("invalid value `{s}` for enum attribute `{key}`"),
                    )
                    .with_span(span),
                );
                return None;
            }
            Some(AttrValue::Enum(s))
        }
        SchemaField::PoolKey => {
            compile_pool_key_attr(arena, key, expr_id, span, chain, env, diagnostics)
        }
        SchemaField::TickRange => {
            compile_tick_range_attr(arena, key, expr_id, span, env, diagnostics)
        }
        SchemaField::Quantity { .. } => None,
    }
}

fn push_e3107(diagnostics: &mut DiagnosticEnvelope, span: SourceSpan, msg: impl Into<String>) {
    diagnostics.push(Diagnostic::new(DiagCode::E3107, msg.into()).with_span(span));
}

fn compile_pool_key_attr(
    arena: &AstArena,
    key: &str,
    expr_id: ExprId,
    span: SourceSpan,
    chain: Chain,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AttrValue> {
    let expr = arena.get_expr(expr_id)?;
    let ExprKind::Object(entries) = expr.kind else {
        push_e3107(
            diagnostics,
            span,
            format!(
                "attribute `{key}` expects a pool_key object `{{ token0 = asset.<a0>, token1 = asset.<a1>, tick_spacing = <int> }}`"
            ),
        );
        return None;
    };
    let (mut token0_id, mut token1_id, mut spacing_id) = (None, None, None);
    for entry in arena.object_entries(entries) {
        let field_name = match entry.key {
            ObjectKeyKind::Ident(sym) => arena.resolve(sym),
            ObjectKeyKind::Expr(k) => arena.get_expr(k).and_then(|e| match e.kind {
                ExprKind::String(sym) => arena.resolve(sym),
                _ => None,
            }),
        };
        match field_name {
            Some("token0") => token0_id = Some(entry.value),
            Some("token1") => token1_id = Some(entry.value),
            Some("tick_spacing") => spacing_id = Some(entry.value),
            Some(other) => {
                push_e3107(
                    diagnostics,
                    entry.key_span,
                    format!("unknown field `{other}` in pool_key attribute `{key}`"),
                );
                return None;
            }
            None => {
                push_e3107(diagnostics, entry.key_span, "invalid field key in pool_key");
                return None;
            }
        }
    }
    let (Some(tok0_expr), Some(tok1_expr), Some(spacing_expr)) = (token0_id, token1_id, spacing_id)
    else {
        push_e3107(
            diagnostics,
            span,
            format!("pool_key attribute `{key}` requires `token0`, `token1`, and `tick_spacing`"),
        );
        return None;
    };
    let token0 =
        resolve_erc20_pool_token(arena, tok0_expr, span, chain, "token0", env, diagnostics)?;
    let token1 =
        resolve_erc20_pool_token(arena, tok1_expr, span, chain, "token1", env, diagnostics)?;
    if token0 == token1 {
        push_e3107(
            diagnostics,
            span,
            format!(
                "pool_key attribute `{key}` cannot use the same token for `token0` and `token1`"
            ),
        );
        return None;
    }
    if token0 > token1 {
        push_e3107(
            diagnostics,
            span,
            format!(
                "pool_key attribute `{key}` requires canonical address order (`token0 < token1`)"
            ),
        );
        return None;
    }
    let tick_spacing = eval_i32_field(arena, spacing_expr, span, "tick_spacing", env, diagnostics)?;
    if tick_spacing <= 0 || tick_spacing > 8_388_607 {
        push_e3107(
            diagnostics,
            span,
            format!("`tick_spacing` in `{key}` must be a positive int24, got {tick_spacing}"),
        );
        return None;
    }
    Some(AttrValue::PoolKey {
        token0,
        token1,
        tick_spacing,
    })
}

fn resolve_erc20_pool_token(
    arena: &AstArena,
    expr_id: ExprId,
    span: SourceSpan,
    chain: Chain,
    field: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Address> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    let ConstValue::AssetRef { asset_id, .. } = val else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3107,
                format!("pool_key `{field}` must reference an `asset.<name>`"),
            )
            .with_span(span),
        );
        return None;
    };
    if asset_id.chain != chain {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3020,
                format!(
                    "pool_key `{field}` asset `{asset_id}` is on `{}` instead of position chain `{}`",
                    asset_id.chain.slug(),
                    chain.slug()
                ),
            )
            .with_span(span),
        );
        return None;
    }
    match asset_id.kind {
        AssetKind::Erc20(addr) => Some(addr),
        AssetKind::Native => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3107,
                    format!("pool_key `{field}` must be an ERC-20 token, not native asset"),
                )
                .with_span(span),
            );
            None
        }
    }
}

fn compile_tick_range_attr(
    arena: &AstArena,
    key: &str,
    expr_id: ExprId,
    span: SourceSpan,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AttrValue> {
    let expr = arena.get_expr(expr_id)?;
    let ExprKind::Object(entries) = expr.kind else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3107,
                format!("attribute `{key}` expects a tick_range object `{{ lower = <int>, upper = <int> }}`"),
            )
            .with_span(span),
        );
        return None;
    };
    let mut lower_id: Option<ExprId> = None;
    let mut upper_id: Option<ExprId> = None;
    for entry in arena.object_entries(entries) {
        let field_name = match entry.key {
            ObjectKeyKind::Ident(sym) => arena.resolve(sym),
            ObjectKeyKind::Expr(k) => arena.get_expr(k).and_then(|e| match e.kind {
                ExprKind::String(sym) => arena.resolve(sym),
                _ => None,
            }),
        };
        match field_name {
            Some("lower") => lower_id = Some(entry.value),
            Some("upper") => upper_id = Some(entry.value),
            Some(other) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("unknown field `{other}` in tick_range attribute `{key}`"),
                    )
                    .with_span(entry.key_span),
                );
                return None;
            }
            None => {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E3107, "invalid field key in tick_range")
                        .with_span(entry.key_span),
                );
                return None;
            }
        }
    }
    let (Some(lo_id), Some(hi_id)) = (lower_id, upper_id) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3107,
                format!("tick_range attribute `{key}` requires both `lower` and `upper`"),
            )
            .with_span(span),
        );
        return None;
    };
    let lower = eval_i32_field(arena, lo_id, span, "lower", env, diagnostics)?;
    let upper = eval_i32_field(arena, hi_id, span, "upper", env, diagnostics)?;
    if lower >= upper || lower < -8_388_608 || upper > 8_388_607 {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3107,
                format!(
                    "tick_range attribute `{key}` requires int24 bounds with `lower < upper`, got [{lower}, {upper}]"
                ),
            )
            .with_span(span),
        );
        return None;
    }
    Some(AttrValue::TickRange { lower, upper })
}

fn eval_i32_field(
    arena: &AstArena,
    expr_id: ExprId,
    span: SourceSpan,
    field: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<i32> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    let parsed = match val {
        ConstValue::Int256(n) => i32::try_from(n).ok(),
        ConstValue::Uint256(u) => i32::try_from(u).ok(),
        _ => None,
    };
    if let Some(v) = parsed {
        return Some(v);
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3107,
            format!("field `{field}` must be an integer fitting in int24"),
        )
        .with_span(span),
    );
    None
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal quantity attribute compiler resolving denomination decimals"
)]
fn compile_quantity_attr(
    arena: &AstArena,
    key: &str,
    expr_id: ExprId,
    span: SourceSpan,
    denom_attr: Option<&AttrName>,
    unit: QuantityUnit,
    resolved_assets: &BTreeMap<String, AssetId>,
    env: &StrategyEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(U256, Option<u8>)> {
    match unit {
        QuantityUnit::Asset => {
            let Some(denom_name) = denom_attr else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("quantity attribute `{key}` has no denomination asset"),
                    )
                    .with_span(span),
                );
                return None;
            };
            let Some(&expected_asset) = resolved_assets.get(denom_name.as_str()) else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!(
                            "quantity attribute `{key}` depends on asset attribute `{denom_name}`"
                        ),
                    )
                    .with_span(span),
                );
                return None;
            };
            let amount = parse_asset_amount(
                arena,
                expr_id,
                span,
                expected_asset,
                env,
                decimals_map,
                diagnostics,
            )?;
            let dec = asset_decimals(decimals_map, &expected_asset);
            Some((amount, dec))
        }
        QuantityUnit::Shares | QuantityUnit::Liquidity => {
            let val = eval_const(arena, expr_id, env, diagnostics)?;
            match val {
                ConstValue::Uint256(u) => Some((u, None)),
                ConstValue::Int256(n) => {
                    if !n.is_negative() {
                        return Some((n.into_raw(), None));
                    }
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3107,
                            format!("quantity attribute `{key}` cannot be negative"),
                        )
                        .with_span(span),
                    );
                    None
                }
                ConstValue::String(raw)
                    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    match U256::from_str_radix(&raw, 10) {
                        Ok(u) => Some((u, None)),
                        Err(err) => {
                            diagnostics.push(
                                Diagnostic::new(
                                    DiagCode::E3107,
                                    format!("invalid integer quantity `{raw}`: {err}"),
                                )
                                .with_span(span),
                            );
                            None
                        }
                    }
                }
                _ => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3107,
                            format!(
                                "attribute `{key}` expects an integer share/liquidity quantity"
                            ),
                        )
                        .with_span(span),
                    );
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source;
    use std::fmt::Write as _;

    #[test]
    fn shared_provider_preserves_aliases_and_last_source_spans() {
        let source = r#"
protocol "sample" {
    version = "2.0.0"
    chains = ["base"]
}
resource "unit" {
    identity = "derived"
    chains = ["base"]
    schema {
        token = { type = "asset", role = "identity" }
    }
    observe {
        present = true
        state {}
    }
}
"#;
        let registry = ContractRegistry::from_in_memory(
            r#"{"schema_version":"1.0.0","hash_algorithm":"sha256","codehash_algorithm":"keccak256","verification_policy":"rpc-only-codehash-plus-sourcify-abi","verified_blocks":{},"standards":[],"contracts":[]}"#,
            &BTreeMap::new(),
        ).expect("empty registry");
        let path = "protocols/sample/provider.hcl";
        let options = CompileOptions {
            modules: BTreeMap::from([(String::from(path), String::from(source))]),
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            ..CompileOptions::default()
        };
        let pin = hex::encode(Sha256::digest(source));
        let mut input = String::new();
        for alias in ["a", "b", "c", "d"] {
            write!(
                input,
                r#"module "{alias}" {{
  source = "{path}"
  sha256 = "sha256:{pin}"
  version = "2.0.0"
}}
"#
            )
            .expect("write alias");
        }
        for (text, error) in [
            (input.replacen("2.0.0", "3.0.0", 1), Some(DiagCode::E2106)),
            (
                input.replacen(&pin, &"00".repeat(32), 1),
                Some(DiagCode::E2011),
            ),
            (input, None),
        ] {
            let file = SourceFile::new(FileId(0), "strategy.hcl", text).expect("source");
            let mut parsed = parse_source(&file);
            let library = load_provider_library(
                &parsed.arena,
                Some(&registry),
                &options,
                None,
                None,
                &mut parsed.diagnostics,
            );
            assert_eq!(
                parsed
                    .diagnostics
                    .diagnostics
                    .iter()
                    .map(|diag| diag.code)
                    .collect::<Vec<_>>(),
                error.into_iter().collect::<Vec<_>>(),
                "{:?}",
                parsed.diagnostics
            );
            assert_eq!(library.module_hashes().len(), 1);
            let expected_id = if error == Some(DiagCode::E2011) {
                FileId(3)
            } else {
                FileId(4)
            };
            for alias in ["b", "c", "d"] {
                let observation = library
                    .resource_by_alias(alias, "unit")
                    .expect("resource")
                    .observation(Chain::Base)
                    .expect("base");
                assert_eq!(observation.present.span.file_id, expected_id);
            }
        }
    }
}
