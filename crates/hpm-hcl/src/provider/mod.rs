//! Schema-v2 provider declarations and manifest-backed call namespaces.

mod calls;
mod namespaces;
mod observe;
mod resource;

pub use calls::{ProviderCall, ProviderPin};
pub use namespaces::{CallNamespace, ProviderNamespaces};
pub use observe::{ProviderObservation, ProviderRead, ReadRequirement};
pub use resource::{QuantityUnit, ResourceHeader, SchemaField};

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use alloy_primitives::B256;
use hpm_domain::{DiagCode, Diagnostic, DiagnosticEnvelope, SourceFile, SourceSpan};
use hpm_registry::ContractRegistry;
use sha2::{Digest, Sha256};

use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind};
use crate::parser::parse_source;
use crate::schema::{FileKind, check_block_tree};

/// Verified provider declaration and observation pass output.
#[derive(Clone, Debug)]
pub struct ProviderDeclarations {
    /// Source identity pinned by a strategy import.
    pub sha256: B256,
    /// The provider's manifest-backed ABI namespaces.
    pub namespaces: ProviderNamespaces,
    /// Resource schemas keyed by their declared names in the module.
    pub resources: BTreeMap<String, ResourceHeader>,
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
/// This is the declaration pass. Resource schemas and recipes are compiled in later passes
/// before a desired-state strategy may use any of this module's resources.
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
