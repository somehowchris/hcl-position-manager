//! Schema dispatch and the schema 2.0.0 strategy compiler (design §2.3, §3.2, §5.1).
//!
//! [`compile_any`] reads `workspace.schema_version` before anything else: the string literal
//! `"2.0.0"` in the file's first top-level workspace selects the desired-state compiler below;
//! anything else goes to today's schema 1.x compiler, which refuses every version it evaluates that
//! is not `1.x`. A desired-state construct in a schema 1.x file, a schema 1.x position in a schema
//! 2.0.0 file, or a version that is neither is `E1203`.

#![deny(clippy::arithmetic_side_effects)]

mod account;
mod desired;
mod mandate;

use alloy_primitives::B256;
use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, MandateV2, SourceFile, SourceSpan,
};
use hpm_execution_ir::model::DesiredState;
use hpm_registry::ContractRegistry;

use crate::ast::{AstArena, BlockKind, BlockNode, ExprKind};
use crate::compiler::{
    CompileOptions, CompileOutcome, CompiledProgram, compile_parsed_returning_arena,
};
use crate::module_cache::CompiledModuleCache;
use crate::parser::{ParseOutput, parse_source};
use crate::provider::ProviderLibrary;
use crate::schema::{FileKind, check_block_tree, provider_block_in_strategy};

/// The `workspace.schema_version` that selects the desired-state compiler.
pub const DESIRED_STATE_SCHEMA_VERSION: &str = "2.0.0";

/// A compiled strategy of either schema; the CLI and API dispatch on it.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed: one variant per HCL schema generation (design §2.3)"
)]
#[derive(Clone, Debug)]
pub enum CompiledFile {
    /// A schema 1.x program from today's compiler.
    V1(Box<CompiledProgram>),
    /// A schema 2.0.0 desired-state strategy.
    V2(Box<CompiledStrategy>),
}

/// A compiled schema 2.0.0 desired-state strategy (design §5.1).
#[derive(Clone, Debug)]
pub struct CompiledStrategy {
    /// Compiled desired state (`workspace`, `base_currency`, `accounts`, `resources`, `policies`,
    /// `mandates`).
    pub desired: DesiredState,
    /// Order-invariant library of compiled provider modules.
    pub providers: ProviderLibrary,
    /// Canonical `H("hpm.dev/v2/program", desired.digest(), providers.digest())`.
    pub program_digest: B256,
}

impl CompiledStrategy {
    /// Returns the strategy's single plan mandate (DD-50).
    ///
    /// # Errors
    ///
    /// Returns [`DiagCode::E5050`] if `desired.mandates` does not contain exactly one mandate
    /// (for example on a hand-built or deserialised strategy).
    pub fn mandate(&self) -> Result<&MandateV2, DiagCode> {
        let mut iter = self.desired.mandates.values();
        match (iter.next(), iter.next()) {
            (Some(mandate), None) => Ok(mandate),
            _ => Err(DiagCode::E5050),
        }
    }
}

/// Result of [`compile_any`]: the canonically sorted diagnostics, plus `Some(CompiledFile)` iff
/// no error diagnostic was emitted.
#[derive(Clone, Debug)]
pub struct CompileOutcomeAny {
    /// The compiled file when zero error diagnostics were emitted.
    pub file: Option<CompiledFile>,
    /// Complete canonically sorted diagnostics (errors, warnings and notes).
    pub diagnostics: DiagnosticEnvelope,
}

impl CompileOutcomeAny {
    /// Converts into `Result<CompiledFile, DiagnosticEnvelope>`.
    ///
    /// # Errors
    ///
    /// Returns the canonically sorted [`DiagnosticEnvelope`] if any error occurred.
    pub fn into_result(self) -> Result<CompiledFile, DiagnosticEnvelope> {
        self.file.ok_or(self.diagnostics)
    }

    /// The schema 1.x view of a schema 2.0.0 outcome, for [`crate::compile_source`]: a schema 2.0.0
    /// file never yields a v1 `CompiledProgram` and emits `E1203` if it otherwise compiled cleanly.
    pub(crate) fn into_v1_outcome(mut self) -> CompileOutcome {
        let program = match self.file {
            Some(CompiledFile::V1(program)) => Some(*program),
            Some(CompiledFile::V2(_)) => {
                self.diagnostics.push(Diagnostic::new(
                    DiagCode::E1203,
                    "schema 2.0.0 strategy requires `compile_any`, not the schema 1.x `compile_source` entrypoint",
                ));
                self.diagnostics.sort_canonical();
                None
            }
            None => None,
        };
        CompileOutcome {
            program,
            diagnostics: self.diagnostics,
        }
    }
}

impl From<CompileOutcome> for CompileOutcomeAny {
    fn from(outcome: CompileOutcome) -> Self {
        Self {
            file: outcome
                .program
                .map(|program| CompiledFile::V1(Box::new(program))),
            diagnostics: outcome.diagnostics,
        }
    }
}

/// Compiles `source` with the compiler its `workspace.schema_version` selects (design §2.3).
#[must_use]
pub fn compile_any(
    source: &SourceFile,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcomeAny {
    let parsed = parse_source(source);
    compile_any_parsed(parsed, registry, options).0
}

/// Compiles a pre-parsed [`ParseOutput`] with the compiler its `workspace.schema_version` selects
/// and returns the root [`AstArena`] back to the caller with zero cloning, enabling single-parse
/// WASM / IDE pipelines.
#[must_use]
pub fn compile_any_parsed(
    parsed: ParseOutput,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> (CompileOutcomeAny, AstArena) {
    compile_any_parsed_with_cache(parsed, registry, options, None, None)
}

/// Compiles a pre-parsed [`ParseOutput`] using an optional [`CompiledModuleCache`].
///
/// Reuses pre-parsed V1 protocol modules and lazily compiled V2 providers across keystrokes,
/// using `trusted_registry_digest` when supplied for `O(1)` registry binding verification.
#[must_use]
pub fn compile_any_parsed_with_cache(
    parsed: ParseOutput,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
    module_cache: Option<&CompiledModuleCache>,
    trusted_registry_digest: Option<[u8; 32]>,
) -> (CompileOutcomeAny, AstArena) {
    match SchemaGeneration::of(&parsed.arena) {
        SchemaGeneration::V1 => {
            let (outcome, arena) =
                compile_parsed_returning_arena(parsed, registry, options, module_cache);
            (outcome.into(), arena)
        }
        SchemaGeneration::V2 { version_span } => compile_v2_returning_arena(
            parsed,
            version_span,
            registry,
            options,
            module_cache,
            trusted_registry_digest,
        ),
    }
}

/// The compiler a file's declared schema selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SchemaGeneration {
    /// Today's compiler: no `"2.0.0"` literal. The schema 1.x compiler refuses any version it
    /// evaluates that is not `1.x` ([`foreign_schema_version`]).
    V1,
    /// The desired-state compiler: `schema_version = "2.0.0"` at `version_span`.
    V2 { version_span: SourceSpan },
}

impl SchemaGeneration {
    /// Reads the `schema_version` string literal of the file's first `workspace` (or `portfolio`)
    /// block.
    pub(crate) fn of(arena: &AstArena) -> Self {
        let declared = arena
            .blocks(&arena.top_blocks)
            .find(|block| matches!(block.kind, BlockKind::Workspace | BlockKind::Portfolio))
            .and_then(|block| schema_version_literal(arena, block));
        match declared {
            Some((DESIRED_STATE_SCHEMA_VERSION, version_span)) => Self::V2 { version_span },
            _ => Self::V1,
        }
    }
}

/// The `schema_version` of a workspace block when it is a plain string literal, and its span.
fn schema_version_literal<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> Option<(&'a str, SourceSpan)> {
    let attr = arena.find_attr(block, "schema_version")?;
    let expr = arena.get_expr(attr.value)?;
    let ExprKind::String(sym) = expr.kind else {
        return None;
    };
    Some((arena.resolve(sym)?, expr.span))
}

/// The schema 2.0.0 strategy compiler pass pipeline (design §3.2, §5.1).
pub(crate) fn compile_v2(
    parsed: ParseOutput,
    version_span: SourceSpan,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcomeAny {
    compile_v2_returning_arena(parsed, version_span, registry, options, None, None).0
}

/// The schema 2.0.0 strategy compiler pass pipeline returning the root [`AstArena`] intact.
pub(crate) fn compile_v2_returning_arena(
    parsed: ParseOutput,
    _version_span: SourceSpan,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
    module_cache: Option<&CompiledModuleCache>,
    trusted_registry_digest: Option<[u8; 32]>,
) -> (CompileOutcomeAny, AstArena) {
    let ParseOutput {
        arena,
        mut diagnostics,
    } = parsed;
    check_block_tree(&arena, FileKind::Strategy, &mut diagnostics);
    refuse_v1_positions(&arena, &mut diagnostics);

    let strategy = desired::compile_desired_strategy(
        &arena,
        registry,
        options,
        module_cache,
        trusted_registry_digest,
        &mut diagnostics,
    );
    diagnostics.sort_canonical();

    let file = if diagnostics.has_errors() {
        None
    } else {
        strategy.map(|s| CompiledFile::V2(Box::new(s)))
    };

    (CompileOutcomeAny { file, diagnostics }, arena)
}

/// `E1203`: a `position` without `type` is a schema 1.x position.
fn refuse_v1_positions(arena: &AstArena, diagnostics: &mut DiagnosticEnvelope) {
    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|block| block.kind == BlockKind::Position)
    {
        if arena.find_attr(block, "type").is_some() {
            continue;
        }
        let name = arena
            .labels(block.labels)
            .first()
            .and_then(|label| arena.resolve(label.value))
            .unwrap_or("<unnamed>");
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1203,
                format!(
                    "position `{name}` has no `type`: a schema 1.x position in a schema 2.0.0 \
                     strategy"
                ),
            )
            .with_span(block.ident_span)
            .with_label(DiagnosticLabel {
                span: block.ident_span,
                message: "schema 1.x position".to_owned(),
                is_primary: true,
            })
            .with_help(
                "declare the end state with `type = <module>.<resource>` and the resource's \
                 attributes, or keep the file on schema 1.x",
            ),
        );
    }
}

/// The schema 1.x compiler's refusal of a block only another file kind or schema accepts: `E1203`
/// for a desired-state construct (`account`, `recipient`, `policy`, a `position` with `type`, a
/// mandate's `outflow_cap`) and `E1211` for a provider block.
pub(crate) fn refuse_in_v1(
    arena: &AstArena,
    block: &BlockNode,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let keyword = arena.resolve(block.ident).unwrap_or("<block>");
    let refusal = match block.kind {
        BlockKind::Position => arena
            .find_attr(block, "type")
            .map(|attr| desired_state_in_v1("a `position` with `type`", attr.key_span)),
        BlockKind::RiskMandate => arena
            .blocks(arena.child_blocks(block.blocks))
            .find(|child| child.kind == BlockKind::OutflowCap)
            .map(|child| desired_state_in_v1("`outflow_cap`", child.ident_span)),
        BlockKind::Account
        | BlockKind::Recipient
        | BlockKind::Policy
        | BlockKind::Compound
        | BlockKind::Trigger
        | BlockKind::Distribute
        | BlockKind::OutflowCap => Some(desired_state_in_v1(
            &format!("`{keyword}`"),
            block.ident_span,
        )),
        BlockKind::Interface
        | BlockKind::Deployment
        | BlockKind::Object
        | BlockKind::Resource
        | BlockKind::Venue
        | BlockKind::Schema
        | BlockKind::Observe
        | BlockKind::ReadV2
        | BlockKind::State
        | BlockKind::Drift
        | BlockKind::Discover
        | BlockKind::Import
        | BlockKind::Refuse
        | BlockKind::Transition
        | BlockKind::Call
        | BlockKind::Bound
        | BlockKind::Precondition
        | BlockKind::Gate
        | BlockKind::Vars
        | BlockKind::Quote
        | BlockKind::YieldsDiscovered
        | BlockKind::Binds
        | BlockKind::Verify
        | BlockKind::Settle
        | BlockKind::Estimate
        | BlockKind::Valuation
        | BlockKind::Eligibility
        | BlockKind::Twap
        | BlockKind::Batch
        | BlockKind::PerLeg
        | BlockKind::Command => Some(provider_block_in_strategy(keyword, block.ident_span)),
        BlockKind::Workspace
        | BlockKind::Portfolio
        | BlockKind::Module
        | BlockKind::Input
        | BlockKind::Var
        | BlockKind::Locals
        | BlockKind::Asset
        | BlockKind::Contract
        | BlockKind::Protocol
        | BlockKind::Discovery
        | BlockKind::Read
        | BlockKind::Template
        | BlockKind::Use
        | BlockKind::Output
        | BlockKind::Action(_)
        | BlockKind::Health
        | BlockKind::Params
        | BlockKind::Facet
        | BlockKind::Unknown(_) => None,
    };
    if let Some(diagnostic) = refusal {
        diagnostics.push(diagnostic);
    }
}

/// Refuses any nested `compound` block anywhere inside a schema 1.x AST with `E1203`.
pub(crate) fn refuse_nested_compounds_in_v1(
    arena: &AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let mut stack: Vec<&BlockNode> = arena
        .top_blocks
        .iter()
        .filter_map(|&id| arena.get_block(id))
        .collect();
    while let Some(block) = stack.pop() {
        for child in arena.blocks(arena.child_blocks(block.blocks)) {
            if child.kind == BlockKind::Compound {
                diagnostics.push(desired_state_in_v1("`compound`", child.ident_span));
            } else {
                stack.push(child);
            }
        }
    }
}

/// `E1203`: `construct` is a schema 2.0.0 construct in a schema 1.x file.
fn desired_state_in_v1(construct: &str, span: SourceSpan) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E1203,
        format!("{construct} is a schema 2.0.0 construct in a schema 1.x file"),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: "only a desired-state strategy accepts this".to_owned(),
        is_primary: true,
    })
    .with_help(select_v2_help())
}

/// How a file selects the desired-state compiler.
fn select_v2_help() -> String {
    format!(
        "a desired-state strategy declares `schema_version = \"{DESIRED_STATE_SCHEMA_VERSION}\"` as \
         a string literal in the file's first top-level `workspace` block"
    )
}

/// `E1203` for a `schema_version` the schema 1.x compiler evaluated (design §2.3).
pub(crate) fn foreign_schema_version(version: &str, span: SourceSpan) -> Option<Diagnostic> {
    if version.starts_with("1.") {
        return None;
    }
    let message = if version == DESIRED_STATE_SCHEMA_VERSION {
        format!(
            "schema version \"{DESIRED_STATE_SCHEMA_VERSION}\" is selected only by a string literal; \
             this workspace was compiled as schema 1.x"
        )
    } else {
        format!(
            "schema version `{version}` is not supported: this release compiles schema 1.x and \
             schema {DESIRED_STATE_SCHEMA_VERSION}"
        )
    };
    Some(
        Diagnostic::new(DiagCode::E1203, message)
            .with_span(span)
            .with_label(DiagnosticLabel {
                span,
                message: "not a schema 1.x version".to_owned(),
                is_primary: true,
            })
            .with_help(select_v2_help()),
    )
}
