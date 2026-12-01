//! Schema dispatch and the schema 2.0.0 strategy pass list (design §2.3, §5.1).
//!
//! [`compile_any`] reads `workspace.schema_version` before anything else: the string literal
//! `"2.0.0"` in the file's first top-level workspace selects the desired-state pass list below;
//! anything else goes to today's schema 1.x compiler, which refuses every version it evaluates that
//! is not `1.x`. A desired-state construct in a schema 1.x file, a schema 1.x position in a schema
//! 2.0.0 file, or a version that is neither is `E1203`.
//!
//! The pass list is a skeleton: it checks the block tree of a schema 2.0.0 strategy and refuses
//! the file with `E1212` until the strategy passes land, so no caller ever receives a strategy
//! that was only partly compiled.

#![deny(clippy::arithmetic_side_effects)]

use core::convert::Infallible;

use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, SourceFile, SourceSpan,
};
use hpm_registry::ContractRegistry;

use crate::ast::{AstArena, BlockKind, BlockNode, ExprKind};
use crate::compiler::{CompileOptions, CompileOutcome, CompiledProgram, compile_parsed};
use crate::parser::{ParseOutput, parse_source};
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
    V2(CompiledStrategy),
}

/// A compiled schema 2.0.0 strategy.
///
/// Uninhabited until the strategy passes land and give it the desired state, the provider library
/// and the program digest (design §5.1). Until then the pass list refuses every schema 2.0.0 file
/// with `E1212`, so no value of this type can exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledStrategy {
    never: Infallible,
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

    /// The schema 1.x view of a schema 2.0.0 outcome, for [`crate::compile_source`]: the file
    /// keeps its diagnostics and has no program.
    pub(crate) fn into_v1_outcome(self) -> CompileOutcome {
        let program = match self.file {
            Some(CompiledFile::V1(program)) => Some(*program),
            Some(CompiledFile::V2(strategy)) => match strategy.never {},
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
    match SchemaGeneration::of(&parsed.arena) {
        SchemaGeneration::V1 => compile_parsed(parsed, registry, options).into(),
        SchemaGeneration::V2 { version_span } => compile_v2(parsed, version_span),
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

/// The schema 2.0.0 strategy pass list. A skeleton: block structure, schema 1.x positions, then
/// `E1212` at the schema version for everything the strategy passes will compile.
pub(crate) fn compile_v2(parsed: ParseOutput, version_span: SourceSpan) -> CompileOutcomeAny {
    let ParseOutput {
        arena,
        mut diagnostics,
    } = parsed;
    check_block_tree(&arena, FileKind::Strategy, &mut diagnostics);
    refuse_v1_positions(&arena, &mut diagnostics);
    diagnostics.push(strategy_passes_reserved(version_span));
    diagnostics.sort_canonical();
    CompileOutcomeAny {
        file: None,
        diagnostics,
    }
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

/// `E1212`: the strategy passes (accounts, mandates, positions, policies, providers) are not in
/// this release, so a schema 2.0.0 strategy is checked and then refused.
fn strategy_passes_reserved(span: SourceSpan) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E1212,
        "compiling a schema 2.0.0 strategy is not supported in this release",
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: "the desired-state compiler checks this file's blocks only".to_owned(),
        is_primary: true,
    })
    .with_help(
        "this release checks the block structure of a schema 2.0.0 strategy; keep strategies you \
         plan or execute on schema 1.x",
    )
}

/// The schema 1.x compiler's refusal of a block only another file kind or schema accepts: `E1203`
/// for a desired-state construct (`account`, `recipient`, `policy`, a `position` with `type`, a
/// mandate's `outflow_cap`) and `E1211` for a provider block.
///
/// The match lists every kind, so a kind added later is refused or claimed here explicitly and the
/// schema 1.x compiler never ignores it silently.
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
        // Desired-state blocks. The nested ones never resolve at the top of a file; if one ever
        // reaches this match it is refused all the same.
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
        // Provider blocks, top-level and nested.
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
        // The schema 1.x compiler's own kinds.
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

/// Refuses any nested `compound` block anywhere inside a schema 1.x AST (including inside
/// `position` blocks at any depth or inside unexpanded `template` bodies) with `E1203`
/// (design §1.5 R5-14 / PR-14 erratum).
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

/// `E1203` for a `schema_version` the schema 1.x compiler evaluated (design §2.3): only a `1.x`
/// version is schema 1.x. A `"2.0.0"` that reaches it was not the string literal of the file's
/// first top-level `workspace` (an expression, a later block, a template), and any other version
/// is not supported. `None` for a `1.x` version.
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
