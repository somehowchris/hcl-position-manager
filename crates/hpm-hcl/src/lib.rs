#![doc = include_str!("../README.md")]

//! Stage 1 HCL2 language frontend, pure typed Stage-0 evaluator, 3-mode contract/ABI resolver,
//! economic-unit & closed-availability typechecker, zero-`dyn` `miette` renderer, and
//! deterministic typed SSA IR emitter (`SPEC-01`).
//!
//! Strictly obeys the Rust Engineering Constitution (`docs/research/skills-and-prior-art/RUST_STANDARDS.md`):
//! - ZERO first-party `dyn` trait objects
//! - Arena-backed flat AST (`AstArena` + `u32` handles + single-buffer `StringPool`)
//! - ZERO `rhai`, ZERO floating-point amounts, ZERO panics / `unwrap` / `expect` / `as` casts
//! - Checked 256-bit math backed by `hpm-kernel`

pub mod abi_shape;
pub mod ast;
pub mod bind;
pub mod compiler;
pub mod contracts;
pub mod eval;
pub mod import;
pub mod intel;
pub mod module_cache;
pub mod observe;
pub mod parser;
pub mod provider;
pub mod recipe;
pub mod render;
pub mod resolve;
pub mod schema;
pub mod template;
pub mod v2;

use hpm_domain::{DiagnosticEnvelope, FileId, SourceFile};
use hpm_registry::ContractRegistry;

pub use ast::{
    ActionKind, AstArena, AttrId, AttrNode, BinaryOpKind, BlockId, BlockKind, BlockNode, ExprId,
    ExprKind, ExprNode, LabelKind, LabelNode, ObjectEntry, ObjectKeyKind, RangeSlice,
    TraversalOpKind, TraversalOpNode, UnaryOpKind,
};
pub use bind::{BindError, BoundLegCoverage, BoundRound, BoundUnit, CallBinder};
pub use compiler::{
    CompileMode, CompileOptions, CompileOutcome, CompiledCallArg, CompiledCallArgValue,
    CompiledContractCall, CompiledOutput, CompiledPosition, CompiledProgram, CompiledProtocol,
    CompiledProtocolDiscovery, ExternalQuotePolicy, ModuleResolutionPolicy, WorkspaceMetadata,
    compile_source,
};
pub use contracts::{
    CallContext, CompiledContract, ContractSource, ResolvedAbiCall, const_value_matches_sol_type,
    const_value_to_dyn_sol_value, ir_type_matches_sol_type, sol_type_to_ir_type,
    typed_value_matches_sol_type,
};
pub use eval::{
    ActionOutputSlot, AssetDef, BUILTIN_SPECS, BuiltinSpec, CompoundMathError, CompoundSweepError,
    CompoundSweepLeg, CompoundSweepMode, CompoundSweepPlan, ConstMapKey, ConstValue,
    DecimalParseError, EvalEnv, EvalPayload, MAX_COMPOUNDS_PER_YEAR, MAX_COMPREHENSION_ITEMS,
    MAX_EXPANDED_NODES, MAX_TEMPLATE_DEPTH, OptimalCompoundResult, TypedValue, compound_apy_bps,
    optimal_compound_cadence, parse_decimal_to_u256, parse_raw_u256, plan_compound_sweep,
    u256_isqrt,
};
pub use import::{ImportVerdict, evaluate_import};
pub use module_cache::CompiledModuleCache;
pub use observe::{ObservationParts, ObservationSession, ObserveError};
pub use parser::{ParseOutput, parse_source, source_file_from_bytes};
pub use provider::{CompiledVenue, VenueFacts};
#[cfg(feature = "fancy-diagnostics")]
pub use render::diagnostic_to_miette_report;
pub use render::{RenderTheme, render_diagnostic, render_envelope};
pub use resolve::{ResolveError, TransitionResolver};
pub use schema::{BLOCK_SCHEMAS, BlockSchemaSpec};
pub use schema::{FileKind, check_block_tree};
pub use template::extract_module_import_sources;
pub use v2::{
    CompileOutcomeAny, CompiledFile, CompiledStrategy, compile_any, compile_any_parsed,
    compile_any_parsed_with_cache,
};

/// Computes the 32-byte BLAKE3 digest of `bytes` (e.g., for document/binding cache keys).
#[must_use]
pub fn blake3_hash_bytes(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Computes a canonical length-delimited 32-byte BLAKE3 digest of a string key/value map
/// with zero intermediate heap allocations.
#[must_use]
pub fn blake3_hash_str_map(map: &std::collections::BTreeMap<String, String>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let count = u64::try_from(map.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for (k, v) in map {
        let k_len = u64::try_from(k.len()).unwrap_or(u64::MAX);
        let v_len = u64::try_from(v.len()).unwrap_or(u64::MAX);
        hasher.update(&k_len.to_le_bytes());
        hasher.update(k.as_bytes());
        hasher.update(&v_len.to_le_bytes());
        hasher.update(v.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Canonical schema version supported by the HCL compiler frontend.
pub const COMPILER_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

/// Convenience entrypoint compiling an in-memory UTF-8 HCL string.
#[must_use]
pub fn compile_str(
    path: impl Into<String>,
    text: impl Into<String>,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcome {
    match SourceFile::new(FileId(0), path, text) {
        Ok(source) => compile_source(&source, registry, options),
        Err(err) => CompileOutcome {
            program: None,
            diagnostics: source_error(&err),
        },
    }
}

/// `E8003`: the in-memory source could not be indexed.
fn source_error(err: &impl core::fmt::Display) -> DiagnosticEnvelope {
    let mut env = DiagnosticEnvelope::new();
    env.push(hpm_domain::Diagnostic::new(
        hpm_domain::DiagCode::E8003,
        err.to_string(),
    ));
    env
}

/// Convenience entrypoint validating raw bytes as UTF-8 (`E8003` on invalid UTF-8) before
/// compiling.
#[must_use]
pub fn compile_bytes(
    path: impl Into<String>,
    bytes: &[u8],
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcome {
    match source_file_from_bytes(FileId(0), path, bytes) {
        Ok(source) => compile_source(&source, registry, options),
        Err(diag) => {
            let mut env = DiagnosticEnvelope::new();
            env.push(diag);
            CompileOutcome {
                program: None,
                diagnostics: env,
            }
        }
    }
}

/// Convenience entrypoint compiling an in-memory UTF-8 HCL string with the compiler its
/// `workspace.schema_version` selects ([`compile_any`]).
#[must_use]
pub fn compile_any_str(
    path: impl Into<String>,
    text: impl Into<String>,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcomeAny {
    match SourceFile::new(FileId(0), path, text) {
        Ok(source) => compile_any(&source, registry, options),
        Err(err) => CompileOutcomeAny {
            file: None,
            diagnostics: source_error(&err),
        },
    }
}
