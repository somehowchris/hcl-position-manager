//! Compiles provider `venue` blocks and builds/decodes per-pool venue reads (design §3.3, §4.2,
//! §5.1, §5.5; PR-37.2).

use std::collections::{BTreeMap, BTreeSet};

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_json_abi::StateMutability;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use hpm_domain::{
    BlockRef, Bps, Chain, ContractId, DiagCode, Diagnostic, MetamorphicPolicy, SourceSpan,
    UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, ArgPath, AttrValue, CodeIdentity, CommandBatchSpec,
    CommandField, CommandLayout, DesiredState, EligibilityPredicate, EligibilityTemplate,
    ManifestProxyEvidence, Observed, PerLegSpec, PoolKindSlug, ReadBatch, ReadCall, ReadCallId,
    ReadKind, ReadOutcome, ReadResult, ReadTemplate, VenueKind, VenueSeeds, VenueSpec,
};

use super::receipt::resolve_contract_or_deployment;
use super::resource::{chain_set, children, label, required_text, string_list, validate_fields};
use super::{
    CallNamespace, CompiledProvider, ProviderNamespaces, contract_ref, error, required_attr, string,
};
use crate::abi_shape::{AbiFunction, decode_outputs, output_value_shape, project_shape};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind};
use crate::contracts::{CompiledContract, ContractSource};
use hpm_registry::extract_eip1167_clone_target;

use crate::observe::{
    OutcomeLookup, PinStepOutcome, copy_manifest_proxy_evidence, copy_unavailable_reason,
    expected_manifest_proxy_evidence, manifest_prefetched_pin_reads, verify_manifest_contract_step,
};
use crate::recipe::{
    self, BinaryOp, BuiltinId, Literal, Namespace, Node, PoolValues, RecipeExpr, RecipeValue,
    Scope, Site, TypedExpr, eval,
};

/// Allow-revert bit on command-batch venue command bytes (`0x80`): must be forbidden so a
/// swallowed revert can never void downstream bounds.
const ALLOW_REVERT_FLAG: u8 = 0x80;

/// Decoded per-pool venue facts produced by [`super::ProviderLibrary::decode_venue_reads`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VenueFacts {
    /// Time-weighted mean tick over the requested observation window (`Unavailable` on revert or
    /// failed code pin).
    pub mean_tick: BTreeMap<Address, Observed<i32>>,
    /// Dynamic or static fee cap in parts per million (`Unavailable` on revert or failed pin).
    pub fee_cap_ppm: BTreeMap<Address, Observed<u32>>,
    /// Eligibility verdict after applying [`EligibilityPredicate`] (`Unavailable` on revert or
    /// failed pin).
    pub eligible: BTreeMap<Address, Observed<bool>>,
}

/// Internal pin requirement attached to a venue read template (eligibility, TWAP, or fee cap).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum VenueReadPin {
    /// Static manifest contract verified via full live manifest/proxy/beacon/facet pin checks.
    Manifest {
        contract_id: String,
        address: Address,
        expected_codehash: B256,
        proxy: Option<ManifestProxyEvidence>,
    },
    /// EIP-1167 minimal proxy clone of a manifest-pinned implementation (rev 5.1: reads both pool
    /// and implementation bytecode/proxy evidence at the same block).
    CloneOf {
        impl_contract_id: String,
        impl_address: Address,
        impl_expected_codehash: B256,
    },
    /// Observed bytecode (no manifest pin).
    Observed,
}

/// Declarative per-hop pool read template for packed `bytes` swap paths
/// (`token_in[20] || u24_be(fee)[3] || token_1[20] || ... || token_out[20]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedPathTemplate {
    /// ABI selector for reading a pool's `token0` (`address`).
    pub token0_selector: [u8; 4],
    /// ABI selector for reading a pool's `token1` (`address`).
    pub token1_selector: [u8; 4],
    /// ABI selector for reading a pool's hop fee (`uint<=24`, big-endian 3 bytes).
    pub fee_selector: [u8; 4],
    /// Decoded ABI return shape of the hop fee view call.
    pub fee_output: AbiShape,
}

/// Compiled runtime template for one per-pool venue read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CompiledVenueRead {
    /// Static target address if the call goes to a fixed contract, or `None` when the target is
    /// `pool.address`.
    pub static_target: Option<Address>,
    /// Typed call expression over `pool.address` (and `window` for TWAP calls).
    pub call: TypedExpr,
    /// ABI function used to encode calldata and decode return data.
    pub selector: [u8; 4],
    /// Decoded return ABI shape.
    pub output: AbiShape,
    /// Code verification requirement for this read.
    pub pin: VenueReadPin,
}

/// Compiled eligibility check for a venue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CompiledEligibility {
    pub read: CompiledVenueRead,
    pub predicate: EligibilityPredicate,
    /// When the provider wrote `call(...) == contract.<c>`, also require exact address equality.
    pub expected_address: Option<Address>,
}

/// Compiled TWAP template for a venue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CompiledTwap {
    pub static_target: Option<Address>,
    pub selector: [u8; 4],
    pub output: AbiShape,
    pub pin: VenueReadPin,
}

/// Compiled fee-cap template for a venue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CompiledFeeCap {
    pub read: CompiledVenueRead,
    /// Optional tuple field name to extract if the ABI call returns a struct/tuple.
    pub field_name: Option<String>,
}

/// Fully compiled swap venue on one chain (public [`VenueSpec`] plus sans-IO read/bind metadata).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledVenue {
    /// Provider-independent model specification.
    pub spec: VenueSpec,
    /// Manifest contract id of the venue's router/target contract (for `CallBinder` code pins).
    pub target_contract_id: ContractId,
    /// Declared `bound` `(kind, arg_path)` specs on `per_leg` venues (empty on `batch` venues).
    pub per_leg_bounds: Vec<(String, ArgPath)>,
    /// Declarative packed-path pool read template for `per_leg` venues whose `path` argument is
    /// packed `bytes` (`token_in[20] || u24_be(fee)[3] || token_out[20]`).
    pub per_leg_packed_path: Option<PackedPathTemplate>,
    /// Compiled eligibility read metadata.
    pub(super) eligibility: Option<CompiledEligibility>,
    /// Compiled TWAP read metadata.
    pub(super) twap: Option<CompiledTwap>,
    /// Compiled fee-cap read metadata.
    pub(super) fee_cap: Option<CompiledFeeCap>,
}

struct VenueBlocks<'a> {
    eligibility: Option<&'a BlockNode>,
    twap: Option<&'a BlockNode>,
    batch: Option<&'a BlockNode>,
    per_leg: Option<&'a BlockNode>,
}

fn parse_venue_pool_kinds(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
) -> Result<Vec<PoolKindSlug>, Diagnostic> {
    let raw_kinds = string_list(
        arena,
        required_attr(arena, block, "pool_kinds")?,
        block.ident_span,
    )?;
    let mut pool_kinds = Vec::with_capacity(raw_kinds.len());
    let mut seen_kinds = BTreeSet::new();
    for (raw, span) in raw_kinds {
        let slug =
            PoolKindSlug::new(raw).map_err(|err| error(err.diag_code(), span, err.to_string()))?;
        if !seen_kinds.insert(String::from(slug.as_str())) {
            return Err(error(
                DiagCode::E2105,
                span,
                format!("duplicate pool_kind `{raw}` on venue `{name}`"),
            ));
        }
        pool_kinds.push(slug);
    }
    Ok(pool_kinds)
}

fn extract_venue_blocks<'a>(
    arena: &'a AstArena,
    block: &'a BlockNode,
    name: &str,
) -> Result<VenueBlocks<'a>, Diagnostic> {
    let mut blocks = VenueBlocks {
        eligibility: None,
        twap: None,
        batch: None,
        per_leg: None,
    };
    for child in children(arena, block) {
        let (slot, kind_name) = match child.kind {
            BlockKind::Eligibility => (&mut blocks.eligibility, "eligibility"),
            BlockKind::Twap => (&mut blocks.twap, "twap"),
            BlockKind::Batch => (&mut blocks.batch, "batch"),
            BlockKind::PerLeg => (&mut blocks.per_leg, "per_leg"),
            _ => {
                return Err(error(
                    DiagCode::E1001,
                    child.ident_span,
                    "unexpected child block inside `venue`",
                ));
            }
        };
        if slot.replace(child).is_some() {
            return Err(error(
                DiagCode::E2105,
                child.ident_span,
                format!("venue `{name}` declares more than one `{kind_name}` block"),
            ));
        }
    }
    Ok(blocks)
}

/// Compiles one top-level `venue "<name>"` block across all of its declared chains.
pub(super) fn compile_venue(
    arena: &AstArena,
    block: &BlockNode,
    namespaces: &ProviderNamespaces,
) -> Result<Vec<CompiledVenue>, Diagnostic> {
    let name = label(arena, block, 0)?;
    if name.is_empty() {
        return Err(error(
            DiagCode::E2105,
            block.ident_span,
            "venue label must not be empty",
        ));
    }
    validate_fields(arena, block, &["chains", "pool_kinds", "fee_cap_ppm"])?;

    let chains = chain_set(
        arena,
        required_attr(arena, block, "chains")?,
        block.ident_span,
    )?;
    let pool_kinds = parse_venue_pool_kinds(arena, block, name)?;
    let blocks = extract_venue_blocks(arena, block, name)?;

    if blocks.batch.is_some() == blocks.per_leg.is_some() {
        return Err(error(
            DiagCode::E1001,
            block.ident_span,
            format!("venue `{name}` must declare exactly one of `batch` or `per_leg`"),
        ));
    }
    if !pool_kinds.is_empty() && blocks.eligibility.is_none() {
        return Err(error(
            DiagCode::E1001,
            block.ident_span,
            format!("venue `{name}` with `pool_kinds` requires an `eligibility` block"),
        ));
    }

    let fee_cap_attr = arena.find_attr(block, "fee_cap_ppm");
    let mut compiled = Vec::with_capacity(chains.len());
    for chain in chains {
        let (kind, target_contract_id, per_leg_bounds, per_leg_packed_path) =
            if let Some(batch) = blocks.batch {
                let (spec, id) = compile_batch(arena, batch, &pool_kinds, namespaces, chain)?;
                (VenueKind::CommandBatch(spec), id, Vec::new(), None)
            } else if let Some(per_leg) = blocks.per_leg {
                let (spec, id, bounds, packed_path) =
                    compile_per_leg(arena, per_leg, namespaces, chain)?;
                (VenueKind::PerLeg(spec), id, bounds, packed_path)
            } else {
                return Err(error(
                    DiagCode::E1001,
                    block.ident_span,
                    "venue missing `batch` or `per_leg`",
                ));
            };

        let (elig_spec, elig_compiled) = match blocks.eligibility {
            Some(eb) => {
                let (t, c) = compile_eligibility(arena, eb, namespaces, chain)?;
                (Some(t), Some(c))
            }
            None => (None, None),
        };
        let (twap_spec, twap_compiled) = match blocks.twap {
            Some(tb) => {
                let (t, c) = compile_twap(arena, tb, namespaces, chain)?;
                (Some(t), Some(c))
            }
            None => (None, None),
        };
        let (fee_spec, fee_compiled) = match fee_cap_attr {
            Some(attr) => {
                let twap_pin_ref = twap_compiled.as_ref().map(|t| &t.pin);
                let (t, c) = compile_fee_cap(
                    arena,
                    attr.value,
                    attr.span,
                    twap_pin_ref,
                    namespaces,
                    chain,
                )?;
                (Some(t), Some(c))
            }
            None => (None, None),
        };

        let kinds_copy = pool_kinds
            .iter()
            .filter_map(|slug| PoolKindSlug::new(slug.as_str()).ok())
            .collect();
        compiled.push(CompiledVenue {
            spec: VenueSpec {
                name: String::from(name),
                chain,
                pool_kinds: kinds_copy,
                kind,
                eligibility: elig_spec,
                twap: twap_spec,
                fee_cap: fee_spec,
            },
            target_contract_id,
            per_leg_bounds,
            per_leg_packed_path,
            eligibility: elig_compiled,
            twap: twap_compiled,
            fee_cap: fee_compiled,
        });
    }

    Ok(compiled)
}

enum BatchCommandRole {
    ExactIn(PoolKindSlug),
    BalanceCheck,
    WrapNative,
}

fn parse_byte_attr(
    arena: &AstArena,
    block: &BlockNode,
    attr_name: &str,
) -> Result<(u8, SourceSpan), Diagnostic> {
    let expr_id = required_attr(arena, block, attr_name)?;
    let expr = arena.get_expr(expr_id).ok_or_else(|| {
        error(
            DiagCode::E3107,
            block.ident_span,
            format!("missing `{attr_name}`"),
        )
    })?;
    let ExprKind::Int { value, .. } = expr.kind else {
        return Err(error(
            DiagCode::E3107,
            expr.span,
            format!("`{attr_name}` must be a byte integer (0..=255)"),
        ));
    };
    let byte = u8::try_from(value).map_err(|_| {
        error(
            DiagCode::E3107,
            expr.span,
            format!("`{attr_name}` must fit in a single byte (0..=255)"),
        )
    })?;
    Ok((byte, expr.span))
}

fn compile_batch_command(
    arena: &AstArena,
    child: &BlockNode,
    forbidden_flags: u8,
    venue_pool_kinds: &[PoolKindSlug],
    seen_labels: &mut BTreeSet<String>,
) -> Result<(BatchCommandRole, CommandLayout), Diagnostic> {
    if child.kind != BlockKind::Command {
        return Err(error(
            DiagCode::E1001,
            child.ident_span,
            "unexpected child block inside `batch` (expected `command`)",
        ));
    }
    let cmd_label = label(arena, child, 0)?;
    if !seen_labels.insert(String::from(cmd_label)) {
        return Err(error(
            DiagCode::E2105,
            child.ident_span,
            format!("duplicate command `{cmd_label}` in `batch`"),
        ));
    }
    validate_fields(
        arena,
        child,
        &["id", "role", "pool_kind", "input", "fields"],
    )?;
    let (cmd_id, id_span) = parse_byte_attr(arena, child, "id")?;
    if cmd_id & forbidden_flags != 0 {
        return Err(error(
            DiagCode::E3107,
            id_span,
            format!(
                "command `{cmd_label}` id 0x{cmd_id:02x} sets a forbidden flag (mask 0x{forbidden_flags:02x})"
            ),
        ));
    }

    let (role, role_span) = required_text(arena, child, "role")?;
    let (input_str, input_span) = required_text(arena, child, "input")?;
    let raw_fields = string_list(
        arena,
        required_attr(arena, child, "fields")?,
        child.ident_span,
    )?;
    let fields = parse_command_fields(&raw_fields)?;
    validate_command_tuple(input_str, input_span, fields.len())?;

    let layout = CommandLayout {
        id: cmd_id,
        input: String::from(input_str),
        fields,
    };

    let parsed_role = match role {
        "exact_in" => {
            let (pk_raw, pk_span) = required_text(arena, child, "pool_kind")?;
            let pk = PoolKindSlug::new(pk_raw)
                .map_err(|err| error(err.diag_code(), pk_span, err.to_string()))?;
            if !venue_pool_kinds.contains(&pk) {
                return Err(error(
                    DiagCode::E3107,
                    pk_span,
                    format!("command `pool_kind` `{pk}` is not listed in venue `pool_kinds`"),
                ));
            }
            BatchCommandRole::ExactIn(pk)
        }
        "balance_check" => {
            if arena.find_attr(child, "pool_kind").is_some() {
                return Err(error(
                    DiagCode::E3107,
                    child.ident_span,
                    "`balance_check` command must not declare `pool_kind`",
                ));
            }
            BatchCommandRole::BalanceCheck
        }
        "wrap_native" => {
            if arena.find_attr(child, "pool_kind").is_some() {
                return Err(error(
                    DiagCode::E3107,
                    child.ident_span,
                    "`wrap_native` command must not declare `pool_kind`",
                ));
            }
            BatchCommandRole::WrapNative
        }
        other => {
            return Err(error(
                DiagCode::E3107,
                role_span,
                format!(
                    "unknown command role `{other}` (expected `exact_in`, `balance_check`, or `wrap_native`)"
                ),
            ));
        }
    };
    Ok((parsed_role, layout))
}

fn compile_batch(
    arena: &AstArena,
    block: &BlockNode,
    venue_pool_kinds: &[PoolKindSlug],
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<(CommandBatchSpec, ContractId), Diagnostic> {
    validate_fields(
        arena,
        block,
        &["target", "selector", "forbidden_flags", "payer"],
    )?;
    let target_expr = required_attr(arena, block, "target")?;
    let (target_id, target_addr) =
        resolve_contract_or_deployment(arena, target_expr, namespaces, chain, block.ident_span)?;
    let target_contract = namespaces
        .contract_by_id(&target_id, chain)
        .ok_or_else(|| {
            error(
                DiagCode::E3106,
                block.ident_span,
                "batch target contract missing from provider namespaces",
            )
        })?;

    let (sig_str, sig_span) = required_text(arena, block, "selector")?;
    let selector = resolve_selector_in_abi(target_contract, sig_str, sig_span)?;

    let (forbidden_flags, flags_span) = parse_byte_attr(arena, block, "forbidden_flags")?;
    if forbidden_flags & ALLOW_REVERT_FLAG == 0 {
        return Err(error(
            DiagCode::E3107,
            flags_span,
            "`forbidden_flags` must forbid the allow-revert bit (0x80)",
        ));
    }

    let (payer, payer_span) = required_text(arena, block, "payer")?;
    if payer != "user" {
        return Err(error(
            DiagCode::E3107,
            payer_span,
            "`batch.payer` must be \"user\"",
        ));
    }

    let mut exact_in: BTreeMap<PoolKindSlug, CommandLayout> = BTreeMap::new();
    let mut balance_check: Option<CommandLayout> = None;
    let mut wrap_native: Option<CommandLayout> = None;
    let mut seen_labels = BTreeSet::new();

    for child in children(arena, block) {
        let (role, layout) = compile_batch_command(
            arena,
            child,
            forbidden_flags,
            venue_pool_kinds,
            &mut seen_labels,
        )?;
        match role {
            BatchCommandRole::ExactIn(pk) => {
                if exact_in.insert(pk, layout).is_some() {
                    return Err(error(
                        DiagCode::E2105,
                        child.ident_span,
                        "duplicate `exact_in` command for pool_kind",
                    ));
                }
            }
            BatchCommandRole::BalanceCheck => {
                if balance_check.replace(layout).is_some() {
                    return Err(error(
                        DiagCode::E2105,
                        child.ident_span,
                        "duplicate `balance_check` command in `batch`",
                    ));
                }
            }
            BatchCommandRole::WrapNative => {
                if wrap_native.replace(layout).is_some() {
                    return Err(error(
                        DiagCode::E2105,
                        child.ident_span,
                        "duplicate `wrap_native` command in `batch`",
                    ));
                }
            }
        }
    }

    let balance_check = balance_check.ok_or_else(|| {
        error(
            DiagCode::E1001,
            block.ident_span,
            "`batch` venue requires a `balance_check` command",
        )
    })?;

    Ok((
        CommandBatchSpec {
            target: target_addr,
            selector,
            forbidden_flags,
            exact_in,
            balance_check,
            wrap_native,
        },
        target_id,
    ))
}

type CompiledPerLeg = (
    PerLegSpec,
    ContractId,
    Vec<(String, ArgPath)>,
    Option<PackedPathTemplate>,
);

fn compile_per_leg(
    arena: &AstArena,
    block: &BlockNode,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<CompiledPerLeg, Diagnostic> {
    validate_fields(arena, block, &["target", "call"])?;
    let target_expr = required_attr(arena, block, "target")?;
    let (target_id, target_addr) =
        resolve_contract_or_deployment(arena, target_expr, namespaces, chain, block.ident_span)?;
    let target_contract = namespaces
        .contract_by_id(&target_id, chain)
        .ok_or_else(|| {
            error(
                DiagCode::E3106,
                block.ident_span,
                "per_leg target contract missing from provider namespaces",
            )
        })?;

    let call_expr_id = required_attr(arena, block, "call")?;
    let (call_expr, packed_path) =
        lower_per_leg_call(arena, call_expr_id, namespaces, chain, block.ident_span)?;
    let RecipeExpr::Call {
        namespace,
        span: call_span,
        ..
    } = &call_expr
    else {
        return Err(error(
            DiagCode::E3102,
            call_expr.span(),
            "`per_leg.call` requires `<namespace>::<function>(...)`",
        ));
    };
    let resolved = namespaces.resolve(namespace, chain, *call_span)?;
    let abi = Namespace::from_abi_for_expr(resolved.abi(), namespace, &call_expr);
    let env = namespaces.recipe_env(chain, Site::Eligibility);
    let typed_call = recipe::typecheck_with_abi(&call_expr, &env, namespace, &abi)?;
    let Node::Call { function, .. } = &typed_call.node else {
        return Err(error(
            DiagCode::E3102,
            typed_call.span,
            "expected ABI call in `per_leg.call`",
        ));
    };

    let (input_tuple, fields) = derive_per_leg_layout(function, typed_call.span)?;
    let has_bytes_path = per_leg_has_bytes_pools_field(&input_tuple, &fields);
    if has_bytes_path && packed_path.is_none() {
        return Err(error(
            DiagCode::E3107,
            typed_call.span,
            "`per_leg` call with a `bytes` path parameter must declare `packed_path(<pool>::token0(), <pool>::token1(), <pool>::fee())`",
        ));
    }
    if !has_bytes_path && packed_path.is_some() {
        return Err(error(
            DiagCode::E3107,
            typed_call.span,
            "`packed_path(...)` is only valid for a `bytes` `path` parameter in `per_leg.call`",
        ));
    }

    let (deadline_wrapper, per_leg_bounds) =
        compile_per_leg_bounds(arena, block, function, target_contract)?;

    Ok((
        PerLegSpec {
            target: target_addr,
            selector: function.selector,
            input: input_tuple,
            fields,
            deadline_wrapper,
        },
        target_id,
        per_leg_bounds,
        packed_path,
    ))
}

/// Lowers `per_leg.call`, extracting an optional declarative
/// `packed_path(<pool>::token0(), <pool>::token1(), <pool>::fee())` template and substituting an
/// empty `bytes("")` placeholder for outer ABI typechecking.
fn lower_per_leg_call(
    arena: &AstArena,
    call_expr_id: ExprId,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    fallback: SourceSpan,
) -> Result<(RecipeExpr, Option<PackedPathTemplate>), Diagnostic> {
    let expr = arena.get_expr(call_expr_id).ok_or_else(|| {
        error(
            DiagCode::E3102,
            fallback,
            "`per_leg.call` requires `<namespace>::<function>(...)`",
        )
    })?;
    let ExprKind::FuncCall {
        ns: Some(ns_sym),
        name: fn_sym,
        args,
        ..
    } = expr.kind
    else {
        return Ok((recipe::lower(arena, call_expr_id)?, None));
    };
    let namespace = String::from(arena.resolve(ns_sym).unwrap_or_default());
    let function = String::from(arena.resolve(fn_sym).unwrap_or_default());
    let arg_ids = arena.expr_list(args);
    let mut lowered_args = Vec::with_capacity(arg_ids.len());
    let mut packed_path: Option<PackedPathTemplate> = None;

    for &arg_id in arg_ids {
        if let Some(tpl) = try_compile_packed_path(arena, arg_id, namespaces, chain)? {
            if packed_path.replace(tpl).is_some() {
                return Err(error(
                    DiagCode::E3107,
                    expr.span,
                    "`per_leg.call` may declare at most one `packed_path(...)` argument",
                ));
            }
            let arg_span = arena.get_expr(arg_id).map_or(expr.span, |e| e.span);
            lowered_args.push(empty_bytes_recipe_expr(arg_span));
            continue;
        }
        if let Some(arg_node) = arena.get_expr(arg_id)
            && let ExprKind::Object(entries) = arg_node.kind
        {
            let entry_slice = arena.object_entries(entries);
            let mut fields = Vec::with_capacity(entry_slice.len());
            for entry in entry_slice {
                let key = match entry.key {
                    ObjectKeyKind::Ident(sym) => {
                        String::from(arena.resolve(sym).unwrap_or_default())
                    }
                    ObjectKeyKind::Expr(k) => match arena.get_expr(k).map(|e| e.kind) {
                        Some(ExprKind::String(sym)) => {
                            String::from(arena.resolve(sym).unwrap_or_default())
                        }
                        _ => {
                            return Err(error(
                                DiagCode::E3107,
                                entry.key_span,
                                "object keys in `per_leg.call` must be identifiers or string literals",
                            ));
                        }
                    },
                };
                if let Some(tpl) = try_compile_packed_path(arena, entry.value, namespaces, chain)? {
                    if packed_path.replace(tpl).is_some() {
                        return Err(error(
                            DiagCode::E3107,
                            entry.key_span,
                            "`per_leg.call` may declare at most one `packed_path(...)` argument",
                        ));
                    }
                    let val_span = arena
                        .get_expr(entry.value)
                        .map_or(entry.key_span, |e| e.span);
                    fields.push((key, empty_bytes_recipe_expr(val_span)));
                } else {
                    fields.push((key, recipe::lower(arena, entry.value)?));
                }
            }
            lowered_args.push(RecipeExpr::Object {
                fields,
                span: arg_node.span,
            });
            continue;
        }
        lowered_args.push(recipe::lower(arena, arg_id)?);
    }

    Ok((
        RecipeExpr::Call {
            namespace,
            function,
            args: lowered_args,
            span: expr.span,
        },
        packed_path,
    ))
}

fn empty_bytes_recipe_expr(span: SourceSpan) -> RecipeExpr {
    RecipeExpr::Builtin {
        id: BuiltinId::Bytes,
        args: vec![RecipeExpr::Literal {
            value: Literal::Text(String::new()),
            span,
        }],
        span,
    }
}

fn try_compile_packed_path(
    arena: &AstArena,
    expr_id: ExprId,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<Option<PackedPathTemplate>, Diagnostic> {
    let Some(expr) = arena.get_expr(expr_id) else {
        return Ok(None);
    };
    let ExprKind::FuncCall {
        ns: None,
        name,
        args,
        ..
    } = expr.kind
    else {
        return Ok(None);
    };
    if arena.resolve(name) != Some("packed_path") {
        return Ok(None);
    }
    let arg_ids = arena.expr_list(args);
    let [t0_id, t1_id, fee_id] = arg_ids else {
        return Err(error(
            DiagCode::E3107,
            expr.span,
            "`packed_path(...)` requires 3 zero-arg pool view calls: `packed_path(pool::token0(), pool::token1(), pool::fee())`",
        ));
    };

    let (token0_selector, _) =
        compile_packed_path_pool_call(arena, *t0_id, namespaces, chain, PackedPoolField::Address)?;
    let (token1_selector, _) =
        compile_packed_path_pool_call(arena, *t1_id, namespaces, chain, PackedPoolField::Address)?;
    let (fee_selector, fee_output) =
        compile_packed_path_pool_call(arena, *fee_id, namespaces, chain, PackedPoolField::FeeU24)?;

    Ok(Some(PackedPathTemplate {
        token0_selector,
        token1_selector,
        fee_selector,
        fee_output,
    }))
}

#[derive(Clone, Copy)]
enum PackedPoolField {
    Address,
    FeeU24,
}

fn compile_packed_path_pool_call(
    arena: &AstArena,
    arg_id: ExprId,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    expect: PackedPoolField,
) -> Result<([u8; 4], AbiShape), Diagnostic> {
    let lowered = recipe::lower(arena, arg_id)?;
    let RecipeExpr::Call {
        namespace,
        args,
        span,
        ..
    } = &lowered
    else {
        return Err(error(
            DiagCode::E3107,
            lowered.span(),
            "`packed_path(...)` arguments must be `<interface>::<view_fn>()` calls",
        ));
    };
    if !args.is_empty() {
        return Err(error(
            DiagCode::E3107,
            *span,
            "`packed_path(...)` pool view calls must take zero arguments",
        ));
    }
    let env = namespaces.recipe_env(chain, Site::Eligibility);
    let (_, compiled) =
        compile_venue_call_expr(&lowered, namespace, *span, None, namespaces, chain, &env)?;
    if compiled.static_target.is_some() {
        return Err(error(
            DiagCode::E3107,
            *span,
            "`packed_path(...)` calls must target a per-pool `interface`, not a static `contract`",
        ));
    }
    match (expect, &compiled.output) {
        (PackedPoolField::Address, AbiShape::Scalar(AbiScalar::Address)) => {
            Ok((compiled.selector, compiled.output))
        }
        (PackedPoolField::FeeU24, AbiShape::Scalar(AbiScalar::Uint(bits))) if *bits <= 24 => {
            Ok((compiled.selector, compiled.output))
        }
        (PackedPoolField::Address, _) => Err(error(
            DiagCode::E3107,
            *span,
            "`packed_path(...)` token read must return `address`",
        )),
        (PackedPoolField::FeeU24, _) => Err(error(
            DiagCode::E3107,
            *span,
            "`packed_path(...)` fee read must return `uint24` (or narrower unsigned integer)",
        )),
    }
}

fn per_leg_has_bytes_pools_field(input_tuple: &str, fields: &[CommandField]) -> bool {
    let Ok(DynSolType::Tuple(outer)) = DynSolType::parse(input_tuple) else {
        return false;
    };
    let elem_types: &[DynSolType] = match outer.as_slice() {
        [DynSolType::Tuple(inner)] => inner.as_slice(),
        other => other,
    };
    elem_types
        .iter()
        .zip(fields)
        .any(|(ty, field)| matches!((ty, field), (DynSolType::Bytes, CommandField::Pools)))
}

type PerLegBoundsResult = (Option<[u8; 4]>, Vec<(String, ArgPath)>);

fn compile_per_leg_bounds(
    arena: &AstArena,
    block: &BlockNode,
    function: &AbiFunction,
    target_contract: &CompiledContract,
) -> Result<PerLegBoundsResult, Diagnostic> {
    let mut deadline_wrapper: Option<[u8; 4]> = None;
    let mut per_leg_bounds: Vec<(String, ArgPath)> = Vec::new();
    for child in children(arena, block) {
        if child.kind != BlockKind::Bound {
            return Err(error(
                DiagCode::E1001,
                child.ident_span,
                "unexpected child block inside `per_leg` (expected `bound`)",
            ));
        }
        let kind = label(arena, child, 0)?;
        validate_fields(arena, child, &["by"])?;
        let by_id = required_attr(arena, child, "by")?;
        let arg_path = parse_bound_by_arg(arena, by_id, child.ident_span)?;
        match kind {
            "min_received" | "max_spent" | "recipient" => {
                project_shape(&function.inputs, arg_path.as_str()).map_err(|err| {
                    error(
                        DiagCode::E3105,
                        child.ident_span,
                        format!("invalid `per_leg` bound `{kind}` path `{arg_path}`: {err}"),
                    )
                })?;
                per_leg_bounds.push((String::from(kind), arg_path));
            }
            "deadline" => {
                if project_shape(&function.inputs, arg_path.as_str()).is_err() {
                    if let Some(mc_sel) = find_deadline_multicall_selector(target_contract) {
                        deadline_wrapper = Some(mc_sel);
                    } else {
                        return Err(error(
                            DiagCode::E3105,
                            child.ident_span,
                            format!(
                                "`per_leg` bound `deadline` path `{arg_path}` does not match `{}` and target ABI has no `multicall(uint256,bytes[])`",
                                function.name
                            ),
                        ));
                    }
                }
                per_leg_bounds.push((String::from(kind), arg_path));
            }
            other => {
                return Err(error(
                    DiagCode::E3105,
                    child.ident_span,
                    format!("unsupported `per_leg` bound kind `{other}`"),
                ));
            }
        }
    }
    Ok((deadline_wrapper, per_leg_bounds))
}

struct EligExpect<'a> {
    output: AbiScalar,
    err_msg: &'a str,
    predicate: EligibilityPredicate,
    expected_address: Option<Address>,
}

fn compile_eligibility_call(
    call_side: &RecipeExpr,
    expect: &EligExpect<'_>,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &recipe::Env,
) -> Result<(EligibilityTemplate, CompiledEligibility), Diagnostic> {
    let RecipeExpr::Call {
        namespace,
        span: call_span,
        ..
    } = call_side
    else {
        return Err(error(
            DiagCode::E3107,
            call_side.span(),
            "`eligibility.pool_registered` must call a manifest or interface view function",
        ));
    };
    let (read_tpl, compiled_read) = compile_venue_call_expr(
        call_side, namespace, *call_span, None, namespaces, chain, env,
    )?;
    if compiled_read.output != AbiShape::Scalar(expect.output) {
        return Err(error(DiagCode::E3107, *call_span, expect.err_msg));
    }
    Ok((
        EligibilityTemplate {
            read: read_tpl,
            accept: expect.predicate,
        },
        CompiledEligibility {
            read: compiled_read,
            predicate: expect.predicate,
            expected_address: expect.expected_address,
        },
    ))
}

fn compile_eligibility(
    arena: &AstArena,
    block: &BlockNode,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<(EligibilityTemplate, CompiledEligibility), Diagnostic> {
    validate_fields(arena, block, &["pool_registered"])?;
    let expr_id = required_attr(arena, block, "pool_registered")?;
    let lowered = recipe::lower(arena, expr_id)?;
    let env = namespaces.recipe_env(chain, Site::Eligibility);

    match &lowered {
        RecipeExpr::Call { .. } => compile_eligibility_call(
            &lowered,
            &EligExpect {
                output: AbiScalar::Bool,
                err_msg: "direct `eligibility.pool_registered` call must return `bool` (or compare address with `!= zero_address()`)",
                predicate: EligibilityPredicate::True,
                expected_address: None,
            },
            namespaces,
            chain,
            &env,
        ),
        RecipeExpr::Binary {
            op: BinaryOp::NotEq,
            lhs,
            rhs,
            span,
        } => {
            let call_side = if is_zero_address_expr(rhs) {
                lhs.as_ref()
            } else if is_zero_address_expr(lhs) {
                rhs.as_ref()
            } else {
                return Err(error(
                    DiagCode::E3107,
                    *span,
                    "`eligibility.pool_registered` `!=` must compare a view call against `zero_address()`",
                ));
            };
            compile_eligibility_call(
                call_side,
                &EligExpect {
                    output: AbiScalar::Address,
                    err_msg: "`!= zero_address()` in `eligibility.pool_registered` requires an `address`-returning call",
                    predicate: EligibilityPredicate::NonZeroAddress,
                    expected_address: None,
                },
                namespaces,
                chain,
                &env,
            )
        }
        RecipeExpr::Binary {
            op: BinaryOp::Eq,
            lhs,
            rhs,
            span,
        } => {
            let (call_side, expected_addr) = if let Some(addr) =
                resolve_static_addr_expr(rhs, namespaces, chain)
            {
                (lhs.as_ref(), addr)
            } else if let Some(addr) = resolve_static_addr_expr(lhs, namespaces, chain) {
                (rhs.as_ref(), addr)
            } else {
                return Err(error(
                    DiagCode::E3107,
                    *span,
                    "`eligibility.pool_registered` `==` must compare a view call against `contract.<c>` or `deployment.<d>`",
                ));
            };
            compile_eligibility_call(
                call_side,
                &EligExpect {
                    output: AbiScalar::Address,
                    err_msg: "`==` in `eligibility.pool_registered` requires an `address`-returning call",
                    predicate: EligibilityPredicate::NonZeroAddress,
                    expected_address: Some(expected_addr),
                },
                namespaces,
                chain,
                &env,
            )
        }
        _ => Err(error(
            DiagCode::E3107,
            lowered.span(),
            "`eligibility.pool_registered` must be `ns::fn(...)`, `ns::fn(...) != zero_address()`, or `ns::fn(...) == contract.<c>`",
        )),
    }
}

fn compile_twap(
    arena: &AstArena,
    block: &BlockNode,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<(ReadTemplate, CompiledTwap), Diagnostic> {
    validate_fields(arena, block, &["call", "pin"])?;
    let call_id = required_attr(arena, block, "call")?;
    let raw_call = recipe::lower(arena, call_id)?;
    let substituted = substitute_window_local(raw_call);
    let RecipeExpr::Call {
        namespace, span, ..
    } = &substituted
    else {
        return Err(error(
            DiagCode::E3102,
            substituted.span(),
            "`twap.call` requires `<namespace>::<function>(...)`",
        ));
    };

    let pin_id = required_attr(arena, block, "pin")?;
    let pin = compile_venue_pin(arena, pin_id, namespaces, chain, block.ident_span)?;

    let resolved = namespaces.resolve(namespace, chain, *span)?;
    let abi = Namespace::from_abi_for_expr(resolved.abi(), namespace, &substituted);
    let env = namespaces.recipe_env(chain, Site::Eligibility);
    let typed = recipe::typecheck_with_abi(&substituted, &env, namespace, &abi)?;
    let Node::Call { function, .. } = &typed.node else {
        return Err(error(
            DiagCode::E3102,
            typed.span,
            "expected ABI call in `twap`",
        ));
    };
    if !matches!(
        function.mutability,
        StateMutability::Pure | StateMutability::View
    ) {
        return Err(error(
            DiagCode::E3104,
            typed.span,
            "`twap.call` must be a `view` or `pure` function",
        ));
    }

    let static_target = match resolved {
        CallNamespace::Contract(c) => Some(c.address),
        CallNamespace::Interface { .. } => None,
    };
    let output = copy_abi_shape(output_value_shape(&function.outputs));
    let input = canonical_inputs_tuple(&function.inputs);
    let model_pin = venue_pin_to_code_identity(&pin);

    Ok((
        ReadTemplate {
            selector: function.selector,
            input,
            output: copy_abi_shape(&output),
            pin: model_pin,
        },
        CompiledTwap {
            static_target,
            selector: function.selector,
            output,
            pin,
        },
    ))
}

fn compile_fee_cap(
    arena: &AstArena,
    id: ExprId,
    fallback: SourceSpan,
    twap_pin: Option<&VenueReadPin>,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<(ReadTemplate, CompiledFeeCap), Diagnostic> {
    let lowered = recipe::lower(arena, id)?;
    let RecipeExpr::Call {
        namespace, span, ..
    } = &lowered
    else {
        return Err(error(
            DiagCode::E3102,
            fallback,
            "`fee_cap_ppm` must be `<namespace>::<function>(...)`",
        ));
    };
    let env = namespaces.recipe_env(chain, Site::Eligibility);
    let (read_tpl, compiled_read) = compile_venue_call_expr(
        &lowered, namespace, *span, twap_pin, namespaces, chain, &env,
    )?;

    let field_name = match &compiled_read.output {
        AbiShape::Scalar(AbiScalar::Uint(_)) => None,
        AbiShape::Tuple(fields) => {
            let matched = fields.iter().find_map(|(n, shape)| {
                let name = n.as_deref()?;
                if matches!(name, "_feeCap" | "feeCap" | "fee_cap" | "feeCapPpm")
                    && matches!(shape, AbiShape::Scalar(AbiScalar::Uint(_)))
                {
                    Some(String::from(name))
                } else {
                    None
                }
            });
            if matched.is_none() {
                return Err(error(
                    DiagCode::E3107,
                    *span,
                    "`fee_cap_ppm` tuple return must include a uint `_feeCap` or `feeCap` field",
                ));
            }
            matched
        }
        _ => {
            return Err(error(
                DiagCode::E3107,
                *span,
                "`fee_cap_ppm` call must return a `uint` or tuple with `_feeCap`/`feeCap`",
            ));
        }
    };

    Ok((
        read_tpl,
        CompiledFeeCap {
            read: compiled_read,
            field_name,
        },
    ))
}

fn compile_venue_call_expr(
    lowered: &RecipeExpr,
    namespace: &str,
    span: SourceSpan,
    interface_pin: Option<&VenueReadPin>,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &recipe::Env,
) -> Result<(ReadTemplate, CompiledVenueRead), Diagnostic> {
    let resolved = namespaces.resolve(namespace, chain, span)?;
    let abi = Namespace::from_abi_for_expr(resolved.abi(), namespace, lowered);
    let typed = recipe::typecheck_with_abi(lowered, env, namespace, &abi)?;
    let Node::Call { function, .. } = &typed.node else {
        return Err(error(DiagCode::E3102, typed.span, "expected ABI call"));
    };
    if !matches!(
        function.mutability,
        StateMutability::Pure | StateMutability::View
    ) {
        return Err(error(
            DiagCode::E3104,
            typed.span,
            "venue read call must be `view` or `pure`",
        ));
    }

    let (static_target, pin) = match resolved {
        CallNamespace::Contract(c) => {
            let ContractSource::VerifiedHash {
                contract_id,
                expected_codehash,
                ..
            } = &c.source
            else {
                return Err(error(
                    DiagCode::E3106,
                    span,
                    "venue contract is not manifest-pinned",
                ));
            };
            (
                Some(c.address),
                VenueReadPin::Manifest {
                    contract_id: String::from(contract_id.as_str()),
                    address: c.address,
                    expected_codehash: *expected_codehash,
                    proxy: expected_manifest_proxy_evidence(c),
                },
            )
        }
        CallNamespace::Interface { .. } => {
            let p = interface_pin.map_or(VenueReadPin::Observed, copy_venue_pin);
            (None, p)
        }
    };

    let output = copy_abi_shape(output_value_shape(&function.outputs));
    let input = canonical_inputs_tuple(&function.inputs);
    let selector = function.selector;
    let read_tpl = ReadTemplate {
        selector,
        input,
        output: copy_abi_shape(&output),
        pin: venue_pin_to_code_identity(&pin),
    };
    let compiled = CompiledVenueRead {
        static_target,
        call: typed,
        selector,
        output,
        pin,
    };
    Ok((read_tpl, compiled))
}

fn compile_venue_pin(
    arena: &AstArena,
    id: ExprId,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    fallback: SourceSpan,
) -> Result<VenueReadPin, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3102, fallback, "missing venue `pin`"))?;
    let ExprKind::FuncCall {
        ns: None,
        name,
        args,
        ..
    } = expr.kind
    else {
        return Err(error(
            DiagCode::E3102,
            expr.span,
            "expected `clone_of(contract.<c>)`, `manifest(contract.<c>)`, or `observed()`",
        ));
    };
    let args = arena.expr_list(args);
    match (arena.resolve(name), args) {
        (Some("clone_of"), [arg]) => {
            let alias = contract_ref(arena, *arg).ok_or_else(|| {
                error(
                    DiagCode::E3102,
                    expr.span,
                    "`clone_of(...)` in `twap` requires `contract.<alias>`",
                )
            })?;
            let contract = namespaces.contract(alias).ok_or_else(|| {
                error(
                    DiagCode::E3106,
                    expr.span,
                    format!("unknown manifest contract `{alias}`"),
                )
            })?;
            if contract.chain != chain {
                return Err(error(
                    DiagCode::E2108,
                    expr.span,
                    format!("contract `{alias}` is on {}, not {chain}", contract.chain),
                ));
            }
            let ContractSource::VerifiedHash {
                contract_id,
                expected_codehash,
                ..
            } = &contract.source
            else {
                return Err(error(
                    DiagCode::E3106,
                    expr.span,
                    format!("contract `{alias}` is not manifest-pinned"),
                ));
            };
            Ok(VenueReadPin::CloneOf {
                impl_contract_id: String::from(contract_id.as_str()),
                impl_address: contract.address,
                impl_expected_codehash: *expected_codehash,
            })
        }
        (Some("manifest"), [arg]) => {
            let (cid, addr) =
                resolve_contract_or_deployment(arena, *arg, namespaces, chain, expr.span)?;
            let contract = namespaces
                .contract_by_id(&cid, chain)
                .ok_or_else(|| error(DiagCode::E3106, expr.span, "manifest contract not found"))?;
            let ContractSource::VerifiedHash {
                expected_codehash, ..
            } = &contract.source
            else {
                return Err(error(DiagCode::E3106, expr.span, "unpinned contract"));
            };
            Ok(VenueReadPin::Manifest {
                contract_id: String::from(cid.as_str()),
                address: addr,
                expected_codehash: *expected_codehash,
                proxy: expected_manifest_proxy_evidence(contract),
            })
        }
        (Some("observed"), []) => Ok(VenueReadPin::Observed),
        _ => Err(error(
            DiagCode::E3102,
            expr.span,
            "expected `clone_of(contract.<c>)`, `manifest(contract.<c>)`, or `observed()`",
        )),
    }
}

// ============================================================================
// Runtime helpers: venue_seeds, venue_reads, decode_venue_reads
// ============================================================================

/// Builds [`VenueSeeds`] for `chain` from `desired` and all compiled venues on `chain`.
pub(super) fn build_venue_seeds(
    venues: &[&CompiledVenue],
    chain: Chain,
    desired: &DesiredState,
) -> VenueSeeds {
    let mut candidate_pools: BTreeSet<Address> = BTreeSet::new();
    for res in desired.resources.values() {
        if res.chain != chain {
            continue;
        }
        for val in res.attrs.values() {
            match val {
                AttrValue::Address(addr) => {
                    candidate_pools.insert(*addr);
                }
                AttrValue::Weights(weights) => {
                    for (pool, _) in weights.entries() {
                        candidate_pools.insert(*pool);
                    }
                }
                _ => {}
            }
        }
    }
    let pool_list: Vec<Address> = candidate_pools.into_iter().collect();
    let mut pools = BTreeMap::new();
    for venue in venues {
        if venue.spec.chain == chain && !venue.spec.pool_kinds.is_empty() {
            pools.insert(
                String::from(venue.spec.name.as_str()),
                copy_slice(&pool_list),
            );
        }
    }
    VenueSeeds { pools }
}

/// Builds one deduplicated [`ReadBatch`] for `eligibility`, `twap`, and `fee_cap_ppm` across all
/// matching venues on `block.chain`, including full same-block manifest proxy/beacon/facet pin
/// reads and `clone_of(c)` pool+implementation pin reads (rev 5.1).
pub(super) fn build_venue_reads(
    venues: &[(&CompiledVenue, &CompiledProvider)],
    block: BlockRef,
    pools: &[(Address, PoolKindSlug)],
    window_secs: u32,
) -> ReadBatch {
    let chain = block.chain;
    let mut by_id: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
    let mut push = |kind: ReadKind| {
        let call = ReadCall::new(chain, kind);
        by_id.entry(call.id).or_insert(call);
    };

    for (pool_addr, pool_kind) in pools {
        let Some((venue, provider)) = venues
            .iter()
            .find(|(v, _)| v.spec.chain == chain && v.spec.pool_kinds.contains(pool_kind))
            .copied()
        else {
            continue;
        };

        if let Some(elig) = &venue.eligibility
            && let Some((target, calldata)) =
                eval_venue_call(&elig.read, *pool_addr, pool_kind, &block)
        {
            push(ReadKind::EthCall { target, calldata });
            emit_pin_code_reads(&elig.read.pin, provider, chain, target, &mut push);
        }

        if let Some(twap) = &venue.twap {
            let target = twap.static_target.unwrap_or(*pool_addr);
            let calldata = encode_twap_observe(twap.selector, window_secs);
            push(ReadKind::EthCall { target, calldata });
            emit_pin_code_reads(&twap.pin, provider, chain, target, &mut push);
        }

        if let Some(fee_cap) = &venue.fee_cap
            && let Some((target, calldata)) =
                eval_venue_call(&fee_cap.read, *pool_addr, pool_kind, &block)
        {
            push(ReadKind::EthCall { target, calldata });
            emit_pin_code_reads(&fee_cap.read.pin, provider, chain, target, &mut push);
        }
    }

    ReadBatch {
        chain,
        block,
        calls: by_id.into_values().collect(),
    }
}

/// Returns any follow-up [`ReadBatch`] required to complete multi-step dynamic proxy/beacon/facet
/// verification against `prior_results` (e.g. manifest proxies whose live implementation address
/// is discovered from storage/call outputs in round 1).
pub(super) fn build_venue_reads_followup(
    venues: &[(&CompiledVenue, &CompiledProvider)],
    block: BlockRef,
    pools: &[(Address, PoolKindSlug)],
    _window_secs: u32,
    prior_results: &[ReadResult],
) -> Option<ReadBatch> {
    let chain = block.chain;
    let answered: BTreeMap<ReadCallId, &ReadOutcome> =
        prior_results.iter().map(|r| (r.id, &r.outcome)).collect();
    let lookup = OutcomeLookup::Borrowed(&answered);
    let mut by_id: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();

    for (pool_addr, pool_kind) in pools {
        let Some((venue, provider)) = venues
            .iter()
            .find(|(v, _)| v.spec.chain == chain && v.spec.pool_kinds.contains(pool_kind))
            .copied()
        else {
            continue;
        };

        if let Some(elig) = &venue.eligibility
            && let Some((target, _)) = eval_venue_call(&elig.read, *pool_addr, pool_kind, &block)
        {
            collect_pin_followup_reads(&elig.read.pin, provider, chain, target, lookup, &mut by_id);
        }
        if let Some(twap) = &venue.twap {
            let target = twap.static_target.unwrap_or(*pool_addr);
            collect_pin_followup_reads(&twap.pin, provider, chain, target, lookup, &mut by_id);
        }
        if let Some(fee_cap) = &venue.fee_cap
            && let Some((target, _)) = eval_venue_call(&fee_cap.read, *pool_addr, pool_kind, &block)
        {
            collect_pin_followup_reads(
                &fee_cap.read.pin,
                provider,
                chain,
                target,
                lookup,
                &mut by_id,
            );
        }
    }

    if by_id.is_empty() {
        None
    } else {
        Some(ReadBatch {
            chain,
            block,
            calls: by_id.into_values().collect(),
        })
    }
}

/// Decodes raw [`ReadResult`]s produced for [`build_venue_reads`] (and any
/// [`build_venue_reads_followup`]) into [`VenueFacts`].
///
/// Reverts become [`Observed::Unavailable(UnavailableReason::ViewCallReverted)`], failed or
/// incomplete manifest/proxy/beacon/facet or `clone_of` code pins become
/// [`Observed::Unavailable(UnavailableReason::CodePin)`], and `eligible` applies each venue's
/// [`EligibilityPredicate`].
pub(super) fn decode_venue_read_results(
    venues: &[(&CompiledVenue, &CompiledProvider)],
    chain: Chain,
    pools: &[(Address, PoolKindSlug)],
    window_secs: u32,
    results: &[ReadResult],
) -> VenueFacts {
    let answered: BTreeMap<ReadCallId, &ReadOutcome> =
        results.iter().map(|r| (r.id, &r.outcome)).collect();
    let lookup = OutcomeLookup::Borrowed(&answered);
    let dummy_block = BlockRef {
        chain,
        number: 0,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 0,
    };

    let mut facts = VenueFacts::default();

    for (pool_addr, pool_kind) in pools {
        let Some((venue, provider)) = venues
            .iter()
            .find(|(v, _)| v.spec.chain == chain && v.spec.pool_kinds.contains(pool_kind))
            .copied()
        else {
            continue;
        };

        if let Some(elig) = &venue.eligibility {
            let verdict = match eval_venue_call(&elig.read, *pool_addr, pool_kind, &dummy_block) {
                None => Observed::Unavailable(UnavailableReason::MissingWitness),
                Some((target, calldata)) => {
                    if verify_venue_pin(&elig.read.pin, provider, target, chain, lookup) {
                        let id = ReadCallId::of(chain, &ReadKind::EthCall { target, calldata });
                        decode_eligibility_outcome(
                            answered.get(&id).copied(),
                            &elig.read.output,
                            elig.predicate,
                            elig.expected_address,
                        )
                    } else {
                        Observed::Unavailable(UnavailableReason::CodePin)
                    }
                }
            };
            facts.eligible.insert(*pool_addr, verdict);
        }

        if let Some(twap) = &venue.twap {
            let target = twap.static_target.unwrap_or(*pool_addr);
            let tick = if verify_venue_pin(&twap.pin, provider, target, chain, lookup) {
                let calldata = encode_twap_observe(twap.selector, window_secs);
                let id = ReadCallId::of(chain, &ReadKind::EthCall { target, calldata });
                decode_twap_outcome(answered.get(&id).copied(), &twap.output, window_secs)
            } else {
                Observed::Unavailable(UnavailableReason::CodePin)
            };
            facts.mean_tick.insert(*pool_addr, tick);
        }

        if let Some(fee_cap) = &venue.fee_cap {
            let cap = match eval_venue_call(&fee_cap.read, *pool_addr, pool_kind, &dummy_block) {
                None => Observed::Unavailable(UnavailableReason::MissingWitness),
                Some((target, calldata)) => {
                    if verify_venue_pin(&fee_cap.read.pin, provider, target, chain, lookup) {
                        let id = ReadCallId::of(chain, &ReadKind::EthCall { target, calldata });
                        decode_fee_cap_outcome(
                            answered.get(&id).copied(),
                            &fee_cap.read.output,
                            fee_cap.field_name.as_deref(),
                        )
                    } else {
                        Observed::Unavailable(UnavailableReason::CodePin)
                    }
                }
            };
            facts.fee_cap_ppm.insert(*pool_addr, cap);
        }
    }

    facts
}

fn emit_pin_code_reads(
    pin: &VenueReadPin,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    push: &mut impl FnMut(ReadKind),
) {
    match pin {
        VenueReadPin::Manifest { contract_id, .. } => {
            if let Some(contract) = provider
                .namespaces
                .contract_by_id_str(contract_id.as_str(), chain)
            {
                for rc in manifest_prefetched_pin_reads(contract, chain) {
                    push(rc.kind);
                }
            }
        }
        VenueReadPin::CloneOf {
            impl_contract_id, ..
        } => {
            // Rev 5.1 (P2-2): read BOTH the pool clone bytecode AND full manifest pin reads for
            // the pinned implementation contract at the same block.
            push(ReadKind::Code { address: target });
            if let Some(impl_contract) = provider
                .namespaces
                .contract_by_id_str(impl_contract_id.as_str(), chain)
            {
                for rc in manifest_prefetched_pin_reads(impl_contract, chain) {
                    push(rc.kind);
                }
            }
        }
        VenueReadPin::Observed => {}
    }
}

fn collect_pin_followup_reads(
    pin: &VenueReadPin,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    lookup: OutcomeLookup<'_>,
    by_id: &mut BTreeMap<ReadCallId, ReadCall>,
) {
    let metamorphic = MetamorphicPolicy::RejectSelfDestruct;
    let (contract_id, verify_target) = match pin {
        VenueReadPin::Manifest { contract_id, .. } => (contract_id.as_str(), target),
        VenueReadPin::CloneOf {
            impl_contract_id,
            impl_address,
            ..
        } => {
            let pool_code = ReadCall::new(chain, ReadKind::Code { address: target });
            if !lookup.contains_key(&pool_code.id) {
                by_id.entry(pool_code.id).or_insert(pool_code);
            }
            (impl_contract_id.as_str(), *impl_address)
        }
        VenueReadPin::Observed => return,
    };
    let Some(contract) = provider.namespaces.contract_by_id_str(contract_id, chain) else {
        return;
    };
    if let PinStepOutcome::NeedReads(missing) =
        verify_manifest_contract_step(contract, verify_target, chain, lookup, metamorphic)
    {
        for rc in missing {
            if !lookup.contains_key(&rc.id) {
                by_id.entry(rc.id).or_insert(rc);
            }
        }
    }
}

fn verify_venue_pin(
    pin: &VenueReadPin,
    provider: &CompiledProvider,
    target: Address,
    chain: Chain,
    lookup: OutcomeLookup<'_>,
) -> bool {
    let metamorphic = MetamorphicPolicy::RejectSelfDestruct;
    match pin {
        VenueReadPin::Manifest {
            contract_id,
            address,
            ..
        } => {
            if *address != target {
                return false;
            }
            let Some(contract) = provider
                .namespaces
                .contract_by_id_str(contract_id.as_str(), chain)
            else {
                return false;
            };
            matches!(
                verify_manifest_contract_step(contract, target, chain, lookup, metamorphic),
                PinStepOutcome::Verified(_)
            )
        }
        VenueReadPin::CloneOf {
            impl_contract_id,
            impl_address,
            ..
        } => {
            let pool_code_id = ReadCallId::of(chain, &ReadKind::Code { address: target });
            let Some(ReadOutcome::Returned(pool_code)) = lookup.get(&pool_code_id) else {
                return false;
            };
            if extract_eip1167_clone_target(pool_code.as_ref()) != Some(*impl_address) {
                return false;
            }
            let Some(impl_contract) = provider
                .namespaces
                .contract_by_id_str(impl_contract_id.as_str(), chain)
            else {
                return false;
            };
            matches!(
                verify_manifest_contract_step(
                    impl_contract,
                    *impl_address,
                    chain,
                    lookup,
                    metamorphic
                ),
                PinStepOutcome::Verified(_)
            )
        }
        VenueReadPin::Observed => true,
    }
}

fn eval_venue_call(
    read: &CompiledVenueRead,
    pool_addr: Address,
    pool_kind: &PoolKindSlug,
    block: &BlockRef,
) -> Option<(Address, Bytes)> {
    let pool = PoolValues {
        address: pool_addr,
        family: String::from(pool_kind.as_str()),
    };
    let scope = Scope::new(Address::ZERO, block, Bps::ZERO).with_pool(&pool);
    let val = eval(&read.call, &scope).ok()?;
    let RecipeValue::Call(calldata) = val else {
        return None;
    };
    let target = read.static_target.unwrap_or(pool_addr);
    Some((target, calldata))
}

fn encode_twap_observe(selector: [u8; 4], window_secs: u32) -> Bytes {
    let arg = DynSolValue::Array(vec![
        DynSolValue::Uint(U256::from(window_secs), 32),
        DynSolValue::Uint(U256::ZERO, 32),
    ]);
    let encoded = DynSolValue::Tuple(vec![arg]).abi_encode_params();
    let mut out = Vec::with_capacity(4_usize.saturating_add(encoded.len()));
    out.extend_from_slice(&selector);
    out.extend_from_slice(&encoded);
    Bytes::from(out)
}

fn decode_eligibility_outcome(
    outcome: Option<&ReadOutcome>,
    shape: &AbiShape,
    predicate: EligibilityPredicate,
    expected_address: Option<Address>,
) -> Observed<bool> {
    let Some(outcome) = outcome else {
        return Observed::Unavailable(UnavailableReason::MissingWitness);
    };
    match outcome {
        ReadOutcome::Reverted(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        ReadOutcome::Unavailable(reason) => Observed::Unavailable(copy_unavailable_reason(reason)),
        ReadOutcome::Returned(bytes) => {
            let Ok(val) = decode_return_single(shape, bytes.as_ref()) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            match (predicate, val) {
                (EligibilityPredicate::True, AbiValue::Bool(b)) => Observed::Known(b),
                (EligibilityPredicate::NonZeroAddress, AbiValue::Address(addr)) => {
                    let ok =
                        addr != Address::ZERO && expected_address.is_none_or(|exp| addr == exp);
                    Observed::Known(ok)
                }
                _ => Observed::Unavailable(UnavailableReason::MissingWitness),
            }
        }
    }
}

fn decode_twap_outcome(
    outcome: Option<&ReadOutcome>,
    shape: &AbiShape,
    window_secs: u32,
) -> Observed<i32> {
    if window_secs == 0 {
        return Observed::Unavailable(UnavailableReason::MissingWitness);
    }
    let Some(outcome) = outcome else {
        return Observed::Unavailable(UnavailableReason::MissingWitness);
    };
    match outcome {
        ReadOutcome::Reverted(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        ReadOutcome::Unavailable(reason) => Observed::Unavailable(copy_unavailable_reason(reason)),
        ReadOutcome::Returned(bytes) => {
            let Ok(val) = decode_return_single(shape, bytes.as_ref()) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            let tick_cums = match val {
                AbiValue::Tuple(fields) => match fields.into_iter().next().map(|(_, v)| v) {
                    Some(AbiValue::Array(items)) => items,
                    _ => return Observed::Unavailable(UnavailableReason::MissingWitness),
                },
                AbiValue::Array(items) => items,
                _ => return Observed::Unavailable(UnavailableReason::MissingWitness),
            };
            let [AbiValue::Int(cum_then, _), AbiValue::Int(cum_now, _)] = tick_cums.as_slice()
            else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            let Ok(then_i128) = i128::try_from(*cum_then) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            let Ok(now_i128) = i128::try_from(*cum_now) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            let Some(delta) = now_i128.checked_sub(then_i128) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            let window = i128::from(window_secs);
            let mean = delta.div_euclid(window);
            let Ok(tick) = i32::try_from(mean) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            Observed::Known(tick)
        }
    }
}

fn decode_fee_cap_outcome(
    outcome: Option<&ReadOutcome>,
    shape: &AbiShape,
    field_name: Option<&str>,
) -> Observed<u32> {
    let Some(outcome) = outcome else {
        return Observed::Unavailable(UnavailableReason::MissingWitness);
    };
    match outcome {
        ReadOutcome::Reverted(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        ReadOutcome::Unavailable(reason) => Observed::Unavailable(copy_unavailable_reason(reason)),
        ReadOutcome::Returned(bytes) => {
            let Ok(val) = decode_return_single(shape, bytes.as_ref()) else {
                return Observed::Unavailable(UnavailableReason::MissingWitness);
            };
            let raw_uint = match (field_name, val) {
                (None, AbiValue::Uint(v, _)) => v,
                (Some(fname), AbiValue::Tuple(fields)) => {
                    let Some((_, AbiValue::Uint(v, _))) = fields
                        .into_iter()
                        .find(|(n, _)| n.as_deref() == Some(fname))
                    else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    v
                }
                _ => return Observed::Unavailable(UnavailableReason::MissingWitness),
            };
            u32::try_from(raw_uint).map_or(
                Observed::Unavailable(UnavailableReason::MissingWitness),
                Observed::Known,
            )
        }
    }
}

fn decode_return_single(shape: &AbiShape, data: &[u8]) -> Result<AbiValue, ()> {
    let wrapped = match shape {
        AbiShape::Tuple(_) => copy_abi_shape(shape),
        other => AbiShape::Tuple(vec![(None, copy_abi_shape(other))]),
    };
    decode_outputs(data, &wrapped).map_err(|_| ())
}

// ============================================================================
// Pure ABI & AST helper utilities
// ============================================================================

/// Precomputed 4-byte selector for `multicall(uint256,bytes[])` (`0x5ae401dc`).
const DEADLINE_MULTICALL_SELECTOR: [u8; 4] = [0x5a, 0xe4, 0x01, 0xdc];

fn resolve_selector_in_abi(
    contract: &CompiledContract,
    sig: &str,
    span: SourceSpan,
) -> Result<[u8; 4], Diagnostic> {
    let expected = keccak256(sig.as_bytes());
    let mut sel = [0_u8; 4];
    if let Some(prefix) = expected.as_slice().get(..4) {
        sel.copy_from_slice(prefix);
    }
    let fn_name = sig.split_once('(').map_or(sig, |(name, _)| name);
    let found = contract
        .abi_ref()
        .functions
        .get(fn_name)
        .is_some_and(|overloads| overloads.iter().any(|f| f.selector().0 == sel));
    if !found {
        return Err(error(
            DiagCode::E3102,
            span,
            format!("selector `{sig}` not found in target contract ABI"),
        ));
    }
    Ok(sel)
}

fn find_deadline_multicall_selector(contract: &CompiledContract) -> Option<[u8; 4]> {
    contract
        .abi_ref()
        .functions
        .get("multicall")
        .is_some_and(|overloads| {
            overloads
                .iter()
                .any(|f| f.selector().0 == DEADLINE_MULTICALL_SELECTOR)
        })
        .then_some(DEADLINE_MULTICALL_SELECTOR)
}

fn parse_command_fields(raw: &[(&str, SourceSpan)]) -> Result<Vec<CommandField>, Diagnostic> {
    let mut out = Vec::with_capacity(raw.len());
    for &(name, span) in raw {
        let field = match name {
            "pools" => CommandField::Pools,
            "token_in" => CommandField::TokenIn,
            "amount_spend" => CommandField::AmountSpend,
            "payer_is_user" => CommandField::PayerIsUser,
            "min_out" => CommandField::MinOut,
            "recipient" => CommandField::Recipient,
            "asset" => CommandField::Asset,
            "owner" => CommandField::Owner,
            "min_balance" => CommandField::MinBalance,
            "amount" => CommandField::Amount,
            other => {
                return Err(error(
                    DiagCode::E3107,
                    span,
                    format!("unknown venue command field `{other}`"),
                ));
            }
        };
        out.push(field);
    }
    Ok(out)
}

fn validate_command_tuple(
    input_str: &str,
    span: SourceSpan,
    field_count: usize,
) -> Result<(), Diagnostic> {
    let parsed = DynSolType::parse(input_str).map_err(|err| {
        error(
            DiagCode::E3107,
            span,
            format!("invalid Solidity tuple type `{input_str}`: {err}"),
        )
    })?;
    let DynSolType::Tuple(elems) = parsed else {
        return Err(error(
            DiagCode::E3107,
            span,
            format!("venue command `input` must be a Solidity tuple type, got `{input_str}`"),
        ));
    };
    if elems.len() != field_count {
        return Err(error(
            DiagCode::E3107,
            span,
            format!(
                "venue command `input` has {} tuple element(s), but `fields` lists {field_count}",
                elems.len()
            ),
        ));
    }
    Ok(())
}

fn derive_per_leg_layout(
    function: &AbiFunction,
    span: SourceSpan,
) -> Result<(String, Vec<CommandField>), Diagnostic> {
    let AbiShape::Tuple(top_params) = &function.inputs else {
        return Ok((String::from("()"), Vec::new()));
    };
    if top_params.is_empty() {
        return Ok((String::from("()"), Vec::new()));
    }
    let input = canonical_inputs_tuple(&function.inputs);
    // Validate the canonical input parses as a DynSolType tuple.
    DynSolType::parse(&input).map_err(|err| {
        error(
            DiagCode::E3107,
            span,
            format!("invalid per_leg input tuple `{input}`: {err}"),
        )
    })?;
    let param_slice: &[(Option<String>, AbiShape)] = match top_params.as_slice() {
        [(_, AbiShape::Tuple(inner))] => inner.as_slice(),
        other => other,
    };
    let mut fields = Vec::with_capacity(param_slice.len());
    for (name_opt, _) in param_slice {
        let field = match name_opt.as_deref() {
            Some("path" | "pools") => CommandField::Pools,
            Some("tokenIn" | "token_in") => CommandField::TokenIn,
            Some("amountOutMinimum" | "amount_out_min" | "minOut" | "min_out") => {
                CommandField::MinOut
            }
            Some("recipient" | "to") => CommandField::Recipient,
            Some("owner") => CommandField::Owner,
            _ => CommandField::Amount,
        };
        fields.push(field);
    }
    Ok((input, fields))
}

fn parse_bound_by_arg(
    arena: &AstArena,
    id: ExprId,
    fallback: SourceSpan,
) -> Result<ArgPath, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3105, fallback, "missing `bound.by`"))?;
    let ExprKind::FuncCall {
        ns: None,
        name,
        args,
        ..
    } = expr.kind
    else {
        return Err(error(
            DiagCode::E3105,
            expr.span,
            "`per_leg` `bound.by` must be `arg(\"...\")`",
        ));
    };
    if arena.resolve(name) != Some("arg") {
        return Err(error(
            DiagCode::E3105,
            expr.span,
            "`per_leg` `bound.by` must be `arg(\"...\")`",
        ));
    }
    let [arg_id] = arena.expr_list(args) else {
        return Err(error(
            DiagCode::E3105,
            expr.span,
            "`arg(...)` takes one string path argument",
        ));
    };
    let (raw, span) = string(arena, *arg_id, expr.span)?;
    ArgPath::new(raw).map_err(|err| error(DiagCode::E3105, span, err.to_string()))
}

const fn is_zero_address_expr(expr: &RecipeExpr) -> bool {
    matches!(
        expr,
        RecipeExpr::Builtin {
            id: BuiltinId::ZeroAddress,
            args,
            ..
        } if args.is_empty()
    )
}

fn resolve_static_addr_expr(
    expr: &RecipeExpr,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Option<Address> {
    match expr {
        RecipeExpr::Root {
            root: recipe::Root::Contract,
            field,
            ..
        } => namespaces
            .contract(field)
            .filter(|c| c.chain == chain)
            .map(|c| c.address),
        RecipeExpr::Root {
            root: recipe::Root::Deployment,
            field,
            ..
        } => namespaces.deployment(field, chain).map(|c| c.address),
        _ => None,
    }
}

fn substitute_window_local(expr: RecipeExpr) -> RecipeExpr {
    match expr {
        RecipeExpr::Local { name, span } if name == "window" => RecipeExpr::Literal {
            value: Literal::Uint(U256::from(1_800_u32)),
            span,
        },
        RecipeExpr::List { items, span } => RecipeExpr::List {
            items: items.into_iter().map(substitute_window_local).collect(),
            span,
        },
        RecipeExpr::Call {
            namespace,
            function,
            args,
            span,
        } => RecipeExpr::Call {
            namespace,
            function,
            args: args.into_iter().map(substitute_window_local).collect(),
            span,
        },
        other => other,
    }
}

fn canonical_inputs_tuple(inputs: &AbiShape) -> String {
    let mut out = String::new();
    match inputs {
        AbiShape::Tuple(_) => write_abi_shape_type(inputs, &mut out),
        other => {
            out.push('(');
            write_abi_shape_type(other, &mut out);
            out.push(')');
        }
    }
    out
}

fn write_abi_shape_type(shape: &AbiShape, out: &mut String) {
    use core::fmt::Write;
    match shape {
        AbiShape::Scalar(AbiScalar::Bool) => out.push_str("bool"),
        AbiShape::Scalar(AbiScalar::Address) => out.push_str("address"),
        AbiShape::Scalar(AbiScalar::Uint(bits)) => {
            let _ = write!(out, "uint{bits}");
        }
        AbiShape::Scalar(AbiScalar::Int(bits)) => {
            let _ = write!(out, "int{bits}");
        }
        AbiShape::Scalar(AbiScalar::FixedBytes(n)) => {
            let _ = write!(out, "bytes{n}");
        }
        AbiShape::Scalar(AbiScalar::Bytes) => out.push_str("bytes"),
        AbiShape::Scalar(AbiScalar::String) => out.push_str("string"),
        AbiShape::Array(inner) => {
            write_abi_shape_type(inner, out);
            out.push_str("[]");
        }
        AbiShape::FixedArray(inner, len) => {
            write_abi_shape_type(inner, out);
            let _ = write!(out, "[{len}]");
        }
        AbiShape::Tuple(fields) => {
            out.push('(');
            for (idx, (_, f)) in fields.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_abi_shape_type(f, out);
            }
            out.push(')');
        }
    }
}

fn venue_pin_to_code_identity(pin: &VenueReadPin) -> CodeIdentity {
    match pin {
        VenueReadPin::Manifest {
            contract_id,
            expected_codehash,
            proxy,
            ..
        } => CodeIdentity::Manifest {
            id: String::from(contract_id.as_str()),
            codehash: *expected_codehash,
            proxy: proxy
                .as_ref()
                .map(|ev| Box::new(copy_manifest_proxy_evidence(ev))),
        },
        VenueReadPin::CloneOf { impl_address, .. } => CodeIdentity::Clone {
            implementation: *impl_address,
        },
        VenueReadPin::Observed => CodeIdentity::Observed(B256::ZERO),
    }
}

fn copy_venue_pin(pin: &VenueReadPin) -> VenueReadPin {
    match pin {
        VenueReadPin::Manifest {
            contract_id,
            address,
            expected_codehash,
            proxy,
        } => VenueReadPin::Manifest {
            contract_id: String::from(contract_id.as_str()),
            address: *address,
            expected_codehash: *expected_codehash,
            proxy: proxy.as_ref().map(copy_manifest_proxy_evidence),
        },
        VenueReadPin::CloneOf {
            impl_contract_id,
            impl_address,
            impl_expected_codehash,
        } => VenueReadPin::CloneOf {
            impl_contract_id: String::from(impl_contract_id.as_str()),
            impl_address: *impl_address,
            impl_expected_codehash: *impl_expected_codehash,
        },
        VenueReadPin::Observed => VenueReadPin::Observed,
    }
}

fn copy_slice<T: Copy>(items: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(items.len());
    out.extend_from_slice(items);
    out
}

pub(super) fn copy_abi_shape(shape: &AbiShape) -> AbiShape {
    match shape {
        AbiShape::Scalar(s) => AbiShape::Scalar(*s),
        AbiShape::Array(inner) => AbiShape::Array(Box::new(copy_abi_shape(inner))),
        AbiShape::FixedArray(inner, n) => AbiShape::FixedArray(Box::new(copy_abi_shape(inner)), *n),
        AbiShape::Tuple(fields) => AbiShape::Tuple(
            fields
                .iter()
                .map(|(n, s)| (n.as_deref().map(String::from), copy_abi_shape(s)))
                .collect(),
        ),
    }
}

/// Helper to build a deep copy of [`VenueSpec`] without calling `.clone()`.
pub(super) fn copy_venue_spec(spec: &VenueSpec) -> VenueSpec {
    VenueSpec {
        name: String::from(spec.name.as_str()),
        chain: spec.chain,
        pool_kinds: spec
            .pool_kinds
            .iter()
            .filter_map(|s| PoolKindSlug::new(s.as_str()).ok())
            .collect(),
        kind: match &spec.kind {
            VenueKind::CommandBatch(b) => VenueKind::CommandBatch(CommandBatchSpec {
                target: b.target,
                selector: b.selector,
                forbidden_flags: b.forbidden_flags,
                exact_in: b
                    .exact_in
                    .iter()
                    .filter_map(|(k, v)| {
                        Some((PoolKindSlug::new(k.as_str()).ok()?, copy_command_layout(v)))
                    })
                    .collect(),
                balance_check: copy_command_layout(&b.balance_check),
                wrap_native: b.wrap_native.as_ref().map(copy_command_layout),
            }),
            VenueKind::PerLeg(p) => VenueKind::PerLeg(PerLegSpec {
                target: p.target,
                selector: p.selector,
                input: String::from(p.input.as_str()),
                fields: copy_slice(&p.fields),
                deadline_wrapper: p.deadline_wrapper,
            }),
        },
        eligibility: spec.eligibility.as_ref().map(|e| EligibilityTemplate {
            read: copy_read_template(&e.read),
            accept: e.accept,
        }),
        twap: spec.twap.as_ref().map(copy_read_template),
        fee_cap: spec.fee_cap.as_ref().map(copy_read_template),
    }
}

fn copy_command_layout(l: &CommandLayout) -> CommandLayout {
    CommandLayout {
        id: l.id,
        input: String::from(l.input.as_str()),
        fields: copy_slice(&l.fields),
    }
}

fn copy_read_template(r: &ReadTemplate) -> ReadTemplate {
    ReadTemplate {
        selector: r.selector,
        input: String::from(r.input.as_str()),
        output: copy_abi_shape(&r.output),
        pin: crate::observe::copy_code_identity(&r.pin),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_multicall_selector_matches_keccak256() {
        let digest = keccak256(b"multicall(uint256,bytes[])");
        assert_eq!(
            digest.as_slice().get(..4),
            Some(DEADLINE_MULTICALL_SELECTOR.as_slice()),
            "DEADLINE_MULTICALL_SELECTOR must match keccak256(\"multicall(uint256,bytes[])\")[..4]"
        );
    }
}
