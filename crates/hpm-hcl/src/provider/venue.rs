//! Compiles provider `venue` blocks and builds/decodes per-pool venue reads (design §3.3, §4.2,
//! §5.1, §5.5; PR-37.2).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use alloy_dyn_abi::DynSolType;
use alloy_json_abi::StateMutability;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use blake3::hazmat::HasherExt;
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
use super::resource::{attributes, chain_set, children, label, required_text, string_list};
use super::{
    CallNamespace, CompiledProvider, ProviderNamespaces, contract_ref, error, required_attr, string,
};
use crate::abi_shape::{AbiFunction, decode_outputs, output_value_shape, project_shape};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind};
use crate::contracts::{CompiledContract, ContractSource};
use hpm_registry::extract_eip1167_clone_target;

use crate::observe::{
    FastBytesBuildHasher, OutcomeLookup, PinStepOutcome, copy_manifest_proxy_evidence,
    copy_unavailable_reason, expected_manifest_proxy_evidence, manifest_prefetched_pin_reads,
    verify_manifest_contract_step,
};
use crate::recipe::{
    self, BinaryOp, BuiltinId, Literal, Namespace, Node, PoolValues, RecipeExpr, RecipeValue, Root,
    Scope, Site, Slot, TypedExpr, eval,
};

type FastMap<K, V> = HashMap<K, V, FastBytesBuildHasher>;
type FastSet<K> = HashSet<K, FastBytesBuildHasher>;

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

/// Zero-allocation attribute validator for venue blocks (`allowed.len() <= 8`), matching
/// `validate_fields` diagnostics verbatim.
fn validate_venue_attrs(
    arena: &AstArena,
    block: &BlockNode,
    allowed: &[&str],
) -> Result<(), Diagnostic> {
    let mut seen_mask: u32 = 0;
    for attr in attributes(arena, block) {
        let name = arena
            .resolve(attr.key)
            .ok_or_else(|| error(DiagCode::E1001, attr.key_span, "invalid provider attribute"))?;
        let Some(pos) = allowed.iter().position(|&a| a == name) else {
            return Err(error(
                DiagCode::E1001,
                attr.key_span,
                format!("unknown provider attribute {name}"),
            ));
        };
        let bit = u32::try_from(pos)
            .ok()
            .and_then(|shift| 1_u32.checked_shl(shift))
            .unwrap_or(0);
        if (seen_mask & bit) != 0 {
            return Err(error(
                DiagCode::E2105,
                attr.key_span,
                format!("provider attribute {name} is repeated"),
            ));
        }
        seen_mask |= bit;
    }
    Ok(())
}

/// Demand-populates only `contract.*` and `deployment.*` roots referenced by `expr` into a fresh
/// `Site::Eligibility` env, avoiding `O((N + D) log(N + D))` full namespace clones per venue.
fn eligibility_env_for_expr(
    expr: &RecipeExpr,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> recipe::Env {
    let mut env = recipe::Env::new(Site::Eligibility);
    populate_eligibility_roots(expr, namespaces, chain, &mut env);
    env
}

fn populate_eligibility_roots(
    expr: &RecipeExpr,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut recipe::Env,
) {
    match expr {
        RecipeExpr::Literal { .. } | RecipeExpr::Local { .. } => {}
        RecipeExpr::Root { root, field, .. } => match root {
            Root::Contract
                if !env.contracts.contains(field.as_str())
                    && namespaces
                        .contract(field.as_str())
                        .is_some_and(|c| c.chain == chain) =>
            {
                env.contracts.insert(String::from(field.as_str()));
            }
            Root::Deployment
                if !env.deployments.contains(field.as_str())
                    && namespaces.deployment(field.as_str(), chain).is_some() =>
            {
                env.deployments.insert(String::from(field.as_str()));
            }
            _ => {}
        },
        RecipeExpr::Field { base, .. }
        | RecipeExpr::Position { base, .. }
        | RecipeExpr::Unary { operand: base, .. } => {
            populate_eligibility_roots(base, namespaces, chain, env);
        }
        RecipeExpr::Index { base, key, .. } => {
            populate_eligibility_roots(base, namespaces, chain, env);
            populate_eligibility_roots(key, namespaces, chain, env);
        }
        RecipeExpr::Binary { lhs, rhs, .. } => {
            populate_eligibility_roots(lhs, namespaces, chain, env);
            populate_eligibility_roots(rhs, namespaces, chain, env);
        }
        RecipeExpr::Conditional {
            condition,
            then,
            otherwise,
            ..
        } => {
            populate_eligibility_roots(condition, namespaces, chain, env);
            populate_eligibility_roots(then, namespaces, chain, env);
            populate_eligibility_roots(otherwise, namespaces, chain, env);
        }
        RecipeExpr::List { items, .. }
        | RecipeExpr::Builtin { args: items, .. }
        | RecipeExpr::Call { args: items, .. } => {
            for item in items {
                populate_eligibility_roots(item, namespaces, chain, env);
            }
        }
        RecipeExpr::Object { fields, .. } => {
            for (_, val) in fields {
                populate_eligibility_roots(val, namespaces, chain, env);
            }
        }
        RecipeExpr::For(comp) => {
            populate_eligibility_roots(&comp.collection, namespaces, chain, env);
            if let Some(k) = &comp.key {
                populate_eligibility_roots(k, namespaces, chain, env);
            }
            populate_eligibility_roots(&comp.value, namespaces, chain, env);
            if let Some(f) = &comp.filter {
                populate_eligibility_roots(f, namespaces, chain, env);
            }
        }
    }
}

fn parse_venue_pool_kinds<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    name: &str,
) -> Result<(Vec<PoolKindSlug>, FastSet<&'a str>), Diagnostic> {
    let raw_kinds = string_list(
        arena,
        required_attr(arena, block, "pool_kinds")?,
        block.ident_span,
    )?;
    let mut pool_kinds = Vec::with_capacity(raw_kinds.len());
    let mut seen_kinds: FastSet<&'a str> =
        FastSet::with_capacity_and_hasher(raw_kinds.len(), FastBytesBuildHasher);
    for (raw, span) in raw_kinds {
        let slug =
            PoolKindSlug::new(raw).map_err(|err| error(err.diag_code(), span, err.to_string()))?;
        if !seen_kinds.insert(raw) {
            return Err(error(
                DiagCode::E2105,
                span,
                format!("duplicate pool_kind `{raw}` on venue `{name}`"),
            ));
        }
        pool_kinds.push(slug);
    }
    Ok((pool_kinds, seen_kinds))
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
    validate_venue_attrs(arena, block, &["chains", "pool_kinds", "fee_cap_ppm"])?;

    let chains = chain_set(
        arena,
        required_attr(arena, block, "chains")?,
        block.ident_span,
    )?;
    let (mut pool_kinds, pool_kind_set) = parse_venue_pool_kinds(arena, block, name)?;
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
    let mut cached_batch_body: Option<CompiledBatchBody> = None;
    let total_chains = chains.len();
    let mut compiled = Vec::with_capacity(total_chains);
    for (chain_idx, chain) in chains.into_iter().enumerate() {
        let pass = if chain_idx.saturating_add(1) == total_chains {
            ChainPass::Final
        } else {
            ChainPass::Intermediate
        };
        let kinds_copy = if pass == ChainPass::Final {
            core::mem::take(&mut pool_kinds)
        } else {
            pool_kinds
                .iter()
                .filter_map(|slug| PoolKindSlug::new(slug.as_str()).ok())
                .collect()
        };
        compiled.push(compile_venue_for_chain(
            arena,
            block,
            name,
            chain,
            pass,
            kinds_copy,
            &pool_kind_set,
            &blocks,
            fee_cap_attr,
            namespaces,
            &mut cached_batch_body,
        )?);
    }

    Ok(compiled)
}

#[expect(
    clippy::too_many_arguments,
    reason = "per-chain venue compilation borrows shared parsed venue structures"
)]
fn compile_venue_for_chain<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    name: &str,
    chain: Chain,
    pass: ChainPass,
    pool_kinds: Vec<PoolKindSlug>,
    pool_kind_set: &FastSet<&str>,
    blocks: &VenueBlocks<'a>,
    fee_cap_attr: Option<&crate::ast::AttrNode>,
    namespaces: &ProviderNamespaces,
    cached_batch_body: &mut Option<CompiledBatchBody>,
) -> Result<CompiledVenue, Diagnostic> {
    let (kind, target_contract_id, per_leg_bounds, per_leg_packed_path) = if let Some(batch) =
        blocks.batch
    {
        let (spec, id) = compile_batch(
            arena,
            batch,
            pool_kind_set,
            namespaces,
            chain,
            cached_batch_body,
            pass,
        )?;
        (VenueKind::CommandBatch(spec), id, Vec::new(), None)
    } else if let Some(per_leg) = blocks.per_leg {
        let (spec, id, bounds, packed_path) = compile_per_leg(arena, per_leg, namespaces, chain)?;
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

    Ok(CompiledVenue {
        spec: VenueSpec {
            name: String::from(name),
            chain,
            pool_kinds,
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
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainPass {
    Intermediate,
    Final,
}

struct CompiledBatchBody {
    forbidden_flags: u8,
    exact_in: BTreeMap<PoolKindSlug, CommandLayout>,
    balance_check: CommandLayout,
    wrap_native: Option<CommandLayout>,
}

impl CompiledBatchBody {
    fn duplicate(&self) -> Self {
        Self {
            forbidden_flags: self.forbidden_flags,
            exact_in: self
                .exact_in
                .iter()
                .filter_map(|(k, v)| {
                    Some((PoolKindSlug::new(k.as_str()).ok()?, copy_command_layout(v)))
                })
                .collect(),
            balance_check: copy_command_layout(&self.balance_check),
            wrap_native: self.wrap_native.as_ref().map(copy_command_layout),
        }
    }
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

fn compile_batch_command<'a>(
    arena: &'a AstArena,
    child: &BlockNode,
    forbidden_flags: u8,
    pool_kind_set: &FastSet<&str>,
    seen_labels: &mut FastSet<&'a str>,
    tuple_arity_cache: &mut FastMap<&'a str, usize>,
) -> Result<(BatchCommandRole, CommandLayout), Diagnostic> {
    if child.kind != BlockKind::Command {
        return Err(error(
            DiagCode::E1001,
            child.ident_span,
            "unexpected child block inside `batch` (expected `command`)",
        ));
    }
    let cmd_label = label(arena, child, 0)?;
    if !seen_labels.insert(cmd_label) {
        return Err(error(
            DiagCode::E2105,
            child.ident_span,
            format!("duplicate command `{cmd_label}` in `batch`"),
        ));
    }
    validate_venue_attrs(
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
    validate_command_tuple_cached(input_str, input_span, fields.len(), tuple_arity_cache)?;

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
            if !pool_kind_set.contains(pk.as_str()) {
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

fn compile_batch_body(
    arena: &AstArena,
    block: &BlockNode,
    pool_kind_set: &FastSet<&str>,
) -> Result<CompiledBatchBody, Diagnostic> {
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
    let mut seen_labels: FastSet<&str> = FastSet::with_hasher(FastBytesBuildHasher);
    let mut tuple_arity_cache: FastMap<&str, usize> = FastMap::with_hasher(FastBytesBuildHasher);

    for child in children(arena, block) {
        let (role, layout) = compile_batch_command(
            arena,
            child,
            forbidden_flags,
            pool_kind_set,
            &mut seen_labels,
            &mut tuple_arity_cache,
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

    Ok(CompiledBatchBody {
        forbidden_flags,
        exact_in,
        balance_check,
        wrap_native,
    })
}

fn compile_batch(
    arena: &AstArena,
    block: &BlockNode,
    pool_kind_set: &FastSet<&str>,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    cached_body: &mut Option<CompiledBatchBody>,
    pass: ChainPass,
) -> Result<(CommandBatchSpec, ContractId), Diagnostic> {
    validate_venue_attrs(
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

    let body = match (pass, cached_body.as_ref()) {
        (ChainPass::Final, Some(_)) => match cached_body.take() {
            Some(b) => b,
            None => compile_batch_body(arena, block, pool_kind_set)?,
        },
        (ChainPass::Intermediate, Some(existing)) => existing.duplicate(),
        (ChainPass::Final, None) => compile_batch_body(arena, block, pool_kind_set)?,
        (ChainPass::Intermediate, None) => {
            let compiled = compile_batch_body(arena, block, pool_kind_set)?;
            let dup = compiled.duplicate();
            *cached_body = Some(compiled);
            dup
        }
    };

    Ok((
        CommandBatchSpec {
            target: target_addr,
            selector,
            forbidden_flags: body.forbidden_flags,
            exact_in: body.exact_in,
            balance_check: body.balance_check,
            wrap_native: body.wrap_native,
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
    validate_venue_attrs(arena, block, &["target", "call"])?;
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
    let env = eligibility_env_for_expr(&call_expr, namespaces, chain);
    let typed_call = recipe::typecheck_with_abi(&call_expr, &env, namespace, &abi)?;
    let Node::Call { function, .. } = &typed_call.node else {
        return Err(error(
            DiagCode::E3102,
            typed_call.span,
            "expected ABI call in `per_leg.call`",
        ));
    };

    let (input_tuple, fields, has_bytes_path) = derive_per_leg_layout(function, typed_call.span)?;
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
    let env = recipe::Env::new(Site::Eligibility);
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
        validate_venue_attrs(arena, child, &["by"])?;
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
    let env = eligibility_env_for_expr(call_side, namespaces, chain);
    let (read_tpl, compiled_read) = compile_venue_call_expr(
        call_side, namespace, *call_span, None, namespaces, chain, &env,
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
    validate_venue_attrs(arena, block, &["pool_registered"])?;
    let expr_id = required_attr(arena, block, "pool_registered")?;
    let lowered = recipe::lower(arena, expr_id)?;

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
    validate_venue_attrs(arena, block, &["call", "pin"])?;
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
    let env = eligibility_env_for_expr(&substituted, namespaces, chain);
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
    let env = eligibility_env_for_expr(&lowered, namespaces, chain);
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
    let mut matching_count: usize = 0;
    for venue in venues {
        if venue.spec.chain == chain && !venue.spec.pool_kinds.is_empty() {
            matching_count = matching_count.saturating_add(1);
        }
    }
    if matching_count == 0 {
        return VenueSeeds {
            pools: BTreeMap::new(),
        };
    }

    let mut candidate_pools: Vec<Address> = Vec::new();
    for res in desired.resources.values() {
        if res.chain != chain {
            continue;
        }
        for val in res.attrs.values() {
            match val {
                AttrValue::Address(addr) => candidate_pools.push(*addr),
                AttrValue::Weights(weights) => {
                    for (pool, _) in weights.entries() {
                        candidate_pools.push(*pool);
                    }
                }
                _ => {}
            }
        }
    }
    candidate_pools.sort_unstable();
    candidate_pools.dedup();

    let mut pools = BTreeMap::new();
    let mut remaining = matching_count;
    for venue in venues {
        if venue.spec.chain == chain && !venue.spec.pool_kinds.is_empty() {
            remaining = remaining.saturating_sub(1);
            let list = if remaining == 0 {
                core::mem::take(&mut candidate_pools)
            } else {
                copy_slice(&candidate_pools)
            };
            pools.insert(String::from(venue.spec.name.as_str()), list);
        }
    }
    VenueSeeds { pools }
}

/// Fast BLAKE3 `ReadCallId` hasher reusing the derived `"hpm.dev/v2/read-call"` context key and
/// packing small `Code` / `EthCall` frames on the stack (bit-exact with `CanonicalWriter`).
#[derive(Clone, Copy)]
struct ReadIdHasher {
    ctx_key: blake3::hazmat::ContextKey,
    chain_le: [u8; 8],
}

impl ReadIdHasher {
    #[inline]
    fn new(chain: Chain) -> Self {
        static CTX_KEY: OnceLock<blake3::hazmat::ContextKey> = OnceLock::new();
        let ctx_key = *CTX_KEY
            .get_or_init(|| blake3::hazmat::hash_derive_key_context("hpm.dev/v2/read-call"));
        Self {
            ctx_key,
            chain_le: chain.chain_id().0.to_le_bytes(),
        }
    }

    #[inline]
    fn code(&self, address: Address) -> ReadCallId {
        let mut buf = [0u8; 29];
        if let Some(dst) = buf.get_mut(0..8) {
            dst.copy_from_slice(&self.chain_le);
        }
        if let Some(tag) = buf.get_mut(8) {
            *tag = 1;
        }
        if let Some(dst) = buf.get_mut(9..29) {
            dst.copy_from_slice(address.as_slice());
        }
        let mut h = blake3::Hasher::new_from_context_key(&self.ctx_key);
        h.update(&buf);
        ReadCallId(B256::from(*h.finalize().as_bytes()))
    }

    #[inline]
    fn eth_call(&self, target: Address, calldata: &[u8]) -> ReadCallId {
        let len_le = u64::try_from(calldata.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes();
        let mut h = blake3::Hasher::new_from_context_key(&self.ctx_key);
        if calldata.len() <= 160 {
            let mut buf = [0u8; 197];
            if let Some(dst) = buf.get_mut(0..8) {
                dst.copy_from_slice(&self.chain_le);
            }
            if let Some(dst) = buf.get_mut(9..29) {
                dst.copy_from_slice(target.as_slice());
            }
            if let Some(dst) = buf.get_mut(29..37) {
                dst.copy_from_slice(&len_le);
            }
            let total = 37usize.saturating_add(calldata.len());
            if let Some(dst) = buf.get_mut(37..total) {
                dst.copy_from_slice(calldata);
            }
            h.update(buf.get(..total).unwrap_or(&[]));
        } else {
            let mut hdr = [0u8; 37];
            if let Some(dst) = hdr.get_mut(0..8) {
                dst.copy_from_slice(&self.chain_le);
            }
            if let Some(dst) = hdr.get_mut(9..29) {
                dst.copy_from_slice(target.as_slice());
            }
            if let Some(dst) = hdr.get_mut(29..37) {
                dst.copy_from_slice(&len_le);
            }
            h.update(&hdr);
            h.update(calldata);
        }
        ReadCallId(B256::from(*h.finalize().as_bytes()))
    }
}

/// First-wins deduplicating collector producing calls in canonical ascending `ReadCallId` order.
struct ReadCallCollector {
    seen: FastSet<ReadCallId>,
    calls: Vec<ReadCall>,
}

impl ReadCallCollector {
    fn with_capacity(cap: usize) -> Self {
        Self {
            seen: FastSet::with_capacity_and_hasher(cap, FastBytesBuildHasher),
            calls: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn insert_with(&mut self, id: ReadCallId, make: impl FnOnce() -> ReadCall) {
        if self.seen.insert(id) {
            self.calls.push(make());
        }
    }

    #[inline]
    fn insert(&mut self, call: ReadCall) {
        if self.seen.insert(call.id) {
            self.calls.push(call);
        }
    }

    fn into_sorted_calls(mut self) -> Vec<ReadCall> {
        self.calls.sort_unstable_by_key(|c| c.id);
        self.calls
    }
}

/// Lazy outcome lookup: zero allocations when unused or when `prior_results` is strictly sorted;
/// builds an `O(1)` `FastMap` on demand for unsorted inputs or full-batch decoding.
enum FastOutcomeLookup<'a> {
    Lazy(&'a [ReadResult]),
    Sorted(&'a [ReadResult]),
    Hashed(FastMap<ReadCallId, &'a ReadOutcome>),
}

impl<'a> FastOutcomeLookup<'a> {
    fn hashed(results: &'a [ReadResult]) -> Self {
        let mut map = FastMap::with_capacity_and_hasher(results.len(), FastBytesBuildHasher);
        for r in results {
            map.insert(r.id, &r.outcome);
        }
        Self::Hashed(map)
    }

    #[inline]
    fn get(&mut self, id: &ReadCallId) -> Option<&'a ReadOutcome> {
        if let Self::Lazy(slice) = *self {
            let strictly_sorted = slice.array_windows().all(|[a, b]| a.id < b.id);
            *self = if strictly_sorted {
                Self::Sorted(slice)
            } else {
                Self::hashed(slice)
            };
        }
        match self {
            Self::Lazy(_) => None,
            Self::Sorted(slice) => slice
                .binary_search_by_key(id, |r| r.id)
                .ok()
                .and_then(|idx| slice.get(idx).map(|r| &r.outcome)),
            Self::Hashed(map) => map.get(id).copied(),
        }
    }

    #[inline]
    fn contains_key(&mut self, id: &ReadCallId) -> bool {
        self.get(id).is_some()
    }
}

/// Runs `verify_manifest_contract_step` against `FastOutcomeLookup` via a tiny on-demand local
/// `BTreeMap` of only the 1–4 manifest pin reads, avoiding full-batch `BTreeMap` construction.
fn verify_manifest_step_on_fast<'a>(
    contract: &CompiledContract,
    target: Address,
    chain: Chain,
    lookup: &mut FastOutcomeLookup<'a>,
) -> PinStepOutcome {
    if target != contract.address {
        return PinStepOutcome::Failed;
    }
    let mut mini: BTreeMap<ReadCallId, &'a ReadOutcome> = BTreeMap::new();
    for _ in 0..4 {
        let outcome = verify_manifest_contract_step(
            contract,
            target,
            chain,
            OutcomeLookup::Borrowed(&mini),
            MetamorphicPolicy::RejectSelfDestruct,
        );
        let PinStepOutcome::NeedReads(missing) = outcome else {
            return outcome;
        };
        let mut added_any = false;
        let mut still_missing = Vec::new();
        for rc in missing {
            if let Some(ans) = lookup.get(&rc.id) {
                mini.insert(rc.id, ans);
                added_any = true;
            } else {
                still_missing.push(rc);
            }
        }
        if !still_missing.is_empty() || !added_any {
            return PinStepOutcome::NeedReads(still_missing);
        }
    }
    PinStepOutcome::Failed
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
    if pools.is_empty() {
        return ReadBatch {
            chain,
            block,
            calls: Vec::new(),
        };
    }

    let mut prepared = PreparedVenueIndex::for_reads(venues, chain, window_secs);
    if prepared.by_pool_kind.is_empty() {
        return ReadBatch {
            chain,
            block,
            calls: Vec::new(),
        };
    }

    let hasher = ReadIdHasher::new(chain);
    let mut collector = ReadCallCollector::with_capacity(pools.len().saturating_mul(4));
    let mut emitted_manifest_pins: FastSet<(usize, &str)> =
        FastSet::with_hasher(FastBytesBuildHasher);

    for (pool_addr, pool_kind) in pools {
        let Some((venue_idx, pv)) = prepared.get_or_prepare(pool_kind) else {
            continue;
        };

        if let Some(elig) = &pv.venue.eligibility
            && let Some(target) = push_venue_call_read(
                &hasher,
                chain,
                &elig.read,
                &pv.elig_call,
                *pool_addr,
                pool_kind,
                &block,
                &mut collector,
            )
        {
            emit_pin_code_reads_cached(
                &hasher,
                venue_idx,
                &elig.read.pin,
                pv.provider,
                chain,
                target,
                &mut emitted_manifest_pins,
                &mut collector,
            );
        }

        if let Some(twap) = &pv.venue.twap
            && let Some(twap_calldata) = &pv.twap_calldata
        {
            let target = twap.static_target.unwrap_or(*pool_addr);
            let id = hasher.eth_call(target, twap_calldata.as_ref());
            collector.insert_with(id, || ReadCall {
                id,
                kind: ReadKind::EthCall {
                    target,
                    calldata: Bytes::clone(twap_calldata),
                },
            });
            emit_pin_code_reads_cached(
                &hasher,
                venue_idx,
                &twap.pin,
                pv.provider,
                chain,
                target,
                &mut emitted_manifest_pins,
                &mut collector,
            );
        }

        if let Some(fee_cap) = &pv.venue.fee_cap
            && let Some(target) = push_venue_call_read(
                &hasher,
                chain,
                &fee_cap.read,
                &pv.fee_cap_call,
                *pool_addr,
                pool_kind,
                &block,
                &mut collector,
            )
        {
            emit_pin_code_reads_cached(
                &hasher,
                venue_idx,
                &fee_cap.read.pin,
                pv.provider,
                chain,
                target,
                &mut emitted_manifest_pins,
                &mut collector,
            );
        }
    }

    ReadBatch {
        chain,
        block,
        calls: collector.into_sorted_calls(),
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
    if pools.is_empty() {
        return None;
    }
    let chain = block.chain;
    let mut prepared = PreparedVenueIndex::for_followup(venues, chain);
    if prepared.by_pool_kind.is_empty() {
        return None;
    }

    let hasher = ReadIdHasher::new(chain);
    let mut lookup = FastOutcomeLookup::Lazy(prior_results);
    let mut collector = ReadCallCollector::with_capacity(0);
    let mut checked_manifest_pins: FastSet<(usize, &str, Address)> =
        FastSet::with_hasher(FastBytesBuildHasher);

    for (pool_addr, pool_kind) in pools {
        let Some((venue_idx, pv)) = prepared.get_or_prepare(pool_kind) else {
            continue;
        };
        if !pv.has_non_observed_pin {
            continue;
        }

        if let Some(elig) = &pv.venue.eligibility
            && !matches!(elig.read.pin, VenueReadPin::Observed)
            && let Some(target) =
                eval_venue_target_fast(&elig.read, &pv.elig_call, *pool_addr, pool_kind, &block)
        {
            collect_pin_followup_reads_cached(
                &hasher,
                venue_idx,
                &elig.read.pin,
                pv.provider,
                chain,
                target,
                &mut lookup,
                &mut checked_manifest_pins,
                &mut collector,
            );
        }
        if let Some(twap) = &pv.venue.twap
            && !matches!(twap.pin, VenueReadPin::Observed)
        {
            let target = twap.static_target.unwrap_or(*pool_addr);
            collect_pin_followup_reads_cached(
                &hasher,
                venue_idx,
                &twap.pin,
                pv.provider,
                chain,
                target,
                &mut lookup,
                &mut checked_manifest_pins,
                &mut collector,
            );
        }
        if let Some(fee_cap) = &pv.venue.fee_cap
            && !matches!(fee_cap.read.pin, VenueReadPin::Observed)
            && let Some(target) = eval_venue_target_fast(
                &fee_cap.read,
                &pv.fee_cap_call,
                *pool_addr,
                pool_kind,
                &block,
            )
        {
            collect_pin_followup_reads_cached(
                &hasher,
                venue_idx,
                &fee_cap.read.pin,
                pv.provider,
                chain,
                target,
                &mut lookup,
                &mut checked_manifest_pins,
                &mut collector,
            );
        }
    }

    if collector.calls.is_empty() {
        None
    } else {
        Some(ReadBatch {
            chain,
            block,
            calls: collector.into_sorted_calls(),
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
    let mut facts = VenueFacts::default();
    if pools.is_empty() {
        return facts;
    }

    let mut prepared = PreparedVenueIndex::for_decode(venues, chain, window_secs);
    if prepared.by_pool_kind.is_empty() {
        return facts;
    }

    let hasher = ReadIdHasher::new(chain);
    let mut lookup = FastOutcomeLookup::hashed(results);
    let dummy_block = BlockRef {
        chain,
        number: 0,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 0,
    };
    let mut verified_manifest_pins: FastMap<(usize, &str, Address), bool> =
        FastMap::with_hasher(FastBytesBuildHasher);

    for (pool_addr, pool_kind) in pools {
        let Some((venue_idx, pv)) = prepared.get_or_prepare(pool_kind) else {
            continue;
        };
        decode_pool_venue_facts(
            &hasher,
            chain,
            venue_idx,
            pv,
            *pool_addr,
            pool_kind,
            window_secs,
            &dummy_block,
            &mut lookup,
            &mut verified_manifest_pins,
            &mut facts,
        );
    }

    facts
}

#[expect(
    clippy::too_many_arguments,
    reason = "per-pool venue fact decoder borrows batch-level maps and caches without wrapper allocations"
)]
fn decode_pool_venue_facts<'a>(
    hasher: &ReadIdHasher,
    chain: Chain,
    venue_idx: usize,
    pv: &PreparedVenue<'a>,
    pool_addr: Address,
    pool_kind: &PoolKindSlug,
    window_secs: u32,
    dummy_block: &BlockRef,
    lookup: &mut FastOutcomeLookup<'_>,
    verified_manifest_pins: &mut FastMap<(usize, &'a str, Address), bool>,
    facts: &mut VenueFacts,
) {
    if let Some(elig) = &pv.venue.eligibility {
        let verdict = match eval_venue_decode_call(
            hasher,
            &elig.read,
            &pv.elig_call,
            pool_addr,
            pool_kind,
            dummy_block,
            |target| {
                verify_venue_pin_fast(
                    hasher,
                    venue_idx,
                    &elig.read.pin,
                    pv.provider,
                    target,
                    chain,
                    lookup,
                    verified_manifest_pins,
                )
            },
        ) {
            DecodeCallLookup::MissingWitness => {
                Observed::Unavailable(UnavailableReason::MissingWitness)
            }
            DecodeCallLookup::CodePinFailed => Observed::Unavailable(UnavailableReason::CodePin),
            DecodeCallLookup::Ready(id) => decode_eligibility_outcome_fast(
                lookup.get(&id),
                &pv.elig_decoder,
                elig.predicate,
                elig.expected_address,
            ),
        };
        facts.eligible.insert(pool_addr, verdict);
    }

    if let Some(twap) = &pv.venue.twap {
        let target = twap.static_target.unwrap_or(pool_addr);
        let tick = if verify_venue_pin_fast(
            hasher,
            venue_idx,
            &twap.pin,
            pv.provider,
            target,
            chain,
            lookup,
            verified_manifest_pins,
        ) {
            let id = hasher.eth_call(target, &pv.twap_calldata_buf);
            decode_twap_outcome_fast(lookup.get(&id), &pv.twap_decoder, window_secs)
        } else {
            Observed::Unavailable(UnavailableReason::CodePin)
        };
        facts.mean_tick.insert(pool_addr, tick);
    }

    if let Some(fee_cap) = &pv.venue.fee_cap {
        let cap = match eval_venue_decode_call(
            hasher,
            &fee_cap.read,
            &pv.fee_cap_call,
            pool_addr,
            pool_kind,
            dummy_block,
            |target| {
                verify_venue_pin_fast(
                    hasher,
                    venue_idx,
                    &fee_cap.read.pin,
                    pv.provider,
                    target,
                    chain,
                    lookup,
                    verified_manifest_pins,
                )
            },
        ) {
            DecodeCallLookup::MissingWitness => {
                Observed::Unavailable(UnavailableReason::MissingWitness)
            }
            DecodeCallLookup::CodePinFailed => Observed::Unavailable(UnavailableReason::CodePin),
            DecodeCallLookup::Ready(id) => decode_fee_cap_outcome_fast(
                lookup.get(&id),
                &pv.fee_cap_decoder,
                fee_cap.field_name.as_deref(),
            ),
        };
        facts.fee_cap_ppm.insert(pool_addr, cap);
    }
}

// ============================================================================
// Batch-prepared venue index, fast call encoders, pin memoization & decoders
// ============================================================================

/// Fast-path classification of a compiled per-pool venue read call.
enum VenueCallFast {
    /// Zero-argument call with pre-encoded 4-byte selector (optional shared `Bytes` for `reads`).
    ZeroArg {
        selector: [u8; 4],
        cached_bytes: Option<Bytes>,
    },
    /// Single `address` parameter equal to `pool.address` (36-byte stack calldata).
    SinglePoolAddr([u8; 4]),
    /// Arbitrary recipe call expression (falls back to `recipe::eval`).
    General,
}

#[derive(Clone, Copy)]
enum PrepareMode {
    Reads(u32),
    Followup,
    Decode(u32),
}

impl VenueCallFast {
    fn classify(read: &CompiledVenueRead, mode: PrepareMode) -> Self {
        let Node::Call { function, args } = &read.call.node else {
            return Self::General;
        };
        let AbiShape::Tuple(params) = &function.inputs else {
            return Self::General;
        };
        if args.is_empty() && params.is_empty() {
            let cached_bytes = matches!(mode, PrepareMode::Reads(_))
                .then(|| Bytes::copy_from_slice(&function.selector));
            return Self::ZeroArg {
                selector: function.selector,
                cached_bytes,
            };
        }
        if let [arg] = args.as_slice()
            && matches!(arg.node, Node::Slot(Slot::PoolAddress))
            && matches!(
                params.as_slice(),
                [(_, AbiShape::Scalar(AbiScalar::Address))]
            )
        {
            return Self::SinglePoolAddr(function.selector);
        }
        Self::General
    }
}

/// Pre-validated static ABI scalar descriptor (padding precomputed once per venue).
#[derive(Clone, Copy)]
enum FastStaticScalar {
    Bool,
    Address,
    Uint { pad_bytes: u8 },
    Int { bits: u16, pad_bytes: u8 },
    FixedBytes { len: u8 },
}

enum EligibilityDecoder {
    None,
    Bool,
    Address { expected_address: Option<Address> },
    Fallback(Box<AbiShape>),
}

enum TwapDecoder {
    None,
    /// Canonical `(int<A>[], uint<B>[])` return (Uniswap v3 / Aero CL `observe(uint32[])`).
    IntAndUintArrayPair {
        int_bits: u16,
        int_pad_bytes: u8,
        uint_pad_bytes: u8,
    },
    Fallback(Box<AbiShape>),
}

enum FeeCapDecoder {
    None,
    /// Single scalar `uint<bits>` return (e.g. Uniswap v3 `fee() -> uint24`).
    ScalarUint {
        pad_bytes: u8,
    },
    /// Multi-field flat tuple of static scalars (e.g. Aero `dynamicFeeConfig`).
    FlatStaticTuple {
        fields: Vec<FastStaticScalar>,
        target_idx: usize,
        target_pad_bytes: u8,
    },
    Fallback(Box<AbiShape>),
}

struct PreparedVenue<'a> {
    venue: &'a CompiledVenue,
    provider: &'a CompiledProvider,
    has_non_observed_pin: bool,
    elig_call: VenueCallFast,
    fee_cap_call: VenueCallFast,
    twap_calldata: Option<Bytes>,
    twap_calldata_buf: [u8; 132],
    elig_decoder: EligibilityDecoder,
    twap_decoder: TwapDecoder,
    fee_cap_decoder: FeeCapDecoder,
}

impl<'a> PreparedVenue<'a> {
    fn build(venue: &'a CompiledVenue, provider: &'a CompiledProvider, mode: PrepareMode) -> Self {
        let has_non_observed_pin = venue
            .eligibility
            .as_ref()
            .is_some_and(|e| !matches!(e.read.pin, VenueReadPin::Observed))
            || venue
                .twap
                .as_ref()
                .is_some_and(|t| !matches!(t.pin, VenueReadPin::Observed))
            || venue
                .fee_cap
                .as_ref()
                .is_some_and(|f| !matches!(f.read.pin, VenueReadPin::Observed));
        let elig_call = venue
            .eligibility
            .as_ref()
            .map_or(VenueCallFast::General, |e| {
                VenueCallFast::classify(&e.read, mode)
            });
        let fee_cap_call = venue.fee_cap.as_ref().map_or(VenueCallFast::General, |f| {
            VenueCallFast::classify(&f.read, mode)
        });
        let (twap_calldata, twap_calldata_buf) = match (&venue.twap, mode) {
            (Some(twap), PrepareMode::Reads(w)) => {
                let buf = encode_twap_observe_array(twap.selector, w);
                (Some(Bytes::copy_from_slice(&buf)), buf)
            }
            (Some(twap), PrepareMode::Decode(w)) => {
                (None, encode_twap_observe_array(twap.selector, w))
            }
            _ => (None, [0_u8; 132]),
        };
        let (elig_decoder, twap_decoder, fee_cap_decoder) = match mode {
            PrepareMode::Decode(_) => (
                venue
                    .eligibility
                    .as_ref()
                    .map_or(EligibilityDecoder::None, build_eligibility_decoder),
                venue
                    .twap
                    .as_ref()
                    .map_or(TwapDecoder::None, build_twap_decoder),
                venue
                    .fee_cap
                    .as_ref()
                    .map_or(FeeCapDecoder::None, build_fee_cap_decoder),
            ),
            PrepareMode::Reads(_) | PrepareMode::Followup => (
                EligibilityDecoder::None,
                TwapDecoder::None,
                FeeCapDecoder::None,
            ),
        };
        Self {
            venue,
            provider,
            has_non_observed_pin,
            elig_call,
            fee_cap_call,
            twap_calldata,
            twap_calldata_buf,
            elig_decoder,
            twap_decoder,
            fee_cap_decoder,
        }
    }
}

struct PreparedVenueIndex<'a> {
    raw_venues: Vec<(&'a CompiledVenue, &'a CompiledProvider)>,
    prepared: Vec<Option<PreparedVenue<'a>>>,
    by_pool_kind: FastMap<&'a str, usize>,
    mode: PrepareMode,
    mru: Option<(&'a str, usize)>,
}

impl<'a> PreparedVenueIndex<'a> {
    fn for_reads(
        venues: &[(&'a CompiledVenue, &'a CompiledProvider)],
        chain: Chain,
        window_secs: u32,
    ) -> Self {
        Self::build(venues, chain, PrepareMode::Reads(window_secs))
    }

    fn for_followup(venues: &[(&'a CompiledVenue, &'a CompiledProvider)], chain: Chain) -> Self {
        Self::build(venues, chain, PrepareMode::Followup)
    }

    fn for_decode(
        venues: &[(&'a CompiledVenue, &'a CompiledProvider)],
        chain: Chain,
        window_secs: u32,
    ) -> Self {
        Self::build(venues, chain, PrepareMode::Decode(window_secs))
    }

    fn build(
        venues: &[(&'a CompiledVenue, &'a CompiledProvider)],
        chain: Chain,
        mode: PrepareMode,
    ) -> Self {
        let mut raw_venues = Vec::new();
        let mut by_pool_kind: FastMap<&'a str, usize> =
            FastMap::with_capacity_and_hasher(venues.len(), FastBytesBuildHasher);

        for &(venue, provider) in venues {
            if venue.spec.chain != chain || venue.spec.pool_kinds.is_empty() {
                continue;
            }
            let idx = raw_venues.len();
            let mut any_bound = false;
            for pk in &venue.spec.pool_kinds {
                let entry = by_pool_kind.entry(pk.as_str());
                if matches!(entry, std::collections::hash_map::Entry::Vacant(_)) {
                    entry.or_insert(idx);
                    any_bound = true;
                }
            }
            if any_bound {
                raw_venues.push((venue, provider));
            }
        }
        let mut prepared = Vec::with_capacity(raw_venues.len());
        prepared.resize_with(raw_venues.len(), || None);

        Self {
            raw_venues,
            prepared,
            by_pool_kind,
            mode,
            mru: None,
        }
    }

    #[inline]
    fn get_or_prepare(&mut self, pool_kind: &PoolKindSlug) -> Option<(usize, &PreparedVenue<'a>)> {
        let key = pool_kind.as_str();
        let idx = if let Some((last_k, last_idx)) = self.mru
            && last_k == key
        {
            last_idx
        } else {
            let (&stored_k, &found) = self.by_pool_kind.get_key_value(key)?;
            self.mru = Some((stored_k, found));
            found
        };
        let slot = self.prepared.get_mut(idx)?;
        if slot.is_none() {
            let &(venue, provider) = self.raw_venues.get(idx)?;
            *slot = Some(PreparedVenue::build(venue, provider, self.mode));
        }
        slot.as_ref().map(|pv| (idx, pv))
    }
}

enum DecodeCallLookup {
    MissingWitness,
    CodePinFailed,
    Ready(ReadCallId),
}

fn eval_venue_decode_call(
    hasher: &ReadIdHasher,
    read: &CompiledVenueRead,
    fast: &VenueCallFast,
    pool_addr: Address,
    pool_kind: &PoolKindSlug,
    block: &BlockRef,
    verify_pin: impl FnOnce(Address) -> bool,
) -> DecodeCallLookup {
    let target = read.static_target.unwrap_or(pool_addr);
    match fast {
        VenueCallFast::ZeroArg { selector, .. } => {
            if !verify_pin(target) {
                return DecodeCallLookup::CodePinFailed;
            }
            DecodeCallLookup::Ready(hasher.eth_call(target, selector))
        }
        VenueCallFast::SinglePoolAddr(selector) => {
            if !verify_pin(target) {
                return DecodeCallLookup::CodePinFailed;
            }
            let buf = encode_single_addr_call_array(*selector, pool_addr);
            DecodeCallLookup::Ready(hasher.eth_call(target, &buf))
        }
        VenueCallFast::General => {
            let Some((eval_target, calldata)) = eval_venue_call(read, pool_addr, pool_kind, block)
            else {
                return DecodeCallLookup::MissingWitness;
            };
            if !verify_pin(eval_target) {
                return DecodeCallLookup::CodePinFailed;
            }
            DecodeCallLookup::Ready(hasher.eth_call(eval_target, calldata.as_ref()))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows ReadIdHasher and ReadCallCollector directly to avoid per-pool allocations"
)]
fn push_venue_call_read(
    hasher: &ReadIdHasher,
    chain: Chain,
    read: &CompiledVenueRead,
    fast: &VenueCallFast,
    pool_addr: Address,
    pool_kind: &PoolKindSlug,
    block: &BlockRef,
    collector: &mut ReadCallCollector,
) -> Option<Address> {
    let target = read.static_target.unwrap_or(pool_addr);
    match fast {
        VenueCallFast::ZeroArg {
            selector,
            cached_bytes,
        } => {
            let id = hasher.eth_call(target, selector);
            collector.insert_with(id, || ReadCall {
                id,
                kind: ReadKind::EthCall {
                    target,
                    calldata: cached_bytes
                        .as_ref()
                        .map_or_else(|| Bytes::copy_from_slice(selector), Bytes::clone),
                },
            });
            Some(target)
        }
        VenueCallFast::SinglePoolAddr(selector) => {
            let buf = encode_single_addr_call_array(*selector, pool_addr);
            let id = hasher.eth_call(target, &buf);
            collector.insert_with(id, || ReadCall {
                id,
                kind: ReadKind::EthCall {
                    target,
                    calldata: Bytes::copy_from_slice(&buf),
                },
            });
            Some(target)
        }
        VenueCallFast::General => {
            let (eval_target, calldata) = eval_venue_call(read, pool_addr, pool_kind, block)?;
            let call = ReadCall::new(
                chain,
                ReadKind::EthCall {
                    target: eval_target,
                    calldata,
                },
            );
            collector.insert(call);
            Some(eval_target)
        }
    }
}

fn eval_venue_target_fast(
    read: &CompiledVenueRead,
    fast: &VenueCallFast,
    pool_addr: Address,
    pool_kind: &PoolKindSlug,
    block: &BlockRef,
) -> Option<Address> {
    match fast {
        VenueCallFast::ZeroArg { .. } | VenueCallFast::SinglePoolAddr(_) => {
            Some(read.static_target.unwrap_or(pool_addr))
        }
        VenueCallFast::General => {
            eval_venue_call(read, pool_addr, pool_kind, block).map(|(target, _)| target)
        }
    }
}

/// Computes `ReadCallId::of(chain, &ReadKind::EthCall { target, calldata })` without allocating
/// a [`Bytes`] buffer.
#[cfg(test)]
fn eth_call_read_id(chain: Chain, target: Address, calldata: &[u8]) -> ReadCallId {
    ReadIdHasher::new(chain).eth_call(target, calldata)
}

fn encode_single_addr_call_array(selector: [u8; 4], addr: Address) -> [u8; 36] {
    let mut out = [0_u8; 36];
    if let Some(dst) = out.get_mut(..4) {
        dst.copy_from_slice(&selector);
    }
    if let Some(dst) = out.get_mut(16..36) {
        dst.copy_from_slice(addr.as_slice());
    }
    out
}

fn encode_twap_observe_array(selector: [u8; 4], window_secs: u32) -> [u8; 132] {
    let mut out = [0_u8; 132];
    if let Some(dst) = out.get_mut(..4) {
        dst.copy_from_slice(&selector);
    }
    if let Some(byte) = out.get_mut(35) {
        *byte = 0x20;
    }
    if let Some(byte) = out.get_mut(67) {
        *byte = 2;
    }
    if let Some(dst) = out.get_mut(96..100) {
        dst.copy_from_slice(&window_secs.to_be_bytes());
    }
    out
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows ReadIdHasher, manifest pin cache, and ReadCallCollector directly"
)]
fn emit_pin_code_reads_cached<'a>(
    hasher: &ReadIdHasher,
    venue_idx: usize,
    pin: &'a VenueReadPin,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    emitted_manifest_pins: &mut FastSet<(usize, &'a str)>,
    collector: &mut ReadCallCollector,
) {
    let contract_id = match pin {
        VenueReadPin::Manifest { contract_id, .. } => contract_id.as_str(),
        VenueReadPin::CloneOf {
            impl_contract_id, ..
        } => {
            // Rev 5.1 (P2-2): ALWAYS read the per-pool clone bytecode at the same block.
            let id = hasher.code(target);
            collector.insert_with(id, || ReadCall {
                id,
                kind: ReadKind::Code { address: target },
            });
            impl_contract_id.as_str()
        }
        VenueReadPin::Observed => return,
    };
    if !emitted_manifest_pins.insert((venue_idx, contract_id)) {
        return;
    }
    if let Some(contract) = provider.namespaces.contract_by_id_str(contract_id, chain) {
        for rc in manifest_prefetched_pin_reads(contract, chain) {
            collector.insert(rc);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "memoized pin follow-up collector threads batch cache and deduplicated read collector"
)]
fn collect_pin_followup_reads_cached<'a>(
    hasher: &ReadIdHasher,
    venue_idx: usize,
    pin: &'a VenueReadPin,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    lookup: &mut FastOutcomeLookup<'_>,
    checked_manifest_pins: &mut FastSet<(usize, &'a str, Address)>,
    collector: &mut ReadCallCollector,
) {
    let (contract_id, verify_target) = match pin {
        VenueReadPin::Manifest { contract_id, .. } => (contract_id.as_str(), target),
        VenueReadPin::CloneOf {
            impl_contract_id,
            impl_address,
            ..
        } => {
            let id = hasher.code(target);
            if !lookup.contains_key(&id) {
                collector.insert_with(id, || ReadCall {
                    id,
                    kind: ReadKind::Code { address: target },
                });
            }
            (impl_contract_id.as_str(), *impl_address)
        }
        VenueReadPin::Observed => return,
    };
    if !checked_manifest_pins.insert((venue_idx, contract_id, verify_target)) {
        return;
    }
    let Some(contract) = provider.namespaces.contract_by_id_str(contract_id, chain) else {
        return;
    };
    if let PinStepOutcome::NeedReads(missing) =
        verify_manifest_step_on_fast(contract, verify_target, chain, lookup)
    {
        for rc in missing {
            if !lookup.contains_key(&rc.id) {
                collector.insert(rc);
            }
        }
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "preserved for direct unit-test coverage of BTreeMap-backed pin cache isolation"
    )
)]
fn verify_manifest_contract_cached<'a>(
    venue_idx: usize,
    contract_id: &'a str,
    verify_target: Address,
    provider: &CompiledProvider,
    chain: Chain,
    lookup: OutcomeLookup<'_>,
    cache: &mut BTreeMap<(usize, &'a str, Address), bool>,
) -> bool {
    let key = (venue_idx, contract_id, verify_target);
    if let Some(&ok) = cache.get(&key) {
        return ok;
    }
    let ok = provider
        .namespaces
        .contract_by_id_str(contract_id, chain)
        .is_some_and(|contract| {
            matches!(
                verify_manifest_contract_step(
                    contract,
                    verify_target,
                    chain,
                    lookup,
                    MetamorphicPolicy::RejectSelfDestruct,
                ),
                PinStepOutcome::Verified(_)
            )
        });
    cache.insert(key, ok);
    ok
}

fn verify_manifest_contract_fast<'a>(
    venue_idx: usize,
    contract_id: &'a str,
    verify_target: Address,
    provider: &CompiledProvider,
    chain: Chain,
    lookup: &mut FastOutcomeLookup<'_>,
    cache: &mut FastMap<(usize, &'a str, Address), bool>,
) -> bool {
    let key = (venue_idx, contract_id, verify_target);
    if let Some(&ok) = cache.get(&key) {
        return ok;
    }
    let ok = provider
        .namespaces
        .contract_by_id_str(contract_id, chain)
        .is_some_and(|contract| {
            matches!(
                verify_manifest_step_on_fast(contract, verify_target, chain, lookup),
                PinStepOutcome::Verified(_)
            )
        });
    cache.insert(key, ok);
    ok
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows ReadIdHasher, FastOutcomeLookup, and manifest pin cache directly"
)]
fn verify_venue_pin_fast<'a>(
    hasher: &ReadIdHasher,
    venue_idx: usize,
    pin: &'a VenueReadPin,
    provider: &CompiledProvider,
    target: Address,
    chain: Chain,
    lookup: &mut FastOutcomeLookup<'_>,
    cache: &mut FastMap<(usize, &'a str, Address), bool>,
) -> bool {
    match pin {
        VenueReadPin::Manifest {
            contract_id,
            address,
            ..
        } => {
            if *address != target {
                return false;
            }
            verify_manifest_contract_fast(
                venue_idx,
                contract_id.as_str(),
                target,
                provider,
                chain,
                lookup,
                cache,
            )
        }
        VenueReadPin::CloneOf {
            impl_contract_id,
            impl_address,
            ..
        } => {
            // Per-pool EIP-1167 bytecode check always runs independently for each pool address.
            let pool_code_id = hasher.code(target);
            let Some(ReadOutcome::Returned(pool_code)) = lookup.get(&pool_code_id) else {
                return false;
            };
            if extract_eip1167_clone_target(pool_code.as_ref()) != Some(*impl_address) {
                return false;
            }
            verify_manifest_contract_fast(
                venue_idx,
                impl_contract_id.as_str(),
                *impl_address,
                provider,
                chain,
                lookup,
                cache,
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

const WORD_64: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x40,
];
const WORD_160: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0xa0,
];
const WORD_2: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x02,
];

const fn is_valid_int_bits(bits: u16) -> bool {
    bits >= 8 && bits <= 256 && bits.is_multiple_of(8)
}

const fn is_valid_fixed_bytes_len(len: u8) -> bool {
    len >= 1 && len <= 32
}

fn wrap_return_shape(shape: &AbiShape) -> AbiShape {
    match shape {
        AbiShape::Tuple(_) => copy_abi_shape(shape),
        other => AbiShape::Tuple(vec![(None, copy_abi_shape(other))]),
    }
}

fn to_fast_static_scalar(shape: &AbiShape) -> Option<FastStaticScalar> {
    let AbiShape::Scalar(scalar) = shape else {
        return None;
    };
    match *scalar {
        AbiScalar::Bool => Some(FastStaticScalar::Bool),
        AbiScalar::Address => Some(FastStaticScalar::Address),
        AbiScalar::Uint(bits) if is_valid_int_bits(bits) => {
            let byte_width = u8::try_from(bits.checked_div(8)?).ok()?;
            Some(FastStaticScalar::Uint {
                pad_bytes: 32_u8.saturating_sub(byte_width),
            })
        }
        AbiScalar::Int(bits) if is_valid_int_bits(bits) => {
            let byte_width = u8::try_from(bits.checked_div(8)?).ok()?;
            Some(FastStaticScalar::Int {
                bits,
                pad_bytes: 32_u8.saturating_sub(byte_width),
            })
        }
        AbiScalar::FixedBytes(len) if is_valid_fixed_bytes_len(len) => {
            Some(FastStaticScalar::FixedBytes { len })
        }
        _ => None,
    }
}

fn build_eligibility_decoder(elig: &CompiledEligibility) -> EligibilityDecoder {
    match (elig.predicate, &elig.read.output) {
        (EligibilityPredicate::True, AbiShape::Scalar(AbiScalar::Bool)) => EligibilityDecoder::Bool,
        (EligibilityPredicate::NonZeroAddress, AbiShape::Scalar(AbiScalar::Address)) => {
            EligibilityDecoder::Address {
                expected_address: elig.expected_address,
            }
        }
        _ => EligibilityDecoder::Fallback(Box::new(wrap_return_shape(&elig.read.output))),
    }
}

fn build_twap_decoder(twap: &CompiledTwap) -> TwapDecoder {
    if let AbiShape::Tuple(fields) = &twap.output
        && let [(_, first), (_, second)] = fields.as_slice()
        && let AbiShape::Array(first_el) = first
        && let AbiShape::Array(second_el) = second
        && let Some(FastStaticScalar::Int {
            bits: int_bits,
            pad_bytes: int_pad_bytes,
        }) = to_fast_static_scalar(first_el)
        && let Some(FastStaticScalar::Uint {
            pad_bytes: uint_pad_bytes,
        }) = to_fast_static_scalar(second_el)
    {
        return TwapDecoder::IntAndUintArrayPair {
            int_bits,
            int_pad_bytes,
            uint_pad_bytes,
        };
    }
    TwapDecoder::Fallback(Box::new(wrap_return_shape(&twap.output)))
}

fn build_fee_cap_decoder(fee_cap: &CompiledFeeCap) -> FeeCapDecoder {
    match (fee_cap.field_name.as_deref(), &fee_cap.read.output) {
        (None, shape) => {
            if let Some(FastStaticScalar::Uint { pad_bytes }) = to_fast_static_scalar(shape) {
                return FeeCapDecoder::ScalarUint { pad_bytes };
            }
        }
        (Some(fname), AbiShape::Tuple(fields)) if fields.len() >= 2 => {
            let mut fast_fields = Vec::with_capacity(fields.len());
            let mut first_match: Option<(usize, FastStaticScalar)> = None;
            let mut all_static = true;
            for (idx, (name, field_shape)) in fields.iter().enumerate() {
                let Some(fast_scalar) = to_fast_static_scalar(field_shape) else {
                    all_static = false;
                    break;
                };
                if first_match.is_none() && name.as_deref() == Some(fname) {
                    first_match = Some((idx, fast_scalar));
                }
                fast_fields.push(fast_scalar);
            }
            if all_static
                && let Some((target_idx, FastStaticScalar::Uint { pad_bytes })) = first_match
            {
                return FeeCapDecoder::FlatStaticTuple {
                    fields: fast_fields,
                    target_idx,
                    target_pad_bytes: pad_bytes,
                };
            }
        }
        _ => {}
    }
    FeeCapDecoder::Fallback(Box::new(wrap_return_shape(&fee_cap.read.output)))
}

fn validate_bool_word(word: &[u8; 32]) -> Option<bool> {
    let (prefix, last) = word.split_at_checked(31)?;
    if !prefix.iter().all(|&b| b == 0) {
        return None;
    }
    match last {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

fn validate_address_word(word: &[u8; 32]) -> Option<Address> {
    let (prefix, addr_bytes) = word.split_at_checked(12)?;
    if !prefix.iter().all(|&b| b == 0) {
        return None;
    }
    Some(Address::from_slice(addr_bytes))
}

fn validate_int_word_pad(word: &[u8; 32], bits: u16, pad_bytes: usize) -> bool {
    if bits == 256 {
        return true;
    }
    let Some(&sign_byte) = word.get(pad_bytes) else {
        return false;
    };
    let expected_pad = if sign_byte & 0x80 != 0 { 0xff } else { 0x00 };
    word.get(..pad_bytes)
        .is_some_and(|pad| pad.iter().all(|&b| b == expected_pad))
}

fn validate_fast_static_scalar(word: &[u8; 32], scalar: FastStaticScalar) -> bool {
    match scalar {
        FastStaticScalar::Bool => validate_bool_word(word).is_some(),
        FastStaticScalar::Address => validate_address_word(word).is_some(),
        FastStaticScalar::Uint { pad_bytes } => word
            .get(..usize::from(pad_bytes))
            .is_some_and(|pad| pad.iter().all(|&b| b == 0)),
        FastStaticScalar::Int { bits, pad_bytes } => {
            validate_int_word_pad(word, bits, usize::from(pad_bytes))
        }
        FastStaticScalar::FixedBytes { len } => word
            .get(usize::from(len)..)
            .is_some_and(|tail| tail.iter().all(|&b| b == 0)),
    }
}

fn decode_uint_u32_word(word: &[u8; 32], pad_bytes: usize) -> Option<u32> {
    // Checking `0..pad_bytes.max(28)` validates both declared `uint<bits>` canonical zero padding
    // (when bits < 32, pad_bytes > 28) and exact `u32` range fit (bytes 0..28 must be zero).
    let zero_prefix_len = pad_bytes.max(28);
    if !word
        .get(..zero_prefix_len)
        .is_some_and(|prefix| prefix.iter().all(|&b| b == 0))
    {
        return None;
    }
    let tail: [u8; 4] = word.get(28..32)?.try_into().ok()?;
    Some(u32::from_be_bytes(tail))
}

fn decode_int_i128_word(word: &[u8; 32], bits: u16, pad_bytes: usize) -> Option<i128> {
    if !validate_int_word_pad(word, bits, pad_bytes) {
        return None;
    }
    if bits > 128 {
        let sign_byte = *word.get(16)?;
        let expected = if sign_byte & 0x80 != 0 { 0xff } else { 0x00 };
        if !word.get(..16)?.iter().all(|&b| b == expected) {
            return None;
        }
    }
    let tail: [u8; 16] = word.get(16..32)?.try_into().ok()?;
    Some(i128::from_be_bytes(tail))
}

fn word_as_usize(word: &[u8; 32]) -> Option<usize> {
    let (prefix, tail) = word.split_at_checked(24)?;
    if !prefix.iter().all(|&b| b == 0) {
        return None;
    }
    let low: [u8; 8] = tail.try_into().ok()?;
    usize::try_from(u64::from_be_bytes(low)).ok()
}

fn fast_decode_twap_pair(
    bytes: &[u8],
    int_bits: u16,
    int_pad_bytes: u8,
    uint_pad_bytes: u8,
    window_secs: u32,
) -> Option<i32> {
    let (header, tail) = bytes.split_at_checked(192)?;
    let (w0, rest) = header.split_at_checked(32)?;
    let (w1, rest) = rest.split_at_checked(32)?;
    let (w2, rest) = rest.split_at_checked(32)?;
    let (w3, rest) = rest.split_at_checked(32)?;
    let (w4, w5) = rest.split_at_checked(32)?;

    if w0 != WORD_64 || w1 != WORD_160 || w2 != WORD_2 {
        return None;
    }

    let len2_word: &[u8; 32] = w5.try_into().ok()?;
    let len2 = word_as_usize(len2_word)?;
    let expected_tail_len = len2.checked_mul(32)?;
    if tail.len() != expected_tail_len {
        return None;
    }

    if uint_pad_bytes > 0 {
        let uint_scalar = FastStaticScalar::Uint {
            pad_bytes: uint_pad_bytes,
        };
        let (words, rem) = tail.as_chunks::<32>();
        if !rem.is_empty() {
            return None;
        }
        for word in words {
            if !validate_fast_static_scalar(word, uint_scalar) {
                return None;
            }
        }
    }

    let then_word: &[u8; 32] = w3.try_into().ok()?;
    let now_word: &[u8; 32] = w4.try_into().ok()?;
    let then_i128 = decode_int_i128_word(then_word, int_bits, usize::from(int_pad_bytes))?;
    let now_i128 = decode_int_i128_word(now_word, int_bits, usize::from(int_pad_bytes))?;
    let delta = now_i128.checked_sub(then_i128)?;
    let mean = delta.div_euclid(i128::from(window_secs));
    i32::try_from(mean).ok()
}

fn decode_eligibility_outcome_fast(
    outcome: Option<&ReadOutcome>,
    decoder: &EligibilityDecoder,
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
            let raw = bytes.as_ref();
            match decoder {
                EligibilityDecoder::Bool => {
                    let Ok(word): Result<&[u8; 32], _> = raw.try_into() else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    validate_bool_word(word).map_or(
                        Observed::Unavailable(UnavailableReason::MissingWitness),
                        Observed::Known,
                    )
                }
                EligibilityDecoder::Address {
                    expected_address: exp,
                } => {
                    let Ok(word): Result<&[u8; 32], _> = raw.try_into() else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    let Some(addr) = validate_address_word(word) else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    let ok = addr != Address::ZERO && exp.is_none_or(|e| addr == e);
                    Observed::Known(ok)
                }
                EligibilityDecoder::Fallback(wrapped) => {
                    let Ok(val) = decode_outputs(raw, wrapped) else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    match (predicate, val) {
                        (EligibilityPredicate::True, AbiValue::Bool(b)) => Observed::Known(b),
                        (EligibilityPredicate::NonZeroAddress, AbiValue::Address(addr)) => {
                            let ok = addr != Address::ZERO
                                && expected_address.is_none_or(|exp| addr == exp);
                            Observed::Known(ok)
                        }
                        _ => Observed::Unavailable(UnavailableReason::MissingWitness),
                    }
                }
                EligibilityDecoder::None => {
                    Observed::Unavailable(UnavailableReason::MissingWitness)
                }
            }
        }
    }
}

fn decode_twap_outcome_fast(
    outcome: Option<&ReadOutcome>,
    decoder: &TwapDecoder,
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
            let raw = bytes.as_ref();
            match decoder {
                TwapDecoder::IntAndUintArrayPair {
                    int_bits,
                    int_pad_bytes,
                    uint_pad_bytes,
                } => fast_decode_twap_pair(
                    raw,
                    *int_bits,
                    *int_pad_bytes,
                    *uint_pad_bytes,
                    window_secs,
                )
                .map_or(
                    Observed::Unavailable(UnavailableReason::MissingWitness),
                    Observed::Known,
                ),
                TwapDecoder::Fallback(wrapped) => {
                    let Ok(val) = decode_outputs(raw, wrapped) else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    let tick_cums = match val {
                        AbiValue::Tuple(fields) => {
                            match fields.into_iter().next().map(|(_, v)| v) {
                                Some(AbiValue::Array(items)) => items,
                                _ => {
                                    return Observed::Unavailable(
                                        UnavailableReason::MissingWitness,
                                    );
                                }
                            }
                        }
                        AbiValue::Array(items) => items,
                        _ => return Observed::Unavailable(UnavailableReason::MissingWitness),
                    };
                    let [AbiValue::Int(cum_then, _), AbiValue::Int(cum_now, _)] =
                        tick_cums.as_slice()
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
                TwapDecoder::None => Observed::Unavailable(UnavailableReason::MissingWitness),
            }
        }
    }
}

fn decode_fee_cap_outcome_fast(
    outcome: Option<&ReadOutcome>,
    decoder: &FeeCapDecoder,
    field_name: Option<&str>,
) -> Observed<u32> {
    let Some(outcome) = outcome else {
        return Observed::Unavailable(UnavailableReason::MissingWitness);
    };
    match outcome {
        ReadOutcome::Reverted(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
        ReadOutcome::Unavailable(reason) => Observed::Unavailable(copy_unavailable_reason(reason)),
        ReadOutcome::Returned(bytes) => {
            let raw = bytes.as_ref();
            match decoder {
                FeeCapDecoder::ScalarUint { pad_bytes } => {
                    let Ok(word): Result<&[u8; 32], _> = raw.try_into() else {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    };
                    decode_uint_u32_word(word, usize::from(*pad_bytes)).map_or(
                        Observed::Unavailable(UnavailableReason::MissingWitness),
                        Observed::Known,
                    )
                }
                FeeCapDecoder::FlatStaticTuple {
                    fields,
                    target_idx,
                    target_pad_bytes,
                } => {
                    let (words, rem) = raw.as_chunks::<32>();
                    if !rem.is_empty() || words.len() != fields.len() {
                        return Observed::Unavailable(UnavailableReason::MissingWitness);
                    }
                    let mut result: Option<u32> = None;
                    for (idx, (&scalar, word)) in fields.iter().zip(words).enumerate() {
                        if idx == *target_idx {
                            let Some(v) =
                                decode_uint_u32_word(word, usize::from(*target_pad_bytes))
                            else {
                                return Observed::Unavailable(UnavailableReason::MissingWitness);
                            };
                            result = Some(v);
                        } else if !validate_fast_static_scalar(word, scalar) {
                            return Observed::Unavailable(UnavailableReason::MissingWitness);
                        }
                    }
                    result.map_or(
                        Observed::Unavailable(UnavailableReason::MissingWitness),
                        Observed::Known,
                    )
                }
                FeeCapDecoder::Fallback(wrapped) => {
                    let Ok(val) = decode_outputs(raw, wrapped) else {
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
                FeeCapDecoder::None => Observed::Unavailable(UnavailableReason::MissingWitness),
            }
        }
    }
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

fn validate_command_tuple_cached<'a>(
    input_str: &'a str,
    span: SourceSpan,
    field_count: usize,
    arity_cache: &mut FastMap<&'a str, usize>,
) -> Result<(), Diagnostic> {
    let elem_len = if let Some(&cached) = arity_cache.get(input_str) {
        cached
    } else {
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
        let len = elems.len();
        arity_cache.insert(input_str, len);
        len
    };
    if elem_len != field_count {
        return Err(error(
            DiagCode::E3107,
            span,
            format!(
                "venue command `input` has {elem_len} tuple element(s), but `fields` lists {field_count}"
            ),
        ));
    }
    Ok(())
}

fn derive_per_leg_layout(
    function: &AbiFunction,
    span: SourceSpan,
) -> Result<(String, Vec<CommandField>, bool), Diagnostic> {
    let AbiShape::Tuple(top_params) = &function.inputs else {
        return Ok((String::from("()"), Vec::new(), false));
    };
    if top_params.is_empty() {
        return Ok((String::from("()"), Vec::new(), false));
    }
    let input = canonical_inputs_tuple(&function.inputs);
    let parsed = DynSolType::parse(&input).map_err(|err| {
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
    let has_bytes_pools = match &parsed {
        DynSolType::Tuple(outer) => {
            let elem_types: &[DynSolType] = match outer.as_slice() {
                [DynSolType::Tuple(inner)] => inner.as_slice(),
                other => other,
            };
            elem_types
                .iter()
                .zip(&fields)
                .any(|(ty, field)| matches!((ty, field), (DynSolType::Bytes, CommandField::Pools)))
        }
        _ => false,
    };
    Ok((input, fields, has_bytes_pools))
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
            root: Root::Contract,
            field,
            ..
        } => namespaces
            .contract(field)
            .filter(|c| c.chain == chain)
            .map(|c| c.address),
        RecipeExpr::Root {
            root: Root::Deployment,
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
#[expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "unit and differential parity tests assert exact agreement with reference encoders/decoders"
)]
mod tests {
    use std::path::PathBuf;

    use alloy_dyn_abi::DynSolValue;
    use alloy_primitives::{I256, address};
    use hpm_domain::{FileId, SourceFile};
    use hpm_registry::{ContractRegistry, ManifestFile};

    use super::*;
    use crate::provider::{ProviderLibrary, compile_provider};

    #[test]
    fn deadline_multicall_selector_matches_keccak256() {
        let digest = keccak256(b"multicall(uint256,bytes[])");
        assert_eq!(
            digest.as_slice().get(..4),
            Some(DEADLINE_MULTICALL_SELECTOR.as_slice()),
            "DEADLINE_MULTICALL_SELECTOR must match keccak256(\"multicall(uint256,bytes[])\")[..4]"
        );
    }

    #[test]
    fn fast_call_encoders_and_read_id_match_canonical_reference() {
        let sel_addr = [0xaa, 0xbb, 0xcc, 0xdd];
        let sel_obs = [0x88, 0x3b, 0xdb, 0xf1];
        for target in [
            Address::ZERO,
            address!("0x1111111111111111111111111111111111111111"),
            address!("0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434"),
        ] {
            let fast_addr = encode_single_addr_call_array(sel_addr, target);
            let mut ref_addr = sel_addr.to_vec();
            ref_addr.extend_from_slice(
                &DynSolValue::Tuple(vec![DynSolValue::Address(target)]).abi_encode_params(),
            );
            assert_eq!(
                fast_addr.as_slice(),
                ref_addr.as_slice(),
                "SinglePoolAddr encoding mismatch for {target}"
            );

            for chain in [Chain::EthereumMainnet, Chain::Base, Chain::ArbitrumOne] {
                let ref_id = ReadCallId::of(
                    chain,
                    &ReadKind::EthCall {
                        target,
                        calldata: Bytes::copy_from_slice(&fast_addr),
                    },
                );
                assert_eq!(
                    eth_call_read_id(chain, target, &fast_addr),
                    ref_id,
                    "eth_call_read_id mismatch on {chain:?}"
                );
            }
        }

        for window_secs in [0_u32, 1, 60, 300, 1_800, 86_400, u32::MAX] {
            let fast_obs = encode_twap_observe_array(sel_obs, window_secs);
            let arg = DynSolValue::Array(vec![
                DynSolValue::Uint(U256::from(window_secs), 32),
                DynSolValue::Uint(U256::ZERO, 32),
            ]);
            let mut ref_obs = sel_obs.to_vec();
            ref_obs.extend_from_slice(&DynSolValue::Tuple(vec![arg]).abi_encode_params());
            assert_eq!(
                fast_obs.as_slice(),
                ref_obs.as_slice(),
                "encode_twap_observe_array mismatch for window={window_secs}"
            );
        }
    }

    fn ref_decode_eligibility(
        outcome: Option<&ReadOutcome>,
        shape: &AbiShape,
        predicate: EligibilityPredicate,
        expected_address: Option<Address>,
    ) -> Observed<bool> {
        let wrapped = wrap_return_shape(shape);
        let fallback = EligibilityDecoder::Fallback(Box::new(wrapped));
        decode_eligibility_outcome_fast(outcome, &fallback, predicate, expected_address)
    }

    fn ref_decode_twap(
        outcome: Option<&ReadOutcome>,
        shape: &AbiShape,
        window_secs: u32,
    ) -> Observed<i32> {
        let wrapped = wrap_return_shape(shape);
        let fallback = TwapDecoder::Fallback(Box::new(wrapped));
        decode_twap_outcome_fast(outcome, &fallback, window_secs)
    }

    fn ref_decode_fee_cap(
        outcome: Option<&ReadOutcome>,
        shape: &AbiShape,
        field_name: Option<&str>,
    ) -> Observed<u32> {
        let wrapped = wrap_return_shape(shape);
        let fallback = FeeCapDecoder::Fallback(Box::new(wrapped));
        decode_fee_cap_outcome_fast(outcome, &fallback, field_name)
    }

    #[test]
    fn fast_eligibility_decoders_exact_parity_valid_and_dirty() {
        let bool_shape = AbiShape::Scalar(AbiScalar::Bool);
        let bool_dec = EligibilityDecoder::Bool;

        let mut dirty_bool_hi = [0_u8; 32];
        dirty_bool_hi[0] = 0x01;
        dirty_bool_hi[31] = 0x01;
        let mut dirty_bool_two = [0_u8; 32];
        dirty_bool_two[31] = 0x02;
        let mut trailing_bool = [0_u8; 33];
        trailing_bool[31] = 0x01;

        let bool_payloads: Vec<Option<ReadOutcome>> = vec![
            None,
            Some(ReadOutcome::Reverted(Bytes::new())),
            Some(ReadOutcome::Unavailable(UnavailableReason::MissingWitness)),
            Some(ReadOutcome::Returned(Bytes::from(
                DynSolValue::Bool(false).abi_encode(),
            ))),
            Some(ReadOutcome::Returned(Bytes::from(
                DynSolValue::Bool(true).abi_encode(),
            ))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(
                &dirty_bool_hi,
            ))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(
                &dirty_bool_two,
            ))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(
                &trailing_bool,
            ))),
            Some(ReadOutcome::Returned(Bytes::from_static(&[0_u8; 31]))),
            Some(ReadOutcome::Returned(Bytes::new())),
        ];
        for outcome in &bool_payloads {
            let fast = decode_eligibility_outcome_fast(
                outcome.as_ref(),
                &bool_dec,
                EligibilityPredicate::True,
                None,
            );
            let reference = ref_decode_eligibility(
                outcome.as_ref(),
                &bool_shape,
                EligibilityPredicate::True,
                None,
            );
            assert_eq!(fast, reference, "bool decoder parity failed on {outcome:?}");
        }

        let addr_shape = AbiShape::Scalar(AbiScalar::Address);
        let target_addr = address!("0x33128a8fC17869897dcE68Ed026d694621f6FDfD");
        let other_addr = address!("0x1111111111111111111111111111111111111111");
        let mut dirty_addr_0 = DynSolValue::Address(target_addr).abi_encode();
        dirty_addr_0[0] = 0x80;
        let mut dirty_addr_11 = DynSolValue::Address(target_addr).abi_encode();
        dirty_addr_11[11] = 0x01;
        let mut trailing_addr = DynSolValue::Address(target_addr).abi_encode();
        trailing_addr.push(0x00);

        let addr_payloads: Vec<Option<ReadOutcome>> = vec![
            None,
            Some(ReadOutcome::Reverted(Bytes::new())),
            Some(ReadOutcome::Returned(Bytes::from(
                DynSolValue::Address(Address::ZERO).abi_encode(),
            ))),
            Some(ReadOutcome::Returned(Bytes::from(
                DynSolValue::Address(target_addr).abi_encode(),
            ))),
            Some(ReadOutcome::Returned(Bytes::from(
                DynSolValue::Address(other_addr).abi_encode(),
            ))),
            Some(ReadOutcome::Returned(Bytes::from(dirty_addr_0))),
            Some(ReadOutcome::Returned(Bytes::from(dirty_addr_11))),
            Some(ReadOutcome::Returned(Bytes::from(trailing_addr))),
            Some(ReadOutcome::Returned(Bytes::from_static(&[0_u8; 20]))),
        ];
        for expected in [None, Some(target_addr), Some(Address::ZERO)] {
            let dec = EligibilityDecoder::Address {
                expected_address: expected,
            };
            for outcome in &addr_payloads {
                let fast = decode_eligibility_outcome_fast(
                    outcome.as_ref(),
                    &dec,
                    EligibilityPredicate::NonZeroAddress,
                    expected,
                );
                let reference = ref_decode_eligibility(
                    outcome.as_ref(),
                    &addr_shape,
                    EligibilityPredicate::NonZeroAddress,
                    expected,
                );
                assert_eq!(
                    fast, reference,
                    "address decoder parity failed (expected={expected:?}) on {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn fast_fee_cap_decoders_exact_parity_valid_and_dirty() {
        // 1. Scalar uint24 / uint64 / uint256
        for bits in [8_u16, 16, 24, 32, 64, 256] {
            let shape = AbiShape::Scalar(AbiScalar::Uint(bits));
            let pad_bytes = match to_fast_static_scalar(&shape) {
                Some(FastStaticScalar::Uint { pad_bytes }) => Some(pad_bytes),
                _ => None,
            }
            .expect("valid uint produces FastStaticScalar::Uint");
            let dec = FeeCapDecoder::ScalarUint { pad_bytes };

            let mut dirty_hi = [0_u8; 32];
            dirty_hi[0] = 0x01;
            let mut over_u32 = [0_u8; 32];
            over_u32[27] = 0x01; // 2^32
            let mut max_u32 = [0_u8; 32];
            max_u32[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
            let mut over_u24 = [0_u8; 32];
            over_u24[28] = 0x01; // 2^24
            let mut valid_small = [0_u8; 32];
            valid_small[31] = 200;

            let payloads = vec![
                Bytes::from_static(&[0_u8; 32]),
                Bytes::copy_from_slice(&valid_small),
                Bytes::copy_from_slice(&over_u24),
                Bytes::copy_from_slice(&max_u32),
                Bytes::copy_from_slice(&over_u32),
                Bytes::copy_from_slice(&dirty_hi),
                Bytes::from_static(&[0_u8; 31]),
                Bytes::from_static(&[0_u8; 33]),
            ];
            for raw in payloads {
                let outcome = ReadOutcome::Returned(raw);
                let fast = decode_fee_cap_outcome_fast(Some(&outcome), &dec, None);
                let reference = ref_decode_fee_cap(Some(&outcome), &shape, None);
                assert_eq!(
                    fast, reference,
                    "scalar uint{bits} fee_cap parity failed on {outcome:?}"
                );
            }
        }

        // 2. Aero-style flat static tuple: (_baseFee: uint24, _feeCap: uint24, _scalingFactor: uint64,
        //    _initialFeeEnabled: bool, _initialFee: uint24, _extraInt: int24, _tag: bytes4, _hook: address)
        let tuple_shape = AbiShape::Tuple(vec![
            (
                Some(String::from("_baseFee")),
                AbiShape::Scalar(AbiScalar::Uint(24)),
            ),
            (
                Some(String::from("_feeCap")),
                AbiShape::Scalar(AbiScalar::Uint(24)),
            ),
            (
                Some(String::from("_scalingFactor")),
                AbiShape::Scalar(AbiScalar::Uint(64)),
            ),
            (
                Some(String::from("_initialFeeEnabled")),
                AbiShape::Scalar(AbiScalar::Bool),
            ),
            (
                Some(String::from("_initialFee")),
                AbiShape::Scalar(AbiScalar::Uint(24)),
            ),
            (
                Some(String::from("_extraInt")),
                AbiShape::Scalar(AbiScalar::Int(24)),
            ),
            (
                Some(String::from("_tag")),
                AbiShape::Scalar(AbiScalar::FixedBytes(4)),
            ),
            (
                Some(String::from("_hook")),
                AbiShape::Scalar(AbiScalar::Address),
            ),
        ]);
        let mut tag_word = [0_u8; 32];
        tag_word[0..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let hook_addr = address!("0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434");

        let valid_encoded = DynSolValue::Tuple(vec![
            DynSolValue::Uint(U256::from(100_u32), 24),
            DynSolValue::Uint(U256::from(3_000_u32), 24),
            DynSolValue::Uint(U256::from(1_000_u64), 64),
            DynSolValue::Bool(true),
            DynSolValue::Uint(U256::from(500_u32), 24),
            DynSolValue::Int(I256::try_from(-12_345_i32).expect("i24"), 24),
            DynSolValue::FixedBytes(B256::from(tag_word), 4),
            DynSolValue::Address(hook_addr),
        ])
        .abi_encode_params();

        let AbiShape::Tuple(fs) = &tuple_shape else {
            return;
        };
        let fast_fields: Vec<FastStaticScalar> = fs
            .iter()
            .map(|(_, s)| to_fast_static_scalar(s).expect("static"))
            .collect();
        let dec = FeeCapDecoder::FlatStaticTuple {
            fields: fast_fields,
            target_idx: 1,
            target_pad_bytes: 29,
        };

        let mut cases: Vec<Vec<u8>> = vec![valid_encoded.clone()];
        // Dirty byte in each field's padding area must be rejected identically!
        for (label_idx, byte_pos, xor_val) in [
            (0_usize, 28_usize, 0x01_u8), // field 0 uint24 dirty pad
            (1, 32 + 28, 0x01),           // field 1 target _feeCap uint24 dirty pad
            (2, 64 + 23, 0x01),           // field 2 uint64 dirty pad
            (3, 96 + 31, 0x03),           // field 3 bool = 2
            (4, 128 + 28, 0x01),          // field 4 uint24 dirty pad
            (5, 160 + 28, 0x01),          // field 5 int24 dirty sign-extension
            (6, 192 + 4, 0x01),           // field 6 bytes4 dirty trailing byte
            (7, 224 + 11, 0x01),          // field 7 address dirty high byte
        ] {
            let mut mutated = valid_encoded.clone();
            mutated[byte_pos] ^= xor_val;
            cases.push(mutated);
            let _ = label_idx;
        }
        // Truncated and trailing byte payloads
        let mut truncated = valid_encoded.clone();
        truncated.pop();
        cases.push(truncated);
        let mut trailing = valid_encoded;
        trailing.push(0x00);
        cases.push(trailing);

        for raw in cases {
            let outcome = ReadOutcome::Returned(Bytes::from(raw));
            let fast = decode_fee_cap_outcome_fast(Some(&outcome), &dec, Some("_feeCap"));
            let reference = ref_decode_fee_cap(Some(&outcome), &tuple_shape, Some("_feeCap"));
            assert_eq!(fast, reference, "flat tuple fee_cap parity failed");
        }
    }

    #[test]
    fn fast_twap_decoder_exact_parity_valid_and_malformed() {
        let shape = AbiShape::Tuple(vec![
            (
                Some(String::from("tickCumulatives")),
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Int(56)))),
            ),
            (
                Some(String::from("secondsPerLiquidityCumulativeX128s")),
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Uint(160)))),
            ),
        ]);
        let dec = TwapDecoder::IntAndUintArrayPair {
            int_bits: 56,
            int_pad_bytes: 25,
            uint_pad_bytes: 12,
        };

        let encode_pair = |ticks: &[i64], spl: &[U256]| -> Vec<u8> {
            DynSolValue::Tuple(vec![
                DynSolValue::Array(
                    ticks
                        .iter()
                        .map(|&t| DynSolValue::Int(I256::try_from(t).expect("i56"), 56))
                        .collect(),
                ),
                DynSolValue::Array(spl.iter().map(|&v| DynSolValue::Uint(v, 160)).collect()),
            ])
            .abi_encode_params()
        };

        let valid = encode_pair(&[-1_000, -1_001], &[U256::from(10_u64), U256::from(20_u64)]);
        let mut cases: Vec<(Vec<u8>, u32)> = vec![
            (valid.clone(), 300),
            (valid.clone(), 0),                 // zero window
            (encode_pair(&[0, 600], &[]), 300), // empty second array (len2 == 0)
            (
                encode_pair(
                    &[-(1_i64 << 54), -(1_i64 << 54) + 300 * 500],
                    &[U256::ZERO, U256::from(1_u64), U256::from(2_u64)],
                ),
                300,
            ),
            (encode_pair(&[0], &[U256::ZERO]), 300), // len1 == 1
            (encode_pair(&[0, 1, 2], &[U256::ZERO]), 300), // len1 == 3
        ];

        // Dirty padding, bad offsets, truncation, trailing bytes
        let mut bad_off0 = valid.clone();
        bad_off0[31] = 0x20;
        cases.push((bad_off0, 300));

        let mut alias_off1 = valid.clone();
        alias_off1[63] = 0x40;
        cases.push((alias_off1, 300));

        let mut dirty_then_sign = valid.clone();
        dirty_then_sign[96] = 0xfe; // negative int56 must have 0xff in bytes 0..25
        cases.push((dirty_then_sign, 300));

        let mut dirty_now_pos = encode_pair(&[100, 400], &[U256::ZERO, U256::ZERO]);
        dirty_now_pos[128 + 24] = 0x01; // positive int56 dirty high byte
        cases.push((dirty_now_pos, 300));

        let mut dirty_u160_elem0 = valid.clone();
        dirty_u160_elem0[192 + 11] = 0x01; // uint160[0] dirty high byte
        cases.push((dirty_u160_elem0, 300));

        let mut dirty_u160_elem1 = valid.clone();
        dirty_u160_elem1[224] = 0x80; // uint160[1] dirty high byte
        cases.push((dirty_u160_elem1, 300));

        let mut overflow_len2 = valid.clone();
        overflow_len2[160..192].fill(0xff);
        cases.push((overflow_len2, 300));

        let mut truncated = valid.clone();
        truncated.pop();
        cases.push((truncated, 300));

        let mut trailing = valid;
        trailing.push(0x00);
        cases.push((trailing, 300));

        for (raw, window) in cases {
            let outcome = ReadOutcome::Returned(Bytes::from(raw));
            let fast = decode_twap_outcome_fast(Some(&outcome), &dec, window);
            let reference = ref_decode_twap(Some(&outcome), &shape, window);
            assert_eq!(
                fast, reference,
                "TWAP pair parity failed for window={window}"
            );
        }
    }

    #[test]
    fn aero_and_uniswap_v3_batch_memoization_clone_of_and_unique_targets() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let contracts_dir = root.join("contracts");
        let runtime_code: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
        let synthetic_hash = format!("{:#x}", keccak256(runtime_code));

        let contract_ids = [
            "aero_token_base",
            "aero_staking_escrow_base",
            "aero_voter_base",
            "aero_leaf_voter_base",
            "aero_factory_registry_base",
            "aero_metarouter_base",
            "aero_metaquoter_base",
            "aero_cl_factory_base",
            "aero_cl_nfpm_base",
            "aero_cl_pool_impl_base",
            "aero_cl_gauge_impl_base",
            "aero_cl_dynamic_swap_fee_hook_base",
            "uniswap_v3_factory_base",
            "uniswap_v3_factory_eth",
            "uniswap_v3_swap_router02_base",
            "uniswap_v3_swap_router02_eth",
        ];
        // `protocols/uniswap_v3/provider.hcl` also references `abi = "uniswap/UniswapV3Pool"`,
        // which is registered via `uniswap_v3_pool_sample_eth`.
        let abi_only_ids = ["uniswap_v3_pool_sample_eth"];

        let manifest_text =
            std::fs::read_to_string(contracts_dir.join("manifest.toml")).expect("read manifest");
        let mut manifest = ManifestFile::from_toml_str(&manifest_text).expect("parse manifest");
        manifest.contracts.retain(|c| {
            contract_ids.contains(&c.id.as_str()) || abi_only_ids.contains(&c.id.as_str())
        });

        let mut aero_hcl = std::fs::read_to_string(root.join("protocols/aero/provider.hcl"))
            .expect("read aero provider");
        let mut uni_hcl = std::fs::read_to_string(root.join("protocols/uniswap_v3/provider.hcl"))
            .expect("read uniswap_v3 provider");
        for id in contract_ids {
            let entry = manifest
                .contracts
                .iter_mut()
                .find(|c| c.id == id)
                .expect("entry");
            let real_hash = entry.codehash.to_ascii_lowercase();
            entry.codehash.clone_from(&synthetic_hash);
            aero_hcl = aero_hcl.replace(&real_hash, &synthetic_hash);
            uni_hcl = uni_hcl.replace(&real_hash, &synthetic_hash);
        }

        let reg = ContractRegistry::from_manifest(&contracts_dir, &manifest)
            .expect("load offline registry");

        let aero = compile_provider(
            &SourceFile::new(FileId(1), "aero.hcl", aero_hcl).expect("sf"),
            &reg,
        )
        .expect("aero compiles");
        let uni = compile_provider(
            &SourceFile::new(FileId(2), "uni.hcl", uni_hcl).expect("sf"),
            &reg,
        )
        .expect("uni compiles");
        let lib = ProviderLibrary::from_modules(vec![
            (String::from("aero"), aero),
            (String::from("uniswap_v3"), uni),
        ]);

        let aero_slug = PoolKindSlug::new("aero_cl").expect("aero_cl");
        let uni_slug = PoolKindSlug::new("uni_v3").expect("uni_v3");
        let aero_good_1 = address!("0xaa00000000000000000000000000000000000001");
        let aero_bad_clone = address!("0xaa00000000000000000000000000000000000002");
        let aero_good_2 = address!("0xaa00000000000000000000000000000000000003");
        let uni_good = address!("0xbb00000000000000000000000000000000000001");
        let uni_dirty = address!("0xbb00000000000000000000000000000000000002");

        let pools = vec![
            (aero_good_1, aero_slug.clone()),
            (aero_bad_clone, aero_slug.clone()),
            (aero_good_2, aero_slug),
            (uni_good, uni_slug.clone()),
            (uni_dirty, uni_slug),
        ];
        let block = BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::ZERO,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_750_000_000,
        };

        let batch = lib.venue_reads(block, &pools, 300);

        let aero_impl = address!("0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8");
        let attacker_impl = address!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        let aero_factory_reg = address!("0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E");
        let aero_cl_factory = address!("0x9CB220581b91b0C83223012FE69688b92aD07a76");
        let aero_fee_hook = address!("0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434");
        let uni_factory = address!("0x33128a8fC17869897dcE68Ed026d694621f6FDfD");

        let clone_code = |implementation: Address| -> Bytes {
            let mut code = Vec::with_capacity(45);
            code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
            code.extend_from_slice(implementation.as_slice());
            code.extend_from_slice(&[
                0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
                0xf3,
            ]);
            Bytes::from(code)
        };
        let sel = |sig: &str| -> [u8; 4] {
            let h = keccak256(sig.as_bytes());
            [h[0], h[1], h[2], h[3]]
        };
        let sel_target_to_factory = sel("targetToFactory(address)");
        let sel_dynamic_fee = sel("dynamicFeeConfig(address)");
        let sel_observe = sel("observe(uint32[])");
        let sel_fee = sel("fee()");
        let sel_factory = sel("factory()");

        let twap_ok = Bytes::from(
            DynSolValue::Tuple(vec![
                DynSolValue::Array(vec![
                    DynSolValue::Int(I256::try_from(0_i64).expect("0"), 56),
                    DynSolValue::Int(I256::try_from(-600_i64).expect("-600"), 56),
                ]),
                DynSolValue::Array(vec![
                    DynSolValue::Uint(U256::from(10_u64), 160),
                    DynSolValue::Uint(U256::from(20_u64), 160),
                ]),
            ])
            .abi_encode_params(),
        );

        let results: Vec<ReadResult> = batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: match &c.kind {
                    ReadKind::Code { address }
                        if *address == aero_good_1 || *address == aero_good_2 =>
                    {
                        ReadOutcome::Returned(clone_code(aero_impl))
                    }
                    ReadKind::Code { address } if *address == aero_bad_clone => {
                        ReadOutcome::Returned(clone_code(attacker_impl))
                    }
                    ReadKind::Code { .. } => {
                        ReadOutcome::Returned(Bytes::from_static(runtime_code))
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == aero_factory_reg
                            && calldata.starts_with(&sel_target_to_factory) =>
                    {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(aero_cl_factory).abi_encode(),
                        ))
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == aero_fee_hook && calldata.starts_with(&sel_dynamic_fee) =>
                    {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Tuple(vec![
                                DynSolValue::Uint(U256::from(100_u32), 24),
                                DynSolValue::Uint(U256::from(3_000_u32), 24),
                                DynSolValue::Uint(U256::from(1_000_u64), 64),
                                DynSolValue::Bool(false),
                                DynSolValue::Uint(U256::ZERO, 24),
                            ])
                            .abi_encode_params(),
                        ))
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == uni_dirty && calldata.starts_with(&sel_fee) =>
                    {
                        // Dirty high byte in uint24 must be rejected as MissingWitness!
                        let mut dirty = [0_u8; 32];
                        dirty[28] = 0x01;
                        dirty[31] = 0xf4;
                        ReadOutcome::Returned(Bytes::copy_from_slice(&dirty))
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == uni_dirty && calldata.starts_with(&sel_observe) =>
                    {
                        // Dirty high byte in uint160[] must be rejected as MissingWitness!
                        let mut dirty = twap_ok.to_vec();
                        dirty[192] = 0x01;
                        ReadOutcome::Returned(Bytes::from(dirty))
                    }
                    ReadKind::EthCall { calldata, .. } if calldata.starts_with(&sel_observe) => {
                        ReadOutcome::Returned(Bytes::clone(&twap_ok))
                    }
                    ReadKind::EthCall { calldata, .. } if calldata.starts_with(&sel_fee) => {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Uint(U256::from(500_u32), 24).abi_encode(),
                        ))
                    }
                    ReadKind::EthCall { calldata, .. } if calldata.starts_with(&sel_factory) => {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(uni_factory).abi_encode(),
                        ))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                },
            })
            .collect();

        // Full results satisfy all pins: no followup required.
        assert!(
            lib.venue_reads_followup(block, &pools, 300, &results)
                .is_none(),
            "complete pin results must not request followup reads"
        );

        // Removing shared `aero_impl` + per-pool `aero_good_2` code triggers deduplicated followup
        // containing BOTH `aero_impl` (once) AND `aero_good_2`!
        let partial: Vec<ReadResult> = results
            .iter()
            .filter(|r| {
                let impl_id = ReadCallId::of(Chain::Base, &ReadKind::Code { address: aero_impl });
                let p2_id = ReadCallId::of(
                    Chain::Base,
                    &ReadKind::Code {
                        address: aero_good_2,
                    },
                );
                r.id != impl_id && r.id != p2_id
            })
            .cloned()
            .collect();
        let fup = lib
            .venue_reads_followup(block, &pools, 300, &partial)
            .expect("missing impl + clone code must trigger followup");
        assert!(
            fup.calls
                .iter()
                .any(|c| matches!(c.kind, ReadKind::Code { address } if address == aero_impl)),
            "followup must re-request missing shared impl code"
        );
        assert!(
            fup.calls
                .iter()
                .any(|c| matches!(c.kind, ReadKind::Code { address } if address == aero_good_2)),
            "followup must re-request missing per-pool clone code"
        );

        let facts = lib.decode_venue_reads(Chain::Base, &pools, 300, &results);
        assert_eq!(
            facts.mean_tick.get(&aero_good_1),
            Some(&Observed::Known(-2))
        );
        assert_eq!(
            facts.mean_tick.get(&aero_bad_clone),
            Some(&Observed::Unavailable(UnavailableReason::CodePin)),
            "tampered EIP-1167 clone MUST fail closed with CodePin even when sibling clones share memoized impl"
        );
        assert_eq!(
            facts.mean_tick.get(&aero_good_2),
            Some(&Observed::Known(-2))
        );
        assert_eq!(
            facts.eligible.get(&aero_good_1),
            Some(&Observed::Known(true))
        );
        assert_eq!(
            facts.fee_cap_ppm.get(&aero_good_1),
            Some(&Observed::Known(3_000))
        );
        assert_eq!(facts.eligible.get(&uni_good), Some(&Observed::Known(true)));
        assert_eq!(
            facts.fee_cap_ppm.get(&uni_good),
            Some(&Observed::Known(500))
        );
        assert_eq!(facts.mean_tick.get(&uni_good), Some(&Observed::Known(-2)));
        assert_eq!(
            facts.fee_cap_ppm.get(&uni_dirty),
            Some(&Observed::Unavailable(UnavailableReason::MissingWitness)),
            "dirty uint24 padding must be rejected"
        );
        assert_eq!(
            facts.mean_tick.get(&uni_dirty),
            Some(&Observed::Unavailable(UnavailableReason::MissingWitness)),
            "dirty uint160[] padding in TWAP must be rejected"
        );

        // Verify memoization cache distinguishes shared vs unique verify_target addresses.
        let aero_provider = lib.provider_for_alias("aero").expect("aero provider");
        let answered_map: BTreeMap<ReadCallId, &ReadOutcome> =
            results.iter().map(|r| (r.id, &r.outcome)).collect();
        let lookup = OutcomeLookup::Borrowed(&answered_map);
        let mut cache: BTreeMap<(usize, &str, Address), bool> = BTreeMap::new();
        assert!(
            verify_manifest_contract_cached(
                0,
                "aero_cl_pool_impl_base",
                aero_impl,
                aero_provider,
                Chain::Base,
                lookup,
                &mut cache,
            ),
            "honest verify_target must succeed"
        );
        assert!(
            !verify_manifest_contract_cached(
                0,
                "aero_cl_pool_impl_base",
                attacker_impl,
                aero_provider,
                Chain::Base,
                lookup,
                &mut cache,
            ),
            "distinct mismatched verify_target must fail independently without hitting honest cache entry"
        );
        assert!(
            verify_manifest_contract_cached(
                0,
                "aero_cl_pool_impl_base",
                aero_impl,
                aero_provider,
                Chain::Base,
                lookup,
                &mut cache,
            ),
            "failed target must not poison honest target cache entry"
        );
    }

    #[test]
    fn read_id_hasher_matches_canonical_code_and_eth_call_boundaries() {
        for chain in [Chain::Base, Chain::EthereumMainnet, Chain::ArbitrumOne] {
            let hasher = ReadIdHasher::new(chain);
            let target = Address::repeat_byte(0x5a);
            assert_eq!(
                hasher.code(target),
                ReadCallId::of(chain, &ReadKind::Code { address: target }),
                "ReadIdHasher::code must match ReadCallId::of"
            );
            for len in [0_usize, 4, 36, 132, 159, 160, 161, 256] {
                let payload: Vec<u8> = (0..len)
                    .map(|i| u8::try_from(i % 251).unwrap_or(0))
                    .collect();
                assert_eq!(
                    hasher.eth_call(target, &payload),
                    ReadCallId::of(
                        chain,
                        &ReadKind::EthCall {
                            target,
                            calldata: Bytes::from(payload.clone()),
                        },
                    ),
                    "ReadIdHasher::eth_call mismatch at len={len}"
                );
            }
        }
    }

    #[test]
    fn fast_outcome_lookup_sorted_unsorted_and_duplicate_last_wins_parity() {
        let hasher = ReadIdHasher::new(Chain::Base);
        let id_a = hasher.code(Address::repeat_byte(0x01));
        let id_b = hasher.code(Address::repeat_byte(0x02));
        let id_c = hasher.code(Address::repeat_byte(0x03));
        let missing_id = hasher.code(Address::repeat_byte(0xff));

        let mut sorted = vec![
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(b"a")),
            },
            ReadResult {
                id: id_b,
                outcome: ReadOutcome::Returned(Bytes::from_static(b"b")),
            },
            ReadResult {
                id: id_c,
                outcome: ReadOutcome::Returned(Bytes::from_static(b"c")),
            },
        ];
        sorted.sort_by_key(|r| r.id);

        let mut lookup_sorted = FastOutcomeLookup::Lazy(&sorted);
        for item in &sorted {
            assert_eq!(lookup_sorted.get(&item.id), Some(&item.outcome));
        }
        assert!(matches!(lookup_sorted, FastOutcomeLookup::Sorted(_)));
        assert_eq!(lookup_sorted.get(&missing_id), None);

        // Unsorted slice must fall back to Hashed with identical answers.
        let mut unsorted = sorted.clone();
        unsorted.reverse();
        let mut lookup_unsorted = FastOutcomeLookup::Lazy(&unsorted);
        for item in &sorted {
            assert_eq!(lookup_unsorted.get(&item.id), Some(&item.outcome));
        }
        assert!(matches!(lookup_unsorted, FastOutcomeLookup::Hashed(_)));

        // Duplicate ReadCallId must preserve BTreeMap::from_iter last-wins semantics.
        let dup_slice = vec![
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(b"first")),
            },
            ReadResult {
                id: id_a,
                outcome: ReadOutcome::Returned(Bytes::from_static(b"last")),
            },
        ];
        let mut lookup_dup = FastOutcomeLookup::Lazy(&dup_slice);
        assert_eq!(
            lookup_dup.get(&id_a),
            Some(&ReadOutcome::Returned(Bytes::from_static(b"last")))
        );
        assert!(matches!(lookup_dup, FastOutcomeLookup::Hashed(_)));
    }

    #[test]
    fn read_call_collector_first_wins_and_canonical_order() {
        let hasher = ReadIdHasher::new(Chain::Base);
        let addr_a = Address::repeat_byte(0x11);
        let addr_b = Address::repeat_byte(0x22);
        let id_a = hasher.eth_call(addr_a, &[1, 2, 3, 4]);
        let id_b = hasher.eth_call(addr_b, &[5, 6, 7, 8]);

        let mut collector = ReadCallCollector::with_capacity(2);
        collector.insert_with(id_b, || ReadCall {
            id: id_b,
            kind: ReadKind::EthCall {
                target: addr_b,
                calldata: Bytes::from_static(&[5, 6, 7, 8]),
            },
        });
        collector.insert_with(id_a, || ReadCall {
            id: id_a,
            kind: ReadKind::EthCall {
                target: addr_a,
                calldata: Bytes::from_static(&[1, 2, 3, 4]),
            },
        });
        // Duplicate insert must not overwrite first entry.
        collector.insert_with(id_a, || ReadCall {
            id: id_a,
            kind: ReadKind::Code { address: addr_a },
        });
        let calls = collector.into_sorted_calls();
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .first()
                .zip(calls.get(1))
                .is_some_and(|(x, y)| x.id < y.id)
        );
        let found_a = calls.iter().find(|c| c.id == id_a);
        assert!(matches!(
            found_a,
            Some(ReadCall {
                kind: ReadKind::EthCall { .. },
                ..
            })
        ));
    }

    #[test]
    fn validate_venue_attrs_unknown_and_duplicate_diagnostics() {
        use crate::ast::{AttrNode, ExprNode, RangeSlice};

        let make_block = |keys: &[&str]| -> (AstArena, BlockNode) {
            let mut arena = AstArena::new();
            let span = SourceSpan::new(FileId(10), 0, 4);
            let expr_id = arena
                .push_expr(ExprNode {
                    kind: ExprKind::Bool(true),
                    span,
                })
                .expect("expr");
            let mut attr_ids = Vec::with_capacity(keys.len());
            for &k in keys {
                let sym = arena.intern(k).expect("sym");
                let aid = arena
                    .push_attr(AttrNode {
                        key: sym,
                        key_span: span,
                        value: expr_id,
                        span,
                    })
                    .expect("attr");
                attr_ids.push(aid);
            }
            let attrs = arena.push_child_attrs(&attr_ids).expect("child attrs");
            let ident = arena.intern("venue").expect("venue sym");
            let block = BlockNode {
                kind: BlockKind::Venue,
                ident,
                ident_span: span,
                labels: RangeSlice { start: 0, len: 0 },
                attrs,
                blocks: RangeSlice { start: 0, len: 0 },
                span,
            };
            (arena, block)
        };

        let allowed = &["chains", "pool_kinds", "fee_cap_ppm"];
        for keys in [
            &["chains", "pool_kinds"][..],
            &["chains", "bogus"][..],
            &["chains", "chains"][..],
        ] {
            let (arena, block) = make_block(keys);
            let fast = validate_venue_attrs(&arena, &block, allowed);
            let reference = super::super::resource::validate_fields(&arena, &block, allowed);
            assert_eq!(fast, reference, "parity mismatch for keys={keys:?}");
        }
    }
}
