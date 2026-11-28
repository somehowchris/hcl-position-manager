//! Contract definition resolution, static ABI overload checking, and proxy binding (`SPEC-01 §3`).
//!
//! Supports all 3 mutually exclusive HCL contract modes (`JsonAbi`, `RawBytecode`, `VerifiedHash`)
//! and all 6 live `ProxyVerificationMode` architectures plus EIP-7702 delegated EOAs.

use std::fs;
use std::path::{Component, Path, PathBuf};

use alloy_dyn_abi::DynSolType;
use alloy_json_abi::{Function, JsonAbi, StateMutability};
use alloy_primitives::{Address, B256, keccak256};
use hpm_domain::{
    CanonicalWriter, Chain, ContractId, DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel,
    MetamorphicPolicy, SourceSpan,
};
use hpm_execution_ir::IrType;
use hpm_registry::{
    ContractRegistry, DiamondFacetPin, ProxyKind, ProxyVerificationMode, extract_eip7702_delegate,
    scan_evm_bytecode_for_selfdestruct,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smallvec::SmallVec;

use crate::ast::{AstArena, BlockKind, BlockNode};
use crate::eval::{ConstValue, EvalEnv, eval_expr};
use crate::schema::{
    allowed_attrs_for_block, check_allowed_attributes, parse_b256_literal, parse_chain_slug,
    parse_checked_address, parse_selector_literal, require_single_label,
};

/// Closed enum for contract interface & verification source (`SPEC-01 §3.4`, zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-mode contract verification source ontology matching SPEC-01 §3.4"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ContractSource {
    /// Mode A: Pinned JSON ABI file or inline JSON ABI with SHA-256 content integrity.
    JsonAbi {
        /// SHA-256 digest of the canonical JSON ABI bytes.
        abi_sha256: B256,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
        /// Bound proxy verification mode.
        proxy_mode: ProxyVerificationMode,
    },
    /// Mode B: Raw runtime bytecode pinned directly with optional Solidity signature table.
    RawBytecode {
        /// `keccak256` hash of the pinned runtime bytecode.
        bytecode_keccak256: B256,
        /// Whether policy-gated raw calldata calls (`call { raw_data = ... }`) are allowed.
        allow_raw_calldata: bool,
    },
    /// Mode C: On-demand resolution from `contracts/manifest.toml` + pinned runtime codehash.
    VerifiedHash {
        /// Manifest contract identifier (e.g., `"weth_eth"`).
        contract_id: ContractId,
        /// Pinned runtime bytecode `keccak256`.
        expected_codehash: B256,
        /// Bound proxy verification mode.
        proxy_mode: ProxyVerificationMode,
    },
}

/// Resolved contract declaration ready for static ABI checking and canonical `ProgramId` hashing.
#[derive(Clone, Debug)]
pub struct CompiledContract {
    /// HCL block label alias (e.g. `"weth9_mainnet"`).
    pub alias: String,
    /// Target EVM chain.
    pub chain: Chain,
    /// Strictly EIP-55 validated address.
    pub address: Address,
    /// Mutually exclusive contract source mode (`JsonAbi` | `RawBytecode` | `VerifiedHash`).
    pub source: ContractSource,
    /// Parsed `JsonAbi` (may be empty for Mode B `allow_raw_calldata = true` without signatures).
    pub abi: JsonAbi,
    /// Bound proxy verification policy.
    pub proxy_mode: ProxyVerificationMode,
    /// Canonical domain-separated commitment digest recorded in `ProgramIr::contract_digests`.
    pub commitment_digest: B256,
    /// Declaration source span.
    pub span: SourceSpan,
}

/// Context distinguishing read-only `read` blocks (`E3006` gate) from state-mutating `call` blocks.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ABI call mutability context replacing a boolean flag"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallContext {
    /// Stage-2 offchain `read` block: requires `view` or `pure` state mutability (`E3006`).
    ReadOnly,
    /// Stage-3 onchain `call` action: any ABI mutability permitted.
    OnchainCall,
}

/// Result of statically resolving `contract::method(args...)` against a [`CompiledContract`]'s ABI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAbiCall {
    /// Canonical 4-byte Solidity function selector.
    pub selector: [u8; 4],
    /// Mapped semantic SSA output types.
    pub outputs: SmallVec<[IrType; 4]>,
    /// Output parameter names (empty string when unnamed in ABI).
    pub output_names: SmallVec<[String; 4]>,
    /// State mutability of the resolved overload.
    pub mutability: StateMutability,
}

/// Context passed into contract block compilation.
pub(crate) struct ContractResolveCtx<'a> {
    pub registry: Option<&'a ContractRegistry>,
    pub contracts_dir: Option<&'a Path>,
    pub metamorphic_policy: MetamorphicPolicy,
}

/// Resolves a `contract "<alias>" { ... }` block across all 3 mutually exclusive modes.
pub(crate) fn compile_contract_block(
    arena: &AstArena,
    block: &BlockNode,
    env: &EvalEnv,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<CompiledContract> {
    let (alias, _label_span) = require_single_label(arena, block, "contract", diagnostics)?;
    check_allowed_attributes(
        arena,
        block,
        &format!("contract \"{alias}\""),
        allowed_attrs_for_block(BlockKind::Contract),
        diagnostics,
    );

    let chain = parse_required_string_attr(arena, block, "chain", alias, env, diagnostics)
        .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics));
    let address = parse_required_address_attr(arena, block, "address", alias, env, diagnostics);

    // Detect which of the 3 mutually exclusive modes are present.
    let has_mode_a = arena.find_attr(block, "abi_json").is_some()
        || arena.find_attr(block, "abi_file").is_some();
    let has_mode_b = arena.find_attr(block, "runtime_bytecode").is_some()
        || arena.find_attr(block, "runtime_bytecode_file").is_some();
    let has_mode_c = arena.find_attr(block, "verified_hash").is_some()
        || arena.find_attr(block, "registry_ref").is_some()
        || arena.find_attr(block, "registry_id").is_some();

    let mode_count = u8::from(has_mode_a) + u8::from(has_mode_b) + u8::from(has_mode_c);
    if mode_count != 1 {
        let msg = if mode_count == 0 {
            format!(
                "contract \"{alias}\" must declare exactly one interface mode: Mode A (`abi_json`/`abi_file`), Mode B (`runtime_bytecode`), or Mode C (`verified_hash` + `registry_ref`)"
            )
        } else {
            format!(
                "contract \"{alias}\" declares {mode_count} conflicting interface modes; declare exactly one of Mode A (`abi_json`/`abi_file`), Mode B (`runtime_bytecode`), or Mode C (`verified_hash`)"
            )
        };
        diagnostics.push(
            Diagnostic::new(DiagCode::E1004, msg)
                .with_span(block.span)
                .with_label(DiagnosticLabel {
                    span: block.ident_span,
                    message: "mutually exclusive contract verification mode violated".to_owned(),
                    is_primary: true,
                }),
        );
        return None;
    }

    let (chain, address) = (chain?, address?);

    let (source, abi, proxy_mode) = if has_mode_a {
        resolve_mode_a(arena, block, alias, env, ctx, diagnostics)?
    } else if has_mode_b {
        resolve_mode_b(arena, block, alias, env, ctx, diagnostics)?
    } else {
        resolve_mode_c(arena, block, alias, chain, address, env, ctx, diagnostics)?
    };

    let commitment_digest = compute_contract_commitment(alias, chain, address, &source);

    Some(CompiledContract {
        alias: alias.to_owned(),
        chain,
        address,
        source,
        abi,
        proxy_mode,
        commitment_digest,
        span: block.span,
    })
}

fn resolve_mode_a(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    env: &EvalEnv,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractSource, JsonAbi, ProxyVerificationMode)> {
    let raw_bytes = if let Some(attr) = arena.find_attr(block, "abi_json") {
        let val = eval_expr(arena, attr.value, env, diagnostics)?;
        let Some(ConstValue::String(s)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3001, "`abi_json` must evaluate to a JSON string")
                    .with_span(val.span),
            );
            return None;
        };
        s.as_bytes().to_vec()
    } else {
        let attr = arena.find_attr(block, "abi_file")?;
        let val = eval_expr(arena, attr.value, env, diagnostics)?;
        let Some(ConstValue::String(rel)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3001,
                    "`abi_file` must evaluate to a relative path string",
                )
                .with_span(val.span),
            );
            return None;
        };
        read_safe_abi_file(rel, val.span, ctx.contracts_dir, diagnostics)?
    };

    let actual_sha = B256::from_slice(&Sha256::digest(&raw_bytes));
    if let Some(sha_attr) = arena.find_attr(block, "abi_sha256") {
        let val = eval_expr(arena, sha_attr.value, env, diagnostics)?;
        let Some(ConstValue::String(raw_sha)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3001,
                    "`abi_sha256` must evaluate to a 32-byte hex string",
                )
                .with_span(val.span),
            );
            return None;
        };
        let expected_sha = parse_b256_literal(raw_sha, "abi_sha256", val.span, diagnostics)?;
        if expected_sha != actual_sha {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3001,
                    format!(
                        "ABI SHA-256 mismatch on contract \"{alias}\": expected {expected_sha}, actual {actual_sha}"
                    ),
                )
                .with_span(val.span)
                .with_label(DiagnosticLabel {
                    span: val.span,
                    message: format!("actual file SHA-256 is {actual_sha}"),
                    is_primary: true,
                }),
            );
            return None;
        }
    }

    let abi: JsonAbi = match serde_json::from_slice(&raw_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3001,
                    format!("invalid JSON ABI on contract \"{alias}\": {err}"),
                )
                .with_span(block.span),
            );
            return None;
        }
    };

    let expected_codehash = if let Some(ch_attr) = arena.find_attr(block, "codehash") {
        let val = eval_expr(arena, ch_attr.value, env, diagnostics)?;
        let Some(ConstValue::String(s)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, "`codehash` must be a 32-byte hex string")
                    .with_span(val.span),
            );
            return None;
        };
        Some(parse_b256_literal(s, "codehash", val.span, diagnostics)?)
    } else {
        None
    };

    let proxy_mode = parse_proxy_mode(arena, block, env, None, diagnostics)?;
    let source = ContractSource::JsonAbi {
        abi_sha256: actual_sha,
        expected_codehash,
        proxy_mode: proxy_mode.clone(),
    };
    Some((source, abi, proxy_mode))
}

fn load_mode_b_bytecode(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    env: &EvalEnv,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(Vec<u8>, SourceSpan)> {
    let (bytecode_hex, bc_span) = if let Some(attr) = arena.find_attr(block, "runtime_bytecode") {
        let val = eval_expr(arena, attr.value, env, diagnostics)?;
        let Some(ConstValue::String(s)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`runtime_bytecode` must evaluate to a `0x`-prefixed hex string",
                )
                .with_span(val.span),
            );
            return None;
        };
        (s.clone(), val.span)
    } else {
        let attr = arena.find_attr(block, "runtime_bytecode_file")?;
        let val = eval_expr(arena, attr.value, env, diagnostics)?;
        let Some(ConstValue::String(rel)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`runtime_bytecode_file` must evaluate to a relative file path string",
                )
                .with_span(val.span),
            );
            return None;
        };
        let bytes = read_safe_abi_file(rel, val.span, ctx.contracts_dir, diagnostics)?;
        let txt = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E8003,
                        format!("`runtime_bytecode_file` `{rel}` is not valid UTF-8: {err}"),
                    )
                    .with_span(val.span),
                );
                return None;
            }
        };
        (txt.trim().to_owned(), val.span)
    };

    let stripped = bytecode_hex.strip_prefix("0x").unwrap_or(&bytecode_hex);
    let Ok(raw_code) = hex::decode(stripped) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("invalid hex in `runtime_bytecode` on contract \"{alias}\""),
            )
            .with_span(bc_span),
        );
        return None;
    };
    if raw_code.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!("`runtime_bytecode` on contract \"{alias}\" cannot be empty"),
            )
            .with_span(bc_span),
        );
        return None;
    }
    Some((raw_code, bc_span))
}

fn parse_mode_b_signatures(
    arena: &AstArena,
    block: &BlockNode,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<JsonAbi> {
    let mut abi = JsonAbi::new();
    let Some(sigs_attr) = arena.find_attr(block, "signatures") else {
        return Some(abi);
    };
    let val = eval_expr(arena, sigs_attr.value, env, diagnostics)?;
    let Some(ConstValue::List(items)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3001,
                "`signatures` must be a list of Solidity function signature strings",
            )
            .with_span(val.span),
        );
        return None;
    };
    for item in items {
        let ConstValue::String(sig) = item else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3001,
                    "each entry in `signatures` must be a Solidity function signature string",
                )
                .with_span(val.span),
            );
            return None;
        };
        let normalized = if sig.trim_start().starts_with("function ") {
            sig.clone()
        } else {
            format!("function {sig}")
        };
        match Function::parse(&normalized) {
            Ok(func) => {
                abi.functions
                    .entry(func.name.clone())
                    .or_default()
                    .push(func);
            }
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3001,
                        format!("failed parsing Solidity signature `{sig}`: {err}"),
                    )
                    .with_span(val.span),
                );
                return None;
            }
        }
    }
    Some(abi)
}

fn resolve_mode_b(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    env: &EvalEnv,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractSource, JsonAbi, ProxyVerificationMode)> {
    let (raw_code, bc_span) = load_mode_b_bytecode(arena, block, alias, env, ctx, diagnostics)?;
    let proxy_mode = parse_proxy_mode(arena, block, env, None, diagnostics)?;

    // Static EIP-7702 delegation check (`E3034`).
    if let Some(delegate) = extract_eip7702_delegate(&raw_code)
        && !matches!(
            proxy_mode,
            ProxyVerificationMode::Eip7702DelegatedEoa { .. }
        )
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3034,
                format!(
                    "contract \"{alias}\" runtime_bytecode is an EIP-7702 delegation to {delegate}, but `proxy_mode` is not `eip7702_delegated_eoa`"
                ),
            )
            .with_span(bc_span),
        );
        return None;
    }

    // Static CREATE2 metamorphic SELFDESTRUCT check (`E3033`).
    if ctx.metamorphic_policy == MetamorphicPolicy::RejectSelfDestruct
        && scan_evm_bytecode_for_selfdestruct(&raw_code)
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3033,
                format!(
                    "contract \"{alias}\" runtime_bytecode contains executable `SELFDESTRUCT` (0xFF) metamorphic risk"
                ),
            )
            .with_span(bc_span)
            .with_label(DiagnosticLabel {
                span: bc_span,
                message: "SELFDESTRUCT (0xFF) detected during static disassembly".to_owned(),
                is_primary: true,
            })
            .with_help("remove SELFDESTRUCT or explicitly waive via `risk_mandate { allow_metamorphic = true }`"),
        );
        return None;
    }

    let bytecode_keccak256 = keccak256(&raw_code);
    let abi = parse_mode_b_signatures(arena, block, env, diagnostics)?;

    let allow_raw_calldata = if let Some(raw_attr) = arena.find_attr(block, "allow_raw_calldata") {
        let val = eval_expr(arena, raw_attr.value, env, diagnostics)?;
        let Some(ConstValue::Bool(b)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, "`allow_raw_calldata` must be a boolean")
                    .with_span(val.span),
            );
            return None;
        };
        *b
    } else {
        false
    };

    let source = ContractSource::RawBytecode {
        bytecode_keccak256,
        allow_raw_calldata,
    };
    Some((source, abi, proxy_mode))
}

fn lookup_manifest_contract<'r>(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    env: &EvalEnv,
    registry: Option<&'r ContractRegistry>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractId, &'r hpm_registry::VerifiedContract)> {
    let reg_attr = arena
        .find_attr(block, "registry_ref")
        .or_else(|| arena.find_attr(block, "registry_id"));
    let Some(reg_attr) = reg_attr else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("contract \"{alias}\" using `verified_hash` requires `registry_ref` (or `registry_id`)"),
            )
            .with_span(block.span),
        );
        return None;
    };
    let reg_val = eval_expr(arena, reg_attr.value, env, diagnostics)?;
    let Some(ConstValue::String(ref_id_str)) = reg_val.as_const() else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, "`registry_ref` must evaluate to a string")
                .with_span(reg_val.span),
        );
        return None;
    };
    let Some(registry) = registry else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8001,
                format!("cannot resolve `registry_ref = \"{ref_id_str}\"` without a loaded ContractRegistry"),
            )
            .with_span(reg_val.span)
            .with_help("load `contracts/manifest.toml` via `ContractRegistry::load_from_dir`"),
        );
        return None;
    };
    let Ok(contract_id) = ContractId::new(ref_id_str.as_str()) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2002,
                format!("invalid contract registry ID `{ref_id_str}`"),
            )
            .with_span(reg_val.span),
        );
        return None;
    };
    let Some(verified) = registry.get_by_id(&contract_id) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2002,
                format!("contract registry ID `{ref_id_str}` not found in contracts/manifest.toml"),
            )
            .with_span(reg_val.span),
        );
        return None;
    };
    Some((contract_id, verified))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Mode-C manifest cross-verification binds chain, address, env, and registry context cleanly"
)]
fn resolve_mode_c(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    chain: Chain,
    address: Address,
    env: &EvalEnv,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractSource, JsonAbi, ProxyVerificationMode)> {
    let (contract_id, verified) =
        lookup_manifest_contract(arena, block, alias, env, ctx.registry, diagnostics)?;
    let ref_id_str = contract_id.as_str();

    if verified.chain_id != chain.chain_id() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3020,
                format!(
                    "contract \"{alias}\" declares chain `{chain}` ({}), but manifest `{ref_id_str}` is on chain_id {}",
                    chain.chain_id(),
                    verified.chain_id
                ),
            )
            .with_span(block.span),
        );
        return None;
    }
    if verified.address != address {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!(
                    "contract \"{alias}\" address {} does not match manifest `{ref_id_str}` address {}",
                    address.to_checksum(None),
                    verified.address.to_checksum(None)
                ),
            )
            .with_span(block.span),
        );
        return None;
    }

    let expected_codehash = if let Some(vh_attr) = arena.find_attr(block, "verified_hash") {
        let vh_val = eval_expr(arena, vh_attr.value, env, diagnostics)?;
        let Some(ConstValue::String(vh_str)) = vh_val.as_const() else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, "`verified_hash` must evaluate to a string")
                    .with_span(vh_val.span),
            );
            return None;
        };
        let pinned = parse_b256_literal(vh_str, "verified_hash", vh_val.span, diagnostics)?;
        if pinned != verified.codehash {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3031,
                    format!(
                        "contract \"{alias}\" `verified_hash` {pinned} disagrees with manifest `{ref_id_str}` codehash {}",
                        verified.codehash
                    ),
                )
                .with_span(vh_val.span)
                .with_label(DiagnosticLabel {
                    span: vh_val.span,
                    message: format!("manifest records codehash {}", verified.codehash),
                    is_primary: true,
                }),
            );
            return None;
        }
        pinned
    } else {
        verified.codehash
    };

    let manifest_default_proxy = proxy_mode_from_manifest(
        verified.proxy_kind,
        verified.implementation_codehash,
        arena,
        block,
        env,
        diagnostics,
    )?;
    let proxy_mode =
        parse_proxy_mode(arena, block, env, Some(manifest_default_proxy), diagnostics)?;

    let source = ContractSource::VerifiedHash {
        contract_id,
        expected_codehash,
        proxy_mode: proxy_mode.clone(),
    };
    Some((source, verified.abi.clone(), proxy_mode))
}

fn proxy_mode_from_manifest(
    kind: ProxyKind,
    impl_hash: Option<B256>,
    arena: &AstArena,
    block: &BlockNode,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProxyVerificationMode> {
    match kind {
        ProxyKind::None => Some(ProxyVerificationMode::None),
        ProxyKind::Eip1967 => Some(ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: impl_hash.unwrap_or(B256::ZERO),
        }),
        ProxyKind::Eip1967Beacon => Some(ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: impl_hash.unwrap_or(B256::ZERO),
        }),
        ProxyKind::Eip1167Clone => Some(ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: impl_hash.unwrap_or(B256::ZERO),
        }),
        ProxyKind::CompoundMTokenDelegator => {
            Some(ProxyVerificationMode::CompoundMTokenDelegator {
                expected_impl_codehash: impl_hash.unwrap_or(B256::ZERO),
            })
        }
        ProxyKind::CompoundUnitroller => Some(ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: impl_hash.unwrap_or(B256::ZERO),
        }),
        ProxyKind::Eip2535Diamond => {
            let facets = collect_diamond_facets(arena, block, env, diagnostics)?;
            Some(ProxyVerificationMode::Eip2535Diamond {
                selector_facets: facets,
            })
        }
    }
}

fn parse_proxy_mode(
    arena: &AstArena,
    block: &BlockNode,
    env: &EvalEnv,
    default_mode: Option<ProxyVerificationMode>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProxyVerificationMode> {
    let mode_attr = arena
        .find_attr(block, "proxy_mode")
        .or_else(|| arena.find_attr(block, "proxy_kind"));
    let Some(mode_attr) = mode_attr else {
        return Some(default_mode.unwrap_or(ProxyVerificationMode::None));
    };

    let val = eval_expr(arena, mode_attr.value, env, diagnostics)?;
    let Some(ConstValue::String(kind_str)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, "`proxy_mode` must evaluate to a string")
                .with_span(val.span),
        );
        return None;
    };

    let parse_impl_hash = |attr_name: &str, diags: &mut DiagnosticEnvelope| -> Option<B256> {
        if let Some(a) = arena.find_attr(block, attr_name) {
            let v = eval_expr(arena, a.value, env, diags)?;
            let Some(ConstValue::String(s)) = v.as_const() else {
                diags.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("`{attr_name}` must evaluate to a 32-byte hex string"),
                    )
                    .with_span(v.span),
                );
                return None;
            };
            parse_b256_literal(s, attr_name, v.span, diags)
        } else {
            // Allow `B256::ZERO` placeholder during offline compile if codehash is optional;
            // Stage 2 verification requires non-zero hash.
            Some(B256::ZERO)
        }
    };

    match kind_str.as_str() {
        "none" => Some(ProxyVerificationMode::None),
        "eip1967" => Some(ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: parse_impl_hash("expected_impl_codehash", diagnostics)?,
        }),
        "eip1967_beacon" => Some(ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: parse_impl_hash("expected_impl_codehash", diagnostics)?,
        }),
        "eip1167_clone" => Some(ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: parse_impl_hash("expected_impl_codehash", diagnostics)?,
        }),
        "compound_mtoken_delegator" => Some(ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash: parse_impl_hash("expected_impl_codehash", diagnostics)?,
        }),
        "compound_unitroller" => Some(ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: parse_impl_hash("expected_impl_codehash", diagnostics)?,
        }),
        "eip2535_diamond" => {
            let facets = collect_diamond_facets(arena, block, env, diagnostics)?;
            Some(ProxyVerificationMode::Eip2535Diamond {
                selector_facets: facets,
            })
        }
        "eip7702_delegated_eoa" => {
            let hash = if arena
                .find_attr(block, "expected_delegate_codehash")
                .is_some()
            {
                parse_impl_hash("expected_delegate_codehash", diagnostics)?
            } else {
                parse_impl_hash("expected_impl_codehash", diagnostics)?
            };
            Some(ProxyVerificationMode::Eip7702DelegatedEoa {
                expected_delegate_codehash: hash,
            })
        }
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("unknown `proxy_mode` `{other}`"),
                )
                .with_span(val.span)
                .with_help("expected one of: none, eip1967, eip1967_beacon, eip1167_clone, eip2535_diamond, compound_mtoken_delegator, compound_unitroller, eip7702_delegated_eoa"),
            );
            None
        }
    }
}

fn collect_diamond_facets(
    arena: &AstArena,
    block: &BlockNode,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Vec<DiamondFacetPin>> {
    let mut facets = Vec::new();
    for &child_id in arena.child_blocks(block.blocks) {
        let Some(child) = arena.get_block(child_id) else {
            continue;
        };
        if child.kind != BlockKind::Facet {
            continue;
        }
        check_allowed_attributes(
            arena,
            child,
            "facet block",
            allowed_attrs_for_block(BlockKind::Facet),
            diagnostics,
        );
        let (sel_s, sel_sp) =
            parse_required_string_attr(arena, child, "selector", "facet", env, diagnostics)?;
        let selector = parse_selector_literal(&sel_s, sel_sp, diagnostics)?;
        let expected_facet_address =
            parse_required_address_attr(arena, child, "address", "facet", env, diagnostics)?;
        let (ch_s, ch_sp) =
            parse_required_string_attr(arena, child, "codehash", "facet", env, diagnostics)?;
        let expected_facet_codehash = parse_b256_literal(&ch_s, "codehash", ch_sp, diagnostics)?;
        facets.push(DiamondFacetPin {
            selector,
            expected_facet_address,
            expected_facet_codehash,
        });
    }
    Some(facets)
}

struct OverloadMatch<'a> {
    matching: SmallVec<[&'a Function; 2]>,
    first_mismatch: Option<(usize, String, IrType)>,
}

fn match_abi_overloads<'a>(overloads: &'a [Function], arg_types: &[IrType]) -> OverloadMatch<'a> {
    let mut matching: SmallVec<[&Function; 2]> = SmallVec::new();
    let mut first_mismatch: Option<(usize, String, IrType)> = None;

    for func in overloads {
        if func.inputs.len() != arg_types.len() {
            continue;
        }
        let mut all_ok = true;
        for (idx, (param, &arg_ty)) in func.inputs.iter().zip(arg_types.iter()).enumerate() {
            let sol_type_str = param.selector_type();
            if !ir_type_matches_sol_type(arg_ty, sol_type_str.as_ref()) {
                if first_mismatch.is_none() {
                    first_mismatch = Some((idx, sol_type_str.into_owned(), arg_ty));
                }
                all_ok = false;
                break;
            }
        }
        if all_ok {
            matching.push(func);
        }
    }
    OverloadMatch {
        matching,
        first_mismatch,
    }
}

fn report_no_matching_overload(
    contract_alias: &str,
    method_name: &str,
    overloads: &[Function],
    arg_spans: &[SourceSpan],
    first_mismatch: Option<(usize, String, IrType)>,
    call_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
    if let Some((idx, expected_sol, actual_ty)) = first_mismatch {
        let bad_span = arg_spans.get(idx).copied().unwrap_or(call_span);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "ABI parameter type mismatch on `{contract_alias}::{method_name}` argument #{idx}: expected Solidity `{expected_sol}`, got `{actual_ty:?}`"
                ),
            )
            .with_span(bad_span)
            .with_label(DiagnosticLabel {
                span: bad_span,
                message: format!("expected `{expected_sol}`, found `{actual_ty:?}`"),
                is_primary: true,
            }),
        );
        return;
    }
    let arities: Vec<String> = overloads
        .iter()
        .map(|f| f.inputs.len().to_string())
        .collect();
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!(
                "no overload of `{contract_alias}::{method_name}` accepts {} argument(s) (available arities: {})",
                arg_spans.len(),
                arities.join(", ")
            ),
        )
        .with_span(call_span),
    );
}

/// Statically resolves `contract::method(args...)`, selecting the unique matching ABI overload,
/// checking every argument type, computing the 4-byte selector, and enforcing `E3006` for `read`.
pub(crate) fn resolve_abi_call(
    contract: &CompiledContract,
    method_name: &str,
    arg_types: &[IrType],
    arg_spans: &[SourceSpan],
    context: CallContext,
    call_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ResolvedAbiCall> {
    let Some(overloads) = contract.abi.function(method_name) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3002,
                format!(
                    "function `{method_name}` not found on contract `{}` ABI",
                    contract.alias
                ),
            )
            .with_span(call_span)
            .with_label(DiagnosticLabel {
                span: call_span,
                message: format!("no ABI entry named `{method_name}`"),
                is_primary: true,
            }),
        );
        return None;
    };

    let matched = match_abi_overloads(overloads, arg_types);

    if matched.matching.is_empty() {
        report_no_matching_overload(
            &contract.alias,
            method_name,
            overloads,
            arg_spans,
            matched.first_mismatch,
            call_span,
            diagnostics,
        );
        return None;
    }

    if matched.matching.len() > 1 {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "ambiguous ABI overload for `{}::{method_name}`: {} overloads match the supplied argument types",
                    contract.alias,
                    matched.matching.len()
                ),
            )
            .with_span(call_span),
        );
        return None;
    }

    let selected = *matched.matching.first()?;
    if context == CallContext::ReadOnly
        && !matches!(
            selected.state_mutability,
            StateMutability::Pure | StateMutability::View
        )
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3006,
                format!(
                    "non-view function `{}::{method_name}` ({:?}) cannot be invoked inside a `read` block",
                    contract.alias, selected.state_mutability
                ),
            )
            .with_span(call_span)
            .with_label(DiagnosticLabel {
                span: call_span,
                message: "only `view` or `pure` ABI functions are permitted in `read` blocks"
                    .to_owned(),
                is_primary: true,
            })
            .with_help("use a `call` action block for state-mutating EVM invocations"),
        );
        return None;
    }

    let mut outputs = SmallVec::new();
    let mut output_names = SmallVec::new();
    for out in &selected.outputs {
        let sol_str = out.selector_type();
        outputs.push(sol_type_to_ir_type(sol_str.as_ref()));
        output_names.push(out.name.clone());
    }

    Some(ResolvedAbiCall {
        selector: selected.selector().0,
        outputs,
        output_names,
        mutability: selected.state_mutability,
    })
}

/// Checks compatibility between an HPM semantic [`IrType`] and a Solidity ABI parameter type parsed
/// via `alloy_dyn_abi::DynSolType`.
#[must_use]
pub fn ir_type_matches_sol_type(ir_ty: IrType, sol_type: &str) -> bool {
    let Ok(parsed) = DynSolType::parse(sol_type) else {
        return false;
    };
    match parsed {
        DynSolType::Address => matches!(ir_ty, IrType::Address),
        DynSolType::Bool => matches!(ir_ty, IrType::Bool),
        DynSolType::Uint(_) => matches!(
            ir_ty,
            IrType::Uint256
                | IrType::Quantity { .. }
                | IrType::Shares { .. }
                | IrType::Debt { .. }
                | IrType::BaseValue { .. }
                | IrType::Bps
                | IrType::SqrtPriceX96
                | IrType::ReceiptNft { .. }
        ),
        DynSolType::Int(_) => matches!(ir_ty, IrType::Int256 | IrType::Tick | IrType::Uint256),
        DynSolType::FixedBytes(32) => matches!(ir_ty, IrType::Bytes32 | IrType::Bytes),
        DynSolType::FixedBytes(_) | DynSolType::Bytes | DynSolType::String => {
            matches!(ir_ty, IrType::Bytes | IrType::Bytes32)
        }
        DynSolType::Array(_) | DynSolType::FixedArray(_, _) | DynSolType::Tuple(_) => {
            matches!(ir_ty, IrType::Bytes)
        }
        DynSolType::Function => false,
    }
}

/// Maps a Solidity ABI output type string into a semantic [`IrType`].
#[must_use]
pub fn sol_type_to_ir_type(sol_type: &str) -> IrType {
    let Ok(parsed) = DynSolType::parse(sol_type) else {
        return IrType::Bytes;
    };
    match parsed {
        DynSolType::Address => IrType::Address,
        DynSolType::Bool => IrType::Bool,
        DynSolType::Uint(160) => IrType::SqrtPriceX96,
        DynSolType::Uint(_) => IrType::Uint256,
        DynSolType::Int(24) => IrType::Tick,
        DynSolType::Int(_) => IrType::Int256,
        DynSolType::FixedBytes(32) => IrType::Bytes32,
        _ => IrType::Bytes,
    }
}

fn read_safe_abi_file(
    rel: &str,
    span: SourceSpan,
    contracts_dir: Option<&Path>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Vec<u8>> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8001,
                format!("unsafe or absolute ABI file path `{rel}` rejected"),
            )
            .with_span(span),
        );
        return None;
    }

    let candidate: PathBuf = contracts_dir.map_or_else(
        || PathBuf::from(rel),
        |base| {
            let stripped = rel.strip_prefix("contracts/").unwrap_or(rel);
            let direct = base.join(stripped);
            if direct.exists() {
                direct
            } else {
                base.join(rel_path)
            }
        },
    );

    match fs::symlink_metadata(&candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!("symlink ABI file path `{rel}` rejected"),
                )
                .with_span(span),
            );
            return None;
        }
        Ok(_) => {}
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!("ABI file `{rel}` not found: {err}"),
                )
                .with_span(span),
            );
            return None;
        }
    }

    match fs::read(&candidate) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!("failed reading ABI file `{rel}`: {err}"),
                )
                .with_span(span),
            );
            None
        }
    }
}

fn parse_required_string_attr(
    arena: &AstArena,
    block: &BlockNode,
    attr_name: &str,
    owner: &str,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, SourceSpan)> {
    let Some(attr) = arena.find_attr(block, attr_name) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("missing required attribute `{attr_name}` on `{owner}`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let val = eval_expr(arena, attr.value, env, diagnostics)?;
    let Some(ConstValue::String(s)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("attribute `{attr_name}` on `{owner}` must evaluate to a string"),
            )
            .with_span(val.span),
        );
        return None;
    };
    Some((s.clone(), val.span))
}

fn parse_required_address_attr(
    arena: &AstArena,
    block: &BlockNode,
    attr_name: &str,
    owner: &str,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Address> {
    let Some(attr) = arena.find_attr(block, attr_name) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("missing required attribute `{attr_name}` on `{owner}`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let val = eval_expr(arena, attr.value, env, diagnostics)?;
    match val.as_const() {
        Some(ConstValue::Address(addr)) => Some(*addr),
        Some(ConstValue::String(s)) => parse_checked_address(s, val.span, diagnostics),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("attribute `{attr_name}` on `{owner}` must be an EIP-55 address"),
                )
                .with_span(val.span),
            );
            None
        }
    }
}

fn compute_contract_commitment(
    alias: &str,
    chain: Chain,
    address: Address,
    source: &ContractSource,
) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/contract-commitment");
    w.write_str(alias)
        .write_u64(chain.chain_id().0)
        .write_address(address);
    match source {
        ContractSource::JsonAbi {
            abi_sha256,
            expected_codehash,
            proxy_mode,
        } => {
            w.write_u8(0).write_b256(*abi_sha256);
            match expected_codehash {
                Some(ch) => {
                    w.write_u8(1).write_b256(*ch);
                }
                None => {
                    w.write_u8(0);
                }
            }
            write_proxy_canonical(&mut w, proxy_mode);
        }
        ContractSource::RawBytecode {
            bytecode_keccak256,
            allow_raw_calldata,
        } => {
            w.write_u8(1)
                .write_b256(*bytecode_keccak256)
                .write_u8(u8::from(*allow_raw_calldata));
        }
        ContractSource::VerifiedHash {
            contract_id,
            expected_codehash,
            proxy_mode,
        } => {
            w.write_u8(2)
                .write_str(contract_id.as_str())
                .write_b256(*expected_codehash);
            write_proxy_canonical(&mut w, proxy_mode);
        }
    }
    w.finalize()
}

fn write_proxy_canonical(w: &mut CanonicalWriter, mode: &ProxyVerificationMode) {
    match mode {
        ProxyVerificationMode::None => {
            w.write_u8(0);
        }
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        } => {
            w.write_u8(1).write_b256(*expected_impl_codehash);
        }
        ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        } => {
            w.write_u8(2).write_b256(*expected_impl_codehash);
        }
        ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        } => {
            w.write_u8(3).write_b256(*expected_impl_codehash);
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            w.write_u8(4)
                .write_u32(u32::try_from(selector_facets.len()).unwrap_or(u32::MAX));
            for pin in selector_facets {
                w.write_bytes(&pin.selector)
                    .write_address(pin.expected_facet_address)
                    .write_b256(pin.expected_facet_codehash);
            }
        }
        ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        } => {
            w.write_u8(5).write_b256(*expected_impl_codehash);
        }
        ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => {
            w.write_u8(6).write_b256(*expected_impl_codehash);
        }
        ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash,
        } => {
            w.write_u8(7).write_b256(*expected_delegate_codehash);
        }
    }
}
