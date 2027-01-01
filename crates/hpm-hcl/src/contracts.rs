//! Contract definition resolution, static ABI overload checking, and proxy binding (`SPEC-01 §3`).
//!
//! Supports all 3 mutually exclusive HCL contract modes (`JsonAbi`, `RawBytecode`, `VerifiedHash`)
//! and all 6 live `ProxyVerificationMode` architectures plus EIP-7702 delegated EOAs.

use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_json_abi::{Function, JsonAbi, Param, StateMutability};
use alloy_primitives::{Address, B256, I256, Keccak256, U256, keccak256};
use hpm_domain::{
    CanonicalWriter, Chain, ContractId, DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel,
    MetamorphicPolicy, SourceSpan,
};
use hpm_execution_ir::IrType;
use hpm_registry::verify::PrecompileClass;
use hpm_registry::{
    ContractRegistry, DiamondFacetPin, ProxyKind, ProxyVerificationMode, extract_eip7702_delegate,
    is_empty_or_zero_codehash, scan_evm_bytecode_for_selfdestruct,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smallvec::SmallVec;

use crate::ast::{AstArena, BlockKind, BlockNode, ExprKind, ExprNode};
use crate::eval::{ConstValue, EvalPayload, EvalScope, TypedValue, eval_expr_in_scope};
use crate::schema::{
    BlockLabel, allowed_attrs_for_block, check_allowed_attributes, parse_b256_literal,
    parse_chain_slug, parse_checked_address, parse_selector_literal, require_single_label,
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
        /// Bound proxy verification mode (committed into `commitment_digest` / `ProgramId`).
        proxy_mode: ProxyVerificationMode,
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
    /// Shared parsed `JsonAbi` (empty for Mode B `allow_raw_calldata = true` without signatures).
    ///
    /// Stored behind `Arc` so Mode C manifest resolution reuses `ContractRegistry`'s cached ABI
    /// in `O(1)` without deep-cloning the ABI tree.
    pub abi: Arc<JsonAbi>,
    /// Bound proxy verification policy.
    pub proxy_mode: ProxyVerificationMode,
    /// Optional manifest-pinned implementation address (Mode C proxies).
    pub implementation_address: Option<Address>,
    /// Optional manifest-pinned EIP-1967 beacon address (Mode C `Eip1967Beacon` proxies).
    pub beacon_address: Option<Address>,
    /// Optional manifest-pinned EIP-1967 beacon runtime codehash (Mode C `Eip1967Beacon` proxies).
    pub beacon_codehash: Option<B256>,
    /// Optional first block of an ERC-721 collection holding bound resources (DD-45).
    pub first_block: Option<u64>,
    /// Canonical domain-separated commitment digest recorded in `ProgramIr::contract_digests`.
    pub commitment_digest: B256,
    /// Declaration source span.
    pub span: SourceSpan,
}

impl CompiledContract {
    /// Borrows the underlying [`JsonAbi`] without cloning.
    #[must_use]
    pub fn abi_ref(&self) -> &JsonAbi {
        &self.abi
    }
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
    /// Exact Solidity ABI parameter types retained through resolution (`alloy_dyn_abi`).
    pub param_sol_types: SmallVec<[DynSolType; 4]>,
    /// Exact Solidity ABI output types retained through resolution (`alloy_dyn_abi`).
    pub output_sol_types: SmallVec<[DynSolType; 4]>,
    /// Mapped semantic SSA output types.
    pub outputs: SmallVec<[IrType; 4]>,
    /// Output parameter names (empty string when unnamed in ABI).
    pub output_names: SmallVec<[String; 4]>,
    /// The resolved overload's output parameters as the ABI declares them, struct component
    /// names included (`abi_shape::shape_of_params` builds the recipe's output shape from them).
    pub output_params: Vec<Param>,
    /// State mutability of the resolved overload.
    pub mutability: StateMutability,
}

/// Context passed into contract block compilation.
pub(crate) struct ContractResolveCtx<'a> {
    pub registry: Option<&'a ContractRegistry>,
    pub contracts_dir: Option<&'a Path>,
    pub metamorphic_policy: MetamorphicPolicy,
    /// Last successfully parsed literal signature list in this compilation.
    pub literal_signatures: Option<(&'a ExprNode, Arc<JsonAbi>)>,
}

/// Resolves a `contract "<alias>" { ... }` block across all 3 mutually exclusive modes.
pub(crate) fn compile_contract_block<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    ctx: &mut ContractResolveCtx<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<CompiledContract> {
    let (alias, _label_span) = require_single_label(arena, block, "contract", diagnostics)?;
    check_allowed_attributes(
        arena,
        block,
        BlockLabel::Named {
            kind: "contract",
            name: alias,
        },
        allowed_attrs_for_block(BlockKind::Contract),
        diagnostics,
    );

    let chain = parse_required_string_attr(arena, block, "chain", alias, scope, diagnostics)
        .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics));
    let address = parse_required_address_attr(arena, block, "address", alias, scope, diagnostics);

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

    let (source, abi, proxy_mode, manifest_meta) = if has_mode_a {
        let (s, a, p) =
            resolve_mode_a(arena, block, alias, chain, address, scope, ctx, diagnostics)?;
        (s, a, p, ManifestPinMetadata::default())
    } else if has_mode_b {
        let (s, a, p) =
            resolve_mode_b(arena, block, alias, chain, address, scope, ctx, diagnostics)?;
        (s, a, p, ManifestPinMetadata::default())
    } else {
        resolve_mode_c(arena, block, alias, chain, address, scope, ctx, diagnostics)?
    };

    let commitment_digest = compute_contract_commitment(
        alias,
        chain,
        address,
        &source,
        manifest_meta.beacon_address,
        manifest_meta.beacon_codehash,
    );

    Some(CompiledContract {
        alias: alias.to_owned(),
        chain,
        address,
        source,
        abi,
        proxy_mode,
        implementation_address: manifest_meta.implementation_address,
        beacon_address: manifest_meta.beacon_address,
        beacon_codehash: manifest_meta.beacon_codehash,
        first_block: manifest_meta.first_block,
        commitment_digest,
        span: block.span,
    })
}

/// Optional Mode-C manifest metadata carried onto [`CompiledContract`].
#[derive(Clone, Copy, Debug, Default)]
struct ManifestPinMetadata {
    implementation_address: Option<Address>,
    beacon_address: Option<Address>,
    beacon_codehash: Option<B256>,
    first_block: Option<u64>,
}

fn reject_mutually_exclusive(
    arena: &AstArena,
    block: &BlockNode,
    first: &str,
    second: &str,
    context: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if arena.find_attr(block, first).is_some() && arena.find_attr(block, second).is_some() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1004,
                format!("{context} cannot declare both `{first}` and `{second}`"),
            )
            .with_span(block.span),
        );
        return true;
    }
    false
}

fn load_mode_a_abi_bytes(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    scope: EvalScope<'_>,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Vec<u8>> {
    if reject_mutually_exclusive(
        arena,
        block,
        "abi_json",
        "abi_file",
        &format!("contract \"{alias}\""),
        diagnostics,
    ) {
        return None;
    }
    if let Some(attr) = arena.find_attr(block, "abi_json") {
        let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
        let EvalPayload::Const(ConstValue::String(s)) = val.payload else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3001, "`abi_json` must evaluate to a JSON string")
                    .with_span(val.span),
            );
            return None;
        };
        Some(s.into_bytes())
    } else {
        let attr = arena.find_attr(block, "abi_file")?;
        let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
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
        read_safe_abi_file(rel, val.span, ctx.contracts_dir, diagnostics)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Mode A contract resolver verifies ABI integrity, codehash, and manifest proxy constraints for (chain, address)"
)]
fn resolve_mode_a(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    chain: Chain,
    address: Address,
    scope: EvalScope<'_>,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractSource, Arc<JsonAbi>, ProxyVerificationMode)> {
    let raw_bytes = load_mode_a_abi_bytes(arena, block, alias, scope, ctx, diagnostics)?;

    let actual_sha = B256::from_slice(&Sha256::digest(&raw_bytes));
    if let Some(sha_attr) = arena.find_attr(block, "abi_sha256") {
        let val = eval_expr_in_scope(arena, sha_attr.value, scope, diagnostics)?;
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

    let abi = match parse_mode_a_json_abi_cached(actual_sha, &raw_bytes) {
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

    let expected_codehash =
        match parse_optional_nonempty_codehash(arena, block, alias, scope, diagnostics) {
            OptionalHashParse::Absent => None,
            OptionalHashParse::Valid(h) => Some(h),
            OptionalHashParse::Invalid => return None,
        };

    let proxy_mode = parse_proxy_mode(arena, block, scope, None, diagnostics)?;
    if let Some(reg) = ctx.registry
        && let Err(err) =
            reg.validate_proxy_mode_for_address(chain.chain_id(), address, &proxy_mode)
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!("contract \"{alias}\" proxy_mode violates manifest constraint: {err}"),
            )
            .with_span(block.span),
        );
        return None;
    }
    let source = ContractSource::JsonAbi {
        abi_sha256: actual_sha,
        expected_codehash,
        proxy_mode: proxy_mode.clone(),
    };
    Some((source, abi, proxy_mode))
}

const MODE_A_ABI_CACHE_CAPACITY: usize = 128;

struct ModeAAbiCache {
    entries: std::collections::BTreeMap<B256, Arc<JsonAbi>>,
    order: std::collections::VecDeque<B256>,
}

impl ModeAAbiCache {
    const fn new() -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    fn get(&self, sha: &B256) -> Option<Arc<JsonAbi>> {
        self.entries.get(sha).map(Arc::clone)
    }

    fn insert(&mut self, sha: B256, abi: Arc<JsonAbi>) {
        if self.entries.contains_key(&sha) {
            return;
        }
        while self.entries.len() >= MODE_A_ABI_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                let _ = self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        let _ = self.entries.insert(sha, abi);
        self.order.push_back(sha);
    }
}

thread_local! {
    static MODE_A_ABI_CACHE: std::cell::RefCell<ModeAAbiCache> =
        const { std::cell::RefCell::new(ModeAAbiCache::new()) };
}

/// Parses a Mode A JSON ABI payload with a bounded thread-local FIFO cache keyed strictly by the
/// cryptographic SHA-256 digest of `raw_bytes`. Only the immutable, content-addressed
/// `Arc<JsonAbi>` is cached; contract-specific metadata (`alias`, `chain`, `address`, `span`,
/// `proxy_mode`, `expected_codehash`, `commitment_digest`) is always built per declaration.
fn parse_mode_a_json_abi_cached(
    actual_sha: B256,
    raw_bytes: &[u8],
) -> Result<Arc<JsonAbi>, serde_json::Error> {
    if let Some(hit) =
        MODE_A_ABI_CACHE.with(|cache| cache.try_borrow().ok().and_then(|c| c.get(&actual_sha)))
    {
        return Ok(hit);
    }
    let parsed: JsonAbi = serde_json::from_slice(raw_bytes)?;
    let abi = Arc::new(parsed);
    MODE_A_ABI_CACHE.with(|cache| {
        if let Ok(mut guard) = cache.try_borrow_mut() {
            guard.insert(actual_sha, Arc::clone(&abi));
        }
    });
    Ok(abi)
}

#[cfg(test)]
#[test]
fn mode_a_abi_cache_shares_abi_across_distinct_contracts_without_metadata_cross_contamination()
-> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let abi_path = dir.path().join("shared.json");
    let abi_raw = br#"[{"type":"function","name":"totalSupply","inputs":[],"outputs":[{"name":"","type":"uint256"}],"stateMutability":"view"}]"#;
    std::fs::write(&abi_path, abi_raw).map_err(|e| format!("write abi: {e}"))?;
    let sha_hex = format!("0x{}", hex::encode(Sha256::digest(abi_raw)));

    let hcl = format!(
        r#"workspace "shared_mode_a_check" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}}
asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}
contract "pool_alpha" {{
  chain      = "base"
  address    = "0x1111111111111111111111111111111111111111"
  abi_file   = "shared.json"
  abi_sha256 = "{sha_hex}"
}}
contract "pool_beta" {{
  chain      = "mainnet"
  address    = "0x2222222222222222222222222222222222222222"
  abi_file   = "shared.json"
  abi_sha256 = "{sha_hex}"
}}
"#
    );

    let opts = crate::CompileOptions {
        mode: crate::CompileMode::Check,
        contracts_dir: Some(dir.path().to_path_buf()),
        ..crate::CompileOptions::default()
    };
    let outcome = crate::compile_str("shared.hcl", hcl, None, &opts);
    if outcome.diagnostics.has_errors() {
        return Err(format!(
            "compile errors: {:?}",
            outcome.diagnostics.diagnostics
        ));
    }
    let program = outcome
        .program
        .ok_or_else(|| String::from("missing compiled program"))?;
    let alpha = program
        .contracts
        .get("pool_alpha")
        .ok_or_else(|| String::from("missing pool_alpha"))?;
    let beta = program
        .contracts
        .get("pool_beta")
        .ok_or_else(|| String::from("missing pool_beta"))?;

    if !Arc::ptr_eq(&alpha.abi, &beta.abi) {
        return Err(String::from(
            "two Mode A contracts with identical ABI SHA-256 must share cached Arc<JsonAbi>",
        ));
    }
    if alpha.alias == beta.alias
        || alpha.chain == beta.chain
        || alpha.address == beta.address
        || alpha.span == beta.span
        || alpha.commitment_digest == beta.commitment_digest
    {
        return Err(String::from(
            "contract-specific metadata cross-contaminated between Mode A contracts",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn mode_a_abi_cache_misses_immediately_when_abi_content_changes() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let abi_path = dir.path().join("mutable.json");
    let abi_v1 = br#"[{"type":"function","name":"alphaView","inputs":[],"outputs":[{"name":"","type":"uint256"}],"stateMutability":"view"}]"#;
    let abi_v2 = br#"[{"type":"function","name":"betaView","inputs":[],"outputs":[{"name":"","type":"uint256"}],"stateMutability":"view"}]"#;

    let hcl = r#"workspace "mutable_mode_a" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
contract "mutable_target" {
  chain    = "base"
  address  = "0x1111111111111111111111111111111111111111"
  abi_file = "mutable.json"
}
"#;
    let opts = crate::CompileOptions {
        mode: crate::CompileMode::Check,
        contracts_dir: Some(dir.path().to_path_buf()),
        ..crate::CompileOptions::default()
    };

    std::fs::write(&abi_path, abi_v1).map_err(|e| format!("write v1: {e}"))?;
    let p1 = crate::compile_str("mutable.hcl", hcl, None, &opts)
        .program
        .ok_or_else(|| String::from("compile v1 failed"))?;
    let c1 = p1
        .contracts
        .get("mutable_target")
        .ok_or_else(|| String::from("missing c1"))?;
    if !c1.abi.functions.contains_key("alphaView") || c1.abi.functions.contains_key("betaView") {
        return Err(String::from("v1 ABI should expose only alphaView"));
    }

    std::fs::write(&abi_path, abi_v2).map_err(|e| format!("write v2: {e}"))?;
    let p2 = crate::compile_str("mutable.hcl", hcl, None, &opts)
        .program
        .ok_or_else(|| String::from("compile v2 failed"))?;
    let c2 = p2
        .contracts
        .get("mutable_target")
        .ok_or_else(|| String::from("missing c2"))?;
    if !c2.abi.functions.contains_key("betaView") || c2.abi.functions.contains_key("alphaView") {
        return Err(String::from(
            "v2 ABI change must miss SHA-256 cache and expose only betaView",
        ));
    }
    if Arc::ptr_eq(&c1.abi, &c2.abi) {
        return Err(String::from("distinct ABI content must not share Arc"));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn mode_a_abi_cache_fifo_eviction_bounds_capacity_at_128() -> Result<(), String> {
    MODE_A_ABI_CACHE.with(|cache| {
        if let Ok(mut guard) = cache.try_borrow_mut() {
            guard.entries.clear();
            guard.order.clear();
        }
    });

    let total = MODE_A_ABI_CACHE_CAPACITY.saturating_add(16);
    let mut keys = Vec::with_capacity(total);
    let mut arcs = Vec::with_capacity(total);

    for idx in 0..total {
        let raw = format!(
            r#"[{{"type":"function","name":"fn_{idx}","inputs":[],"outputs":[],"stateMutability":"view"}}]"#
        );
        let sha = B256::from_slice(&Sha256::digest(raw.as_bytes()));
        let abi = parse_mode_a_json_abi_cached(sha, raw.as_bytes())
            .map_err(|e| format!("parse abi {idx}: {e}"))?;
        keys.push(sha);
        arcs.push(abi);
    }

    let (len, order_len) = MODE_A_ABI_CACHE.with(|cache| {
        let guard = cache.borrow();
        (guard.entries.len(), guard.order.len())
    });
    if len != MODE_A_ABI_CACHE_CAPACITY || order_len != MODE_A_ABI_CACHE_CAPACITY {
        return Err(format!(
            "cache size must stay bounded at {MODE_A_ABI_CACHE_CAPACITY}, got entries={len}, order={order_len}"
        ));
    }

    for (idx, sha) in keys.iter().enumerate() {
        let cached = MODE_A_ABI_CACHE.with(|cache| cache.borrow().get(sha));
        if idx < 16 {
            if cached.is_some() {
                return Err(format!("oldest entry {idx} should have been FIFO-evicted"));
            }
        } else {
            let Some(hit) = cached else {
                return Err(format!("recent entry {idx} should remain cached"));
            };
            let orig = arcs
                .get(idx)
                .ok_or_else(|| format!("missing original arc {idx}"))?;
            if !Arc::ptr_eq(&hit, orig) {
                return Err(format!("cached entry {idx} pointer mismatch"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn mode_a_abi_cache_matches_uncached_compilation_blake3_parity() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let abi_raw = br#"[{"type":"function","name":"deposit","inputs":[],"outputs":[],"stateMutability":"payable"},{"type":"function","name":"balanceOf","inputs":[{"name":"owner","type":"address"}],"outputs":[{"name":"","type":"uint256"}],"stateMutability":"view"}]"#;
    std::fs::write(dir.path().join("weth_mini.json"), abi_raw)
        .map_err(|e| format!("write abi: {e}"))?;
    let sha_hex = format!("0x{}", hex::encode(Sha256::digest(abi_raw)));
    let hcl = format!(
        r#"workspace "parity_mode_a" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}}
asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}
contract "weth_a" {{
  chain      = "base"
  address    = "0x4200000000000000000000000000000000000006"
  abi_file   = "weth_mini.json"
  abi_sha256 = "{sha_hex}"
}}
"#
    );
    let opts = crate::CompileOptions {
        mode: crate::CompileMode::Check,
        contracts_dir: Some(dir.path().to_path_buf()),
        ..crate::CompileOptions::default()
    };

    let digest_of = |prog: &crate::CompiledProgram| -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(prog.program_id.0.as_slice());
        for (alias, c) in &prog.contracts {
            hasher.update(alias.as_bytes());
            hasher.update(c.address.as_slice());
            hasher.update(c.commitment_digest.as_slice());
            for (fname, fns) in &c.abi.functions {
                hasher.update(fname.as_bytes());
                for f in fns {
                    hasher.update(&f.selector().0);
                }
            }
        }
        hasher.finalize()
    };

    MODE_A_ABI_CACHE.with(|cache| {
        if let Ok(mut guard) = cache.try_borrow_mut() {
            guard.entries.clear();
            guard.order.clear();
        }
    });
    let cold = crate::compile_str("parity.hcl", hcl.as_str(), None, &opts)
        .program
        .ok_or_else(|| String::from("cold compile failed"))?;
    let warm = crate::compile_str("parity.hcl", hcl.as_str(), None, &opts)
        .program
        .ok_or_else(|| String::from("warm compile failed"))?;

    if digest_of(&cold) != digest_of(&warm) {
        return Err(String::from("cold vs warm BLAKE3 digest mismatch"));
    }
    let cold_c = cold
        .contracts
        .get("weth_a")
        .ok_or_else(|| String::from("missing cold contract"))?;
    let warm_c = warm
        .contracts
        .get("weth_a")
        .ok_or_else(|| String::from("missing warm contract"))?;
    if !Arc::ptr_eq(&cold_c.abi, &warm_c.abi) {
        return Err(String::from("warm compile must reuse cached Arc<JsonAbi>"));
    }
    let uncached_abi: JsonAbi =
        serde_json::from_slice(abi_raw).map_err(|e| format!("uncached parse: {e}"))?;
    if *warm_c.abi != uncached_abi {
        return Err(String::from("cached JsonAbi differs from uncached parse"));
    }
    Ok(())
}

enum OptionalHashParse {
    Absent,
    Valid(B256),
    Invalid,
}

fn parse_optional_nonempty_codehash(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> OptionalHashParse {
    let Some(ch_attr) = arena.find_attr(block, "codehash") else {
        return OptionalHashParse::Absent;
    };
    let Some(val) = eval_expr_in_scope(arena, ch_attr.value, scope, diagnostics) else {
        return OptionalHashParse::Invalid;
    };
    let Some(ConstValue::String(s)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, "`codehash` must be a 32-byte hex string")
                .with_span(val.span),
        );
        return OptionalHashParse::Invalid;
    };
    let Some(parsed_hash) = parse_b256_literal(s, "codehash", val.span, diagnostics) else {
        return OptionalHashParse::Invalid;
    };
    if is_empty_or_zero_codehash(parsed_hash) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!(
                    "contract \"{alias}\" `codehash` cannot be zero or empty runtime keccak256(\"\")"
                ),
            )
            .with_span(val.span),
        );
        return OptionalHashParse::Invalid;
    }
    OptionalHashParse::Valid(parsed_hash)
}

fn load_mode_b_bytecode(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    scope: EvalScope<'_>,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(Vec<u8>, SourceSpan)> {
    if arena.find_attr(block, "runtime_bytecode").is_some()
        && arena.find_attr(block, "runtime_bytecode_file").is_some()
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1004,
                format!(
                    "contract \"{alias}\" cannot declare both `runtime_bytecode` and `runtime_bytecode_file`"
                ),
            )
            .with_span(block.span),
        );
        return None;
    }
    let (bytecode_hex, bc_span) = if let Some(attr) = arena.find_attr(block, "runtime_bytecode") {
        let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
        let EvalPayload::Const(ConstValue::String(s)) = val.payload else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`runtime_bytecode` must evaluate to a `0x`-prefixed hex string",
                )
                .with_span(val.span),
            );
            return None;
        };
        (s, val.span)
    } else {
        let attr = arena.find_attr(block, "runtime_bytecode_file")?;
        let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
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

fn parse_mode_b_signatures<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    cache: &mut Option<(&'a ExprNode, Arc<JsonAbi>)>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Arc<JsonAbi>> {
    let mut abi = JsonAbi::new();
    let Some(sigs_attr) = arena.find_attr(block, "signatures") else {
        return Some(Arc::new(abi));
    };
    let expr = arena.get_expr(sigs_attr.value)?;
    if let Some((cached, parsed)) = cache
        && std::ptr::eq(*cached, expr)
    {
        return Some(Arc::clone(parsed));
    }
    let val = eval_expr_in_scope(arena, sigs_attr.value, scope, diagnostics)?;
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
            Cow::Borrowed(sig.as_str())
        } else {
            Cow::Owned(format!("function {sig}"))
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
    let abi = Arc::new(abi);
    // A template reuses the same immutable expression node for every expansion.
    // Only literal arrays are independent of per-instance parameters and locals.
    if let ExprKind::Array(range) = expr.kind
        && arena.expr_list(range).iter().all(|&id| {
            matches!(
                arena.get_expr(id).map(|node| node.kind),
                Some(ExprKind::String(_))
            )
        })
    {
        *cache = Some((expr, Arc::clone(&abi)));
    }
    Some(abi)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Mode B contract resolver verifies bytecode, proxy constraints against manifest, and signatures for (chain, address)"
)]
fn resolve_mode_b<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    alias: &str,
    chain: Chain,
    address: Address,
    scope: EvalScope<'_>,
    ctx: &mut ContractResolveCtx<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractSource, Arc<JsonAbi>, ProxyVerificationMode)> {
    let (raw_code, bc_span) = load_mode_b_bytecode(arena, block, alias, scope, ctx, diagnostics)?;
    let proxy_mode = parse_proxy_mode(arena, block, scope, None, diagnostics)?;
    if let Some(reg) = ctx.registry
        && let Err(err) =
            reg.validate_proxy_mode_for_address(chain.chain_id(), address, &proxy_mode)
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!("contract \"{alias}\" proxy_mode violates manifest constraint: {err}"),
            )
            .with_span(block.span),
        );
        return None;
    }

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
    let abi = parse_mode_b_signatures(
        arena,
        block,
        scope,
        &mut ctx.literal_signatures,
        diagnostics,
    )?;

    let allow_raw_calldata = if let Some(raw_attr) = arena.find_attr(block, "allow_raw_calldata") {
        let val = eval_expr_in_scope(arena, raw_attr.value, scope, diagnostics)?;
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
        proxy_mode: proxy_mode.clone(),
    };
    Some((source, abi, proxy_mode))
}

fn lookup_manifest_contract<'r>(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    scope: EvalScope<'_>,
    registry: Option<&'r ContractRegistry>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ContractId, &'r hpm_registry::VerifiedContract, Arc<JsonAbi>)> {
    if arena.find_attr(block, "registry_ref").is_some()
        && arena.find_attr(block, "registry_id").is_some()
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1004,
                format!(
                    "contract \"{alias}\" cannot declare both `registry_ref` and `registry_id`"
                ),
            )
            .with_span(block.span),
        );
        return None;
    }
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
    let reg_val = eval_expr_in_scope(arena, reg_attr.value, scope, diagnostics)?;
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
    let Some(abi_arc) = registry.contract_abi_arc(&contract_id) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3001,
                format!("contract registry ID `{ref_id_str}` is missing a cached ABI"),
            )
            .with_span(reg_val.span),
        );
        return None;
    };
    Some((contract_id, verified, abi_arc))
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
    scope: EvalScope<'_>,
    ctx: &ContractResolveCtx<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(
    ContractSource,
    Arc<JsonAbi>,
    ProxyVerificationMode,
    ManifestPinMetadata,
)> {
    let (contract_id, verified, abi_arc) =
        lookup_manifest_contract(arena, block, alias, scope, ctx.registry, diagnostics)?;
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
        let vh_val = eval_expr_in_scope(arena, vh_attr.value, scope, diagnostics)?;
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

    let proxy_mode = resolve_mode_c_proxy(
        arena,
        block,
        alias,
        ref_id_str,
        verified.proxy_kind,
        verified.implementation_codehash,
        scope,
        diagnostics,
    )?;

    let source = ContractSource::VerifiedHash {
        contract_id,
        expected_codehash,
        proxy_mode: proxy_mode.clone(),
    };
    let manifest_meta = ManifestPinMetadata {
        implementation_address: verified.implementation,
        beacon_address: verified.beacon_address,
        beacon_codehash: verified.beacon_codehash,
        first_block: verified.first_block,
    };
    Some((source, abi_arc, proxy_mode, manifest_meta))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Mode C manifest proxy constraint verifier requires alias, manifest id, proxy kind, impl hash, AST context, and diagnostics"
)]
fn resolve_mode_c_proxy(
    arena: &AstArena,
    block: &BlockNode,
    alias: &str,
    ref_id_str: &str,
    manifest_kind: ProxyKind,
    manifest_impl_hash: Option<B256>,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProxyVerificationMode> {
    let manifest_hash = manifest_impl_hash.filter(|h| !h.is_zero());
    let has_explicit_mode = arena.find_attr(block, "proxy_mode").is_some()
        || arena.find_attr(block, "proxy_kind").is_some();

    if has_explicit_mode {
        let parsed = parse_proxy_mode(arena, block, scope, manifest_hash, diagnostics)?;
        enforce_manifest_proxy_constraints(
            alias,
            ref_id_str,
            manifest_kind,
            manifest_hash,
            &parsed,
            block.span,
            diagnostics,
        )?;
        return Some(parsed);
    }

    if manifest_kind == ProxyKind::None {
        if let Some(attr) = arena
            .find_attr(block, "expected_impl_codehash")
            .or_else(|| arena.find_attr(block, "expected_delegate_codehash"))
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1004,
                    format!(
                        "contract \"{alias}\" sets proxy codehash without declaring a `proxy_mode` and manifest `{ref_id_str}` is not a proxy"
                    ),
                )
                .with_span(attr.span),
            );
            return None;
        }
        return Some(ProxyVerificationMode::None);
    }

    if manifest_kind == ProxyKind::Eip2535Diamond {
        let facets = collect_diamond_facets(arena, block, scope, diagnostics)?;
        return Some(ProxyVerificationMode::Eip2535Diamond {
            selector_facets: facets,
        });
    }

    let impl_hash = resolve_required_impl_hash(
        arena,
        block,
        "expected_impl_codehash",
        manifest_hash,
        scope,
        diagnostics,
    )?;
    if let Some(mh) = manifest_hash
        && impl_hash != mh
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!(
                    "contract \"{alias}\" `expected_impl_codehash` {impl_hash} disagrees with manifest `{ref_id_str}` implementation_codehash {mh}"
                ),
            )
            .with_span(block.span),
        );
        return None;
    }

    Some(proxy_mode_for_kind(manifest_kind, impl_hash))
}

const fn proxy_mode_for_kind(kind: ProxyKind, impl_hash: B256) -> ProxyVerificationMode {
    match kind {
        ProxyKind::None => ProxyVerificationMode::None,
        ProxyKind::Eip1967 => ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: impl_hash,
        },
        ProxyKind::Eip1967Beacon => ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: impl_hash,
        },
        ProxyKind::Eip1167Clone => ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: impl_hash,
        },
        ProxyKind::CompoundMTokenDelegator => ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash: impl_hash,
        },
        ProxyKind::CompoundUnitroller => ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: impl_hash,
        },
        ProxyKind::Eip2535Diamond => ProxyVerificationMode::Eip2535Diamond {
            selector_facets: Vec::new(),
        },
        // B20 is the only precompile class; `verify_live_contract` checks the address belongs to it.
        ProxyKind::NativePrecompile => ProxyVerificationMode::NativePrecompile {
            class: PrecompileClass::B20,
        },
    }
}

const fn proxy_mode_kind_and_hash(
    mode: &ProxyVerificationMode,
) -> (Option<ProxyKind>, Option<B256>) {
    match mode {
        ProxyVerificationMode::None => (Some(ProxyKind::None), None),
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        } => (Some(ProxyKind::Eip1967), Some(*expected_impl_codehash)),
        ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        } => (
            Some(ProxyKind::Eip1967Beacon),
            Some(*expected_impl_codehash),
        ),
        ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        } => (Some(ProxyKind::Eip1167Clone), Some(*expected_impl_codehash)),
        ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        } => (
            Some(ProxyKind::CompoundMTokenDelegator),
            Some(*expected_impl_codehash),
        ),
        ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => (
            Some(ProxyKind::CompoundUnitroller),
            Some(*expected_impl_codehash),
        ),
        ProxyVerificationMode::Eip2535Diamond { .. } => (Some(ProxyKind::Eip2535Diamond), None),
        ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash,
        } => (None, Some(*expected_delegate_codehash)),
        ProxyVerificationMode::NativePrecompile { .. } => (Some(ProxyKind::NativePrecompile), None),
    }
}

fn enforce_manifest_proxy_constraints(
    alias: &str,
    ref_id_str: &str,
    manifest_kind: ProxyKind,
    manifest_hash: Option<B256>,
    parsed: &ProxyVerificationMode,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<()> {
    if manifest_kind == ProxyKind::None {
        return Some(());
    }
    let (parsed_kind, parsed_hash) = proxy_mode_kind_and_hash(parsed);
    if parsed_kind != Some(manifest_kind) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!(
                    "contract \"{alias}\" declares proxy mode `{parsed:?}` which conflicts with manifest `{ref_id_str}` proxy_kind `{manifest_kind:?}`"
                ),
            )
            .with_span(span)
            .with_help("preserve the manifest proxy kind or omit `proxy_mode` to inherit it"),
        );
        return None;
    }
    if let (Some(mh), Some(ph)) = (manifest_hash, parsed_hash)
        && ph != mh
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3031,
                format!(
                    "contract \"{alias}\" `expected_impl_codehash` {ph} conflicts with manifest `{ref_id_str}` implementation_codehash {mh}"
                ),
            )
            .with_span(span),
        );
        return None;
    }
    Some(())
}

fn validate_proxy_mode_none(
    arena: &AstArena,
    block: &BlockNode,
    mode_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProxyVerificationMode> {
    let has_proxy_details = arena.find_attr(block, "expected_impl_codehash").is_some()
        || arena
            .find_attr(block, "expected_delegate_codehash")
            .is_some()
        || arena
            .blocks(arena.child_blocks(block.blocks))
            .any(|child| child.kind == BlockKind::Facet);
    if has_proxy_details {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1004,
                "`proxy_mode = \"none\"` conflicts with proxy implementation codehash or `facet` blocks",
            )
            .with_span(mode_span),
        );
        return None;
    }
    Some(ProxyVerificationMode::None)
}

fn resolve_required_impl_hash(
    arena: &AstArena,
    block: &BlockNode,
    attr_name: &str,
    default_impl_hash: Option<B256>,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<B256> {
    if let Some(a) = arena.find_attr(block, attr_name) {
        let v = eval_expr_in_scope(arena, a.value, scope, diagnostics)?;
        let Some(ConstValue::String(s)) = v.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`{attr_name}` must evaluate to a 32-byte hex string"),
                )
                .with_span(v.span),
            );
            return None;
        };
        let hash = parse_b256_literal(s, attr_name, v.span, diagnostics)?;
        if is_empty_or_zero_codehash(hash) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3031,
                    format!(
                        "`{attr_name}` cannot be the zero hash (`B256::ZERO`) or empty runtime keccak256(\"\")"
                    ),
                )
                .with_span(v.span),
            );
            return None;
        }
        return Some(hash);
    }

    if let Some(inherited) = default_impl_hash.filter(|h| !is_empty_or_zero_codehash(*h)) {
        return Some(inherited);
    }

    diagnostics.push(
        Diagnostic::new(
            DiagCode::E1003,
            format!("proxy contract requires non-zero `{attr_name}`"),
        )
        .with_span(block.ident_span)
        .with_help(format!(
            "pin `{attr_name} = \"0x...\"` to the verified implementation runtime codehash"
        )),
    );
    None
}

fn parse_proxy_mode(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    default_impl_hash: Option<B256>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProxyVerificationMode> {
    if reject_mutually_exclusive(
        arena,
        block,
        "proxy_mode",
        "proxy_kind",
        "contract",
        diagnostics,
    ) {
        return None;
    }
    let mode_attr = arena
        .find_attr(block, "proxy_mode")
        .or_else(|| arena.find_attr(block, "proxy_kind"));
    let Some(mode_attr) = mode_attr else {
        return Some(ProxyVerificationMode::None);
    };

    let val = eval_expr_in_scope(arena, mode_attr.value, scope, diagnostics)?;
    let Some(ConstValue::String(kind_str)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, "`proxy_mode` must evaluate to a string")
                .with_span(val.span),
        );
        return None;
    };

    let proxy_kind = match kind_str.as_str() {
        "none" => return validate_proxy_mode_none(arena, block, mode_attr.span, diagnostics),
        "eip1967" => Some(ProxyKind::Eip1967),
        "eip1967_beacon" => Some(ProxyKind::Eip1967Beacon),
        "eip1167_clone" => Some(ProxyKind::Eip1167Clone),
        "compound_mtoken_delegator" => Some(ProxyKind::CompoundMTokenDelegator),
        "compound_unitroller" => Some(ProxyKind::CompoundUnitroller),
        "eip2535_diamond" => {
            let facets = collect_diamond_facets(arena, block, scope, diagnostics)?;
            return Some(ProxyVerificationMode::Eip2535Diamond {
                selector_facets: facets,
            });
        }
        "eip7702_delegated_eoa" => {
            let attr_name = if arena
                .find_attr(block, "expected_delegate_codehash")
                .is_some()
            {
                "expected_delegate_codehash"
            } else {
                "expected_impl_codehash"
            };
            let hash = resolve_required_impl_hash(
                arena,
                block,
                attr_name,
                default_impl_hash,
                scope,
                diagnostics,
            )?;
            return Some(ProxyVerificationMode::Eip7702DelegatedEoa {
                expected_delegate_codehash: hash,
            });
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
            return None;
        }
    };

    let kind = proxy_kind?;
    let impl_hash = resolve_required_impl_hash(
        arena,
        block,
        "expected_impl_codehash",
        default_impl_hash,
        scope,
        diagnostics,
    )?;
    Some(proxy_mode_for_kind(kind, impl_hash))
}

fn collect_diamond_facets(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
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
            BlockLabel::Plain("facet block"),
            allowed_attrs_for_block(BlockKind::Facet),
            diagnostics,
        );
        let (sel_s, sel_sp) =
            parse_required_string_attr(arena, child, "selector", "facet", scope, diagnostics)?;
        let selector = parse_selector_literal(&sel_s, sel_sp, diagnostics)?;
        let expected_facet_address =
            parse_required_address_attr(arena, child, "address", "facet", scope, diagnostics)?;
        let (ch_s, ch_sp) =
            parse_required_string_attr(arena, child, "codehash", "facet", scope, diagnostics)?;
        let expected_facet_codehash = parse_b256_literal(&ch_s, "codehash", ch_sp, diagnostics)?;
        if is_empty_or_zero_codehash(expected_facet_codehash) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3031,
                    "diamond `facet.codehash` cannot be zero or empty runtime keccak256(\"\")",
                )
                .with_span(ch_sp),
            );
            return None;
        }
        facets.push(DiamondFacetPin {
            selector,
            expected_facet_address,
            expected_facet_codehash,
        });
    }
    if facets.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                "`eip2535_diamond` proxy requires at least one `facet { selector, address, codehash }` block",
            )
            .with_span(block.ident_span),
        );
        return None;
    }
    Some(facets)
}

type MatchedOverload<'a> = (&'a Function, SmallVec<[DynSolType; 4]>);

struct OverloadMatch<'a> {
    matching: SmallVec<[MatchedOverload<'a>; 2]>,
    first_mismatch: Option<(usize, &'a Param)>,
}

fn match_abi_overloads<'a>(
    overloads: &'a [Function],
    arg_vals: &[TypedValue],
) -> OverloadMatch<'a> {
    let mut matching: SmallVec<[MatchedOverload<'a>; 2]> = SmallVec::new();
    let mut first_mismatch: Option<(usize, &'a Param)> = None;

    for func in overloads {
        if func.inputs.len() != arg_vals.len() {
            continue;
        }
        let mut parsed_params: SmallVec<[DynSolType; 4]> = SmallVec::with_capacity(arg_vals.len());
        let mut all_ok = true;
        for (idx, (param, arg_val)) in func.inputs.iter().zip(arg_vals.iter()).enumerate() {
            let matched_sol = param_to_dyn_sol_type(param)
                .filter(|sol| typed_value_matches_sol_type(arg_val, sol));
            if let Some(sol) = matched_sol {
                parsed_params.push(sol);
            } else {
                if first_mismatch.is_none() {
                    first_mismatch = Some((idx, param));
                }
                all_ok = false;
                break;
            }
        }
        if all_ok {
            matching.push((func, parsed_params));
        }
    }
    OverloadMatch {
        matching,
        first_mismatch,
    }
}

fn describe_typed_value(val: &TypedValue) -> Cow<'static, str> {
    match val.as_const() {
        Some(ConstValue::Uint256(u)) => Cow::Owned(format!("Uint256({u})")),
        Some(ConstValue::Int256(i)) => Cow::Owned(format!("Int256({i})")),
        Some(ConstValue::Bytes(b)) => Cow::Owned(format!("Bytes(len={})", b.len())),
        Some(ConstValue::String(_)) => Cow::Borrowed("String"),
        Some(ConstValue::List(items)) => Cow::Owned(format!("List(len={})", items.len())),
        Some(ConstValue::Map(_)) => Cow::Borrowed("Map"),
        _ => val.abi_type.as_deref().map_or_else(
            || Cow::Owned(format!("{:?}", val.ty)),
            |sig| Cow::Owned(format!("abi({sig})")),
        ),
    }
}

fn report_no_matching_overload(
    contract_alias: &str,
    method_name: &str,
    overloads: &[Function],
    arg_vals: &[TypedValue],
    first_mismatch: Option<(usize, &Param)>,
    call_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
    if let Some((idx, expected_param)) = first_mismatch {
        let expected_sol = expected_param.selector_type();
        let (bad_span, actual_desc) = arg_vals.get(idx).map_or_else(
            || (call_span, Cow::Borrowed("unknown")),
            |v| (v.span, describe_typed_value(v)),
        );
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "ABI parameter type mismatch on `{contract_alias}::{method_name}` argument #{idx}: expected Solidity `{expected_sol}`, got `{actual_desc}`"
                ),
            )
            .with_span(bad_span)
            .with_label(DiagnosticLabel {
                span: bad_span,
                message: format!("expected `{expected_sol}`, found `{actual_desc}`"),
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
                arg_vals.len(),
                arities.join(", ")
            ),
        )
        .with_span(call_span),
    );
}

/// Statically resolves `contract::method(args...)`, selecting the unique matching ABI overload,
/// checking every argument type/width/shape via `DynSolType`, computing the 4-byte selector, and
/// enforcing `E3006` for `read`.
pub(crate) fn resolve_abi_call(
    contract: &CompiledContract,
    method_name: &str,
    arg_vals: &[TypedValue],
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

    let matched = match_abi_overloads(overloads, arg_vals);

    if matched.matching.is_empty() {
        report_no_matching_overload(
            &contract.alias,
            method_name,
            overloads,
            arg_vals,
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

    let (selected, param_sol_types) = matched.matching.into_iter().next()?;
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

    build_resolved_abi_call(
        &contract.alias,
        method_name,
        selected,
        param_sol_types,
        call_span,
        diagnostics,
    )
}

fn build_resolved_abi_call(
    contract_alias: &str,
    method_name: &str,
    selected: &Function,
    param_sol_types: SmallVec<[DynSolType; 4]>,
    call_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ResolvedAbiCall> {
    let out_len = selected.outputs.len();
    let mut output_sol_types = SmallVec::with_capacity(out_len);
    let mut outputs = SmallVec::with_capacity(out_len);
    let mut output_names = SmallVec::with_capacity(out_len);
    for out in &selected.outputs {
        let Some(parsed) = param_to_dyn_sol_type(out) else {
            let sol_str = out.selector_type();
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3001,
                    format!(
                        "unsupported Solidity ABI output type `{sol_str}` on `{contract_alias}::{method_name}`"
                    ),
                )
                .with_span(call_span),
            );
            return None;
        };
        outputs.push(parsed_sol_type_to_ir_type(&parsed));
        output_sol_types.push(parsed);
        output_names.push(out.name.clone());
    }

    Some(ResolvedAbiCall {
        selector: function_selector_fast(selected),
        param_sol_types,
        output_sol_types,
        outputs,
        output_names,
        output_params: selected.outputs.clone(),
        mutability: selected.state_mutability,
    })
}

const fn fits_unsigned_bits(u: U256, bits: usize) -> bool {
    bits >= 8 && bits <= 256 && bits.is_multiple_of(8) && u.bit_len() <= bits
}

fn fits_signed_bits(i: I256, bits: usize) -> bool {
    if !(8..=256).contains(&bits) || !bits.is_multiple_of(8) {
        return false;
    }
    if bits == 256 {
        return true;
    }
    let shift = bits.saturating_sub(1);
    let half = U256::from(1u64) << shift;
    if i.is_negative() {
        i.unsigned_abs() <= half
    } else {
        i.into_raw() < half
    }
}

/// Converts a Stage-0 [`ConstValue`] into a typed [`DynSolValue`] matching `sol`, checking exact
/// integer bit widths, fixed byte lengths, and recursive array/tuple shapes.
#[must_use]
pub fn const_value_to_dyn_sol_value(val: &ConstValue, sol: &DynSolType) -> Option<DynSolValue> {
    match (sol, val) {
        (DynSolType::Address, ConstValue::Address(addr)) => Some(DynSolValue::Address(*addr)),
        (DynSolType::Bool, ConstValue::Bool(b)) => Some(DynSolValue::Bool(*b)),
        (DynSolType::Uint(bits), val) => {
            let u = match val {
                ConstValue::Uint256(u) => *u,
                ConstValue::Quantity(q) => q.raw(),
                ConstValue::Bps(b) => U256::from(b.raw()),
                _ => return None,
            };
            fits_unsigned_bits(u, *bits).then_some(DynSolValue::Uint(u, *bits))
        }
        (DynSolType::Int(bits), val) => {
            let i = match val {
                ConstValue::Int256(i) => *i,
                ConstValue::Tick(t) => I256::try_from(*t).ok()?,
                ConstValue::Uint256(u) => I256::try_from(*u).ok()?,
                _ => return None,
            };
            fits_signed_bits(i, *bits).then_some(DynSolValue::Int(i, *bits))
        }
        (DynSolType::FixedBytes(32), ConstValue::Bytes32(word)) => {
            Some(DynSolValue::FixedBytes(*word, 32))
        }
        (DynSolType::FixedBytes(n), ConstValue::Bytes(raw)) if raw.len() == *n && *n <= 32 => {
            let mut padded = [0u8; 32];
            padded.get_mut(..*n)?.copy_from_slice(raw);
            Some(DynSolValue::FixedBytes(B256::from(padded), *n))
        }
        (DynSolType::Bytes, ConstValue::Bytes(raw)) => Some(DynSolValue::Bytes(raw.to_vec())),
        (DynSolType::Bytes, ConstValue::Bytes32(word)) => {
            Some(DynSolValue::Bytes(word.as_slice().to_vec()))
        }
        (DynSolType::String, ConstValue::String(s)) => Some(DynSolValue::String(s.clone())),
        (DynSolType::Array(inner), ConstValue::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(const_value_to_dyn_sol_value(item, inner)?);
            }
            Some(DynSolValue::Array(out))
        }
        (DynSolType::FixedArray(inner, len), ConstValue::List(items)) if items.len() == *len => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(const_value_to_dyn_sol_value(item, inner)?);
            }
            Some(DynSolValue::FixedArray(out))
        }
        (DynSolType::Tuple(elems), ConstValue::List(items)) if items.len() == elems.len() => {
            let mut out = Vec::with_capacity(items.len());
            for (item, ty) in items.iter().zip(elems.iter()) {
                out.push(const_value_to_dyn_sol_value(item, ty)?);
            }
            Some(DynSolValue::Tuple(out))
        }
        _ => None,
    }
}

/// Zero-allocation check verifying whether a Stage-0 [`ConstValue`] is assignable to `sol`.
///
/// Validates exact integer bit widths, fixed byte lengths, and recursive array/tuple shapes
/// without constructing temporary [`DynSolValue`] trees.
#[must_use]
pub fn const_value_matches_sol_type(val: &ConstValue, sol: &DynSolType) -> bool {
    match (sol, val) {
        (DynSolType::Address, ConstValue::Address(_))
        | (DynSolType::Bool, ConstValue::Bool(_))
        | (DynSolType::FixedBytes(32), ConstValue::Bytes32(_))
        | (DynSolType::Bytes, ConstValue::Bytes(_) | ConstValue::Bytes32(_))
        | (DynSolType::String, ConstValue::String(_)) => true,
        (DynSolType::Uint(bits), val) => {
            let u = match val {
                ConstValue::Uint256(u) => *u,
                ConstValue::Quantity(q) => q.raw(),
                ConstValue::Bps(b) => U256::from(b.raw()),
                _ => return false,
            };
            fits_unsigned_bits(u, *bits)
        }
        (DynSolType::Int(bits), val) => {
            let i = match val {
                ConstValue::Int256(i) => *i,
                ConstValue::Tick(t) => match I256::try_from(*t) {
                    Ok(v) => v,
                    Err(_) => return false,
                },
                ConstValue::Uint256(u) => match I256::try_from(*u) {
                    Ok(v) => v,
                    Err(_) => return false,
                },
                _ => return false,
            };
            fits_signed_bits(i, *bits)
        }
        (DynSolType::FixedBytes(n), ConstValue::Bytes(raw)) => raw.len() == *n && *n <= 32,
        (DynSolType::Array(inner), ConstValue::List(items)) => items
            .iter()
            .all(|item| const_value_matches_sol_type(item, inner)),
        (DynSolType::FixedArray(inner, len), ConstValue::List(items)) => {
            items.len() == *len
                && items
                    .iter()
                    .all(|item| const_value_matches_sol_type(item, inner))
        }
        (DynSolType::Tuple(elems), ConstValue::List(items)) => {
            items.len() == elems.len()
                && items
                    .iter()
                    .zip(elems.iter())
                    .all(|(item, ty)| const_value_matches_sol_type(item, ty))
        }
        _ => false,
    }
}

/// Checks compatibility between a typed HCL argument and a Solidity [`DynSolType`].
///
/// Validates exact integer bit widths, fixed byte lengths, recursive array/tuple shapes, and
/// exact symbolic ABI output types (`TypedValue::abi_type`) across SSA wiring.
#[must_use]
pub fn typed_value_matches_sol_type(val: &TypedValue, sol: &DynSolType) -> bool {
    if let Some(cv) = val.as_const() {
        return const_value_matches_sol_type(cv, sol);
    }
    if let Some(actual_sig) = val.abi_type.as_deref() {
        if let Some(matched) =
            sol_sig_assignable_to_fast(actual_sig, sol, IntWidthMatch::WidenAllowed, 0)
        {
            return matched;
        }
        return parse_sol_type_opt(actual_sig)
            .is_some_and(|actual| sol_type_assignable_to(&actual, sol));
    }
    ir_type_matches_parsed_sol_type(val.ty, sol)
}

fn sol_type_assignable_to(actual: &DynSolType, expected: &DynSolType) -> bool {
    match (actual, expected) {
        (DynSolType::Address, DynSolType::Address)
        | (DynSolType::Bool, DynSolType::Bool)
        | (DynSolType::Bytes, DynSolType::Bytes)
        | (DynSolType::String, DynSolType::String) => true,
        (DynSolType::Uint(a), DynSolType::Uint(e)) | (DynSolType::Int(a), DynSolType::Int(e)) => {
            a <= e
        }
        (DynSolType::FixedBytes(a), DynSolType::FixedBytes(e)) => a == e,
        (DynSolType::Array(a), DynSolType::Array(e)) => a == e,
        (DynSolType::FixedArray(a, la), DynSolType::FixedArray(e, le)) => la == le && a == e,
        (DynSolType::Tuple(a), DynSolType::Tuple(e)) => a == e,
        _ => false,
    }
}

const fn ir_type_matches_parsed_sol_type(ir_ty: IrType, parsed: &DynSolType) -> bool {
    match parsed {
        DynSolType::Address => matches!(ir_ty, IrType::Address),
        DynSolType::Bool => matches!(ir_ty, IrType::Bool),
        DynSolType::Uint(bits) => match ir_ty {
            IrType::Uint256
            | IrType::Quantity { .. }
            | IrType::Shares { .. }
            | IrType::Debt { .. }
            | IrType::BaseValue { .. }
            | IrType::ReceiptNft { .. } => *bits == 256,
            IrType::SqrtPriceX96 => *bits >= 160 && *bits <= 256,
            IrType::Bps => *bits >= 16 && *bits <= 256,
            _ => false,
        },
        DynSolType::Int(bits) => match ir_ty {
            IrType::Int256 => *bits == 256,
            IrType::Tick => *bits >= 24 && *bits <= 256,
            _ => false,
        },
        DynSolType::FixedBytes(32) => matches!(ir_ty, IrType::Bytes32),
        DynSolType::Bytes => matches!(ir_ty, IrType::Bytes | IrType::Bytes32),
        DynSolType::String => matches!(ir_ty, IrType::Bytes),
        _ => false,
    }
}

/// Parses a canonical decimal integer bit-width in `8..=256` that is a multiple of 8, with no
/// leading zeros or signs.
#[inline]
fn parse_canonical_int_bits(rest: &[u8]) -> Option<usize> {
    match rest {
        [b'8'] => Some(8),
        [d0 @ b'1'..=b'9', d1 @ b'0'..=b'9'] => {
            let val = usize::from(d0.saturating_sub(b'0'))
                .saturating_mul(10)
                .saturating_add(usize::from(d1.saturating_sub(b'0')));
            val.is_multiple_of(8).then_some(val)
        }
        [d0 @ b'1'..=b'2', d1 @ b'0'..=b'9', d2 @ b'0'..=b'9'] => {
            let val = usize::from(d0.saturating_sub(b'0'))
                .saturating_mul(100)
                .saturating_add(usize::from(d1.saturating_sub(b'0')).saturating_mul(10))
                .saturating_add(usize::from(d2.saturating_sub(b'0')));
            (val <= 256 && val.is_multiple_of(8)).then_some(val)
        }
        _ => None,
    }
}

/// Parses a canonical decimal fixed-byte length in `1..=32`, with no leading zeros or signs.
#[inline]
fn parse_canonical_fixed_bytes_len(rest: &[u8]) -> Option<usize> {
    match rest {
        [d0 @ b'1'..=b'9'] => Some(usize::from(d0.saturating_sub(b'0'))),
        [d0 @ b'1'..=b'3', d1 @ b'0'..=b'9'] => {
            let val = usize::from(d0.saturating_sub(b'0'))
                .saturating_mul(10)
                .saturating_add(usize::from(d1.saturating_sub(b'0')));
            (val <= 32).then_some(val)
        }
        _ => None,
    }
}

/// Fast O(1) parser for canonical Solidity scalar ABI type strings before falling back to
/// [`DynSolType::parse`].
///
/// Only exact canonical scalar spellings (`address`, `bool`, `string`, `bytes`, `bytes1`..=`bytes32`,
/// `uint`, `int`, `uint8`..=`uint256`, `int8`..=`int256`) match here; whitespace, leading zeros,
/// arrays, tuples, and invalid/exotic type strings return `None` so callers fall back to
/// [`DynSolType::parse`] for 100% parity.
#[inline]
fn parse_scalar_sol_type_fast(sol_type: &str) -> Option<DynSolType> {
    match sol_type.as_bytes() {
        b"uint256" | b"uint" => Some(DynSolType::Uint(256)),
        b"address" => Some(DynSolType::Address),
        b"bool" => Some(DynSolType::Bool),
        b"bytes32" => Some(DynSolType::FixedBytes(32)),
        b"bytes" => Some(DynSolType::Bytes),
        b"string" => Some(DynSolType::String),
        b"int256" | b"int" => Some(DynSolType::Int(256)),
        [b'u', b'i', b'n', b't', rest @ ..] => parse_canonical_int_bits(rest).map(DynSolType::Uint),
        [b'i', b'n', b't', rest @ ..] => parse_canonical_int_bits(rest).map(DynSolType::Int),
        [b'b', b'y', b't', b'e', b's', rest @ ..] => {
            parse_canonical_fixed_bytes_len(rest).map(DynSolType::FixedBytes)
        }
        _ => None,
    }
}

const MAX_ABI_FAST_DEPTH: usize = 64;

/// Parses a canonical positive decimal array length (non-empty, no leading zeros, fits `usize`).
#[inline]
fn parse_canonical_array_len(bytes: &[u8]) -> Option<usize> {
    let (&first, rest) = bytes.split_first()?;
    if !matches!(first, b'1'..=b'9') {
        return None;
    }
    let mut acc = usize::from(first.wrapping_sub(b'0'));
    for &b in rest {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(usize::from(b.wrapping_sub(b'0')))?;
    }
    Some(acc)
}

/// Wraps `base` in left-to-right canonical Solidity array suffixes (`[]` / `[N]`).
fn wrap_array_suffixes(mut base: DynSolType, mut rest: &[u8]) -> Option<DynSolType> {
    while !rest.is_empty() {
        let after_open = rest.strip_prefix(b"[")?;
        if let Some(after_close) = after_open.strip_prefix(b"]") {
            base = DynSolType::Array(Box::new(base));
            rest = after_close;
        } else {
            let close_pos = after_open.iter().position(|&b| b == b']')?;
            let len_bytes = after_open.get(..close_pos)?;
            let len = parse_canonical_array_len(len_bytes)?;
            base = DynSolType::FixedArray(Box::new(base), len);
            rest = after_open.get(close_pos.checked_add(1)?..)?;
        }
    }
    Some(base)
}

/// Validates that `rest` consists solely of zero or more canonical `[]` / `[N]` array suffixes.
#[inline]
fn is_valid_canonical_array_suffixes(mut rest: &[u8]) -> bool {
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix(b"[") else {
            return false;
        };
        if let Some(after_close) = after_open.strip_prefix(b"]") {
            rest = after_close;
        } else {
            let Some(close_pos) = after_open.iter().position(|&b| b == b']') else {
                return false;
            };
            let Some(len_bytes) = after_open.get(..close_pos) else {
                return false;
            };
            if parse_canonical_array_len(len_bytes).is_none() {
                return false;
            }
            let Some(next) = close_pos.checked_add(1).and_then(|i| after_open.get(i..)) else {
                return false;
            };
            rest = next;
        }
    }
    true
}

/// Single-pass parser for canonical Solidity scalar, array, fixed-array, and tuple ABI type
/// strings. Non-canonical or exotic spellings (whitespace, `[0]`, `Contract.Enum`, `tuple(...)`,
/// empty `()`, `function`, depth `>= 64`) return `None` so callers fall back to
/// [`DynSolType::parse`] for 100% parity.
fn parse_compound_sol_type_fast(sol_type: &str, depth: usize) -> Option<DynSolType> {
    if depth >= MAX_ABI_FAST_DEPTH {
        return None;
    }
    if let Some(scalar) = parse_scalar_sol_type_fast(sol_type) {
        return Some(scalar);
    }
    let bytes = sol_type.as_bytes();
    if bytes.first() == Some(&b'(') {
        let next_depth = depth.checked_add(1)?;
        let mut paren_depth = 0usize;
        let mut elem_start = 1usize;
        let mut fields = Vec::new();
        for (idx, &b) in bytes.iter().enumerate().skip(1) {
            match b {
                b'(' => paren_depth = paren_depth.checked_add(1)?,
                b')' => {
                    if paren_depth == 0 {
                        if idx == 1 {
                            return None;
                        }
                        let elem = sol_type.get(elem_start..idx)?;
                        if elem.is_empty() {
                            return None;
                        }
                        fields.push(parse_compound_sol_type_fast(elem, next_depth)?);
                        let rest = bytes.get(idx.checked_add(1)?..)?;
                        return wrap_array_suffixes(DynSolType::Tuple(fields), rest);
                    }
                    paren_depth = paren_depth.checked_sub(1)?;
                }
                b',' if paren_depth == 0 => {
                    let elem = sol_type.get(elem_start..idx)?;
                    if elem.is_empty() {
                        return None;
                    }
                    fields.push(parse_compound_sol_type_fast(elem, next_depth)?);
                    elem_start = idx.checked_add(1)?;
                }
                _ => {}
            }
        }
        return None;
    }
    let bracket_idx = sol_type.find('[')?;
    let base = parse_scalar_sol_type_fast(sol_type.get(..bracket_idx)?)?;
    wrap_array_suffixes(base, bytes.get(bracket_idx..)?)
}

/// Converts an [`alloy_json_abi::Param`] directly into a [`DynSolType`] without formatting an
/// intermediate `param.selector_type()` string or running `winnow`.
fn param_to_dyn_sol_type_fast(param: &Param, depth: usize) -> Option<DynSolType> {
    if depth >= MAX_ABI_FAST_DEPTH {
        return None;
    }
    if let Some(suffix) = param.ty.strip_prefix("tuple")
        && (suffix.is_empty() || suffix.starts_with('['))
    {
        if param.components.is_empty() {
            return None;
        }
        let next_depth = depth.checked_add(1)?;
        let mut fields = Vec::with_capacity(param.components.len());
        for comp in &param.components {
            fields.push(param_to_dyn_sol_type_fast(comp, next_depth)?);
        }
        return wrap_array_suffixes(DynSolType::Tuple(fields), suffix.as_bytes());
    }
    if !param.components.is_empty() {
        return None;
    }
    parse_compound_sol_type_fast(&param.ty, depth)
}

#[inline]
fn param_to_dyn_sol_type(param: &Param) -> Option<DynSolType> {
    if let Some(parsed) = param_to_dyn_sol_type_fast(param, 0) {
        return Some(parsed);
    }
    let sol_str = param.selector_type();
    parse_sol_type_slow(sol_str.as_ref())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntWidthMatch {
    WidenAllowed,
    Exact,
}

fn sol_tuple_sig_assignable_to_fast(
    inner: &str,
    exp_fields: &[DynSolType],
    next_depth: usize,
) -> Option<bool> {
    let mut paren_depth = 0usize;
    let mut elem_start = 0usize;
    let mut field_idx = 0usize;
    for (idx, &b) in inner.as_bytes().iter().enumerate() {
        match b {
            b'(' => paren_depth = paren_depth.checked_add(1)?,
            b')' => {
                if paren_depth == 0 {
                    return None;
                }
                paren_depth = paren_depth.saturating_sub(1);
            }
            b',' if paren_depth == 0 => {
                let elem = inner.get(elem_start..idx)?;
                if elem.is_empty() {
                    return None;
                }
                let Some(exp_field) = exp_fields.get(field_idx) else {
                    return Some(false);
                };
                if !sol_sig_assignable_to_fast(elem, exp_field, IntWidthMatch::Exact, next_depth)? {
                    return Some(false);
                }
                field_idx = field_idx.checked_add(1)?;
                elem_start = idx.checked_add(1)?;
            }
            _ => {}
        }
    }
    if paren_depth != 0 {
        return None;
    }
    let last_elem = inner.get(elem_start..)?;
    if last_elem.is_empty() {
        return None;
    }
    let Some(exp_field) = exp_fields.get(field_idx) else {
        return Some(false);
    };
    if !sol_sig_assignable_to_fast(last_elem, exp_field, IntWidthMatch::Exact, next_depth)? {
        return Some(false);
    }
    Some(field_idx.checked_add(1)? == exp_fields.len())
}

/// Zero-allocation structural check matching a canonical Solidity ABI signature string
/// (`actual_sig`) against an already-parsed `expected: &DynSolType`.
///
/// Mirrors [`sol_type_assignable_to`] exactly: integer width widening (`a <= e`) is permitted
/// ONLY at the root (`IntWidthMatch::WidenAllowed`); nested array/tuple components require exact
/// equality (`IntWidthMatch::Exact`). Returns `None` on non-canonical or deep (`>= 64`) strings so
/// callers fall back to [`parse_sol_type_opt`] + [`sol_type_assignable_to`].
fn sol_sig_assignable_to_fast(
    actual_sig: &str,
    expected: &DynSolType,
    width_mode: IntWidthMatch,
    depth: usize,
) -> Option<bool> {
    if depth >= MAX_ABI_FAST_DEPTH {
        return None;
    }
    if let Some(actual_scalar) = parse_scalar_sol_type_fast(actual_sig) {
        let ok = match (actual_scalar, expected) {
            (DynSolType::Address, DynSolType::Address)
            | (DynSolType::Bool, DynSolType::Bool)
            | (DynSolType::Bytes, DynSolType::Bytes)
            | (DynSolType::String, DynSolType::String) => true,
            (DynSolType::Uint(a), DynSolType::Uint(e))
            | (DynSolType::Int(a), DynSolType::Int(e)) => match width_mode {
                IntWidthMatch::WidenAllowed => a <= *e,
                IntWidthMatch::Exact => a == *e,
            },
            (DynSolType::FixedBytes(a), DynSolType::FixedBytes(e)) => a == *e,
            _ => false,
        };
        return Some(ok);
    }
    let bytes = actual_sig.as_bytes();
    if bytes.last() == Some(&b']') {
        let last_idx = bytes.len().checked_sub(1)?;
        let mut open_idx = last_idx;
        while open_idx > 0 {
            open_idx = open_idx.saturating_sub(1);
            let b = *bytes.get(open_idx)?;
            if b == b'[' {
                let inner_sig = actual_sig.get(..open_idx)?;
                let len_bytes = bytes.get(open_idx.checked_add(1)?..last_idx)?;
                let next_depth = depth.checked_add(1)?;
                if len_bytes.is_empty() {
                    let DynSolType::Array(exp_inner) = expected else {
                        return Some(false);
                    };
                    return sol_sig_assignable_to_fast(
                        inner_sig,
                        exp_inner,
                        IntWidthMatch::Exact,
                        next_depth,
                    );
                }
                let actual_len = parse_canonical_array_len(len_bytes)?;
                let DynSolType::FixedArray(exp_inner, exp_len) = expected else {
                    return Some(false);
                };
                if actual_len != *exp_len {
                    return Some(false);
                }
                return sol_sig_assignable_to_fast(
                    inner_sig,
                    exp_inner,
                    IntWidthMatch::Exact,
                    next_depth,
                );
            }
            if !b.is_ascii_digit() {
                return None;
            }
        }
        return None;
    }
    if bytes.first() == Some(&b'(') && bytes.last() == Some(&b')') {
        let DynSolType::Tuple(exp_fields) = expected else {
            return Some(false);
        };
        if bytes.len() == 2 {
            return None;
        }
        let inner = actual_sig.get(1..bytes.len().checked_sub(1)?)?;
        return sol_tuple_sig_assignable_to_fast(inner, exp_fields, depth.checked_add(1)?);
    }
    None
}

/// Returns `true` iff `base` is already in canonical Solidity selector form (excludes aliases like
/// `uint`, `int`, `byte`, `fixed`, `ufixed` that require canonical expansion before hashing).
#[inline]
fn is_canonical_selector_base(base: &str) -> bool {
    match base.as_bytes() {
        b"uint256" | b"address" | b"bool" | b"bytes32" | b"bytes" | b"string" | b"int256" => true,
        [b'u', b'i', b'n', b't', rest @ ..] | [b'i', b'n', b't', rest @ ..] => {
            parse_canonical_int_bits(rest).is_some()
        }
        [b'b', b'y', b't', b'e', b's', rest @ ..] => {
            parse_canonical_fixed_bytes_len(rest).is_some()
        }
        _ => false,
    }
}

fn hash_param_selector_type_fast(param: &Param, hasher: &mut Keccak256, depth: usize) -> bool {
    if depth >= MAX_ABI_FAST_DEPTH {
        return false;
    }
    if let Some(suffix) = param.ty.strip_prefix("tuple")
        && (suffix.is_empty() || suffix.starts_with('['))
    {
        if param.components.is_empty() || !is_valid_canonical_array_suffixes(suffix.as_bytes()) {
            return false;
        }
        hasher.update(b"(");
        for (idx, comp) in param.components.iter().enumerate() {
            if idx > 0 {
                hasher.update(b",");
            }
            if !hash_param_selector_type_fast(comp, hasher, depth.saturating_add(1)) {
                return false;
            }
        }
        hasher.update(b")");
        hasher.update(suffix.as_bytes());
        return true;
    }
    if !param.components.is_empty() {
        return false;
    }
    let (base, suffix) = match param.ty.find('[') {
        Some(i) => {
            let (Some(b), Some(s)) = (param.ty.get(..i), param.ty.get(i..)) else {
                return false;
            };
            (b, s)
        }
        None => (param.ty.as_str(), ""),
    };
    if is_canonical_selector_base(base) && is_valid_canonical_array_suffixes(suffix.as_bytes()) {
        hasher.update(param.ty.as_bytes());
        return true;
    }
    false
}

/// Computes the 4-byte Keccak-256 selector for `func` directly into a stack [`Keccak256`] state
/// without allocating a full signature `String`, falling back to [`Function::selector`] on
/// non-canonical aliases or deep tuples.
#[inline]
fn function_selector_fast(func: &Function) -> [u8; 4] {
    let mut hasher = Keccak256::new();
    hasher.update(func.name.as_bytes());
    hasher.update(b"(");
    for (idx, param) in func.inputs.iter().enumerate() {
        if idx > 0 {
            hasher.update(b",");
        }
        if !hash_param_selector_type_fast(param, &mut hasher, 0) {
            return func.selector().0;
        }
    }
    hasher.update(b")");
    let [b0, b1, b2, b3, ..] = hasher.finalize().0;
    [b0, b1, b2, b3]
}

#[inline]
fn is_non_scalar_sol_type_syntax(sol_type: &str) -> bool {
    sol_type.starts_with('(') || sol_type.starts_with("tuple(") || sol_type.ends_with(']')
}

#[cold]
#[inline(never)]
fn parse_sol_type_slow(sol_type: &str) -> Option<DynSolType> {
    DynSolType::parse(sol_type).ok()
}

#[inline]
fn parse_sol_type_opt(sol_type: &str) -> Option<DynSolType> {
    if let Some(parsed) = parse_compound_sol_type_fast(sol_type, 0) {
        return Some(parsed);
    }
    parse_sol_type_slow(sol_type)
}

/// Checks compatibility between a symbolic HPM semantic [`IrType`] and a Solidity ABI parameter
/// type string parsed via `alloy_dyn_abi::DynSolType`.
#[must_use]
pub fn ir_type_matches_sol_type(ir_ty: IrType, sol_type: &str) -> bool {
    if let Some(parsed) = parse_scalar_sol_type_fast(sol_type) {
        return ir_type_matches_parsed_sol_type(ir_ty, &parsed);
    }
    if is_non_scalar_sol_type_syntax(sol_type) {
        return false;
    }
    parse_sol_type_slow(sol_type)
        .is_some_and(|parsed| ir_type_matches_parsed_sol_type(ir_ty, &parsed))
}

const fn parsed_sol_type_to_ir_type(parsed: &DynSolType) -> IrType {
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

/// Maps a Solidity ABI output type string into a semantic [`IrType`].
#[must_use]
pub fn sol_type_to_ir_type(sol_type: &str) -> IrType {
    if let Some(parsed) = parse_scalar_sol_type_fast(sol_type) {
        return parsed_sol_type_to_ir_type(&parsed);
    }
    if is_non_scalar_sol_type_syntax(sol_type) {
        return IrType::Bytes;
    }
    parse_sol_type_slow(sol_type)
        .map_or(IrType::Bytes, |parsed| parsed_sol_type_to_ir_type(&parsed))
}

fn read_safe_abi_file(
    rel: &str,
    span: SourceSpan,
    contracts_dir: Option<&Path>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Vec<u8>> {
    #[cfg(unix)]
    use crate::template::ConfinedReadError;

    let Some(base) = contracts_dir else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8001,
                format!(
                    "ABI/bytecode file `{rel}` rejected: no confined `contracts_dir` configured (unconfined CWD reads are forbidden)"
                ),
            )
            .with_span(span),
        );
        return None;
    };

    if let Some(stripped) = rel.strip_prefix("contracts/") {
        match crate::template::read_confined_regular_file_bytes(Some(base), stripped) {
            Ok(bytes) => return Some(bytes),
            #[cfg(unix)]
            Err(ConfinedReadError::NotFound(_)) => {
                // Only fall through to try `rel` beneath `base` directly on ENOENT.
            }
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E8001, format!("ABI file `{rel}`: {err}"))
                        .with_span(span),
                );
                return None;
            }
        }
    }

    match crate::template::read_confined_regular_file_bytes(Some(base), rel) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E8001, format!("ABI file `{rel}`: {err}"))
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
    scope: EvalScope<'_>,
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
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    let EvalPayload::Const(ConstValue::String(s)) = val.payload else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("attribute `{attr_name}` on `{owner}` must evaluate to a string"),
            )
            .with_span(val.span),
        );
        return None;
    };
    Some((s, val.span))
}

fn parse_required_address_attr(
    arena: &AstArena,
    block: &BlockNode,
    attr_name: &str,
    owner: &str,
    scope: EvalScope<'_>,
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
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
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
    beacon_address: Option<Address>,
    beacon_codehash: Option<B256>,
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
            proxy_mode,
        } => {
            w.write_u8(1)
                .write_b256(*bytecode_keccak256)
                .write_u8(u8::from(*allow_raw_calldata));
            write_proxy_canonical(&mut w, proxy_mode);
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
            if beacon_address.is_some() || beacon_codehash.is_some() {
                if let Some(addr) = beacon_address {
                    w.write_u8(1).write_address(addr);
                } else {
                    w.write_u8(0);
                }
                if let Some(ch) = beacon_codehash {
                    w.write_u8(1).write_b256(ch);
                } else {
                    w.write_u8(0);
                }
            }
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
        ProxyVerificationMode::NativePrecompile { class } => {
            w.write_u8(8).write_u8(match class {
                PrecompileClass::B20 => 0,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::{AssetId, Chain};

    #[test]
    fn mode_b_templates_share_literal_signatures_but_validate_each_instance() {
        let source = r#"
template "deployment" {
  contract "vault" {
    chain = "base"
    address = param.addr
    runtime_bytecode = param.code
    signatures = ["deposit(uint256)", "deposit(uint256,address)"]
  }
}
use "alpha" {
  template = "deployment"
  addr = "0x1111111111111111111111111111111111111111"
  code = "0x6000"
  sig = "deposit(uint256)"
}
use "beta" {
  template = "deployment"
  addr = "0x2222222222222222222222222222222222222222"
  code = "0x6001"
  sig = "withdraw(uint256)"
}
"#;
        let compile = |text: &str| {
            crate::compile_str(
                "template.hcl",
                text,
                None,
                &crate::CompileOptions::default(),
            )
        };
        let program = compile(source).program.expect("literal compile");
        let mut contracts = program.contracts.values();
        let first = contracts.next().expect("alpha");
        let second = contracts.next().expect("beta");
        assert!(Arc::ptr_eq(&first.abi, &second.abi));
        assert_eq!(first.abi.functions.get("deposit").map(Vec::len), Some(2));
        assert_ne!(first.address, second.address);
        assert_ne!(first.source, second.source);
        assert_ne!(first.commitment_digest, second.commitment_digest);

        let dynamic = source.replace(
            r#"["deposit(uint256)", "deposit(uint256,address)"]"#,
            "[param.sig]",
        );
        let program = compile(&dynamic).program.expect("parameter compile");
        let mut contracts = program.contracts.values();
        assert!(
            contracts
                .next()
                .expect("alpha")
                .abi
                .functions
                .contains_key("deposit")
        );
        assert!(
            contracts
                .next()
                .expect("beta")
                .abi
                .functions
                .contains_key("withdraw")
        );

        for (input, code, count) in [
            (source.replace("0x6001", "0x6001ff"), DiagCode::E3033, 1),
            (
                dynamic.replace("withdraw(uint256)", "broken("),
                DiagCode::E3001,
                1,
            ),
            (
                source.replace("deposit(uint256,address)", "broken("),
                DiagCode::E3001,
                2,
            ),
        ] {
            let outcome = compile(&input);
            assert!(outcome.program.is_none());
            assert_eq!(
                outcome
                    .diagnostics
                    .diagnostics
                    .iter()
                    .filter(|d| d.code == code)
                    .count(),
                count
            );
        }
    }

    fn sample_ir_types() -> Vec<IrType> {
        let asset = AssetId::native(Chain::Base);
        vec![
            IrType::Address,
            IrType::Bool,
            IrType::Uint256,
            IrType::Int256,
            IrType::Bytes32,
            IrType::Bytes,
            IrType::SqrtPriceX96,
            IrType::Tick,
            IrType::Bps,
            IrType::Quantity { asset },
            IrType::Shares { vault: asset },
            IrType::Debt { asset },
            IrType::BaseValue { denom: asset },
            IrType::ReceiptNft {
                chain: Chain::Base,
                collection: Address::ZERO,
            },
        ]
    }

    #[test]
    fn parse_scalar_sol_type_fast_matches_all_canonical_scalars() {
        let mut canonical_scalars = vec![
            String::from("address"),
            String::from("bool"),
            String::from("string"),
            String::from("bytes"),
            String::from("uint"),
            String::from("int"),
        ];
        for bits in (8..=256).step_by(8) {
            canonical_scalars.push(format!("uint{bits}"));
            canonical_scalars.push(format!("int{bits}"));
        }
        for len in 1..=32 {
            canonical_scalars.push(format!("bytes{len}"));
        }

        let ir_types = sample_ir_types();

        for s in &canonical_scalars {
            let expected = DynSolType::parse(s).expect("canonical scalar parses");
            assert_eq!(
                parse_scalar_sol_type_fast(s),
                Some(expected.clone()),
                "fast parser mismatch on canonical scalar `{s}`"
            );
            assert_eq!(
                sol_type_to_ir_type(s),
                parsed_sol_type_to_ir_type(&expected),
                "sol_type_to_ir_type mismatch on `{s}`"
            );
            for &ir_ty in &ir_types {
                assert_eq!(
                    ir_type_matches_sol_type(ir_ty, s),
                    ir_type_matches_parsed_sol_type(ir_ty, &expected),
                    "ir_type_matches_sol_type mismatch on ({ir_ty:?}, `{s}`)"
                );
            }
        }
    }

    #[test]
    fn parse_scalar_sol_type_fast_fallback_parity_on_non_canonical_and_compound_types() {
        let ir_types = sample_ir_types();
        let mut fallback_cases: Vec<String> = vec![
            String::new(),
            String::from(" "),
            String::from(" address"),
            String::from("address "),
            String::from("uint256 "),
            String::from(" uint256"),
            String::from("uint256\n"),
            String::from("bool\t"),
            String::from("Address"),
            String::from("BOOL"),
            String::from("UINT256"),
            String::from("byte"),
            String::from("bytes0"),
            String::from("bytes01"),
            String::from("bytes001"),
            String::from("bytes33"),
            String::from("bytes64"),
            String::from("bytes100"),
            String::from("uint0"),
            String::from("uint08"),
            String::from("uint008"),
            String::from("uint0256"),
            String::from("uint+8"),
            String::from("uint-8"),
            String::from("uint257"),
            String::from("uint264"),
            String::from("uint512"),
            String::from("int0"),
            String::from("int08"),
            String::from("int008"),
            String::from("int+24"),
            String::from("int-24"),
            String::from("int264"),
            String::from("uint256[]"),
            String::from("uint256[2]"),
            String::from("address[]"),
            String::from("bytes32[4]"),
            String::from("int56[]"),
            String::from("tuple"),
            String::from("tuple[]"),
            String::from("(uint256,address)"),
            String::from("(uint24,uint24,uint64,bool,uint24)"),
            String::from("function"),
            String::from("fixed128x18"),
            String::from("ufixed128x18"),
            String::from("not_a_type"),
        ];
        // Include every non-multiple-of-8 integer width in 1..=260.
        for bits in 1..=260 {
            if bits % 8 != 0 {
                fallback_cases.push(format!("uint{bits}"));
                fallback_cases.push(format!("int{bits}"));
            }
        }

        for s in &fallback_cases {
            assert_eq!(
                parse_scalar_sol_type_fast(s),
                None,
                "non-canonical / non-scalar `{s}` must return None from fast path"
            );
            let reference = DynSolType::parse(s).ok();
            assert_eq!(
                parse_sol_type_opt(s),
                reference,
                "parse_sol_type_opt mismatch on `{s}`"
            );
            let ref_ir = reference
                .as_ref()
                .map_or(IrType::Bytes, parsed_sol_type_to_ir_type);
            assert_eq!(
                sol_type_to_ir_type(s),
                ref_ir,
                "sol_type_to_ir_type parity mismatch on `{s}`"
            );
            for &ir_ty in &ir_types {
                let ref_match = reference
                    .as_ref()
                    .is_some_and(|p| ir_type_matches_parsed_sol_type(ir_ty, p));
                assert_eq!(
                    ir_type_matches_sol_type(ir_ty, s),
                    ref_match,
                    "ir_type_matches_sol_type parity mismatch on ({ir_ty:?}, `{s}`)"
                );
            }
        }
    }

    fn symbolic_abi_typed_value(ty: IrType, sig: &str) -> TypedValue {
        let mut val = TypedValue::constant(
            ConstValue::Bool(false),
            ty,
            SourceSpan::new(hpm_domain::FileId(0), 0, 0),
        );
        val.payload = EvalPayload::Symbolic {
            value_id: hpm_execution_ir::ValueId(0),
            receipt_standard: None,
            producer_span: None,
        };
        val.abi_type = Some(sig.to_owned());
        val
    }

    #[test]
    fn compound_abi_fast_paths_match_reference_on_edge_cases_and_widening_invariance() {
        let compound_cases = [
            "uint256[]",
            "uint256[2]",
            "uint256[2][]",
            "uint256[][2]",
            "uint256[2][3]",
            "address[]",
            "bytes32[4]",
            "(address,address,uint24,address,uint256,uint256,uint256,uint160)",
            "(address,bool,bytes)[]",
            "((address,uint256)[2],bytes32,bool)[3][]",
            "uint8[]",
            "int24[2]",
            "uint[]",
            "int[2]",
            "uint256[0]",
            "uint256[01]",
            "()",
            "(uint256,)",
            "(uint256, address)",
            "(uint256),(address)",
            "tuple(uint256,address)",
            "Contract.Enum",
            "function",
            "fixed128x18",
            "not_a_type[]",
        ];

        let mut deep_sig = String::from("uint256");
        for _ in 0..68 {
            deep_sig = format!("({deep_sig})");
        }
        let mut all_cases: Vec<&str> = compound_cases.to_vec();
        all_cases.push(&deep_sig);

        let ir_types = sample_ir_types();
        let expected_types: Vec<DynSolType> = [
            "uint256",
            "uint8",
            "int256",
            "int24",
            "address",
            "uint256[]",
            "uint8[]",
            "uint256[2]",
            "uint256[2][]",
            "uint256[][2]",
            "int256[2]",
            "int24[2]",
            "(uint256,address)",
            "(uint8,address)",
            "(address,bool,bytes)[]",
            "((address,uint256)[2],bytes32,bool)[3][]",
        ]
        .iter()
        .filter_map(|s| DynSolType::parse(s).ok())
        .collect();

        for &sig in &all_cases {
            let reference = DynSolType::parse(sig).ok();
            assert_eq!(
                parse_sol_type_opt(sig),
                reference,
                "parse_sol_type_opt mismatch on `{sig}`"
            );
            let ref_ir = reference
                .as_ref()
                .map_or(IrType::Bytes, parsed_sol_type_to_ir_type);
            assert_eq!(
                sol_type_to_ir_type(sig),
                ref_ir,
                "sol_type_to_ir_type mismatch on `{sig}`"
            );
            for &ir_ty in &ir_types {
                let ref_match = reference
                    .as_ref()
                    .is_some_and(|p| ir_type_matches_parsed_sol_type(ir_ty, p));
                assert_eq!(
                    ir_type_matches_sol_type(ir_ty, sig),
                    ref_match,
                    "ir_type_matches_sol_type mismatch on ({ir_ty:?}, `{sig}`)"
                );
            }
            let sym_val = symbolic_abi_typed_value(IrType::Bytes, sig);
            for exp in &expected_types {
                let ref_assign = reference
                    .as_ref()
                    .is_some_and(|actual| sol_type_assignable_to(actual, exp));
                assert_eq!(
                    typed_value_matches_sol_type(&sym_val, exp),
                    ref_assign,
                    "typed_value_matches_sol_type mismatch for actual=`{sig}` expected=`{exp}`"
                );
            }
        }
    }

    #[test]
    fn sol_sig_assignable_to_fast_enforces_root_only_widening() {
        // Verify root widening works while nested widening is strictly rejected.
        let uint8_sym = symbolic_abi_typed_value(IrType::Uint256, "uint8");
        let uint8_arr_sym = symbolic_abi_typed_value(IrType::Bytes, "uint8[]");
        let uint8_tup_sym = symbolic_abi_typed_value(IrType::Bytes, "(uint8,address)");
        assert!(typed_value_matches_sol_type(
            &uint8_sym,
            &DynSolType::Uint(256)
        ));
        assert!(!typed_value_matches_sol_type(
            &uint8_arr_sym,
            &DynSolType::Array(Box::new(DynSolType::Uint(256)))
        ));
        assert!(!typed_value_matches_sol_type(
            &uint8_tup_sym,
            &DynSolType::Tuple(vec![DynSolType::Uint(256), DynSolType::Address])
        ));
    }

    #[test]
    fn param_to_dyn_sol_type_and_selector_fast_match_alloy_across_repo_abis() {
        let abis_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/abis");
        let mut stack = vec![abis_dir];
        let mut checked_functions = 0usize;
        let mut checked_params = 0usize;

        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                let Ok(abi) = serde_json::from_slice::<JsonAbi>(&bytes) else {
                    continue;
                };
                for func in abi.functions() {
                    checked_functions = checked_functions.saturating_add(1);
                    assert_eq!(
                        function_selector_fast(func),
                        func.selector().0,
                        "selector mismatch on `{}` in {}",
                        func.name,
                        path.display()
                    );
                    for param in func.inputs.iter().chain(func.outputs.iter()) {
                        checked_params = checked_params.saturating_add(1);
                        let sig = param.selector_type();
                        let reference = DynSolType::parse(sig.as_ref()).ok();
                        assert_eq!(
                            param_to_dyn_sol_type(param),
                            reference,
                            "param_to_dyn_sol_type mismatch on `{sig}` in {}::{}",
                            path.display(),
                            func.name
                        );
                        if let Some(ref exp) = reference {
                            let sym = symbolic_abi_typed_value(IrType::Bytes, sig.as_ref());
                            assert!(
                                typed_value_matches_sol_type(&sym, exp),
                                "self-assignability failed on `{sig}` in {}::{}",
                                path.display(),
                                func.name
                            );
                        }
                    }
                }
            }
        }
        assert!(
            checked_functions >= 50 && checked_params >= 100,
            "expected substantial real ABI coverage (checked {checked_functions} fns, {checked_params} params)"
        );

        // Explicitly test non-canonical alias fallback (`uint`, `int`, `byte`) in function_selector_fast.
        let alias_abi: JsonAbi = serde_json::from_str(
            r#"[{"type":"function","name":"f","inputs":[{"name":"a","type":"uint"},{"name":"b","type":"int[]"},{"name":"c","type":"tuple","components":[{"name":"x","type":"uint"},{"name":"y","type":"bytes32"}]}],"outputs":[],"stateMutability":"nonpayable"}]"#,
        )
        .unwrap_or_default();
        for func in alias_abi.functions() {
            assert_eq!(function_selector_fast(func), func.selector().0);
            for p in &func.inputs {
                assert_eq!(
                    param_to_dyn_sol_type(p),
                    DynSolType::parse(p.selector_type().as_ref()).ok()
                );
            }
        }
    }
}
