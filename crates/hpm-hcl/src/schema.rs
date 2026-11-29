//! Schema validation helpers, EIP-55 address parsing with fix-its, protocol/chain resolution,
//! and attribute allowlist enforcement (`E1001`–`E1105`, `E3013`, `E5001`).

use alloy_primitives::{Address, B256};
use hpm_domain::{
    Chain, DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, ExecutionTarget,
    FixApplicability, MakinaDialect, ProtocolArchetype, ProtocolId, ReceiptStandard, Remediation,
    SourceSpan, TextEdit, YieldComponentKind, parse_eip55_address,
};

use crate::ast::{ActionKind, AstArena, BlockKind, BlockNode, ExprKind};

/// Checks that every attribute key on `block` belongs to `allowed`, emitting `E1002` for each
/// unrecognized attribute without aborting compilation.
pub(crate) fn check_allowed_attributes(
    arena: &AstArena,
    block: &BlockNode,
    block_label: &str,
    allowed: &[&str],
    diagnostics: &mut DiagnosticEnvelope,
) {
    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let key = arena.resolve(attr.key).unwrap_or("");
        if !allowed.contains(&key) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1002,
                    format!("unknown attribute `{key}` on {block_label}"),
                )
                .with_span(attr.key_span)
                .with_label(DiagnosticLabel {
                    span: attr.key_span,
                    message: format!("attribute `{key}` is not recognized here"),
                    is_primary: true,
                })
                .with_help(format!("allowed attributes: {}", allowed.join(", "))),
            );
        }
    }
}

/// Checks that a block has exactly one string/ident label and returns its text + span, emitting
/// `E1003` otherwise.
pub(crate) fn require_single_label<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    kind_name: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(&'a str, SourceSpan)> {
    let labels = arena.labels(block.labels);
    let Some(first) = labels.first() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`{kind_name}` block requires a label name"),
            )
            .with_span(block.ident_span)
            .with_label(DiagnosticLabel {
                span: block.ident_span,
                message: format!("expected `{kind_name} \"<name>\" {{ ... }}`"),
                is_primary: true,
            }),
        );
        return None;
    };
    if labels.len() > 1 {
        let extra_span = labels.get(1).map_or(block.ident_span, |l| l.span);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1002,
                format!("`{kind_name}` block accepts exactly one label"),
            )
            .with_span(extra_span)
            .with_label(DiagnosticLabel {
                span: extra_span,
                message: "unexpected extra block label".to_owned(),
                is_primary: true,
            }),
        );
    }
    let text = arena.resolve(first.value)?;
    Some((text, first.span))
}

const WORKSPACE_ATTRS: &[&str] = &[
    "schema_version",
    "default_backend",
    "async_strategy",
    "base_currency",
    "owner",
    "mandate",
];
const MODULE_ATTRS: &[&str] = &["source", "version", "sha256", "params"];
const INPUT_ATTRS: &[&str] = &["type", "default", "description"];
const ASSET_ATTRS: &[&str] = &[
    "chain",
    "native",
    "address",
    "decimals",
    "symbol",
    "receipt_standard",
];
const CONTRACT_ATTRS: &[&str] = &[
    "chain",
    "address",
    "abi_json",
    "abi_file",
    "abi_sha256",
    "codehash",
    "proxy_mode",
    "proxy_kind",
    "expected_impl_codehash",
    "expected_delegate_codehash",
    "runtime_bytecode",
    "runtime_bytecode_file",
    "signatures",
    "allow_raw_calldata",
    "verified_hash",
    "registry_ref",
    "registry_id",
];
const PROTOCOL_ATTRS: &[&str] = &[
    "archetype",
    "chains",
    "receipt_standard",
    "yield_kinds",
    "depends_on",
    "requires_fungible_input",
    "display_name",
    "version",
];
const DISCOVERY_ATTRS: &[&str] = &["factories", "events", "probe_kind", "registry_refs"];
const RISK_MANDATE_ATTRS: &[&str] = &[
    "chains",
    "protocols",
    "max_slippage_bps",
    "max_drain_bps",
    "mode",
    "borrow",
    "allow_raw_calldata",
    "allow_metamorphic",
];
const HEALTH_ATTRS: &[&str] = &[
    "target_bps",
    "tolerance_bps",
    "intermediate_floor_bps",
    "borrow",
    "borrow_cap",
];
const READ_ATTRS: &[&str] = &["chain", "call", "max_staleness_blocks", "snapshot_id"];
const POSITION_ATTRS: &[&str] = &[
    "parent",
    "chain",
    "owner",
    "protocol",
    "underlying_proto",
    "base_currency",
    "layer_kind",
    "receipt_standard",
    "receipt_asset",
    "pool_address",
    "yield_sources",
    "incentives",
    "market",
];
const OUTPUT_ATTRS: &[&str] = &["value", "base_currency", "description"];
const FACET_ATTRS: &[&str] = &["selector", "address", "codehash"];

/// Machine-readable schema specification for a single HCL block kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockSchemaSpec {
    /// Canonical HCL block keyword (e.g., `"contract"`, `"deposit"`).
    pub kind: &'static str,
    /// Schema grouping (`"top_level"`, `"nested"`, `"action"`).
    pub category: &'static str,
    /// Concise description of the block's role in an HPM strategy.
    pub summary: &'static str,
    /// Exhaustive list of allowed attribute names enforced by the compiler.
    pub allowed_attrs: &'static [&'static str],
}

/// Canonical HCL block schema registry driving both compiler validation and generated docs/schemas.
pub const BLOCK_SCHEMAS: &[BlockSchemaSpec] = &[
    BlockSchemaSpec {
        kind: "workspace",
        category: "top_level",
        summary: "Portfolio-wide execution defaults (alias: `portfolio`).",
        allowed_attrs: WORKSPACE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "module",
        category: "top_level",
        summary: "Content-addressed protocol or template module import verified by SHA-256.",
        allowed_attrs: MODULE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "input",
        category: "top_level",
        summary: "Typed strategy input parameter (alias: `var`).",
        allowed_attrs: INPUT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "locals",
        category: "top_level",
        summary: "Stage-0 pure constant bindings evaluated at compile time.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "asset",
        category: "top_level",
        summary: "Typed chain-qualified ERC-20 or native asset declaration.",
        allowed_attrs: ASSET_ATTRS,
    },
    BlockSchemaSpec {
        kind: "contract",
        category: "top_level",
        summary: "Pinned onchain contract binding (Mode A JsonAbi, Mode B RawBytecode, or Mode C VerifiedHash).",
        allowed_attrs: CONTRACT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "facet",
        category: "nested",
        summary: "EIP-2535 Diamond facet selector and implementation codehash inside a `contract` block.",
        allowed_attrs: FACET_ATTRS,
    },
    BlockSchemaSpec {
        kind: "protocol",
        category: "top_level",
        summary: "Declarative protocol archetype, supported chains, receipt standard, and yield classification.",
        allowed_attrs: PROTOCOL_ATTRS,
    },
    BlockSchemaSpec {
        kind: "discovery",
        category: "nested",
        summary: "RPC-only pool/market discovery hints nested inside a `protocol` block.",
        allowed_attrs: DISCOVERY_ATTRS,
    },
    BlockSchemaSpec {
        kind: "risk_mandate",
        category: "top_level",
        summary: "Fail-closed execution guardrail (allowlisted chains/protocols, slippage, drain cap, borrow authority).",
        allowed_attrs: RISK_MANDATE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "health",
        category: "nested",
        summary: "Lending health-factor band and borrow cap nested inside a `risk_mandate` or `position`.",
        allowed_attrs: HEALTH_ATTRS,
    },
    BlockSchemaSpec {
        kind: "read",
        category: "top_level",
        summary: "Stage-1 offchain snapshot `view`/`pure` RPC read.",
        allowed_attrs: READ_ATTRS,
    },
    BlockSchemaSpec {
        kind: "position",
        category: "top_level",
        summary: "Declarative DeFi position node supporting nested receipt-standard composition.",
        allowed_attrs: POSITION_ATTRS,
    },
    BlockSchemaSpec {
        kind: "template",
        category: "top_level",
        summary: "Reusable bounded HCL strategy fragment instantiated via `use`.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "use",
        category: "top_level",
        summary: "Instantiates a declared `template` with explicit parameter bindings.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "output",
        category: "top_level",
        summary: "Named strategy output exported in plan/simulation reports.",
        allowed_attrs: OUTPUT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "deposit",
        category: "action",
        summary: "Supply liquidity or collateral into a target position.",
        allowed_attrs: DEPOSIT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "update",
        category: "action",
        summary: "Rebalance ticks, compound rewards, or update position parameters.",
        allowed_attrs: UPDATE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "withdraw",
        category: "action",
        summary: "Redeem shares or unwind a position back toward underlying/base assets.",
        allowed_attrs: WITHDRAW_ATTRS,
    },
    BlockSchemaSpec {
        kind: "swap",
        category: "action",
        summary: "Swap between assets via HPM's local convex multi-hop router (or opt-in verified external quote).",
        allowed_attrs: SWAP_ATTRS,
    },
    BlockSchemaSpec {
        kind: "claim",
        category: "action",
        summary: "Claim protocol incentives/gauge rewards with optional base-currency sweep.",
        allowed_attrs: CLAIM_ATTRS,
    },
    BlockSchemaSpec {
        kind: "borrow",
        category: "action",
        summary: "Borrow debt asset subject to `RiskMandate` borrow authority and health band.",
        allowed_attrs: BORROW_ATTRS,
    },
    BlockSchemaSpec {
        kind: "repay",
        category: "action",
        summary: "Repay active debt balance partially or in full.",
        allowed_attrs: REPAY_ATTRS,
    },
    BlockSchemaSpec {
        kind: "bridge",
        category: "action",
        summary: "Cross-chain asset transfer introducing an explicit `AsyncBoundary` saga checkpoint.",
        allowed_attrs: BRIDGE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "call",
        category: "action",
        summary: "Explicit typed ABI contract call (`contract::fn(...)`) or policy-gated raw calldata call.",
        allowed_attrs: CALL_ATTRS,
    },
];

/// Returns the allowed attribute names for a top-level HCL block kind.
#[must_use]
pub(crate) const fn allowed_attrs_for_block(kind: BlockKind) -> &'static [&'static str] {
    match kind {
        BlockKind::Workspace | BlockKind::Portfolio => WORKSPACE_ATTRS,
        BlockKind::Module => MODULE_ATTRS,
        BlockKind::Input | BlockKind::Var => INPUT_ATTRS,
        BlockKind::Asset => ASSET_ATTRS,
        BlockKind::Contract => CONTRACT_ATTRS,
        BlockKind::Protocol => PROTOCOL_ATTRS,
        BlockKind::Discovery => DISCOVERY_ATTRS,
        BlockKind::RiskMandate => RISK_MANDATE_ATTRS,
        BlockKind::Health => HEALTH_ATTRS,
        BlockKind::Read => READ_ATTRS,
        BlockKind::Position => POSITION_ATTRS,
        BlockKind::Action(action) => allowed_attrs_for_action(action),
        BlockKind::Output => OUTPUT_ATTRS,
        BlockKind::Facet => FACET_ATTRS,
        BlockKind::Locals
        | BlockKind::Template
        | BlockKind::Use
        | BlockKind::Params
        | BlockKind::Unknown(_) => &[],
    }
}

const DEPOSIT_ATTRS: &[&str] = &[
    "position",
    "protocol",
    "market",
    "chain",
    "assets",
    "amount",
    "asset",
    "mode",
    "min_shares",
    "slippage_bps",
    "deadline_secs",
    "backend",
    "atomic_batch",
    "batch",
    "mandate",
    "when",
];
const UPDATE_ATTRS: &[&str] = &[
    "position",
    "chain",
    "params",
    "tick_lower",
    "tick_upper",
    "rebalance_mode",
    "max_slippage_bps",
    "collect_fees",
    "compound",
    "backend",
    "atomic_batch",
    "batch",
    "mandate",
    "when",
];
const WITHDRAW_ATTRS: &[&str] = &[
    "position",
    "chain",
    "mode",
    "amount",
    "shares",
    "percent_bps",
    "min_amounts_out",
    "unwind_to_base",
    "claim_rewards",
    "backend",
    "atomic_batch",
    "batch",
    "mandate",
    "when",
];
const SWAP_ATTRS: &[&str] = &[
    "chain",
    "asset_in",
    "asset_out",
    "amount_in",
    "amount_out",
    "router",
    "max_slippage_bps",
    "max_hops",
    "gas_aware",
    "recipient",
    "backend",
    "atomic_batch",
    "batch",
    "mandate",
    "when",
];
const CLAIM_ATTRS: &[&str] = &[
    "position",
    "protocol",
    "gauge",
    "chain",
    "asset",
    "reward_asset",
    "reward_assets",
    "recipient",
    "auto_swap_to_base",
    "backend",
    "atomic_batch",
    "batch",
    "mandate",
    "when",
];
const BORROW_ATTRS: &[&str] = &[
    "protocol",
    "market",
    "chain",
    "asset",
    "amount",
    "account_scope",
    "interest_rate_mode",
    "target_health_band",
    "mandate",
    "backend",
    "atomic_batch",
    "batch",
    "when",
];
const REPAY_ATTRS: &[&str] = &[
    "protocol",
    "market",
    "chain",
    "asset",
    "amount",
    "full",
    "account_scope",
    "use_collateral",
    "mandate",
    "backend",
    "atomic_batch",
    "batch",
    "when",
];
const BRIDGE_ATTRS: &[&str] = &[
    "source_chain",
    "dest_chain",
    "asset_in",
    "asset_out",
    "amount",
    "protocol",
    "bridge_policy",
    "async_strategy",
    "max_fee_bps",
    "timeout_secs",
    "recipient",
    "backend",
    "atomic_batch",
    "batch",
    "mandate",
    "when",
];
const CALL_ATTRS: &[&str] = &[
    "contract",
    "chain",
    "call",
    "raw_data",
    "data",
    "value",
    "call_type",
    "mandate",
    "backend",
    "atomic_batch",
    "batch",
    "when",
];

const fn allowed_attrs_for_action(action: ActionKind) -> &'static [&'static str] {
    match action {
        ActionKind::Deposit => DEPOSIT_ATTRS,
        ActionKind::Update => UPDATE_ATTRS,
        ActionKind::Withdraw => WITHDRAW_ATTRS,
        ActionKind::Swap => SWAP_ATTRS,
        ActionKind::Claim => CLAIM_ATTRS,
        ActionKind::Borrow => BORROW_ATTRS,
        ActionKind::Repay => REPAY_ATTRS,
        ActionKind::Bridge => BRIDGE_ATTRS,
        ActionKind::Call => CALL_ATTRS,
    }
}

/// Strictly parses an EIP-55 address string, emitting `E3013` with a machine-applicable checksum
/// fix-it when the hex bytes are valid but the casing violates EIP-55.
pub(crate) fn parse_checked_address(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Address> {
    if let Ok(addr) = parse_eip55_address(raw) {
        return Some(addr);
    }

    // Check if the address is valid hex with non-checksummed casing so we can provide an exact
    // machine-applicable EIP-55 fix-it edit!
    let mut diag = Diagnostic::new(
        DiagCode::E3013,
        format!("invalid EIP-55 checksummed address `{raw}`"),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: "expected 0x-prefixed 40-hex EIP-55 checksummed address".to_owned(),
        is_primary: true,
    });

    if let Ok(parsed) = raw.parse::<Address>() {
        let checksummed = parsed.to_checksum(None);
        diag = diag
            .with_help(format!("use EIP-55 checksummed address `{checksummed}`"))
            .with_remediation(Remediation {
                message: "replace with EIP-55 checksummed address".to_owned(),
                edits: vec![TextEdit {
                    span,
                    replacement: format!("\"{checksummed}\""),
                }],
                applicability: FixApplicability::MachineApplicable,
            });
    } else {
        diag = diag.with_help("provide a 20-byte `0x...` EIP-55 checksummed EVM address");
    }

    diagnostics.push(diag);
    None
}

/// Parses a 32-byte `0x`-prefixed or `keccak256:0x`-prefixed hex digest.
pub(crate) fn parse_b256_literal(
    raw: &str,
    field: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<B256> {
    let stripped = raw
        .strip_prefix("keccak256:")
        .or_else(|| raw.strip_prefix("sha256:"))
        .unwrap_or(raw);
    let hex_body = stripped.strip_prefix("0x").unwrap_or(stripped);
    let mut out = [0u8; 32];
    if hex::decode_to_slice(hex_body, &mut out).is_err() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("invalid 32-byte hex digest for `{field}`: `{raw}`"),
            )
            .with_span(span)
            .with_label(DiagnosticLabel {
                span,
                message: "expected 64 hex characters (optionally `0x` or `keccak256:0x` prefixed)"
                    .to_owned(),
                is_primary: true,
            }),
        );
        return None;
    }
    Some(B256::from(out))
}

/// Parses a 4-byte `0x`-prefixed function selector.
pub(crate) fn parse_selector_literal(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<[u8; 4]> {
    let hex_body = raw.strip_prefix("0x").unwrap_or(raw);
    let mut out = [0u8; 4];
    if hex::decode_to_slice(hex_body, &mut out).is_err() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("invalid 4-byte function selector `{raw}`"),
            )
            .with_span(span)
            .with_label(DiagnosticLabel {
                span,
                message: "expected 4-byte hex selector like `0x70a08231`".to_owned(),
                is_primary: true,
            }),
        );
        return None;
    }
    Some(out)
}

/// Parses an HCL chain slug (`"mainnet"`, `"base"`, `"optimism"`, `"arbitrum"`).
pub(crate) fn parse_chain_slug(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Chain> {
    let Ok(c) = Chain::from_slug(raw) else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, format!("unsupported chain `{raw}`"))
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span,
                    message: "expected one of: mainnet, base, optimism, arbitrum".to_owned(),
                    is_primary: true,
                }),
        );
        return None;
    };
    Some(c)
}

/// Resolves a canonical `ProtocolId` from HCL protocol identifiers (supporting both `hpm-domain`
/// canonical tags and `SPEC-01 §7.1` normative slugs `lido_wsteth` / `pendle_v2`).
pub(crate) fn parse_protocol_slug(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProtocolId> {
    let normalized = match raw {
        "lido_wsteth" => "lido",
        "pendle_v2" | "pendle" => "pendle_v4",
        other => other,
    };
    let Ok(id) = ProtocolId::from_tag(normalized) else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E2002, format!("unknown protocol `{raw}`"))
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span,
                    message: "unrecognized protocol identifier".to_owned(),
                    is_primary: true,
                })
                .with_help("use a canonical Top-50 protocol tag (e.g., `weth`, `lido`, `aerodrome_slipstream`, `beefy_clm`, `pendle_v4`, `aave_v3`, `across_v3`)"),
        );
        return None;
    };
    Some(id)
}

/// Parses a `receipt_standard` string into [`ReceiptStandard`].
pub(crate) fn parse_receipt_standard(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ReceiptStandard> {
    match raw {
        "native" => Some(ReceiptStandard::Native),
        "erc20" | "erc20_fungible" => Some(ReceiptStandard::Erc20Fungible),
        "erc4626" | "erc4626_share" => Some(ReceiptStandard::Erc4626Share),
        "erc721" | "erc721_nft" => Some(ReceiptStandard::Erc721Nft),
        "erc6909" => Some(ReceiptStandard::Erc6909),
        "rebasing" | "rebasing_token" => Some(ReceiptStandard::RebasingToken),
        "debt" | "debt_token" => Some(ReceiptStandard::DebtToken),
        "bridge_intent" => Some(ReceiptStandard::BridgeIntent),
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("unknown receipt_standard `{other}`"),
                )
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span,
                    message: "expected one of: native, erc20, erc4626, erc721, erc6909, rebasing, debt, bridge_intent".to_owned(),
                    is_primary: true,
                }),
            );
            None
        }
    }
}

/// Infers the default onchain receipt standard produced by a protocol when `receipt_standard` is
/// omitted on a `position` block.
#[must_use]
pub(crate) const fn default_receipt_standard_for_protocol(protocol: ProtocolId) -> ReceiptStandard {
    match protocol {
        ProtocolId::AerodromeSlipstream
        | ProtocolId::VelodromeSlipstream
        | ProtocolId::UniswapV3
        | ProtocolId::PancakeSwapV3 => ReceiptStandard::Erc721Nft,
        ProtocolId::UniswapV4 => ReceiptStandard::Erc6909,
        ProtocolId::MetaMorpho
        | ProtocolId::MoonwellMetaMorpho
        | ProtocolId::YearnV3
        | ProtocolId::EulerV2
        | ProtocolId::Makina => ReceiptStandard::Erc4626Share,
        ProtocolId::AaveV2 | ProtocolId::AaveV3 | ProtocolId::Spark => {
            ReceiptStandard::RebasingToken
        }
        ProtocolId::AcrossV3
        | ProtocolId::CctpV2
        | ProtocolId::StargateV2
        | ProtocolId::ChainlinkCcip
        | ProtocolId::Everclear
        | ProtocolId::Relay
        | ProtocolId::Hyperlane
        | ProtocolId::SuperchainErc20
        | ProtocolId::OpStackNativeBridge => ReceiptStandard::BridgeIntent,
        _ => ReceiptStandard::Erc20Fungible,
    }
}

/// Returns whether `protocol` requires strictly fungible ERC-20 / ERC-4626 input shares and
/// therefore MUST reject non-fungible ERC-721 NFTs (`FC-04`, `E3023`).
#[must_use]
pub(crate) const fn protocol_requires_fungible_input(protocol: ProtocolId) -> bool {
    matches!(
        protocol,
        ProtocolId::PendleV4
            | ProtocolId::SpectraV2
            | ProtocolId::BeefyV7
            | ProtocolId::MetaMorpho
            | ProtocolId::MoonwellMetaMorpho
            | ProtocolId::YearnV3
            | ProtocolId::AaveV2
            | ProtocolId::AaveV3
            | ProtocolId::AaveV4
            | ProtocolId::MorphoBlue
            | ProtocolId::CompoundV3
            | ProtocolId::MoonwellCore
    )
}

/// Parses a `default_backend` / `backend` string into [`ExecutionTarget`].
pub(crate) fn parse_execution_target(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExecutionTarget> {
    match raw {
        "weiroll" => Some(ExecutionTarget::Weiroll),
        "makina" | "makina_core_v2" => Some(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        }),
        "makina_medici_v1" => Some(ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        }),
        "makina_x" => Some(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        }),
        "multicall3" => Some(ExecutionTarget::Multicall3),
        "raw" | "raw_calldata" => Some(ExecutionTarget::RawCalldata),
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("unknown execution backend `{other}`"),
                )
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span,
                    message: "expected one of: weiroll, makina, multicall3, raw_calldata"
                        .to_owned(),
                    is_primary: true,
                }),
            );
            None
        }
    }
}

/// Detects the legacy `call = "contract.method"` string anti-pattern (`SPEC-01 §1.1`) and emits
/// `E1104` with a machine-applicable fix-it rewriting it to `contract::method(...)`.
pub(crate) fn check_legacy_string_call(
    arena: &AstArena,
    expr_id: crate::ast::ExprId,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let Some(expr) = arena.get_expr(expr_id) else {
        return false;
    };
    let ExprKind::String(sym) = expr.kind else {
        return false;
    };
    let raw = arena.resolve(sym).unwrap_or("");
    let replacement = raw.split_once('.').map_or_else(
        || format!("{raw}::method()"),
        |(ns, method)| format!("{ns}::{method}()"),
    );
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E1104,
            format!("string call syntax `call = \"{raw}\"` is forbidden; use namespaced call expression `{replacement}`"),
        )
        .with_span(expr.span)
        .with_label(DiagnosticLabel {
            span: expr.span,
            message: "legacy string call is not an executable call expression".to_owned(),
            is_primary: true,
        })
        .with_help(format!("replace with `{replacement}`"))
        .with_remediation(Remediation {
            message: format!("rewrite legacy string call to `{replacement}`"),
            edits: vec![TextEdit {
                span: expr.span,
                replacement,
            }],
            applicability: FixApplicability::MachineApplicable,
        }),
    );
    true
}

/// Parses an HCL `protocol.archetype` string into [`ProtocolArchetype`].
pub(crate) fn parse_protocol_archetype(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProtocolArchetype> {
    let parsed = match raw {
        "wrapped_native" | "erc20_wrap" => ProtocolArchetype::WrappedNative,
        "erc4626_vault" | "erc4626" => ProtocolArchetype::Erc4626Vault,
        "auto_compounder_vault" | "beefy_v7" => ProtocolArchetype::AutoCompounderVault,
        "cowcentrated_clm_vault" | "clm_wrapper" => ProtocolArchetype::CowcentratedClmVault,
        "cowcentrated_clm_strategy" => ProtocolArchetype::CowcentratedClmStrategy,
        "constant_product_amm" | "uniswap_v2" => ProtocolArchetype::ConstantProductAmm,
        "constant_product_amm_pool" => ProtocolArchetype::ConstantProductAmmPool,
        "solidly_amm" | "solidly_dex" => ProtocolArchetype::SolidlyAmm,
        "solidly_amm_pool" => ProtocolArchetype::SolidlyAmmPool,
        "solidly_factory_registry" => ProtocolArchetype::SolidlyFactoryRegistry,
        "clmm_v3" | "clmm_dex" => ProtocolArchetype::ClmmV3,
        "clmm_v3_pool" => ProtocolArchetype::ClmmV3Pool,
        "clmm_solidly" => ProtocolArchetype::ClmmSolidly,
        "clmm_solidly_pool" => ProtocolArchetype::ClmmSolidlyPool,
        "singleton_hook_amm" | "uniswap_v4" => ProtocolArchetype::SingletonHookAmm,
        "stableswap_ng" | "stableswap_dex" => ProtocolArchetype::StableSwapNg,
        "stableswap_ng_pool" => ProtocolArchetype::StableSwapNgPool,
        "cryptoswap_amm" => ProtocolArchetype::CryptoSwapAmm,
        "singleton_vault_amm" | "weighted_dex" => ProtocolArchetype::SingletonVaultAmm,
        "universal_router" => ProtocolArchetype::UniversalRouter,
        "lending_pool" | "lending_aave" => ProtocolArchetype::LendingPool,
        "lending_liquidity_hub" => ProtocolArchetype::LendingLiquidityHub,
        "lending_spoke" => ProtocolArchetype::LendingSpoke,
        "lending_registry" => ProtocolArchetype::LendingRegistry,
        "lending_data_provider" => ProtocolArchetype::LendingDataProvider,
        "compound_v2_lending" | "lending_compound" => ProtocolArchetype::CompoundV2Lending,
        "compound_v2_mtoken" => ProtocolArchetype::CompoundV2MToken,
        "compound_v3_comet" => ProtocolArchetype::CompoundV3Comet,
        "singleton_lending" | "lending_isolated" => ProtocolArchetype::SingletonLending,
        "vault_lending" => ProtocolArchetype::VaultLending,
        "yield_tokenization_router" | "yield_pt_yt" => ProtocolArchetype::YieldTokenizationRouter,
        "yield_tokenization_factory" => ProtocolArchetype::YieldTokenizationFactory,
        "yield_tokenization_market" => ProtocolArchetype::YieldTokenizationMarket,
        "standardized_yield" => ProtocolArchetype::StandardizedYield,
        "principal_token" => ProtocolArchetype::PrincipalToken,
        "yield_token" => ProtocolArchetype::YieldToken,
        "liquid_staking" | "lst" => ProtocolArchetype::LiquidStaking,
        "makina_machine_vault" | "makina_machine" => ProtocolArchetype::MakinaMachineVault,
        "makina_caliber_vm" => ProtocolArchetype::MakinaCaliberVM,
        "makina_periphery" => ProtocolArchetype::MakinaPeriphery,
        "makina_registry" => ProtocolArchetype::MakinaRegistry,
        "makina_security_module" => ProtocolArchetype::MakinaSecurityModule,
        "ve33_gauge_voter" => ProtocolArchetype::Ve33GaugeVoter,
        "ve33_gauge" | "gauge_booster" => ProtocolArchetype::Ve33Gauge,
        "incentive_distributor" => ProtocolArchetype::IncentiveDistributor,
        "price_oracle" => ProtocolArchetype::PriceOracle,
        "execution_batcher" => ProtocolArchetype::ExecutionBatcher,
        "allowance_router" => ProtocolArchetype::AllowanceRouter,
        "intent_bridge" => ProtocolArchetype::IntentBridge,
        "burn_mint_bridge" => ProtocolArchetype::BurnMintBridge,
        "oft_liquidity_bridge" => ProtocolArchetype::OftLiquidityBridge,
        "messaging_bridge" => ProtocolArchetype::MessagingBridge,
        "clearing_bridge" => ProtocolArchetype::ClearingBridge,
        "solver_bridge" => ProtocolArchetype::SolverBridge,
        "native_rollup_bridge" => ProtocolArchetype::NativeRollupBridge,
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("unknown protocol archetype `{other}`"),
                )
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span,
                    message: "expected a canonical ProtocolArchetype slug (e.g., `erc4626_vault`, `clmm_solidly`, `lending_pool`, `yield_pt_yt`)".to_owned(),
                    is_primary: true,
                }),
            );
            return None;
        }
    };
    Some(parsed)
}

/// Parses an HCL `protocol.yield_kinds` item into [`YieldComponentKind`].
pub(crate) fn parse_yield_component_kind(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<YieldComponentKind> {
    let parsed = match raw {
        "principal" => YieldComponentKind::Principal,
        "native_yield" | "vault_compounding" | "staking_yield" | "fixed_yield" => {
            YieldComponentKind::NativeYield
        }
        "swap_fees" | "trading_fees" => YieldComponentKind::SwapFees,
        "incentive_emissions" | "emissions" => YieldComponentKind::IncentiveEmissions,
        "borrow_interest_paid" | "borrow_interest" => YieldComponentKind::BorrowInterestPaid,
        "protocol_fees_paid" | "protocol_fees" => YieldComponentKind::ProtocolFeesPaid,
        "gas_fees_paid" | "gas_fees" => YieldComponentKind::GasFeesPaid,
        "price_move_and_il" | "il" => YieldComponentKind::PriceMoveAndIl,
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("unknown yield_kind `{other}`"),
                )
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span,
                    message: "expected one of: principal, native_yield, swap_fees, incentive_emissions, borrow_interest_paid, protocol_fees_paid, gas_fees_paid, price_move_and_il".to_owned(),
                    is_primary: true,
                }),
            );
            return None;
        }
    };
    Some(parsed)
}
