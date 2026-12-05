//! Schema validation helpers, EIP-55 address parsing with fix-its, protocol/chain resolution,
//! and attribute allowlist enforcement (`E1001`–`E1105`, `E3013`, `E5001`).

use alloy_primitives::{Address, B256};
use hpm_domain::{
    Chain, DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, ExecutionTarget,
    FixApplicability, MakinaDialect, ProtocolArchetype, ProtocolId, ReceiptStandard, Remediation,
    SourceSpan, TextEdit, YieldComponentKind, parse_eip55_address,
};

use crate::ast::{ActionKind, AstArena, BlockKind, BlockNode, ExprKind};

/// Zero-allocation block descriptor formatted only inside the cold `E1002` diagnostic branch.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BlockLabel<'a> {
    /// Plain block description such as `"health block"`, `"facet block"`, or `"interface"`.
    Plain(&'a str),
    /// Named block formatted as `{kind} "{name}"`.
    Named { kind: &'a str, name: &'a str },
    /// Backtick-quoted named block formatted as `` `{kind} "{name}"` ``.
    BacktickNamed { kind: &'a str, name: &'a str },
}

impl core::fmt::Display for BlockLabel<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Plain(label) => f.write_str(label),
            Self::Named { kind, name } => write!(f, "{kind} \"{name}\""),
            Self::BacktickNamed { kind, name } => write!(f, "`{kind} \"{name}\"`"),
        }
    }
}

/// Checks that every attribute key on `block` belongs to `allowed`, emitting `E1002` for each
/// unrecognized attribute without aborting compilation.
pub(crate) fn check_allowed_attributes(
    arena: &AstArena,
    block: &BlockNode,
    block_label: BlockLabel<'_>,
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
    "pool_id",
    "yield_sources",
    "incentives",
    "market",
];
const OUTPUT_ATTRS: &[&str] = &["value", "base_currency", "description"];
const FACET_ATTRS: &[&str] = &["selector", "address", "codehash"];

// Schema 2.0.0 strategy blocks (design §3.2).
const ACCOUNT_ATTRS: &[&str] = &[
    "kind",
    "address",
    "submitter",
    "chains",
    "gas_reserve",
    "reserves",
];
const RECIPIENT_ATTRS: &[&str] = &["chain", "address"];
const POLICY_ATTRS: &[&str] = &["version", "risk_mandate"];
const COMPOUND_ATTRS: &[&str] = &["policy", "version", "risk_mandate"];
const TRIGGER_ATTRS: &[&str] = &["mode", "max_fee_drag_bps", "min_interval_secs"];
const DISTRIBUTE_ATTRS: &[&str] = &["share", "to", "as", "weights", "unmatched", "basis", "min"];
const OUTFLOW_CAP_ATTRS: &[&str] = &["recipient", "asset", "amount", "period_secs"];

// Provider module blocks (design §3.3).
const INTERFACE_ATTRS: &[&str] = &["abi", "abi_sha256"];
const DEPLOYMENT_ATTRS: &[&str] = &["mainnet", "base", "optimism", "arbitrum"];
const RESOURCE_ATTRS: &[&str] = &[
    "identity",
    "id_type",
    "chains",
    "fungible",
    "absorbs",
    "destroy",
    "unmanage_ends_at",
    "funding",
];
const OBSERVE_ATTRS: &[&str] = &["present"];
const PROVIDER_READ_ATTRS: &[&str] = &[
    "call",
    "owned_ids",
    "target",
    "pin",
    "for_each",
    "optional",
    "static",
];
const DRIFT_ATTRS: &[&str] = &["due", "blocked", "reason"];
const DISCOVER_ATTRS: &[&str] = &["ids"];
const IMPORT_ATTRS: &[&str] = &["owned"];
const REFUSE_ATTRS: &[&str] = &["when", "reason"];
const TRANSITION_ATTRS: &[&str] = &[
    "consumes",
    "yields",
    "approve",
    "followed_by",
    "completion",
    "reversibility",
    "gas_hint",
];
const PROVIDER_CALL_ATTRS: &[&str] = &["call", "target", "pin", "value"];
const BOUND_ATTRS: &[&str] = &["asset", "amount", "at", "address", "by"];
const PRECONDITION_ATTRS: &[&str] = &["for_each", "holds", "reason"];
const GATE_ATTRS: &[&str] = &["not_before", "reason"];
const QUOTE_ATTRS: &[&str] = &["call", "target", "pin", "static"];
const YIELDS_DISCOVERED_ATTRS: &[&str] = &[
    "event",
    "emitters",
    "filter",
    "asset",
    "amount",
    "origin_assets",
];
const BINDS_ATTRS: &[&str] = &["id"];
const VERIFY_ATTRS: &[&str] = &[
    "for_each", "call", "target", "pin", "field", "equals", "at_least", "reason",
];
const ESTIMATE_ATTRS: &[&str] = &["yields"];
const VALUATION_ATTRS: &[&str] = &["holdings"];
const VENUE_ATTRS: &[&str] = &["chains", "pool_kinds", "fee_cap_ppm"];
const ELIGIBILITY_ATTRS: &[&str] = &["pool_registered"];
const TWAP_ATTRS: &[&str] = &["call", "pin"];
const BATCH_ATTRS: &[&str] = &["target", "selector", "forbidden_flags", "payer"];
const PER_LEG_ATTRS: &[&str] = &["target", "call"];
const COMMAND_ATTRS: &[&str] = &["id", "role", "pool_kind", "input", "fields"];

/// Machine-readable schema specification for a single HCL block kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockSchemaSpec {
    /// Canonical HCL block keyword (e.g., `"contract"`, `"deposit"`). A keyword whose meaning
    /// depends on its parent is qualified by that parent: `"observe.read"` and `"action.call"` are
    /// the provider `read` and `call` blocks, `"read"` and `"call"` the schema 1.x ones.
    pub kind: &'static str,
    /// Schema grouping: `"top_level"`, `"nested"` and `"action"` for schema 1.x strategies,
    /// `"desired_state"` for schema 2.0.0 strategy blocks, `"provider"` for provider module blocks.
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
        summary: "Lending health-factor band and borrow cap nested inside a `risk_mandate`.",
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
    BlockSchemaSpec {
        kind: "account",
        category: "desired_state",
        summary: "Schema 2.0.0 holder account: EOA (`kind = \"eoa\"`) is supported; Safe accounts (`kind = \"safe\"`, `submitter`) and other non-EOA kinds are Reserved / Planned (rejected by current compiler with `E1208`).",
        allowed_attrs: ACCOUNT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "recipient",
        category: "desired_state",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Schema 2.0.0 external address a compound policy may pay when the mandate lists it with an outflow cap.",
        allowed_attrs: RECIPIENT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "policy",
        category: "desired_state",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Schema 2.0.0 policy, written `policy \"compound\" \"name\"`, that positions attach with a `compound` block.",
        allowed_attrs: POLICY_ATTRS,
    },
    BlockSchemaSpec {
        kind: "compound",
        category: "desired_state",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Nested in a schema 2.0.0 `position`: attaches a compound policy by reference or declares one inline.",
        allowed_attrs: COMPOUND_ATTRS,
    },
    BlockSchemaSpec {
        kind: "trigger",
        category: "desired_state",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `policy` or `compound`). When a compound policy is due (`mode = \"threshold_optimal\"`).",
        allowed_attrs: TRIGGER_ATTRS,
    },
    BlockSchemaSpec {
        kind: "distribute",
        category: "desired_state",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `policy` or `compound`). One leg of a compound policy: a share of proceeds and its destination.",
        allowed_attrs: DISTRIBUTE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "outflow_cap",
        category: "desired_state",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Caps what a `risk_mandate` lets a policy pay one recipient in one asset per period.",
        allowed_attrs: OUTFLOW_CAP_ATTRS,
    },
    BlockSchemaSpec {
        kind: "interface",
        category: "provider",
        summary: "Provider interface: an ABI from `contracts/abis` called on a dynamic, pinned target.",
        allowed_attrs: INTERFACE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "deployment",
        category: "provider",
        summary: "Provider deployment: the pinned `contract` that serves each chain.",
        allowed_attrs: DEPLOYMENT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "object",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Provider object, written `object \"kind\" \"name\"`: named constants and contract references, exported as `module.kind.name`.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "resource",
        category: "provider",
        summary: "Provider resource type: its identity, chains, schema, observation, import rule, actions and valuation.",
        allowed_attrs: RESOURCE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "schema",
        category: "provider",
        summary: "Attributes of a provider `resource`, one attribute spec per name.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "observe",
        category: "provider",
        summary: "How a provider `resource` is observed at the pinned block: reads, vars, presence, state and drift.",
        allowed_attrs: OBSERVE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "observe.read",
        category: "provider",
        summary: "Provider read inside `observe`: a namespaced view call or an ERC-721 `owned_ids` scan, pinned when its target is dynamic.",
        allowed_attrs: PROVIDER_READ_ATTRS,
    },
    BlockSchemaSpec {
        kind: "state",
        category: "provider",
        summary: "Observed value of every target attribute of a provider `resource`.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "drift",
        category: "provider",
        summary: "When an attribute of a provider `resource` is due, or blocked, for an update.",
        allowed_attrs: DRIFT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "discover",
        category: "provider",
        summary: "Ids the holder owns or has staked that match a bound `resource`'s identity.",
        allowed_attrs: DISCOVER_ATTRS,
    },
    BlockSchemaSpec {
        kind: "import",
        category: "provider",
        summary: "When an existing position of a provider `resource` counts as owned and may be imported.",
        allowed_attrs: IMPORT_ATTRS,
    },
    BlockSchemaSpec {
        kind: "refuse",
        category: "provider",
        summary: "A condition that refuses an import, with its reason.",
        allowed_attrs: REFUSE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "action",
        category: "provider",
        summary: "Provider resource transition, written `action \"kind\"` (`update` takes the attribute as a second label): flows, approvals, reversibility and calls.",
        allowed_attrs: TRANSITION_ATTRS,
    },
    BlockSchemaSpec {
        kind: "action.call",
        category: "provider",
        summary: "Provider call inside `action` or `settle`: one namespaced contract call with its bounds.",
        allowed_attrs: PROVIDER_CALL_ATTRS,
    },
    BlockSchemaSpec {
        kind: "bound",
        category: "provider",
        summary: "An on-chain bound of a provider call (`max_spent`, `min_received`, `deadline`, `recipient`) and the argument that enforces it.",
        allowed_attrs: BOUND_ATTRS,
    },
    BlockSchemaSpec {
        kind: "precondition",
        category: "provider",
        summary: "A condition a provider action checks before it runs, with its reason.",
        allowed_attrs: PRECONDITION_ATTRS,
    },
    BlockSchemaSpec {
        kind: "gate",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Earliest time a provider action or settle step may run, with its reason.",
        allowed_attrs: GATE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "vars",
        category: "provider",
        summary: "Named values of a provider `observe` or `action` block, evaluated in order.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "quote",
        category: "provider",
        summary: "A view call a provider action runs at the pinned block before binding its calls.",
        allowed_attrs: QUOTE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "yields_discovered",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Yields a provider action discovers from receipt events.",
        allowed_attrs: YIELDS_DISCOVERED_ATTRS,
    },
    BlockSchemaSpec {
        kind: "binds",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). The id a provider action binds from its receipt (`erc721_minted(...)`).",
        allowed_attrs: BINDS_ATTRS,
    },
    BlockSchemaSpec {
        kind: "verify",
        category: "provider",
        summary: "A read-back after apply that must match the intent of a provider action.",
        allowed_attrs: VERIFY_ATTRS,
    },
    BlockSchemaSpec {
        kind: "settle",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Second step of a deferred provider action: one `gate` block and one `call` block.",
        allowed_attrs: &[],
    },
    BlockSchemaSpec {
        kind: "estimate",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Expected yields of a provider `harvest` action.",
        allowed_attrs: ESTIMATE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "valuation",
        category: "provider",
        summary: "Holdings that mark the value of a provider `resource`.",
        allowed_attrs: VALUATION_ATTRS,
    },
    BlockSchemaSpec {
        kind: "venue",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212`). Provider swap venue: chains, pool kinds, eligibility, TWAP and fee-cap reads, and a batch or per-leg executor.",
        allowed_attrs: VENUE_ATTRS,
    },
    BlockSchemaSpec {
        kind: "eligibility",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `venue`). The view call that says whether a pool may be routed through a `venue`.",
        allowed_attrs: ELIGIBILITY_ATTRS,
    },
    BlockSchemaSpec {
        kind: "twap",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `venue`). The tick-cumulative read a `venue` uses for its time-weighted reference price.",
        allowed_attrs: TWAP_ATTRS,
    },
    BlockSchemaSpec {
        kind: "batch",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `venue`). Batch executor of a `venue`: target, entry point, forbidden command flags and commands.",
        allowed_attrs: BATCH_ATTRS,
    },
    BlockSchemaSpec {
        kind: "per_leg",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `venue`). Per-leg executor of a `venue`: one call per swap leg with its bounds.",
        allowed_attrs: PER_LEG_ATTRS,
    },
    BlockSchemaSpec {
        kind: "command",
        category: "provider",
        summary: "Reserved / Planned (rejected by current compiler with `E1212` as part of `venue`). One command of a venue `batch`: its id, role, pool kind and input tuple.",
        allowed_attrs: COMMAND_ATTRS,
    },
];

/// Returns the allowed attribute names for an HCL block kind.
///
/// An empty list means either that attribute names are free (`locals`, `vars`, `schema`, `state`,
/// `object`, `template`, `use`, `params`) or that the block takes none (`settle`); a caller that
/// validates such a block decides which.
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
        BlockKind::Account => ACCOUNT_ATTRS,
        BlockKind::Recipient => RECIPIENT_ATTRS,
        BlockKind::Policy => POLICY_ATTRS,
        BlockKind::Compound => COMPOUND_ATTRS,
        BlockKind::Trigger => TRIGGER_ATTRS,
        BlockKind::Distribute => DISTRIBUTE_ATTRS,
        BlockKind::OutflowCap => OUTFLOW_CAP_ATTRS,
        BlockKind::Interface => INTERFACE_ATTRS,
        BlockKind::Deployment => DEPLOYMENT_ATTRS,
        BlockKind::Resource => RESOURCE_ATTRS,
        BlockKind::Observe => OBSERVE_ATTRS,
        BlockKind::ReadV2 => PROVIDER_READ_ATTRS,
        BlockKind::Drift => DRIFT_ATTRS,
        BlockKind::Discover => DISCOVER_ATTRS,
        BlockKind::Import => IMPORT_ATTRS,
        BlockKind::Refuse => REFUSE_ATTRS,
        BlockKind::Transition => TRANSITION_ATTRS,
        BlockKind::Call => PROVIDER_CALL_ATTRS,
        BlockKind::Bound => BOUND_ATTRS,
        BlockKind::Precondition => PRECONDITION_ATTRS,
        BlockKind::Gate => GATE_ATTRS,
        BlockKind::Quote => QUOTE_ATTRS,
        BlockKind::YieldsDiscovered => YIELDS_DISCOVERED_ATTRS,
        BlockKind::Binds => BINDS_ATTRS,
        BlockKind::Verify => VERIFY_ATTRS,
        BlockKind::Estimate => ESTIMATE_ATTRS,
        BlockKind::Valuation => VALUATION_ATTRS,
        BlockKind::Venue => VENUE_ATTRS,
        BlockKind::Eligibility => ELIGIBILITY_ATTRS,
        BlockKind::Twap => TWAP_ATTRS,
        BlockKind::Batch => BATCH_ATTRS,
        BlockKind::PerLeg => PER_LEG_ATTRS,
        BlockKind::Command => COMMAND_ATTRS,
        BlockKind::Locals
        | BlockKind::Template
        | BlockKind::Use
        | BlockKind::Params
        | BlockKind::Object
        | BlockKind::Schema
        | BlockKind::State
        | BlockKind::Vars
        | BlockKind::Settle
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
    "min_amount_out",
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

/// The kinds of schema 2.0.0 file whose block tree [`check_block_tree`] validates. Schema 1.x
/// strategies and `protocol.hcl` modules keep the schema 1.x compiler's own checks.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of schema 2.0.0 file kinds (design §3.1)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A desired-state strategy (`workspace.schema_version = "2.0.0"`).
    Strategy,
    /// A provider module (`protocols/**/provider.hcl`, manifest `kind = "provider"`).
    Provider,
}

/// The top-level blocks of a schema 2.0.0 strategy (DD-22), in the order diagnostics list them.
const STRATEGY_TOP_LEVEL: &[BlockKind] = &[
    BlockKind::Workspace,
    BlockKind::Account,
    BlockKind::Module,
    BlockKind::Asset,
    BlockKind::RiskMandate,
    BlockKind::Recipient,
    BlockKind::Locals,
    BlockKind::Position,
    BlockKind::Policy,
];

/// The top-level blocks of a provider module (design §3.1), in the order diagnostics list them.
const PROVIDER_TOP_LEVEL: &[BlockKind] = &[
    BlockKind::Protocol,
    BlockKind::Contract,
    BlockKind::Interface,
    BlockKind::Deployment,
    BlockKind::Object,
    BlockKind::Resource,
    BlockKind::Venue,
];

impl FileKind {
    /// Reader-facing name of the file kind, used in diagnostics.
    const fn describe(self) -> &'static str {
        match self {
            Self::Strategy => "a schema 2.0.0 strategy",
            Self::Provider => "a provider module",
        }
    }

    /// The top-level blocks this kind of file holds.
    const fn top_level_kinds(self) -> &'static [BlockKind] {
        match self {
            Self::Strategy => STRATEGY_TOP_LEVEL,
            Self::Provider => PROVIDER_TOP_LEVEL,
        }
    }

    /// `None` if this kind of file holds a top-level block of `kind`, else why it refuses it
    /// (design §3.1, §3.6, DD-22).
    fn top_level_verdict(self, kind: BlockKind) -> Option<TopLevelRefusal> {
        if self.top_level_kinds().contains(&kind) {
            return None;
        }
        let refusal = match (self, kind) {
            (_, BlockKind::Unknown(_)) => TopLevelRefusal::Unknown,
            (Self::Strategy, BlockKind::Action(_) | BlockKind::Template | BlockKind::Use) => {
                TopLevelRefusal::VerbInStrategy
            }
            (
                Self::Strategy,
                BlockKind::Interface
                | BlockKind::Deployment
                | BlockKind::Object
                | BlockKind::Resource
                | BlockKind::Venue,
            ) => TopLevelRefusal::ProviderBlockInStrategy,
            (Self::Strategy, _) => TopLevelRefusal::NotInStrategy,
            (Self::Provider, _) => TopLevelRefusal::NotInProvider,
        };
        Some(refusal)
    }

    /// The help line naming the top-level blocks this kind of file holds.
    fn top_level_help(self) -> String {
        let keywords: Vec<&str> = self
            .top_level_kinds()
            .iter()
            .filter_map(|kind| kind.keyword())
            .collect();
        let list = match keywords.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
            _ => keywords.concat(),
        };
        format!("{} holds only {list} blocks", self.describe())
    }
}

/// Why a file refuses a block at its top level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopLevelRefusal {
    /// An action verb, `call`, `use` or `template` in a schema 2.0.0 strategy (INV-DS-01).
    VerbInStrategy,
    /// Another block a schema 2.0.0 strategy does not hold (DD-22).
    NotInStrategy,
    /// A provider block in a strategy.
    ProviderBlockInStrategy,
    /// A block a provider module does not hold (`template`, `use`, `module`, ...).
    NotInProvider,
    /// A word that names no block kind.
    Unknown,
}

impl TopLevelRefusal {
    const fn diag_code(self) -> DiagCode {
        match self {
            Self::VerbInStrategy => DiagCode::E1200,
            Self::NotInStrategy => DiagCode::E1201,
            Self::ProviderBlockInStrategy | Self::NotInProvider => DiagCode::E1211,
            Self::Unknown => DiagCode::E1001,
        }
    }

    /// The diagnostic refusing a `keyword` block at `span` at the top of a `file`.
    fn diagnostic(self, keyword: &str, span: SourceSpan, file: FileKind) -> Diagnostic {
        let (message, label) = match self {
            Self::ProviderBlockInStrategy => return provider_block_in_strategy(keyword, span),
            Self::VerbInStrategy => (
                format!(
                    "`{keyword}` block in a schema 2.0.0 strategy: a desired-state strategy \
                     declares end state, never actions, calls or templates"
                ),
                "declare the end state with a `position` instead",
            ),
            Self::NotInStrategy | Self::NotInProvider => (
                format!("`{keyword}` block is not allowed in {}", file.describe()),
                "not allowed at the top of this file",
            ),
            Self::Unknown => (
                format!("unknown top-level block `{keyword}` in {}", file.describe()),
                "not a block keyword here",
            ),
        };
        Diagnostic::new(self.diag_code(), message)
            .with_span(span)
            .with_label(DiagnosticLabel {
                span,
                message: label.to_owned(),
                is_primary: true,
            })
            .with_help(file.top_level_help())
    }
}

/// How many labels a block kind takes (`E1209` on a mismatch, design §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LabelArity {
    /// `scope { ... }`
    Zero,
    /// `account "<name>" { ... }`
    One,
    /// `policy "<kind>" "<name>" { ... }`, `object "<kind>" "<name>" { ... }`
    Two,
    /// `action "<kind>" { ... }`, or `action "update" "<attribute>" { ... }`
    TransitionKind,
}

impl LabelArity {
    /// How many labels the block takes, given its first label (`action "update" "<attribute>"`
    /// takes two).
    fn expected(self, first_label: Option<&str>) -> usize {
        match self {
            Self::Zero => 0,
            Self::Two => 2,
            Self::TransitionKind if first_label == Some("update") => 2,
            Self::One | Self::TransitionKind => 1,
        }
    }

    /// The block's written form, for the diagnostic.
    fn form(self, keyword: &str, first_label: Option<&str>) -> String {
        match self {
            Self::Zero => format!("{keyword} {{ ... }}"),
            Self::One => format!("{keyword} \"<name>\" {{ ... }}"),
            Self::Two => format!("{keyword} \"<kind>\" \"<name>\" {{ ... }}"),
            Self::TransitionKind if first_label == Some("update") => {
                format!("{keyword} \"update\" \"<attribute>\" {{ ... }}")
            }
            Self::TransitionKind => format!("{keyword} \"<kind>\" {{ ... }}"),
        }
    }
}

/// The label table: how many labels each block kind takes.
const fn label_arity(kind: BlockKind) -> LabelArity {
    match kind {
        BlockKind::Locals
        | BlockKind::Discovery
        | BlockKind::Health
        | BlockKind::Params
        | BlockKind::Facet
        | BlockKind::Compound
        | BlockKind::Trigger
        | BlockKind::Distribute
        | BlockKind::OutflowCap
        | BlockKind::Schema
        | BlockKind::Observe
        | BlockKind::State
        | BlockKind::Discover
        | BlockKind::Import
        | BlockKind::Vars
        | BlockKind::Binds
        | BlockKind::Estimate
        | BlockKind::Valuation
        | BlockKind::Eligibility
        | BlockKind::Twap
        | BlockKind::Batch
        | BlockKind::PerLeg
        | BlockKind::Unknown(_) => LabelArity::Zero,
        BlockKind::Policy | BlockKind::Object => LabelArity::Two,
        BlockKind::Transition => LabelArity::TransitionKind,
        BlockKind::Workspace
        | BlockKind::Portfolio
        | BlockKind::Module
        | BlockKind::Input
        | BlockKind::Var
        | BlockKind::Asset
        | BlockKind::Contract
        | BlockKind::Protocol
        | BlockKind::RiskMandate
        | BlockKind::Read
        | BlockKind::Position
        | BlockKind::Template
        | BlockKind::Use
        | BlockKind::Output
        | BlockKind::Action(_)
        | BlockKind::Account
        | BlockKind::Recipient
        | BlockKind::Resource
        | BlockKind::ReadV2
        | BlockKind::Drift
        | BlockKind::Refuse
        | BlockKind::Call
        | BlockKind::Bound
        | BlockKind::Precondition
        | BlockKind::Gate
        | BlockKind::Quote
        | BlockKind::YieldsDiscovered
        | BlockKind::Verify
        | BlockKind::Settle
        | BlockKind::Interface
        | BlockKind::Deployment
        | BlockKind::Venue
        | BlockKind::Command => LabelArity::One,
    }
}

/// Validates the block tree of a schema 2.0.0 file of kind `file` (design §3.1).
///
/// Checks the blocks the file holds at its top level (`E1200`, `E1201`, `E1211`), every nested
/// block at every level (`E1001` for one its parent does not hold), each block's label count
/// (`E1209`) and stray top-level attributes (`E1001`). A refused block is reported once and not
/// descended into; every independent block is still checked.
pub fn check_block_tree(arena: &AstArena, file: FileKind, diagnostics: &mut DiagnosticEnvelope) {
    report_stray_top_level_attrs(arena, diagnostics);
    for block in arena.blocks(&arena.top_blocks) {
        match file.top_level_verdict(top_level_kind(arena, block, file)) {
            None => check_nested_tree(arena, block, diagnostics),
            Some(refusal) => diagnostics.push(refusal.diagnostic(
                block_keyword(arena, block),
                block.ident_span,
                file,
            )),
        }
    }
}

/// `E1001` for every attribute at the top of a file, outside any block.
pub(crate) fn report_stray_top_level_attrs(arena: &AstArena, diagnostics: &mut DiagnosticEnvelope) {
    for attr in arena.top_attrs.iter().filter_map(|&id| arena.get_attr(id)) {
        let key = arena.resolve(attr.key).unwrap_or("");
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1001,
                format!("unexpected top-level attribute `{key}`; wrap attributes inside a block"),
            )
            .with_span(attr.span),
        );
    }
}

/// The kind a top-level block is judged as. In a schema 2.0.0 strategy a nested-only keyword at
/// the top (`discovery`, `health`, `scope`, ...) is a known block in the wrong place, refused with
/// `E1201` like every other block DD-22 lists; only a word that names no block kind is `E1001`.
fn top_level_kind(arena: &AstArena, block: &BlockNode, file: FileKind) -> BlockKind {
    match (file, block.kind) {
        (FileKind::Strategy, BlockKind::Unknown(_)) => {
            BlockKind::misplaced(block_keyword(arena, block)).unwrap_or(block.kind)
        }
        (FileKind::Strategy | FileKind::Provider, kind) => kind,
    }
}

/// Checks `block`'s labels, then every nested block below it.
fn check_nested_tree(arena: &AstArena, block: &BlockNode, diagnostics: &mut DiagnosticEnvelope) {
    check_label_count(arena, block, diagnostics);
    for child in arena.blocks(arena.child_blocks(block.blocks)) {
        if matches!(child.kind, BlockKind::Unknown(_)) {
            diagnostics.push(unknown_nested_block(arena, block, child));
        } else {
            check_nested_tree(arena, child, diagnostics);
        }
    }
}

fn block_keyword<'a>(arena: &'a AstArena, block: &BlockNode) -> &'a str {
    arena.resolve(block.ident).unwrap_or("<block>")
}

/// `E1211`: a provider block (`interface`, `deployment`, `object`, `resource`, `venue`) in a
/// strategy of either schema.
pub(crate) fn provider_block_in_strategy(keyword: &str, span: SourceSpan) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E1211,
        format!("`{keyword}` is a provider block and is accepted only in a provider module"),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: "provider block in a strategy".to_owned(),
        is_primary: true,
    })
    .with_help("declare it in a provider module (`provider.hcl`) and import that module")
}

fn unknown_nested_block(arena: &AstArena, parent: &BlockNode, child: &BlockNode) -> Diagnostic {
    let keyword = block_keyword(arena, child);
    let parent_keyword = block_keyword(arena, parent);
    let nested: Vec<&str> = parent
        .kind
        .nested_kinds()
        .iter()
        .filter_map(|kind| kind.keyword())
        .collect();
    let help = if nested.is_empty() {
        format!("`{parent_keyword}` holds no nested blocks")
    } else {
        format!("`{parent_keyword}` holds only: {}", nested.join(", "))
    };
    Diagnostic::new(
        DiagCode::E1001,
        format!("unknown block `{keyword}` inside `{parent_keyword}`"),
    )
    .with_span(child.ident_span)
    .with_label(DiagnosticLabel {
        span: child.ident_span,
        message: format!("`{parent_keyword}` does not hold a `{keyword}` block"),
        is_primary: true,
    })
    .with_help(help)
}

/// Emits `E1209` when `block` has more or fewer labels than its kind takes.
fn check_label_count(arena: &AstArena, block: &BlockNode, diagnostics: &mut DiagnosticEnvelope) {
    let labels = arena.labels(block.labels);
    let arity = label_arity(block.kind);
    let first_label = labels.first().and_then(|label| arena.resolve(label.value));
    let expected = arity.expected(first_label);
    if labels.len() == expected {
        return;
    }
    let keyword = block_keyword(arena, block);
    let span = labels
        .get(expected)
        .or_else(|| labels.last())
        .map_or(block.ident_span, |label| label.span);
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E1209,
            format!(
                "`{keyword}` block takes {expected} label{}, found {}",
                if expected == 1 { "" } else { "s" },
                labels.len()
            ),
        )
        .with_span(span)
        .with_label(DiagnosticLabel {
            span,
            message: format!("expected `{}`", arity.form(keyword, first_label)),
            is_primary: true,
        }),
    );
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        BLOCK_SCHEMAS, DEPLOYMENT_ATTRS, FileKind, LabelArity, allowed_attrs_for_block, label_arity,
    };
    use crate::ast::{ALL_KNOWN_KINDS, ActionKind, BlockKind};
    use hpm_domain::{Chain, DiagCode};

    /// The `BLOCK_SCHEMAS` key of a kind; `None` for the aliases documented under their canonical
    /// block (`portfolio`, `var`) and for `params`, which has no row.
    fn schema_key(kind: BlockKind) -> Option<&'static str> {
        match kind {
            BlockKind::Portfolio | BlockKind::Var | BlockKind::Params | BlockKind::Unknown(_) => {
                None
            }
            BlockKind::ReadV2 => Some("observe.read"),
            BlockKind::Call => Some("action.call"),
            other => other.keyword(),
        }
    }

    #[test]
    fn every_block_kind_has_one_schema_row_with_its_attributes() {
        for kind in ALL_KNOWN_KINDS {
            let Some(key) = schema_key(kind) else {
                continue;
            };
            let rows: Vec<_> = BLOCK_SCHEMAS.iter().filter(|row| row.kind == key).collect();
            assert_eq!(rows.len(), 1, "`{key}` needs exactly one BLOCK_SCHEMAS row");
            let row = rows.first().map(|row| row.allowed_attrs);
            assert_eq!(
                row,
                Some(allowed_attrs_for_block(kind)),
                "`{key}`: the docs row and the compiler allowlist differ"
            );
        }
        let keys: BTreeSet<&str> = ALL_KNOWN_KINDS
            .iter()
            .filter_map(|&k| schema_key(k))
            .collect();
        for row in BLOCK_SCHEMAS {
            assert!(
                keys.contains(row.kind),
                "row `{}` names no block kind",
                row.kind
            );
        }
        assert_eq!(
            keys.len(),
            BLOCK_SCHEMAS.len(),
            "BLOCK_SCHEMAS repeats a key"
        );
    }

    #[test]
    fn schema_rows_group_v2_blocks_by_file_kind() {
        let category = |kind: &str| {
            BLOCK_SCHEMAS
                .iter()
                .find(|row| row.kind == kind)
                .map(|row| row.category)
        };
        for kind in [
            "account",
            "recipient",
            "policy",
            "compound",
            "trigger",
            "distribute",
            "outflow_cap",
        ] {
            assert_eq!(category(kind), Some("desired_state"), "`{kind}`");
        }
        for kind in [
            "resource",
            "observe.read",
            "action",
            "action.call",
            "settle",
            "venue",
            "command",
        ] {
            assert_eq!(category(kind), Some("provider"), "`{kind}`");
        }
        assert_eq!(category("read"), Some("top_level"), "schema 1.x read");
        assert_eq!(category("call"), Some("action"), "schema 1.x call");
    }

    #[test]
    fn a_deployment_names_exactly_the_supported_chains() {
        let slugs: BTreeSet<&str> = Chain::ALL.iter().map(|chain| chain.slug()).collect();
        let attrs: BTreeSet<&str> = DEPLOYMENT_ATTRS.iter().copied().collect();
        assert_eq!(attrs, slugs, "one `deployment` attribute per chain slug");
        assert_eq!(attrs.len(), DEPLOYMENT_ATTRS.len(), "no slug twice");
    }

    #[test]
    fn label_table_follows_the_grammar() {
        let cases = [
            (BlockKind::Policy, LabelArity::Two),
            (BlockKind::Object, LabelArity::Two),
            (BlockKind::Transition, LabelArity::TransitionKind),
            (BlockKind::Account, LabelArity::One),
            (BlockKind::Drift, LabelArity::One),
            (BlockKind::Bound, LabelArity::One),
            (BlockKind::Settle, LabelArity::One),
            (BlockKind::Action(ActionKind::Swap), LabelArity::One),
            (BlockKind::Compound, LabelArity::Zero),
            (BlockKind::OutflowCap, LabelArity::Zero),
            (BlockKind::Observe, LabelArity::Zero),
            (BlockKind::Locals, LabelArity::Zero),
            (BlockKind::Health, LabelArity::Zero),
        ];
        for (kind, arity) in cases {
            assert_eq!(label_arity(kind), arity, "{kind:?}");
        }
    }

    #[test]
    fn top_level_verdicts_follow_dd_22_and_the_provider_rule() {
        let code = |file: FileKind, kind: BlockKind| {
            file.top_level_verdict(kind)
                .map(super::TopLevelRefusal::diag_code)
        };
        let unknown = BlockKind::Unknown(hpm_domain::Sym(0));
        let cases = [
            (FileKind::Strategy, BlockKind::Position, None),
            (FileKind::Strategy, BlockKind::Policy, None),
            (
                FileKind::Strategy,
                BlockKind::Action(ActionKind::Call),
                Some(DiagCode::E1200),
            ),
            (FileKind::Strategy, BlockKind::Input, Some(DiagCode::E1201)),
            (
                FileKind::Strategy,
                BlockKind::Discovery,
                Some(DiagCode::E1201),
            ),
            (FileKind::Strategy, BlockKind::Venue, Some(DiagCode::E1211)),
            (FileKind::Strategy, unknown, Some(DiagCode::E1001)),
            (FileKind::Provider, BlockKind::Venue, None),
            (FileKind::Provider, BlockKind::Module, Some(DiagCode::E1211)),
            (FileKind::Provider, unknown, Some(DiagCode::E1001)),
        ];
        for (file, kind, expected) in cases {
            assert_eq!(code(file, kind), expected, "{kind:?} in {file:?}");
        }
    }

    #[test]
    fn the_top_level_help_names_the_blocks_each_file_holds() {
        assert_eq!(
            FileKind::Strategy.top_level_help(),
            "a schema 2.0.0 strategy holds only workspace, account, module, asset, risk_mandate, \
             recipient, locals, position and policy blocks",
            "DD-22"
        );
        assert_eq!(
            FileKind::Provider.top_level_help(),
            "a provider module holds only protocol, contract, interface, deployment, object, \
             resource and venue blocks",
            "design §3.1"
        );
    }
}
