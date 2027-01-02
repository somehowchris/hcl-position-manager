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

#[cold]
#[inline(never)]
fn push_unknown_attribute(
    key: &str,
    key_span: SourceSpan,
    block_label: BlockLabel<'_>,
    allowed: &[&str],
    diagnostics: &mut DiagnosticEnvelope,
) {
    let mut help_cap = "allowed attributes: ".len();
    for (idx, item) in allowed.iter().enumerate() {
        if idx > 0 {
            help_cap = help_cap.saturating_add(2);
        }
        help_cap = help_cap.saturating_add(item.len());
    }
    let mut help = String::with_capacity(help_cap);
    help.push_str("allowed attributes: ");
    for (idx, item) in allowed.iter().enumerate() {
        if idx > 0 {
            help.push_str(", ");
        }
        help.push_str(item);
    }
    diagnostics.push(Diagnostic {
        code: DiagCode::E1002,
        severity: DiagCode::E1002.default_severity(),
        message: format!("unknown attribute `{key}` on {block_label}"),
        primary_span: Some(key_span),
        labels: vec![DiagnosticLabel {
            span: key_span,
            message: format!("attribute `{key}` is not recognized here"),
            is_primary: true,
        }],
        help: Some(help),
        remediations: Vec::new(),
    });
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
    let attr_ids = arena.child_attrs(block.attrs);
    if attr_ids.is_empty() {
        return;
    }
    for &attr_id in attr_ids {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let key = arena.resolve(attr.key).unwrap_or("");
        if !allowed.contains(&key) {
            push_unknown_attribute(key, attr.key_span, block_label, allowed, diagnostics);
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

const STRATEGY_TOP_LEVEL_HELP: &str = "a schema 2.0.0 strategy holds only workspace, account, module, asset, risk_mandate, recipient, locals, position and policy blocks";
const PROVIDER_TOP_LEVEL_HELP: &str = "a provider module holds only protocol, contract, interface, deployment, object, resource and venue blocks";

#[inline]
const fn strategy_top_level_arity(kind: BlockKind) -> Option<LabelArity> {
    match kind {
        BlockKind::Locals => Some(LabelArity::Zero),
        BlockKind::Workspace
        | BlockKind::Account
        | BlockKind::Module
        | BlockKind::Asset
        | BlockKind::RiskMandate
        | BlockKind::Recipient
        | BlockKind::Position => Some(LabelArity::One),
        BlockKind::Policy => Some(LabelArity::Two),
        _ => None,
    }
}

#[inline]
const fn provider_top_level_arity(kind: BlockKind) -> Option<LabelArity> {
    match kind {
        BlockKind::Protocol
        | BlockKind::Contract
        | BlockKind::Interface
        | BlockKind::Deployment
        | BlockKind::Resource
        | BlockKind::Venue => Some(LabelArity::One),
        BlockKind::Object => Some(LabelArity::Two),
        _ => None,
    }
}

#[inline]
const fn is_strategy_top_level(kind: BlockKind) -> bool {
    strategy_top_level_arity(kind).is_some()
}

#[inline]
const fn is_provider_top_level(kind: BlockKind) -> bool {
    provider_top_level_arity(kind).is_some()
}

impl FileKind {
    /// Reader-facing name of the file kind, used in diagnostics.
    const fn describe(self) -> &'static str {
        match self {
            Self::Strategy => "a schema 2.0.0 strategy",
            Self::Provider => "a provider module",
        }
    }

    /// Returns `true` iff this file kind accepts `kind` at top level.
    #[inline]
    const fn accepts_top_level(self, kind: BlockKind) -> bool {
        match self {
            Self::Strategy => is_strategy_top_level(kind),
            Self::Provider => is_provider_top_level(kind),
        }
    }

    /// `None` if this kind of file holds a top-level block of `kind`, else why it refuses it
    /// (design §3.1, §3.6, DD-22).
    #[inline]
    const fn top_level_verdict(self, kind: BlockKind) -> Option<TopLevelRefusal> {
        if self.accepts_top_level(kind) {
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
    #[inline]
    const fn top_level_help(self) -> &'static str {
        match self {
            Self::Strategy => STRATEGY_TOP_LEVEL_HELP,
            Self::Provider => PROVIDER_TOP_LEVEL_HELP,
        }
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
    #[cold]
    #[inline(never)]
    fn diagnostic(self, keyword: &str, span: SourceSpan, file: FileKind) -> Diagnostic {
        let (message, label) = match self {
            Self::ProviderBlockInStrategy => return provider_block_in_strategy(keyword, span),
            Self::VerbInStrategy => {
                const SUFFIX: &str = "` block in a schema 2.0.0 strategy: a desired-state strategy declares end state, never actions, calls or templates";
                let mut msg = String::with_capacity(
                    1usize
                        .saturating_add(keyword.len())
                        .saturating_add(SUFFIX.len()),
                );
                msg.push('`');
                msg.push_str(keyword);
                msg.push_str(SUFFIX);
                (msg, "declare the end state with a `position` instead")
            }
            Self::NotInStrategy | Self::NotInProvider => {
                const MID: &str = "` block is not allowed in ";
                let desc = file.describe();
                let mut msg = String::with_capacity(
                    1usize
                        .saturating_add(keyword.len())
                        .saturating_add(MID.len())
                        .saturating_add(desc.len()),
                );
                msg.push('`');
                msg.push_str(keyword);
                msg.push_str(MID);
                msg.push_str(desc);
                (msg, "not allowed at the top of this file")
            }
            Self::Unknown => {
                const PREFIX: &str = "unknown top-level block `";
                const MID: &str = "` in ";
                let desc = file.describe();
                let mut msg = String::with_capacity(
                    PREFIX
                        .len()
                        .saturating_add(keyword.len())
                        .saturating_add(MID.len())
                        .saturating_add(desc.len()),
                );
                msg.push_str(PREFIX);
                msg.push_str(keyword);
                msg.push_str(MID);
                msg.push_str(desc);
                (msg, "not a block keyword here")
            }
        };
        let code = self.diag_code();
        Diagnostic {
            code,
            severity: code.default_severity(),
            message,
            primary_span: Some(span),
            labels: vec![DiagnosticLabel {
                span,
                message: String::from(label),
                is_primary: true,
            }],
            help: Some(String::from(file.top_level_help())),
            remediations: Vec::new(),
        }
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

    /// Appends the block's written form directly into `out`, avoiding an intermediate allocation.
    fn write_form_into(self, keyword: &str, first_label: Option<&str>, out: &mut String) {
        out.push_str(keyword);
        match self {
            Self::Zero => out.push_str(" { ... }"),
            Self::One => out.push_str(" \"<name>\" { ... }"),
            Self::Two => out.push_str(" \"<kind>\" \"<name>\" { ... }"),
            Self::TransitionKind if first_label == Some("update") => {
                out.push_str(" \"update\" \"<attribute>\" { ... }");
            }
            Self::TransitionKind => out.push_str(" \"<kind>\" { ... }"),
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
    if !arena.top_attrs.is_empty() {
        report_stray_top_level_attrs(arena, diagnostics);
    }
    match file {
        FileKind::Strategy => {
            for &block_id in &arena.top_blocks {
                let Some(block) = arena.get_block(block_id) else {
                    continue;
                };
                if let Some(arity) = strategy_top_level_arity(block.kind) {
                    check_fixed_label_count(arena, block, arity, diagnostics);
                    if block.blocks.len != 0 {
                        check_nested_children(arena, block, diagnostics);
                    }
                } else {
                    push_top_level_refusal(arena, block, FileKind::Strategy, diagnostics);
                }
            }
        }
        FileKind::Provider => {
            for &block_id in &arena.top_blocks {
                let Some(block) = arena.get_block(block_id) else {
                    continue;
                };
                if let Some(arity) = provider_top_level_arity(block.kind) {
                    check_fixed_label_count(arena, block, arity, diagnostics);
                    if block.blocks.len != 0 {
                        check_nested_children(arena, block, diagnostics);
                    }
                } else {
                    push_top_level_refusal(arena, block, FileKind::Provider, diagnostics);
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn push_top_level_refusal(
    arena: &AstArena,
    block: &BlockNode,
    file: FileKind,
    diagnostics: &mut DiagnosticEnvelope,
) {
    if let Some(refusal) = file.top_level_verdict(top_level_kind(arena, block, file)) {
        diagnostics.push(refusal.diagnostic(block_keyword(arena, block), block.ident_span, file));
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

fn check_nested_children(
    arena: &AstArena,
    parent: &BlockNode,
    diagnostics: &mut DiagnosticEnvelope,
) {
    for &child_id in arena.child_blocks(parent.blocks) {
        let Some(child) = arena.get_block(child_id) else {
            continue;
        };
        if matches!(child.kind, BlockKind::Unknown(_)) {
            push_unknown_nested_block(arena, parent, child, diagnostics);
        } else {
            check_label_count(arena, child, diagnostics);
            if child.blocks.len != 0 {
                check_nested_children(arena, child, diagnostics);
            }
        }
    }
}

fn block_keyword<'a>(arena: &'a AstArena, block: &BlockNode) -> &'a str {
    arena.resolve(block.ident).unwrap_or("<block>")
}

/// `E1211`: a provider block (`interface`, `deployment`, `object`, `resource`, `venue`) in a
/// strategy of either schema.
pub(crate) fn provider_block_in_strategy(keyword: &str, span: SourceSpan) -> Diagnostic {
    const SUFFIX: &str = "` is a provider block and is accepted only in a provider module";
    let mut message = String::with_capacity(
        1usize
            .saturating_add(keyword.len())
            .saturating_add(SUFFIX.len()),
    );
    message.push('`');
    message.push_str(keyword);
    message.push_str(SUFFIX);
    Diagnostic {
        code: DiagCode::E1211,
        severity: DiagCode::E1211.default_severity(),
        message,
        primary_span: Some(span),
        labels: vec![DiagnosticLabel {
            span,
            message: String::from("provider block in a strategy"),
            is_primary: true,
        }],
        help: Some(String::from(
            "declare it in a provider module (`provider.hcl`) and import that module",
        )),
        remediations: Vec::new(),
    }
}

#[cold]
#[inline(never)]
fn push_unknown_nested_block(
    arena: &AstArena,
    parent: &BlockNode,
    child: &BlockNode,
    diagnostics: &mut DiagnosticEnvelope,
) {
    diagnostics.push(unknown_nested_block(arena, parent, child));
}

#[cold]
#[inline(never)]
fn unknown_nested_block(arena: &AstArena, parent: &BlockNode, child: &BlockNode) -> Diagnostic {
    let keyword = block_keyword(arena, child);
    let parent_keyword = block_keyword(arena, parent);
    let nested_kinds = parent.kind.nested_kinds();

    let help = if nested_kinds.is_empty() {
        const NO_NESTED: &str = "` holds no nested blocks";
        let mut h = String::with_capacity(
            1usize
                .saturating_add(parent_keyword.len())
                .saturating_add(NO_NESTED.len()),
        );
        h.push('`');
        h.push_str(parent_keyword);
        h.push_str(NO_NESTED);
        h
    } else {
        let mut cap = parent_keyword.len().saturating_add(24);
        for kind in nested_kinds {
            if let Some(kw) = kind.keyword() {
                cap = cap.saturating_add(kw.len()).saturating_add(2);
            }
        }
        let mut h = String::with_capacity(cap);
        h.push('`');
        h.push_str(parent_keyword);
        let mut any_nested = false;
        for kind in nested_kinds {
            let Some(kw) = kind.keyword() else {
                continue;
            };
            if any_nested {
                h.push_str(", ");
            } else {
                h.push_str("` holds only: ");
                any_nested = true;
            }
            h.push_str(kw);
        }
        if !any_nested {
            h.push_str("` holds no nested blocks");
        }
        h
    };

    let mut message = String::with_capacity(
        26usize
            .saturating_add(keyword.len())
            .saturating_add(parent_keyword.len()),
    );
    message.push_str("unknown block `");
    message.push_str(keyword);
    message.push_str("` inside `");
    message.push_str(parent_keyword);
    message.push('`');

    let mut label = String::with_capacity(
        28usize
            .saturating_add(parent_keyword.len())
            .saturating_add(keyword.len()),
    );
    label.push('`');
    label.push_str(parent_keyword);
    label.push_str("` does not hold a `");
    label.push_str(keyword);
    label.push_str("` block");

    Diagnostic {
        code: DiagCode::E1001,
        severity: DiagCode::E1001.default_severity(),
        message,
        primary_span: Some(child.ident_span),
        labels: vec![DiagnosticLabel {
            span: child.ident_span,
            message: label,
            is_primary: true,
        }],
        help: Some(help),
        remediations: Vec::new(),
    }
}

fn push_usize_decimal(mut val: usize, out: &mut String) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        let digit = u8::try_from(val.checked_rem(10).unwrap_or(0)).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        val = val.checked_div(10).unwrap_or(0);
        if val == 0 {
            break;
        }
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(text) = core::str::from_utf8(slice)
    {
        out.push_str(text);
    }
}

/// Fast path for blocks whose [`LabelArity`] is known not to be [`LabelArity::TransitionKind`].
#[inline]
fn check_fixed_label_count(
    arena: &AstArena,
    block: &BlockNode,
    arity: LabelArity,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let expected: usize = match arity {
        LabelArity::Zero => 0,
        LabelArity::One | LabelArity::TransitionKind => 1,
        LabelArity::Two => 2,
    };
    let actual_len = if block.labels.len == 0 {
        0
    } else {
        arena.labels(block.labels).len()
    };
    if actual_len != expected {
        let labels = arena.labels(block.labels);
        push_label_count_error(arena, block, labels, arity, None, expected, diagnostics);
    }
}

/// Emits `E1209` when `block` has more or fewer labels than its kind takes.
#[inline]
fn check_label_count(arena: &AstArena, block: &BlockNode, diagnostics: &mut DiagnosticEnvelope) {
    let arity = label_arity(block.kind);
    if arity == LabelArity::TransitionKind {
        let labels = arena.labels(block.labels);
        let first_label = labels.first().and_then(|label| arena.resolve(label.value));
        let expected = arity.expected(first_label);
        if labels.len() != expected {
            push_label_count_error(
                arena,
                block,
                labels,
                arity,
                first_label,
                expected,
                diagnostics,
            );
        }
        return;
    }
    check_fixed_label_count(arena, block, arity, diagnostics);
}

#[cold]
#[inline(never)]
fn push_label_count_error(
    arena: &AstArena,
    block: &BlockNode,
    labels: &[crate::ast::LabelNode],
    arity: LabelArity,
    first_label: Option<&str>,
    expected: usize,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let keyword = block_keyword(arena, block);
    let span = labels
        .get(expected)
        .or_else(|| labels.last())
        .map_or(block.ident_span, |label| label.span);
    let mut message = String::with_capacity(keyword.len().saturating_add(40));
    message.push('`');
    message.push_str(keyword);
    message.push_str("` block takes ");
    push_usize_decimal(expected, &mut message);
    if expected == 1 {
        message.push_str(" label, found ");
    } else {
        message.push_str(" labels, found ");
    }
    push_usize_decimal(labels.len(), &mut message);

    let mut label_msg = String::with_capacity(keyword.len().saturating_add(44));
    label_msg.push_str("expected `");
    arity.write_form_into(keyword, first_label, &mut label_msg);
    label_msg.push('`');

    diagnostics.push(Diagnostic {
        code: DiagCode::E1209,
        severity: DiagCode::E1209.default_severity(),
        message,
        primary_span: Some(span),
        labels: vec![DiagnosticLabel {
            span,
            message: label_msg,
            is_primary: true,
        }],
        help: None,
        remediations: Vec::new(),
    });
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

/// Decodes 8 ASCII hex bytes into 4 output bytes via pure branchless SWAR bit-parallel math,
/// accumulating any non-hex / non-ASCII lane error bits into `invalid`.
#[inline]
const fn decode_hex_chunk8_swar(chunk: [u8; 8], invalid: &mut u64) -> [u8; 4] {
    const M80: u64 = 0x8080_8080_8080_8080;
    const M20: u64 = 0x2020_2020_2020_2020;
    const M0F: u64 = 0x0F0F_0F0F_0F0F_0F0F;
    const M50: u64 = 0x5050_5050_5050_5050;
    const M46: u64 = 0x4646_4646_4646_4646;
    const M1F: u64 = 0x1F1F_1F1F_1F1F_1F1F;
    const M19: u64 = 0x1919_1919_1919_1919;

    let w = u64::from_le_bytes(chunk);
    let w7 = w & !M80;
    let is_digit = (w7.wrapping_add(M50) & !w7.wrapping_add(M46)) & M80;
    let lower = w7 | M20;
    let is_alpha = (lower.wrapping_add(M1F) & !lower.wrapping_add(M19)) & M80;
    *invalid |= (w & M80) | ((is_digit | is_alpha) ^ M80);

    let nibbles = (w & M0F)
        .wrapping_add(is_alpha >> 4)
        .wrapping_add(is_alpha >> 7);
    let p0 = ((nibbles & 0x00FF_00FF_00FF_00FF) << 4) | ((nibbles >> 8) & 0x00FF_00FF_00FF_00FF);
    let p1 = (p0 | (p0 >> 8)) & 0x0000_FFFF_0000_FFFF;
    let [b0, b1, b2, b3, ..] = (p1 | (p1 >> 16)).to_le_bytes();
    [b0, b1, b2, b3]
}

#[inline]
fn decode_hex_b256(hex_body: &str) -> Option<B256> {
    let bytes = hex_body.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut invalid = 0u64;
    let (src_chunks, _) = bytes.as_chunks::<8>();
    let (dst_chunks, _) = out.as_chunks_mut::<4>();
    for (dst, &src) in dst_chunks.iter_mut().zip(src_chunks) {
        *dst = decode_hex_chunk8_swar(src, &mut invalid);
    }
    (invalid == 0).then(|| B256::from(out))
}

#[inline]
fn decode_hex_selector(hex_body: &str) -> Option<[u8; 4]> {
    let (&chunk, _) = hex_body.as_bytes().split_first_chunk::<8>()?;
    if hex_body.len() != 8 {
        return None;
    }
    let mut invalid = 0u64;
    let out = decode_hex_chunk8_swar(chunk, &mut invalid);
    (invalid == 0).then_some(out)
}

#[cold]
#[inline(never)]
fn push_invalid_b256(
    raw: &str,
    field: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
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
}

#[cold]
#[inline(never)]
fn push_invalid_selector(raw: &str, span: SourceSpan, diagnostics: &mut DiagnosticEnvelope) {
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
}

/// Parses a 32-byte `0x`-prefixed or `keccak256:0x`-prefixed hex digest.
#[inline]
pub(crate) fn parse_b256_literal(
    raw: &str,
    field: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<B256> {
    let hex_body = match raw.len() {
        66 => raw.strip_prefix("0x"),
        64 => Some(raw),
        76 => raw.strip_prefix("keccak256:0x"),
        74 => raw.strip_prefix("keccak256:"),
        73 => raw.strip_prefix("sha256:0x"),
        71 => raw.strip_prefix("sha256:"),
        _ => None,
    };
    if let Some(body) = hex_body
        && let Some(out) = decode_hex_b256(body)
    {
        return Some(out);
    }
    push_invalid_b256(raw, field, span, diagnostics);
    None
}

/// Parses a 4-byte `0x`-prefixed function selector.
#[inline]
pub(crate) fn parse_selector_literal(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<[u8; 4]> {
    let hex_body = match raw.len() {
        10 => raw.strip_prefix("0x"),
        8 => Some(raw),
        _ => None,
    };
    if let Some(body) = hex_body
        && let Some(out) = decode_hex_selector(body)
    {
        return Some(out);
    }
    push_invalid_selector(raw, span, diagnostics);
    None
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

const TAG_EMPTY_SLOT: u8 = u8::MAX;
const TAG_MAX_LEN: usize = 28;

#[derive(Clone, Copy)]
#[repr(align(32))]
struct TagRecord<T: Copy> {
    /// For `len >= 8`: bytes `0..8`; for `len in 4..=7`: `head4` (lo) and `tail4` (hi).
    w0: u64,
    /// For `len >= 8`: bytes `len-8..len`; `0` for `len < 8`.
    w1: u64,
    /// For `len > 16`: bytes `8..16`; `0` otherwise.
    w2: u64,
    /// For `len > 16`: bytes `len-12..len-8` (with `w0`/`w1`/`w2`, covers every byte of `4..=28`).
    w3: u32,
    len: u8,
    val: T,
}

impl<T: Copy> TagRecord<T> {
    const fn from_tag(tag: &str, val: T) -> Self {
        let bytes = tag.as_bytes();
        let len = bytes.len();
        let [len_u8, ..] = len.to_le_bytes();
        if let (Some((f8, _)), Some((_, l8))) = (
            bytes.split_first_chunk::<8>(),
            bytes.split_last_chunk::<8>(),
        ) {
            let w0 = u64::from_ne_bytes(*f8);
            let w1 = u64::from_ne_bytes(*l8);
            let (w2, w3) = if len > 16 {
                let m8 = if let Some((_, tail)) = bytes.split_at_checked(8)
                    && let Some((chunk, _)) = tail.split_first_chunk::<8>()
                {
                    u64::from_ne_bytes(*chunk)
                } else {
                    0
                };
                let m4 = if let Some((_, tail)) = bytes.split_at_checked(len.saturating_sub(12))
                    && let Some((chunk, _)) = tail.split_first_chunk::<4>()
                {
                    u32::from_ne_bytes(*chunk)
                } else {
                    0
                };
                (m8, m4)
            } else {
                (0, 0)
            };
            return Self {
                w0,
                w1,
                w2,
                w3,
                len: len_u8,
                val,
            };
        }
        if let (Some((h4, _)), Some((_, t4))) = (
            bytes.split_first_chunk::<4>(),
            bytes.split_last_chunk::<4>(),
        ) {
            let w0 = u64::from_le_bytes([h4[0], h4[1], h4[2], h4[3], t4[0], t4[1], t4[2], t4[3]]);
            return Self {
                w0,
                w1: 0,
                w2: 0,
                w3: 0,
                len: len_u8,
                val,
            };
        }
        Self {
            w0: 0,
            w1: 0,
            w2: 0,
            w3: 0,
            len: len_u8,
            val,
        }
    }

    #[inline]
    fn matches(&self, bytes: &[u8], head4: u32, tail4: u32) -> bool {
        let len = bytes.len();
        if len != usize::from(self.len) {
            return false;
        }
        if let (Some((f8, _)), Some((_, l8))) = (
            bytes.split_first_chunk::<8>(),
            bytes.split_last_chunk::<8>(),
        ) {
            let mut diff =
                (u64::from_ne_bytes(*f8) ^ self.w0) | (u64::from_ne_bytes(*l8) ^ self.w1);
            if len > 16 {
                let Some((_, t8)) = bytes.split_at_checked(8) else {
                    return false;
                };
                let Some((m8, _)) = t8.split_first_chunk::<8>() else {
                    return false;
                };
                let Some((_, t12)) = bytes.split_at_checked(len.saturating_sub(12)) else {
                    return false;
                };
                let Some((m4, _)) = t12.split_first_chunk::<4>() else {
                    return false;
                };
                diff |= (u64::from_ne_bytes(*m8) ^ self.w2)
                    | u64::from(u32::from_ne_bytes(*m4) ^ self.w3);
            }
            return diff == 0;
        }
        self.w0 == (u64::from(head4) | (u64::from(tail4) << 32))
    }
}

#[inline]
const fn ph_slot_u8(head4: u32, tail4: u32, len: usize, mult: u32, shift: u32) -> u8 {
    let [len_b, ..] = len.to_le_bytes();
    let len_u32 = u32::from_le_bytes([len_b, 0, 0, 0]);
    let key = head4 ^ tail4 ^ len_u32.wrapping_mul(0x9E37_79B1);
    let [slot, ..] = (key.wrapping_mul(mult) >> shift).to_le_bytes();
    slot
}

const fn const_u8_to_usize(v: u8) -> usize {
    let mut out: usize = 0;
    let mut bit: u32 = 0;
    while bit < 8 {
        if (v & (1u8 << bit)) != 0 {
            out |= 1usize << bit;
        }
        bit = bit.saturating_add(1);
    }
    out
}

const fn build_tag_records<const N: usize, T: Copy>(
    pairs: &[(&str, T); N],
    placeholder: T,
) -> [TagRecord<T>; N] {
    let mut out = [TagRecord {
        w0: 0,
        w1: 0,
        w2: 0,
        w3: 0,
        len: 0,
        val: placeholder,
    }; N];
    let mut i: usize = 0;
    while i < N {
        if let Some((_, rest)) = pairs.split_at_checked(i)
            && let [(tag, val), ..] = rest
            && let Some((_, dst_rest)) = out.split_at_mut_checked(i)
            && let [dst, ..] = dst_rest
        {
            *dst = TagRecord::from_tag(tag, *val);
        }
        i = i.saturating_add(1);
    }
    out
}

const fn build_tag_lut<const N: usize, const S: usize, T: Copy>(
    pairs: &[(&str, T); N],
    mult: u32,
    shift: u32,
) -> [u8; S] {
    let mut lut = [TAG_EMPTY_SLOT; S];
    let mut i: usize = 0;
    while i < N {
        if let Some((_, rest)) = pairs.split_at_checked(i)
            && let [(tag, _), ..] = rest
        {
            let b = tag.as_bytes();
            assert!(
                b.len() >= 4 && b.len() <= TAG_MAX_LEN,
                "tag len out of bounds"
            );
            if let (Some((h4, _)), Some((_, t4))) =
                (b.split_first_chunk::<4>(), b.split_last_chunk::<4>())
            {
                let slot = const_u8_to_usize(ph_slot_u8(
                    u32::from_le_bytes(*h4),
                    u32::from_le_bytes(*t4),
                    b.len(),
                    mult,
                    shift,
                ));
                if let Some((_, dst_rest)) = lut.split_at_mut_checked(slot)
                    && let [dst, ..] = dst_rest
                {
                    assert!(*dst == TAG_EMPTY_SLOT, "perfect hash LUT collision");
                    let [idx_u8, ..] = i.to_le_bytes();
                    *dst = idx_u8;
                }
            }
        }
        i = i.saturating_add(1);
    }
    lut
}

#[inline]
fn lookup_tag<const N: usize, const S: usize, T: Copy>(
    raw: &str,
    lut: &[u8; S],
    records: &[TagRecord<T>; N],
    mult: u32,
    shift: u32,
    max_len: usize,
) -> Option<T> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    if let (Some((head4, _)), Some((_, tail4))) = (
        bytes.split_first_chunk::<4>(),
        bytes.split_last_chunk::<4>(),
    ) && len <= max_len
    {
        let h4 = u32::from_le_bytes(*head4);
        let t4 = u32::from_le_bytes(*tail4);
        let slot = usize::from(ph_slot_u8(h4, t4, len, mult, shift));
        if let Some(&idx) = lut.get(slot)
            && let Some(rec) = records.get(usize::from(idx))
            && rec.matches(bytes, h4, t4)
        {
            return Some(rec.val);
        }
    }
    None
}

const RECEIPT_TAG_PAIRS: [(&str, ReceiptStandard); 13] = [
    ("native", ReceiptStandard::Native),
    ("erc20", ReceiptStandard::Erc20Fungible),
    ("erc20_fungible", ReceiptStandard::Erc20Fungible),
    ("erc4626", ReceiptStandard::Erc4626Share),
    ("erc4626_share", ReceiptStandard::Erc4626Share),
    ("erc721", ReceiptStandard::Erc721Nft),
    ("erc721_nft", ReceiptStandard::Erc721Nft),
    ("erc6909", ReceiptStandard::Erc6909),
    ("rebasing", ReceiptStandard::RebasingToken),
    ("rebasing_token", ReceiptStandard::RebasingToken),
    ("debt", ReceiptStandard::DebtToken),
    ("debt_token", ReceiptStandard::DebtToken),
    ("bridge_intent", ReceiptStandard::BridgeIntent),
];
const RECEIPT_HASH_MULT: u32 = 0x28b7_bc6f;
const RECEIPT_HASH_SHIFT: u32 = 27;
const RECEIPT_TAG_RECORDS: [TagRecord<ReceiptStandard>; 13] =
    build_tag_records(&RECEIPT_TAG_PAIRS, ReceiptStandard::Native);
const RECEIPT_TAG_LUT: [u8; 32] =
    build_tag_lut(&RECEIPT_TAG_PAIRS, RECEIPT_HASH_MULT, RECEIPT_HASH_SHIFT);

#[cold]
#[inline(never)]
fn push_unknown_receipt_standard(
    other: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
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
}

/// Parses a `receipt_standard` string into [`ReceiptStandard`].
#[inline]
pub(crate) fn parse_receipt_standard(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ReceiptStandard> {
    if let Some(parsed) = lookup_tag(
        raw,
        &RECEIPT_TAG_LUT,
        &RECEIPT_TAG_RECORDS,
        RECEIPT_HASH_MULT,
        RECEIPT_HASH_SHIFT,
        14,
    ) {
        return Some(parsed);
    }
    push_unknown_receipt_standard(raw, span, diagnostics);
    None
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

const ARCHETYPE_TAG_PAIRS: [(&str, ProtocolArchetype); 71] = [
    ("wrapped_native", ProtocolArchetype::WrappedNative),
    ("erc20_wrap", ProtocolArchetype::WrappedNative),
    ("erc4626_vault", ProtocolArchetype::Erc4626Vault),
    ("erc4626", ProtocolArchetype::Erc4626Vault),
    (
        "auto_compounder_vault",
        ProtocolArchetype::AutoCompounderVault,
    ),
    ("beefy_v7", ProtocolArchetype::AutoCompounderVault),
    (
        "cowcentrated_clm_vault",
        ProtocolArchetype::CowcentratedClmVault,
    ),
    ("clm_wrapper", ProtocolArchetype::CowcentratedClmVault),
    (
        "cowcentrated_clm_strategy",
        ProtocolArchetype::CowcentratedClmStrategy,
    ),
    (
        "constant_product_amm",
        ProtocolArchetype::ConstantProductAmm,
    ),
    ("uniswap_v2", ProtocolArchetype::ConstantProductAmm),
    (
        "constant_product_amm_pool",
        ProtocolArchetype::ConstantProductAmmPool,
    ),
    ("solidly_amm", ProtocolArchetype::SolidlyAmm),
    ("solidly_dex", ProtocolArchetype::SolidlyAmm),
    ("solidly_amm_pool", ProtocolArchetype::SolidlyAmmPool),
    (
        "solidly_factory_registry",
        ProtocolArchetype::SolidlyFactoryRegistry,
    ),
    ("clmm_v3", ProtocolArchetype::ClmmV3),
    ("clmm_dex", ProtocolArchetype::ClmmV3),
    ("clmm_v3_pool", ProtocolArchetype::ClmmV3Pool),
    ("clmm_solidly", ProtocolArchetype::ClmmSolidly),
    ("clmm_solidly_pool", ProtocolArchetype::ClmmSolidlyPool),
    ("singleton_hook_amm", ProtocolArchetype::SingletonHookAmm),
    ("uniswap_v4", ProtocolArchetype::SingletonHookAmm),
    ("stableswap_ng", ProtocolArchetype::StableSwapNg),
    ("stableswap_dex", ProtocolArchetype::StableSwapNg),
    ("stableswap_ng_pool", ProtocolArchetype::StableSwapNgPool),
    ("cryptoswap_amm", ProtocolArchetype::CryptoSwapAmm),
    ("singleton_vault_amm", ProtocolArchetype::SingletonVaultAmm),
    ("weighted_dex", ProtocolArchetype::SingletonVaultAmm),
    ("universal_router", ProtocolArchetype::UniversalRouter),
    ("lending_pool", ProtocolArchetype::LendingPool),
    ("lending_aave", ProtocolArchetype::LendingPool),
    (
        "lending_liquidity_hub",
        ProtocolArchetype::LendingLiquidityHub,
    ),
    ("lending_spoke", ProtocolArchetype::LendingSpoke),
    ("lending_registry", ProtocolArchetype::LendingRegistry),
    (
        "lending_data_provider",
        ProtocolArchetype::LendingDataProvider,
    ),
    ("compound_v2_lending", ProtocolArchetype::CompoundV2Lending),
    ("lending_compound", ProtocolArchetype::CompoundV2Lending),
    ("compound_v2_mtoken", ProtocolArchetype::CompoundV2MToken),
    ("compound_v3_comet", ProtocolArchetype::CompoundV3Comet),
    ("singleton_lending", ProtocolArchetype::SingletonLending),
    ("lending_isolated", ProtocolArchetype::SingletonLending),
    ("vault_lending", ProtocolArchetype::VaultLending),
    (
        "yield_tokenization_router",
        ProtocolArchetype::YieldTokenizationRouter,
    ),
    ("yield_pt_yt", ProtocolArchetype::YieldTokenizationRouter),
    (
        "yield_tokenization_factory",
        ProtocolArchetype::YieldTokenizationFactory,
    ),
    (
        "yield_tokenization_market",
        ProtocolArchetype::YieldTokenizationMarket,
    ),
    ("standardized_yield", ProtocolArchetype::StandardizedYield),
    ("principal_token", ProtocolArchetype::PrincipalToken),
    ("yield_token", ProtocolArchetype::YieldToken),
    ("liquid_staking", ProtocolArchetype::LiquidStaking),
    (
        "makina_machine_vault",
        ProtocolArchetype::MakinaMachineVault,
    ),
    ("makina_machine", ProtocolArchetype::MakinaMachineVault),
    ("makina_caliber_vm", ProtocolArchetype::MakinaCaliberVM),
    ("makina_periphery", ProtocolArchetype::MakinaPeriphery),
    ("makina_registry", ProtocolArchetype::MakinaRegistry),
    (
        "makina_security_module",
        ProtocolArchetype::MakinaSecurityModule,
    ),
    ("ve33_gauge_voter", ProtocolArchetype::Ve33GaugeVoter),
    ("ve33_gauge", ProtocolArchetype::Ve33Gauge),
    ("gauge_booster", ProtocolArchetype::Ve33Gauge),
    (
        "incentive_distributor",
        ProtocolArchetype::IncentiveDistributor,
    ),
    ("price_oracle", ProtocolArchetype::PriceOracle),
    ("execution_batcher", ProtocolArchetype::ExecutionBatcher),
    ("allowance_router", ProtocolArchetype::AllowanceRouter),
    ("intent_bridge", ProtocolArchetype::IntentBridge),
    ("burn_mint_bridge", ProtocolArchetype::BurnMintBridge),
    (
        "oft_liquidity_bridge",
        ProtocolArchetype::OftLiquidityBridge,
    ),
    ("messaging_bridge", ProtocolArchetype::MessagingBridge),
    ("clearing_bridge", ProtocolArchetype::ClearingBridge),
    ("solver_bridge", ProtocolArchetype::SolverBridge),
    (
        "native_rollup_bridge",
        ProtocolArchetype::NativeRollupBridge,
    ),
];
const ARCHETYPE_HASH_MULT: u32 = 0x343d_2079;
const ARCHETYPE_HASH_SHIFT: u32 = 24;
const ARCHETYPE_TAG_RECORDS: [TagRecord<ProtocolArchetype>; 71] =
    build_tag_records(&ARCHETYPE_TAG_PAIRS, ProtocolArchetype::WrappedNative);
const ARCHETYPE_TAG_LUT: [u8; 256] = build_tag_lut(
    &ARCHETYPE_TAG_PAIRS,
    ARCHETYPE_HASH_MULT,
    ARCHETYPE_HASH_SHIFT,
);

#[cold]
#[inline(never)]
fn push_unknown_protocol_archetype(
    other: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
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
}

/// Parses an HCL `protocol.archetype` string into [`ProtocolArchetype`].
#[inline]
pub(crate) fn parse_protocol_archetype(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProtocolArchetype> {
    if let Some(parsed) = lookup_tag(
        raw,
        &ARCHETYPE_TAG_LUT,
        &ARCHETYPE_TAG_RECORDS,
        ARCHETYPE_HASH_MULT,
        ARCHETYPE_HASH_SHIFT,
        26,
    ) {
        return Some(parsed);
    }
    if raw.as_bytes() == b"lst" {
        return Some(ProtocolArchetype::LiquidStaking);
    }
    push_unknown_protocol_archetype(raw, span, diagnostics);
    None
}

const YIELD_TAG_PAIRS: [(&str, YieldComponentKind); 16] = [
    ("principal", YieldComponentKind::Principal),
    ("native_yield", YieldComponentKind::NativeYield),
    ("vault_compounding", YieldComponentKind::NativeYield),
    ("staking_yield", YieldComponentKind::NativeYield),
    ("fixed_yield", YieldComponentKind::NativeYield),
    ("swap_fees", YieldComponentKind::SwapFees),
    ("trading_fees", YieldComponentKind::SwapFees),
    (
        "incentive_emissions",
        YieldComponentKind::IncentiveEmissions,
    ),
    ("emissions", YieldComponentKind::IncentiveEmissions),
    (
        "borrow_interest_paid",
        YieldComponentKind::BorrowInterestPaid,
    ),
    ("borrow_interest", YieldComponentKind::BorrowInterestPaid),
    ("protocol_fees_paid", YieldComponentKind::ProtocolFeesPaid),
    ("protocol_fees", YieldComponentKind::ProtocolFeesPaid),
    ("gas_fees_paid", YieldComponentKind::GasFeesPaid),
    ("gas_fees", YieldComponentKind::GasFeesPaid),
    ("price_move_and_il", YieldComponentKind::PriceMoveAndIl),
];
const YIELD_HASH_MULT: u32 = 0x3a5a_1869;
const YIELD_HASH_SHIFT: u32 = 27;
const YIELD_TAG_RECORDS: [TagRecord<YieldComponentKind>; 16] =
    build_tag_records(&YIELD_TAG_PAIRS, YieldComponentKind::Principal);
const YIELD_TAG_LUT: [u8; 32] = build_tag_lut(&YIELD_TAG_PAIRS, YIELD_HASH_MULT, YIELD_HASH_SHIFT);

#[cold]
#[inline(never)]
fn push_unknown_yield_kind(other: &str, span: SourceSpan, diagnostics: &mut DiagnosticEnvelope) {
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
}

/// Parses an HCL `protocol.yield_kinds` item into [`YieldComponentKind`].
#[inline]
pub(crate) fn parse_yield_component_kind(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<YieldComponentKind> {
    if let Some(parsed) = lookup_tag(
        raw,
        &YIELD_TAG_LUT,
        &YIELD_TAG_RECORDS,
        YIELD_HASH_MULT,
        YIELD_HASH_SHIFT,
        20,
    ) {
        return Some(parsed);
    }
    if raw.as_bytes() == b"il" {
        return Some(YieldComponentKind::PriceMoveAndIl);
    }
    push_unknown_yield_kind(raw, span, diagnostics);
    None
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
    fn top_level_arity_helpers_match_label_arity_table() {
        for kind in ALL_KNOWN_KINDS {
            if let Some(arity) = super::strategy_top_level_arity(kind) {
                assert_eq!(arity, label_arity(kind), "strategy {kind:?}");
                assert_ne!(arity, LabelArity::TransitionKind);
            }
            if let Some(arity) = super::provider_top_level_arity(kind) {
                assert_eq!(arity, label_arity(kind), "provider {kind:?}");
                assert_ne!(arity, LabelArity::TransitionKind);
            }
        }
        let mut out = String::new();
        for n in [0usize, 1, 9, 10, 42, 999, 123_456] {
            out.clear();
            super::push_usize_decimal(n, &mut out);
            assert_eq!(out, n.to_string());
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

    #[test]
    fn perfect_hash_parsers_match_all_tags_and_reject_middle_byte_mutations() {
        use super::{
            ARCHETYPE_TAG_PAIRS, RECEIPT_TAG_PAIRS, YIELD_TAG_PAIRS, parse_protocol_archetype,
            parse_receipt_standard, parse_yield_component_kind,
        };
        use hpm_domain::{
            DiagnosticEnvelope, FileId, ProtocolArchetype, SourceSpan, YieldComponentKind,
        };

        let span = SourceSpan::new(FileId(0), 0, 1);
        let mut diag = DiagnosticEnvelope::new();

        for &(tag, expected) in &ARCHETYPE_TAG_PAIRS {
            assert_eq!(
                parse_protocol_archetype(tag, span, &mut diag),
                Some(expected),
                "archetype tag `{tag}`"
            );
            // Mutate every single byte position individually to verify full-length equality.
            for idx in 0..tag.len() {
                let mut mutated = tag.as_bytes().to_vec();
                if let Some(b) = mutated.get_mut(idx) {
                    *b = if *b == b'z' { b'y' } else { b'z' };
                }
                let bad = String::from_utf8(mutated).unwrap_or_default();
                if !ARCHETYPE_TAG_PAIRS.iter().any(|&(t, _)| t == bad) && bad != "lst" {
                    let before = diag.diagnostics.len();
                    assert!(
                        parse_protocol_archetype(&bad, span, &mut diag).is_none(),
                        "mutated archetype `{bad}` (from `{tag}` idx {idx}) must fail"
                    );
                    assert_eq!(diag.diagnostics.len(), before.saturating_add(1));
                }
            }
        }
        assert_eq!(
            parse_protocol_archetype("lst", span, &mut diag),
            Some(ProtocolArchetype::LiquidStaking)
        );
        assert!(parse_protocol_archetype("lsx", span, &mut diag).is_none());

        for &(tag, expected) in &YIELD_TAG_PAIRS {
            assert_eq!(
                parse_yield_component_kind(tag, span, &mut diag),
                Some(expected),
                "yield tag `{tag}`"
            );
        }
        assert_eq!(
            parse_yield_component_kind("il", span, &mut diag),
            Some(YieldComponentKind::PriceMoveAndIl)
        );
        assert!(parse_yield_component_kind("ix", span, &mut diag).is_none());

        for &(tag, expected) in &RECEIPT_TAG_PAIRS {
            assert_eq!(
                parse_receipt_standard(tag, span, &mut diag),
                Some(expected),
                "receipt tag `{tag}`"
            );
        }
        assert!(parse_receipt_standard("erc9999", span, &mut diag).is_none());
    }

    #[test]
    fn swar_hex_decoders_match_hex_crate_across_all_byte_values_and_prefixes() {
        use super::{decode_hex_chunk8_swar, parse_b256_literal, parse_selector_literal};
        use alloy_primitives::B256;
        use hpm_domain::{DiagnosticEnvelope, FileId, SourceSpan};

        // Exhaustively verify every byte value 0..=255 in every lane 0..8.
        for pos in 0..8 {
            for b in 0u8..=u8::MAX {
                let mut arr = *b"01234567";
                if let Some(slot) = arr.get_mut(pos) {
                    *slot = b;
                }
                let mut invalid = 0u64;
                let got = decode_hex_chunk8_swar(arr, &mut invalid);
                let mut ref_out = [0u8; 4];
                let ref_ok = hex::decode_to_slice(arr, &mut ref_out).is_ok();
                assert_eq!(invalid == 0, ref_ok, "lane={pos} byte={b:#x}");
                if ref_ok {
                    assert_eq!(got, ref_out, "lane={pos} byte={b:#x}");
                }
            }
        }

        let span = SourceSpan::new(FileId(0), 0, 1);
        let mut diag = DiagnosticEnvelope::new();
        let body = "0123456789abcdefABCDEF0123456789fedcba9876543210FEDCBA9876543210";
        let mut expected_bytes = [0u8; 32];
        assert!(hex::decode_to_slice(body, &mut expected_bytes).is_ok());
        let expected = B256::from(expected_bytes);

        for prefix in [
            "",
            "0x",
            "sha256:",
            "sha256:0x",
            "keccak256:",
            "keccak256:0x",
        ] {
            let full = format!("{prefix}{body}");
            assert_eq!(
                parse_b256_literal(&full, "codehash", span, &mut diag),
                Some(expected),
                "prefix `{prefix}`"
            );
        }
        let non_ascii = format!(
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd{}",
            char::from(0xE9u8)
        );
        for bad in [
            "0x1234",
            "md5:0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
            non_ascii.as_str(),
        ] {
            assert!(
                parse_b256_literal(bad, "codehash", span, &mut diag).is_none(),
                "invalid b256 `{bad}` must fail"
            );
        }
        assert_eq!(
            parse_selector_literal("0x70a08231", span, &mut diag),
            Some([0x70, 0xa0, 0x82, 0x31])
        );
        assert_eq!(
            parse_selector_literal("A9059cBb", span, &mut diag),
            Some([0xa9, 0x05, 0x9c, 0xbb])
        );
        assert!(parse_selector_literal("0x70a0823", span, &mut diag).is_none());
        assert!(parse_selector_literal("0x70a0823g", span, &mut diag).is_none());
    }
}
