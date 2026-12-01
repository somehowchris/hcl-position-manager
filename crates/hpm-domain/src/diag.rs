//! Stable diagnostic code registry (`E0xxx..E8xxx`, `W2xxx`, `W3xxx`, `W6xxx`), structured
//! diagnostics, and machine-applicable text remediations (`SPEC-01 §8.3`).

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::dto::SCHEMA_VERSION;
use crate::source::SourceSpan;

/// Diagnostic severity level.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-level diagnostic severity ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Blocks compilation, planning, or execution.
    Error,
    /// Non-blocking warning (promoted to failure under `--strict`).
    Warning,
    /// Supplemental informational note.
    Note,
}

/// Stable append-only diagnostic codes across all compiler, runtime, simulation, and CLI stages.
///
/// The derived `Ord` is registry (declaration) order: the schema 1.x codes in numeric order, then
/// the schema 2.0.0 codes. [`DiagnosticEnvelope::sort_canonical`] orders by code number instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DiagCode {
    // === E0xxx: Parse & Lex ===
    /// HCL2 syntax error.
    E0001,
    /// Unquoted integer literal exceeds `u64::MAX`; requires quoted decimal/hex or `units()`/`raw()`.
    E0102,
    /// Non-integer monetary amount where integer smallest units are required.
    E0103,
    /// Forbidden IEEE-754 floating-point literal in monetary expression.
    E0104,

    // === E1xxx: Schema ===
    /// Unknown top-level or nested block type.
    E1001,
    /// Unknown attribute name inside block.
    E1002,
    /// Missing required attribute.
    E1003,
    /// Conflicting or missing mutually exclusive contract verification mode.
    E1004,
    /// Legacy string `call = "contract.method"` syntax; use `contract::method(...)`.
    E1104,
    /// Non-canonical contract call syntax fixable automatically.
    E1105,

    // === E2xxx / W2xxx: Resolution & Templates ===
    /// Duplicate declaration in the same scope.
    E2001,
    /// Unresolved identifier or reference.
    E2002,
    /// Dependency, template, or nested position cycle detected.
    E2003,
    /// Unbound input parameter (warning during `hpm check`).
    W2005,
    /// Unbound input parameter required during `hpm plan`.
    E2006,
    /// Module or template SHA-256 content digest mismatch.
    E2011,
    /// Template expansion depth or node-count limit exceeded.
    E2012,
    /// Comprehension iteration limit (`4_096`) exceeded.
    E2013,

    // === E3xxx / W3xxx: Types, ABI & Contracts ===
    /// Invalid JSON ABI payload.
    E3001,
    /// Unknown ABI function or event selector.
    E3002,
    /// ABI argument or return type mismatch.
    E3004,
    /// Non-`view`/`pure` function invoked inside a `read` block.
    E3006,
    /// Invalid EIP-55 address checksum.
    E3013,
    /// Non-canonical EIP-55 address casing warning (machine-fixable).
    W3014,
    /// Incompatible `AssetId` across arithmetic or composition boundary.
    E3020,
    /// Child position funding asset does not match parent receipt or declared residual.
    E3022,
    /// Incompatible receipt standard (e.g., ERC-721 CLMM NFT passed into ERC-20 Pendle SY).
    E3023,
    /// Live runtime bytecode `keccak256` mismatch against pinned manifest/source.
    E3031,
    /// Proxy, beacon, clone, Diamond facet, or Unitroller implementation codehash drift.
    E3032,
    /// CREATE2 metamorphic / `SELFDESTRUCT` bytecode rejected fail-closed.
    E3033,
    /// Unexpected EIP-7702 (`0xef0100`) delegated EOA bytecode detected.
    E3034,

    // === E4xxx: Stage, Availability & Effects ===
    /// Pure host math applied to `Stage::Transaction` operand.
    E4002,
    /// Offchain `Stage::Snapshot` read depends on `Stage::Transaction` value.
    E4003,
    /// `Transaction<T>` runtime wiring unsupported by selected execution backend.
    E4005,
    /// Illegal consumption of `AfterReceipt` value inside an atomic batch or cross-batch `InTx`.
    E4007,
    /// Weiroll 127-slot state capacity exceeded.
    E4008,
    /// Forbidden effect invoked in restricted context.
    E4020,
    /// External swap quote provider requires explicit `--allow-external-quote` opt-in.
    E4021,

    // === E5xxx: Risk Mandate & Policy ===
    /// Invalid health-factor band configuration.
    E5001,
    /// Borrow action disallowed under `BorrowAuthority::Forbidden` mandate.
    E5002,
    /// Raw calldata disallowed under current `RiskMandate`.
    E5005,
    /// Scam/drain basis-point guard exceeded.
    E5010,
    /// Makina Merkle leaf proof failed verification against active onchain root.
    E5015,

    // === E6xxx: Offchain Runtime & Routing ===
    /// Required observation is `Unknown`, `Unavailable`, or unaccepted `Stale`.
    E6001,
    /// eRPC transport timeout or RPC endpoint error.
    E6002,
    /// Insufficient wallet balance for reserved parallel branch spend.
    E6005,
    /// Local convex multi-hop router found no feasible executable route.
    E6010,
    /// No bridge route available matching policy.
    E6020,

    // === E7xxx: Simulation & Fork Proofs ===
    /// Local REVM simulation reverted.
    E7001,
    /// Missing state witness in local REVM database.
    E7002,
    /// Simulation certificate expired or invalidated by reorg/drift.
    E7003,
    /// Simulated net base-value drain or valuation-spread anomaly blocked approval.
    E7004,

    // === E8xxx: I/O, CLI & Execution ===
    /// Source or manifest file not found.
    E8001,
    /// Input file is not valid UTF-8.
    E8003,
    /// Execution or async-boundary approval rejected or expired.
    E8010,
    /// Nonce lease conflict on sender domain.
    E8020,

    // === Schema 2.0.0: desired-state strategies (append-only; design §3.7) ===

    // --- E12xx: Schema ---
    /// Action verb, `call`, `use` or `template` in a desired-state strategy.
    E1200,
    /// Block not allowed in a desired-state strategy.
    E1201,
    /// Attribute removed in schema 2.0.0.
    E1202,
    /// Schema version does not match the constructs used.
    E1203,
    /// Attribute is owned by both a literal and a policy.
    E1204,
    /// Unknown attribute for this resource type.
    E1205,
    /// Missing required resource attribute.
    E1206,
    /// `initial` is not accepted by this resource or is invalid.
    E1207,
    /// Unsupported account kind or invalid account layering.
    E1208,
    /// Wrong number of block labels.
    E1209,
    /// Call with more than one namespace segment.
    E1210,
    /// Provider block outside a protocol module.
    E1211,
    /// Reserved feature not supported in this release.
    E1212,
    /// Provider action does not declare `reversibility`.
    E1213,

    // --- E21xx: Resolution, modules & references ---
    /// Unknown resource type.
    E2100,
    /// Unknown module export.
    E2101,
    /// Unresolved account or recipient reference.
    E2102,
    /// Invalid `for_each`.
    E2103,
    /// Unknown instance key.
    E2104,
    /// Duplicate namespace in a module.
    E2105,
    /// Module version differs from the manifest.
    E2106,
    /// Resource type not available on this chain.
    E2107,
    /// No pinned contract for this chain.
    E2108,
    /// Account does not operate on this chain.
    E2109,
    /// Unknown recipe root or field.
    E2110,
    /// Bound resource can be created but declares no `discover` expression.
    E2111,
    /// Recipe collection exceeds 256 elements (comprehension, or `for_each` over a read result).
    E2112,

    // --- E31xx: Recipes, ABI & addresses ---
    /// Unknown projection field.
    E3100,
    /// Recipe call argument type mismatch.
    E3101,
    /// Dynamic call target without a pin.
    E3102,
    /// Unknown event or event field.
    E3103,
    /// Non-view function used as a read without `static = true`.
    E3104,
    /// Bound refers to an unknown argument.
    E3105,
    /// Interface ABI not listed in the contracts manifest.
    E3106,
    /// Type error in a recipe expression or attribute value.
    E3107,
    /// Address argument whose origin is not the holder, a pinned contract, a pinned read or a declared recipient.
    E3108,

    // --- E41xx: Stages of recipe expressions ---
    /// Observe expression uses a plan-stage value.
    E4100,
    /// Plan variable not available for this action kind.
    E4101,
    /// `log` or receipt expression outside its block.
    E4102,
    /// Read dependency cycle.
    E4103,

    // --- E50xx: Compound policy & recipients ---
    /// Policy source's chain or protocol is outside the policy mandate's chains or protocols.
    E5023,
    /// Distribute shares must be positive and sum to 10000.
    E5030,
    /// Recipient is not listed in the risk mandate.
    E5031,
    /// Policy source cannot be harvested.
    E5032,
    /// Destination cannot absorb proceeds.
    E5033,
    /// `by_origin` needs a position set whose resources each absorb one asset.
    E5034,
    /// Recipient has no outflow cap.
    E5035,
    /// Invalid `as` asset, or a `hold` or recipient leg without `as`.
    E5036,
    /// Duplicate distribute destination.
    E5037,
    /// Invalid policy version or compound attachment.
    E5038,
    /// Weights must sum to 10000.
    E5040,
    /// Too many weight entries.
    E5041,
    /// Duplicate weight key.
    E5042,
    /// Zero share in weights.
    E5043,
    /// Explicit weight names a position outside the set.
    E5044,
    /// A share rounds to a zero amount.
    E5047,
    /// Compound policy has no sources; it harvests nothing.
    W5048,
    /// An outflow cap's period must be at least one second.
    E5049,
    /// A desired-state strategy must declare exactly one risk mandate.
    E5050,

    // --- E61xx / W61xx: Observation, inventory & planning ---
    /// Observation is not consistent with the pinned block (INV-DS-03).
    E6100,
    /// Code pin failed for a dynamic target.
    E6101,
    /// Bound resource is absent or no longer owned.
    E6102,
    /// Precondition failed (reason given).
    E6103,
    /// Pre-existing position must be imported first.
    E6104,
    /// Inventory is overcommitted.
    E6105,
    /// Outstanding transaction blocks planning.
    E6106,
    /// Reference price unavailable.
    E6107,
    /// Import refused (reason given).
    E6108,
    /// Step deferred by a time gate (earliest time given).
    W6109,
    /// Destination receives no revenue this round.
    W6110,
    /// Bucket below its economic minimum carries over.
    W6111,
    /// Amount exceeds the 128-bit planning range.
    E6112,
    /// An approved address or operator can move or claim this NFT.
    E6113,
    /// Earmarks released to free inventory (policy removed, or a source removed or detached).
    W6114,

    // --- E71xx: Enforcement & simulation ---
    /// Mandatory bound has no inclusion-time enforcement; step refused.
    E7100,
    /// Unenforced credit spent in the same round.
    E7101,
    /// Mandate broken at a prefix of a non-atomic sequence.
    E7102,
    /// Chain rules unsupported or approval window crosses a scheduled upgrade.
    E7103,
    /// Read-back after apply does not match the intent.
    E7104,
    /// Proceeds do not reconcile or pay someone other than the holder.
    E7105,
    /// Safe configuration changed since the plan.
    E7106,
    /// Account is EIP-7702-delegated to a delegate that is not pinned.
    E7107,

    // --- E81xx: Approval, apply & state ---
    /// Approval does not match the plan.
    E8100,
    /// Approval expired.
    E8101,
    /// Gate failed for an executable.
    E8102,
    /// Executable out of order or predecessor not confirmed.
    E8103,
    /// Fee or gas above the approved ceiling.
    E8104,
    /// State store version mismatch.
    E8105,
    /// Safe signatures insufficient or invalid.
    E8106,
    /// Outstanding Safe transaction at this nonce.
    E8107,
    /// Transfer to a recipient never paid before was not accepted.
    E8108,
    /// Irreversible effect was not accepted.
    E8109,
}

impl DiagCode {
    /// Every stable diagnostic code in registry order: the schema 1.x codes, then the codes
    /// schema 2.0.0 introduced (see [`DiagCode::since_schema`]). Append-only.
    pub const ALL: &[Self] = &[
        Self::E0001,
        Self::E0102,
        Self::E0103,
        Self::E0104,
        Self::E1001,
        Self::E1002,
        Self::E1003,
        Self::E1004,
        Self::E1104,
        Self::E1105,
        Self::E2001,
        Self::E2002,
        Self::E2003,
        Self::W2005,
        Self::E2006,
        Self::E2011,
        Self::E2012,
        Self::E2013,
        Self::E3001,
        Self::E3002,
        Self::E3004,
        Self::E3006,
        Self::E3013,
        Self::W3014,
        Self::E3020,
        Self::E3022,
        Self::E3023,
        Self::E3031,
        Self::E3032,
        Self::E3033,
        Self::E3034,
        Self::E4002,
        Self::E4003,
        Self::E4005,
        Self::E4007,
        Self::E4008,
        Self::E4020,
        Self::E4021,
        Self::E5001,
        Self::E5002,
        Self::E5005,
        Self::E5010,
        Self::E5015,
        Self::E6001,
        Self::E6002,
        Self::E6005,
        Self::E6010,
        Self::E6020,
        Self::E7001,
        Self::E7002,
        Self::E7003,
        Self::E7004,
        Self::E8001,
        Self::E8003,
        Self::E8010,
        Self::E8020,
        Self::E1200,
        Self::E1201,
        Self::E1202,
        Self::E1203,
        Self::E1204,
        Self::E1205,
        Self::E1206,
        Self::E1207,
        Self::E1208,
        Self::E1209,
        Self::E1210,
        Self::E1211,
        Self::E1212,
        Self::E1213,
        Self::E2100,
        Self::E2101,
        Self::E2102,
        Self::E2103,
        Self::E2104,
        Self::E2105,
        Self::E2106,
        Self::E2107,
        Self::E2108,
        Self::E2109,
        Self::E2110,
        Self::E2111,
        Self::E2112,
        Self::E3100,
        Self::E3101,
        Self::E3102,
        Self::E3103,
        Self::E3104,
        Self::E3105,
        Self::E3106,
        Self::E3107,
        Self::E3108,
        Self::E4100,
        Self::E4101,
        Self::E4102,
        Self::E4103,
        Self::E5023,
        Self::E5030,
        Self::E5031,
        Self::E5032,
        Self::E5033,
        Self::E5034,
        Self::E5035,
        Self::E5036,
        Self::E5037,
        Self::E5038,
        Self::E5040,
        Self::E5041,
        Self::E5042,
        Self::E5043,
        Self::E5044,
        Self::E5047,
        Self::W5048,
        Self::E5049,
        Self::E5050,
        Self::E6100,
        Self::E6101,
        Self::E6102,
        Self::E6103,
        Self::E6104,
        Self::E6105,
        Self::E6106,
        Self::E6107,
        Self::E6108,
        Self::W6109,
        Self::W6110,
        Self::W6111,
        Self::E6112,
        Self::E6113,
        Self::W6114,
        Self::E7100,
        Self::E7101,
        Self::E7102,
        Self::E7103,
        Self::E7104,
        Self::E7105,
        Self::E7106,
        Self::E7107,
        Self::E8100,
        Self::E8101,
        Self::E8102,
        Self::E8103,
        Self::E8104,
        Self::E8105,
        Self::E8106,
        Self::E8107,
        Self::E8108,
        Self::E8109,
    ];

    /// Returns the canonical diagnostic code string (e.g., `"E3032"`).
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "flat append-only registry: one match arm per diagnostic code"
    )]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::E0001 => "E0001",
            Self::E0102 => "E0102",
            Self::E0103 => "E0103",
            Self::E0104 => "E0104",
            Self::E1001 => "E1001",
            Self::E1002 => "E1002",
            Self::E1003 => "E1003",
            Self::E1004 => "E1004",
            Self::E1104 => "E1104",
            Self::E1105 => "E1105",
            Self::E2001 => "E2001",
            Self::E2002 => "E2002",
            Self::E2003 => "E2003",
            Self::W2005 => "W2005",
            Self::E2006 => "E2006",
            Self::E2011 => "E2011",
            Self::E2012 => "E2012",
            Self::E2013 => "E2013",
            Self::E3001 => "E3001",
            Self::E3002 => "E3002",
            Self::E3004 => "E3004",
            Self::E3006 => "E3006",
            Self::E3013 => "E3013",
            Self::W3014 => "W3014",
            Self::E3020 => "E3020",
            Self::E3022 => "E3022",
            Self::E3023 => "E3023",
            Self::E3031 => "E3031",
            Self::E3032 => "E3032",
            Self::E3033 => "E3033",
            Self::E3034 => "E3034",
            Self::E4002 => "E4002",
            Self::E4003 => "E4003",
            Self::E4005 => "E4005",
            Self::E4007 => "E4007",
            Self::E4008 => "E4008",
            Self::E4020 => "E4020",
            Self::E4021 => "E4021",
            Self::E5001 => "E5001",
            Self::E5002 => "E5002",
            Self::E5005 => "E5005",
            Self::E5010 => "E5010",
            Self::E5015 => "E5015",
            Self::E6001 => "E6001",
            Self::E6002 => "E6002",
            Self::E6005 => "E6005",
            Self::E6010 => "E6010",
            Self::E6020 => "E6020",
            Self::E7001 => "E7001",
            Self::E7002 => "E7002",
            Self::E7003 => "E7003",
            Self::E7004 => "E7004",
            Self::E8001 => "E8001",
            Self::E8003 => "E8003",
            Self::E8010 => "E8010",
            Self::E8020 => "E8020",
            Self::E1200 => "E1200",
            Self::E1201 => "E1201",
            Self::E1202 => "E1202",
            Self::E1203 => "E1203",
            Self::E1204 => "E1204",
            Self::E1205 => "E1205",
            Self::E1206 => "E1206",
            Self::E1207 => "E1207",
            Self::E1208 => "E1208",
            Self::E1209 => "E1209",
            Self::E1210 => "E1210",
            Self::E1211 => "E1211",
            Self::E1212 => "E1212",
            Self::E1213 => "E1213",
            Self::E2100 => "E2100",
            Self::E2101 => "E2101",
            Self::E2102 => "E2102",
            Self::E2103 => "E2103",
            Self::E2104 => "E2104",
            Self::E2105 => "E2105",
            Self::E2106 => "E2106",
            Self::E2107 => "E2107",
            Self::E2108 => "E2108",
            Self::E2109 => "E2109",
            Self::E2110 => "E2110",
            Self::E2111 => "E2111",
            Self::E2112 => "E2112",
            Self::E3100 => "E3100",
            Self::E3101 => "E3101",
            Self::E3102 => "E3102",
            Self::E3103 => "E3103",
            Self::E3104 => "E3104",
            Self::E3105 => "E3105",
            Self::E3106 => "E3106",
            Self::E3107 => "E3107",
            Self::E3108 => "E3108",
            Self::E4100 => "E4100",
            Self::E4101 => "E4101",
            Self::E4102 => "E4102",
            Self::E4103 => "E4103",
            Self::E5023 => "E5023",
            Self::E5030 => "E5030",
            Self::E5031 => "E5031",
            Self::E5032 => "E5032",
            Self::E5033 => "E5033",
            Self::E5034 => "E5034",
            Self::E5035 => "E5035",
            Self::E5036 => "E5036",
            Self::E5037 => "E5037",
            Self::E5038 => "E5038",
            Self::E5040 => "E5040",
            Self::E5041 => "E5041",
            Self::E5042 => "E5042",
            Self::E5043 => "E5043",
            Self::E5044 => "E5044",
            Self::E5047 => "E5047",
            Self::W5048 => "W5048",
            Self::E5049 => "E5049",
            Self::E5050 => "E5050",
            Self::E6100 => "E6100",
            Self::E6101 => "E6101",
            Self::E6102 => "E6102",
            Self::E6103 => "E6103",
            Self::E6104 => "E6104",
            Self::E6105 => "E6105",
            Self::E6106 => "E6106",
            Self::E6107 => "E6107",
            Self::E6108 => "E6108",
            Self::W6109 => "W6109",
            Self::W6110 => "W6110",
            Self::W6111 => "W6111",
            Self::E6112 => "E6112",
            Self::E6113 => "E6113",
            Self::W6114 => "W6114",
            Self::E7100 => "E7100",
            Self::E7101 => "E7101",
            Self::E7102 => "E7102",
            Self::E7103 => "E7103",
            Self::E7104 => "E7104",
            Self::E7105 => "E7105",
            Self::E7106 => "E7106",
            Self::E7107 => "E7107",
            Self::E8100 => "E8100",
            Self::E8101 => "E8101",
            Self::E8102 => "E8102",
            Self::E8103 => "E8103",
            Self::E8104 => "E8104",
            Self::E8105 => "E8105",
            Self::E8106 => "E8106",
            Self::E8107 => "E8107",
            Self::E8108 => "E8108",
            Self::E8109 => "E8109",
        }
    }

    /// Returns the default severity associated with this diagnostic code.
    #[must_use]
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::W2005
            | Self::W3014
            | Self::W5048
            | Self::W6109
            | Self::W6110
            | Self::W6111
            | Self::W6114 => Severity::Warning,
            _ => Severity::Error,
        }
    }

    /// Returns the concise canonical summary for this diagnostic code.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "flat append-only registry: one match arm per diagnostic code"
    )]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::E0001 => "HCL2 syntax error.",
            Self::E0102 => {
                "Unquoted integer literal exceeds u64::MAX; requires quoted decimal/hex or units()/raw()."
            }
            Self::E0103 => "Non-integer monetary amount where integer smallest units are required.",
            Self::E0104 => "Forbidden IEEE-754 floating-point literal in monetary expression.",
            Self::E1001 => "Unknown top-level or nested block type.",
            Self::E1002 => "Unknown attribute name inside block.",
            Self::E1003 => "Missing required attribute.",
            Self::E1004 => "Conflicting or missing mutually exclusive contract verification mode.",
            Self::E1104 => {
                "Legacy string `call = \"contract.method\"` syntax; use `contract::method(...)`."
            }
            Self::E1105 => "Non-canonical contract call syntax fixable automatically.",
            Self::E2001 => "Duplicate declaration in the same scope.",
            Self::E2002 => "Unresolved identifier or reference.",
            Self::E2003 => "Dependency, template, or nested position cycle detected.",
            Self::W2005 => "Unbound input parameter (warning during `hpm check`).",
            Self::E2006 => "Unbound input parameter required during `hpm plan`.",
            Self::E2011 => "Module or template SHA-256 content digest mismatch.",
            Self::E2012 => "Template expansion depth or node-count limit exceeded.",
            Self::E2013 => "Comprehension iteration limit (4,096) exceeded.",
            Self::E3001 => "Invalid JSON ABI payload.",
            Self::E3002 => "Unknown ABI function or event selector.",
            Self::E3004 => "ABI argument or return type mismatch.",
            Self::E3006 => "Non-view/pure function invoked inside a `read` block.",
            Self::E3013 => "Invalid EIP-55 address checksum.",
            Self::W3014 => "Non-canonical EIP-55 address casing warning (machine-fixable).",
            Self::E3020 => "Incompatible AssetId across arithmetic or composition boundary.",
            Self::E3022 => {
                "Child position funding asset does not match parent receipt or declared residual."
            }
            Self::E3023 => {
                "Incompatible receipt standard (e.g., ERC-721 CLMM NFT passed into ERC-20 Pendle SY)."
            }
            Self::E3031 => {
                "Live runtime bytecode keccak256 mismatch against pinned manifest/source."
            }
            Self::E3032 => {
                "Proxy, beacon, clone, Diamond facet, or Unitroller implementation codehash drift."
            }
            Self::E3033 => "CREATE2 metamorphic / SELFDESTRUCT bytecode rejected fail-closed.",
            Self::E3034 => "Unexpected EIP-7702 (0xef0100) delegated EOA bytecode detected.",
            Self::E4002 => "Pure host math applied to Stage::Transaction operand.",
            Self::E4003 => "Offchain Stage::Snapshot read depends on Stage::Transaction value.",
            Self::E4005 => {
                "Transaction<T> runtime wiring unsupported by selected execution backend."
            }
            Self::E4007 => {
                "Illegal consumption of AfterReceipt value inside an atomic batch or cross-batch InTx."
            }
            Self::E4008 => "Weiroll 127-slot state capacity exceeded.",
            Self::E4020 => "Forbidden effect invoked in restricted context.",
            Self::E4021 => {
                "External swap quote provider requires explicit --allow-external-quote opt-in."
            }
            Self::E5001 => "Invalid health-factor band configuration.",
            Self::E5002 => "Borrow action disallowed under BorrowAuthority::Forbidden mandate.",
            Self::E5005 => "Raw calldata disallowed under current RiskMandate.",
            Self::E5010 => "Scam/drain basis-point guard exceeded.",
            Self::E5015 => {
                "Makina Merkle leaf proof failed verification against active onchain root."
            }
            Self::E6001 => "Required observation is Unknown, Unavailable, or unaccepted Stale.",
            Self::E6002 => "eRPC transport timeout or RPC endpoint error.",
            Self::E6005 => "Insufficient wallet balance for reserved parallel branch spend.",
            Self::E6010 => "Local convex multi-hop router found no feasible executable route.",
            Self::E6020 => "No bridge route available matching policy.",
            Self::E7001 => "Local REVM simulation reverted.",
            Self::E7002 => "Missing state witness in local REVM database.",
            Self::E7003 => "Simulation certificate expired or invalidated by reorg/drift.",
            Self::E7004 => {
                "Simulated net base-value drain or valuation-spread anomaly blocked approval."
            }
            Self::E8001 => "Source or manifest file not found (or invalid relative module path).",
            Self::E8003 => "Input file is not valid UTF-8.",
            Self::E8010 => "Execution or async-boundary approval rejected or expired.",
            Self::E8020 => "Nonce lease conflict on sender domain.",
            Self::E1200 => "Action verb, `call`, `use` or `template` in a desired-state strategy.",
            Self::E1201 => "Block not allowed in a desired-state strategy.",
            Self::E1202 => "Attribute removed in schema 2.0.0.",
            Self::E1203 => "Schema version does not match the constructs used.",
            Self::E1204 => "Attribute is owned by both a literal and a policy.",
            Self::E1205 => "Unknown attribute for this resource type.",
            Self::E1206 => "Missing required resource attribute.",
            Self::E1207 => "`initial` is not accepted by this resource or is invalid.",
            Self::E1208 => "Unsupported account kind or invalid account layering.",
            Self::E1209 => "Wrong number of block labels.",
            Self::E1210 => "Call with more than one namespace segment.",
            Self::E1211 => "Provider block outside a protocol module.",
            Self::E1212 => "Reserved feature not supported in this release.",
            Self::E1213 => "Provider action does not declare `reversibility`.",
            Self::E2100 => "Unknown resource type.",
            Self::E2101 => "Unknown module export.",
            Self::E2102 => "Unresolved account or recipient reference.",
            Self::E2103 => "Invalid `for_each`.",
            Self::E2104 => "Unknown instance key.",
            Self::E2105 => "Duplicate namespace in a module.",
            Self::E2106 => "Module version differs from the manifest.",
            Self::E2107 => "Resource type not available on this chain.",
            Self::E2108 => "No pinned contract for this chain.",
            Self::E2109 => "Account does not operate on this chain.",
            Self::E2110 => "Unknown recipe root or field.",
            Self::E2111 => "Bound resource can be created but declares no `discover` expression.",
            Self::E2112 => {
                "Recipe collection exceeds 256 elements (comprehension, or `for_each` over a read result)."
            }
            Self::E3100 => "Unknown projection field.",
            Self::E3101 => "Recipe call argument type mismatch.",
            Self::E3102 => "Dynamic call target without a pin.",
            Self::E3103 => "Unknown event or event field.",
            Self::E3104 => "Non-view function used as a read without `static = true`.",
            Self::E3105 => "Bound refers to an unknown argument.",
            Self::E3106 => "Interface ABI not listed in the contracts manifest.",
            Self::E3107 => "Type error in a recipe expression or attribute value.",
            Self::E3108 => {
                "Address argument whose origin is not the holder, a pinned contract, a pinned read or a declared recipient."
            }
            Self::E4100 => "Observe expression uses a plan-stage value.",
            Self::E4101 => "Plan variable not available for this action kind.",
            Self::E4102 => "`log` or receipt expression outside its block.",
            Self::E4103 => "Read dependency cycle.",
            Self::E5023 => {
                "Policy source's chain or protocol is outside the policy mandate's chains or protocols."
            }
            Self::E5030 => "Distribute shares must be positive and sum to 10000.",
            Self::E5031 => "Recipient is not listed in the risk mandate.",
            Self::E5032 => "Policy source cannot be harvested.",
            Self::E5033 => "Destination cannot absorb proceeds.",
            Self::E5034 => {
                "`by_origin` needs a position set whose resources each absorb one asset."
            }
            Self::E5035 => "Recipient has no outflow cap.",
            Self::E5036 => "Invalid `as` asset, or a `hold` or recipient leg without `as`.",
            Self::E5037 => "Duplicate distribute destination.",
            Self::E5038 => "Invalid policy version or compound attachment.",
            Self::E5040 => "Weights must sum to 10000.",
            Self::E5041 => "Too many weight entries.",
            Self::E5042 => "Duplicate weight key.",
            Self::E5043 => "Zero share in weights.",
            Self::E5044 => "Explicit weight names a position outside the set.",
            Self::E5047 => "A share rounds to a zero amount.",
            Self::W5048 => "Compound policy has no sources; it harvests nothing.",
            Self::E5049 => "An outflow cap's period must be at least one second.",
            Self::E5050 => "A desired-state strategy must declare exactly one risk mandate.",
            Self::E6100 => "Observation is not consistent with the pinned block (INV-DS-03).",
            Self::E6101 => "Code pin failed for a dynamic target.",
            Self::E6102 => "Bound resource is absent or no longer owned.",
            Self::E6103 => "Precondition failed (reason given).",
            Self::E6104 => "Pre-existing position must be imported first.",
            Self::E6105 => "Inventory is overcommitted.",
            Self::E6106 => "Outstanding transaction blocks planning.",
            Self::E6107 => "Reference price unavailable.",
            Self::E6108 => "Import refused (reason given).",
            Self::W6109 => "Step deferred by a time gate (earliest time given).",
            Self::W6110 => "Destination receives no revenue this round.",
            Self::W6111 => "Bucket below its economic minimum carries over.",
            Self::E6112 => "Amount exceeds the 128-bit planning range.",
            Self::E6113 => "An approved address or operator can move or claim this NFT.",
            Self::W6114 => {
                "Earmarks released to free inventory (policy removed, or a source removed or detached)."
            }
            Self::E7100 => "Mandatory bound has no inclusion-time enforcement; step refused.",
            Self::E7101 => "Unenforced credit spent in the same round.",
            Self::E7102 => "Mandate broken at a prefix of a non-atomic sequence.",
            Self::E7103 => {
                "Chain rules unsupported or approval window crosses a scheduled upgrade."
            }
            Self::E7104 => "Read-back after apply does not match the intent.",
            Self::E7105 => "Proceeds do not reconcile or pay someone other than the holder.",
            Self::E7106 => "Safe configuration changed since the plan.",
            Self::E7107 => "Account is EIP-7702-delegated to a delegate that is not pinned.",
            Self::E8100 => "Approval does not match the plan.",
            Self::E8101 => "Approval expired.",
            Self::E8102 => "Gate failed for an executable.",
            Self::E8103 => "Executable out of order or predecessor not confirmed.",
            Self::E8104 => "Fee or gas above the approved ceiling.",
            Self::E8105 => "State store version mismatch.",
            Self::E8106 => "Safe signatures insufficient or invalid.",
            Self::E8107 => "Outstanding Safe transaction at this nonce.",
            Self::E8108 => "Transfer to a recipient never paid before was not accepted.",
            Self::E8109 => "Irreversible effect was not accepted.",
        }
    }

    /// Returns the diagnostic domain category label for grouping in docs and schemas.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "flat append-only registry: one match arm per diagnostic code"
    )]
    pub const fn category(self) -> &'static str {
        match self {
            Self::E0001 | Self::E0102 | Self::E0103 | Self::E0104 => "Parse & Lex",
            Self::E1001
            | Self::E1002
            | Self::E1003
            | Self::E1004
            | Self::E1104
            | Self::E1105
            | Self::E1200
            | Self::E1201
            | Self::E1202
            | Self::E1203
            | Self::E1204
            | Self::E1205
            | Self::E1206
            | Self::E1207
            | Self::E1208
            | Self::E1209
            | Self::E1210
            | Self::E1211
            | Self::E1212
            | Self::E1213 => "Schema",
            Self::E2001
            | Self::E2002
            | Self::E2003
            | Self::W2005
            | Self::E2006
            | Self::E2011
            | Self::E2012
            | Self::E2013
            | Self::E2100
            | Self::E2101
            | Self::E2102
            | Self::E2103
            | Self::E2104
            | Self::E2105
            | Self::E2106
            | Self::E2107
            | Self::E2108
            | Self::E2109
            | Self::E2110
            | Self::E2111
            | Self::E2112 => "Resolution & Templates",
            Self::E3001
            | Self::E3002
            | Self::E3004
            | Self::E3006
            | Self::E3013
            | Self::W3014
            | Self::E3020
            | Self::E3022
            | Self::E3023
            | Self::E3031
            | Self::E3032
            | Self::E3033
            | Self::E3034
            | Self::E3100
            | Self::E3101
            | Self::E3102
            | Self::E3103
            | Self::E3104
            | Self::E3105
            | Self::E3106
            | Self::E3107
            | Self::E3108 => "Types, ABI & Contracts",
            Self::E4002
            | Self::E4003
            | Self::E4005
            | Self::E4007
            | Self::E4008
            | Self::E4020
            | Self::E4021
            | Self::E4100
            | Self::E4101
            | Self::E4102
            | Self::E4103 => "Stage, Availability & Effects",
            Self::E5001
            | Self::E5002
            | Self::E5005
            | Self::E5010
            | Self::E5015
            | Self::E5023
            | Self::E5030
            | Self::E5031
            | Self::E5032
            | Self::E5033
            | Self::E5034
            | Self::E5035
            | Self::E5036
            | Self::E5037
            | Self::E5038
            | Self::E5040
            | Self::E5041
            | Self::E5042
            | Self::E5043
            | Self::E5044
            | Self::E5047
            | Self::W5048
            | Self::E5049
            | Self::E5050 => "Risk Mandate & Policy",
            Self::E6001
            | Self::E6002
            | Self::E6005
            | Self::E6010
            | Self::E6020
            | Self::E6100
            | Self::E6101
            | Self::E6102
            | Self::E6103
            | Self::E6104
            | Self::E6105
            | Self::E6106
            | Self::E6107
            | Self::E6108
            | Self::W6109
            | Self::W6110
            | Self::W6111
            | Self::E6112
            | Self::E6113
            | Self::W6114 => "Offchain Runtime & Routing",
            Self::E7001
            | Self::E7002
            | Self::E7003
            | Self::E7004
            | Self::E7100
            | Self::E7101
            | Self::E7102
            | Self::E7103
            | Self::E7104
            | Self::E7105
            | Self::E7106
            | Self::E7107 => "Simulation & Fork Proofs",
            Self::E8001
            | Self::E8003
            | Self::E8010
            | Self::E8020
            | Self::E8100
            | Self::E8101
            | Self::E8102
            | Self::E8103
            | Self::E8104
            | Self::E8105
            | Self::E8106
            | Self::E8107
            | Self::E8108
            | Self::E8109 => "I/O, CLI & Execution",
        }
    }

    /// Strategy schema that introduced this code; the generated docs list the
    /// [`DiagSchema::V2`] codes under their rollout banner. Exhaustive, so every new code
    /// states its schema.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "flat append-only registry: one match arm per diagnostic code"
    )]
    pub const fn since_schema(self) -> DiagSchema {
        match self {
            Self::E0001
            | Self::E0102
            | Self::E0103
            | Self::E0104
            | Self::E1001
            | Self::E1002
            | Self::E1003
            | Self::E1004
            | Self::E1104
            | Self::E1105
            | Self::E2001
            | Self::E2002
            | Self::E2003
            | Self::W2005
            | Self::E2006
            | Self::E2011
            | Self::E2012
            | Self::E2013
            | Self::E3001
            | Self::E3002
            | Self::E3004
            | Self::E3006
            | Self::E3013
            | Self::W3014
            | Self::E3020
            | Self::E3022
            | Self::E3023
            | Self::E3031
            | Self::E3032
            | Self::E3033
            | Self::E3034
            | Self::E4002
            | Self::E4003
            | Self::E4005
            | Self::E4007
            | Self::E4008
            | Self::E4020
            | Self::E4021
            | Self::E5001
            | Self::E5002
            | Self::E5005
            | Self::E5010
            | Self::E5015
            | Self::E6001
            | Self::E6002
            | Self::E6005
            | Self::E6010
            | Self::E6020
            | Self::E7001
            | Self::E7002
            | Self::E7003
            | Self::E7004
            | Self::E8001
            | Self::E8003
            | Self::E8010
            | Self::E8020 => DiagSchema::V1,
            Self::E1200
            | Self::E1201
            | Self::E1202
            | Self::E1203
            | Self::E1204
            | Self::E1205
            | Self::E1206
            | Self::E1207
            | Self::E1208
            | Self::E1209
            | Self::E1210
            | Self::E1211
            | Self::E1212
            | Self::E1213
            | Self::E2100
            | Self::E2101
            | Self::E2102
            | Self::E2103
            | Self::E2104
            | Self::E2105
            | Self::E2106
            | Self::E2107
            | Self::E2108
            | Self::E2109
            | Self::E2110
            | Self::E2111
            | Self::E2112
            | Self::E3100
            | Self::E3101
            | Self::E3102
            | Self::E3103
            | Self::E3104
            | Self::E3105
            | Self::E3106
            | Self::E3107
            | Self::E3108
            | Self::E4100
            | Self::E4101
            | Self::E4102
            | Self::E4103
            | Self::E5023
            | Self::E5030
            | Self::E5031
            | Self::E5032
            | Self::E5033
            | Self::E5034
            | Self::E5035
            | Self::E5036
            | Self::E5037
            | Self::E5038
            | Self::E5040
            | Self::E5041
            | Self::E5042
            | Self::E5043
            | Self::E5044
            | Self::E5047
            | Self::W5048
            | Self::E5049
            | Self::E5050
            | Self::E6100
            | Self::E6101
            | Self::E6102
            | Self::E6103
            | Self::E6104
            | Self::E6105
            | Self::E6106
            | Self::E6107
            | Self::E6108
            | Self::W6109
            | Self::W6110
            | Self::W6111
            | Self::E6112
            | Self::E6113
            | Self::W6114
            | Self::E7100
            | Self::E7101
            | Self::E7102
            | Self::E7103
            | Self::E7104
            | Self::E7105
            | Self::E7106
            | Self::E7107
            | Self::E8100
            | Self::E8101
            | Self::E8102
            | Self::E8103
            | Self::E8104
            | Self::E8105
            | Self::E8106
            | Self::E8107
            | Self::E8108
            | Self::E8109 => DiagSchema::V2,
        }
    }

    /// Numeric part of the code (`E2103` → `2103`): the order of
    /// [`DiagnosticEnvelope::sort_canonical`] (`SPEC-01 §1`).
    fn number(self) -> u16 {
        self.as_str()
            .get(1..)
            .and_then(|digits| digits.parse().ok())
            .unwrap_or(u16::MAX)
    }
}

/// Strategy schema version that introduced a [`DiagCode`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of strategy schema generations; a new one is a reviewed addition"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagSchema {
    /// Schema 1.x (`"1.0.0"`), the imperative strategies.
    V1,
    /// Schema 2.0.0 (`"2.0.0"`), the desired-state strategies, rolling out in DS-1 to DS-4b.
    V2,
}

impl DiagSchema {
    /// Version string as `diagnostics.json` writes it (`"1.0.0"` or `"2.0.0"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "1.0.0",
            Self::V2 => "2.0.0",
        }
    }
}

impl fmt::Display for DiagCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source-attached label rendered by `miette` or serialized into API diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticLabel {
    /// Highlighted source span.
    pub span: SourceSpan,
    /// Human-readable label explanation.
    pub message: String,
    /// Whether this label is the primary locus of the diagnostic.
    pub is_primary: bool,
}

/// Exact byte-range replacement edit for `--fix` / `/api/v1/hcl/quickfix`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    /// Byte span to replace.
    pub span: SourceSpan,
    /// Replacement UTF-8 text.
    pub replacement: String,
}

/// Confidence level of an automated quick-fix remediation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed quick-fix applicability classification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixApplicability {
    /// Safe to apply automatically without changing author intent.
    MachineApplicable,
    /// Heuristic suggestion requiring human review.
    MaybeIncorrect,
}

/// Structured fix-it remediation attached to a [`Diagnostic`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    /// Explanation of the fix.
    pub message: String,
    /// Non-overlapping text edits implementing the fix.
    pub edits: Vec<TextEdit>,
    /// Whether the fix is safe to auto-apply.
    pub applicability: FixApplicability,
}

/// Concrete structured diagnostic (zero `miette` dependency in `hpm-domain`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable diagnostic code (`E0xxx..E8xxx`, `W2xxx`, `W3xxx`, `W6xxx`).
    pub code: DiagCode,
    /// Severity level.
    pub severity: Severity,
    /// Primary error or warning summary.
    pub message: String,
    /// Optional primary source span.
    pub primary_span: Option<SourceSpan>,
    /// Additional contextual labels.
    pub labels: Vec<DiagnosticLabel>,
    /// Optional operator remediation guidance.
    pub help: Option<String>,
    /// Optional machine-applicable quick fixes.
    pub remediations: Vec<Remediation>,
}

impl Diagnostic {
    /// Constructs a new diagnostic with default severity for `code`.
    #[must_use]
    pub fn new(code: DiagCode, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: code.default_severity(),
            message: message.into(),
            primary_span: None,
            labels: Vec::new(),
            help: None,
            remediations: Vec::new(),
        }
    }

    /// Attaches a primary source span.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.primary_span = Some(span);
        self
    }

    /// Attaches a human-readable help hint.
    #[must_use]
    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Appends a contextual label.
    #[must_use]
    pub fn with_label(mut self, label: DiagnosticLabel) -> Self {
        self.labels.push(label);
        self
    }

    /// Appends a structured quick-fix remediation.
    #[must_use]
    pub fn with_remediation(mut self, remediation: Remediation) -> Self {
        self.remediations.push(remediation);
        self
    }
}

/// Canonical diagnostic collection shared across CLI, API, and compiler stages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEnvelope {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Diagnostics sorted canonically by `(file_id, start, end, code)`.
    pub diagnostics: Vec<Diagnostic>,
}

impl Default for DiagnosticEnvelope {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticEnvelope {
    /// Creates an empty [`DiagnosticEnvelope`] pinned to [`SCHEMA_VERSION`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            diagnostics: Vec::new(),
        }
    }

    /// Appends a diagnostic.
    pub fn push(&mut self, diag: Diagnostic) {
        self.diagnostics.push(diag);
    }

    /// Sorts diagnostics canonically by `(file_id, start, end, code, message)` for deterministic
    /// output across runs. Codes compare by number (`E1201` before `E2002`), not by the
    /// registry order of [`DiagCode`]'s `Ord`.
    pub fn sort_canonical(&mut self) {
        self.diagnostics.sort_by(|a, b| {
            let key_a = a.primary_span.map(|s| (s.file_id.0, s.start, s.end));
            let key_b = b.primary_span.map(|s| (s.file_id.0, s.start, s.end));
            key_a
                .cmp(&key_b)
                .then_with(|| a.code.number().cmp(&b.code.number()))
                .then_with(|| a.code.as_str().cmp(b.code.as_str()))
                .then_with(|| a.message.cmp(&b.message))
        });
    }

    /// Returns `true` iff at least one [`Severity::Error`] diagnostic is present.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    use super::*;

    /// Text design §3.7 appends to a summary that is not part of the code's summary.
    const DESIGN_NOTES: [(&str, &str); 1] = [("E5023", " (SPEC-12's reserved meaning)")];

    /// The design of the change that introduced schema 2.0.0, active or archived.
    fn design_md() -> String {
        let changes = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../openspec/changes");
        let archived = fs::read_dir(changes.join("archive"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|dir| {
                dir.file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|name| name.ends_with("declarative-desired-state"))
            });
        std::iter::once(changes.join("declarative-desired-state"))
            .chain(archived)
            .find_map(|dir| fs::read_to_string(dir.join("design.md")).ok())
            .expect("design.md of the declarative-desired-state change, active or archived")
    }

    /// `(code, summary)` rows of design §3.7 "Diagnostics added": the codes schema 2.0.0 adds,
    /// plus SPEC-12's `E5023`, in table order.
    fn design_v2_rows() -> Vec<(String, String)> {
        let design = design_md();
        let section = design
            .split_once("\n### 3.7 Diagnostics added")
            .map(|(_, rest)| rest)
            .expect("design §3.7 heading");
        let rows: Vec<(String, String)> = section
            .lines()
            .skip(1)
            .take_while(|line| !line.starts_with('#') && *line != "---")
            .filter_map(|line| {
                let (code, summary) = line.strip_prefix("| `")?.split_once("` | ")?;
                Some((code.to_owned(), summary.strip_suffix(" |")?.to_owned()))
            })
            .collect();
        assert!(rows.len() > 1, "design §3.7 table rows");
        rows
    }

    /// SPEC-01 §8.3: the first digit of a code selects its category.
    fn range_category(code: DiagCode) -> Option<&'static str> {
        match code.as_str().get(1..2)? {
            "0" => Some("Parse & Lex"),
            "1" => Some("Schema"),
            "2" => Some("Resolution & Templates"),
            "3" => Some("Types, ABI & Contracts"),
            "4" => Some("Stage, Availability & Effects"),
            "5" => Some("Risk Mandate & Policy"),
            "6" => Some("Offchain Runtime & Routing"),
            "7" => Some("Simulation & Fork Proofs"),
            "8" => Some("I/O, CLI & Execution"),
            _ => None,
        }
    }

    #[test]
    fn diag_codes_are_unique_and_listed_in_declaration_order() {
        let names: BTreeSet<&str> = DiagCode::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(names.len(), DiagCode::ALL.len(), "duplicate code string");
        assert!(
            DiagCode::ALL
                .windows(2)
                .all(|pair| pair.first() < pair.get(1)),
            "ALL must follow declaration order, so new codes are appended"
        );
    }

    #[test]
    fn diag_all_lists_every_variant() {
        let source = include_str!("diag.rs");
        let body = source
            .split_once("pub enum DiagCode {")
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .map(|(body, _)| body)
            .expect("enum body");
        let declared: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .filter_map(|line| line.strip_suffix(','))
            .collect();
        let listed: Vec<&str> = DiagCode::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(declared, listed, "every variant is in ALL, in order");
    }

    #[test]
    fn diag_summaries_are_single_line_sentences() {
        for code in DiagCode::ALL {
            let summary = code.summary();
            assert!(summary.ends_with('.'), "{code}: {summary}");
            assert!(!summary.contains(['|', '\n']), "{code} breaks a table row");
        }
    }

    #[test]
    fn diag_ranges_follow_spec01_and_prefixes_follow_severity() {
        for &code in DiagCode::ALL {
            assert_eq!(Some(code.category()), range_category(code), "{code}");
            let expected = match code.default_severity() {
                Severity::Error => 'E',
                Severity::Warning => 'W',
                Severity::Note => 'N',
            };
            assert!(code.as_str().starts_with(expected), "{code}");
        }
    }

    #[test]
    fn diag_schema_v2_codes_are_appended_once() {
        let split = DiagCode::ALL
            .iter()
            .position(|&c| c == DiagCode::E8020)
            .and_then(|last_v1| last_v1.checked_add(1))
            .expect("E8020 is the last schema 1.x code");
        let (v1, v2) = DiagCode::ALL.split_at(split);
        assert!(
            v1.iter().all(|c| c.since_schema() == DiagSchema::V1),
            "schema 1.x codes"
        );
        assert!(
            v2.iter().all(|c| c.since_schema() == DiagSchema::V2),
            "schema 2.0.0 codes"
        );
        let v2_names: Vec<&str> = v2.iter().map(|c| c.as_str()).collect();
        let design_rows = design_v2_rows();
        let design_names: Vec<&str> = design_rows.iter().map(|(code, _)| code.as_str()).collect();
        assert_eq!(
            v2_names, design_names,
            "the schema 2.0.0 codes are design §3.7's"
        );
    }

    #[test]
    fn diag_design_codes_deserialise_with_their_summaries() {
        for (code, summary) in design_v2_rows() {
            let parsed =
                serde_json::from_value::<DiagCode>(serde_json::Value::String(code.clone())).ok();
            let note = DESIGN_NOTES
                .iter()
                .find(|(noted, _)| *noted == code)
                .map_or("", |(_, note)| note);
            let expected = summary.replacen(note, "", 1);
            assert_eq!(
                parsed.map(DiagCode::summary),
                Some(expected.as_str()),
                "{code} deserialises and carries design §3.7's summary"
            );
            assert_eq!(
                parsed.map(DiagCode::since_schema),
                Some(DiagSchema::V2),
                "{code}"
            );
        }
    }

    #[test]
    fn diag_spec12_reserved_codes_keep_their_meaning() {
        let in_reserved_range: Vec<DiagCode> = DiagCode::ALL
            .iter()
            .copied()
            .filter(|&c| (5020..=5027).contains(&c.number()))
            .collect();
        assert_eq!(
            in_reserved_range,
            [DiagCode::E5023],
            "only E5023 is implemented"
        );
        assert_eq!(
            DiagCode::E5023.summary(),
            "Policy source's chain or protocol is outside the policy mandate's chains or protocols.",
            "SPEC-12 meaning"
        );
    }

    #[test]
    fn diag_warnings_of_schema_v2() {
        let warnings: Vec<&str> = DiagCode::ALL
            .iter()
            .filter(|c| {
                c.since_schema() == DiagSchema::V2 && c.default_severity() == Severity::Warning
            })
            .map(|c| c.as_str())
            .collect();
        assert_eq!(warnings, ["W5048", "W6109", "W6110", "W6111", "W6114"]);
    }

    #[test]
    fn diag_code_numbers_are_unique_and_schema_v1_is_declared_in_numeric_order() {
        let numbers: BTreeSet<u16> = DiagCode::ALL.iter().map(|c| c.number()).collect();
        assert_eq!(
            numbers.len(),
            DiagCode::ALL.len(),
            "two codes share a number"
        );
        assert!(numbers.iter().all(|&n| n < u16::MAX), "every code parses");
        let v1: Vec<u16> = DiagCode::ALL
            .iter()
            .filter(|c| c.since_schema() == DiagSchema::V1)
            .map(|c| c.number())
            .collect();
        assert!(
            v1.windows(2).all(|pair| pair.first() < pair.get(1)),
            "schema 1.x codes keep their numeric registry order"
        );
        assert_eq!(DiagSchema::V1.as_str(), "1.0.0");
        assert_eq!(DiagSchema::V2.as_str(), "2.0.0");
    }

    #[test]
    fn diag_sort_canonical_orders_same_span_codes_by_number() {
        let span = SourceSpan {
            file_id: crate::source::FileId(0),
            start: 4,
            end: 9,
        };
        let mut envelope = DiagnosticEnvelope::new();
        for code in [
            DiagCode::W6109,
            DiagCode::E8020,
            DiagCode::E2002,
            DiagCode::E1201,
            DiagCode::E1001,
        ] {
            envelope.push(Diagnostic::new(code, "same span").with_span(span));
        }
        envelope.sort_canonical();
        let order: Vec<&str> = envelope
            .diagnostics
            .iter()
            .map(|d| d.code.as_str())
            .collect();
        assert_eq!(order, ["E1001", "E1201", "E2002", "W6109", "E8020"]);
    }

    #[test]
    fn diag_codes_serde_json_round_trip_by_name() {
        for &code in DiagCode::ALL {
            let text = serde_json::to_string(&code).expect("serialises");
            assert_eq!(text, format!("\"{code}\""));
            let back: DiagCode = serde_json::from_str(&text).expect("deserialises");
            assert_eq!(back, code);
        }
    }
}
