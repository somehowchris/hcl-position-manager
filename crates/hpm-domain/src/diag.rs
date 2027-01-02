//! Stable diagnostic code registry (`E0xxx..E9xxx`, `W2xxx`, `W3xxx`, `W5xxx`, `W6xxx`, `W9xxx`),
//! structured diagnostics, and machine-applicable text remediations (`SPEC-01 §8.3`, `ADR-030`).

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

    // === Schema 2.1.0: Reth ExEx live protection, ONNX sentinel & state indexing (ADR-030) ===

    // --- E90xx: Shared ExEx Core & Arbitrum Nitro Adapter (ADR-030, SPEC-14 §5.4, SPEC-15 §5.5) ---
    /// `ExEx` WAL or durable checkpoint is corrupt or unreadable (`ExExWalOrCheckpointCorrupt`).
    E9001,
    /// Canonical chain reorganization depth exceeded retained `ExEx` undo history (`ExExReorgDepthExceeded`).
    E9002,
    /// Canonical block parent hash or height does not continue the pinned overlay state (`OverlayPinContinuityMismatch`).
    E9003,
    /// Arbitrum Nitro sequencer feed sequence gap or transport disconnect detected (`NitroFeedSequenceGapOrDisconnect`).
    E9004,
    /// `ExEx` durable `FinishedHeight` watermark stalled behind the chain tip (`ExExFinishedHeightStalled`).
    E9005,
    /// Arbitrum Nitro sequencer feed message failed signature verification (`NitroFeedSignatureInvalid`).
    E9006,
    /// `ExEx` local IPC frame failed magic, CRC32C, or rkyv bytecheck validation (`ExExIpcFramingOrBytecheckError`).
    E9007,

    // --- E91xx: ExEx #1 Sentinel Hard Errors (SPEC-14 §5.4) ---
    /// Protection policy weakens or violates the strategy risk mandate (`ProtectPolicyMandateViolation`).
    E9100,
    /// Protection policy basis-point threshold or safety multiplier is out of bounds (`ProtectPolicyInvalidThresholdBps`).
    E9101,
    /// Protection policy exit recipient is neither the holder nor an allowed mandate recipient (`ProtectPolicyForeignRecipient`).
    E9102,
    /// No valid hot exit route or unwind plan is available for the triggered position (`SentinelHotExitRouteUnavailable`).
    E9110,
    /// Unconfirmed threat transaction failed Layer-1 anti-bait credibility verification (`SentinelAntiBaitCredibilityFailed`).
    E9111,
    /// Rolling 24-hour protection cost budget exhausted; automated exits paused (`SentinelGriefingBudgetExhausted`).
    E9112,
    /// ONNX inference sidecar returned a protocol or transport error (`SentinelOnnxSidecarProtocolError`).
    E9120,
    /// ONNX model SHA-256 digest or golden-vector self-test mismatched manifest pin (`SentinelOnnxManifestMismatch`).
    E9121,
    /// ONNX sidecar verdict probabilities are malformed or do not sum to 10,000 bps (`SentinelOnnxInvalidVerdict`).
    E9122,
    /// Guardian execution IPC peer credentials, HMAC authentication, or intent sequence check failed (`SentinelGuardianIpcAuthFailed`).
    E9130,

    // --- W91xx: ExEx #1 Sentinel Non-Blocking Warnings (SPEC-14 §5.4) ---
    /// Protection trigger fired in shadow mode; logged without dispatching execution (`SentinelShadowModeAlert`).
    W9150,
    /// ONNX inference sidecar unavailable or timed out; degraded to deterministic mode (`SentinelOnnxSidecarDegraded`).
    W9151,
    /// Preconfirmation subblock parent hash mismatched canonical Layer-0 tip; discarded (`SentinelPreconfBaseMismatch`).
    W9152,
    /// Sentinel watchlist revision is not yet acknowledged by the `ExEx` indexer (`SentinelWatchlistUnsynced`).
    W9153,
    /// Sentinel speculative simulation queue saturated; oldest lower-priority candidate dropped (`SentinelSimQueueBackpressure`).
    W9154,
    /// ONNX verdict uncertainty exceeded threshold; forced to alert-only handling (`SentinelHighUncertaintyAlertOnly`).
    W9155,

    // --- E92xx: ExEx #2 Universal Discovery & State Indexer Errors (SPEC-15 §5.5) ---
    /// Direct storage-slot decoder drifted from local REVM view check; switched to Tier-B fallback (`SlotDecoderDriftDetected`).
    E9201,
    /// Required Channel-3 selective REVM deep-call trace failed on a watched target (`SelectiveTraceRequiredTargetFailed`).
    E9202,
    /// Protocol factory creation log payload could not be decoded cleanly (`FactoryCreationLogCorrupt`).
    E9203,
    /// Required auxiliary undo delta is missing for a committed block in the `ExEx` journal (`UndoJournalAuxDeltaMissing`).
    E9204,
    /// Candidate `PoolSnapshot` v8 failed pre-publication invariant validation (`PoolSnapshotV8InvariantViolation`).
    E9205,
    /// Bootstrap snapshot block hash or state root mismatched the local execution node (`BackfillBootstrapStateRootMismatch`).
    E9206,
    /// Critical bridge pause, ISM change, ARM curse, or disputed root anomaly detected (`BridgeCriticalRiskAnomaly`).
    E9207,

    // --- W92xx: ExEx #2 Universal Discovery & State Indexer Warnings (SPEC-15 §5.5) ---
    /// Newly deployed contract matched heuristic pool fingerprint and was quarantined from active routing (`UnknownContractQuarantinedHeuristic`).
    W9250,
    /// Channel-3 selective REVM trace budget exceeded; trimmed lower-priority traces while retaining exact post-block state (`SelectiveTraceBudgetTrimmed`).
    W9251,
    /// Slow `ExEx` IPC subscriber lagged on lane 1; intermediate snapshot notifications coalesced (`SlowIpcSubscriberCoalesced`).
    W9252,
    /// Local node lacks historical receipts for cold start; fell back to local eRPC bootstrap (`PrunedNodeErpcBootstrapFallback`).
    W9253,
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
        Self::E9001,
        Self::E9002,
        Self::E9003,
        Self::E9004,
        Self::E9005,
        Self::E9006,
        Self::E9007,
        Self::E9100,
        Self::E9101,
        Self::E9102,
        Self::E9110,
        Self::E9111,
        Self::E9112,
        Self::E9120,
        Self::E9121,
        Self::E9122,
        Self::E9130,
        Self::W9150,
        Self::W9151,
        Self::W9152,
        Self::W9153,
        Self::W9154,
        Self::W9155,
        Self::E9201,
        Self::E9202,
        Self::E9203,
        Self::E9204,
        Self::E9205,
        Self::E9206,
        Self::E9207,
        Self::W9250,
        Self::W9251,
        Self::W9252,
        Self::W9253,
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
            Self::E9001 => "E9001",
            Self::E9002 => "E9002",
            Self::E9003 => "E9003",
            Self::E9004 => "E9004",
            Self::E9005 => "E9005",
            Self::E9006 => "E9006",
            Self::E9007 => "E9007",
            Self::E9100 => "E9100",
            Self::E9101 => "E9101",
            Self::E9102 => "E9102",
            Self::E9110 => "E9110",
            Self::E9111 => "E9111",
            Self::E9112 => "E9112",
            Self::E9120 => "E9120",
            Self::E9121 => "E9121",
            Self::E9122 => "E9122",
            Self::E9130 => "E9130",
            Self::W9150 => "W9150",
            Self::W9151 => "W9151",
            Self::W9152 => "W9152",
            Self::W9153 => "W9153",
            Self::W9154 => "W9154",
            Self::W9155 => "W9155",
            Self::E9201 => "E9201",
            Self::E9202 => "E9202",
            Self::E9203 => "E9203",
            Self::E9204 => "E9204",
            Self::E9205 => "E9205",
            Self::E9206 => "E9206",
            Self::E9207 => "E9207",
            Self::W9250 => "W9250",
            Self::W9251 => "W9251",
            Self::W9252 => "W9252",
            Self::W9253 => "W9253",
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
            | Self::W6114
            | Self::W9150
            | Self::W9151
            | Self::W9152
            | Self::W9153
            | Self::W9154
            | Self::W9155
            | Self::W9250
            | Self::W9251
            | Self::W9252
            | Self::W9253 => Severity::Warning,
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
            Self::E9001 => "ExEx WAL or durable checkpoint is corrupt or unreadable.",
            Self::E9002 => {
                "Canonical chain reorganization depth exceeded retained ExEx undo history."
            }
            Self::E9003 => {
                "Canonical block parent hash or height does not continue the pinned overlay state."
            }
            Self::E9004 => {
                "Arbitrum Nitro sequencer feed sequence gap or transport disconnect detected."
            }
            Self::E9005 => "ExEx durable FinishedHeight watermark stalled behind the chain tip.",
            Self::E9006 => "Arbitrum Nitro sequencer feed message failed signature verification.",
            Self::E9007 => {
                "ExEx local IPC frame failed magic, CRC32C, or rkyv bytecheck validation."
            }
            Self::E9100 => "Protection policy weakens or violates the strategy risk mandate.",
            Self::E9101 => {
                "Protection policy basis-point threshold or safety multiplier is out of bounds."
            }
            Self::E9102 => {
                "Protection policy exit recipient is neither the holder nor an allowed mandate recipient."
            }
            Self::E9110 => {
                "No valid hot exit route or unwind plan is available for the triggered position."
            }
            Self::E9111 => {
                "Unconfirmed threat transaction failed Layer-1 anti-bait credibility verification."
            }
            Self::E9112 => {
                "Rolling 24-hour protection cost budget exhausted; automated exits paused."
            }
            Self::E9120 => "ONNX inference sidecar returned a protocol or transport error.",
            Self::E9121 => {
                "ONNX model SHA-256 digest or golden-vector self-test mismatched manifest pin."
            }
            Self::E9122 => {
                "ONNX sidecar verdict probabilities are malformed or do not sum to 10,000 bps."
            }
            Self::E9130 => {
                "Guardian execution IPC peer credentials, HMAC authentication, or intent sequence check failed."
            }
            Self::W9150 => {
                "Protection trigger fired in shadow mode; logged without dispatching execution."
            }
            Self::W9151 => {
                "ONNX inference sidecar unavailable or timed out; degraded to deterministic mode."
            }
            Self::W9152 => {
                "Preconfirmation subblock parent hash mismatched canonical Layer-0 tip; discarded."
            }
            Self::W9153 => {
                "Sentinel watchlist revision is not yet acknowledged by the ExEx indexer."
            }
            Self::W9154 => {
                "Sentinel speculative simulation queue saturated; oldest lower-priority candidate dropped."
            }
            Self::W9155 => {
                "ONNX verdict uncertainty exceeded threshold; forced to alert-only handling."
            }
            Self::E9201 => {
                "Direct storage-slot decoder drifted from local REVM view check; switched to Tier-B fallback."
            }
            Self::E9202 => {
                "Required Channel-3 selective REVM deep-call trace failed on a watched target."
            }
            Self::E9203 => "Protocol factory creation log payload could not be decoded cleanly.",
            Self::E9204 => {
                "Required auxiliary undo delta is missing for a committed block in the ExEx journal."
            }
            Self::E9205 => "Candidate PoolSnapshot v8 failed pre-publication invariant validation.",
            Self::E9206 => {
                "Bootstrap snapshot block hash or state root mismatched the local execution node."
            }
            Self::E9207 => {
                "Critical bridge pause, ISM change, ARM curse, or disputed root anomaly detected."
            }
            Self::W9250 => {
                "Newly deployed contract matched heuristic pool fingerprint and was quarantined from active routing."
            }
            Self::W9251 => {
                "Channel-3 selective REVM trace budget exceeded; trimmed lower-priority traces while retaining exact post-block state."
            }
            Self::W9252 => {
                "Slow ExEx IPC subscriber lagged on lane 1; intermediate snapshot notifications coalesced."
            }
            Self::W9253 => {
                "Local node lacks historical receipts for cold start; fell back to local eRPC bootstrap."
            }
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
            Self::E9001
            | Self::E9002
            | Self::E9003
            | Self::E9004
            | Self::E9005
            | Self::E9006
            | Self::E9007
            | Self::E9100
            | Self::E9101
            | Self::E9102
            | Self::E9110
            | Self::E9111
            | Self::E9112
            | Self::E9120
            | Self::E9121
            | Self::E9122
            | Self::E9130
            | Self::W9150
            | Self::W9151
            | Self::W9152
            | Self::W9153
            | Self::W9154
            | Self::W9155
            | Self::E9201
            | Self::E9202
            | Self::E9203
            | Self::E9204
            | Self::E9205
            | Self::E9206
            | Self::E9207
            | Self::W9250
            | Self::W9251
            | Self::W9252
            | Self::W9253 => "ExEx Live Protection & Indexing",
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
            Self::E9001
            | Self::E9002
            | Self::E9003
            | Self::E9004
            | Self::E9005
            | Self::E9006
            | Self::E9007
            | Self::E9100
            | Self::E9101
            | Self::E9102
            | Self::E9110
            | Self::E9111
            | Self::E9112
            | Self::E9120
            | Self::E9121
            | Self::E9122
            | Self::E9130
            | Self::W9150
            | Self::W9151
            | Self::W9152
            | Self::W9153
            | Self::W9154
            | Self::W9155
            | Self::E9201
            | Self::E9202
            | Self::E9203
            | Self::E9204
            | Self::E9205
            | Self::E9206
            | Self::E9207
            | Self::W9250
            | Self::W9251
            | Self::W9252
            | Self::W9253 => DiagSchema::V21,
        }
    }

    /// Numeric part of the code (`E2103` → `2103`): the order of
    /// [`DiagnosticEnvelope::sort_canonical`] (`SPEC-01 §1`).
    #[inline]
    const fn number(self) -> u16 {
        let &[_, b0, b1, b2, b3] = self.as_str().as_bytes() else {
            return u16::MAX;
        };
        let d0 = b0.wrapping_sub(b'0');
        let d1 = b1.wrapping_sub(b'0');
        let d2 = b2.wrapping_sub(b'0');
        let d3 = b3.wrapping_sub(b'0');
        if d0 > 9 || d1 > 9 || d2 > 9 || d3 > 9 {
            return u16::MAX;
        }
        let n0 = u16::from_le_bytes([d0, 0]);
        let n1 = u16::from_le_bytes([d1, 0]);
        let n2 = u16::from_le_bytes([d2, 0]);
        let n3 = u16::from_le_bytes([d3, 0]);
        n0.wrapping_mul(1000)
            .wrapping_add(n1.wrapping_mul(100))
            .wrapping_add(n2.wrapping_mul(10))
            .wrapping_add(n3)
    }

    /// Compact 16-bit canonical ordering key matching [`Self::cmp_canonical`] (`(number << 2) | prefix`),
    /// computed in a single pass over the 5-byte ASCII code string.
    #[inline]
    const fn canonical_rank(self) -> u16 {
        let &[p, b0, b1, b2, b3] = self.as_str().as_bytes() else {
            return u16::MAX;
        };
        let d0 = b0.wrapping_sub(b'0');
        let d1 = b1.wrapping_sub(b'0');
        let d2 = b2.wrapping_sub(b'0');
        let d3 = b3.wrapping_sub(b'0');
        if d0 > 9 || d1 > 9 || d2 > 9 || d3 > 9 {
            return u16::MAX;
        }
        let n0 = u16::from_le_bytes([d0, 0]);
        let n1 = u16::from_le_bytes([d1, 0]);
        let n2 = u16::from_le_bytes([d2, 0]);
        let n3 = u16::from_le_bytes([d3, 0]);
        let num = n0
            .wrapping_mul(1000)
            .wrapping_add(n1.wrapping_mul(100))
            .wrapping_add(n2.wrapping_mul(10))
            .wrapping_add(n3);
        let prefix: u16 = match p {
            b'E' => 0,
            b'N' => 1,
            b'W' => 2,
            _ => 3,
        };
        num.wrapping_shl(2) | prefix
    }

    #[inline]
    fn cmp_canonical(self, other: Self) -> core::cmp::Ordering {
        if self == other {
            return core::cmp::Ordering::Equal;
        }
        let ra = self.canonical_rank();
        let rb = other.canonical_rank();
        if ra != rb {
            return ra.cmp(&rb);
        }
        self.number()
            .cmp(&other.number())
            .then_with(|| self.as_str().cmp(other.as_str()))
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
    /// Schema 2.1.0 (`"2.1.0"`), Reth `ExEx` live protection, ONNX sentinel, and state indexing (`ADR-030`).
    V21,
}

impl DiagSchema {
    /// Version string as `diagnostics.json` writes it (`"1.0.0"`, `"2.0.0"`, or `"2.1.0"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "1.0.0",
            Self::V2 => "2.0.0",
            Self::V21 => "2.1.0",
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
    /// Stable diagnostic code (`E0xxx..E9xxx`, `W2xxx`, `W3xxx`, `W5xxx`, `W6xxx`, `W9xxx`).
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
        let len = self.diagnostics.len();
        if len <= 1 {
            return;
        }
        if is_canonically_sorted(&self.diagnostics) {
            return;
        }
        if len <= 24 {
            self.sort_canonical_direct();
            return;
        }
        let Ok(len_u32) = u32::try_from(len) else {
            self.sort_canonical_direct();
            return;
        };
        if len_u32 == u32::MAX {
            self.sort_canonical_direct();
            return;
        }
        self.sort_canonical_indirect(len);
    }

    fn sort_canonical_direct(&mut self) {
        self.diagnostics.sort_by(cmp_diagnostic_canonical);
    }

    /// Indirect 16-byte key sort + fused-histogram 8-bit LSD radix on `(file_id, start, end)` and
    /// `None`-span `(code_rank, message)` + in-place `O(N)` cycle permutation (zero `Diagnostic`
    /// scratch allocation, lazy `Some`-span buffer allocation, and cache-local prefix tie sorting).
    fn sort_canonical_indirect(&mut self, len: usize) {
        let use_radix = len >= 256;
        let some_cap = if use_radix {
            len.saturating_mul(2)
        } else {
            len
        };
        let (mut none_entries, mut storage) = alloc_indirect_buffers(&self.diagnostics, some_cap);

        let mut first_file = 0u32;
        let mut first_start = 0u32;
        let mut file_diff = 0u32;
        let mut start_diff = 0u32;
        let mut start_b0 = [0u32; 256];
        let mut start_b1 = [0u32; 256];
        let mut start_b2 = [0u32; 256];
        let mut file_b0 = [0u32; 256];

        let mut first_none_rank = 0u16;
        let mut none_rank_diff = 0u16;
        let mut first_none_msg: Option<&str> = None;
        let mut none_msgs = MsgUniformity::Uniform;

        for (i, d) in self.diagnostics.iter().enumerate() {
            let idx = u32::try_from(i).unwrap_or(0);
            match d.primary_span {
                None => {
                    let rank = d.code.canonical_rank();
                    if let Some(first_msg) = first_none_msg {
                        none_rank_diff |= rank ^ first_none_rank;
                        if matches!(none_msgs, MsgUniformity::Uniform)
                            && d.message.as_str() != first_msg
                        {
                            none_msgs = MsgUniformity::Varied;
                        }
                    } else {
                        first_none_rank = rank;
                        first_none_msg = Some(d.message.as_str());
                        if none_entries.capacity() == 0 {
                            none_entries.reserve((len / 8).saturating_add(8));
                        }
                    }
                    none_entries.push((rank, idx));
                }
                Some(s) => {
                    let fk = s.file_id.0;
                    if storage.is_empty() {
                        first_file = fk;
                        first_start = s.start;
                        if storage.capacity() == 0 {
                            let rem = len.saturating_sub(i);
                            reserve_some_storage(
                                &mut storage,
                                if use_radix {
                                    rem.saturating_mul(2)
                                } else {
                                    rem
                                },
                            );
                        }
                    } else {
                        file_diff |= fk ^ first_file;
                        start_diff |= s.start ^ first_start;
                    }
                    if use_radix {
                        inc_hist(&mut start_b0, s.start & 0xFF);
                        inc_hist(&mut start_b1, (s.start >> 8) & 0xFF);
                        inc_hist(&mut start_b2, (s.start >> 16) & 0xFF);
                        inc_hist(&mut file_b0, fk & 0xFF);
                    }
                    storage.push(DiagSortEntry {
                        file_key: fk,
                        start: s.start,
                        end: s.end,
                        idx,
                    });
                }
            }
        }

        let diags = self.diagnostics.as_slice();
        if none_entries.len() > 1 {
            sort_none_entries(&mut none_entries, diags, none_rank_diff, none_msgs);
        }
        let some_len = storage.len();
        let active_half = sort_some_entries(
            &mut storage,
            some_len,
            RadixPlan {
                start_diff,
                file_diff,
                start_b0: &start_b0,
                start_b1: &start_b1,
                start_b2: &start_b2,
                file_b0: &file_b0,
            },
            diags,
        );
        apply_sorted_order(
            &mut self.diagnostics,
            &mut none_entries,
            &mut storage,
            some_len,
            active_half,
        );
    }
}

#[inline]
fn alloc_indirect_buffers(
    diags: &[Diagnostic],
    some_cap: usize,
) -> (Vec<(u16, u32)>, Vec<DiagSortEntry>) {
    if diags.first().is_some_and(|d| d.primary_span.is_some()) {
        (Vec::new(), Vec::with_capacity(some_cap))
    } else {
        (Vec::with_capacity(diags.len()), Vec::new())
    }
}

#[derive(Clone, Copy)]
enum MsgUniformity {
    Uniform,
    Varied,
}

#[cold]
#[inline(never)]
fn reserve_some_storage(storage: &mut Vec<DiagSortEntry>, cap: usize) {
    storage.reserve(cap);
}

fn sort_some_entries(
    storage: &mut Vec<DiagSortEntry>,
    some_len: usize,
    plan: RadixPlan<'_>,
    diags: &[Diagnostic],
) -> RadixHalf {
    if some_len >= 256 {
        return radix_sort_diag_entries(storage, some_len, plan, diags);
    }
    if some_len > 1 {
        storage.sort_unstable_by(|a, b| {
            a.file_key
                .cmp(&b.file_key)
                .then_with(|| a.start.cmp(&b.start))
                .then_with(|| a.end.cmp(&b.end))
                .then_with(|| cmp_span_code_msg_tie(diags, a.idx, b.idx))
        });
    }
    RadixHalf::First
}

#[inline]
fn cmp_diagnostic_canonical(a: &Diagnostic, b: &Diagnostic) -> core::cmp::Ordering {
    match (a.primary_span, b.primary_span) {
        (None, None) => a
            .code
            .cmp_canonical(b.code)
            .then_with(|| a.message.cmp(&b.message)),
        (None, Some(_)) => core::cmp::Ordering::Less,
        (Some(_), None) => core::cmp::Ordering::Greater,
        (Some(sa), Some(sb)) => sa
            .file_id
            .0
            .cmp(&sb.file_id.0)
            .then_with(|| sa.start.cmp(&sb.start))
            .then_with(|| sa.end.cmp(&sb.end))
            .then_with(|| a.code.cmp_canonical(b.code))
            .then_with(|| a.message.cmp(&b.message)),
    }
}

#[inline]
fn is_canonically_sorted(diags: &[Diagnostic]) -> bool {
    diags.windows(2).all(|pair| {
        matches!(
            pair,
            [a, b] if cmp_diagnostic_canonical(a, b) != core::cmp::Ordering::Greater
        )
    })
}

#[inline]
fn msg_prefix8(msg: &str) -> u64 {
    let bytes = msg.as_bytes();
    if let Some(chunk) = bytes.get(..8) {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(chunk);
        return u64::from_be_bytes(buf);
    }
    let mut buf = [0u8; 8];
    if let Some(dst) = buf.get_mut(..bytes.len()) {
        dst.copy_from_slice(bytes);
    }
    u64::from_be_bytes(buf)
}

#[derive(Clone, Copy)]
struct MsgTieKey<'a> {
    prefix: u64,
    msg: &'a str,
    idx: u32,
}

#[inline]
fn cmp_msg_tie_key(a: &MsgTieKey<'_>, b: &MsgTieKey<'_>) -> core::cmp::Ordering {
    if a.prefix != b.prefix {
        return a.prefix.cmp(&b.prefix);
    }
    let msg_ord = if a.msg.len() <= 8 && b.msg.len() <= 8 {
        a.msg.len().cmp(&b.msg.len())
    } else {
        a.msg.cmp(b.msg)
    };
    msg_ord.then_with(|| a.idx.cmp(&b.idx))
}

fn radix_scatter_none(src: &[(u16, u32)], dst: &mut [(u16, u32)], counts: &[u32; 256], shift: u32) {
    let mut offsets = [0usize; 256];
    let mut sum = 0usize;
    for (slot, &count) in offsets.iter_mut().zip(counts.iter()) {
        *slot = sum;
        sum = sum.saturating_add(usize::try_from(count).unwrap_or(0));
    }
    for &entry in src {
        let bucket = usize::from((entry.0 >> shift) & 0xFF);
        if let Some(pos) = offsets.get_mut(bucket) {
            if let Some(out) = dst.get_mut(*pos) {
                *out = entry;
            }
            *pos = pos.saturating_add(1);
        }
    }
}

fn sort_equal_rank_none_run<'a>(
    run: &mut [(u16, u32)],
    diags: &'a [Diagnostic],
    scratch: &mut Vec<MsgTieKey<'a>>,
) {
    if run.len() == 2 {
        if let (Some(&(_, ia)), Some(&(_, ib))) = (run.first(), run.get(1))
            && let (Some(da), Some(db)) = (
                diags.get(usize::try_from(ia).unwrap_or(0)),
                diags.get(usize::try_from(ib).unwrap_or(0)),
            )
            && da.message.cmp(&db.message).then_with(|| ia.cmp(&ib)) == core::cmp::Ordering::Greater
        {
            run.swap(0, 1);
        }
        return;
    }
    // Single pass: extract cache-local `(prefix8, &str, idx)` while checking if already ordered.
    scratch.clear();
    scratch.reserve(run.len());
    let mut already_sorted = true;
    let mut prev_key: Option<MsgTieKey<'a>> = None;
    for &(_, idx) in run.iter() {
        let msg = diags
            .get(usize::try_from(idx).unwrap_or(0))
            .map_or("", |d| d.message.as_str());
        let key = MsgTieKey {
            prefix: msg_prefix8(msg),
            msg,
            idx,
        };
        if already_sorted
            && let Some(prev) = prev_key
            && cmp_msg_tie_key(&prev, &key) == core::cmp::Ordering::Greater
        {
            already_sorted = false;
        }
        prev_key = Some(key);
        scratch.push(key);
    }
    if already_sorted {
        return;
    }
    scratch.sort_unstable_by(cmp_msg_tie_key);
    for (dst, key) in run.iter_mut().zip(scratch.iter()) {
        dst.1 = key.idx;
    }
}

fn sort_none_entries(
    entries: &mut [(u16, u32)],
    diags: &[Diagnostic],
    rank_diff: u16,
    msgs: MsgUniformity,
) {
    let len = entries.len();
    let uniform = matches!(msgs, MsgUniformity::Uniform);
    if len < 64 {
        if uniform {
            entries.sort_unstable_by(|&(ra, ia), &(rb, ib)| {
                if ra != rb {
                    ra.cmp(&rb)
                } else if ra == u16::MAX {
                    cmp_none_tie(diags, ra, ia, rb, ib)
                } else {
                    ia.cmp(&ib)
                }
            });
        } else {
            entries.sort_unstable_by(|&(ra, ia), &(rb, ib)| cmp_none_tie(diags, ra, ia, rb, ib));
        }
        return;
    }
    if rank_diff != 0 {
        let mut h0 = [0u32; 256];
        let mut h1 = [0u32; 256];
        let do_lo = (rank_diff & 0xFF) != 0;
        let do_hi = (rank_diff >> 8) != 0;
        for &(r, _) in entries.iter() {
            if do_lo {
                inc_hist(&mut h0, u32::from(r & 0xFF));
            }
            if do_hi {
                inc_hist(&mut h1, u32::from(r >> 8));
            }
        }
        let mut scratch = vec![(0u16, 0u32); len];
        let mut in_scratch = if do_lo {
            radix_scatter_none(entries, &mut scratch, &h0, 0);
            true
        } else {
            false
        };
        if do_hi {
            if in_scratch {
                radix_scatter_none(&scratch, entries, &h1, 8);
                in_scratch = false;
            } else {
                radix_scatter_none(entries, &mut scratch, &h1, 8);
                in_scratch = true;
            }
        }
        if in_scratch {
            entries.copy_from_slice(&scratch);
        }
    }
    if uniform && entries.iter().all(|&(r, _)| r != u16::MAX) {
        return;
    }

    let mut msg_scratch: Vec<MsgTieKey<'_>> = Vec::new();
    let mut run_start = 0usize;
    while run_start < len {
        let Some(&(head_rank, _)) = entries.get(run_start) else {
            break;
        };
        let mut run_end = run_start.saturating_add(1);
        while let Some(&(r, _)) = entries.get(run_end) {
            if r == head_rank {
                run_end = run_end.saturating_add(1);
            } else {
                break;
            }
        }
        if run_end.saturating_sub(run_start) > 1
            && let Some(run) = entries.get_mut(run_start..run_end)
        {
            if head_rank == u16::MAX {
                run.sort_unstable_by(|&(ra, ia), &(rb, ib)| cmp_none_tie(diags, ra, ia, rb, ib));
            } else if !uniform {
                sort_equal_rank_none_run(run, diags, &mut msg_scratch);
            }
        }
        run_start = run_end;
    }
}

#[derive(Clone, Copy)]
enum RadixHalf {
    First,
    Second,
}

fn apply_sorted_order(
    diags: &mut [Diagnostic],
    none_entries: &mut [(u16, u32)],
    storage: &mut [DiagSortEntry],
    some_len: usize,
    active_half: RadixHalf,
) {
    if none_entries.is_empty() {
        let keys_slice = match active_half {
            RadixHalf::Second => storage.get_mut(some_len..some_len.saturating_mul(2)),
            RadixHalf::First => storage.get_mut(..some_len),
        };
        if let Some(keys) = keys_slice {
            permute_diagnostics_in_place(diags, keys);
        }
        return;
    }
    if some_len == 0 {
        permute_diagnostics_by_none_entries(diags, none_entries);
        return;
    }

    let mut perm = Vec::with_capacity(diags.len());
    for &(_, idx) in none_entries.iter() {
        perm.push(idx);
    }
    let some_keys = match active_half {
        RadixHalf::Second => storage.get(some_len..some_len.saturating_mul(2)),
        RadixHalf::First => storage.get(..some_len),
    };
    if let Some(keys) = some_keys {
        for entry in keys {
            perm.push(entry.idx);
        }
    }
    permute_diagnostics_by_indices(diags, &mut perm);
}

/// Applies target permutation `entries[dst].1 = src` in place in `O(N)` swaps (zero `perm` alloc).
fn permute_diagnostics_by_none_entries(diags: &mut [Diagnostic], entries: &mut [(u16, u32)]) {
    const DONE: u32 = u32::MAX;
    let len = entries.len();
    for start in 0..len {
        let Some(first_src) = entries.get(start).map(|e| e.1) else {
            break;
        };
        let start_u32 = u32::try_from(start).unwrap_or(DONE);
        if first_src == DONE || first_src == start_u32 {
            if let Some(slot) = entries.get_mut(start) {
                slot.1 = DONE;
            }
            continue;
        }
        let mut cur = start;
        while let Some(slot) = entries.get_mut(cur) {
            let next_u32 = slot.1;
            slot.1 = DONE;
            if next_u32 == start_u32 || next_u32 == DONE {
                break;
            }
            let next = usize::try_from(next_u32).unwrap_or(start);
            diags.swap(cur, next);
            cur = next;
        }
    }
}

/// Applies target permutation `keys[dst].idx = src` in place in `O(N)` swaps.
fn permute_diagnostics_in_place(diags: &mut [Diagnostic], keys: &mut [DiagSortEntry]) {
    const DONE: u32 = u32::MAX;
    let len = keys.len();
    for start in 0..len {
        let Some(first_src) = keys.get(start).map(|e| e.idx) else {
            break;
        };
        let start_u32 = u32::try_from(start).unwrap_or(DONE);
        if first_src == DONE || first_src == start_u32 {
            if let Some(slot) = keys.get_mut(start) {
                slot.idx = DONE;
            }
            continue;
        }
        let mut cur = start;
        while let Some(slot) = keys.get_mut(cur) {
            let next_u32 = slot.idx;
            slot.idx = DONE;
            if next_u32 == start_u32 || next_u32 == DONE {
                break;
            }
            let next = usize::try_from(next_u32).unwrap_or(start);
            diags.swap(cur, next);
            cur = next;
        }
    }
}

/// Applies target permutation `perm[dst] = src` in place in `O(N)` swaps.
fn permute_diagnostics_by_indices(diags: &mut [Diagnostic], perm: &mut [u32]) {
    const DONE: u32 = u32::MAX;
    let len = perm.len();
    for start in 0..len {
        let Some(&first_src) = perm.get(start) else {
            break;
        };
        let start_u32 = u32::try_from(start).unwrap_or(DONE);
        if first_src == DONE || first_src == start_u32 {
            if let Some(slot) = perm.get_mut(start) {
                *slot = DONE;
            }
            continue;
        }
        let mut cur = start;
        while let Some(slot) = perm.get_mut(cur) {
            let next_u32 = *slot;
            *slot = DONE;
            if next_u32 == start_u32 || next_u32 == DONE {
                break;
            }
            let next = usize::try_from(next_u32).unwrap_or(start);
            diags.swap(cur, next);
            cur = next;
        }
    }
}

#[derive(Clone, Copy)]
struct DiagSortEntry {
    file_key: u32,
    start: u32,
    end: u32,
    idx: u32,
}

#[derive(Clone, Copy)]
enum RadixField {
    FileKey,
    Start,
    End,
}

#[derive(Clone, Copy)]
struct RadixPlan<'a> {
    start_diff: u32,
    file_diff: u32,
    start_b0: &'a [u32; 256],
    start_b1: &'a [u32; 256],
    start_b2: &'a [u32; 256],
    file_b0: &'a [u32; 256],
}

#[inline]
fn inc_hist(hist: &mut [u32; 256], byte: u32) {
    let bucket = usize::try_from(byte).unwrap_or(0);
    if let Some(c) = hist.get_mut(bucket) {
        *c = c.wrapping_add(1);
    }
}

#[inline]
fn cmp_none_tie(diags: &[Diagnostic], ra: u16, ia: u32, rb: u16, ib: u32) -> core::cmp::Ordering {
    if ra != rb {
        return ra.cmp(&rb);
    }
    let a_idx = usize::try_from(ia).unwrap_or(0);
    let b_idx = usize::try_from(ib).unwrap_or(0);
    let (Some(da), Some(db)) = (diags.get(a_idx), diags.get(b_idx)) else {
        return ia.cmp(&ib);
    };
    let code_ord = if ra == u16::MAX {
        da.code.cmp_canonical(db.code)
    } else {
        core::cmp::Ordering::Equal
    };
    code_ord
        .then_with(|| da.message.cmp(&db.message))
        .then_with(|| ia.cmp(&ib))
}

#[inline]
fn cmp_span_code_msg_tie(diags: &[Diagnostic], a_raw: u32, b_raw: u32) -> core::cmp::Ordering {
    let a_idx = usize::try_from(a_raw).unwrap_or(0);
    let b_idx = usize::try_from(b_raw).unwrap_or(0);
    let (Some(da), Some(db)) = (diags.get(a_idx), diags.get(b_idx)) else {
        return a_raw.cmp(&b_raw);
    };
    da.code
        .cmp_canonical(db.code)
        .then_with(|| da.message.cmp(&db.message))
        .then_with(|| a_raw.cmp(&b_raw))
}

#[inline]
fn cmp_diag_tie(diags: &[Diagnostic], a: &DiagSortEntry, b: &DiagSortEntry) -> core::cmp::Ordering {
    a.end
        .cmp(&b.end)
        .then_with(|| cmp_span_code_msg_tie(diags, a.idx, b.idx))
}

#[inline]
fn radix_scatter_from_counts(
    src: &[DiagSortEntry],
    dst: &mut [DiagSortEntry],
    counts: &[u32; 256],
    shift: u32,
    field: RadixField,
) {
    let mut offsets = [0usize; 256];
    let mut sum = 0usize;
    for (slot, &count) in offsets.iter_mut().zip(counts.iter()) {
        *slot = sum;
        sum = sum.saturating_add(usize::try_from(count).unwrap_or(0));
    }
    for &entry in src {
        let word = match field {
            RadixField::FileKey => entry.file_key,
            RadixField::Start => entry.start,
            RadixField::End => entry.end,
        };
        let bucket = usize::try_from((word >> shift) & 0xFF).unwrap_or(0);
        if let Some(pos) = offsets.get_mut(bucket) {
            if let Some(out) = dst.get_mut(*pos) {
                *out = entry;
            }
            *pos = pos.saturating_add(1);
        }
    }
}

#[cold]
#[inline(never)]
fn radix_pass_unfused(
    src: &[DiagSortEntry],
    dst: &mut [DiagSortEntry],
    shift: u32,
    field: RadixField,
) {
    let mut counts = [0u32; 256];
    for entry in src {
        let word = match field {
            RadixField::FileKey => entry.file_key,
            RadixField::Start => entry.start,
            RadixField::End => entry.end,
        };
        inc_hist(&mut counts, (word >> shift) & 0xFF);
    }
    radix_scatter_from_counts(src, dst, &counts, shift, field);
}

const RANK_OVERFLOW_U32: u32 = 65_535;

/// Sorts a same-`(file_key, start, end)` run in place by `(code.canonical_rank(), message, idx)`,
/// reusing `entry.file_key` for cached `canonical_rank` and `scratch` (the inactive half of
/// `storage`) as the radix buffer with zero extra vector allocations for rank bucketing.
fn sort_same_span_tie_run<'a>(
    run: &mut [DiagSortEntry],
    scratch: &mut [DiagSortEntry],
    diags: &'a [Diagnostic],
    msg_scratch: &mut Vec<MsgTieKey<'a>>,
) {
    let len = run.len();
    let mut first_rank = 0u32;
    let mut rank_diff = 0u32;
    let mut first_msg: Option<&str> = None;
    let mut all_msgs_equal = true;
    for (pos, entry) in run.iter_mut().enumerate() {
        let (rank, msg) = diags
            .get(usize::try_from(entry.idx).unwrap_or(0))
            .map_or((RANK_OVERFLOW_U32, ""), |d| {
                (u32::from(d.code.canonical_rank()), d.message.as_str())
            });
        entry.file_key = rank;
        if pos == 0 {
            first_rank = rank;
            first_msg = Some(msg);
        } else {
            rank_diff |= rank ^ first_rank;
            if all_msgs_equal && first_msg.is_some_and(|fm| fm != msg) {
                all_msgs_equal = false;
            }
        }
    }
    if len < 64 {
        sort_small_same_span_run(
            run,
            diags,
            if all_msgs_equal {
                MsgUniformity::Uniform
            } else {
                MsgUniformity::Varied
            },
        );
        return;
    }

    if rank_diff != 0 {
        let do_lo = (rank_diff & 0xFF) != 0;
        let do_hi = ((rank_diff >> 8) & 0xFF) != 0;
        let mut h0 = [0u32; 256];
        let mut h1 = [0u32; 256];
        for entry in run.iter() {
            if do_lo {
                inc_hist(&mut h0, entry.file_key & 0xFF);
            }
            if do_hi {
                inc_hist(&mut h1, (entry.file_key >> 8) & 0xFF);
            }
        }
        let mut in_scratch = if do_lo {
            radix_scatter_from_counts(run, scratch, &h0, 0, RadixField::FileKey);
            true
        } else {
            false
        };
        if do_hi {
            if in_scratch {
                radix_scatter_from_counts(scratch, run, &h1, 8, RadixField::FileKey);
                in_scratch = false;
            } else {
                radix_scatter_from_counts(run, scratch, &h1, 8, RadixField::FileKey);
                in_scratch = true;
            }
        }
        if in_scratch {
            run.copy_from_slice(scratch);
        }
    }
    if all_msgs_equal && run.iter().all(|e| e.file_key != RANK_OVERFLOW_U32) {
        return;
    }

    let mut r_start = 0usize;
    while r_start < len {
        let Some(head_rank) = run.get(r_start).map(|e| e.file_key) else {
            break;
        };
        let mut r_end = r_start.saturating_add(1);
        while let Some(cur) = run.get(r_end) {
            if cur.file_key == head_rank {
                r_end = r_end.saturating_add(1);
            } else {
                break;
            }
        }
        if r_end.saturating_sub(r_start) > 1
            && let Some(bucket) = run.get_mut(r_start..r_end)
        {
            if head_rank == RANK_OVERFLOW_U32 {
                bucket.sort_unstable_by(|a, b| cmp_span_code_msg_tie(diags, a.idx, b.idx));
            } else if !all_msgs_equal {
                sort_equal_rank_diag_run(bucket, diags, msg_scratch);
            }
        }
        r_start = r_end;
    }
}

fn sort_small_same_span_run(run: &mut [DiagSortEntry], diags: &[Diagnostic], msgs: MsgUniformity) {
    if matches!(msgs, MsgUniformity::Uniform) {
        run.sort_unstable_by(|a, b| {
            if a.file_key != b.file_key {
                a.file_key.cmp(&b.file_key)
            } else if a.file_key == RANK_OVERFLOW_U32 {
                cmp_span_code_msg_tie(diags, a.idx, b.idx)
            } else {
                a.idx.cmp(&b.idx)
            }
        });
    } else {
        run.sort_unstable_by(|a, b| {
            if a.file_key != b.file_key {
                return a.file_key.cmp(&b.file_key);
            }
            let ra = u16::try_from(a.file_key).unwrap_or(u16::MAX);
            let rb = u16::try_from(b.file_key).unwrap_or(u16::MAX);
            cmp_none_tie(diags, ra, a.idx, rb, b.idx)
        });
    }
}

fn sort_equal_rank_diag_run<'a>(
    run: &mut [DiagSortEntry],
    diags: &'a [Diagnostic],
    scratch: &mut Vec<MsgTieKey<'a>>,
) {
    if run.len() == 2 {
        if let (Some(a), Some(b)) = (run.first().copied(), run.get(1).copied())
            && let (Some(da), Some(db)) = (
                diags.get(usize::try_from(a.idx).unwrap_or(0)),
                diags.get(usize::try_from(b.idx).unwrap_or(0)),
            )
            && da.message.cmp(&db.message).then_with(|| a.idx.cmp(&b.idx))
                == core::cmp::Ordering::Greater
        {
            run.swap(0, 1);
        }
        return;
    }
    scratch.clear();
    scratch.reserve(run.len());
    let mut already_sorted = true;
    let mut prev_key: Option<MsgTieKey<'a>> = None;
    for entry in run.iter() {
        let msg = diags
            .get(usize::try_from(entry.idx).unwrap_or(0))
            .map_or("", |d| d.message.as_str());
        let key = MsgTieKey {
            prefix: msg_prefix8(msg),
            msg,
            idx: entry.idx,
        };
        if already_sorted
            && let Some(prev) = prev_key
            && cmp_msg_tie_key(&prev, &key) == core::cmp::Ordering::Greater
        {
            already_sorted = false;
        }
        prev_key = Some(key);
        scratch.push(key);
    }
    if already_sorted {
        return;
    }
    scratch.sort_unstable_by(cmp_msg_tie_key);
    for (dst, key) in run.iter_mut().zip(scratch.iter()) {
        dst.idx = key.idx;
    }
}

fn radix_sort_same_start_run<'a>(
    run: &mut [DiagSortEntry],
    scratch: &mut [DiagSortEntry],
    diags: &'a [Diagnostic],
    msg_scratch: &mut Vec<MsgTieKey<'a>>,
) {
    let run_len = run.len();
    if run_len < 64 {
        run.sort_unstable_by(|x, y| cmp_diag_tie(diags, x, y));
        return;
    }
    let Some(first_end) = run.first().map(|e| e.end) else {
        return;
    };
    let mut end_diff = 0u32;
    let mut b0 = [0u32; 256];
    let mut b1 = [0u32; 256];
    let mut b2 = [0u32; 256];
    let mut b3 = [0u32; 256];
    for entry in run.iter() {
        end_diff |= entry.end ^ first_end;
        inc_hist(&mut b0, entry.end & 0xFF);
        inc_hist(&mut b1, (entry.end >> 8) & 0xFF);
        inc_hist(&mut b2, (entry.end >> 16) & 0xFF);
        inc_hist(&mut b3, (entry.end >> 24) & 0xFF);
    }
    if end_diff != 0 {
        let mut in_scratch = false;
        for (shift, hist) in [(0u32, &b0), (8, &b1), (16, &b2), (24, &b3)] {
            if ((end_diff >> shift) & 0xFF) != 0 {
                if in_scratch {
                    radix_scatter_from_counts(scratch, run, hist, shift, RadixField::End);
                } else {
                    radix_scatter_from_counts(run, scratch, hist, shift, RadixField::End);
                }
                in_scratch = !in_scratch;
            }
        }
        if in_scratch {
            run.copy_from_slice(scratch);
        }
    }

    let mut sub_start = 0usize;
    while sub_start < run_len {
        let Some(sub_head) = run.get(sub_start).copied() else {
            break;
        };
        let mut sub_end = sub_start.saturating_add(1);
        while let Some(cur) = run.get(sub_end) {
            if cur.end == sub_head.end {
                sub_end = sub_end.saturating_add(1);
            } else {
                break;
            }
        }
        let sub_len = sub_end.saturating_sub(sub_start);
        if sub_len == 2 {
            if let Some(second) = run.get(sub_start.saturating_add(1)).copied()
                && cmp_span_code_msg_tie(diags, sub_head.idx, second.idx)
                    == core::cmp::Ordering::Greater
            {
                run.swap(sub_start, sub_start.saturating_add(1));
            }
        } else if sub_len > 2
            && let (Some(sub_run), Some(sub_scratch)) = (
                run.get_mut(sub_start..sub_end),
                scratch.get_mut(sub_start..sub_end),
            )
        {
            sort_same_span_tie_run(sub_run, sub_scratch, diags, msg_scratch);
        }
        sub_start = sub_end;
    }
}

fn resolve_same_start_ties(
    keys: &mut [DiagSortEntry],
    other: &mut [DiagSortEntry],
    diags: &[Diagnostic],
) {
    let len = keys.len();
    let mut msg_scratch: Vec<MsgTieKey<'_>> = Vec::new();
    let mut run_start = 0usize;
    while run_start < len {
        let Some(head) = keys.get(run_start).copied() else {
            break;
        };
        let mut run_end = run_start.saturating_add(1);
        while let Some(cur) = keys.get(run_end) {
            if cur.file_key == head.file_key && cur.start == head.start {
                run_end = run_end.saturating_add(1);
            } else {
                break;
            }
        }
        let run_len = run_end.saturating_sub(run_start);
        if run_len == 2 {
            if let Some(second) = keys.get(run_start.saturating_add(1)).copied()
                && cmp_diag_tie(diags, &head, &second) == core::cmp::Ordering::Greater
            {
                keys.swap(run_start, run_start.saturating_add(1));
            }
        } else if run_len >= 64 {
            if let (Some(run), Some(scratch)) = (
                keys.get_mut(run_start..run_end),
                other.get_mut(run_start..run_end),
            ) {
                radix_sort_same_start_run(run, scratch, diags, &mut msg_scratch);
            }
        } else if run_len > 2
            && let Some(run) = keys.get_mut(run_start..run_end)
        {
            run.sort_unstable_by(|x, y| cmp_diag_tie(diags, x, y));
        }
        run_start = run_end;
    }
}

fn radix_sort_diag_entries(
    storage: &mut Vec<DiagSortEntry>,
    len: usize,
    plan: RadixPlan<'_>,
    diags: &[Diagnostic],
) -> RadixHalf {
    let mut in_b = false;
    let dummy = DiagSortEntry {
        file_key: 0,
        start: 0,
        end: 0,
        idx: 0,
    };
    if (plan.start_diff | plan.file_diff) == 0 {
        if storage.len() < len.saturating_mul(2) {
            storage.resize(len.saturating_mul(2), dummy);
        }
        let (keys, other) = storage.split_at_mut(len);
        let mut msg_scratch: Vec<MsgTieKey<'_>> = Vec::new();
        radix_sort_same_start_run(keys, other, diags, &mut msg_scratch);
        return RadixHalf::First;
    }

    storage.resize(len.saturating_mul(2), dummy);
    let (a_buf, b_buf) = storage.split_at_mut(len);

    for (shift, hist) in [
        (0u32, plan.start_b0),
        (8, plan.start_b1),
        (16, plan.start_b2),
    ] {
        if ((plan.start_diff >> shift) & 0xFF) != 0 {
            if in_b {
                radix_scatter_from_counts(b_buf, a_buf, hist, shift, RadixField::Start);
            } else {
                radix_scatter_from_counts(a_buf, b_buf, hist, shift, RadixField::Start);
            }
            in_b = !in_b;
        }
    }
    if ((plan.start_diff >> 24) & 0xFF) != 0 {
        if in_b {
            radix_pass_unfused(b_buf, a_buf, 24, RadixField::Start);
        } else {
            radix_pass_unfused(a_buf, b_buf, 24, RadixField::Start);
        }
        in_b = !in_b;
    }
    if (plan.file_diff & 0xFF) != 0 {
        if in_b {
            radix_scatter_from_counts(b_buf, a_buf, plan.file_b0, 0, RadixField::FileKey);
        } else {
            radix_scatter_from_counts(a_buf, b_buf, plan.file_b0, 0, RadixField::FileKey);
        }
        in_b = !in_b;
    }
    for shift in [8u32, 16, 24] {
        if ((plan.file_diff >> shift) & 0xFF) != 0 {
            if in_b {
                radix_pass_unfused(b_buf, a_buf, shift, RadixField::FileKey);
            } else {
                radix_pass_unfused(a_buf, b_buf, shift, RadixField::FileKey);
            }
            in_b = !in_b;
        }
    }

    if in_b {
        resolve_same_start_ties(b_buf, a_buf, diags);
        RadixHalf::Second
    } else {
        resolve_same_start_ties(a_buf, b_buf, diags);
        RadixHalf::First
    }
}

impl DiagnosticEnvelope {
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
            "9" => Some("ExEx Live Protection & Indexing"),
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
        let split_v2 = DiagCode::ALL
            .iter()
            .position(|&c| c == DiagCode::E8020)
            .and_then(|last_v1| last_v1.checked_add(1))
            .expect("E8020 is the last schema 1.x code");
        let split_v21 = DiagCode::ALL
            .iter()
            .position(|&c| c == DiagCode::E8109)
            .and_then(|last_v2| last_v2.checked_add(1))
            .expect("E8109 is the last schema 2.0.0 code");
        let (v1, rest) = DiagCode::ALL.split_at(split_v2);
        let (v2, v21) = rest.split_at(split_v21.saturating_sub(split_v2));
        assert!(
            v1.iter().all(|c| c.since_schema() == DiagSchema::V1),
            "schema 1.x codes"
        );
        assert!(
            v2.iter().all(|c| c.since_schema() == DiagSchema::V2),
            "schema 2.0.0 codes"
        );
        assert!(
            v21.iter().all(|c| c.since_schema() == DiagSchema::V21),
            "schema 2.1.0 ExEx codes"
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
    fn diag_exex_v21_codes_cover_core_sentinel_and_indexer_bands() {
        let v21: Vec<DiagCode> = DiagCode::ALL
            .iter()
            .copied()
            .filter(|c| c.since_schema() == DiagSchema::V21)
            .collect();
        let names: Vec<&str> = v21.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            names,
            [
                "E9001", "E9002", "E9003", "E9004", "E9005", "E9006", "E9007", "E9100", "E9101",
                "E9102", "E9110", "E9111", "E9112", "E9120", "E9121", "E9122", "E9130", "W9150",
                "W9151", "W9152", "W9153", "W9154", "W9155", "E9201", "E9202", "E9203", "E9204",
                "E9205", "E9206", "E9207", "W9250", "W9251", "W9252", "W9253",
            ],
            "ADR-030 / SPEC-14 / SPEC-15 exact E9xxx and W9xxx registry"
        );
        let nums: Vec<u16> = v21.iter().map(|c| c.number()).collect();
        assert!(
            nums.windows(2).all(|pair| pair.first() < pair.get(1)),
            "schema 2.1.0 codes are appended in strictly increasing numeric order"
        );
        let warnings: Vec<&str> = v21
            .iter()
            .filter(|c| c.default_severity() == Severity::Warning)
            .map(|c| c.as_str())
            .collect();
        assert_eq!(
            warnings,
            [
                "W9150", "W9151", "W9152", "W9153", "W9154", "W9155", "W9250", "W9251", "W9252",
                "W9253",
            ],
            "all W91xx and W92xx codes carry Warning severity"
        );
        assert_eq!(DiagSchema::V21.as_str(), "2.1.0");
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

    #[test]
    fn diag_code_const_number_matches_str_parse_for_every_variant() {
        const CONST_E0001: u16 = DiagCode::E0001.number();
        const CONST_E2103: u16 = DiagCode::E2103.number();
        const CONST_W9253: u16 = DiagCode::W9253.number();
        assert_eq!(CONST_E0001, 1, "const evaluation of E0001");
        assert_eq!(CONST_E2103, 2103, "const evaluation of E2103");
        assert_eq!(CONST_W9253, 9253, "const evaluation of W9253");

        for &code in DiagCode::ALL {
            let parsed = code
                .as_str()
                .get(1..)
                .and_then(|digits| digits.parse::<u16>().ok())
                .expect("every DiagCode ends with 4 ASCII decimal digits");
            assert_eq!(
                code.number(),
                parsed,
                "const DiagCode::number() must match str::parse::<u16>() for {code}"
            );
        }
    }

    #[test]
    fn diag_sort_canonical_matches_reference_comparator_for_all_codes() {
        let span_a = SourceSpan {
            file_id: crate::source::FileId(0),
            start: 10,
            end: 20,
        };
        let span_b = SourceSpan {
            file_id: crate::source::FileId(1),
            start: 0,
            end: 5,
        };

        let mut env = DiagnosticEnvelope::new();
        for (idx, &code) in DiagCode::ALL.iter().rev().enumerate() {
            let d1 = Diagnostic::new(code, format!("msg-b-{idx}"));
            let d2 = Diagnostic::new(code, format!("msg-a-{idx}")).with_span(span_a);
            let d3 = Diagnostic::new(code, format!("msg-c-{idx}")).with_span(span_b);
            env.push(d3);
            env.push(d2);
            env.push(d1);
        }
        // Add duplicate codes on the exact same span to exercise `a.code == b.code` fast path.
        env.push(Diagnostic::new(DiagCode::E2103, "zeta").with_span(span_a));
        env.push(Diagnostic::new(DiagCode::E2103, "alpha").with_span(span_a));

        let mut reference = env.clone();
        reference.diagnostics.sort_by(|a, b| {
            let key_a = a.primary_span.map(|s| (s.file_id.0, s.start, s.end));
            let key_b = b.primary_span.map(|s| (s.file_id.0, s.start, s.end));
            let num_a = a
                .code
                .as_str()
                .get(1..)
                .and_then(|d| d.parse::<u16>().ok())
                .unwrap_or(u16::MAX);
            let num_b = b
                .code
                .as_str()
                .get(1..)
                .and_then(|d| d.parse::<u16>().ok())
                .unwrap_or(u16::MAX);
            key_a
                .cmp(&key_b)
                .then_with(|| num_a.cmp(&num_b))
                .then_with(|| a.code.as_str().cmp(b.code.as_str()))
                .then_with(|| a.message.cmp(&b.message))
        });

        env.sort_canonical();
        assert_eq!(
            env.diagnostics, reference.diagnostics,
            "sort_canonical must match reference str::parse comparator bit-for-bit"
        );
    }

    #[test]
    fn diag_sort_canonical_handles_radix_boundaries_high_bytes_and_stability() {
        let reference_sort = |env: &mut DiagnosticEnvelope| {
            env.diagnostics.sort_by(|a, b| {
                let key_a = a.primary_span.map(|s| (s.file_id.0, s.start, s.end));
                let key_b = b.primary_span.map(|s| (s.file_id.0, s.start, s.end));
                let num_a = a
                    .code
                    .as_str()
                    .get(1..)
                    .and_then(|d| d.parse::<u16>().ok())
                    .unwrap_or(u16::MAX);
                let num_b = b
                    .code
                    .as_str()
                    .get(1..)
                    .and_then(|d| d.parse::<u16>().ok())
                    .unwrap_or(u16::MAX);
                key_a
                    .cmp(&key_b)
                    .then_with(|| num_a.cmp(&num_b))
                    .then_with(|| a.code.as_str().cmp(b.code.as_str()))
                    .then_with(|| a.message.cmp(&b.message))
            });
        };

        // Cover empty, tiny, direct/indirect cutoff (24/25), radix cutoff (255/256/257),
        // high-byte FileId/start (including u32::MAX), all-None, and duplicate stability!
        for &count in &[0usize, 1, 2, 24, 25, 255, 256, 257, 1024] {
            let mut env = DiagnosticEnvelope::new();
            let mut rng = 0x9e37_79b9_7f4a_7c15_u64.wrapping_add(u64::try_from(count).unwrap_or(0));
            for i in 0..count {
                rng = rng
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let code_idx = usize::try_from(rng >> 32).unwrap_or(0) % DiagCode::ALL.len();
                let code = DiagCode::ALL
                    .get(code_idx)
                    .copied()
                    .unwrap_or(DiagCode::E0001);
                let msg = format!("dup-{}", i % 7);
                let mut d = Diagnostic::new(code, msg).with_help(format!("orig-order-{i}"));
                match i % 9 {
                    0 => {} // None span
                    1 => {
                        // Exercise upper 3 bytes of file_id and start (incl. u32::MAX)
                        let fid = if i == 1 {
                            u32::MAX
                        } else {
                            u32::try_from(rng & 0x7FFF_FFFF).unwrap_or(0)
                        };
                        let st = u32::try_from((rng >> 17) & 0xFFFF_FFFF).unwrap_or(0);
                        d = d.with_span(SourceSpan::new(crate::source::FileId(fid), st, st));
                    }
                    2 | 3 => {
                        // Identical span + code + message to prove stability preserves `help` order
                        d = Diagnostic::new(DiagCode::E2103, "exact-tie")
                            .with_span(SourceSpan::new(crate::source::FileId(1), 42, 99))
                            .with_help(format!("tie-order-{i}"));
                    }
                    _ => {
                        let fid = u32::try_from((rng >> 8) % 5).unwrap_or(0);
                        let st = u32::try_from((rng >> 16) % 70_000).unwrap_or(0);
                        let en = st.saturating_add(u32::try_from(rng % 64).unwrap_or(0));
                        d = d.with_span(SourceSpan::new(crate::source::FileId(fid), st, en));
                    }
                }
                env.push(d);
            }

            let mut expected = env.clone();
            reference_sort(&mut expected);
            env.sort_canonical();
            assert_eq!(
                env.diagnostics, expected.diagnostics,
                "canonical sort mismatch at count={count}"
            );
        }
    }

    #[test]
    fn diag_sort_canonical_handles_all_none_and_all_some_above_radix_threshold() {
        let mut all_none = DiagnosticEnvelope::new();
        for i in (0usize..300).rev() {
            let code = DiagCode::ALL
                .get(i % DiagCode::ALL.len())
                .copied()
                .unwrap_or(DiagCode::E0001);
            all_none
                .push(Diagnostic::new(code, format!("none-{}", i % 11)).with_help(format!("{i}")));
        }
        let mut all_none_ref = all_none.clone();
        all_none_ref.sort_canonical_direct();
        all_none.sort_canonical();
        assert_eq!(all_none.diagnostics, all_none_ref.diagnostics);

        let mut all_some = DiagnosticEnvelope::new();
        for i in (0usize..400).rev() {
            let code = DiagCode::ALL
                .get(i % DiagCode::ALL.len())
                .copied()
                .unwrap_or(DiagCode::E0001);
            let st = u32::try_from((i.wrapping_mul(2_654_435_761)) % 100_000).unwrap_or(0);
            all_some.push(
                Diagnostic::new(code, format!("some-{}", i % 13))
                    .with_span(SourceSpan::new(
                        crate::source::FileId(u32::try_from(i % 4).unwrap_or(0)),
                        st,
                        st.saturating_add(5),
                    ))
                    .with_help(format!("{i}")),
            );
        }
        let mut all_some_ref = all_some.clone();
        all_some_ref.sort_canonical_direct();
        all_some.sort_canonical();
        assert_eq!(all_some.diagnostics, all_some_ref.diagnostics);
    }

    #[test]
    fn diag_sort_canonical_parity_across_already_sorted_none_and_same_span_ties() {
        // 1. Already-sorted fast path + idempotence across None/Some/ties.
        let mut sorted_env = DiagnosticEnvelope::new();
        for i in 0usize..320 {
            let mut d = Diagnostic::new(DiagCode::E1001, "same-msg").with_help(format!("h{i}"));
            if i >= 64 {
                let st = u32::try_from(i).unwrap_or(0);
                d = d.with_span(SourceSpan::new(
                    crate::source::FileId(1),
                    st,
                    st.saturating_add(4),
                ));
            }
            sorted_env.push(d);
        }
        let mut sorted_ref = sorted_env.clone();
        sorted_ref.sort_canonical_direct();
        sorted_env.sort_canonical();
        assert_eq!(sorted_env.diagnostics, sorted_ref.diagnostics);

        // 2. All-None spans with equal messages, short distinct messages, and NUL/8-byte boundaries.
        let nul_a = String::from_utf8(vec![b'a']).unwrap();
        let nul_a0 = String::from_utf8(vec![b'a', 0]).unwrap();
        let nul_a0b = String::from_utf8(vec![b'a', 0, b'b']).unwrap();
        let exact8 = String::from("12345678");
        let mut exact8_nul_bytes = b"12345678".to_vec();
        exact8_nul_bytes.push(0);
        let exact8_nul = String::from_utf8(exact8_nul_bytes).unwrap();
        let mut edge_pool = [
            nul_a,
            nul_a0,
            nul_a0b,
            exact8,
            exact8_nul,
            String::from("123456789"),
            String::from("1234567"),
            String::from("protocol invariant check failed on pool #00012"),
            String::from("protocol invariant check failed on pool #00003"),
        ];
        edge_pool.reverse();
        let mut all_none_edges = DiagnosticEnvelope::new();
        for i in 0usize..320 {
            let code = if i < 160 {
                DiagCode::E5001
            } else {
                DiagCode::ALL
                    .get((i.wrapping_mul(37)) % DiagCode::ALL.len())
                    .copied()
                    .unwrap_or(DiagCode::E0001)
            };
            let msg = edge_pool
                .get(i % edge_pool.len())
                .cloned()
                .unwrap_or_default();
            all_none_edges.push(Diagnostic::new(code, msg).with_help(format!("ord-{i}")));
        }
        let mut all_none_edges_ref = all_none_edges.clone();
        all_none_edges_ref.sort_canonical_direct();
        all_none_edges.sort_canonical();
        assert_eq!(all_none_edges.diagnostics, all_none_edges_ref.diagnostics);

        // 3. Same-(file_id, start) ties with distinct `end` values AND large same-(file_id, start, end) ties.
        let mut same_start = DiagnosticEnvelope::new();
        for i in 0usize..512 {
            let code = DiagCode::ALL
                .get((i.wrapping_mul(53)) % DiagCode::ALL.len())
                .copied()
                .unwrap_or(DiagCode::E0001);
            let end = if i < 256 {
                140u32
            } else {
                100u32.saturating_add(u32::try_from((i.wrapping_mul(97)) % 64).unwrap_or(0))
            };
            let msg = edge_pool
                .get((i.wrapping_mul(13)) % edge_pool.len())
                .cloned()
                .unwrap_or_default();
            same_start.push(
                Diagnostic::new(code, msg)
                    .with_span(SourceSpan::new(crate::source::FileId(7), 100, end))
                    .with_help(format!("tie-{i}")),
            );
        }
        let mut same_start_ref = same_start.clone();
        same_start_ref.sort_canonical_direct();
        same_start.sort_canonical();
        assert_eq!(same_start.diagnostics, same_start_ref.diagnostics);
    }
}
