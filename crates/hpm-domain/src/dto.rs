//! Canonical JSON DTOs (`schema_version = "1.0.0"`) shared 1:1 across `SPEC-01`..`SPEC-04` and
//! `SPEC-09` (CLI, Axum/OpenAPI backend, Next.js frontend).
//!
//! All monetary quantities serialize as exact base-10 integer strings (zero IEEE-754 floats), and
//! every struct strictly satisfies `max-struct-bools <= 2`.

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalWriter;
use crate::chain::{BlockRef, Chain};
use crate::diag::{DiagCode, Diagnostic, DiagnosticEnvelope};
use crate::ids::{AssetId, BoundaryId, GraphIdx, PlanId, PositionId};
use crate::source::SourceSpan;
use crate::stage::Stage;

/// Canonical wire schema version across all HPM JSON envelopes.
pub const SCHEMA_VERSION: &str = "1.0.0";

// ============================================================================
// Execution Backends & Cross-Chain Async Strategy (SPEC-02 / SPEC-09)
// ============================================================================

/// Supported Makina Merkle-guarded execution dialects.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Makina execution verifier dialect ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MakinaDialect {
    /// Medici v1 verifier dialect (`keccak(cmdHash || stateHash || abi.encode(uint128))`).
    MediciV1,
    /// `MakinaCore` Caliber verifier (double-hashed Merkle leaf + MSB-first bitmap).
    MakinaCoreV2,
    /// `MakinaX` Safe-module executor.
    MakinaX,
}

/// Closed enum of supported concrete onchain execution backends (zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution-backend ontology for static lowering dispatch"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTarget {
    /// Stateful atomic command-chaining VM (Enso/standard Weiroll dialect).
    Weiroll,
    /// Merkle-guarded permissioned Weiroll execution.
    Makina {
        /// Concrete Makina verifier dialect.
        dialect: MakinaDialect,
    },
    /// Canonical Multicall3 (`0xcA11bde05977b3631167028862bE2a173976CA11`).
    Multicall3,
    /// Sequential raw EIP-1559 EOA calldata transactions.
    RawCalldata,
}

/// Cross-chain async orchestration strategy (`SPEC-02 §4.1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed dual cross-chain execution strategy ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncExecutionStrategy {
    /// Default: execute source atomics AND independent destination atomics in Wave 0; pause
    /// bridge-dependent Wave 1+ bundles behind RPC arrival verification, fresh REVM re-sim, and
    /// explicit user approval.
    #[default]
    ParallelPreAsync,
    /// Alternative: execute source atomics + bridge ONLY in Wave 0; hold all destination atomics
    /// behind the async boundary.
    SequentialSourceFirst,
}

// ============================================================================
// Dual Valuation & Accounting DTOs (SPEC-04 / SPEC-09)
// ============================================================================

/// Explicit typed outcome for onchain mark or realizable unwind valuation (never silent zero).
#[expect(clippy::exhaustive_enums, reason = "closed valuation outcome ontology")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValuationOutcome {
    /// Both value and executable exit path are established at the pinned `BlockRef`.
    Valued,
    /// Asset is subject to a lockup, unstaking queue, or pre-maturity restriction.
    Locked,
    /// Missing or stale oracle/mark price for one or more underlying assets.
    Unpriced,
    /// No legal executable unwind route exists (e.g., paused contract, zero liquidity, revert).
    NoExecutableRoute,
    /// Partial valuation across leaf claims.
    Incomplete,
}

/// Dual-valuation exit-friction and trap severity classification (`SPEC-04 §3.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed dual-valuation inefficiency status ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InefficiencyStatus {
    /// Spread <= 50 bps: healthy liquid exit.
    Nominal,
    /// 50 < spread <= 200 bps: noticeable AMM slippage, exit fee, or gas drag.
    ElevatedFriction,
    /// 200 < spread <= 500 bps: thin exit liquidity or depeg risk.
    HighIlliquidity,
    /// Spread > 500 bps OR > `max_drain_bps` OR unwind REVM reverts.
    CriticalAnomalyOrTrap,
    /// Either onchain mark or realizable unwind is non-`Valued`.
    Incomplete,
}

/// Overall completeness indicator for a portfolio or position valuation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed valuation completeness ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValuationCompleteness {
    /// Every constituent asset and liability was valued cleanly.
    Complete,
    /// Some leaves are valued while others are locked/unpriced/incomplete.
    Partial,
    /// Valuation could not be computed.
    Unavailable,
}

/// Exact decomposition of the dual-valuation spread (`onchain_mark - swap_realizable`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrictionBreakdown {
    /// AMM price impact and slippage in smallest units of `base_currency`.
    pub slippage_base: String,
    /// Protocol entry/exit/withdrawal fees in smallest units of `base_currency`.
    pub protocol_exit_fees_base: String,
    /// L1/L2 execution gas + L1 DA + operator fees in smallest units of `base_currency`.
    pub gas_cost_base: String,
    /// Unexplained depeg, hidden transfer tax, or trap leak in smallest units of `base_currency`.
    pub unexplained_leak_base: String,
}

/// Canonical Dual Valuation DTO aligned 1:1 with `SPEC-03`, `SPEC-04`, and `SPEC-09`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualValuation {
    /// Denominator currency asset identifier.
    pub base_currency: AssetId,
    /// Outcome for mark-to-model valuation.
    pub mark_outcome: ValuationOutcome,
    /// Outcome for REVM-verified realizable unwind valuation.
    pub unwind_outcome: ValuationOutcome,
    /// Onchain mark-to-model worth (exact base-unit decimal string, or `None` if unpriced).
    pub onchain_mark_base: Option<String>,
    /// Realizable REVM-simulated full unwind worth net of friction (or `None` if locked/no route).
    pub swap_realizable_base: Option<String>,
    /// Joint portfolio unwind share capturing shared liquidity depth & intra-portfolio netting.
    pub joint_realizable_base: Option<String>,
    /// Signed decimal string `onchain_mark_base - swap_realizable_base`.
    pub inefficiency_gap_base: Option<String>,
    /// Conservative ceiling-rounded spread in basis points.
    pub inefficiency_gap_bps: Option<u32>,
    /// Explicit decomposition of exit friction.
    pub friction_breakdown: FrictionBreakdown,
    /// Threshold classification of exit friction / scam-leak spread.
    pub status: InefficiencyStatus,
    /// Completeness status.
    pub completeness: ValuationCompleteness,
}

/// Explicit yield/cost attribution bucket (`SPEC-04 §2.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed yield/cost attribution taxonomy aligned across accounting, protocols, and UI"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YieldComponentKind {
    /// Contributed principal capital.
    Principal,
    /// Organic protocol yield (staking exchange rate, ERC-4626 PPS, PT convergence).
    NativeYield,
    /// AMM / CLMM trading fees earned.
    SwapFees,
    /// External protocol incentive emissions (e.g., AERO, WELL, PENDLE).
    IncentiveEmissions,
    /// Variable or fixed borrow interest paid on debt legs.
    BorrowInterestPaid,
    /// Protocol entry/exit/management/bridge fees paid.
    ProtocolFeesPaid,
    /// EVM execution gas + Base L1 DA & operator fees paid.
    GasFeesPaid,
    /// Spot price / exchange-rate movement relative to `base_currency` (including IL).
    PriceMoveAndIl,
}

/// Signed exact base-currency amount DTO (zero floats).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBaseAmountDto {
    /// Denominator asset identifier.
    pub denom: AssetId,
    /// Signed exact smallest base-unit integer string (e.g. `"-125000000000000000"`).
    pub raw_signed: String,
    /// Human-readable formatted display string.
    pub display: String,
}

/// Single yield/cost attribution line item inside a [`PositionNode`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YieldBreakdownItem {
    /// Attribution category.
    pub kind: YieldComponentKind,
    /// Optional underlying token asset (e.g., `AERO` for `IncentiveEmissions`).
    pub source_asset: Option<AssetId>,
    /// Signed base-currency contribution.
    pub amount_base: SignedBaseAmountDto,
}

/// Recursive nested position tree node aligned 1:1 with `SPEC-04 §2.2` and `SPEC-09 §4.4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionNode {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Display label.
    pub label: String,
    /// Chain on which this layer resides.
    pub chain: Chain,
    /// Protocol tag string.
    pub protocol: String,
    /// Zero-based nesting depth (`0` = base funding layer).
    pub layer_depth: u8,
    /// Semantic layer classification (e.g., `"base_asset"`, `"lst_lrt"`, `"yield_tokenization"`).
    pub layer_kind: String,
    /// `true` for decomposed inner layers (NEVER double-counted in parent or portfolio NAV).
    pub is_look_through_only: bool,
    /// Receipt asset held or decomposed at this layer.
    pub receipt_asset: AssetId,
    /// Exact unsigned integer string of receipt balance.
    pub receipt_quantity_raw: String,
    /// Base denominator currency.
    pub base_currency: AssetId,
    /// Principal cost basis from cash-flow/lot ledger.
    pub principal_base: SignedBaseAmountDto,
    /// Accrued organic yield.
    pub accrued_yield_base: SignedBaseAmountDto,
    /// Protocol incentive emissions.
    pub incentives_base: SignedBaseAmountDto,
    /// Protocol and gas fees paid.
    pub fees_base: SignedBaseAmountDto,
    /// Realized `PnL`.
    pub realized_pnl_base: SignedBaseAmountDto,
    /// Unrealized `PnL`.
    pub unrealized_pnl_base: SignedBaseAmountDto,
    /// Granular component breakdown.
    pub yield_breakdown: Vec<YieldBreakdownItem>,
    /// Dual valuation (onchain mark vs. realizable unwind).
    pub dual_valuation: DualValuation,
    /// Optional lending health factor in bps (`None` when `Health::NoDebt`).
    pub health_factor_bps: Option<u32>,
    /// Propagated risk warnings (preserved even when UI collapses children).
    pub risk_flags: Vec<String>,
    /// Nested child layers.
    pub children: Vec<Self>,
}

/// Top-level portfolio snapshot consumed by `hpm analyze` and Web UI (`SPEC-04 §2.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioSnapshot {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Portfolio owner EVM address.
    pub owner: Address,
    /// Portfolio denominator currency.
    pub base_currency: AssetId,
    /// Pinned block references across all observed chains.
    pub block_refs: Vec<BlockRef>,
    /// Observation wall-clock Unix milliseconds.
    pub observed_unix_ms: u64,
    /// Deduplicated portfolio-level dual valuation.
    pub total_dual_valuation: DualValuation,
    /// Total principal cost basis.
    pub total_principal_base: SignedBaseAmountDto,
    /// Total accrued organic yield.
    pub total_accrued_yield_base: SignedBaseAmountDto,
    /// Total incentive emissions.
    pub total_incentives_base: SignedBaseAmountDto,
    /// Total protocol and gas fees paid.
    pub total_fees_base: SignedBaseAmountDto,
    /// Total realized `PnL`.
    pub total_realized_pnl_base: SignedBaseAmountDto,
    /// Total unrealized `PnL`.
    pub total_unrealized_pnl_base: SignedBaseAmountDto,
    /// Top-level position trees.
    pub positions: Vec<PositionNode>,
    /// Overall completeness status.
    pub completeness: ValuationCompleteness,
}

/// Configurable cost-basis lot accounting method (`SPEC-04 §4.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed accounting cost-basis method ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostBasisMethod {
    /// First-In First-Out lot relief.
    Fifo,
    /// Weighted average cost basis.
    WeightedAverage,
    /// Explicit lot-ID attribution.
    SpecificId,
}

/// Summary metrics over a historical analytics window (`SPEC-04 §4.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalPerformanceSummary {
    /// Starting portfolio NAV in smallest units of `base_currency` (`None` when unpriced).
    pub start_nav_base_raw: Option<String>,
    /// Ending portfolio NAV in smallest units of `base_currency` (`None` when unpriced).
    pub end_nav_base_raw: Option<String>,
    /// Sum of external capital inflows minus outflows.
    pub net_external_cashflow_base_raw: String,
    /// Total cashflow-adjusted `PnL` (`end_nav - start_nav - net_cf`; `None` if an endpoint NAV is
    /// unpriced).
    pub total_pnl_base_raw: Option<String>,
    /// Cumulative Time-Weighted Return in basis points (`None` if zero active capital or unpriced).
    pub cumulative_twr_bps: Option<i64>,
    /// Cumulative Money-Weighted Return / XIRR in basis points.
    pub cumulative_mwr_bps: Option<i64>,
    /// Peak-to-trough max drawdown in basis points.
    pub max_drawdown_bps: u32,
}

/// Single historical checkpoint row aligned 1:1 with `SPEC-04 §4.4` and RFC 4180 CSV export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalCheckpointRow {
    /// Block Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Chain of this checkpoint.
    pub chain: Chain,
    /// Block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256,
    /// `None` for portfolio aggregate row; `Some` for per-position layer row.
    pub position_id: Option<PositionId>,
    /// Optional protocol tag.
    pub protocol: Option<String>,
    /// Optional nesting depth.
    pub layer_depth: Option<u8>,
    /// Onchain mark value at checkpoint.
    pub onchain_mark_base_raw: Option<String>,
    /// Realizable unwind value at checkpoint.
    pub swap_realizable_base_raw: Option<String>,
    /// Exit friction spread in bps.
    pub inefficiency_gap_bps: Option<u32>,
    /// External cashflow occurring at this checkpoint.
    pub external_cashflow_base_raw: String,
    /// Principal cost basis.
    pub principal_base_raw: String,
    /// Native yield attribution.
    pub native_yield_base_raw: String,
    /// Swap fee attribution.
    pub swap_fees_base_raw: String,
    /// Incentive emission attribution.
    pub incentives_base_raw: String,
    /// Protocol fee attribution.
    pub protocol_fees_base_raw: String,
    /// Gas fee attribution.
    pub gas_fees_base_raw: String,
    /// Realized `PnL`.
    pub realized_pnl_base_raw: String,
    /// Unrealized `PnL`.
    pub unrealized_pnl_base_raw: String,
    /// Cumulative TWR in bps.
    pub cumulative_twr_bps: Option<i64>,
    /// Cumulative MWR in bps.
    pub cumulative_mwr_bps: Option<i64>,
    /// Completeness status.
    pub completeness: ValuationCompleteness,
}

/// Complete historical time-series analytics export (`SPEC-04 §4.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalAnalyticsExport {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Analyzed EVM address.
    pub address: Address,
    /// Accounting denominator currency.
    pub base_currency: AssetId,
    /// Cost-basis lot relief method.
    pub cost_basis_method: CostBasisMethod,
    /// Inclusive window start Unix seconds.
    pub from_unix_secs: u64,
    /// Inclusive window end Unix seconds.
    pub to_unix_secs: u64,
    /// Window performance summary.
    pub summary: HistoricalPerformanceSummary,
    /// Ordered checkpoint series.
    pub series: Vec<HistoricalCheckpointRow>,
}

// ============================================================================
// Local REVM Simulation & Anomaly DTOs (SPEC-03 / SPEC-09)
// ============================================================================

/// Severity of a pre-execution safety / scam-drain anomaly alert.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-tier safety alert severity ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Informational telemetry.
    Info,
    /// Requires explicit operator digest acknowledgement before signing.
    Warning,
    /// Hard fail-closed block preventing approval under current `RiskMandate`.
    Critical,
}

/// Structured scam/drain and invariant anomaly taxonomy (`SPEC-03 §3.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AnomalyKind {
    /// Net post-execution base-currency value dropped beyond `risk_mandate.max_drain_bps`.
    NetBaseValueDrain {
        /// Pre-execution base value raw integer string.
        pre_base_raw: String,
        /// Post-execution base value raw integer string.
        post_base_raw: String,
        /// Observed loss in base currency.
        loss_base_raw: String,
        /// Observed loss in bps.
        loss_bps: u32,
        /// Mandate threshold in bps.
        threshold_bps: u32,
    },
    /// Realizable swap worth diverges sharply from onchain accounting mark.
    ValuationSpreadAnomaly {
        /// Onchain mark raw integer string.
        onchain_mark_base_raw: String,
        /// Realizable unwind raw integer string.
        swap_realizable_base_raw: String,
        /// Observed spread in bps.
        spread_bps: u32,
        /// Policy threshold in bps.
        threshold_bps: u32,
    },
    /// Approval granted for `U256::MAX` or to an unallowlisted spender.
    UnexpectedApproval {
        /// Token asset identifier.
        token: AssetId,
        /// Approved spender address.
        spender: Address,
        /// Allowance raw integer string.
        allowance_raw: String,
        /// `true` if `U256::MAX` unlimited approval.
        is_unlimited: bool,
    },
    /// Call, `DELEGATECALL`, or EIP-7702 delegation targeted unverified bytecode.
    UntrustedCodeExecution {
        /// Target contract or EOA address.
        target: Address,
        /// Call opcode or delegation label.
        call_type: String,
        /// Observed runtime codehash.
        observed_codehash: B256,
    },
    /// Output tokens exited to an address outside declared recipients.
    RecipientMismatch {
        /// Exited asset identifier.
        asset: AssetId,
        /// Expected recipient address.
        expected_recipient: Address,
        /// Observed actual recipient address.
        actual_recipient: Address,
        /// Raw amount transferred.
        amount_raw: String,
    },
    /// Account lending health factor fell below `intermediate_floor_bps` or final band.
    HealthFactorViolation {
        /// Protocol tag.
        protocol: String,
        /// Observed health factor in bps.
        observed_hf_bps: u32,
        /// Required minimum health factor in bps.
        required_min_bps: u32,
    },
    /// Observed `balanceOf` delta diverged from emitted ERC-20 `Transfer` logs.
    HiddenTransferTax {
        /// Affected asset identifier.
        asset: AssetId,
        /// Logged transfer delta raw string.
        logged_delta_raw: String,
        /// Actual post-minus-pre balance delta raw string.
        actual_delta_raw: String,
        /// Unexplained tax/fee spread in bps.
        unexplained_bps: u32,
    },
}

/// Single scam/drain or invariant warning attached to a [`SimulationReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalyAlert {
    /// Stable unique alert identifier.
    pub alert_id: String,
    /// Alert severity level.
    pub severity: AlertSeverity,
    /// Structured anomaly payload.
    pub kind: AnomalyKind,
    /// Human-readable alert explanation.
    pub summary: String,
    /// Whether this alert hard-blocks approval.
    pub blocks_approval: bool,
}

/// Decoded EVM revert reason (`Error(string)`, `Panic(uint256)`, or custom ABI error).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedRevert {
    /// Reverting contract address.
    pub target: Address,
    /// Optional 4-byte error selector.
    pub selector: Option<String>,
    /// Human-readable decoded revert reason.
    pub reason: String,
    /// Raw hex revert bytes.
    pub raw_data_hex: String,
    /// Optional originating HCL source span.
    pub source_span: Option<SourceSpan>,
}

/// Simulated token balance change for an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenDeltaDto {
    /// Account whose balance changed.
    pub account: Address,
    /// Asset identifier.
    pub asset: AssetId,
    /// Signed raw delta integer string.
    pub delta_raw_signed: String,
    /// Formatted display string.
    pub display: String,
}

/// Simulated ERC-20 allowance mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDeltaDto {
    /// Token asset identifier.
    pub token: AssetId,
    /// Owner address.
    pub owner: Address,
    /// Spender address.
    pub spender: Address,
    /// Previous allowance raw string.
    pub previous_raw: String,
    /// Post-simulation allowance raw string.
    pub next_raw: String,
}

/// Chain-accurate EIP-1559 + Base Fjord/Jovian gas breakdown (`SPEC-03 §3.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasBreakdown {
    /// Network on which execution occurred.
    pub chain: Chain,
    /// Exact `tx_gas_used()` from REVM 42 (EIP-8037 compliant).
    pub tx_gas_used: u64,
    /// Configured transaction gas limit.
    pub gas_limit: u64,
    /// Block base fee in wei.
    pub base_fee_wei: String,
    /// Effective priority fee in wei.
    pub priority_fee_wei: String,
    /// Effective gas price in wei.
    pub effective_gas_price_wei: String,
    /// L2/L1 execution fee (`tx_gas_used * effective_gas_price`) in wei.
    pub execution_fee_wei: String,
    /// Base Fjord/Ecotone L1 data availability fee in wei (`"0"` on Ethereum Mainnet).
    pub l1_data_fee_wei: String,
    /// Base Jovian operator fee in wei (`"0"` on Ethereum Mainnet).
    pub operator_fee_wei: String,
    /// Sum of execution + L1 DA + operator fees in wei.
    pub total_native_fee_wei: String,
    /// Total gas fee converted to smallest units of `base_currency`.
    pub total_fee_base_raw: String,
}

/// ABI-decoded EVM log event emitted during simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedEventDto {
    /// Emitting contract address.
    pub emitter: Address,
    /// Event name or hex topic0 if unknown.
    pub event_name: String,
    /// Decoded parameter summary string.
    pub summary: String,
}

/// Compact summary of touched accounts and storage writes from REVM inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDiffSummary {
    /// Count of distinct touched accounts.
    pub touched_accounts: u32,
    /// Count of storage slots mutated.
    pub storage_writes: u32,
    /// Count of emitted logs.
    pub emitted_logs: u32,
}

/// Immutable simulation attestation binding lowered `ExecutionId` to pinned state, expiry, and
/// simulation outcome evidence (`FC-01`).
///
/// `approval_digest` is deterministically derived via [`Self::compute_authenticated_digest_parts`]
/// over `(execution_id, block_ref, mandate_hash, expires_at_unix_secs, simulation_outcome_digest)`
/// so a deserialized certificate can NEVER decouple `approval_digest` from `execution_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationCertificate {
    /// Exact lowered `ExecutionId` verified by REVM.
    pub execution_id: B256,
    /// Cryptographic authenticated approval digest committing all certificate fields + outcome.
    pub approval_digest: B256,
    /// Pinned block reference against which simulation ran.
    pub block_ref: BlockRef,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: B256,
    /// Expiration timestamp in Unix seconds.
    pub expires_at_unix_secs: u64,
    /// Domain-separated BLAKE3 digest of the REVM execution outcome (deltas, receipts, gas,
    /// execution mode, `prevrandao`, concrete calls, alerts).
    #[serde(default)]
    pub simulation_outcome_digest: B256,
}

impl SimulationCertificate {
    /// Computes the canonical domain-separated BLAKE3 approval digest committing
    /// `(execution_id, block_ref, mandate_hash, expires_at_unix_secs, simulation_outcome_digest)`.
    #[must_use]
    pub fn compute_authenticated_digest_parts(
        execution_id: B256,
        block_ref: &BlockRef,
        mandate_hash: B256,
        expires_at_unix_secs: u64,
        simulation_outcome_digest: B256,
    ) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-certificate-digest");
        w.write_b256(execution_id)
            .write_u64(block_ref.chain.chain_id().0)
            .write_u64(block_ref.number)
            .write_b256(block_ref.hash)
            .write_b256(block_ref.parent_hash)
            .write_b256(block_ref.state_root)
            .write_u64(block_ref.timestamp)
            .write_b256(mandate_hash)
            .write_u64(expires_at_unix_secs)
            .write_b256(simulation_outcome_digest);
        w.finalize()
    }

    /// Recomputes the authenticated certificate digest directly from `self`'s fields (`FC-01`).
    #[must_use]
    pub fn compute_authenticated_digest(&self) -> B256 {
        Self::compute_authenticated_digest_parts(
            self.execution_id,
            &self.block_ref,
            self.mandate_hash,
            self.expires_at_unix_secs,
            self.simulation_outcome_digest,
        )
    }

    /// Constructs a cryptographically bound [`SimulationCertificate`] whose `approval_digest`
    /// commits directly to `execution_id`, `block_ref`, `mandate_hash`, `expires_at_unix_secs`,
    /// and `simulation_outcome_digest`.
    #[must_use]
    pub fn new_authenticated(
        execution_id: B256,
        block_ref: BlockRef,
        mandate_hash: B256,
        expires_at_unix_secs: u64,
        simulation_outcome_digest: B256,
    ) -> Self {
        let approval_digest = Self::compute_authenticated_digest_parts(
            execution_id,
            &block_ref,
            mandate_hash,
            expires_at_unix_secs,
            simulation_outcome_digest,
        );
        Self {
            execution_id,
            approval_digest,
            block_ref,
            mandate_hash,
            expires_at_unix_secs,
            simulation_outcome_digest,
        }
    }

    /// Recomputes the authenticated certificate digest and returns `true` iff
    /// `expected_approval_digest` cryptographically commits to `expected_execution_id`,
    /// `self.block_ref`, `self.mandate_hash`, `self.expires_at_unix_secs`, and a non-zero
    /// `self.simulation_outcome_digest` (`FC-01`).
    #[must_use]
    pub fn verify_authenticated_binding(
        &self,
        expected_execution_id: B256,
        expected_approval_digest: B256,
    ) -> bool {
        if expected_execution_id.is_zero()
            || expected_approval_digest.is_zero()
            || self.simulation_outcome_digest.is_zero()
            || self.execution_id != expected_execution_id
            || self.approval_digest != expected_approval_digest
        {
            return false;
        }
        let recomputed = Self::compute_authenticated_digest_parts(
            expected_execution_id,
            &self.block_ref,
            self.mandate_hash,
            self.expires_at_unix_secs,
            self.simulation_outcome_digest,
        );
        recomputed == expected_approval_digest
    }

    /// Full metadata + cryptographic binding check verifying `self` against an expected
    /// `(execution_id, approval_digest, block_ref, mandate_hash, expires_at_unix_secs)` tuple.
    #[must_use]
    pub fn verify_against_metadata(
        &self,
        expected_execution_id: B256,
        expected_approval_digest: B256,
        expected_block_ref: BlockRef,
        expected_mandate_hash: B256,
        expected_expires_at_unix_secs: u64,
    ) -> bool {
        self.block_ref == expected_block_ref
            && self.mandate_hash == expected_mandate_hash
            && self.expires_at_unix_secs == expected_expires_at_unix_secs
            && self.verify_authenticated_binding(expected_execution_id, expected_approval_digest)
    }
}

/// Unified local REVM simulation report (`SPEC-03 §3.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationReport {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Owning plan ID.
    pub plan_id: PlanId,
    /// Simulated atomic bundle ID.
    pub bundle_id: u32,
    /// Pinned block reference.
    pub block_ref: BlockRef,
    /// `true` iff top-level execution succeeded AND no Safe `ExecutionFromModuleFailure` fired.
    pub success: bool,
    /// Decoded revert details when `success == false`.
    pub revert_reason: Option<DecodedRevert>,
    /// Observed account token balance deltas.
    pub token_deltas: Vec<TokenDeltaDto>,
    /// Observed ERC-20 allowance mutations.
    pub approval_deltas: Vec<ApprovalDeltaDto>,
    /// Post-simulation dual valuation.
    pub dual_valuation: DualValuation,
    /// Exact gas and Base L1 DA / operator fee breakdown.
    pub gas_breakdown: GasBreakdown,
    /// Decoded emitted events.
    pub decoded_events: Vec<DecodedEventDto>,
    /// Touched state summary.
    pub state_diff_summary: StateDiffSummary,
    /// Scam/drain and safety alerts.
    pub risk_alerts: Vec<AnomalyAlert>,
    /// Approval digest bound to lowered executable bytes.
    pub approval_digest: B256,
    /// Present ONLY when simulation succeeded with zero blocking alerts.
    pub certificate: Option<SimulationCertificate>,
}

// ============================================================================
// Flow DAG & PlanResponse DTOs (SPEC-02 §5 / SPEC-09)
// ============================================================================

/// Typed DAG node categories aligned 1:1 with `SPEC-02` and `SPEC-10`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed flow-graph node kind ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowNodeKind {
    /// Compile-time pure computation.
    CompilePure,
    /// Stage 2 offchain eRPC view call.
    OffchainRead,
    /// Local convex multi-hop swap.
    ConvexSwap,
    /// Opt-in external swap quote.
    ExternalQuote,
    /// Create or increase position.
    Deposit,
    /// Update position parameters in place.
    Update,
    /// Partial or full position exit.
    Withdraw,
    /// Harvest yield or incentive emissions.
    Claim,
    /// Draw debt.
    Borrow,
    /// Repay debt.
    Repay,
    /// Cross-chain asset bridge.
    Bridge,
    /// Pre/post invariant assertion.
    Assert,
}

/// Typed dependency edge classification inside `ExecutionDag`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed flow-graph dependency edge ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    /// Output token/share quantity flows from producer to consumer.
    TokenFlow,
    /// Runtime return value wired inside an atomic backend (`RuntimeBinding`).
    RuntimeBinding,
    /// Ordering constraint preserving allowance, nonce, or health factor.
    ResourceOrder,
    /// Cross-chain bridge arrival dependency crossing an `AsyncBoundary`.
    AsyncBridgeArrival,
    /// Snapshot observation read before state mutation.
    SnapshotGuard,
}

/// Node evaluation status inside an execution DAG.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed DAG node evaluation state ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStateDto {
    /// Ready and planned cleanly.
    Ready,
    /// Pooled or eliminated by optimization pass.
    OptimizedAway,
    /// Blocked due to an upstream node failure.
    Blocked,
    /// Failed directly during compilation, resolution, or simulation.
    Failed,
}

/// Exact raw + formatted token amount DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAmountDto {
    /// Asset identifier.
    pub asset: AssetId,
    /// Exact unsigned integer string in smallest units.
    pub amount_raw: String,
    /// Human-readable display string.
    pub display: String,
}

/// Single vertex inside [`ExecutionDag`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowNode {
    /// Dense arena index.
    pub idx: GraphIdx,
    /// Human-readable node label.
    pub label: String,
    /// Node action kind.
    pub kind: FlowNodeKind,
    /// Execution chain.
    pub chain: Chain,
    /// Optional owning logical position ID.
    pub position_id: Option<PositionId>,
    /// Optional protocol-specific 32-byte pool/market identifier (e.g., Uniswap v4 `PoolId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<B256>,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Optional owning atomic bundle ID.
    pub bundle_id: Option<u32>,
    /// Coarse execution stage.
    pub stage: Stage,
    /// Evaluation state.
    pub state: NodeStateDto,
    /// Input token quantities.
    pub token_in: Vec<TokenAmountDto>,
    /// Output token quantities.
    pub token_out: Vec<TokenAmountDto>,
    /// Optional exact full-width minimum acceptable output floor for a swap leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_amount_out: Option<TokenAmountDto>,
    /// Optional HCL source span.
    pub source_span: Option<SourceSpan>,
}

/// Directed edge inside [`ExecutionDag`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEdge {
    /// Source node index.
    pub from: GraphIdx,
    /// Destination node index.
    pub to: GraphIdx,
    /// Edge dependency semantics.
    pub kind: DependencyKind,
    /// Optional transferred asset.
    pub asset: Option<AssetId>,
    /// Optional exact raw integer transfer amount.
    pub amount_raw: Option<String>,
    /// Optional base-currency valuation raw string.
    pub base_value_raw: Option<String>,
}

/// Lifecycle state of an [`AsyncBoundary`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed cross-chain async boundary lifecycle state"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncBoundaryStatus {
    /// Planned; source bundle not yet submitted.
    Pending,
    /// Source transaction confirmed; polling destination arrival via eRPC.
    InFlight,
    /// Destination arrival verified; awaiting fresh local REVM re-simulation & user approval.
    AwaitingResimulation,
    /// Fresh REVM simulation passed and operator approved post-async wave.
    Approved,
    /// Destination wave settled onchain.
    Settled,
    /// Source timed out or refunded; operator recovery required.
    RefundRecovery,
}

/// Cross-chain asynchronous settlement barrier between execution waves (`SPEC-02 §5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsyncBoundary {
    /// Unique boundary ID.
    pub boundary_id: u32,
    /// Preceding execution wave.
    pub from_wave: u16,
    /// Subsequent execution wave.
    pub to_wave: u16,
    /// Originating chain.
    pub source_chain: Chain,
    /// Destination chain.
    pub dest_chain: Chain,
    /// Selected bridge protocol tag.
    pub bridge_protocol: String,
    /// Source atomic bundle emitting the bridge transaction.
    pub source_bundle_id: u32,
    /// Destination atomic bundles gated behind this boundary.
    pub dependent_bundle_ids: Vec<u32>,
    /// Median expected settlement latency in seconds.
    pub expected_arrival_p50_secs: u64,
    /// 95th-percentile expected settlement latency in seconds.
    pub expected_arrival_p95_secs: u64,
    /// Always `true`: fresh local REVM re-simulation is mandatory upon arrival.
    pub requires_fresh_resimulation: bool,
    /// Always `true`: explicit operator re-approval is mandatory upon arrival.
    pub requires_explicit_approval: bool,
    /// Current boundary status.
    pub status: AsyncBoundaryStatus,
}

/// Audit record of opposing token flows netted internally at zero DEX fee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NettedFlowRecord {
    /// Chain on which netting occurred.
    pub chain: Chain,
    /// Netted asset identifier.
    pub asset: AssetId,
    /// Raw amount cancelled internally.
    pub netted_amount_raw: String,
    /// Supplying position ID.
    pub supplier_position: PositionId,
    /// Demanding position ID.
    pub consumer_position: PositionId,
}

/// Structured telemetry describing what the 5 DAG optimization passes accomplished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationSummary {
    /// Count of deduplicated offchain RPC reads.
    pub pooled_reads_count: u32,
    /// Count of coalesced ERC-20 approvals.
    pub coalesced_approvals_count: u32,
    /// Audit log of internally netted opposing flows.
    pub netted_flows: Vec<NettedFlowRecord>,
    /// Count of merged multi-position swap groups.
    pub merged_swap_groups: u32,
    /// Count of eliminated bidirectional/round-trip bridges.
    pub eliminated_bridges_count: u32,
    /// Estimated EVM gas units saved.
    pub estimated_gas_saved_units: u64,
    /// Estimated slippage saved in smallest units of `base_currency`.
    pub estimated_slippage_saved_base_raw: String,
}

/// Summary pointer linking an [`AtomicBundle`] to its [`SimulationReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSimulationRef {
    /// Bundle ID.
    pub bundle_id: u32,
    /// Lowered `ExecutionId` digest.
    pub execution_id: B256,
    /// Whether simulation succeeded cleanly with zero blocking alerts.
    pub passed: bool,
}

/// Concrete lowered atomic onchain bundle inside [`ExecutionDag`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicBundle {
    /// Bundle identifier.
    pub bundle_id: u32,
    /// Immutable lowered `ExecutionId` digest (distinct from `ProgramId`).
    pub execution_id: B256,
    /// Execution wave (`0` = now, `1+` = post-async).
    pub wave: u16,
    /// Target chain.
    pub chain: Chain,
    /// Concrete lowering backend.
    pub target: ExecutionTarget,
    /// Originating transaction sender address.
    pub sender: Address,
    /// Onchain executor/VM contract address (or EOA for `RawCalldata`).
    pub executor: Address,
    /// Ordered member DAG node indices.
    pub node_indices: Vec<GraphIdx>,
    /// Explicit upstream async/receipt boundaries required before this bundle may execute (`FC-07`).
    #[serde(default)]
    pub required_boundaries: Vec<BoundaryId>,
    /// BLAKE3 hash of exact lowered calldata bytes.
    pub calldata_hash: B256,
    /// Approval digest presented to the user.
    pub approval_digest: B256,
    /// Attached local REVM simulation report.
    pub simulation: Option<SimulationReport>,
}

/// Complete multi-position execution DAG DTO (`SPEC-02 §5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionDag {
    /// Ordered flow nodes.
    pub nodes: Vec<FlowNode>,
    /// Dependency and token-flow edges.
    pub edges: Vec<FlowEdge>,
    /// Lowered atomic execution bundles.
    pub atomic_bundles: Vec<AtomicBundle>,
    /// Cross-chain asynchronous boundaries.
    pub async_boundaries: Vec<AsyncBoundary>,
}

/// Top-level plan response rendered by CLI safety screen and Web UI (`SPEC-02 §5` / `SPEC-09`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Content-addressed plan ID.
    pub plan_id: PlanId,
    /// Selected cross-chain async execution strategy.
    pub async_strategy: AsyncExecutionStrategy,
    /// Portfolio accounting denominator currency.
    pub base_currency: AssetId,
    /// Multi-position execution DAG.
    pub dag: ExecutionDag,
    /// Optimization telemetry summary.
    pub optimization_summary: OptimizationSummary,
    /// Per-bundle simulation references.
    pub simulations: Vec<BundleSimulationRef>,
    /// Compiler/planner diagnostics.
    pub diagnostics: DiagnosticEnvelope,
    /// `true` iff zero blocking errors/alerts exist and plan is eligible for operator approval.
    pub can_approve: bool,
}

/// RFC 9457 `application/problem+json` error response (`SPEC-09 §4.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Problem type URI (e.g., `"https://hpm.local/problems/E5010"`).
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short human-readable title.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Detailed explanation.
    pub detail: String,
    /// Request path instance URI.
    pub instance: String,
    /// Canonical HPM diagnostic code.
    pub code: DiagCode,
    /// OpenTelemetry trace ID.
    pub trace_id: String,
    /// Structured diagnostics associated with this error.
    pub diagnostics: Vec<Diagnostic>,
}
