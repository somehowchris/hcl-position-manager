/**
 * Canonical TypeScript View-Model & Wire Contracts aligned 1:1 with `crates/hpm-api/src/dto.rs`.
 */

import type { ValuationOutcomeKind } from "@/lib/format/amount";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";

export type DataSourceKind = "live" | "demo";

export type ApiResult<T> =
  | {
      readonly ok: true;
      readonly source: DataSourceKind;
      readonly data: T;
    }
  | {
      readonly ok: false;
      readonly offline: boolean;
      readonly status: number;
      readonly code: string;
      readonly title: string;
      readonly detail: string;
    };

export interface PinnedBlockInfo {
  readonly chain: string;
  readonly number: number;
  readonly hash?: string;
  readonly timestamp?: number;
}

export interface NetAssetFlowRow {
  readonly id: string;
  readonly direction: "out" | "in";
  readonly chain: string;
  readonly asset: string;
  readonly formattedQty: string;
  readonly markBase: string | null;
  readonly exitBase: string | null;
  readonly markOutcome: ValuationOutcomeKind;
  readonly unwindOutcome: ValuationOutcomeKind;
  readonly source: string;
  readonly block: string;
  readonly method: string;
}

export interface ProceedsBridgeStep {
  readonly id: string;
  readonly kind: "gross" | "slippage" | "protocol_fees" | "bridge_fee" | "gas" | "leak" | "net";
  readonly label?: string;
  readonly deltaBase: number;
  readonly pattern: "principal" | "yield" | "costs" | "gap";
}

export interface SankeyNodeData {
  readonly id: string;
  readonly label: string;
  readonly column: 0 | 1 | 2;
  readonly markValue: number;
  readonly exitValue: number;
  readonly kind: "input" | "intermediate" | "output" | "leakage";
}

export interface SankeyLinkData {
  readonly id: string;
  readonly source: string;
  readonly target: string;
  readonly markValue: number;
  readonly exitValue: number;
  readonly isLeakage?: boolean;
}

export type SafetyGuardDetailKind =
  | "revm_pass"
  | "revm_fail"
  | "approvals_count"
  | "approvals_none"
  | "approvals_blocked"
  | "postcond_verified"
  | "postcond_missing"
  | "postcond_failed"
  | "friction_spread"
  | "friction_outcome";

export interface SafetyGuardCheck {
  readonly id: "g-revm" | "g-approvals" | "g-postcond" | "g-friction";
  readonly status: "pass" | "warning" | "critical";
  /** Structured detail so the view can localize every sentence (no English baked in). */
  readonly detailKind: SafetyGuardDetailKind;
  readonly count?: number;
  readonly bps?: number;
  readonly outcome?: string;
}

export interface RiskEvidenceRow {
  readonly key: string;
  readonly value: string;
}

export interface RiskAlertItem {
  readonly alert_id: string;
  readonly severity: "info" | "warning" | "critical";
  readonly blocks_approval: boolean;
  readonly summary: string;
  readonly counterfactual?: string;
  readonly decodedCall?: string;
  readonly stateDiff?: string;
  /** Structured backend `details` (kind removed), shown as wrapped key/value evidence rows. */
  readonly evidence: readonly RiskEvidenceRow[];
  /** DAG step / node reference for `/score?step=<ref>` deep links (alert id when absent). */
  readonly stepRef: string;
}

export interface GasBreakdownView {
  readonly chain: string;
  readonly txGasUsed: number;
  readonly gasLimit: number;
  readonly executionFeeBase: string;
  readonly l1DataFeeBase: string;
  readonly operatorFeeBase: string;
  readonly blobFeeBase: string;
  readonly totalFeeBase: string;
  readonly predictedTotalBase: string;
  readonly label: "simulated" | "predicted";
}

export interface ReviewDeskData {
  readonly planId: string;
  readonly backendLabel: string;
  readonly simulationMode: string;
  readonly asyncStrategy: "parallel_pre_async" | "sequential_source_first";
  readonly baseCurrency: string;
  readonly pinnedBlocks: readonly PinnedBlockInfo[];
  readonly snapshotUnixSecs: number;
  readonly certificateIssuedAtUnixSecs: number;
  readonly certificateExpiresAtUnixSecs: number | null;
  readonly executionId: string;
  readonly approvalDigest: string;
  /** Backend-declared 6-hex digest suffix (falls back to the digest tail). */
  readonly approvalDigestSuffix: string;
  /** Backend confirmation tier (`tier_2_caution_digest` mandates the 6-char suffix). */
  readonly verdictTier: "tier_1_clean" | "tier_2_caution_digest" | "blocked_hazard" | null;
  readonly passed: boolean;
  readonly signable: boolean;
  readonly markOutcome: ValuationOutcomeKind;
  readonly unwindOutcome: ValuationOutcomeKind;
  readonly onchainMarkBase: string | null;
  readonly swapRealizableBase: string | null;
  readonly jointRealizableBase: string | null;
  /** True only when the backend supplied an explicit distinct `joint_realizable_base` quote. */
  readonly hasJointQuote?: boolean;
  /** Plan-configured exit-friction mandate cap in bps when supplied by backend (else client default 250 bps). */
  readonly mandateCapBps?: number | null;
  readonly inefficiencyGapBase: string | null;
  readonly inefficiencyGapBps: number | null;
  readonly absoluteValueBase: number;
  readonly flows: readonly NetAssetFlowRow[];
  readonly bridgeSteps: readonly ProceedsBridgeStep[];
  readonly sankeyNodes: readonly SankeyNodeData[];
  readonly sankeyLinks: readonly SankeyLinkData[];
  readonly guards: readonly SafetyGuardCheck[];
  readonly riskAlerts: readonly RiskAlertItem[];
  readonly gasBreakdown: GasBreakdownView;
  readonly postConditionPins: readonly {
    readonly index: number;
    readonly minOutChecks: number;
    readonly codehashPins: number;
    readonly status: string;
    readonly guardAddress: string;
  }[];
  readonly rawCertificate: Record<string, unknown> | null;
}

export interface RailNodeData {
  readonly id: string;
  readonly stepIndex: number;
  readonly label: string;
  /** Backend protocol slug when the DTO names one; `null` otherwise (never a fabricated default). */
  readonly protocol: string | null;
  /** Backend node kind (`deposit`, `bridge`, `assert`, …). */
  readonly kind: string;
  readonly chain: string;
  readonly wave: number;
  readonly bundleId: string | null;
  readonly stage: "CONST" | "SNAP" | "TX" | "RCPT";
  readonly status: StatusGlyphState;
  /** Token flow display (`12.5000 WETH`), `null` when the DTO carries no flow on that side. */
  readonly tokenIn: string | null;
  readonly tokenOut: string | null;
  /** Explicit canonical input asset IDs strictly from `rec.token_in` (never from incoming edges). */
  readonly explicitTokenInAssets?: readonly string[];
  /** Explicit canonical output asset IDs strictly from `rec.token_out` (never from outgoing edges). */
  readonly explicitTokenOutAssets?: readonly string[];
  /** Exact lossless enforced minimum output floor (`min 5.000000203156720707 ETH`), `null` when no swap floor is set. */
  readonly minAmountOut?: string | null;
  /** Raw integer base units for `min_amount_out` (`"5000000203156720707"`), `null` when absent. */
  readonly minAmountOutRaw?: string | null;
  /** Canonical asset identifier for `min_amount_out` (`"1:native"`), `null` when absent. */
  readonly minAmountOutAsset?: string | null;
  /** Exact decimal base-currency value (`"42660.56"`), `null` when unpriced. */
  readonly valueBase: string | null;
  readonly baseCurrency: string;
  readonly x: number;
  readonly y: number;
  readonly dependsOn: readonly string[];
  /** Real lowered ABI call / calldata from the DTO, `null` when the backend did not provide one. */
  readonly abiCall: string | null;
  /** BLAKE3 hash of the bundle's exact lowered calldata (real backend evidence), if bundled. */
  readonly bundleCalldataHash: string | null;
  /** Lowering backend of the containing bundle (`weiroll`, `multicall3`, …). */
  readonly executionTarget: string | null;
  readonly guardPin?: string;
}

export interface RailEdgeData {
  readonly id: string;
  readonly from: string;
  readonly to: string;
  readonly kind: "data" | "order" | "async_bridge" | "guard";
  readonly portLabel?: string;
  readonly live?: boolean;
}

export interface RailBundleData {
  readonly id: string;
  readonly label: string;
  readonly chain: string;
  readonly wave: number;
  readonly target: string;
  readonly nodeIds: readonly string[];
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface RailAsyncBoundaryData {
  readonly id: string;
  readonly label: string;
  readonly protocol: string;
  readonly status: "bridge-pending" | "bridge-attested" | "bridge-finalized";
  readonly scheduledEta: string;
  readonly actualElapsed: string;
  readonly x: number;
  readonly y: number;
}

export interface RailDagData {
  readonly planId: string;
  readonly asyncStrategy: "parallel_pre_async" | "sequential_source_first";
  readonly chains: readonly string[];
  readonly nodes: readonly RailNodeData[];
  readonly edges: readonly RailEdgeData[];
  readonly bundles: readonly RailBundleData[];
  readonly boundaries: readonly RailAsyncBoundaryData[];
  readonly worldWidth: number;
  readonly worldHeight: number;
}

export interface LatestReviewPayload {
  /**
   * Backend review lifecycle. `preview_offline` (offline witness simulation, never certified
   * against a live fork) is preserved verbatim and is NEVER signable.
   */
  readonly status: "empty" | "ready" | "preview_offline" | "blocked" | "expired";
  readonly passed: boolean;
  readonly signable: boolean;
  readonly serverUnixSecs: number;
  readonly review: ReviewDeskData | null;
  readonly railDag: RailDagData | null;
}

export interface StrataNodeData {
  readonly positionId: string;
  readonly label: string;
  readonly chain: string;
  readonly protocol: string;
  readonly layerDepth: number;
  readonly layerKind: string;
  readonly isLookThroughOnly: boolean;
  readonly receiptAsset: string;
  readonly receiptQty: string;
  readonly baseCurrency: string;
  readonly markBase: string | null;
  readonly exitBase: string | null;
  readonly markOutcome: ValuationOutcomeKind;
  readonly unwindOutcome: ValuationOutcomeKind;
  readonly gapBps: number | null;
  readonly principalBase: string;
  readonly yieldBase: string;
  readonly incentivesBase: string;
  readonly feesBase: string;
  /** Backend realized / unrealized PnL (exact decimals) when reported; `null` when absent. */
  readonly realizedPnlBase?: string | null;
  readonly unrealizedPnlBase?: string | null;
  readonly debtBase: string;
  readonly healthFactorBps: number | null;
  readonly maturityDate?: string;
  readonly riskFlags: readonly string[];
  readonly provenance: {
    readonly source: string;
    readonly block: string;
    readonly method: string;
    readonly freshness: string;
  };
  readonly children: readonly StrataNodeData[];
}

export interface FleetPositionRow {
  readonly positionId: string;
  readonly label: string;
  readonly chain: string;
  readonly protocol: string;
  readonly archetype: string;
  readonly strategy: string;
  readonly riskBand: "nominal" | "caution" | "elevated" | "critical" | "unassessed";
  readonly status: StatusGlyphState;
  readonly markBase: number | null;
  readonly exitBase: number | null;
  readonly markOutcome: ValuationOutcomeKind;
  readonly unwindOutcome: ValuationOutcomeKind;
  readonly gapBps: number | null;
  readonly principalBase: number;
  readonly yieldBase: number;
  readonly incentivesBase: number;
  readonly feesBase: number;
  readonly debtBase: number;
  /** Accrued yield + incentives as a share of principal (bps). NOT annualized — no APY is implied. */
  readonly accruedYieldBps: number | null;
  readonly healthFactorBps: number | null;
  /**
   * Raw machine reason codes behind an exception (backend `risk_flags` plus derived
   * `exit_friction_band` / `health_factor_low`). An empty list has no exception reason.
   */
  readonly reasonCodes: readonly string[];
  readonly exceptionNote: string | null;
}

export interface PortfolioValuation {
  readonly markBase: string | null;
  readonly exitBase: string | null;
  readonly gapBps: number | null;
  readonly unvaluedCount: number;
}

export type PortfolioHydratedSlices = "fleet" | "strata" | "full";

export interface PortfolioData {
  readonly owner: string;
  readonly baseCurrency: string;
  readonly completeness: string;
  readonly blockRefs: readonly PinnedBlockInfo[];
  readonly valuation: PortfolioValuation;
  readonly strataTree: readonly StrataNodeData[];
  readonly fleetRows: readonly FleetPositionRow[];
  /**
   * Optional SSR slice hint when a route omits the unused peer view's projection
   * (`"fleet"` on `/fleet`, `"strata"` on `/positions`). Omitted or `"full"` means both
   * `strataTree` and `fleetRows` are populated.
   */
  readonly hydratedSlices?: PortfolioHydratedSlices;
}

export interface HistoricalCheckpoint {
  readonly timestampUnixSecs: number;
  readonly dateLabel: string;
  readonly chain: string;
  readonly blockNumber: number;
  readonly blockHash: string;
  readonly onchainMarkBase: number | null;
  readonly swapRealizableBase: number | null;
  readonly exitGapBps: number | null;
  readonly twrIndex: number | null;
  readonly mwrBps: number | null;
  readonly externalCashflowBase: number;
  readonly nativeYieldBase: number;
  readonly swapFeesBase: number;
  readonly incentivesBase: number;
  readonly protocolFeesBase: number;
  readonly gasFeesBase: number;
  /** Cumulative borrow interest paid; `null` when the backend does not report it (never 0). */
  readonly borrowInterestBase: number | null;
  /** Cumulative realized / unrealized PnL when reported by the backend, else `null`. */
  readonly realizedPnlBase: number | null;
  readonly unrealizedPnlBase: number | null;
  readonly eventTag?: "open" | "deposit" | "withdraw" | "close";
  readonly completeness: "complete" | "partial" | "unpriced";
}

/** Backend cost-basis relief methods, mapped 1:1 to the wire (`crates/hpm-api` `CostBasisMethod`). */
export type CostBasisMethod = "fifo" | "weighted_average" | "specific_id";

export interface CostBasisLotRow {
  readonly lotId: string;
  readonly acquiredUtc: string;
  readonly disposedUtc: string | null;
  readonly asset: string;
  readonly protocol: string;
  readonly qty: string;
  readonly costBasisBase: number;
  readonly proceedsBase: number | null;
  /** `null` = not reported by the backend (rendered "—", never a fabricated 0.00). */
  readonly realizedPnlBase: number | null;
  readonly unrealizedPnlBase: number | null;
}

export interface HistoricalAnalyticsPayload {
  readonly address: string;
  readonly chain: string;
  readonly baseCurrency: string;
  readonly costBasisMethod: CostBasisMethod;
  readonly fromDate: string;
  readonly toDate: string;
  /** Checkpoints with a price (unpriced checkpoints are NOT counted as backfilled). */
  readonly backfillCompleted: number;
  /** Expected checkpoint count (backend `expected_checkpoints`, else every returned checkpoint). */
  readonly backfillTotal: number;
  readonly latestBlock: number;
  /** Summary figures the backend did not report are `null` (rendered "—", never 0). */
  readonly summary: {
    readonly startNavBase: number | null;
    readonly endNavBase: number | null;
    readonly netContributionsBase: number | null;
    readonly totalPnlBase: number | null;
    readonly windowTwrBps: number | null;
    readonly windowMwrBps: number | null;
    readonly currentGapBps: number | null;
    /** Incentives share of gross yield from FINAL cumulative values; `null` without gross yield. */
    readonly incentivesSharePct: number | null;
    readonly hasIncompleteCheckpoints: boolean;
  };
  readonly checkpoints: readonly HistoricalCheckpoint[];
  readonly lots: readonly CostBasisLotRow[];
  readonly reconciliationCsv?: string;
  readonly reconciliationJson?: string;
}

export interface ProtocolModuleEntry {
  readonly id: string;
  readonly kind: "archetype" | "protocol" | "catalog" | "provider";
  readonly path: string;
  readonly version: string;
  readonly sha256: string;
  readonly dependsOn: readonly string[];
  readonly protocols: readonly string[];
  readonly importSnippet?: string;
}

export interface HclDiagnosticItem {
  readonly id: string;
  readonly code: string;
  readonly severity: "error" | "warning";
  readonly line: number;
  readonly col: number;
  readonly length: number;
  readonly message: string;
  readonly help: string;
  readonly quickFixLabel?: string;
  readonly quickFixFrom?: string;
  readonly quickFixTo?: string;
}

export interface RevmTraceFrame {
  readonly id: string;
  readonly depth: number;
  readonly callType: "CALL" | "STATICCALL" | "DELEGATECALL";
  readonly target: string;
  readonly method: string;
  readonly gasStart: number;
  readonly gasUsed: number;
  readonly status: "succeeded" | "caution" | "failed";
}

export interface SseTelemetryEvent {
  readonly id: string;
  readonly topic: string;
  readonly timestampUnixSecs: number;
  readonly summary: string;
  readonly blockNumber?: number;
  readonly chain?: string;
}
