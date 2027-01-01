/**
 * Complete i18n Message Catalog (`en-US`, `de-CH`, `pseudo` +35% expansion).
 *
 * 100% authentic Swiss-German financial terminology in `de-CH` (zero leftover English labels,
 * zero mistranslations, matching verdict & CTA verbs, U+2011 non-breaking EIP‑1559 hyphens).
 */

import type { AppLocale } from "@/lib/format/amount";
import { FLEET_HISTORY_EN } from "@/lib/i18n/catalog/fleet-history";
import { STRATA_RAILS_SCORE_EN } from "@/lib/i18n/catalog/strata-rails-score";

const CORE_EN = {
  // Brand & Shell
  "app.brand": "Glacier",
  "app.brandFull": "Glacier Ledger",
  "app.subtitle": "HCL Position Manager",
  "app.skipToContent": "Skip to main content",
  "nav.primaryLabel": "Primary workstation views",
  "nav.group.execution": "Execution",
  "nav.group.portfolio": "Portfolio",
  "nav.reviewDesk": "Review Desk",
  "nav.railMap": "Rail Map",
  "nav.strata": "Strata",
  "nav.ledgerWall": "Ledger Wall",
  "nav.history": "History",
  "nav.score": "Score",
  "topbar.snapshotAt": "Block",
  "topbar.live": "Live stream",
  "topbar.offline": "Offline",
  "topbar.schemeLight": "Light",
  "topbar.schemeDark": "Dark",
  "topbar.schemeLabel": "Color scheme",
  "topbar.cvdLabel": "Color-blind safe mode (CVD+)",
  "topbar.cvdShort": "CVD+",
  "topbar.localeLabel": "Display locale",
  "topbar.menuToggle": "Toggle navigation menu",

  // Status Glyph Labels (Carbon 3-of-4)
  "status.notStarted": "Not started",
  "status.simulated": "Simulated",
  "status.queued": "Queued",
  "status.live": "Live",
  "status.awaitingApproval": "Awaiting approval",
  "status.succeeded": "Succeeded",
  "status.finalSealed": "Sealed",
  "status.caution": "Caution",
  "status.failed": "Failed",
  "status.critical": "Critical anomaly",
  "status.incomplete": "Incomplete",
  "status.skipped": "Skipped",
  "status.bridgePending": "Bridge pending",
  "status.bridgeAttested": "Bridge attested",
  "status.bridgeFinalized": "Bridge finalized",
  "status.atomicBundle": "Atomic bundle",

  // Financial, Provenance & Offline/Empty States
  "fin.unpriced": "unpriced",
  "fin.exitUnavailable": "exit unavailable",
  "fin.copy": "Copy",
  "fin.copyAddress": "Copy full address",
  "fin.copied": "Copied",
  "fin.provenanceTitle": "Valuation provenance",
  "fin.source": "Source",
  "fin.block": "Block",
  "fin.method": "Method",
  "fin.freshness": "Freshness",
  "fin.close": "Close",
  "fin.ownedClaimsOnly": "Owned total",
  "fin.lookThroughNotSummed": "look-through not summed",
  "fin.lookThroughExposure": "≈ exposure",
  "fin.zeroCustodyNote": "Zero key custody — unsigned EIP\u20111559 payloads only.",
  "state.offlineTitle": "Backend offline — nothing to sign.",
  "state.offlineDetail":
    "The local verification engine is unreachable (HTTP 503). Export stays locked until it is back.",
  "state.offlineStartHint": "Start the local engine, then retry:",
  "state.lastAttempt": "last attempt",
  "state.demoBanner": "Demo mode — export disabled. Start live hpm serve for verifiable simulations.",
  "state.emptyReviewTitle": "No simulated plan queued.",
  "state.emptyReviewDetail":
    "Author or load a strategy in Strategy Editor, run local REVM simulation, and your certified plan will appear here for dual-valuation review.",
  "state.openScore": "Open Strategy Editor",
  "state.retryConnection": "Retry connection",

  // Lifecycle Steps (Truthful 4-stage zero-custody flow)
  "step.compile": "Compile",
  "step.resolve": "Resolve",
  "step.lower": "Lowering (Weiroll)",
  "step.simulate": "Simulate",
  "step.review": "Review",
  "step.certify": "Review",
  "step.export": "Export",
  "step.sign": "Export",
  "step.signExternally": "Sign externally",
  "step.final": "Sign externally",
  "step.lifecycleLabel": "Pre-execution verification lifecycle",
  "step.state.done": "done",
  "step.state.current": "current step",
  "step.state.pending": "pending",
  "step.state.blocked": "blocked",
  "step.state.locked": "locked",
  "step.state.attention": "needs attention",
  "step.state.awaiting": "awaiting external signature",

  // Review Desk (/)
  "review.verdict.ready": "Ready to export.",
  "review.verdict.exported": "Exported. Sign on your device.",
  "review.verdict.cautions": "Review cautions before exporting.",
  "review.verdict.exitIncomplete": "Exit value incomplete.",
  "review.verdict.expired": "Simulation expired.",
  "review.verdict.reverted": "Simulation reverted.",
  "review.verdict.notSignable": "Export locked. Not certified.",
  "review.verdict.simulating": "Simulating locally…",
  "review.verdict.critical": "Do not sign.",
  "review.tab.comparator": "Valuation",
  "review.tab.sankey": "Flow",
  "review.zone1": "Net Asset Flows",
  "review.zone2": "Dual Valuation & Exit Friction",
  "review.zone3": "Safety & Invariant Guard",
  "review.zone4": "Post-Condition Balance Guards",
  "review.zone5": "Gas & L1 data fees",
  "review.zone6": "Pre-Execution Sign Rail",
  "review.accountingMark": "Accounting Mark",
  "review.firnMarkLabel": "Accounting Mark · Firn",
  "review.realizableExit": "Realizable Exit",
  "review.iceExitLabel": "Realizable Exit · Ice",
  "review.jointUnwind": "Joint portfolio unwind · estimate",
  "review.soloUnwind": "Solo unwind",
  "review.activeBasisLabel": "Active basis",
  "review.certifiedBasisNote": "Certified execution basis: Solo unwind",
  "review.jointUnavailableNote": "Joint quote unavailable — showing certified Solo",
  "review.mobileJointExportsSolo": "Joint est. · exports Solo",
  "review.mobileJointUnavailable": "Joint unavailable · Solo",
  "review.inefficiencyGap": "Exit gap",
  "review.gapLensNote": "Axis broken · zoomed to exit friction",
  "review.gapPolicyCaution": "100 bps caution",
  "review.gapPolicyCap": "250 bps default cap",
  "review.gapPolicyMandateCap": "bps mandate cap",
  "review.proceedsBridge": "Proceeds Bridge",
  "review.localRevm": "Local REVM",
  "review.bridge.gross": "Gross accounting mark",
  "review.bridge.slippage": "AMM slippage",
  "review.bridge.protocolFees": "Protocol exit fees",
  "review.bridge.bridgeFee": "Cross-chain bridge fee",
  "review.bridge.gas": "Gas & L1 data fee",
  "review.bridge.jointNetting": "Joint portfolio netting offset",
  "review.bridge.jointNettingNote": "Itemized deductions reflect solo unwind; joint netting improves exit by",
  "review.bridge.net": "Realizable exit",
  "review.sankeyCaptionLead": "Dual-band flow decomposition.",
  "review.sankeyCaptionBody":
    "Outer stippled firn band shows accounting mark; inner solid ice band shows realizable unwind; friction exits downward.",
  "review.signRailTitle": "Unsigned export",
  "review.goToCertificate": "View certificate",
  "review.inspectReceipt": "Inspect receipt ↓",
  "review.copyPayloadAgain": "Copy payload again",
  "review.evidenceNavigation": "Review evidence",
  "review.handoff.unavailable": "This simulation is unavailable",
  "review.handoff.detail": "The latest review does not match the plan and execution you opened. Return to your draft to simulate again, or open the latest review explicitly.",
  "review.handoff.backToScore": "Return to strategy",
  "review.handoff.openLatest": "Open latest review",
  "review.certificate": "Simulation certificate",
  "review.expiresAt": "Expires",
  "review.expiresIn": "expires in",
  "review.expiredLabel": "Expired",
  "review.expirySoonWarning": "Certificate expires in under 20s — re-simulate to refresh.",
  "review.approvalDigest": "Certificate binding digest",
  "review.executionId": "Execution ID",
  "review.verifyDigest": "Type the last 6 characters of the certificate binding digest",
  "review.digestPlaceholder": "6 hex characters",
  "review.digestMatched": "Digest suffix verified",
  "review.digestMismatch":
    "Compare the full digest against hpm simulate CLI output, then type or paste the final 6 hex chars to acknowledge the caution spread.",
  "review.signAction": "Export unsigned payload",
  "review.exportUnsigned": "Copy JSON",
  "review.downloadUnsigned": "Download JSON",
  "review.resimulate": "Re-simulate locally",
  "review.hazardCounterfactual": "If signed, you lose",
  "review.hazardOverrideLabel": "Policy override requires typing the verification phrase (paste allowed)",
  "review.viewModeMark": "Solo unwind",
  "review.viewModeJoint": "Joint unwind · estimate",
  "review.colDirection": "Direction",
  "review.colChain": "Chain",
  "review.colAsset": "Asset",
  "review.colQty": "Quantity",
  "review.mobileExport": "Export unsigned",
  "review.mobileConfirmDigest": "Confirm digest →",
  "review.mobileViewReceipt": "View exported receipt →",
  "review.caution.reviewAndConfirm": "Review & confirm digest →",
  "review.flowIn": "In",
  "review.flowOut": "Out",
  "review.unwindBasis": "Unwind basis",
  "review.viewLabel": "Valuation view",
  "review.gapLensWindow": "Shown",
  "review.markProvSource": "Onchain spot + ERC\u20114626 preview",
  "review.markProvMethod": "Mark-to-model accounting value",
  "review.exitProvSource": "Local REVM unwind simulation",
  "review.exitProvMethod": "Full swap unwind net of slippage, exit fees and gas",
  "review.provFreshness": "Pinned snapshot",
  "review.firnCaptionLead": "Firn mark versus solid ice unwind.",
  "review.firnCaptionBody":
    "Every realizable amount is simulated locally in REVM, net of slippage, protocol exit fees and L1 data gas.",
  "review.sankey.inbound": "Inbound funding",
  "review.sankey.routing": "Local REVM routing",
  "review.sankey.outputs": "Outputs & friction",
  "review.sankey.aria": "Asset flow: accounting mark, realizable unwind and friction",
  "review.guardsPassed": "guards passed",
  "review.guard.revm": "Local REVM execution",
  "review.guard.revmPass": "Simulated cleanly against the pinned block.",
  "review.guard.revmFail": "The simulation reverted during local REVM execution.",
  "review.guard.approvals": "ERC\u201120 approval hygiene",
  "review.guard.approvalsCount": "Exact-amount approvals inspected:",
  "review.guard.approvalsNone": "No unlimited ERC\u201120 allowances detected.",
  "review.guard.approvalsBlocked": "Unlimited or anomalous allowance detected — see the hazard above.",
  "review.guard.postcond": "Post-condition balance guards",
  "review.guard.postcondVerified": "Verified terminal guard receipts:",
  "review.guard.postcondMissing": "No terminal guard receipts attached.",
  "review.guard.postcondFailed": "A terminal balance guard reverted.",
  "review.guard.friction": "Exit friction & anomaly check",
  "review.guard.frictionSpread": "Mark-to-exit spread",
  "review.guard.frictionOutcome": "Unwind outcome",
  "review.guard.pinLabel": "Guard pin",
  "review.guard.minOut": "min-out checks",
  "review.guard.codehash": "codehash pins",
  "review.gas.usedLimit": "Gas used / limit",
  "review.gas.execution": "Execution fee",
  "review.gas.l1": "L1 data fee",
  "review.gas.operator": "Operator fee",
  "review.gas.blob": "Blob fee (EIP\u20114844)",
  "review.gas.total": "Total gas",
  "review.gas.simulated": "Simulated",
  "review.gas.predicted": "Predicted",
  "review.cert.certified": "Certified",
  "review.cert.exported": "Exported",
  "review.cert.expired": "Expired",
  "review.cert.blocked": "Not certified",
  "review.cert.caution": "Needs confirmation",
  "review.cert.preview": "Preview only",
  "review.cert.ttlLabel": "Time remaining",
  "review.ttlWarnAnnounce": "Certificate expires in under 20 seconds.",
  "review.ttlExpiredAnnounce": "Certificate expired. Export is locked until you re-simulate.",
  "review.disabled.demo": "Demo mode: export is disabled.",
  "review.disabled.previewOffline":
    "Offline witness preview: this plan was never certified against a live fork, so export stays disabled.",
  "review.verdict.previewOffline": "Preview only. Not certified.",
  "review.context.previewOffline":
    "Simulated in the offline witness sandbox. Re-simulate against a live fork to certify it before exporting.",
  "review.context.notSignable":
    "The local verification engine did not mark this plan as exportable. Inspect diagnostics and re-simulate.",
  "review.context.exported":
    "Unsigned EIP\u20111559 payload verified and exported. Compare the transaction fields and EIP\u20111559 signing hash on your hardware wallet before signing.",
  "review.disabled.expired": "Locked: the simulation certificate has expired.",
  "review.disabled.hazard": "Locked: a critical guard anomaly blocks this plan.",
  "review.disabled.digest": "Confirm the last 6 characters of the certificate binding digest to unlock export.",
  "review.disabled.missing": "Missing or inconsistent certificate. Simulate again to verify this plan.",
  "review.digestRejected": "Enter exactly six hexadecimal characters (0–9, A–F).",
  "review.disabled.notSignable": "Locked: the backend has not certified this plan as exportable.",
  "review.disabled.reverted": "Locked: the simulation reverted.",
  "review.export.verifying": "Verifying certificate…",
  "review.export.copied": "Copied the verified unsigned EIP\u20111559 payload.",
  "review.export.clipboardUnavailable":
    "Clipboard write unavailable — use Download JSON or copy the verified payload below.",
  "review.export.ready": "Verified unsigned payload ready below.",
  "review.export.downloaded": "Downloaded the verified unsigned JSON.",
  "review.export.refused": "Export refused",
  "review.export.invalid": "The backend response did not contain a verified unsigned transaction. Nothing was exported.",
  "review.export.unconfirmed": "Export stopped: could not check that this is still the latest review. Try again.",
  "review.export.changed": "Export stopped: this review has just changed. Check it again before you export.",
  "review.sealed.title": "Unsigned payload exported",
  "review.sealed.fallbackTitle": "Payload verified — copy or download below",
  "review.sealed.hwInstruction":
    "Compare the transaction fields and EIP\u20111559 signing hash below on your hardware wallet before signing.",
  "review.sealed.txHeading": "Transaction",
  "review.sealed.txChain": "Chain",
  "review.sealed.txFrom": "From (EIP\u201155)",
  "review.sealed.txTo": "To (EIP\u201155)",
  "review.sealed.txNonce": "Nonce",
  "review.sealed.txValue": "Value",
  "review.sealed.txMaxTotalFee": "Max Total Fee",
  "review.sealed.txPriorityFee": "Priority Fee",
  "review.sealed.txCalldata": "Calldata",
  "review.sealed.txMaxFee": "Max Fee",
  "review.sealed.txGasLimit": "Gas Limit",
  "review.sealed.txSigningHash": "EIP\u20111559 Signing Hash",
  "review.sealed.digestLabel": "Certificate binding digest (compare with hpm CLI output)",
  "review.sealed.payloadLabel": "Unsigned EIP\u20111559 JSON",
  "review.sealed.scrollCue": "Scroll inside to inspect full unsigned payload",
  "review.sealed.show": "Show JSON",
  "review.sealed.hide": "Hide JSON",
  "review.hazard.decodedCall": "Decoded call",
  "review.hazard.stateDiff": "Simulated state change",
  "review.hazard.function": "Function",
  "review.hazard.argument": "Argument",
  "review.hazard.openStep": "Open step in Strategy Editor",
  "review.hazard.nonOverridable":
    "Critical guard blocks cannot be overridden. Remove the step from the strategy, then re-simulate.",
  "review.hazard.fallbackCounterfactual": "Declared assets are at critical risk.",
  "review.hazard.unlimited": "Unlimited (2\u00B2\u2075\u2076 \u2212 1)",
  "review.caution.reasonsLabel": "Why this needs confirmation",
  "review.caution.highValue": "High-value plan above the review threshold",
  "review.caution.exitIncomplete": "Exit route locked or unpriced — the oracle value is never substituted.",
  "review.caution.digestHint": "Confirm the certificate binding digest in the Sign Rail to unlock export.",
  "review.context.expired":
    "Dismiss any open wallet prompt. Simulate again for a new certificate.",
  "review.context.reverted": "The local simulation reverted. Inspect the plan in Strategy Editor, then re-simulate.",
  "review.context.exitLocked": "exit route locked or unpriced; the oracle value is never substituted.",
  "review.context.net": "Net",
  "review.context.realizableAfter": "realizable after",
  "review.context.gas": "gas",
  "review.context.spread": "exit spread",
  "review.planLabel": "Plan",
  "review.pinnedAt": "Pinned",
  "review.outcome.valued": "valued",
  "review.outcome.locked": "locked",
  "review.outcome.noRoute": "no executable route",
  "review.outcome.incomplete": "incomplete",
  "review.bridge.leak": "Unexplained leakage",
  "review.bridge.residual": "Unattributed difference",
  "review.sankey.friction": "Slippage, fees & gas",
  "review.hazard.evidence": "Simulated evidence",
  "review.hazard.alsoBlocking": "Also blocking",
  "review.hazard.yes": "Yes",
  "review.hazard.no": "No",
  "review.sealed.expired": "The certificate expired after export. Re-simulate before signing.",
  "review.sealed.transactions": "tx",
  "review.stackAria": "Supported verification stack",
  "review.guardsShort": "guards",
  "review.assetsShort": "assets",
  "review.satelliteZeroCustody": "Zero key custody · EIP\u20111559",
  "review.satelliteLocalRevm": "Local REVM · Exact approvals",
  "review.satelliteGas": "Gas & L1",
  "review.statementLead": "Verifying",
  "review.statementEm": "realizable",
  "review.statementTail": "value before signing",
  "review.statementSub":
    "Every figure below is simulated locally in REVM against the pinned block — net of slippage, exit fees, and L1 data gas.",

  // Rail Map (/rails)
  "rails.titleLead": "Execution Rail Map",
  "rails.titleContext":
    "Multi-wave atomic bundles, cross-chain async boundaries, and post-condition balance guards.",
  "rails.strategyLabel": "Cross-chain strategy",
  "rails.strategyParallel": "Parallel pre-async",
  "rails.strategySequential": "Sequential source-first",
  "rails.zoomIn": "Zoom in",
  "rails.zoomOut": "Zoom out",
  "rails.fitBounds": "Fit canvas",
  "rails.resetView": "Reset 100%",
  "rails.viewCanvas": "Rail Canvas",
  "rails.viewSteps": "Steps Grid",
  "rails.inspectorTitle": "Step Inspector",
  "rails.dependencies": "Depends on",
  "rails.guardPins": "Post-Condition Balance Guards",
  "rails.semanticTier": "Tier",
  "rails.emptyTitle": "No execution DAG loaded.",
  "rails.emptyDetail": "Compile and simulate a strategy in Score to inspect its multi-wave execution rails.",

  // Strata (/positions)
  "strata.titleLead": "Position Strata",
  "strata.titleContext":
    "Recursive claim graph from base funding through ERC\u20114626 wrappers and Pendle PT; only owned claims are summed.",
  "strata.expandAll": "Expand all",
  "strata.collapseAll": "Collapse to roots",
  "strata.colPosition": "Position / Layer",
  "strata.colMark": "Mark",
  "strata.colExit": "Realizable exit",
  "strata.colGap": "Gap",
  "strata.colPrincipal": "Principal",
  "strata.colYield": "Yield",
  "strata.colIncentives": "Incentives",
  "strata.colFees": "Fees",
  "strata.colHealth": "Health",
  "strata.colStrata": "Composition",
  "strata.inspectorTitle": "Layer Attribution",
  "strata.formula": "PnL = NAV_end − NAV_start − net contributions.",
  "strata.emptyTitle": "No active positions discovered.",
  "strata.emptyDetail": "Connect local eRPC or simulate a strategy to populate nested position strata.",

  // Ledger Wall (/fleet)
  "fleet.movesPending": "moves pending",
  "fleet.titleLead": "Portfolio Fleet",
  "fleet.titleContext":
    "Management by exception across multi-chain positions; virtualized dense ledger with composition bars.",
  "fleet.needsYou": "Needs your review",
  "fleet.searchPlaceholder": "Filter positions (e.g. protocol:pendle gap>1% chain:base)",
  "fleet.chainFilter": "Chain",
  "fleet.protocolFilter": "Protocol",
  "fleet.riskFilter": "Risk band",
  "fleet.allOption": "All",
  "fleet.kpiNetExit": "Net realizable NAV",
  "fleet.kpiGap": "Mark-to-exit gap",
  "fleet.kpiYield": "Yield run-rate (30d TWR)",
  "fleet.kpiRisk": "Min health / exceptions",
  "fleet.gapMapTitle": "Exit friction concentrates in thinner PT maturities.",
  "fleet.gapMapDesc": "Log position size versus exit friction (bps) across protocol archetypes; outliers labeled directly.",
  "fleet.rowsShown": "positions matching filter",

  // Historical Analytics (/analytics/history)
  "history.titleLead": "Historical Wallet Analytics",
  "history.titleContext":
    "RPC-only reconstruction across arbitrary EVM addresses; zero external indexers and zero gap interpolation.",
  "history.addressLabel": "EVM wallet address",
  "history.addressPlaceholder": "Enter any EIP\u201155 address (0x…)",
  "history.chainLabel": "Chain",
  "history.fromLabel": "From",
  "history.toLabel": "To",
  "history.costBasisLabel": "Cost basis",
  "history.runAnalysis": "Reconstruct history",
  "history.modeValue": "Value (USDC)",
  "history.modeTwr": "TWR index",
  "history.kpiTwr": "Window TWR",
  "history.kpiMwr": "Window MWR (XIRR)",
  "history.kpiNetCf": "Net contributions",
  "history.kpiGap": "Current exit gap",
  "history.exitGapStrip": "Exit gap strip (bps)",
  "history.attributionTitle": "Attribution Bridge & Period Breakdown",
  "history.tabLots": "Lot ledger",
  "history.tabReconcile": "Local reconcile",
  "history.exportCsv": "Download CSV",
  "history.exportJson": "Download JSON",
  "history.pinnedCheckpoint": "Pinned Checkpoint",
  "history.pinInstruction":
    "Hover the curve for readouts; click or press Enter on any checkpoint to pin its exact block snapshot.",
  "history.reconcileHint":
    "Compare an external CSV locally in your browser (zero upload) against reconstructed realizable exit checkpoints.",
  "history.checkpointsLabel": "archive checkpoints",

  // Score Editor (/score)
  "score.titleLead": "Strategy Editor",
  "score.titleContext": "Write an HCL strategy and verify it before review.",
  "score.compile": "Compile",
  "score.plan": "Plan DAG",
  "score.simulate": "Simulate REVM",
  "score.catalogTitle": "Protocol Modules",
  "score.catalogSearch": "Search modules & protocols…",
  "score.insertModule": "Insert",
  "score.copySnippet": "Copy",
  "score.tabDiagnostics": "Diagnostics",
  "score.tabStages": "Stages",
  "score.tabEffects": "Effects",
  "score.tabTrace": "REVM Trace",
  "score.applyFix": "Apply quick-fix",
  "score.noErrors": "Clean Stage 1 compile — zero diagnostics.",
  "score.openReviewDesk": "Open in Review Desk",
} as const;

export type CoreKey = keyof typeof CORE_EN;

export const EN_MESSAGES = {
  ...CORE_EN,
  ...FLEET_HISTORY_EN,
  ...STRATA_RAILS_SCORE_EN,
} as const;

export type MessageKey = keyof typeof EN_MESSAGES;
export type MessageCatalog = Readonly<Record<MessageKey, string>>;

let cachedDeChMessages: MessageCatalog | null = null;
let pendingDeChMessages: Promise<MessageCatalog> | null = null;

export function registerDeChCatalog(catalog: MessageCatalog): void {
  cachedDeChMessages = catalog;
}

export function getLoadedDeChCatalog(): MessageCatalog | null {
  return cachedDeChMessages;
}

export function loadDeChCatalog(): Promise<MessageCatalog> {
  if (cachedDeChMessages) {
    return Promise.resolve(cachedDeChMessages);
  }
  if (!pendingDeChMessages) {
    pendingDeChMessages = import("./messages.de-ch").then((mod) => {
      cachedDeChMessages = mod.DE_CH_MESSAGES;
      return mod.DE_CH_MESSAGES;
    }).catch((error: unknown) => {
      pendingDeChMessages = null;
      throw error;
    });
  }
  return pendingDeChMessages;
}

const PSEUDO_LUT: readonly (string | undefined)[] = (() => {
  const lut = Array.from<string | undefined>({ length: 128 });
  lut[97] = "å"; // a
  lut[101] = "é"; // e
  lut[105] = "î"; // i
  lut[111] = "ö"; // o
  lut[117] = "ú"; // u
  lut[65] = "Å"; // A
  lut[69] = "É"; // E
  lut[73] = "Î"; // I
  lut[79] = "Ö"; // O
  lut[85] = "Ú"; // U
  lut[99] = "ć"; // c
  lut[110] = "ñ"; // n
  lut[115] = "ś"; // s
  lut[121] = "ý"; // y
  return lut;
})();

const PSEUDO_SUFFIX: readonly string[] = Array.from(
  { length: 13 },
  (_, len) => ` ${"·".repeat(len)}]`,
);

const cachedPseudoMessages: Record<string, string | undefined> = Object.create(null);

export function pseudoLocalize(text: string): string {
  const len = text.length;
  const padLen = Math.ceil(len * 0.3);
  const tailLen = padLen < 3 ? 3 : padLen > 12 ? 12 : padLen;
  const suffix = PSEUDO_SUFFIX[tailLen]!;

  let out = "";
  let segStart = 0;
  for (let i = 0; i < len; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 128) {
      const repl = PSEUDO_LUT[code];
      if (repl !== undefined) {
        out += i > segStart ? text.slice(segStart, i) + repl : repl;
        segStart = i + 1;
      }
    }
  }
  if (segStart === 0) {
    return `[${text}${suffix}`;
  }
  if (segStart < len) {
    out += text.slice(segStart);
  }
  return `[${out}${suffix}`;
}

export function translate(
  locale: AppLocale,
  key: MessageKey,
  deChCatalog?: MessageCatalog | null,
): string {
  if (locale === "de-CH") {
    return (deChCatalog ?? cachedDeChMessages)?.[key] ?? EN_MESSAGES[key];
  }
  if (locale === "pseudo") {
    const cached = cachedPseudoMessages[key];
    if (cached !== undefined) return cached;
    const base = EN_MESSAGES[key];
    if (typeof base !== "string") return base;
    const localized = pseudoLocalize(base);
    cachedPseudoMessages[key] = localized;
    return localized;
  }
  return EN_MESSAGES[key];
}
