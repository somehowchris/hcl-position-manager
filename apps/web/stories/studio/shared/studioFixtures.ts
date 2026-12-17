// Presentation data only. No wallet transport, eligibility predicate or executable export.
import review from "../../../../../fixtures/ui/01-review-desk-dual-valuation.json";
import rail from "../../../../../fixtures/ui/02-rail-map-multiwave-fc07.json";
import strata from "../../../../../fixtures/ui/03-strata-4layer-nested.json";
import fleet from "../../../../../fixtures/ui/04-ledger-wall-fleet-500.json";
import history from "../../../../../fixtures/ui/05-historical-analytics-reconcile.json";
import hazard from "../../../../../fixtures/ui/06-hazard-slab-guard-anomaly.json";
import score from "../../../../../fixtures/ui/07-score-editor-catalog.json";
import onboarding from "../../../../../fixtures/ui/08-empty-onboarding.json";
import degraded from "../../../../../fixtures/ui/09-degraded-rpc-quorum.json";
import transcript from "../../../../../fixtures/ui/10-live-sse-transcript.json";
import { normalizePortfolioResponse } from "@/lib/api/adapters";
import { deriveVerdict, type VerdictInput } from "@/lib/domain/deriveVerdict";
import { truncateAddress } from "@/lib/format/amount";

export const STUDIO_NOW = "2026-12-16T12:00:00Z";
export const STUDIO_NOW_MS = Date.parse(STUDIO_NOW);
export const STUDIO_NOW_SECS = STUDIO_NOW_MS / 1000;

// Preserve the recorded timestamps in the ten originals. Only presentation
// scenarios below rebase a deadline to the fixed studio clock.
export const studioFixtures = {
  review, rail, strata, fleet, history, hazard, score, onboarding, degraded, transcript,
} as const;

export const fleetPortfolio = normalizePortfolioResponse(fleet);
export const strataPortfolio = normalizePortfolioResponse(strata);

const clean = review.tier_1_clean;
const readySeconds = clean.certificate.expires_at_unix_secs - review.frozen_unix_secs;
const expiresAt = STUDIO_NOW_SECS + readySeconds;

// Variant names follow hpm-app-core/src/model.rs, with native field names.
export type SignGateState =
  | { state: "Ready"; execution_id: string; approval_digest: string; approval_digest_short: string;
      remaining_secs: number; expires_at_unix_ms: number; ttl_band: "Nominal" | "Caution" }
  | { state: "BlockedByHazard"; reasons: string[]; diag_codes: string[]; recovery_hint: string }
  | { state: "Expired"; expired_at_unix_ms: number; label: string; recovery_hint: string }
  | { state: "StaleBlockPin"; pin_age_secs: number; max_age_secs: number; recovery_hint: string }
  | { state: "MissingCertificate"; reason: string; recovery_hint: string }
  | { state: "SimulationPending"; status_label: string };

export const signGates = {
  Ready: {
    state: "Ready", execution_id: clean.execution_id, approval_digest: clean.approval_digest,
    approval_digest_short: clean.approval_digest_suffix, remaining_secs: readySeconds,
    expires_at_unix_ms: expiresAt * 1000, ttl_band: "Nominal",
  },
  BlockedByHazard: {
    state: "BlockedByHazard",
    reasons: hazard.simulation.report.risk_alerts.filter((a) => a.blocks_approval).map((a) => a.summary),
    diag_codes: [hazard.problem.diag_code],
    recovery_hint: "Do not sign. Remove the flagged step and simulate again.",
  },
  Expired: {
    state: "Expired", expired_at_unix_ms: STUDIO_NOW_MS, label: "Expired — Do not sign",
    recovery_hint: "Dismiss any outstanding wallet prompt and simulate again.",
  },
  StaleBlockPin: {
    state: "StaleBlockPin", pin_age_secs: 121, max_age_secs: 120,
    recovery_hint: "Reconnect and refresh the pinned block.",
  },
  MissingCertificate: {
    state: "MissingCertificate", reason: "No certificate is available.",
    recovery_hint: "Run a fresh simulation.",
  },
  SimulationPending: { state: "SimulationPending", status_label: "Simulation in progress" },
} satisfies { [S in SignGateState["state"]]: Extract<SignGateState, { state: S }> };

// Keep the web verdict separate from the native gate. Demo and offline preview
// intentionally exercise two inputs to the same preview_only verdict.
function verdict(overrides: Partial<VerdictInput>) {
  const input: VerdictInput = {
    success: clean.report.success, signable: clean.signable, simulationMode: clean.simulation_mode,
    markOutcome: "valued", unwindOutcome: "valued", riskAlerts: [],
    confirmationTier: "tier_1_clean", certificateExpiresAtUnixSecs: expiresAt, ...overrides,
  };
  return { input, ...deriveVerdict(input, STUDIO_NOW_SECS) };
}

export const webVerdicts = {
  clean: verdict({}),
  caution: verdict({
    confirmationTier: "tier_2_caution_digest",
    riskAlerts: review.tier_2_caution.report.risk_alerts.map((a) => ({ ...a, severity: "warning" })),
  }),
  hazard: verdict({
    confirmationTier: "blocked_hazard", certificateExpiresAtUnixSecs: null,
    riskAlerts: hazard.simulation.report.risk_alerts.map((a) => ({ ...a, severity: "critical" })),
  }),
  reverted: verdict({ success: false, certificateExpiresAtUnixSecs: null }),
  expired: verdict({ certificateExpiresAtUnixSecs: STUDIO_NOW_SECS }),
  simulating: verdict({ isSimulating: true, certificateExpiresAtUnixSecs: null }),
  demo: verdict({ isPreviewOnly: true, signable: false, simulationMode: "demo" }),
  preview: verdict({ simulationMode: "offline_witness", signable: false }),
  notSignable: verdict({ signable: false }),
  incomplete: verdict({ unwindOutcome: "no_executable_route" }),
} as const;

// SigningHandoffPayload (link.rs). The only serialized payload is an inert marker.
const [tx] = review.unsigned_tx_preview;
if (!tx) throw new Error("Fixture 01 requires an unsigned preview");
export const signingHandoff = {
  execution_id: clean.execution_id, approval_digest: clean.approval_digest,
  chain_id: tx.chain_id, nonce: tx.nonce, expires_at_unix_ms: expiresAt * 1000,
  sender_device_id: "studio-desktop", unsigned_payload_json: JSON.stringify({ studio: "preview-only" }),
} as const;

export type WalletVerificationView =
  | { wallet_kind: "Safe"; safe_tx_hash: string; to_short: string; nonce: number; operation_label: "Call" | "DelegateCall" }
  | { wallet_kind: "EOA"; to_short: string; nonce: number; value_display: string; method_label: string }
  | { wallet_kind: "EIP-712"; domain_hash: string; message_hash: string }
  | { wallet_kind: "Passkey"; rp_id: string; challenge_short: string };

// Synthetic identifiers, deliberately distinct from the HPM approval digest.
const toShort = truncateAddress(tx.to, 4);
const safeTxHash = "0x" + "a1".repeat(32);
export const walletVerification = {
  Safe: { wallet_kind: "Safe", safe_tx_hash: safeTxHash, to_short: toShort, nonce: tx.nonce, operation_label: "Call" },
  EOA: { wallet_kind: "EOA", to_short: toShort, nonce: tx.nonce, value_display: "0.0000 ETH", method_label: "aggregate3" },
  "EIP-712": { wallet_kind: "EIP-712", domain_hash: "0x" + "b2".repeat(32), message_hash: "0x" + "c3".repeat(32) },
  Passkey: { wallet_kind: "Passkey", rp_id: "studio.invalid", challenge_short: "0xa1a1…a1a1" },
} satisfies { [K in WalletVerificationView["wallet_kind"]]: Extract<WalletVerificationView, { wallet_kind: K }> };

export const mismatchedPrompt = {
  expected: walletVerification.Safe,
  presented: { ...walletVerification.Safe, nonce: tx.nonce + 1 },
  mismatch: "nonce",
} as const;

export const coSignerBrief = {
  safe_url: "#studio-safe-preview", plain_summary: "Review the proposed Base exit.",
  safe_tx_hash: safeTxHash, domain_hash: walletVerification["EIP-712"].domain_hash,
  message_hash: walletVerification["EIP-712"].message_hash, fixed_nonce: tx.nonce,
  shelf_life_unix_ms: STUDIO_NOW_MS + 86_400_000,
} as const;

export type SigningIntentStatus =
  | { status: "CollectingSignatures"; signed_count: number; threshold: number; shelf_life_unix_ms: number }
  | { status: "ThresholdMet"; signed_count: number; threshold: number }
  | { status: "NonceConsumedByExternalTx"; observed_tx_hash: string }
  | { status: "Expired" | "ShelfLifeExpired" | "SupersededAtNonce" | "WalletRejected" | "RejectedOnChain" | "OutcomeUnknownPendingRpc" };

export const signingIntents = {
  oneOfTwo: { status: "CollectingSignatures", signed_count: 1, threshold: 2, shelf_life_unix_ms: coSignerBrief.shelf_life_unix_ms },
  // Reaching the threshold is not confirmation of broadcast.
  twoOfTwo: { status: "ThresholdMet", signed_count: 2, threshold: 2 },
  expired: { status: "Expired" },
  shelfLifeExpired: { status: "ShelfLifeExpired" },
  superseded: { status: "SupersededAtNonce" },
  rejected: { status: "WalletRejected" },
  rejectedOnChain: { status: "RejectedOnChain" },
  unknownRpc: { status: "OutcomeUnknownPendingRpc" },
  nonceConflict: { status: "NonceConsumedByExternalTx", observed_tx_hash: "0x" + "f6".repeat(32) },
} satisfies Record<string, SigningIntentStatus>;

export type WhoMustAct = "GuardianHandled" | "GuardianInFlight" | "UserActionRequired" | "MultiSigCoSignNeeded";
const incident = {
  observed_at_unix_ms: Date.parse("2026-12-16T03:14:00Z"),
  chain_id: tx.chain_id, chain_label: "Base", block_number: clean.certificate.block_ref.number,
  plain_verdict: "Pool reserves fell below the policy limit.", at_risk_display: "1,560.00 USDC",
  acknowledged: false, silenced_until_unix_ms: null,
} as const;

export const sentinelTriage = {
  GuardianHandled: { ...incident, who_must_act: "GuardianHandled", outcome_label: "Guardian protected", action: "View receipt" },
  GuardianInFlight: { ...incident, who_must_act: "GuardianInFlight", outcome_label: "Guardian rescue in flight", action: "Track rescue" },
  UserActionRequired: { ...incident, who_must_act: "UserActionRequired", outcome_label: "Your action needed", action: "Review exit" },
  MultiSigCoSignNeeded: { ...incident, who_must_act: "MultiSigCoSignNeeded", outcome_label: "Co-signers needed", action: "Review co-signers" },
} satisfies { [W in WhoMustAct]: typeof incident & { who_must_act: W; outcome_label: string; action: string } };

export type HeartbeatStatus =
  | { status: "Healthy"; silence_secs: number }
  | { status: "EmitAlert" | "SilentUnwatched"; silence_secs: number; stage: "TenMinutes" | "TwentyFourHours"; label: "Not being watched" };

export const heartbeats = {
  599: { status: "Healthy", silence_secs: 599 },
  600: { status: "EmitAlert", silence_secs: 600, stage: "TenMinutes", label: "Not being watched" },
  86400: { status: "EmitAlert", silence_secs: 86400, stage: "TwentyFourHours", label: "Not being watched" },
} satisfies Record<number, HeartbeatStatus>;

export type OpStackWithdrawalPhase = "Initiate" | "Prove" | "Finalize" | "ProofInvalidated";
export const opWithdrawals = {
  normal: ["Initiate", "Prove", "Finalize"],
  invalidated: ["Initiate", "Prove", "ProofInvalidated", "Prove", "Finalize"],
} as const satisfies Record<string, readonly OpStackWithdrawalPhase[]>;

export const destinationReorg = {
  previous: "DestObservedUnfinalized", state: "SourceConfirmed", reorg_rollback_count: 1,
  current_confirmations: 0, dst_block_number: null, dst_block_hash: null, actual_delivered_amount_raw: null,
  wave1_resim: null, wave1_approved_digest: null, updated_at_unix_ms: STUDIO_NOW_MS,
  status_note: "Destination reorg detected — awaiting canonical fill.",
  recovery: ["DestObservedUnfinalized", "SettledReserved", "Wave1ResimRequired"],
} as const;

// hpm-app-core/src/format.rs LOG10_MANTISSA_2500. Interpolate in integer
// hundredths of one percent of the shared four-decade track, including rounding.
const mantissas = [
  0, 103, 198, 285, 365, 440, 510, 576, 638, 697, 753, 806, 856, 904, 951, 995, 1037, 1078, 1118,
  1156, 1193, 1228, 1263, 1296, 1329, 1360, 1391, 1421, 1449, 1478, 1505, 1532, 1558, 1584, 1609,
  1633, 1657, 1680, 1703, 1725, 1747, 1769, 1790, 1811, 1831, 1851, 1870, 1890, 1909, 1927, 1945,
  1963, 1981, 1998, 2015, 2032, 2049, 2065, 2081, 2097, 2113, 2128, 2143, 2158, 2173, 2188, 2202,
  2216, 2230, 2244, 2258, 2271, 2285, 2298, 2311, 2324, 2336, 2349, 2361, 2373, 2386, 2398, 2409,
  2421, 2433, 2444, 2456, 2467, 2478, 2489, 2500,
];

export function exitGapRuler(gapBps: number | null | undefined) {
  if (gapBps == null || !Number.isSafeInteger(gapBps) || gapBps < 0) {
    return { kind: "unavailable", gapBps: null, positionBps: null, percent: null } as const;
  }
  if (gapBps === 0) return { kind: "zero", gapBps, positionBps: 0, percent: 0 } as const;
  const clamped = Math.min(gapBps, 10_000);
  const decade = clamped < 10 ? 0 : clamped < 100 ? 1 : clamped < 1_000 ? 2 : 3;
  const mantissa = clamped * 10 ** (3 - decade);
  const index = Math.floor(mantissa / 100) - 10;
  const lo = mantissas[index]!;
  const hi = mantissas[index + 1] ?? 2500;
  const positionBps = decade * 2500 + lo + Math.floor(((hi - lo) * (mantissa % 100) + 50) / 100);
  return { kind: "gap", gapBps, positionBps, percent: positionBps / 100 } as const;
}

// Per-story counters record intent only. Never retain payloads or access the system clipboard.
export function createStudioSpies() {
  const calls = { sign: 0, export: 0, copy: 0, clipboardDenied: 0 };
  return {
    calls,
    sign() { calls.sign++; },
    export() { calls.export++; },
    async copy(_text?: string) { calls.copy++; },
    async clipboardDenied(_text?: string) {
      calls.clipboardDenied++;
      throw new DOMException("Clipboard access denied by the studio fixture", "NotAllowedError");
    },
  };
}
