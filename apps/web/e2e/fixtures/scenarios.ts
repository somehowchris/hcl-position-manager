import fs from "node:fs";
import path from "node:path";
import type { Page } from "@playwright/test";

const RUST_FIXTURES_DIR = path.resolve(__dirname, "../../../../fixtures/ui");

type JsonRecord = Record<string, unknown>;

function readRustFixture(filename: string): JsonRecord {
  const fullPath = path.join(RUST_FIXTURES_DIR, filename);
  return JSON.parse(fs.readFileSync(fullPath, "utf8")) as JsonRecord;
}

function readFixtureHead(filename: string, maxBytes = 512): string {
  const fullPath = path.join(RUST_FIXTURES_DIR, filename);
  const fd = fs.openSync(fullPath, "r");
  try {
    const buf = Buffer.allocUnsafe(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
    return buf.toString("utf8", 0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function lazyFixture(filename: string): () => JsonRecord {
  let cached: JsonRecord | undefined;
  return () => {
    if (cached === undefined) {
      cached = readRustFixture(filename);
    }
    return cached;
  };
}

// Lazily load canonical Rust fixtures on first demand so non-fleet workers never
// read or parse the 1.38 MB fleet-500 fixture on module import.
const getRaw01Review = lazyFixture("01-review-desk-dual-valuation.json");
const getRaw02Rail = lazyFixture("02-rail-map-multiwave-fc07.json");
const getRaw03Strata = lazyFixture("03-strata-4layer-nested.json");
const getRaw05History = lazyFixture("05-historical-analytics-reconcile.json");
const getRaw06Hazard = lazyFixture("06-hazard-slab-guard-anomaly.json");
const getRaw07Score = lazyFixture("07-score-editor-catalog.json");

let catalogJsonCache: string | undefined;
let strataPositionsJsonCache: string | undefined;
let fleetPositionsJsonCache: string | undefined;
const reviewLatestJsonCache = new Map<string, string>();
const analyzeJsonCache = new Map<string, string>();

function getCatalogJson(): string {
  if (catalogJsonCache === undefined) {
    catalogJsonCache = JSON.stringify(getRaw07Score().catalog);
  }
  return catalogJsonCache;
}

function getStrataPositionsJson(): string {
  if (strataPositionsJsonCache === undefined) {
    strataPositionsJsonCache = JSON.stringify(getRaw03Strata());
  }
  return strataPositionsJsonCache;
}

function getFleetPositionsJson(): string {
  if (fleetPositionsJsonCache === undefined) {
    fleetPositionsJsonCache = JSON.stringify(
      readRustFixture("04-ledger-wall-fleet-500.json"),
    );
  }
  return fleetPositionsJsonCache;
}

export async function installCatalogFixture(page: Page): Promise<void> {
  await page.route("**/api/hpm/v1/protocols", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: getCatalogJson(),
    }),
  );
}

// Derived directly from canonical Rust fixture epoch (single source of truth)
// without eagerly parsing full fixture payloads on module import.
function resolveFrozenUnixSecs(): number {
  const head = readFixtureHead("01-review-desk-dual-valuation.json");
  const match = head.match(/"frozen_unix_secs"\s*:\s*(\d+)/);
  if (match?.[1]) {
    return Number(match[1]);
  }
  return Number(getRaw01Review().frozen_unix_secs ?? 1795876200);
}

function resolveHistoryFixtureAddress(): string {
  const head = readFixtureHead("05-historical-analytics-reconcile.json");
  const match = head.match(/"analysis"\s*:\s*\{[^}]*?"address"\s*:\s*"([^"]+)"/);
  if (match?.[1]) {
    return match[1];
  }
  return String(
    (getRaw05History().analysis as JsonRecord | undefined)?.address ??
      "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38",
  );
}

export const FROZEN_UNIX_SECS = resolveFrozenUnixSecs();
export const FROZEN_ISO = new Date(FROZEN_UNIX_SECS * 1000).toISOString();

export const HISTORY_FIXTURE_ADDRESS = resolveHistoryFixtureAddress();

export async function fillHistoryFixtureDates(page: Page): Promise<void> {
  const analysis = getRaw05History().analysis as JsonRecord;
  const historyExport = analysis.export as JsonRecord;
  const fromDate = new Date(Number(historyExport.from_unix_secs) * 1000).toISOString().slice(0, 10);
  const toDate = new Date(Number(historyExport.to_unix_secs) * 1000).toISOString().slice(0, 10);
  await page.locator("#history-from").fill(fromDate);
  await page.locator("#history-to").fill(toDate);
}

export type ReviewFixtureKind =
  | "clean"
  | "caution"
  | "hazard"
  | "incomplete"
  | "expiring"
  | "empty";

function assembleReviewLatestFixture(
  kind: ReviewFixtureKind,
  opts?: { ttlRemainingSecs?: number },
): JsonRecord {
  if (kind === "empty") {
    return {
      schema_version: "1.0.0",
      status: "empty",
      passed: false,
      signable: false,
      server_unix_secs: FROZEN_UNIX_SECS,
      plan: null,
      simulation: null,
      recorded_at_unix_ms: null,
    };
  }

  const plan = cloneJson(getRaw02Rail().parallel_pre_async as JsonRecord);

  if (kind === "hazard") {
    const sim = cloneJson(getRaw06Hazard().simulation as JsonRecord);
    const report = sim.report as JsonRecord;
    const alerts = (report.risk_alerts as JsonRecord[]) ?? [];
    if (alerts[0]) {
      alerts[0].counterfactual =
        "unallowlisted spender 0x8B4e…48A2 receives unlimited USDC transfer authority across your Base wallet.";
      alerts[0].decoded_call =
        "USDC.approve(spender=0x8B4e91c7d20a5f63e184c9B2D07a3F56e91c48A2, amount=type(uint256).max)";
      alerts[0].state_diff =
        "allowance[owner][0x8B4e…48A2]: 0 -> 115,792,089,237,316,195,423,570,985,008,687,907,853,269,984,665,640,564,039,457,584,007,913,129,639,935";
    }
    return {
      schema_version: "1.0.0",
      status: "blocked",
      passed: false,
      signable: false,
      server_unix_secs: FROZEN_UNIX_SECS,
      plan,
      simulation: sim,
      recorded_at_unix_ms: FROZEN_UNIX_SECS * 1000,
    };
  }

  if (kind === "caution") {
    const sim = cloneJson(getRaw01Review().tier_2_caution as JsonRecord);
    return {
      schema_version: "1.0.0",
      status: "ready",
      passed: true,
      signable: true,
      server_unix_secs: FROZEN_UNIX_SECS,
      plan,
      simulation: sim,
      recorded_at_unix_ms: FROZEN_UNIX_SECS * 1000,
    };
  }

  const sim = cloneJson(getRaw01Review().tier_1_clean as JsonRecord);

  if (kind === "incomplete") {
    const dv = sim.dual_valuation as JsonRecord;
    dv.unwind_outcome = "locked";
    dv.swap_realizable_base = null;
    dv.joint_realizable_base = null;
    dv.inefficiency_gap_base = null;
    dv.inefficiency_gap_bps = null;
    const report = sim.report as JsonRecord;
    if (report.dual_valuation && typeof report.dual_valuation === "object") {
      Object.assign(report.dual_valuation as JsonRecord, dv);
    }
    return {
      schema_version: "1.0.0",
      status: "ready",
      passed: true,
      signable: true,
      server_unix_secs: FROZEN_UNIX_SECS,
      plan,
      simulation: sim,
      recorded_at_unix_ms: FROZEN_UNIX_SECS * 1000,
    };
  }

  if (kind === "expiring") {
    const ttlRemaining = opts?.ttlRemainingSecs ?? 25;
    const cert = sim.certificate as JsonRecord;
    const blockRef = cert.block_ref as JsonRecord;
    blockRef.timestamp = FROZEN_UNIX_SECS - 95;
    cert.expires_at_unix_secs = FROZEN_UNIX_SECS + ttlRemaining;
    const report = sim.report as JsonRecord;
    if (report.certificate && typeof report.certificate === "object") {
      Object.assign(report.certificate as JsonRecord, cloneJson(cert));
    }
    return {
      schema_version: "1.0.0",
      status: "ready",
      passed: true,
      signable: true,
      server_unix_secs: FROZEN_UNIX_SECS,
      plan,
      simulation: sim,
      recorded_at_unix_ms: FROZEN_UNIX_SECS * 1000,
    };
  }

  // Clean Tier 1
  return {
    schema_version: "1.0.0",
    status: "ready",
    passed: true,
    signable: true,
    server_unix_secs: FROZEN_UNIX_SECS,
    plan,
    simulation: sim,
    recorded_at_unix_ms: FROZEN_UNIX_SECS * 1000,
  };
}

function getReviewLatestJson(
  kind: ReviewFixtureKind,
  ttlRemainingSecs?: number,
): string {
  const key =
    kind === "expiring"
      ? `${kind}:${ttlRemainingSecs ?? 25}`
      : kind;
  let cached = reviewLatestJsonCache.get(key);
  if (cached === undefined) {
    cached = JSON.stringify(
      assembleReviewLatestFixture(kind, { ttlRemainingSecs }),
    );
    if (reviewLatestJsonCache.size < 32) {
      reviewLatestJsonCache.set(key, cached);
    }
  }
  return cached;
}

export function buildReviewLatestFixture(
  kind: ReviewFixtureKind,
  opts?: { ttlRemainingSecs?: number },
): JsonRecord {
  return JSON.parse(
    getReviewLatestJson(kind, opts?.ttlRemainingSecs),
  ) as JsonRecord;
}

export function buildStrataPositionsFixture(): JsonRecord {
  return JSON.parse(getStrataPositionsJson()) as JsonRecord;
}

export function buildFleetPositionsFixture(): JsonRecord {
  return JSON.parse(getFleetPositionsJson()) as JsonRecord;
}

function getHistoricalAnalyzeJson(request?: JsonRecord): string {
  const fromUnix = request?.from_unix_secs;
  const toUnix = request?.to_unix_secs;
  const rawAnalysis = getRaw05History().analysis as JsonRecord;
  const rawExport = rawAnalysis.export as JsonRecord;
  const widensWindow =
    typeof fromUnix === "number" &&
    typeof toUnix === "number" &&
    fromUnix <= Number(rawExport.from_unix_secs) &&
    toUnix >= Number(rawExport.to_unix_secs);
  const key = widensWindow ? `${fromUnix}:${toUnix}` : "default";
  let cached = analyzeJsonCache.get(key);
  if (cached === undefined) {
    if (!widensWindow) {
      cached = JSON.stringify(rawAnalysis);
    } else {
      const response = cloneJson(rawAnalysis);
      const historyExport = response.export as JsonRecord;
      historyExport.from_unix_secs = fromUnix;
      historyExport.to_unix_secs = toUnix;
      const json = JSON.parse(String(response.reconciliation_json)) as JsonRecord;
      json.from_unix_secs = fromUnix;
      json.to_unix_secs = toUnix;
      response.reconciliation_json = JSON.stringify(json, null, 2);
      cached = JSON.stringify(response);
    }
    if (analyzeJsonCache.size < 16) {
      analyzeJsonCache.set(key, cached);
    }
  }
  return cached;
}

export function buildHistoricalAnalyzeFixture(request?: JsonRecord): JsonRecord {
  // Rust fixture 05 spans 2026-09-01..2026-11-28 with Base Nov-2026 anchors & single partial/unpriced checkpoint at 2026-10-19.
  return JSON.parse(getHistoricalAnalyzeJson(request)) as JsonRecord;
}

export type ExecuteFaultKind =
  | "corrupt_binding"
  | "mismatched_expiry"
  | "missing_chain_id"
  | "missing_nonce"
  | "missing_value"
  | "conflicting_metadata"
  | "dual_tx_arrays"
  | "conflicting_tx_alias"
  | "null_alias"
  | "null_dual_tx"
  | "null_signed_key"
  | "zero_signature_component"
  | "null_source"
  | "demo_source_header"
  | "offline_source_header"
  | "empty_source_header"
  | "uppercase_live_source_header"
  | "mismatched_signing_hash"
  | "non_empty_access_list"
  | "overflow_uint64_gas_limit"
  | "overflow_uint256_value"
  | "leading_zero_decimal";

export function buildUnsignedExecuteFixture(opts?: {
  executionId?: string;
  approvalDigest?: string;
  expiresAtUnixSecs?: number;
  fault?: ExecuteFaultKind;
}): JsonRecord {
  const raw01Review = getRaw01Review();
  const preview = cloneJson(raw01Review.unsigned_tx_preview as JsonRecord[]);
  const tier1 = raw01Review.tier_1_clean as JsonRecord | undefined;
  const defaultExecId = String(
    tier1?.execution_id ??
      "0x1917025a220de90f538ec12d6e58ab49b1270fdb1505926e80c3c0fe5428fddc",
  );
  const defaultDigest = String(
    tier1?.approval_digest ??
      "0x78356e47913b30eb81d6b1325d6dad916d2f83e1d0680c8be506998602bc8299",
  );
  const fault = opts?.fault;
  const boundExecId = opts?.executionId ?? defaultExecId;
  const boundDigest =
    fault === "corrupt_binding"
      ? "0x000000000000000000000000000000000000000000000000000000000000dead"
      : (opts?.approvalDigest ?? defaultDigest);
  const baseExpiry = opts?.expiresAtUnixSecs ?? FROZEN_UNIX_SECS + 120;
  const echoedExpiry =
    fault === "mismatched_expiry" ? baseExpiry + 60 : baseExpiry;

  if (preview[0]) {
    // Inject an unverified per-tx passthrough key on the clean response to verify
    // client-side allowlist sanitization strips all non-allowlisted fields.
    if (!fault) {
      preview[0].unverified_tx_passthrough = "must-be-stripped-per-tx";
    }
    if (fault === "missing_chain_id") {
      delete preview[0].chain_id;
      delete preview[0].chainId;
    } else if (fault === "missing_nonce") {
      delete preview[0].nonce;
    } else if (fault === "missing_value") {
      delete preview[0].value_wei;
      delete preview[0].value;
    } else if (fault === "conflicting_tx_alias") {
      preview[0].chainId = 1;
    } else if (fault === "null_signed_key") {
      preview[0].signed_tx = null;
    } else if (fault === "zero_signature_component") {
      preview[0].r = "0x0";
      preview[0].s = "0x0";
      preview[0].v = 0;
    } else if (fault === "mismatched_signing_hash") {
      preview[0].signing_hash =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    } else if (fault === "non_empty_access_list") {
      preview[0].access_list = [
        {
          address: "0xcA11bde05977b3631167028862bE2a173976CA11",
          storageKeys: [],
        },
      ];
    } else if (fault === "overflow_uint64_gas_limit") {
      preview[0].gas_limit = "18446744073709551616";
    } else if (fault === "overflow_uint256_value") {
      preview[0].value_wei =
        "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    } else if (fault === "leading_zero_decimal") {
      preview[0].nonce = "042";
    }
  }

  const basePayload: JsonRecord = {
    schema_version: "1.0.0",
    custody_policy: "zero_key_custody_unsigned_only",
    signable: true,
    ...(fault
      ? {}
      : { unverified_passthrough: "must-be-stripped-top-level" }),
    ...(fault === "conflicting_metadata"
      ? {
          execution_id:
            "0xdeadbeef0000000000000000000000000000000000000000000000000000beef",
          expires_at_unix_secs: baseExpiry + 300,
        }
      : {}),
    ...(fault === "null_alias"
      ? {
          execution_id: null,
        }
      : {}),
    ...(fault === "null_source"
      ? {
          source: null,
        }
      : {}),
    verification: {
      verified_binding: fault !== "corrupt_binding",
      custody_mode: "unsigned_client_side_only",
      execution_id: boundExecId,
      approval_digest: boundDigest,
      certificate_expires_at_unix_secs: echoedExpiry,
      expires_at_unix_secs: echoedExpiry,
      remaining_validity_secs: 120,
    },
    ...(fault === "dual_tx_arrays"
      ? {
          unsigned_transactions: preview,
          unsigned_tx: cloneJson(preview),
        }
      : fault === "null_dual_tx"
        ? {
            unsigned_transactions: preview,
            unsigned_tx: null,
          }
        : {
            unsigned_tx: preview,
          }),
  };

  return basePayload;
}

export const OFFLINE_503_PROBLEM: JsonRecord = {
  type: "https://hpm.dev/problems/api-offline",
  title: "Backend offline — nothing to sign",
  status: 503,
  code: "HPM-API-OFFLINE",
  detail:
    "The local hpm-api daemon is unreachable. Start hpm serve to simulate and verify plans locally; signing stays disabled until it is back.",
  signable: false,
};

const OFFLINE_503_BODY = JSON.stringify(OFFLINE_503_PROBLEM);

const SSE_EVENT_BODY = `id: 42\nevent: portfolio.updated\ndata: ${JSON.stringify({
  schema_version: "1.0.0",
  seq: 42,
  event: "portfolio.updated",
  timestamp_unix_ms: FROZEN_UNIX_SECS * 1000,
  data: {
    chain: "Base",
    block_number: 54218400,
    summary: "Pinned Base #54,218,400",
  },
})}\n\n`;

const HAZARD_BLOCKED_BODY = JSON.stringify({
  status: 403,
  code: "HPM-HAZARD-BLOCKED",
  title: "Critical guard anomaly blocks execution",
  detail: "Blocked plans cannot export unsigned transactions.",
  signable: false,
});

const DIGEST_CONFIRMATION_REQUIRED_BODY = JSON.stringify({
  status: 403,
  code: "HPM-DIGEST-CONFIRMATION-REQUIRED",
  title: "Approval digest suffix confirmation required",
  detail:
    "Tier-2 caution plans require the 6-character approval_digest suffix.",
  signable: false,
});

export interface FixtureRouteOptions {
  reviewKind?: ReviewFixtureKind;
  ttlRemainingSecs?: number;
  positionsKind?: "strata" | "fleet";
  offline503?: boolean;
  executeFault?: ExecuteFaultKind;
  onExecuteRequest?: (body: JsonRecord) => void;
}

/**
 * Installs deterministic network-layer Playwright routes (`/api/hpm/**`) backed by
 * canonical Rust-emitted golden JSON fixtures (`SPEC-11 §1.3 Rule 4`).
 */
export async function installFixtureRoutes(
  page: Page,
  options: FixtureRouteOptions = {},
): Promise<void> {
  const reviewKind = options.reviewKind ?? "clean";
  const positionsKind = options.positionsKind ?? "strata";

  await page.route("**/api/hpm/**", async (route) => {
    const url = new URL(route.request().url());
    const pathname = url.pathname;

    if (options.offline503) {
      await route.fulfill({
        status: 503,
        contentType: "application/problem+json",
        body: OFFLINE_503_BODY,
      });
      return;
    }

    if (pathname.endsWith("/v1/events")) {
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
        },
        body: SSE_EVENT_BODY,
      });
      return;
    }

    if (pathname.endsWith("/v1/review/latest")) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: getReviewLatestJson(reviewKind, options.ttlRemainingSecs),
      });
      return;
    }

    if (pathname.endsWith("/v1/positions")) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body:
          positionsKind === "fleet"
            ? getFleetPositionsJson()
            : getStrataPositionsJson(),
      });
      return;
    }

    if (pathname.endsWith("/v1/analyze")) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: getHistoricalAnalyzeJson(
          route.request().postDataJSON() as JsonRecord,
        ),
      });
      return;
    }

    if (pathname.endsWith("/v1/execute")) {
      let reqBody: JsonRecord = {};
      try {
        reqBody = JSON.parse(route.request().postData() ?? "{}") as JsonRecord;
      } catch {
        reqBody = {};
      }
      options.onExecuteRequest?.(reqBody);

      if (reviewKind === "hazard") {
        await route.fulfill({
          status: 403,
          contentType: "application/problem+json",
          body: HAZARD_BLOCKED_BODY,
        });
        return;
      }

      const certObj =
        typeof reqBody.certificate === "object" && reqBody.certificate !== null
          ? (reqBody.certificate as JsonRecord)
          : null;
      const reqExpiry =
        typeof certObj?.expires_at_unix_secs === "number"
          ? certObj.expires_at_unix_secs
          : undefined;

      if (reviewKind === "caution") {
        const expectedDigest = String(
          (getRaw01Review().tier_2_caution as JsonRecord | undefined)
            ?.approval_digest ?? "",
        ).toLowerCase();
        const expectedSuffix = expectedDigest.slice(-6);
        const providedSuffix = String(
          reqBody.digest_confirmation_suffix ?? "",
        )
          .trim()
          .toLowerCase();
        if (!providedSuffix || providedSuffix !== expectedSuffix) {
          await route.fulfill({
            status: 403,
            contentType: "application/problem+json",
            body: DIGEST_CONFIRMATION_REQUIRED_BODY,
          });
          return;
        }
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(
            buildUnsignedExecuteFixture({
              executionId:
                typeof reqBody.execution_id === "string"
                  ? reqBody.execution_id
                  : undefined,
              approvalDigest:
                typeof reqBody.approval_digest === "string"
                  ? reqBody.approval_digest
                  : expectedDigest,
              expiresAtUnixSecs: reqExpiry,
              fault: options.executeFault,
            }),
          ),
        });
        return;
      }

      const executeResponseHeaders: Record<string, string> =
        options.executeFault === "demo_source_header"
          ? { "X-Hpm-Source": "demo" }
          : options.executeFault === "offline_source_header"
            ? { "X-Hpm-Source": "offline" }
            : options.executeFault === "empty_source_header"
              ? { "X-Hpm-Source": "" }
              : options.executeFault === "uppercase_live_source_header"
                ? { "X-Hpm-Source": "LIVE" }
                : { "X-Hpm-Source": "live" };

      await route.fulfill({
        status: 200,
        contentType: "application/json",
        headers: executeResponseHeaders,
        body: JSON.stringify(
          buildUnsignedExecuteFixture({
            executionId:
              typeof reqBody.execution_id === "string"
                ? reqBody.execution_id
                : undefined,
            approvalDigest:
              typeof reqBody.approval_digest === "string"
                ? reqBody.approval_digest
                : undefined,
            expiresAtUnixSecs: reqExpiry,
            fault: options.executeFault,
          }),
        ),
      });
      return;
    }

    // Let all other routes (e.g., live /v1/protocols, /v1/compile, /v1/plan, /v1/simulate, /healthz) pass through to live hpm-api
    await route.continue();
  });
}
