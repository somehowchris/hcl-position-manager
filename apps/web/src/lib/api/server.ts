/**
 * Server-Side Initial Loaders for Next.js App Router Pages (zero CLS in live & offline modes).
 *
 * Mirrors `/api/hpm/[...path]` fail-closed semantics:
 * - Fetches live `hpm-api` (`HPM_API_INTERNAL_URL || NEXT_PUBLIC_HPM_API_URL || http://127.0.0.1:8787`)
 * - Bounded SSR response budget (`DEFAULT_SSR_TIMEOUT_MS = 350 ms`) plus a per-origin negative-cache
 *   circuit breaker on stalls/timeouts (`5s -> 10s` half-open probe with single-flight coalescing)
 *   so a hanging backend never blocks sequential or concurrent SSR navigations by 1.5s each, while
 *   responsive local `hpm-api` and fast `ECONNREFUSED` recovery stay immediate.
 * - Per-caller session isolation (`M1`): sends `X-HPM-Session: <HPM_SESSION_TOKEN>:<caller_sid>`
 *   where `caller_sid` comes from THIS browser's HMAC-verified `hpm_sid` cookie (or the freshly
 *   minted value `middleware.ts` forwards via `x-hpm-internal-sid` on a cold first load). With no
 *   verified caller session NO credentials are sent — the shared root token is never reused
 *   across callers — and the session-protected `GET /v1/review/latest` fails closed with `401`.
 * - If unreachable and `HPM_DEMO === "1"`, loads curated `fixtures/ui/*.json` tagged `source: "demo", signable: false`
 * - Otherwise fails closed (`ok: false, offline: true, status: 503`) so SSR paints the honest
 *   offline state immediately with `CLS = 0.0000`!
 */

import fs from "node:fs";
import path from "node:path";
import { cookies, headers } from "next/headers";
import {
  INTERNAL_SID_HEADER,
  SESSION_COOKIE_NAME,
  resolveRootSessionToken,
  resolveSessionCookieSecret,
  scopedSessionHeader,
  verifySignedSessionCookie,
} from "@/lib/api/session";
import {
  normalizeLatestReviewResponse,
  normalizePortfolioResponse,
} from "@/lib/api/adapters";
import type {
  ApiResult,
  LatestReviewPayload,
  PortfolioData,
  ProtocolModuleEntry,
} from "@/lib/api/types";

const DEFAULT_SSR_TIMEOUT_MS = 350;
const MIN_SSR_TIMEOUT_MS = 50;
const MAX_SSR_TIMEOUT_MS = 10_000;
const DEFAULT_SSR_BREAKER_COOLDOWN_MS = 5_000;
const MAX_SSR_BREAKER_COOLDOWN_MS = 10_000;
const MAX_BREAKER_ENTRIES = 32;

interface SsrCircuitEntry {
  openUntilMs: number;
  consecutiveStalls: number;
  halfOpenProbeInFlight: boolean;
}

const ssrCircuitByOrigin = new Map<string, SsrCircuitEntry>();

/** Clears the in-process SSR hanging-backend circuit breaker (primarily for unit tests). */
export function resetSsrCircuitBreaker(): void {
  ssrCircuitByOrigin.clear();
}

function resolveSsrTimeoutMs(overrideMs?: number): number {
  if (overrideMs !== undefined) return overrideMs;
  const raw = process.env.HPM_SSR_TIMEOUT_MS;
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) {
      return Math.max(MIN_SSR_TIMEOUT_MS, Math.min(MAX_SSR_TIMEOUT_MS, Math.round(parsed)));
    }
  }
  return DEFAULT_SSR_TIMEOUT_MS;
}

function resolveBreakerBaseCooldownMs(): number {
  const raw = process.env.HPM_SSR_BREAKER_COOLDOWN_MS;
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return Math.min(60_000, Math.round(parsed));
    }
  }
  return DEFAULT_SSR_BREAKER_COOLDOWN_MS;
}

function openCircuitForOrigin(origin: string, previousStalls: number): void {
  const baseCooldown = resolveBreakerBaseCooldownMs();
  if (baseCooldown <= 0) {
    ssrCircuitByOrigin.delete(origin);
    return;
  }
  if (!ssrCircuitByOrigin.has(origin) && ssrCircuitByOrigin.size >= MAX_BREAKER_ENTRIES) {
    const oldestKey = ssrCircuitByOrigin.keys().next().value;
    if (oldestKey !== undefined) ssrCircuitByOrigin.delete(oldestKey);
  }
  const consecutiveStalls = previousStalls + 1;
  const maxCooldown = Math.max(baseCooldown, MAX_SSR_BREAKER_COOLDOWN_MS);
  const cooldown = Math.min(
    maxCooldown,
    baseCooldown * 2 ** Math.min(consecutiveStalls - 1, 2),
  );
  ssrCircuitByOrigin.set(origin, {
    openUntilMs: Date.now() + cooldown,
    consecutiveStalls,
    halfOpenProbeInFlight: false,
  });
}

function resolveApiBaseUrl(): string {
  return (
    process.env.HPM_API_INTERNAL_URL ||
    process.env.NEXT_PUBLIC_HPM_API_URL ||
    "http://127.0.0.1:8787"
  ).replace(/\/+$/, "");
}

function offlineErr(): ApiResult<never> {
  return {
    ok: false,
    offline: true,
    status: 503,
    code: "HPM-API-OFFLINE",
    title: "Backend offline — nothing to sign",
    detail: "Start hpm serve to simulate and verify plans locally; signing remains strictly disabled.",
  };
}

function readDemoJson(filename: string): Record<string, unknown> | null {
  if (process.env.HPM_DEMO !== "1") return null;
  const candidates = [
    path.resolve(process.cwd(), "../../fixtures/ui", filename),
    path.resolve(process.cwd(), "fixtures/ui", filename),
  ];
  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) {
        return JSON.parse(fs.readFileSync(p, "utf8")) as Record<string, unknown>;
      }
    } catch {
      // Ignore
    }
  }
  return null;
}

/**
 * Resolves THIS request's per-caller `X-HPM-Session` value (`<root token>:<caller_sid>`), or `null`
 * when no HMAC-verified caller session exists. Never falls back to the bare shared root token.
 */
async function resolveCallerSessionHeader(): Promise<string | null> {
  const rootToken = resolveRootSessionToken();
  const secret = resolveSessionCookieSecret();
  if (!rootToken || !secret) return null;
  try {
    const requestHeaders = await headers();
    const cookieStore = await cookies();
    const candidates = [
      // Freshly minted by middleware for this very render (cookie not yet in the request).
      requestHeaders.get(INTERNAL_SID_HEADER),
      cookieStore.get(SESSION_COOKIE_NAME)?.value ?? null,
    ];
    for (const candidate of candidates) {
      const sid = await verifySignedSessionCookie(candidate, secret);
      if (sid) return scopedSessionHeader(rootToken, sid);
    }
  } catch {
    // Outside a request scope (e.g. build-time) there is no caller: send no credentials.
  }
  return null;
}

function sessionRequiredErr(): ApiResult<never> {
  return {
    ok: false,
    offline: false,
    status: 401,
    code: "HPM-SESSION-REQUIRED",
    title: "Session authentication required",
    detail:
      "This browser has no verified workbench session yet. Reload the page to start an isolated session; signing stays disabled until then.",
  };
}

async function fetchJsonWithTimeout(
  baseUrl: string,
  pathname: string,
  timeoutMs?: number,
  session: string | null = null,
): Promise<{ status: number; ok: boolean; body: Record<string, unknown> } | null> {
  const now = Date.now();
  const existing = ssrCircuitByOrigin.get(baseUrl);
  let isHalfOpenProbe = false;

  if (existing !== undefined) {
    if (now < existing.openUntilMs) {
      return null;
    }
    if (existing.halfOpenProbeInFlight) {
      return null;
    }
    existing.halfOpenProbeInFlight = true;
    isHalfOpenProbe = true;
  }

  const budgetMs = resolveSsrTimeoutMs(timeoutMs);
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, budgetMs);

  try {
    const requestHeaders: Record<string, string> = { Accept: "application/json" };
    if (session) {
      requestHeaders["X-HPM-Session"] = session;
    }
    const res = await fetch(`${baseUrl}${pathname}`, {
      cache: "no-store",
      headers: requestHeaders,
      signal: controller.signal,
    });
    const body = (await res.json()) as Record<string, unknown>;
    ssrCircuitByOrigin.delete(baseUrl);
    return { status: res.status, ok: res.ok, body };
  } catch {
    if (timedOut || controller.signal.aborted) {
      openCircuitForOrigin(baseUrl, existing?.consecutiveStalls ?? 0);
    } else if (isHalfOpenProbe && existing !== undefined) {
      // Fast connect failure during a half-open probe: re-arm cooldown cleanly without wedging.
      openCircuitForOrigin(baseUrl, existing.consecutiveStalls);
    }
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function loadInitialLatestReview(): Promise<ApiResult<LatestReviewPayload>> {
  const session = await resolveCallerSessionHeader();
  // Session-protected route: with a configured root token but no verified caller session, fail
  // closed locally instead of sending anonymous (or, worse, shared) credentials upstream.
  if (!session && resolveRootSessionToken() && process.env.HPM_DEMO !== "1") {
    return sessionRequiredErr();
  }
  const res = await fetchJsonWithTimeout(
    resolveApiBaseUrl(),
    "/v1/review/latest",
    undefined,
    session,
  );
  if (res) {
    if (!res.ok) {
      return {
        ok: false,
        offline: res.status === 503,
        status: res.status,
        code: typeof res.body.code === "string" ? res.body.code : `HTTP-${res.status}`,
        title: typeof res.body.title === "string" ? res.body.title : "Review fetch failed",
        detail: typeof res.body.detail === "string" ? res.body.detail : "Backend error.",
      };
    }
    return {
      ok: true,
      source: "live",
      data: normalizeLatestReviewResponse({ ...res.body, source: "live" }),
    };
  }

  const rev = readDemoJson("01-review-desk-dual-valuation.json");
  const dag = readDemoJson("02-rail-map-multiwave-fc07.json");
  if (rev) {
    return {
      ok: true,
      source: "demo",
      data: normalizeLatestReviewResponse({
        source: "demo",
        status: "ready",
        passed: true,
        signable: false,
        server_unix_secs: rev.frozen_unix_secs,
        plan: dag?.parallel_pre_async ?? null,
        simulation: rev.tier_1_clean ?? null,
      }),
    };
  }

  return offlineErr();
}

export async function loadInitialPortfolio(): Promise<ApiResult<PortfolioData>> {
  const res = await fetchJsonWithTimeout(
    resolveApiBaseUrl(),
    "/v1/positions",
    undefined,
    await resolveCallerSessionHeader(),
  );
  if (res) {
    if (!res.ok) {
      return {
        ok: false,
        offline: res.status === 503,
        status: res.status,
        code: typeof res.body.code === "string" ? res.body.code : `HTTP-${res.status}`,
        title: typeof res.body.title === "string" ? res.body.title : "Portfolio fetch failed",
        detail: typeof res.body.detail === "string" ? res.body.detail : "Backend error.",
      };
    }
    return {
      ok: true,
      source: "live",
      data: normalizePortfolioResponse(res.body),
    };
  }

  const demo = readDemoJson("03-strata-4layer-nested.json");
  if (demo) {
    return {
      ok: true,
      source: "demo",
      data: normalizePortfolioResponse(demo),
    };
  }

  return offlineErr();
}

const KIND_ORDER: Record<ProtocolModuleEntry["kind"], number> = {
  archetype: 0,
  protocol: 1,
  catalog: 2,
  provider: 3,
};

function parseProtocolModuleKind(raw: unknown): ProtocolModuleEntry["kind"] {
  if (raw === "archetype" || raw === "catalog" || raw === "provider") return raw;
  return "protocol";
}

export function sortModulesCanonically(
  list: readonly ProtocolModuleEntry[],
): readonly ProtocolModuleEntry[] {
  return [...list].sort((a, b) => {
    const kd = KIND_ORDER[a.kind] - KIND_ORDER[b.kind];
    if (kd !== 0) return kd;
    return a.id.localeCompare(b.id);
  });
}

export async function loadInitialProtocolCatalog(): Promise<
  ApiResult<readonly ProtocolModuleEntry[]>
> {
  const res = await fetchJsonWithTimeout(
    resolveApiBaseUrl(),
    "/v1/protocols",
    undefined,
    await resolveCallerSessionHeader(),
  );
  if (res && res.ok && Array.isArray(res.body.modules)) {
    const mapped = (res.body.modules as readonly Record<string, unknown>[]).map((m) => ({
      id: String(m.id ?? ""),
      kind: parseProtocolModuleKind(m.kind),
      path: String(m.path ?? ""),
      version: String(m.version ?? "1.0.0"),
      sha256: String(m.sha256 ?? ""),
      dependsOn: Array.isArray(m.depends_on) ? (m.depends_on as string[]) : [],
      protocols: Array.isArray(m.protocols) ? (m.protocols as string[]) : [],
      importSnippet: typeof m.import_snippet === "string" ? m.import_snippet : undefined,
    }));
    return { ok: true, source: "live", data: sortModulesCanonically(mapped) };
  }

  const demo = readDemoJson("07-score-editor-catalog.json");
  const cat =
    demo && typeof demo.catalog === "object" && demo.catalog !== null
      ? (demo.catalog as Record<string, unknown>)
      : null;
  if (cat && Array.isArray(cat.modules)) {
    const mapped = (cat.modules as readonly Record<string, unknown>[]).map((m) => ({
      id: String(m.id ?? ""),
      kind: parseProtocolModuleKind(m.kind),
      path: String(m.path ?? ""),
      version: String(m.version ?? "1.0.0"),
      sha256: String(m.sha256 ?? ""),
      dependsOn: Array.isArray(m.depends_on) ? (m.depends_on as string[]) : [],
      protocols: Array.isArray(m.protocols) ? (m.protocols as string[]) : [],
      importSnippet: typeof m.import_snippet === "string" ? m.import_snippet : undefined,
    }));
    return { ok: true, source: "demo", data: sortModulesCanonically(mapped) };
  }

  return offlineErr();
}
