/**
 * Server-Side Initial Loaders for Next.js App Router Pages (zero CLS in live & offline modes).
 *
 * Mirrors `/api/hpm/[...path]` fail-closed semantics:
 * - Fetches live `hpm-api` (`HPM_API_INTERNAL_URL || NEXT_PUBLIC_HPM_API_URL || http://127.0.0.1:8787`)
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
import { positionsTag } from "@/lib/api/positionsTag";
import {
  INTERNAL_RSC_HEADER,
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
  InitialPortfolio,
  LatestReviewPayload,
  PortfolioData,
  ProtocolModuleEntry,
} from "@/lib/api/types";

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

interface FixtureStatSignature {
  readonly filePath: string;
  readonly mtimeMs: number;
  readonly size: number;
  readonly ino: number;
}

interface CachedRawDemoJson {
  readonly sig: FixtureStatSignature;
  readonly sigKey: string;
  readonly parsed: Readonly<Record<string, unknown>>;
}

interface CachedDerivedDemo<T> {
  readonly sigKey: string;
  readonly data: T;
}

const demoJsonCache = new Map<string, CachedRawDemoJson>();
const demoPortfolioCache = new Map<string, CachedDerivedDemo<PortfolioData>>();
const demoLatestReviewCache = new Map<string, CachedDerivedDemo<LatestReviewPayload>>();
const demoCatalogCache = new Map<string, CachedDerivedDemo<readonly ProtocolModuleEntry[]>>();

function formatSigKey(sig: FixtureStatSignature): string {
  return `${sig.filePath}::${sig.mtimeMs}::${sig.size}::${sig.ino}`;
}

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== "object" || Object.isFrozen(value)) {
    return value;
  }
  Object.freeze(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      deepFreeze(value[i]);
    }
  } else {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      deepFreeze(record[key]);
    }
  }
  return value;
}

function readDemoJsonEntry(filename: string): CachedRawDemoJson | null {
  if (process.env.HPM_DEMO !== "1") return null;
  const cwd = process.cwd();
  const cacheKey = `${cwd}::${filename}`;
  const existing = demoJsonCache.get(cacheKey);
  if (existing) {
    try {
      const stat = fs.statSync(existing.sig.filePath);
      if (
        stat.mtimeMs === existing.sig.mtimeMs &&
        stat.size === existing.sig.size &&
        stat.ino === existing.sig.ino
      ) {
        return existing;
      }
    } catch {
      // Cached path was removed or became unreadable; fall through to candidate scan.
    }
  }

  const candidates = [
    path.resolve(process.cwd(), "../../fixtures/ui", filename),
    path.resolve(process.cwd(), "fixtures/ui", filename),
  ];
  for (const filePath of candidates) {
    try {
      const stat = fs.statSync(filePath);
      const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, unknown>;
      const sig: FixtureStatSignature = {
        filePath,
        mtimeMs: stat.mtimeMs,
        size: stat.size,
        ino: stat.ino,
      };
      const entry: CachedRawDemoJson = {
        sig,
        sigKey: formatSigKey(sig),
        parsed: deepFreeze(parsed),
      };
      demoJsonCache.set(cacheKey, entry);
      return entry;
    } catch {
      // Ignore missing or unreadable candidate and try next path.
    }
  }

  demoJsonCache.delete(cacheKey);
  return null;
}

export function readDemoJson(filename: string): Readonly<Record<string, unknown>> | null {
  return readDemoJsonEntry(filename)?.parsed ?? null;
}

export function loadCachedDemoLatestReview(): LatestReviewPayload | null {
  const rev = readDemoJsonEntry("01-review-desk-dual-valuation.json");
  const cacheKey = `${process.cwd()}::latest-review`;
  if (!rev) {
    demoLatestReviewCache.delete(cacheKey);
    return null;
  }
  const dag = readDemoJsonEntry("02-rail-map-multiwave-fc07.json");
  const sigKey = `${rev.sigKey}::${dag ? dag.sigKey : "missing"}`;
  const hit = demoLatestReviewCache.get(cacheKey);
  if (hit && hit.sigKey === sigKey) {
    return hit.data;
  }
  const normalized = deepFreeze(
    normalizeLatestReviewResponse({
      source: "demo",
      status: "ready",
      passed: true,
      signable: false,
      server_unix_secs: rev.parsed.frozen_unix_secs,
      plan: dag?.parsed.parallel_pre_async ?? null,
      simulation: rev.parsed.tier_1_clean ?? null,
    }),
  );
  demoLatestReviewCache.set(cacheKey, { sigKey, data: normalized });
  return normalized;
}

export function loadCachedDemoPortfolio(
  filename = "03-strata-4layer-nested.json",
): PortfolioData | null {
  const entry = readDemoJsonEntry(filename);
  const cacheKey = `${process.cwd()}::${filename}`;
  if (!entry) {
    demoPortfolioCache.delete(cacheKey);
    return null;
  }
  const hit = demoPortfolioCache.get(cacheKey);
  if (hit && hit.sigKey === entry.sigKey) {
    return hit.data;
  }
  const normalized = deepFreeze(normalizePortfolioResponse(entry.parsed));
  demoPortfolioCache.set(cacheKey, { sigKey: entry.sigKey, data: normalized });
  return normalized;
}

export function loadCachedDemoProtocolCatalog(
  filename = "07-score-editor-catalog.json",
): readonly ProtocolModuleEntry[] | null {
  const entry = readDemoJsonEntry(filename);
  const cacheKey = `${process.cwd()}::${filename}`;
  if (!entry) {
    demoCatalogCache.delete(cacheKey);
    return null;
  }
  const hit = demoCatalogCache.get(cacheKey);
  if (hit && hit.sigKey === entry.sigKey) {
    return hit.data;
  }
  const cat =
    typeof entry.parsed.catalog === "object" && entry.parsed.catalog !== null
      ? (entry.parsed.catalog as Record<string, unknown>)
      : null;
  if (!cat || !Array.isArray(cat.modules)) {
    demoCatalogCache.delete(cacheKey);
    return null;
  }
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
  const sorted = deepFreeze(sortModulesCanonically(mapped));
  demoCatalogCache.set(cacheKey, { sigKey: entry.sigKey, data: sorted });
  return sorted;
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
  url: string,
  timeoutMs = 1500,
  session: string | null = null,
  validatePositions = false,
): Promise<{ status: number; ok: boolean; body: Record<string, unknown>; tag?: string } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const requestHeaders: Record<string, string> = { Accept: "application/json" };
    if (session) {
      requestHeaders["X-HPM-Session"] = session;
    }
    const res = await fetch(url, {
      cache: "no-store",
      headers: requestHeaders,
      signal: controller.signal,
    });
    // Match the proxy's eligibility checks and hash the original bytes,
    // before normalization or serialization can change them.
    if (
      validatePositions && session && process.env.HPM_DEMO !== "1" &&
      res.status === 200 && !res.redirected &&
      (res.headers.get("x-hpm-source") ?? "live") === "live" &&
      !/\bno-transform\b/i.test(res.headers.get("cache-control") ?? "")
    ) {
      const bytes = await res.arrayBuffer();
      const body = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
      const contentType = res.headers.get("content-type") ?? "application/json; charset=utf-8";
      const tag = (body?.source ?? "live") === "live"
        ? positionsTag(session, url, contentType, bytes)
        : undefined;
      return { status: res.status, ok: res.ok, body, tag };
    }
    const body = (await res.json()) as Record<string, unknown>;
    return { status: res.status, ok: res.ok, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Returns `true` for Next.js client-side App Router RSC navigations and link prefetches.
 * On those hops, the browser tab holds warm live state in `workbenchCache` (or fetches once
 * client-side on a cold cache), avoiding redundant multi-MB backend fetches and RSC Flight
 * re-serialization across `/fleet` <-> `/positions` and `/` <-> `/rails`.
 * Full document loads (`GET /...` without `rsc` / `next-router-prefetch`) still run full SSR
 * with zero CLS and full demo/offline fallback.
 */
async function isClientRscNavigation(): Promise<boolean> {
  try {
    const requestHeaders = await headers();
    return (
      requestHeaders.get(INTERNAL_RSC_HEADER) === "1" ||
      requestHeaders.get("rsc") !== null ||
      requestHeaders.get("next-router-prefetch") !== null ||
      requestHeaders.get("sec-fetch-dest") === "empty"
    );
  } catch {
    return false;
  }
}

export async function loadInitialLatestReview(
  mode: "full" | "desk-preview" = "full",
): Promise<ApiResult<LatestReviewPayload> | null> {
  if (await isClientRscNavigation()) {
    return null;
  }
  const session = await resolveCallerSessionHeader();
  // Session-protected route: with a configured root token but no verified caller session, fail
  // closed locally instead of sending anonymous (or, worse, shared) credentials upstream.
  if (!session && resolveRootSessionToken() && process.env.HPM_DEMO !== "1") {
    return sessionRequiredErr();
  }
  const res = await fetchJsonWithTimeout(
    `${resolveApiBaseUrl()}/v1/review/latest`,
    1500,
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
      data: normalizeLatestReviewResponse({ ...res.body, source: "live" }, mode),
    };
  }

  const demoReview = loadCachedDemoLatestReview();
  if (demoReview) {
    return {
      ok: true,
      source: "demo",
      data: mode === "full" ? demoReview : { ...demoReview, railDag: null },
    };
  }

  return offlineErr();
}

export async function loadInitialPortfolio(): Promise<InitialPortfolio | null> {
  if (await isClientRscNavigation()) {
    return null;
  }
  const res = await fetchJsonWithTimeout(
    `${resolveApiBaseUrl()}/v1/positions`,
    1500,
    await resolveCallerSessionHeader(),
    true,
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
      ...(res.tag && { positionsTag: res.tag }),
    };
  }

  const demoPortfolio = loadCachedDemoPortfolio();
  if (demoPortfolio) {
    return {
      ok: true,
      source: "demo",
      data: demoPortfolio,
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
  ApiResult<readonly ProtocolModuleEntry[]> | null
> {
  if (await isClientRscNavigation()) {
    return null;
  }
  const res = await fetchJsonWithTimeout(
    `${resolveApiBaseUrl()}/v1/protocols`,
    1500,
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

  const demoCatalog = loadCachedDemoProtocolCatalog();
  if (demoCatalog) {
    return { ok: true, source: "demo", data: demoCatalog };
  }

  return offlineErr();
}
