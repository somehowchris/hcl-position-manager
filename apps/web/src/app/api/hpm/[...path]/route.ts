/**
 * Fail-Closed Next.js Runtime API Proxy (`/api/hpm/[...path]`).
 *
 * Security & Honesty Contract (SPEC-11 §1.3 / N-B1 / GPT-6.2-sol Web Major 6):
 * - Forwards requests to `HPM_API_INTERNAL_URL` / `NEXT_PUBLIC_HPM_API_URL`
 *   (default `http://127.0.0.1:8787`), preserving upstream `2xx`, `4xx`, and `5xx` statuses,
 *   RFC 9457 `application/problem+json` bodies, and the diagnostic headers operators need
 *   (`Retry-After`, `X-Request-Id`, `WWW-Authenticate`, `Content-Type`).
 * - `HPM_DEMO=1` blocks `POST /v1/execute` BEFORE any upstream fetch (HTTP 403,
 *   `HPM-DEMO-SIGNING-DISABLED`, `signable: false`) — demo previews can never export payloads.
 * - Mutating methods (`POST`/`PUT`/`PATCH`/`DELETE`) carrying a foreign `Origin` (or a
 *   `Sec-Fetch-Site: cross-site` marker) are rejected with HTTP 403 before forwarding.
 * - Per-caller session isolation (GPT-6.2-sol Round-2 `M1`), resolved BEFORE the body is read:
 *   1. A caller-supplied `X-HPM-Session` header is forwarded verbatim (never overwritten).
 *   2. Else a valid HMAC-verified `hpm_sid` cookie yields `X-HPM-Session: <token>:<caller_sid>`,
 *      so every browser gets its own `hpm-api` bucket — including on `GET /v1/events` SSE.
 *   3. Else (unauthenticated) session-protected routes (`/v1/review/latest`, `/v1/events`,
 *      `/v1/ws`, every mutating method, anything not on the public allowlist) fail closed with
 *      HTTP 401 `HPM-SESSION-REQUIRED`. The shared `HPM_SESSION_TOKEN` is NEVER injected.
 *      Public read-only metadata (`/healthz`, `/readyz`, `/v1/protocols`, `/v1/positions`) is
 *      forwarded without credentials.
 * - Request bodies are read as a stream, capped at 2 MiB (`Content-Length` preflight + running
 *   byte count → HTTP 413) and bounded by a deadline (stalled client → HTTP 408). `req.text()` is
 *   never used.
 * - The `AbortController` deadline stays armed through the upstream body read; it is cleared only
 *   in `finally`. SSE (`/v1/events`) streams through unbuffered once headers arrive.
 * - With `HPM_WEB_GZIP=1`, upstream bodies of `COMPRESSIBLE_PATHS` may be gzipped, after
 *   the whole body has arrived, so a truncated upstream still fails closed. Other upstream bodies
 *   are sent `no-transform`.
 * - When `hpm-api` is unreachable, FAILS CLOSED with HTTP `503` problem+json
 *   (`HPM-API-OFFLINE`, `signable: false`) — including on `GET /v1/events`.
 * - ONLY when `HPM_DEMO=1` may curated `fixtures/ui/*.json` files be read from disk, always tagged
 *   `source: "demo", signable: false`.
 */

import { createHmac, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { NextRequest, NextResponse } from "next/server";
import {
  SESSION_COOKIE_NAME,
  resolveRootSessionToken,
  resolveSessionCookieSecret,
  scopedSessionHeader,
  verifySignedSessionCookie,
} from "@/lib/api/session";
import { gzipResponse } from "@/lib/api/proxy-compression";

export const dynamic = "force-dynamic";

// Only this process can revalidate its own tags. A restart or another
// replica causes a full response. No session or portfolio is stored here.
const POSITIONS_TAG_KEY = randomBytes(32);
const PROBLEM_JSON = "application/problem+json; charset=utf-8";
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Hard cap on proxied request bodies (2 MiB). */
const MAX_PROXY_BODY_BYTES = 2 * 1024 * 1024;
/** A client that has not delivered its full body within this window is cut off (HTTP 408). */
const BODY_READ_DEADLINE_MS = 10_000;
/** Read-only metadata routes that may be forwarded WITHOUT credentials (GET/HEAD only). */
const PUBLIC_READ_ONLY_PATHS = new Set(["/healthz", "/readyz", "/v1/protocols", "/v1/positions"]);
/**
 * Routes whose bodies may be gzipped on the way to the browser (see `lib/api/proxy-compression.ts`).
 * Default deny: plan, simulate, execute and review bodies hold an `approval_digest` next to text
 * taken from the request, and compressing those together can leak the digest by size (BREACH).
 */
const COMPRESSIBLE_PATHS = new Set(["/v1/positions", "/v1/protocols", "/v1/analyze", "/v1/compile"]);
const FORWARDED_ERROR_HEADERS = ["retry-after", "x-request-id", "www-authenticate"] as const;
const DEFAULT_ALLOWED_ORIGINS = [
  "http://127.0.0.1:3000",
  "http://localhost:3000",
  "http://[::1]:3000",
];

function resolveApiBaseUrl(): string {
  return (
    process.env.HPM_API_INTERNAL_URL ||
    process.env.NEXT_PUBLIC_HPM_API_URL ||
    "http://127.0.0.1:8787"
  ).replace(/\/+$/, "");
}

function isDemoMode(): boolean {
  return process.env.HPM_DEMO === "1";
}

// Preserve every input used by simulateHclSource to determine the verdict.
// Review Desk fetches its own complete report and signing evidence separately.
function simulationSummary(body: ArrayBuffer): string | null {
  if (body.byteLength < 4 * 1024 || body.byteLength > 2 * 1024 * 1024) return null;
  try {
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
    const report = data?.report;
    const gas = report?.gas_breakdown?.tx_gas_used;
    const gap = data?.dual_valuation?.inefficiency_gap_bps;
    if (
      data?.schema_version !== "1.0.0" || report?.schema_version !== "1.0.0" ||
      data.source !== undefined || data.passed !== undefined ||
      ![data.plan_id, data.execution_id, data.approval_digest].every(
        (id) => typeof id === "string" && /^0x[0-9a-f]{64}$/i.test(id),
      ) ||
      !["live_fork", "offline_witness"].includes(data.simulation_mode) ||
      !["tier_1_clean", "tier_2_caution_digest", "blocked_hazard"].includes(data.confirmation_tier) ||
      typeof data.can_approve !== "boolean" || typeof report.success !== "boolean" ||
      !Array.isArray(report.risk_alerts) ||
      !Number.isSafeInteger(gas) || (gap !== null && !Number.isSafeInteger(gap))
    ) return null;

    const alerts = [];
    for (const alert of report.risk_alerts) {
      if (typeof alert?.blocks_approval !== "boolean") return null;
      alerts.push({ blocks_approval: alert.blocks_approval });
    }
    return JSON.stringify({
      plan_id: data.plan_id,
      execution_id: data.execution_id,
      approval_digest: data.approval_digest,
      simulation_mode: data.simulation_mode,
      confirmation_tier: data.confirmation_tier,
      can_approve: data.can_approve,
      signable: false,
      report: {
        success: report.success,
        risk_alerts: alerts,
        gas_breakdown: { tx_gas_used: gas },
      },
      dual_valuation: { inefficiency_gap_bps: gap },
    });
  } catch {
    return null;
  }
}

function problemResponse(
  status: number,
  body: Record<string, unknown>,
  source: "offline" | "demo" | "proxy",
): NextResponse {
  return new NextResponse(JSON.stringify({ status, signable: false, ...body }), {
    status,
    headers: {
      "Content-Type": PROBLEM_JSON,
      "Cache-Control": "no-store",
      "X-Hpm-Source": source,
    },
  });
}

function offlineProblemResponse(instance: string): NextResponse {
  return problemResponse(
    503,
    {
      type: "https://hpm.dev/problems/api-offline",
      title: "Backend offline — nothing to sign",
      code: "HPM-API-OFFLINE",
      detail:
        "The local hpm-api daemon is unreachable. Start hpm serve to simulate and verify plans locally; signing stays disabled until it is back.",
      instance,
    },
    "offline",
  );
}

function demoSigningDisabledResponse(instance: string): NextResponse {
  return problemResponse(
    403,
    {
      type: "https://hpm.dev/problems/demo-signing-disabled",
      title: "Demo mode — signing disabled",
      code: "HPM-DEMO-SIGNING-DISABLED",
      detail: "Unsigned transaction export is permanently disabled while HPM_DEMO=1.",
      instance,
    },
    "demo",
  );
}

function allowedOrigins(req: NextRequest): Set<string> {
  const extra = (process.env.HPM_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((o) => o.trim().replace(/\/+$/, ""))
    .filter(Boolean);
  // The browser-set `Host` header is the request's true origin host; a cross-site page can set
  // neither `Host` nor `Origin` freely, so `Origin` must match it (or the explicit allowlist).
  const host = req.headers.get("host");
  const proto = req.nextUrl.protocol.replace(/:$/, "") || "http";
  const fromHost = host ? [`${proto}://${host}`] : [];
  return new Set([req.nextUrl.origin, ...fromHost, ...DEFAULT_ALLOWED_ORIGINS, ...extra]);
}

/**
 * Same-origin guard for mutating requests. A request without `Origin` (same-origin navigations,
 * CLI tools) is accepted unless the browser explicitly marks it as cross-site.
 */
function isCrossOriginMutation(req: NextRequest): boolean {
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) return false;
  if (req.headers.get("sec-fetch-site") === "cross-site") return true;
  const origin = req.headers.get("origin");
  if (!origin) return false;
  if (origin === "null") return true;
  return !allowedOrigins(req).has(origin.replace(/\/+$/, ""));
}

function forwardedErrorHeaders(upstream: Response): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of FORWARDED_ERROR_HEADERS) {
    const value = upstream.headers.get(name);
    if (value) out[name] = value;
  }
  return out;
}

interface DemoFixtureStat {
  readonly filePath: string;
  readonly mtimeMs: number;
  readonly size: number;
  readonly ino: number;
}

interface CachedDemoFixture {
  readonly stat: DemoFixtureStat;
  readonly sigKey: string;
  readonly parsed: Readonly<Record<string, unknown>>;
}

interface CachedDemoResponseBody {
  readonly sigKey: string;
  readonly body: string;
}

const DEMO_JSON_HEADERS = {
  "Content-Type": "application/json",
  "X-Hpm-Source": "demo",
} as const;

const demoFixtureCache = new Map<string, CachedDemoFixture>();
const demoResponseCache = new Map<string, CachedDemoResponseBody>();

function tryReadDemoFixtureEntry(filename: string): CachedDemoFixture | null {
  const cwd = process.cwd();
  const cacheKey = `${cwd}::${filename}`;
  const existing = demoFixtureCache.get(cacheKey);
  if (existing) {
    try {
      const stat = fs.statSync(existing.stat.filePath);
      if (
        stat.mtimeMs === existing.stat.mtimeMs &&
        stat.size === existing.stat.size &&
        stat.ino === existing.stat.ino
      ) {
        return existing;
      }
    } catch {
      // Cached file disappeared or became unreadable; fall through to candidate scan.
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
      const entry: CachedDemoFixture = {
        stat: { filePath, mtimeMs: stat.mtimeMs, size: stat.size, ino: stat.ino },
        sigKey: `${filePath}::${stat.mtimeMs}::${stat.size}::${stat.ino}`,
        parsed,
      };
      demoFixtureCache.set(cacheKey, entry);
      return entry;
    } catch {
      // Ignore unreadable or invalid file and try next path
    }
  }

  demoFixtureCache.delete(cacheKey);
  return null;
}

function cachedDemoJsonResponse(
  routeKey: string,
  sigKey: string,
  buildPayload: () => Record<string, unknown>,
): NextResponse {
  const hit = demoResponseCache.get(routeKey);
  if (hit && hit.sigKey === sigKey) {
    return new NextResponse(hit.body, { status: 200, headers: DEMO_JSON_HEADERS });
  }
  const body = JSON.stringify(buildPayload());
  demoResponseCache.set(routeKey, { sigKey, body });
  return new NextResponse(body, { status: 200, headers: DEMO_JSON_HEADERS });
}

function handleOptInDemoFallback(joinedPath: string): NextResponse {
  if (joinedPath === "/v1/execute") {
    return demoSigningDisabledResponse(`/api/hpm${joinedPath}`);
  }

  const cwd = process.cwd();

  if (joinedPath === "/v1/review/latest") {
    const routeKey = `${cwd}::/v1/review/latest`;
    const rev = tryReadDemoFixtureEntry("01-review-desk-dual-valuation.json");
    if (rev) {
      const dag = tryReadDemoFixtureEntry("02-rail-map-multiwave-fc07.json");
      if (rev.parsed.frozen_unix_secs !== undefined && rev.parsed.frozen_unix_secs !== null) {
        const sigKey = `${rev.sigKey}::${dag ? dag.sigKey : "missing"}`;
        return cachedDemoJsonResponse(routeKey, sigKey, () => ({
          schema_version: "1.0.0",
          source: "demo",
          status: "ready",
          passed: true,
          signable: false,
          server_unix_secs: rev.parsed.frozen_unix_secs,
          plan: dag?.parsed.parallel_pre_async ?? null,
          simulation: rev.parsed.tier_1_clean ?? null,
        }));
      }
      return NextResponse.json(
        {
          schema_version: "1.0.0",
          source: "demo",
          status: "ready",
          passed: true,
          signable: false,
          server_unix_secs: Math.floor(Date.now() / 1000),
          plan: dag?.parsed.parallel_pre_async ?? null,
          simulation: rev.parsed.tier_1_clean ?? null,
        },
        { status: 200, headers: { "X-Hpm-Source": "demo" } },
      );
    }
    demoResponseCache.delete(routeKey);
  }

  if (joinedPath === "/v1/positions") {
    const routeKey = `${cwd}::/v1/positions`;
    const strata = tryReadDemoFixtureEntry("03-strata-4layer-nested.json");
    if (strata && typeof strata.parsed.portfolio === "object" && strata.parsed.portfolio !== null) {
      return cachedDemoJsonResponse(routeKey, strata.sigKey, () => ({
        ...(strata.parsed.portfolio as Record<string, unknown>),
        source: "demo",
        signable: false,
      }));
    }
    demoResponseCache.delete(routeKey);
  }

  if (joinedPath === "/v1/protocols") {
    const routeKey = `${cwd}::/v1/protocols`;
    const cat = tryReadDemoFixtureEntry("07-score-editor-catalog.json");
    if (cat && typeof cat.parsed.catalog === "object" && cat.parsed.catalog !== null) {
      return cachedDemoJsonResponse(routeKey, cat.sigKey, () => ({
        ...(cat.parsed.catalog as Record<string, unknown>),
        source: "demo",
        signable: false,
      }));
    }
    demoResponseCache.delete(routeKey);
  }

  if (joinedPath === "/v1/analyze") {
    const routeKey = `${cwd}::/v1/analyze`;
    const hist = tryReadDemoFixtureEntry("05-historical-analytics-reconcile.json");
    if (hist) {
      return cachedDemoJsonResponse(routeKey, hist.sigKey, () => ({
        ...hist.parsed,
        source: "demo",
        signable: false,
      }));
    }
    demoResponseCache.delete(routeKey);
  }

  return offlineProblemResponse(`/api/hpm${joinedPath}`);
}

/**
 * Session-protected unless it is a GET/HEAD on the public metadata allowlist (default deny):
 * covers `/v1/review/latest`, `/v1/events`, `/v1/ws` and every mutating method.
 */
function requiresSession(method: string, joinedPath: string): boolean {
  if (MUTATING_METHODS.has(method)) return true;
  if (method !== "GET" && method !== "HEAD") return true;
  return !PUBLIC_READ_ONLY_PATHS.has(joinedPath);
}

type SessionResolution =
  | { readonly kind: "caller-header"; readonly value: string }
  | { readonly kind: "cookie"; readonly value: string }
  | { readonly kind: "anonymous" };

/** Priority 1: caller header (verbatim). Priority 2: verified `hpm_sid`. Else anonymous. */
async function resolveUpstreamSession(req: NextRequest): Promise<SessionResolution> {
  const callerHeader = req.headers.get("x-hpm-session");
  if (callerHeader !== null && callerHeader !== "") {
    return { kind: "caller-header", value: callerHeader };
  }
  const rootToken = resolveRootSessionToken();
  const secret = resolveSessionCookieSecret();
  if (rootToken && secret) {
    const sid = await verifySignedSessionCookie(
      req.cookies.get(SESSION_COOKIE_NAME)?.value ?? null,
      secret,
    );
    const scoped = sid ? scopedSessionHeader(rootToken, sid) : null;
    if (scoped) return { kind: "cookie", value: scoped };
  }
  return { kind: "anonymous" };
}

function sessionRequiredResponse(instance: string): NextResponse {
  const res = problemResponse(
    401,
    {
      type: "https://hpm.dev/problems/session-required",
      title: "Session authentication required",
      code: "HPM-SESSION-REQUIRED",
      detail:
        "This route needs a per-caller workbench session. Open the workbench in this browser to start one, or send your own X-HPM-Session header.",
      instance,
    },
    "proxy",
  );
  res.headers.set("WWW-Authenticate", 'HPM-Session realm="hpm-api"');
  return res;
}

function payloadTooLargeResponse(instance: string): NextResponse {
  const res = problemResponse(
    413,
    {
      type: "https://hpm.dev/problems/payload-too-large",
      title: "Payload Too Large",
      code: "HPM-PAYLOAD-TOO-LARGE",
      detail: `Request bodies are limited to ${MAX_PROXY_BODY_BYTES} bytes (2 MiB).`,
      instance,
    },
    "proxy",
  );
  res.headers.set("Connection", "close");
  return res;
}

function bodyTimeoutResponse(instance: string): NextResponse {
  const res = problemResponse(
    408,
    {
      type: "https://hpm.dev/problems/request-body-timeout",
      title: "Request body timed out",
      code: "HPM-REQUEST-BODY-TIMEOUT",
      detail: `The client did not deliver the request body within ${BODY_READ_DEADLINE_MS / 1000} seconds.`,
      instance,
    },
    "proxy",
  );
  res.headers.set("Connection", "close");
  return res;
}

function badRequestBodyResponse(instance: string): NextResponse {
  return problemResponse(
    400,
    {
      type: "https://hpm.dev/problems/invalid-request-body",
      title: "Invalid request body",
      code: "HPM-INVALID-REQUEST-BODY",
      detail: "The request body could not be read (invalid Content-Length or aborted stream).",
      instance,
    },
    "proxy",
  );
}

type BoundedBody =
  | { readonly ok: true; readonly bytes: Uint8Array<ArrayBuffer> }
  | { readonly ok: false; readonly reason: "too-large" | "timeout" | "invalid" };

/**
 * Streams the incoming body chunk-by-chunk under `BODY_READ_DEADLINE_MS`, refusing anything over
 * `MAX_PROXY_BODY_BYTES` as soon as the running count (or a declared `Content-Length`) exceeds it.
 */
async function readBoundedBody(req: NextRequest): Promise<BoundedBody> {
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const trimmed = declared.trim();
    if (!/^\d+$/.test(trimmed)) return { ok: false, reason: "invalid" };
    if (Number(trimmed) > MAX_PROXY_BODY_BYTES) return { ok: false, reason: "too-large" };
  }
  if (!req.body) return { ok: true, bytes: new Uint8Array(new ArrayBuffer(0)) };

  const reader = req.body.getReader();
  const deadline = new AbortController();
  const onAbort = () => {
    void reader.cancel().catch(() => undefined);
  };
  deadline.signal.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => deadline.abort(), BODY_READ_DEADLINE_MS);
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      if (deadline.signal.aborted) return { ok: false, reason: "timeout" };
      const { done, value } = await reader.read();
      if (deadline.signal.aborted) return { ok: false, reason: "timeout" };
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > MAX_PROXY_BODY_BYTES) {
        void reader.cancel().catch(() => undefined);
        return { ok: false, reason: "too-large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: deadline.signal.aborted ? "timeout" : "invalid" };
  } finally {
    clearTimeout(timer);
    deadline.signal.removeEventListener("abort", onAbort);
  }

  const bytes = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes };
}

async function handleProxy(
  req: NextRequest,
  segments: readonly string[],
): Promise<Response> {
  const joinedPath = `/${segments.join("/")}`;
  const instance = `/api/hpm${joinedPath}`;
  const method = req.method.toUpperCase();
  const isSse = joinedPath.endsWith("/events") || joinedPath.endsWith("/events/stream");

  // 1. Same-origin guard on every mutating request (before reading the body or forwarding).
  if (isCrossOriginMutation(req)) {
    return problemResponse(
      403,
      {
        type: "https://hpm.dev/problems/cross-origin-request",
        title: "Cross-origin request refused",
        code: "HPM-CROSS-ORIGIN",
        detail: "Mutating requests to the local workbench API must come from the workbench origin.",
        instance,
      },
      "proxy",
    );
  }

  // 2. Demo mode can never export or sign: block execute BEFORE any upstream fetch.
  if (isDemoMode() && joinedPath === "/v1/execute") {
    return demoSigningDisabledResponse(instance);
  }

  // 3. Per-caller session (M1), resolved before any body byte is buffered.
  const session = await resolveUpstreamSession(req);
  if (session.kind === "anonymous" && requiresSession(method, joinedPath)) {
    // Opt-in demo previews (always `signable: false`) are served locally, never forwarded.
    if (isDemoMode() && method === "GET" && !isSse) {
      return handleOptInDemoFallback(joinedPath);
    }
    return sessionRequiredResponse(instance);
  }

  // 4. Streaming, byte-capped and deadline-bounded request body (never `req.text()`).
  let bodyBytes: Uint8Array<ArrayBuffer> | undefined;
  if (method !== "GET" && method !== "HEAD") {
    const read = await readBoundedBody(req);
    if (!read.ok) {
      return read.reason === "too-large"
        ? payloadTooLargeResponse(instance)
        : read.reason === "timeout"
          ? bodyTimeoutResponse(instance)
          : badRequestBodyResponse(instance);
    }
    bodyBytes = read.bytes;
  }

  const upstreamUrl = `${resolveApiBaseUrl()}${joinedPath}${req.nextUrl.search}`;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), isSse ? 4000 : 10000);

  try {
    const headers: Record<string, string> = {
      Accept: isSse ? "text/event-stream" : "application/json",
    };
    if (bodyBytes !== undefined) {
      headers["Content-Type"] = req.headers.get("content-type") ?? "application/json";
    }
    const lastEventId = req.headers.get("last-event-id");
    if (lastEventId) headers["Last-Event-ID"] = lastEventId;
    // Only the workbench uses this hint. A restarted daemon may have an
    // earlier head than the last cursor observed by the browser.
    if (
      method === "GET" &&
      joinedPath === "/v1/events" &&
      session.kind === "cookie" &&
      !lastEventId &&
      req.nextUrl.searchParams.has("last_event_id")
    ) {
      headers["X-HPM-Resync-If-Ahead"] = "1";
    }
    const traceparent = req.headers.get("traceparent");
    if (traceparent) headers["traceparent"] = traceparent;
    const requestId = req.headers.get("x-request-id");
    if (requestId) headers["X-Request-Id"] = requestId;
    // Caller header verbatim, or this browser's own scoped session — never the shared root token.
    if (session.kind !== "anonymous") headers["X-HPM-Session"] = session.value;

    // Stop buffering abandoned reports, even after upstream headers arrive.
    // History uses POST for a read. Keep writes and SSE on their existing deadlines.
    const cancelOnDisconnect =
      (method === "GET" &&
        (joinedPath === "/v1/review/latest" ||
          joinedPath === "/v1/positions" ||
          joinedPath === "/v1/protocols")) ||
      (method === "POST" && joinedPath === "/v1/analyze");
    const fetchInit: RequestInit = {
      method,
      headers,
      signal: cancelOnDisconnect
        ? AbortSignal.any([controller.signal, req.signal])
        : controller.signal,
      cache: "no-store",
    };
    if (bodyBytes !== undefined) fetchInit.body = bodyBytes;

    const upstream = await fetch(upstreamUrl, fetchInit);
    // Preserve any upstream `X-Hpm-Source` verbatim (including `"demo"`, `"offline"`, or `""`)
    // so the proxy NEVER launders a non-live upstream response into `"live"`.
    const upstreamSource = upstream.headers.get("x-hpm-source");
    const responseSource = upstreamSource !== null ? upstreamSource : "live";

    if (isSse && upstream.ok && upstream.body) {
      // Headers arrived: the deadline is disarmed in `finally`, the stream continues unbuffered.
      return new Response(upstream.body, {
        status: upstream.status,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          Connection: "keep-alive",
          "X-Accel-Buffering": "no",
          "X-Hpm-Source": responseSource,
        },
      });
    }

    // Body read stays under the same deadline. Forward 2xx/4xx/5xx verbatim — never swallow errors.
    const rawBody = await upstream.arrayBuffer();
    const contentType =
      upstream.headers.get("content-type") ?? "application/json; charset=utf-8";
    // A redirect may have swapped in another endpoint's body, so the requested path proves nothing.
    const mayCompress =
      COMPRESSIBLE_PATHS.has(joinedPath) &&
      !upstream.redirected &&
      !/\bno-transform\b/i.test(upstream.headers.get("cache-control") ?? "");
    const responseHeaders = new Headers({
      "Content-Type": contentType,
      "Cache-Control": mayCompress ? "no-store" : "no-store, no-transform",
      "X-Hpm-Source": responseSource,
      ...(mayCompress ? { Vary: "Accept-Encoding" } : {}),
      ...(upstream.ok ? {} : forwardedErrorHeaders(upstream)),
    });
    // Revalidate only opted-in workbench reads after the complete live
    // body arrives. Bind the tag to the verified session and upstream. Use a
    // weak tag because the same decoded bytes can also be sent with gzip.
    if (
      joinedPath === "/v1/positions" &&
      method === "GET" &&
      !req.nextUrl.search &&
      req.headers.get("x-hpm-positions-validator") === "1" &&
      session.kind === "cookie" &&
      !isDemoMode() &&
      mayCompress &&
      upstream.status === 200 &&
      responseSource === "live"
    ) {
      const digest = createHmac("sha256", POSITIONS_TAG_KEY)
        .update(JSON.stringify([session.value, upstreamUrl, contentType]))
        .update(new Uint8Array(rawBody))
        .digest("base64url");
      const tag = `W/"hpm-positions-${digest}"`;
      responseHeaders.set("ETag", tag);
      responseHeaders.append("Vary", "X-HPM-Positions-Validator");
      if (req.headers.get("if-none-match") === tag) {
        return new Response(null, { status: 304, headers: responseHeaders });
      }
    }
    const init = { status: upstream.status, headers: responseHeaders };
    // Only the workbench opts in. Keep the full response for every other
    // consumer and keep simulation replies outside the gzip allowlist.
    if (
      joinedPath === "/v1/simulate" && method === "POST" && !req.nextUrl.search &&
      req.headers.get("x-hpm-simulate-summary") === "1" &&
      session.kind === "cookie" && !isDemoMode() &&
      upstream.status === 200 && responseSource === "live" && !upstream.redirected &&
      !/\bno-transform\b/i.test(req.headers.get("cache-control") ?? "") &&
      !/\bno-transform\b/i.test(upstream.headers.get("cache-control") ?? "") &&
      /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(upstream.headers.get("content-type") ?? "")
    ) {
      const summary = simulationSummary(rawBody);
      if (summary !== null) {
        responseHeaders.set("X-HPM-Simulate-Summary", "1");
        responseHeaders.append("Vary", "X-HPM-Simulate-Summary");
        return new Response(summary, init);
      }
    }
    const gzipped = mayCompress ? await gzipResponse(req.headers, rawBody, init) : null;
    return gzipped ?? new Response(rawBody, init);
  } catch {
    // Unreachable, aborted, or body read timed out: fall through to the fail-closed responses.
  } finally {
    clearTimeout(timeout);
  }

  // Strictly opt-in local demo mode only (NEVER enabled by default)
  if (isDemoMode() && !isSse) {
    return handleOptInDemoFallback(joinedPath);
  }

  // Default: fail closed with HTTP 503 RFC 9457 Problem Details (including SSE!)
  return offlineProblemResponse(instance);
}

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path: segments } = await context.params;
  return handleProxy(req, segments);
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path: segments } = await context.params;
  return handleProxy(req, segments);
}

export async function PUT(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path: segments } = await context.params;
  return handleProxy(req, segments);
}

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path: segments } = await context.params;
  return handleProxy(req, segments);
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path: segments } = await context.params;
  return handleProxy(req, segments);
}
