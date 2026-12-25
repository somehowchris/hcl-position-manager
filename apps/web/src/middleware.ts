/**
 * Per-Caller Session Middleware (GPT-6.2-sol Round-2 `M1`).
 *
 * Runs ONLY on the six HTML page routes (never on `/api/**`):
 * 1. Strips any externally supplied `x-hpm-internal-sid` header so it can never be spoofed.
 * 2. When `HPM_SESSION_TOKEN` is configured, verifies the caller's signed `hpm_sid` cookie. On a
 *    document navigation without a valid cookie it mints a fresh random sid, sets it
 *    (`HttpOnly; SameSite=Strict; Path=/`, `Secure` over HTTPS) and forwards the signed value to
 *    THIS SSR render via `x-hpm-internal-sid`, so a cold first load already reads the browser's
 *    own isolated `hpm-api` bucket (no client refetch flip, CLS stays 0).
 *
 * The shared `HPM_SESSION_TOKEN` is never handed to a caller; see `lib/api/session.ts`.
 */

import { NextResponse, type NextRequest } from "next/server";
import {
  INTERNAL_RSC_HEADER,
  INTERNAL_SID_HEADER,
  SESSION_COOKIE_NAME,
  mintSignedSessionCookie,
  resolveRootSessionToken,
  resolveSessionCookieSecret,
  serializeSessionCookie,
  verifySignedSessionCookie,
} from "@/lib/api/session";

export const config = {
  matcher: [
    "/",
    "/rails",
    "/rail",
    "/positions",
    "/strata",
    "/fleet",
    "/analytics/history",
    "/history",
    "/score",
  ],
};

/** Router prefetches / RSC payload fetches are not document navigations: never mint on them. */
function isDocumentNavigation(req: NextRequest): boolean {
  if (req.method !== "GET") return false;
  // Browsers mark client-router RSC fetches and prefetches with `Sec-Fetch-Dest: empty` (checked
  // below); the flight headers are an extra hint when a proxy forwards them.
  if (req.headers.get("rsc") || req.headers.get("next-router-prefetch")) return false;
  const purpose = req.headers.get("purpose") ?? req.headers.get("sec-purpose");
  if (purpose && purpose.toLowerCase().includes("prefetch")) return false;
  const dest = req.headers.get("sec-fetch-dest");
  return dest === null || dest === "document";
}

function isHttps(req: NextRequest): boolean {
  if (req.nextUrl.protocol === "https:") return true;
  const forwarded = req.headers.get("x-forwarded-proto");
  return forwarded !== null && forwarded.split(",")[0]?.trim().toLowerCase() === "https";
}

export async function middleware(req: NextRequest): Promise<NextResponse> {
  const requestHeaders = new Headers(req.headers);
  requestHeaders.delete(INTERNAL_SID_HEADER);
  requestHeaders.delete(INTERNAL_RSC_HEADER);

  const docNav = isDocumentNavigation(req);
  if (!docNav) {
    requestHeaders.set(INTERNAL_RSC_HEADER, "1");
  }

  const secret = resolveSessionCookieSecret();
  if (!resolveRootSessionToken() || !secret) {
    return NextResponse.next({ request: { headers: requestHeaders } });
  }

  const existing = req.cookies.get(SESSION_COOKIE_NAME)?.value ?? null;
  const verifiedSid = await verifySignedSessionCookie(existing, secret);
  if (verifiedSid && existing) {
    requestHeaders.set(INTERNAL_SID_HEADER, existing.trim());
    return NextResponse.next({ request: { headers: requestHeaders } });
  }

  if (!docNav) {
    return NextResponse.next({ request: { headers: requestHeaders } });
  }

  const minted = await mintSignedSessionCookie(secret);
  requestHeaders.set(INTERNAL_SID_HEADER, minted.cookieValue);
  const res = NextResponse.next({ request: { headers: requestHeaders } });
  res.headers.append("Set-Cookie", serializeSessionCookie(minted.cookieValue, { secure: isHttps(req) }));
  res.headers.set("Cache-Control", "private, no-store");
  return res;
}
