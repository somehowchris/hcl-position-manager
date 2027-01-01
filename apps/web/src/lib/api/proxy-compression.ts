/**
 * Opt-in gzip for the `/api/hpm/*` proxy: `HPM_WEB_GZIP=1` turns it on. Even then the
 * default is deny: a body is compressed only when the route passes it to `gzipResponse`.
 *
 * The route cannot do this alone. Next strips `Content-Encoding` from a route handler's `Response`,
 * and its built-in gzip skips route handlers (Next 15) or would take every JSON body (16.5.3). So a
 * startup hook sees each proxy request first and:
 * - hides `Accept-Encoding` from Next, so Next never compresses a proxy response itself;
 * - leaves a one-time ticket on requests that may get gzip, which leads the route to the Node
 *   response where `Content-Encoding` can be set. Tickets are random, so a client cannot guess one.
 *
 * The hook also runs while gzip is off, so a Next upgrade cannot start compressing on its own.
 * It fails safe: without the hook there is no ticket, and the body goes out as it is.
 */

import { randomUUID } from "node:crypto";
import { subscribe } from "node:diagnostics_channel";
import type { IncomingMessage, ServerResponse } from "node:http";
import { promisify } from "node:util";
import { gzip } from "node:zlib";

const PROXY_PREFIX = "/api/hpm/";
const TICKET_HEADER = "x-hpm-gzip-ticket";
/** Up to here a body already fits one TCP packet; 11 bytes would even grow to 31. */
export const MIN_GZIP_BYTES = 1_400;
/** Each running gzip keeps a CPU busy and up to 20 MB alive. Bodies above the limit go out plain. */
export const MAX_CONCURRENT_GZIP = 2;
/** Half the CPU time of the default level 6, for about 14% more bytes. */
const GZIP_LEVEL = 3;
const UNICODE_WS_RE = /\s/;

const gzipAsync = promisify(gzip);

interface CompressionState {
  readonly responses: Map<string, ServerResponse>;
  active: number;
  installed: boolean;
}

/** Next bundles the hook and the route separately, so they share state through `globalThis`. */
const STATE_KEY = Symbol.for("hpm.proxyCompression");
const shared = globalThis as typeof globalThis & { [STATE_KEY]?: CompressionState };
const state = (shared[STATE_KEY] ??= { responses: new Map(), active: 0, installed: false });

function isTrimWs(code: number): boolean {
  if (code <= 32) {
    return code === 32 || (code >= 9 && code <= 13);
  }
  if (code < 128) return false;
  return UNICODE_WS_RE.test(String.fromCharCode(code));
}

function isZeroQualityParam(s: string, start: number, end: number): boolean {
  let lo = start;
  let hi = end;
  while (lo < hi && isTrimWs(s.charCodeAt(lo))) lo += 1;
  while (hi > lo && isTrimWs(s.charCodeAt(hi - 1))) hi -= 1;
  if (lo >= hi || (s.charCodeAt(lo) | 32) !== 113 /* 'q' */) return false;
  let k = lo + 1;
  while (k < hi && isTrimWs(s.charCodeAt(k))) k += 1;
  if (k >= hi || s.charCodeAt(k) !== 61 /* '=' */) return false;
  k += 1;
  while (k < hi && isTrimWs(s.charCodeAt(k))) k += 1;
  if (k >= hi || s.charCodeAt(k) !== 48 /* '0' */) return false;
  k += 1;
  if (k === hi) return true;
  if (s.charCodeAt(k) !== 46 /* '.' */) return false;
  k += 1;
  while (k < hi) {
    if (s.charCodeAt(k) !== 48 /* '0' */) return false;
    k += 1;
  }
  return true;
}

export function acceptsGzip(acceptEncoding: string | undefined): boolean {
  if (!acceptEncoding) return false;
  const len = acceptEncoding.length;
  let wildcard = false;
  let i = 0;

  while (i < len) {
    // Trim leading whitespace before coding token
    while (i < len && isTrimWs(acceptEncoding.charCodeAt(i))) i += 1;
    const cStart = i;
    let cEnd = i;
    while (i < len) {
      const ch = acceptEncoding.charCodeAt(i);
      if (ch === 44 /* ',' */ || ch === 59 /* ';' */) break;
      if (!isTrimWs(ch)) cEnd = i + 1;
      i += 1;
    }

    const cLen = cEnd - cStart;
    let kind = 0; // 1 = gzip/x-gzip, 2 = wildcard
    if (cLen === 4) {
      if (
        (acceptEncoding.charCodeAt(cStart) | 32) === 103 /* 'g' */ &&
        (acceptEncoding.charCodeAt(cStart + 1) | 32) === 122 /* 'z' */ &&
        (acceptEncoding.charCodeAt(cStart + 2) | 32) === 105 /* 'i' */ &&
        (acceptEncoding.charCodeAt(cStart + 3) | 32) === 112 /* 'p' */
      ) {
        kind = 1;
      }
    } else if (cLen === 6) {
      if (
        (acceptEncoding.charCodeAt(cStart) | 32) === 120 /* 'x' */ &&
        acceptEncoding.charCodeAt(cStart + 1) === 45 /* '-' */ &&
        (acceptEncoding.charCodeAt(cStart + 2) | 32) === 103 /* 'g' */ &&
        (acceptEncoding.charCodeAt(cStart + 3) | 32) === 122 /* 'z' */ &&
        (acceptEncoding.charCodeAt(cStart + 4) | 32) === 105 /* 'i' */ &&
        (acceptEncoding.charCodeAt(cStart + 5) | 32) === 112 /* 'p' */
      ) {
        kind = 1;
      }
    } else if (cLen === 1 && acceptEncoding.charCodeAt(cStart) === 42 /* '*' */) {
      kind = 2;
    }

    if (kind === 0) {
      // Skip directly to next comma without scanning parameters
      if (i < len && acceptEncoding.charCodeAt(i) !== 44 /* ',' */) {
        const nextComma = acceptEncoding.indexOf(",", i + 1);
        if (nextComma === -1) break;
        i = nextComma + 1;
      } else {
        i += 1;
      }
      continue;
    }

    // Parse `;`-separated parameters up to `,` or end of header
    let accepted = true;
    while (i < len && acceptEncoding.charCodeAt(i) === 59 /* ';' */) {
      i += 1;
      const pStart = i;
      while (i < len) {
        const ch = acceptEncoding.charCodeAt(i);
        if (ch === 44 /* ',' */ || ch === 59 /* ';' */) break;
        i += 1;
      }
      if (accepted && isZeroQualityParam(acceptEncoding, pStart, i)) {
        accepted = false;
      }
    }

    if (kind === 1) return accepted;
    wildcard = accepted;
    if (i < len && acceptEncoding.charCodeAt(i) === 44 /* ',' */) i += 1;
  }

  return wildcard;
}

/**
 * A client on this machine: loopback moves 20 MB faster than gzip can shrink it. Decided by the
 * socket address, which a client cannot forge. The forwarding headers can be forged, but that only
 * changes the encoding of the sender's own response.
 */
export function isDirectLoopbackClient(request: IncomingMessage): boolean {
  const addr = request.socket.remoteAddress;
  if (!addr) return false;
  const isLoopback =
    addr === "::1" || addr.startsWith("127.") || addr.startsWith("::ffff:127.");
  if (!isLoopback) return false;
  // A reverse proxy on this machine also connects over loopback, but its client may be far away.
  const { headers } = request;
  return (
    headers["x-forwarded-for"] === undefined &&
    headers.forwarded === undefined &&
    headers.via === undefined
  );
}

function onRequestStart(message: unknown): void {
  const { request, response } = message as {
    readonly request: IncomingMessage;
    readonly response: ServerResponse;
  };
  if (!request.url?.startsWith(PROXY_PREFIX)) return;
  const acceptEncoding = request.headers["accept-encoding"];
  delete request.headers["accept-encoding"];
  if (
    process.env.HPM_WEB_GZIP !== "1" ||
    !acceptsGzip(typeof acceptEncoding === "string" ? acceptEncoding : undefined) ||
    isDirectLoopbackClient(request)
  ) {
    return;
  }
  const ticket = randomUUID();
  request.headers[TICKET_HEADER] = ticket;
  state.responses.set(ticket, response);
  const { socket } = request;
  const discard = (): void => {
    state.responses.delete(ticket);
    socket.off("close", discard);
  };
  // `close` follows a finished response, an error and a client disconnect. Node 22 does not emit it
  // for a pipelined response that was still waiting its turn, so the socket is watched as well.
  response.once("close", discard);
  socket.once("close", discard);
}

/** Called once from `instrumentation.ts`, before `next start` serves its first request. */
export function enableProxyCompression(): void {
  if (state.installed) return;
  state.installed = true;
  subscribe("http.server.request.start", onRequestStart);
}

// Only share work while gzip is running. The route generates the positions
// tag after a complete live read and binds it to the verified session. Match
// the bytes too, so different representations can never share the output.
const positionJobs = new Map<string, { body: ArrayBuffer; output: ReturnType<typeof gzipAsync> }>();

async function compressBody(body: ArrayBuffer, init: ResponseInit) {
  const tag = init.headers instanceof Headers ? init.headers.get("etag") : null;
  const key = tag && /^W\/"hpm-positions-[A-Za-z0-9_-]{43}"$/.test(tag) ? tag : null;
  const job = key ? positionJobs.get(key) : undefined;
  if (job && Buffer.from(job.body).equals(Buffer.from(body))) return job.output;
  if (state.active >= MAX_CONCURRENT_GZIP) return null;

  state.active += 1;
  try {
    const output = gzipAsync(body, { level: GZIP_LEVEL });
    if (key && !job) positionJobs.set(key, { body, output });
    return await output;
  } finally {
    if (key && !job) positionJobs.delete(key);
    state.active -= 1;
  }
}

/**
 * Returns a gzipped response and marks the Node response accordingly, or `null` when `body` must go
 * out as it is. The caller has to send a non-null result. A ticket works once.
 */
export async function gzipResponse(
  requestHeaders: Headers,
  body: ArrayBuffer,
  init: ResponseInit,
): Promise<Response | null> {
  const ticket = requestHeaders.get(TICKET_HEADER) ?? "";
  const response = state.responses.get(ticket);
  state.responses.delete(ticket);
  if (!response || body.byteLength < MIN_GZIP_BYTES) return null;
  try {
    const compressed = await compressBody(body, init);
    if (!compressed || response.destroyed || response.headersSent) return null;
    const result = new Response(compressed, init);
    // Last, so that no other response can go out with this header.
    response.setHeader("Content-Encoding", "gzip");
    return result;
  } catch {
    return null;
  }
}
