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
const LOOPBACK_ADDRESS = /^(?:::ffff:)?127\.|^::1$/;
/** A reverse proxy on this machine also connects over loopback, but its client may be far away. */
const FORWARDING_HEADERS = ["x-forwarded-for", "forwarded", "via"] as const;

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

export function acceptsGzip(acceptEncoding: string | undefined): boolean {
  let wildcard = false;
  for (const entry of (acceptEncoding ?? "").toLowerCase().split(",")) {
    const [coding = "", ...params] = entry.split(";").map((part) => part.trim());
    const accepted = !params.some((param) => /^q\s*=\s*0(?:\.0*)?$/.test(param));
    if (coding === "gzip" || coding === "x-gzip") return accepted;
    if (coding === "*") wildcard = accepted;
  }
  return wildcard;
}

/**
 * A client on this machine: loopback moves 20 MB faster than gzip can shrink it. Decided by the
 * socket address, which a client cannot forge. The forwarding headers can be forged, but that only
 * changes the encoding of the sender's own response.
 */
export function isDirectLoopbackClient(request: IncomingMessage): boolean {
  return (
    LOOPBACK_ADDRESS.test(request.socket.remoteAddress ?? "") &&
    !FORWARDING_HEADERS.some((name) => request.headers[name] !== undefined)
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
  if (!response || body.byteLength < MIN_GZIP_BYTES || state.active >= MAX_CONCURRENT_GZIP) {
    return null;
  }
  state.active += 1;
  try {
    const compressed = await gzipAsync(body, { level: GZIP_LEVEL });
    if (response.destroyed || response.headersSent) return null;
    const result = new Response(compressed, init);
    // Last, so that no other response can go out with this header.
    response.setHeader("Content-Encoding", "gzip");
    return result;
  } catch {
    return null;
  } finally {
    // The slot covers the work itself, so a slow or vanished client cannot hold it.
    state.active -= 1;
  }
}
