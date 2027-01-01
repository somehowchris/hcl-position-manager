import { createHmac, randomBytes } from "node:crypto";

// Next bundles the SSR loader and the route separately. Share only the random
// key within this process. Restarts and different replicas get a full reply.
const keyName = Symbol.for("hpm.positionsTagKey");
const shared = globalThis as typeof globalThis & { [keyName]?: Buffer };
const key = (shared[keyName] ??= randomBytes(32));

export function portfolioTag(session: string, url: string, type: string, body: ArrayBuffer): string {
  const digest = createHmac("sha256", key)
    .update(JSON.stringify([session, url, type]))
    .update(new Uint8Array(body))
    .digest("base64url");
  return `W/"hpm-positions-${digest}"`;
}
