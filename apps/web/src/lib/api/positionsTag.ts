import { createHmac, randomBytes } from "node:crypto";

// Next bundles the page loader and the proxy separately. Share only the
// random key for this process. Other replicas and restarts send the body.
const KEY = Symbol.for("hpm.positionsTagKey");
const shared = globalThis as typeof globalThis & { [KEY]?: Buffer };
const key = (shared[KEY] ??= randomBytes(32));

export function positionsTag(
  session: string,
  url: string,
  contentType: string,
  bytes: ArrayBuffer,
): string {
  const digest = createHmac("sha256", key)
    .update(JSON.stringify([session, url, contentType]))
    .update(new Uint8Array(bytes))
    .digest("base64url");
  return `W/"hpm-positions-${digest}"`;
}
