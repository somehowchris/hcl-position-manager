import { createHmac, randomBytes } from "node:crypto";
import {
  BLOCK_BASE,
  BLOCK_HEADER,
  BLOCK_SIZE,
  BLOCK_TYPE,
  MAX_BYTES,
  MIN_BYTES,
  blockTags,
} from "./portfolioBlocks";

// Other processes and restarts fall back to full responses. No session or
// portfolio is stored here, and no raw portfolio fields go into headers.
const key = randomBytes(32);

function validator(scope: string, data: string | Uint8Array): string {
  const digest = createHmac("sha256", key).update(scope).update(data).digest("base64url");
  return `W/"hpm-positions-${digest}"`;
}

// Called only after a complete live read. null means the whole snapshot
// matched. For block-aware clients the ETag authenticates the ordered tags,
// so even a well-formed list from a different snapshot cannot select blocks.
export function revalidatePortfolio(
  body: ArrayBuffer,
  request: Headers,
  response: Headers,
  session: string,
  url: string,
): ArrayBuffer | null {
  const requested = request.get(BLOCK_HEADER);
  const base = request.get("if-none-match");
  const type = response.get("content-type") ?? "";
  response.append("Vary", "X-HPM-Positions-Validator");
  if (
    !requested || body.byteLength < MIN_BYTES || body.byteLength > MAX_BYTES ||
    !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(type) ||
    /\bno-transform\b/i.test(request.get("cache-control") ?? "")
  ) {
    const tag = validator(JSON.stringify([session, url, type]), new Uint8Array(body));
    response.set("ETag", tag);
    return base === tag ? null : body;
  }

  const scope = JSON.stringify([session, url, type, body.byteLength]);
  const previous = base && validator(scope, requested) === base
    ? blockTags(requested, body.byteLength) : undefined;
  const tags: string[] = [];
  const changes: Uint8Array[] = [];
  let size = 0;
  for (let offset = 0; offset < body.byteLength; offset += BLOCK_SIZE) {
    const block = new Uint8Array(body, offset, Math.min(BLOCK_SIZE, body.byteLength - offset));
    const tag = createHmac("sha256", key)
      .update(JSON.stringify([session, url, type, body.byteLength, offset]))
      .update(block)
      .digest("base64url");
    if (previous && previous[tags.length] !== tag) {
      changes.push(block);
      size += block.length;
    }
    tags.push(tag);
  }

  const manifest = tags.join(".");
  const tag = validator(scope, manifest);
  response.append("Vary", BLOCK_HEADER);
  response.set("ETag", tag);
  if (base === tag) return null;
  response.set(BLOCK_HEADER, manifest);
  if (!base || size === 0 || size >= body.byteLength / 2) return body;

  response.set("Content-Type", BLOCK_TYPE);
  response.set(BLOCK_BASE, base);
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const block of changes) {
    bytes.set(block, offset);
    offset += block.length;
  }
  return bytes.buffer;
}
