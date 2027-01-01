// Positions may change by a single valuation or timestamp. Validate consecutive
// byte ranges of the complete live reply. Encode raw bytes, never JSON fragments:
// a boundary can bisect either a number or a multi-byte UTF-8 character.
export const BLOCK_HEADER = "X-HPM-Positions-Blocks";
export const BLOCK_BASE = "X-HPM-Positions-Base";
export const BLOCK_TYPE = "application/vnd.hpm.positions-blocks";
export const BLOCK_SIZE = 64 * 1024;
export const MIN_BYTES = BLOCK_SIZE * 4;
// At most 4 MiB retained with the active result, and < 3 KiB of header per direction.
export const MAX_BYTES = BLOCK_SIZE * 64;

export function blockTags(value: string | null, size: number): string[] | undefined {
  if (!value || size < MIN_BYTES || size > MAX_BYTES || value.length > 3000) return;
  const tags = value.split(".");
  if (tags.length !== Math.ceil(size / BLOCK_SIZE) ||
    !tags.every((tag) => /^[a-zA-Z0-9_-]{43}$/.test(tag))) return;
  return tags;
}

export function restoreBlocks(
  previous: Uint8Array,
  oldTags: readonly string[],
  tags: readonly string[],
  changed: Uint8Array,
): Uint8Array | null {
  if (tags.length !== oldTags.length || tags.length !== Math.ceil(previous.length / BLOCK_SIZE)) {
    return null;
  }
  const bytes = previous.slice();
  let read = 0;
  for (let i = 0; i < tags.length; ++i) {
    if (tags[i] === oldTags[i]) continue;
    const offset = i * BLOCK_SIZE;
    const size = Math.min(BLOCK_SIZE, bytes.length - offset);
    if (read + size > changed.length) return null;
    bytes.set(changed.subarray(read, read + size), offset);
    read += size;
  }
  return read > 0 && read === changed.length ? bytes : null;
}
