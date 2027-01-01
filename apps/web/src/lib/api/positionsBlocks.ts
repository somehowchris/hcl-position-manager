// Only a live browser read with a positions validator can negotiate this
// representation. Cap both the retained raw bytes and the header (64 MACs).
export const BLOCKS = "X-HPM-Positions-Blocks";
export const DELTA_TYPE = "application/vnd.hpm.positions-blocks";
const KIB = 1024;

export function blockSize(length: number): number {
  if (length < 128 * KIB || length > 4096 * KIB) return 0;
  return length <= 1024 * KIB ? 16 * KIB : length <= 2048 * KIB ? 32 * KIB : 64 * KIB;
}

export interface PortfolioBlocks {
  readonly tokens: string;
  readonly bytes: Uint8Array;
}

function tokensFor(tokens: string, length?: number): string[] | null {
  if (tokens.length > 2820) return null;
  const parts = tokens.split(".");
  if (parts.shift() !== "1" || !parts.length || parts.length > 64) return null;
  if (length !== undefined) {
    const size = blockSize(length);
    if (!size || parts.length !== Math.ceil(length / size)) return null;
  }
  return parts.every((part) => /^[a-zA-Z0-9_-]{43}$/.test(part)) ? parts : null;
}

// The four-byte length always starts with NUL, so losing the content type
// cannot turn a partial response into valid JSON. One flag per block follows.
export function packChangedBlocks(
  bytes: Uint8Array,
  tokens: string[],
  supplied: string,
): ArrayBuffer | null {
  // A previous snapshot can have a different block count. The MAC binds
  // size and offset, so identical prefix blocks still work after a tail edit.
  const old = tokensFor(supplied);
  const size = blockSize(bytes.length);
  if (!old || !size) return null;
  const flags = tokens.map((token, i) => Number(token === old[i]));
  if (!flags.includes(1)) return null;
  let total = 4 + flags.length;
  for (const [i, reuse] of flags.entries()) {
    if (!reuse) total += Math.min(size, bytes.length - i * size);
  }
  if (total >= bytes.length) return null;
  const out = new Uint8Array(total);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(flags, 4);
  let offset = 4 + flags.length;
  for (const [i, reuse] of flags.entries()) {
    if (reuse) continue;
    const block = bytes.subarray(i * size, (i + 1) * size);
    out.set(block, offset);
    offset += block.length;
  }
  return out.buffer;
}

export async function readPortfolioBlocks(
  res: Response,
  previous?: PortfolioBlocks,
): Promise<PortfolioBlocks> {
  const tokens = res.headers.get(BLOCKS) ?? "";
  const wire = new Uint8Array(await res.arrayBuffer());
  if (res.headers.get("content-type") !== DELTA_TYPE) {
    if (!tokensFor(tokens, wire.length)) throw new Error("Invalid positions blocks");
    return { bytes: wire, tokens };
  }
  const length = new DataView(wire.buffer).getUint32(0);
  const size = blockSize(length);
  const fresh = tokensFor(tokens, length);
  const old = previous && tokensFor(previous.tokens, previous.bytes.length);
  if (!previous || !old || !fresh || blockSize(previous.bytes.length) !== size) {
    throw new Error("Missing positions base");
  }
  const bytes = new Uint8Array(length);
  let offset = 4 + fresh.length;
  for (const [i, token] of fresh.entries()) {
    const start = i * size;
    const end = Math.min(start + size, length);
    const reuse = wire[4 + i];
    if (reuse === 1 && token === old[i] && end <= previous.bytes.length) {
      bytes.set(previous.bytes.subarray(start, end), start);
    } else if (reuse === 0) {
      bytes.set(wire.subarray(offset, offset + end - start), start);
      offset += end - start;
    } else {
      throw new Error("Invalid positions reuse");
    }
  }
  if (offset !== wire.length) throw new Error("Invalid positions length");
  return { bytes, tokens };
}
