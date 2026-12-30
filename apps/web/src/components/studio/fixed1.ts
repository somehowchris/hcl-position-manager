// Fast ASCII formatting and decoding helpers for deterministic studio SVG paths.
// Preserves exact IEEE-754 Number.prototype.toFixed(1) output (including "-0.0" vs "0.0"
// and exact half-tenth boundary rounding via fallback) without per-coordinate string allocation.

const DIGIT_HI = new Uint8Array(100);
const DIGIT_LO = new Uint8Array(100);
for (let i = 0; i < 100; i++) {
  DIGIT_HI[i] = 48 + ((i / 10) | 0);
  DIGIT_LO[i] = 48 + (i % 10);
}

const ASCII_MINUS = 45;
const ASCII_DOT = 46;
const ASCII_ZERO = 48;

// Maximum length of Number.prototype.toFixed(1) across all IEEE-754 numbers is 24 bytes
// (e.g. "-999999999999999900000.0" or "-1.7976931348623157e+308").
export const MAX_FIXED1_BYTES = 32;

let cachedAsciiDecoder: TextDecoder | null | undefined;

function getAsciiDecoder(): TextDecoder | null {
  if (cachedAsciiDecoder === undefined) {
    if (typeof TextDecoder === "function") {
      try {
        cachedAsciiDecoder = new TextDecoder("utf-8");
      } catch {
        cachedAsciiDecoder = null;
      }
    } else {
      cachedAsciiDecoder = null;
    }
  }
  return cachedAsciiDecoder;
}

export function ensureByteCapacity(
  buf: Uint8Array<ArrayBuffer>,
  pos: number,
  needed: number,
): Uint8Array<ArrayBuffer> {
  const required = pos + needed;
  if (required <= buf.length) return buf;
  let nextLen = buf.length > 0 ? buf.length * 2 : 1024;
  while (nextLen < required) nextLen *= 2;
  const grown = new Uint8Array(nextLen);
  grown.set(buf.subarray(0, pos));
  return grown;
}

// Writes `value.toFixed(1)` as ASCII bytes into `buf` starting at `pos` and returns the new offset.
// Caller must ensure at least `MAX_FIXED1_BYTES` bytes of free capacity at `pos`.
export function writeFixed1(buf: Uint8Array, pos: number, value: number): number {
  // Note: (-0) < 0 is false, matching (-0).toFixed(1) === "0.0", while (-0.02) < 0 is true,
  // matching (-0.02).toFixed(1) === "-0.0".
  const neg = value < 0;
  const abs = neg ? -value : value;
  if (abs < 10_000) {
    const scaled = abs * 10 + 0.5;
    const rounded = scaled | 0;
    const frac = scaled - rounded;
    // Near exact half-tenths (e.g. 0.15 where IEEE-754 binary64 is < 0.15) or when rounding
    // carries into 5 integer digits (e.g. 9999.96 -> "10000.0"), defer to toFixed(1).
    if (rounded < 100_000 && frac > 1e-9 && frac < 0.999_999_999) {
      if (neg) buf[pos++] = ASCII_MINUS;
      // In IEEE-754 binary64, 0.1 and 0.01 are strictly > 1/10 and 1/100, and for all
      // rounded in [0, 99_999] and whole in [0, 9_999], truncation is exact.
      const whole = (rounded * 0.1) | 0;
      const dec = rounded - whole * 10;
      if (whole >= 100) {
        const hi = (whole * 0.01) | 0;
        const lo = whole - hi * 100;
        if (hi >= 10) {
          buf[pos] = DIGIT_HI[hi]!;
          buf[pos + 1] = DIGIT_LO[hi]!;
          buf[pos + 2] = DIGIT_HI[lo]!;
          buf[pos + 3] = DIGIT_LO[lo]!;
          buf[pos + 4] = ASCII_DOT;
          buf[pos + 5] = ASCII_ZERO + dec;
          return pos + 6;
        }
        buf[pos] = ASCII_ZERO + hi;
        buf[pos + 1] = DIGIT_HI[lo]!;
        buf[pos + 2] = DIGIT_LO[lo]!;
        buf[pos + 3] = ASCII_DOT;
        buf[pos + 4] = ASCII_ZERO + dec;
        return pos + 5;
      }
      if (whole >= 10) {
        buf[pos] = DIGIT_HI[whole]!;
        buf[pos + 1] = DIGIT_LO[whole]!;
        buf[pos + 2] = ASCII_DOT;
        buf[pos + 3] = ASCII_ZERO + dec;
        return pos + 4;
      }
      buf[pos] = ASCII_ZERO + whole;
      buf[pos + 1] = ASCII_DOT;
      buf[pos + 2] = ASCII_ZERO + dec;
      return pos + 3;
    }
  }
  const fallback = value.toFixed(1);
  for (let i = 0; i < fallback.length; i++) {
    buf[pos++] = fallback.charCodeAt(i);
  }
  return pos;
}

export function decodeAscii(buf: Uint8Array, length: number): string {
  const decoder = getAsciiDecoder();
  if (decoder !== null) {
    return decoder.decode(buf.subarray(0, length));
  }
  // Safe chunked fallback for environments without TextDecoder.
  const CHUNK = 8192;
  const parts: string[] = [];
  for (let offset = 0; offset < length; offset += CHUNK) {
    const end = offset + CHUNK < length ? offset + CHUNK : length;
    parts.push(String.fromCharCode(...buf.subarray(offset, end)));
  }
  return parts.join("");
}
