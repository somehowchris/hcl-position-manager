/**
 * Plain-language humanizers for EVM evidence and backend identifiers (ADR-026 copy rules).
 *
 * - `type(uint256).max` / `2^256 - 1` / `0xff…ff` render as "Unlimited (2²⁵⁶ − 1)" so the
 *   amount that makes an approval dangerous is never hidden behind a 78-digit integer.
 * - Decoded call strings (`USDC.approve(spender=0x…, amount=…)`) split into argument rows at
 *   top-level commas, so wrapped evidence stays readable without horizontal scroll.
 * - snake_case backend identifiers become sentence-case labels with known acronyms kept intact.
 */

export const UINT256_MAX_DECIMAL =
  "115792089237316195423570985008687907853269984665640564039457584007913129639935";

const UINT256_MAX_HEX = `0x${"f".repeat(64)}`;
const UINT256_MAX_HEX_UPPER = `0x${"F".repeat(64)}`;
const UINT256_MAX_HEX_UPPER_X = `0X${"F".repeat(64)}`;

function isAsciiTrimWhitespace(code: number): boolean {
  return code === 32 || (code >= 9 && code <= 13);
}

function isUint256MaxSlow(raw: string): boolean {
  const v = raw.trim().replace(/[_,’' ]/g, "").toLowerCase();
  return (
    v === UINT256_MAX_DECIMAL ||
    v === UINT256_MAX_HEX ||
    v === "type(uint256).max" ||
    v === "uint256.max" ||
    v === "2^256-1" ||
    v === "2**256-1" ||
    v === "max_uint256"
  );
}

/** Returns true when `raw` denotes the maximum uint256 value in any common spelling. */
export function isUint256Max(raw: string): boolean {
  const rawLen = raw.length;
  if (rawLen < 7) return false;

  let start = 0;
  let end = rawLen;
  let c0 = raw.charCodeAt(0);
  let cEnd = raw.charCodeAt(rawLen - 1);
  if (c0 <= 32 || cEnd <= 32) {
    while (start < end && isAsciiTrimWhitespace(raw.charCodeAt(start))) start += 1;
    while (end > start && isAsciiTrimWhitespace(raw.charCodeAt(end - 1))) end -= 1;
    if (end - start < 7) return false;
    c0 = raw.charCodeAt(start);
    cEnd = raw.charCodeAt(end - 1);
  }

  if (c0 >= 128 || cEnd >= 128) {
    return isUint256MaxSlow(raw);
  }

  const len = end - start;

  // Exact 0x + 64x 'f'/'F' fast path; rejects shorter hex values (addresses/selectors) in O(1).
  if (c0 === 48) {
    if (len < 66) return false;
    if (len === 66) {
      const s = start === 0 && end === rawLen ? raw : raw.slice(start, end);
      if (
        s === UINT256_MAX_HEX ||
        s === UINT256_MAX_HEX_UPPER ||
        s === UINT256_MAX_HEX_UPPER_X
      ) {
        return true;
      }
      const c1 = s.charCodeAt(1);
      if (c1 !== 120 && c1 !== 88) return false;
      for (let i = 2; i < 66; i += 1) {
        const ch = s.charCodeAt(i);
        if (ch !== 102 && ch !== 70) return false;
      }
      return true;
    }
    return isUint256MaxSlow(raw);
  }

  // Exact 78-digit decimal fast path; rejects shorter decimal amounts in O(1).
  if (c0 === 49) {
    if (len < 78) return false;
    if (len === 78) {
      return (start === 0 && end === rawLen ? raw : raw.slice(start, end)) === UINT256_MAX_DECIMAL;
    }
    return isUint256MaxSlow(raw);
  }

  // '2' can only match "2^256-1" / "2**256-1"; reject decimal numbers like "25000000" in O(1).
  if (c0 === 50) {
    const c1 = raw.charCodeAt(start + 1);
    if (c1 >= 48 && c1 <= 57) return false;
    return isUint256MaxSlow(raw);
  }

  if (c0 === 116 && len === 17 && start === 0 && end === rawLen && raw === "type(uint256).max") {
    return true;
  }

  // Named spellings ('t'/'T' -> type(uint256).max, 'u'/'U' -> uint256.max) or leading strippables.
  if (
    c0 === 84 ||
    c0 === 116 ||
    c0 === 85 ||
    c0 === 117 ||
    c0 === 95 ||
    c0 === 44 ||
    c0 === 39
  ) {
    return isUint256MaxSlow(raw);
  }

  return false;
}

/** Human label for the maximum uint256 allowance. */
export const UNLIMITED_UINT256_LABEL = "Unlimited (2²⁵⁶ − 1)";

/**
 * Replaces every spelling of uint256.max inside free text with the plain-language label.
 * Long digit runs that equal 2²⁵⁶−1 (with or without grouping) are also caught.
 */
export function humanizeUint256Max(text: string, label: string = UNLIMITED_UINT256_LABEL): string {
  // Fast ASCII rejection path: none of the 4 uint256.max spellings can match unless the text
  // contains "256", "0x", or a >=77-char run containing '1'.
  const has256 = text.includes("256");
  const hasHex = text.includes("0x");
  const hasLongDecimal = text.length >= 77 && text.includes("1");
  if (!has256 && !hasHex && !hasLongDecimal) {
    return text;
  }
  let out = text;
  if (has256) {
    out = out
      .replace(/type\(uint256\)\.max/gi, label)
      .replace(/2\s*(?:\^|\*\*)\s*256\s*-\s*1/g, label);
  }
  if (hasHex) {
    out = out.replace(/0x[fF]{64}\b/g, label);
  }
  if (hasLongDecimal) {
    out = out.replace(/\b1[0-9_,’' ]{76,110}\b/g, (match) => (isUint256Max(match) ? label : match));
  }
  return out;
}

export interface DecodedCallParts {
  readonly fn: string;
  readonly args: readonly { readonly key: string | null; readonly value: string }[];
  readonly trailing: string;
}

function isIdentStart(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
}

function isIdentContinue(code: number): boolean {
  return (
    isIdentStart(code) ||
    (code >= 48 && code <= 57) ||
    code === 46
  );
}

function isAsciiWord(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57);
}

function parseCallArgSlice(
  text: string,
  rawStart: number,
  rawEnd: number,
): { readonly key: string | null; readonly value: string } {
  let start = rawStart;
  let end = rawEnd;
  while (start < end && text.charCodeAt(start) <= 32) start += 1;
  while (end > start && text.charCodeAt(end - 1) <= 32) end -= 1;

  // Find first '=' (61) or ':' (58), validating an identifier key prefix in one scan (zero regex).
  let sep = -1;
  for (let i = start; i < end; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 61 || code === 58) {
      sep = i;
      break;
    }
  }
  if (sep > start) {
    let keyEnd = sep;
    while (keyEnd > start && text.charCodeAt(keyEnd - 1) <= 32) {
      keyEnd -= 1;
    }
    if (keyEnd > start && isIdentStart(text.charCodeAt(start))) {
      let valid = true;
      for (let i = start + 1; i < keyEnd; i += 1) {
        if (!isIdentContinue(text.charCodeAt(i))) {
          valid = false;
          break;
        }
      }
      if (valid) {
        let valStart = sep + 1;
        while (valStart < end && text.charCodeAt(valStart) <= 32) valStart += 1;
        return {
          key: text.slice(start, keyEnd),
          value: text.slice(valStart, end),
        };
      }
    }
  }
  return { key: null, value: text.slice(start, end) };
}

/**
 * Splits `Target.method(a=1, b=f(x, y))` into its function head and top-level arguments.
 * Returns `null` if the text is not a recognizable call expression.
 */
export function splitDecodedCall(raw: string): DecodedCallParts | null {
  const text = raw.trim();
  const open = text.indexOf("(");
  if (open <= 0) return null;
  const len = text.length;
  const hasQuote = text.indexOf('"') !== -1 || text.indexOf("'") !== -1;

  // Single-pass scan from `open`: simultaneously locate the matching closing `)` and slice args.
  const args: { readonly key: string | null; readonly value: string }[] = [];
  let depth = 0;
  let close = -1;
  let start = open + 1;

  if (!hasQuote) {
    for (let i = open; i < len; i += 1) {
      const code = text.charCodeAt(i);
      if (code === 40 || code === 91 || code === 123) {
        depth += 1;
      } else if (code === 41 || code === 93 || code === 125) {
        depth -= 1;
        if (depth === 0) {
          close = i;
          break;
        }
      } else if (code === 44 && depth === 1) {
        args.push(parseCallArgSlice(text, start, i));
        start = i + 1;
      }
    }
  } else {
    let quote = 0;
    for (let i = open; i < len; i += 1) {
      const code = text.charCodeAt(i);
      if (quote !== 0) {
        if (code === 92) {
          i += 1;
        } else if (code === quote) {
          quote = 0;
        }
        continue;
      }
      if (code === 34 || (code === 39 && (i === start || i === open || !isAsciiWord(text.charCodeAt(i - 1))))) {
        quote = code;
        continue;
      }
      if (code === 40 || code === 91 || code === 123) {
        depth += 1;
      } else if (code === 41 || code === 93 || code === 125) {
        depth -= 1;
        if (depth === 0) {
          close = i;
          break;
        }
      } else if (code === 44 && depth === 1) {
        args.push(parseCallArgSlice(text, start, i));
        start = i + 1;
      }
    }
  }

  if (close < 0) return null;
  let tailStart = start;
  let tailEnd = close;
  while (tailStart < tailEnd && text.charCodeAt(tailStart) <= 32) tailStart += 1;
  while (tailEnd > tailStart && text.charCodeAt(tailEnd - 1) <= 32) tailEnd -= 1;
  if (tailStart < tailEnd) {
    args.push(parseCallArgSlice(text, tailStart, tailEnd));
  }
  const fn = text.slice(0, open).trim();
  const trailing = close + 1 < len ? text.slice(close + 1).trim() : "";
  return { fn, args, trailing };
}

const ACRONYMS: Record<string, string | undefined> = Object.assign(Object.create(null), {
  amm: "AMM",
  apy: "APY",
  clmm: "CLMM",
  clm: "CLM",
  erc: "ERC",
  evm: "EVM",
  hf: "HF",
  ltv: "LTV",
  nav: "NAV",
  pt: "PT",
  yt: "YT",
  revm: "REVM",
  rpc: "RPC",
  tvl: "TVL",
  weth: "WETH",
  wsteth: "wstETH",
  usdc: "USDC",
  eth: "ETH",
  dai: "DAI",
  bps: "bps",
  l1: "L1",
  l2: "L2",
  da: "DA",
  v2: "v2",
  v3: "v3",
  v4: "v4",
});

const HUMANIZE_CACHE_MAX = 512;
const humanizeCache = new Map<string, string>();

function isAsciiWordSep(code: number): boolean {
  return code === 95 || code === 45 || code === 32 || (code >= 9 && code <= 13);
}

function toLowerAscii(code: number): number {
  return code >= 65 && code <= 90 ? code + 32 : code;
}

/**
 * Zero-slice, zero-allocation exact ASCII lookup for the 26 known acronyms (lengths 2, 3, 4, 6).
 * Preserves head-word capitalization for all-lowercase acronyms (`bps`, `v2`, `v3`, `v4`).
 */
function matchKnownAcronym(
  raw: string,
  start: number,
  len: number,
  isFirst: boolean,
): string | undefined {
  if (len === 2) {
    const k = (toLowerAscii(raw.charCodeAt(start)) << 8) | toLowerAscii(raw.charCodeAt(start + 1));
    switch (k) {
      case 0x6866:
        return "HF";
      case 0x7074:
        return "PT";
      case 0x7974:
        return "YT";
      case 0x6c31:
        return "L1";
      case 0x6c32:
        return "L2";
      case 0x6461:
        return "DA";
      case 0x7632:
        return isFirst ? "V2" : "v2";
      case 0x7633:
        return isFirst ? "V3" : "v3";
      case 0x7634:
        return isFirst ? "V4" : "v4";
      default:
        return undefined;
    }
  }
  if (len === 3) {
    const k =
      (toLowerAscii(raw.charCodeAt(start)) << 16) |
      (toLowerAscii(raw.charCodeAt(start + 1)) << 8) |
      toLowerAscii(raw.charCodeAt(start + 2));
    switch (k) {
      case 0x616d6d:
        return "AMM";
      case 0x617079:
        return "APY";
      case 0x636c6d:
        return "CLM";
      case 0x657263:
        return "ERC";
      case 0x65766d:
        return "EVM";
      case 0x6c7476:
        return "LTV";
      case 0x6e6176:
        return "NAV";
      case 0x727063:
        return "RPC";
      case 0x74766c:
        return "TVL";
      case 0x657468:
        return "ETH";
      case 0x646169:
        return "DAI";
      case 0x627073:
        return isFirst ? "Bps" : "bps";
      default:
        return undefined;
    }
  }
  if (len === 4) {
    const k =
      ((toLowerAscii(raw.charCodeAt(start)) << 24) |
        (toLowerAscii(raw.charCodeAt(start + 1)) << 16) |
        (toLowerAscii(raw.charCodeAt(start + 2)) << 8) |
        toLowerAscii(raw.charCodeAt(start + 3))) >>>
      0;
    switch (k) {
      case 0x636c6d6d:
        return "CLMM";
      case 0x7265766d:
        return "REVM";
      case 0x77657468:
        return "WETH";
      case 0x75736463:
        return "USDC";
      default:
        return undefined;
    }
  }
  if (len === 6) {
    if (
      toLowerAscii(raw.charCodeAt(start)) === 0x77 &&
      toLowerAscii(raw.charCodeAt(start + 1)) === 0x73 &&
      toLowerAscii(raw.charCodeAt(start + 2)) === 0x74 &&
      toLowerAscii(raw.charCodeAt(start + 3)) === 0x65 &&
      toLowerAscii(raw.charCodeAt(start + 4)) === 0x74 &&
      toLowerAscii(raw.charCodeAt(start + 5)) === 0x68
    ) {
      return "wstETH";
    }
  }
  return undefined;
}

function humanizeIdentifierSlow(raw: string): string {
  const words = raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((w) => {
      const lower = w.toLowerCase();
      return ACRONYMS[lower] ?? lower;
    });
  if (words.length === 0) return raw;
  const first = words[0] ?? "";
  const head =
    first === first.toLowerCase() ? first.charAt(0).toUpperCase() + first.slice(1) : first;
  return [head, ...words.slice(1)].join(" ");
}

function formatAsciiIdentifierWord(
  raw: string,
  start: number,
  end: number,
  hasUpper: boolean,
  isFirst: boolean,
): string {
  const wLen = end - start;
  if (wLen >= 2 && wLen <= 6) {
    const acronym = matchKnownAcronym(raw, start, wLen, isFirst);
    if (acronym !== undefined) return acronym;
  }
  const lower = hasUpper ? raw.slice(start, end).toLowerCase() : raw.slice(start, end);
  if (isFirst) {
    const c0 = lower.charCodeAt(0);
    if (c0 >= 97 && c0 <= 122) {
      return String.fromCharCode(c0 - 32) + lower.slice(1);
    }
  }
  return lower;
}

function humanizeIdentifierAscii(raw: string): string {
  const len = raw.length;
  let out = "";
  let wordCount = 0;
  let wordStart = -1;
  let hasUpper = false;
  let prev = 0;

  for (let i = 0; i < len; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 128) {
      return humanizeIdentifierSlow(raw);
    }
    if (isAsciiWordSep(code)) {
      if (wordStart !== -1) {
        const formatted = formatAsciiIdentifierWord(raw, wordStart, i, hasUpper, wordCount === 0);
        out = wordCount === 0 ? formatted : `${out} ${formatted}`;
        wordCount += 1;
        wordStart = -1;
        hasUpper = false;
      }
      prev = code;
      continue;
    }

    const isUpper = code >= 65 && code <= 90;
    if (wordStart === -1) {
      wordStart = i;
      hasUpper = isUpper;
    } else if (
      isUpper &&
      ((prev >= 97 && prev <= 122) || (prev >= 48 && prev <= 57))
    ) {
      // Split camelCase boundary `([a-z0-9])([A-Z])`.
      const formatted = formatAsciiIdentifierWord(raw, wordStart, i, hasUpper, wordCount === 0);
      out = wordCount === 0 ? formatted : `${out} ${formatted}`;
      wordCount += 1;
      wordStart = i;
      hasUpper = true;
    } else if (isUpper) {
      hasUpper = true;
    }
    prev = code;
  }

  if (wordStart !== -1) {
    const formatted = formatAsciiIdentifierWord(raw, wordStart, len, hasUpper, wordCount === 0);
    out = wordCount === 0 ? formatted : `${out} ${formatted}`;
    wordCount += 1;
  }

  return wordCount === 0 ? raw : out;
}

/** `clmm_narrow_tick_band` → "CLMM narrow tick band"; `onchain_weth` → "Onchain WETH". */
export function humanizeIdentifier(raw: string): string {
  const cached = humanizeCache.get(raw);
  if (cached !== undefined) return cached;
  const out = humanizeIdentifierAscii(raw);
  if (humanizeCache.size >= HUMANIZE_CACHE_MAX) {
    const oldest = humanizeCache.keys().next().value;
    if (oldest !== undefined) humanizeCache.delete(oldest);
  }
  humanizeCache.set(raw, out);
  return out;
}

/** English plural helper: `pluralize(1, "receipt")` → "1 receipt", `(3)` → "3 receipts". */
export function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}
