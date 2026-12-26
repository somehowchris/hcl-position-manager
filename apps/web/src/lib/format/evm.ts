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

/** Returns true when `raw` denotes the maximum uint256 value in any common spelling. */
export function isUint256Max(raw: string): boolean {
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

const ACRONYMS: Record<string, string> = {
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
};

const HUMANIZE_CACHE_MAX = 512;
const humanizeCache = new Map<string, string>();

/** `clmm_narrow_tick_band` → "CLMM narrow tick band"; `onchain_weth` → "Onchain WETH". */
export function humanizeIdentifier(raw: string): string {
  const cached = humanizeCache.get(raw);
  if (cached !== undefined) return cached;
  const words = raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((w) => ACRONYMS[w.toLowerCase()] ?? w.toLowerCase());
  let out: string;
  if (words.length === 0) {
    out = raw;
  } else {
    const first = words[0] ?? "";
    const head =
      first === first.toLowerCase() ? first.charAt(0).toUpperCase() + first.slice(1) : first;
    out = [head, ...words.slice(1)].join(" ");
  }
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
