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
  return text
    .replace(/type\(uint256\)\.max/gi, label)
    .replace(/2\s*(?:\^|\*\*)\s*256\s*-\s*1/g, label)
    .replace(/0x[fF]{64}\b/g, label)
    .replace(/\b1[0-9_,’' ]{76,110}\b/g, (match) => (isUint256Max(match) ? label : match));
}

export interface DecodedCallParts {
  readonly fn: string;
  readonly args: readonly { readonly key: string | null; readonly value: string }[];
  readonly trailing: string;
}

/**
 * Splits `Target.method(a=1, b=f(x, y))` into its function head and top-level arguments.
 * Returns `null` if the text is not a recognizable call expression.
 */
export function splitDecodedCall(raw: string): DecodedCallParts | null {
  const text = raw.trim();
  const open = text.indexOf("(");
  if (open <= 0) return null;
  let depth = 0;
  let close = -1;
  for (let i = open; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "(" || ch === "[" || ch === "{") depth += 1;
    else if (ch === ")" || ch === "]" || ch === "}") {
      depth -= 1;
      if (depth === 0) {
        close = i;
        break;
      }
    }
  }
  if (close < 0) return null;
  const fn = text.slice(0, open).trim();
  const inner = text.slice(open + 1, close);
  const trailing = text.slice(close + 1).trim();
  const parts: string[] = [];
  let buf = "";
  depth = 0;
  for (const ch of inner) {
    if (ch === "(" || ch === "[" || ch === "{") depth += 1;
    if (ch === ")" || ch === "]" || ch === "}") depth -= 1;
    if (ch === "," && depth === 0) {
      parts.push(buf.trim());
      buf = "";
    } else {
      buf += ch;
    }
  }
  if (buf.trim()) parts.push(buf.trim());
  const args = parts.map((part) => {
    const eq = part.search(/[=:]/);
    if (eq > 0 && /^[A-Za-z_][\w.]*$/.test(part.slice(0, eq).trim())) {
      return { key: part.slice(0, eq).trim(), value: part.slice(eq + 1).trim() };
    }
    return { key: null, value: part };
  });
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

/** `clmm_narrow_tick_band` → "CLMM narrow tick band"; `onchain_weth` → "Onchain WETH". */
export function humanizeIdentifier(raw: string): string {
  const words = raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((w) => ACRONYMS[w.toLowerCase()] ?? w.toLowerCase());
  if (words.length === 0) return raw;
  const first = words[0] ?? "";
  const head =
    first === first.toLowerCase() ? first.charAt(0).toUpperCase() + first.slice(1) : first;
  return [head, ...words.slice(1)].join(" ");
}

/** English plural helper: `pluralize(1, "receipt")` → "1 receipt", `(3)` → "3 receipts". */
export function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}
