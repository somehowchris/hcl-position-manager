/**
 * Pure TypeScript sans-IO HCL Language Intelligence fallback engine.
 *
 * Used seamlessly when the Rust WASM Web Worker cannot initialize (e.g., Storybook,
 * SSR, restricted sandbox, or offline `.wasm` failure) so `/score` remains 100% functional
 * with zero console errors and zero unsolicited backend HTTP calls.
 */

import type { ProtocolModuleEntry } from "@/lib/api/types";
import type {
  CompletionItemDto,
  CompletionKind,
  DefinitionLocationDto,
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  HclCompletionsResponse,
  HclCursorRequest,
  HclDefinitionResponse,
  HclHoverResponse,
  HoverFactDto,
  HoverInfoDto,
  IntelDiagnosticDto,
  LiveGraphBoundaryDto,
  LiveGraphBundleDto,
  LiveGraphDto,
  LiveGraphEdgeDto,
  LiveGraphNodeDto,
  QuickFixDto,
} from "./types";
import { LineByteIndex, spanFromUtf16 } from "./utf16";

export interface BuiltinMeta {
  readonly name: string;
  readonly signature: string;
  readonly returnType: string;
  readonly summary: string;
}

export const HCL_BUILTINS: readonly BuiltinMeta[] = [
  {
    name: "units",
    signature: "units(decimal_str: string, asset: AssetRef)",
    returnType: "Quantity<AssetId>",
    summary: "Scales an exact decimal string to smallest integer units using asset decimals (zero floats).",
  },
  {
    name: "raw",
    signature: "raw(value: string | uint | Quantity, asset?: AssetRef)",
    returnType: "Uint256 | Quantity<AssetId>",
    summary: "Parses an exact decimal or 0x-hex integer into a U256 or extracts raw base units from a Quantity.",
  },
  {
    name: "bps",
    signature: "bps(value: uint)",
    returnType: "Bps",
    summary: "Constructs a validated basis-point quantity in 0..=10_000.",
  },
  {
    name: "add",
    signature: "add(a: Uint256 | Quantity, b: Uint256 | Quantity)",
    returnType: "Uint256 | Quantity",
    summary: "Checked 256-bit addition enforcing identical AssetId across Quantity operands.",
  },
  {
    name: "sub",
    signature: "sub(a: Uint256 | Quantity, b: Uint256 | Quantity)",
    returnType: "Uint256 | Quantity",
    summary: "Checked 256-bit subtraction failing closed on underflow or mismatched AssetId.",
  },
  {
    name: "mul_div_down",
    signature: "mul_div_down(a: Uint256 | Quantity, b: Uint256, denom: Uint256)",
    returnType: "Uint256 | Quantity",
    summary: "Full-precision 512-bit floor(a * b / denom) backed by hpm-kernel.",
  },
  {
    name: "mul_div_up",
    signature: "mul_div_up(a: Uint256 | Quantity, b: Uint256, denom: Uint256)",
    returnType: "Uint256 | Quantity",
    summary: "Full-precision 512-bit ceil(a * b / denom) backed by hpm-kernel.",
  },
  {
    name: "apply_bps_down",
    signature: "apply_bps_down(amount: Uint256 | Quantity, rate: Bps)",
    returnType: "Uint256 | Quantity",
    summary: "Applies a basis-point multiplier rounded down (floor(amount * bps / 10_000)).",
  },
  {
    name: "apply_bps_up",
    signature: "apply_bps_up(amount: Uint256 | Quantity, rate: Bps)",
    returnType: "Uint256 | Quantity",
    summary: "Applies a basis-point multiplier rounded up (ceil(amount * bps / 10_000)).",
  },
  {
    name: "min",
    signature: "min(a: Uint256 | Quantity, b: Uint256 | Quantity)",
    returnType: "Uint256 | Quantity",
    summary: "Returns the smaller operand while enforcing identical AssetId on Quantity values.",
  },
  {
    name: "max",
    signature: "max(a: Uint256 | Quantity, b: Uint256 | Quantity)",
    returnType: "Uint256 | Quantity",
    summary: "Returns the larger operand while enforcing identical AssetId on Quantity values.",
  },
  {
    name: "address",
    signature: "address(hex_str: string)",
    returnType: "Address",
    summary: "Parses and validates a 0x-prefixed 40-hex EIP-55 checksummed EVM address.",
  },
  {
    name: "bytes",
    signature: "bytes(hex_str: string)",
    returnType: "Bytes",
    summary: "Parses an even-length 0x-prefixed hex byte string.",
  },
  {
    name: "bytes32",
    signature: "bytes32(hex_str: string)",
    returnType: "Bytes32",
    summary: "Parses a fixed 32-byte 0x-prefixed hex word (codehash, pool id, or salt).",
  },
  {
    name: "tick",
    signature: "tick(value: int)",
    returnType: "Tick",
    summary: "Validates a Uniswap v3 / Slipstream CLMM tick within -887_272..=887_272.",
  },
  {
    name: "isqrt",
    signature: "isqrt(value: Uint256)",
    returnType: "Uint256",
    summary: "Exact integer floor square root of a 256-bit unsigned integer.",
  },
  {
    name: "compound_apy_bps",
    signature: "compound_apy_bps(principal, gross_apr_bps, swap_fee_bps, gas_cost_per_harvest, compounds_per_year)",
    returnType: "Uint256",
    summary: "Integer-exact net effective APY in basis points after swap fee and per-harvest gas drag.",
  },
  {
    name: "optimal_compound_cadence",
    signature: "optimal_compound_cadence(principal, gross_apr_bps, swap_fee_bps, gas_cost_per_harvest)",
    returnType: "Map",
    summary: "Computes net-yield-maximizing annual compounding cadence in integer math.",
  },
  {
    name: "plan_compound_sweep",
    signature: "plan_compound_sweep(reward_pool, marginal_deposit_gas, max_fee_drag_bps, max_recipients, strategy_mode, legs)",
    returnType: "Map",
    summary: "Allocates claimed reward proceeds across target legs using exact integer sweep modes.",
  },
];

const BLOCK_ATTRS: Readonly<Record<string, readonly string[]>> = {
  workspace: [
    "schema_version",
    "default_backend",
    "async_strategy",
    "base_currency",
    "owner",
    "mandate",
  ],
  module: ["source", "version", "sha256", "params"],
  input: ["type", "default", "description"],
  variable: ["type", "default", "description"],
  locals: [],
  asset: ["chain", "native", "address", "decimals", "symbol", "receipt_standard"],
  contract: [
    "chain",
    "address",
    "abi_json",
    "abi_file",
    "abi_sha256",
    "codehash",
    "proxy_mode",
    "proxy_kind",
    "expected_impl_codehash",
    "expected_delegate_codehash",
    "runtime_bytecode",
    "runtime_bytecode_file",
    "signatures",
    "allow_raw_calldata",
    "verified_hash",
    "registry_ref",
    "registry_id",
  ],
  protocol: [
    "archetype",
    "chains",
    "receipt_standard",
    "yield_kinds",
    "depends_on",
    "requires_fungible_input",
    "display_name",
    "version",
  ],
  position: [
    "parent",
    "chain",
    "owner",
    "protocol",
    "underlying_proto",
    "base_currency",
    "layer_kind",
    "receipt_standard",
    "receipt_asset",
    "pool_address",
    "pool_id",
    "yield_sources",
    "incentives",
    "market",
  ],
  use: ["template", "params", "depends_on", "for_each", "chain"],
  action: [
    "kind",
    "template",
    "chain",
    "dest_chain",
    "destination_chain",
    "protocol",
    "position",
    "asset",
    "amount",
    "min_amount_out",
    "recipient",
    "call",
    "value",
    "params",
    "depends_on",
    "target",
  ],
  call: ["chain", "call", "value", "depends_on", "target", "position", "asset"],
  read: ["chain", "call", "max_staleness_blocks", "snapshot_id", "depends_on"],
  guard: [
    "chain",
    "condition",
    "target",
    "asset",
    "min_balance",
    "min_amount_out",
    "max_slippage_bps",
    "reason",
    "depends_on",
    "position",
  ],
  risk_mandate: [
    "chains",
    "protocols",
    "max_slippage_bps",
    "max_drain_bps",
    "mode",
    "borrow",
    "allow_raw_calldata",
    "allow_metamorphic",
  ],
  output: ["value", "base_currency", "description"],
  template: [],
  strategy: ["schema_version", "default_backend", "async_strategy", "base_currency", "owner"],
  account: ["kind", "address", "submitter", "chains", "gas_reserve", "reserves"],
  policy: ["version", "risk_mandate"],
};

const TOP_LEVEL_BLOCKS = Object.keys(BLOCK_ATTRS);

const BLOCK_ATTR_SETS: Readonly<Record<string, ReadonlySet<string>>> = Object.fromEntries(
  Object.entries(BLOCK_ATTRS).map(([k, v]) => [k, new Set(v)]),
);

const ENUM_VALUES: Readonly<Record<string, readonly string[]>> = {
  chain: ["mainnet", "base", "optimism", "arbitrum"],
  dest_chain: ["mainnet", "base", "optimism", "arbitrum"],
  destination_chain: ["mainnet", "base", "optimism", "arbitrum"],
  default_backend: ["multicall3", "weiroll", "makina", "raw_calldata"],
  async_strategy: ["parallel_pre_async", "sequential_source_first"],
  layer_kind: [
    "funding_root",
    "wrapped_native",
    "lending_supply",
    "lending_borrow",
    "vault_deposit",
    "lp_pool",
    "clmm_lp",
    "staking",
    "restaking",
    "yield_token",
    "bridge_transit",
  ],
  receipt_standard: ["native", "erc20", "erc4626", "erc721", "erc1155", "debt", "custom"],
};

const ENUM_VALUE_SETS: Readonly<Record<string, ReadonlySet<string>>> = Object.fromEntries(
  Object.entries(ENUM_VALUES).map(([k, v]) => [k, new Set(v)]),
);

interface TemplateSpec {
  readonly name: string;
  readonly moduleId: string;
  readonly summary: string;
  readonly params: readonly { readonly key: string; readonly detail: string }[];
  readonly kind: LiveGraphNodeDto["kind"];
  readonly category: LiveGraphNodeDto["category"];
  readonly defaultChain?: string;
}

const KNOWN_TEMPLATES: readonly TemplateSpec[] = [
  {
    name: "weth.position",
    moduleId: "weth",
    summary: "Declares a wrapped WETH9 receipt position linked to a native funding root.",
    params: [
      { key: "parent", detail: "position.<root>" },
      { key: "chain", detail: '"base" | "mainnet" | "optimism" | "arbitrum"' },
      { key: "wrapped_asset", detail: "asset.<weth>" },
      { key: "base_currency", detail: "asset.<usdc>" },
    ],
    kind: "position",
    category: "position",
  },
  {
    name: "weth.wrap_base",
    moduleId: "weth",
    summary: "Deposits native ETH into Base WETH9 (0x4200…0006).",
    params: [{ key: "amount", detail: "uint256 wei" }],
    kind: "deposit",
    category: "action",
    defaultChain: "base",
  },
  {
    name: "weth.unwrap_base",
    moduleId: "weth",
    summary: "Withdraws Base WETH9 back to native ETH.",
    params: [{ key: "amount", detail: "uint256 wei" }],
    kind: "withdraw",
    category: "action",
    defaultChain: "base",
  },
  {
    name: "weth.wrap_and_transfer_base",
    moduleId: "weth",
    summary: "Wraps native ETH into Base WETH9 and transfers to recipient.",
    params: [
      { key: "amount", detail: "uint256 wei" },
      { key: "recipient", detail: "EIP-55 address" },
    ],
    kind: "deposit",
    category: "action",
    defaultChain: "base",
  },
  {
    name: "weth.wrap_mainnet",
    moduleId: "weth",
    summary: "Deposits native ETH into Ethereum Mainnet WETH9.",
    params: [{ key: "amount", detail: "uint256 wei" }],
    kind: "deposit",
    category: "action",
    defaultChain: "mainnet",
  },
  {
    name: "weth.unwrap_mainnet",
    moduleId: "weth",
    summary: "Withdraws Ethereum Mainnet WETH9 back to native ETH.",
    params: [{ key: "amount", detail: "uint256 wei" }],
    kind: "withdraw",
    category: "action",
    defaultChain: "mainnet",
  },
  {
    name: "beefy_clm.position",
    moduleId: "beefy_clm",
    summary: "Declares a Beefy CLM concentrated liquidity vault position.",
    params: [
      { key: "parent", detail: "position.<parent>" },
      { key: "chain", detail: '"base" | "arbitrum" | "optimism"' },
      { key: "vault_asset", detail: "asset.<vault>" },
      { key: "base_currency", detail: "asset.<usdc>" },
    ],
    kind: "position",
    category: "position",
  },
  {
    name: "beefy_clm.deposit",
    moduleId: "beefy_clm",
    summary: "Deposits paired liquidity into a Beefy CLM vault.",
    params: [
      { key: "amount0", detail: "uint256" },
      { key: "amount1", detail: "uint256" },
      { key: "min_shares", detail: "uint256" },
    ],
    kind: "deposit",
    category: "action",
  },
  {
    name: "stargate.bridge",
    moduleId: "stargate",
    summary: "Cross-chain Stargate bridge transfer creating an async wave boundary.",
    params: [
      { key: "source_chain", detail: "chain" },
      { key: "dest_chain", detail: "chain" },
      { key: "asset", detail: "asset.<ref>" },
      { key: "amount", detail: "uint256" },
    ],
    kind: "bridge",
    category: "bridge",
  },
  {
    name: "aave_v3.supply",
    moduleId: "aave_v3",
    summary: "Supplies collateral asset to Aave v3 Pool.",
    params: [
      { key: "asset", detail: "asset.<ref>" },
      { key: "amount", detail: "uint256" },
    ],
    kind: "deposit",
    category: "action",
  },
  {
    name: "morpho.supply",
    moduleId: "morpho",
    summary: "Supplies asset to a Morpho Blue market or MetaMorpho vault.",
    params: [
      { key: "asset", detail: "asset.<ref>" },
      { key: "amount", detail: "uint256" },
    ],
    kind: "deposit",
    category: "action",
  },
];

const KNOWN_TEMPLATES_BY_NAME: ReadonlyMap<string, TemplateSpec> = new Map(
  KNOWN_TEMPLATES.map((t) => [t.name, t]),
);

const BODY_REF_RE = /\b(asset|position|action|use|read|call)\.([a-zA-Z_][a-zA-Z0-9_]*)\b/g;
const UNRESOLVED_REF_RE = /\b(asset|position)\.([a-zA-Z_][a-zA-Z0-9_]*)\b/g;
const BRIDGE_NAME_RE = /bridge|stargate|cctp|across|layerzero/i;
const CHAIN_SUFFIX_RE = /_(base|mainnet|optimism|arbitrum)$/i;
const DIGITS_ONLY_RE = /^\d+$/;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

const MAX_LEVENSHTEIN_LEN = 64;
const MAX_SCALED_DECIMALS = 77;

const CH_TAB = 0x09;
const CH_LF = 0x0a;
const CH_VT = 0x0b;
const CH_FF = 0x0c;
const CH_CR = 0x0d;
const CH_SPACE = 0x20;
const CH_QUOTE = 0x22;
const CH_HASH = 0x23;
const CH_LPAREN = 0x28;
const CH_RPAREN = 0x29;
const CH_STAR = 0x2a;
const CH_MINUS = 0x2d;
const CH_DOT = 0x2e;
const CH_SLASH = 0x2f;
const CH_EQ = 0x3d;
const CH_LBRACKET = 0x5b;
const CH_BACKSLASH = 0x5c;
const CH_RBRACKET = 0x5d;
const CH_UNDERSCORE = 0x5f;
const CH_LBRACE = 0x7b;
const CH_RBRACE = 0x7d;
const MASK_NON_ASCII = 0x80;

function isIdentStartCode(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === CH_UNDERSCORE;
}

function isIdentContCode(c: number): boolean {
  return (
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    (c >= 0x30 && c <= 0x39) ||
    c === CH_UNDERSCORE ||
    c === CH_MINUS
  );
}

function isTokenCharCode(c: number): boolean {
  return (
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    (c >= 0x30 && c <= 0x39) ||
    c === CH_UNDERSCORE ||
    c === CH_DOT
  );
}

function isAsciiWsCode(c: number): boolean {
  return (
    c === CH_SPACE ||
    c === CH_TAB ||
    c === CH_LF ||
    c === CH_CR ||
    c === CH_FF ||
    c === CH_VT
  );
}

function isUnicodeWsCode(c: number): boolean {
  return (
    c === 0x00a0 ||
    c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c === 0x2028 ||
    c === 0x2029 ||
    c === 0x202f ||
    c === 0x205f ||
    c === 0x3000 ||
    c === 0xfeff
  );
}

interface ParsedAttr {
  readonly key: string;
  readonly keyStart: number;
  readonly keyEnd: number;
  readonly rawValue: string;
  readonly valueStart: number;
  readonly valueEnd: number;
  readonly stringValue: string | null;
}

interface ParsedBlock {
  readonly kind: string;
  readonly kindStart: number;
  readonly kindEnd: number;
  readonly label: string | null;
  readonly labelStart: number;
  readonly labelEnd: number;
  readonly start: number;
  readonly bodyStart: number;
  readonly bodyEnd: number;
  readonly end: number;
  readonly attrs: readonly ParsedAttr[];
  readonly paramsAttrs: readonly ParsedAttr[];
}

/** Exact UTF-16 edit distance up to limit. Larger distances only need to exceed it. */
function levenshtein(a: string, b: string, limit: number, row: Uint8Array): number {
  if (limit === 0) return a === b ? 0 : 1;

  // Equal ends cost no edits. Keep offsets to avoid allocating substrings.
  let start = 0;
  let m = a.length;
  let n = b.length;
  while (start < m && start < n && a.charCodeAt(start) === b.charCodeAt(start)) start++;
  while (m > start && n > start && a.charCodeAt(m - 1) === b.charCodeAt(n - 1)) {
    m--;
    n--;
  }
  m -= start;
  n -= start;
  if (m === 0 || n === 0) return m + n;

  // Outside |i - j| <= limit, the length difference alone rules out a match.
  // Initialize the whole row so newly reached right edges already exceed limit.
  const miss = limit + 1;
  for (let j = 0; j <= n; j++) row[j] = j;
  for (let i = 1; i <= m; i++) {
    const from = Math.max(1, i - limit);
    const to = Math.min(n, i + limit);
    let diagonal = row[from - 1]!;
    row[from - 1] = from === 1 ? i : miss;
    let rowMin = miss;
    const code = a.charCodeAt(start + i - 1);
    for (let j = from; j <= to; j++) {
      const above = row[j]!;
      const cost = code === b.charCodeAt(start + j - 1) ? 0 : 1;
      const value = Math.min(above + 1, row[j - 1]! + 1, diagonal + cost);
      row[j] = value;
      diagonal = above;
      rowMin = Math.min(rowMin, value);
    }
    if (rowMin > limit) return miss;
  }
  return row[n]!;
}

function findClosest(target: string, candidates: readonly string[], maxDist = 2): string | null {
  if (target.length > MAX_LEVENSHTEIN_LEN) {
    return null;
  }
  let best: string | null = null;
  let bestDist = maxDist + 1;
  const row = new Uint8Array(MAX_LEVENSHTEIN_LEN + 1);
  for (const cand of candidates) {
    // Ties keep the first candidate, so only look for strict improvements.
    if (cand.length > MAX_LEVENSHTEIN_LEN || Math.abs(target.length - cand.length) >= bestDist) {
      continue;
    }
    const d = levenshtein(target, cand, bestDist - 1, row);
    if (d === 0) return cand;
    if (d < bestDist) {
      bestDist = d;
      best = cand;
    }
  }
  return best;
}

function unquote(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1);
  }
  return null;
}

/**
 * Strips comments and scans balanced delimiters into a flat `Uint8Array` structural mask,
 * collecting syntax diagnostics via `lineIndex` in O(N + D log L).
 */
function scanSyntaxAndBlocks(
  source: string,
  lineIndex?: LineByteIndex,
): {
  readonly blocks: readonly ParsedBlock[];
  readonly syntaxDiagnostics: readonly IntelDiagnosticDto[];
} {
  const syntaxDiagnostics: IntelDiagnosticDto[] = [];
  const collectDiags = lineIndex !== undefined;
  const stackCh: number[] = [];
  const stackPos: number[] = [];

  const len = source.length;
  // Flat byte mask: comments -> 0x20 (newlines preserved as 0x0a), string interiors -> 0x5f ('_'),
  // non-ASCII whitespace -> 0x20, other non-ASCII -> 0x80, ASCII code chars preserved verbatim.
  const mask = new Uint8Array(len);
  let i = 0;
  let diagIdx = 0;

  while (i < len) {
    const c = source.charCodeAt(i);
    const next = i + 1 < len ? source.charCodeAt(i + 1) : 0;

    // Line comments (# or //)
    if (c === CH_HASH || (c === CH_SLASH && next === CH_SLASH)) {
      while (i < len && source.charCodeAt(i) !== CH_LF) {
        mask[i] = CH_SPACE;
        i += 1;
      }
      if (i < len) {
        mask[i] = CH_LF;
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (c === CH_SLASH && next === CH_STAR) {
      const start = i;
      mask[i] = CH_SPACE;
      mask[i + 1] = CH_SPACE;
      i += 2;
      let closed = false;
      while (i < len) {
        const bc = source.charCodeAt(i);
        if (bc === CH_STAR && i + 1 < len && source.charCodeAt(i + 1) === CH_SLASH) {
          mask[i] = CH_SPACE;
          mask[i + 1] = CH_SPACE;
          i += 2;
          closed = true;
          break;
        }
        mask[i] = bc === CH_LF ? CH_LF : CH_SPACE;
        i += 1;
      }
      if (!closed && collectDiags) {
        const span = lineIndex.spanFromUtf16(start, Math.min(start + 2, len));
        syntaxDiagnostics.push({
          id: `E0001:${span.line}:${span.col}:${diagIdx++}`,
          code: "E0001",
          hpm_code: "HPM-E0001",
          severity: "error",
          span,
          message: "Unterminated block comment `/*`.",
          help: "Close the block comment with `*/`.",
          quick_fixes: [
            {
              title: "Close block comment with `*/`",
              applicability: "machine_applicable",
              edits: [{ span: lineIndex.spanFromUtf16(len, len), replacement: " */" }],
            },
          ],
        });
      }
      continue;
    }

    // String literal "..."
    if (c === CH_QUOTE) {
      const start = i;
      mask[i] = CH_QUOTE;
      i += 1;
      let escaped = false;
      let closed = false;
      while (i < len) {
        const sc = source.charCodeAt(i);
        if (sc === CH_LF) {
          break;
        }
        if (escaped) {
          mask[i] = CH_UNDERSCORE;
          escaped = false;
          i += 1;
          continue;
        }
        if (sc === CH_BACKSLASH) {
          mask[i] = CH_UNDERSCORE;
          escaped = true;
          i += 1;
          continue;
        }
        if (sc === CH_QUOTE) {
          mask[i] = CH_QUOTE;
          i += 1;
          closed = true;
          break;
        }
        mask[i] = CH_UNDERSCORE;
        i += 1;
      }
      if (!closed && collectDiags) {
        const endPos = i;
        const span = lineIndex.spanFromUtf16(start, Math.max(start + 1, endPos));
        syntaxDiagnostics.push({
          id: `E0001:${span.line}:${span.col}:${diagIdx++}`,
          code: "E0001",
          hpm_code: "HPM-E0001",
          severity: "error",
          span,
          message: "Unterminated string literal.",
          help: 'Add a closing double quote `"` before the end of the line.',
          quick_fixes: [
            {
              title: 'Close string literal with `"`',
              applicability: "machine_applicable",
              edits: [{ span: lineIndex.spanFromUtf16(endPos, endPos), replacement: '"' }],
            },
          ],
        });
      }
      continue;
    }

    if (c <= 0x7f) {
      mask[i] = c;
      if (collectDiags) {
        if (c === CH_LBRACE || c === CH_LPAREN || c === CH_LBRACKET) {
          stackCh.push(c);
          stackPos.push(i);
        } else if (c === CH_RBRACE || c === CH_RPAREN || c === CH_RBRACKET) {
          const expected =
            c === CH_RBRACE ? CH_LBRACE : c === CH_RPAREN ? CH_LPAREN : CH_LBRACKET;
          const topIdx = stackCh.length - 1;
          if (topIdx >= 0 && stackCh[topIdx] === expected) {
            stackCh.pop();
            stackPos.pop();
          } else {
            const ch = c === CH_RBRACE ? "}" : c === CH_RPAREN ? ")" : "]";
            const span = lineIndex.spanFromUtf16(i, i + 1);
            syntaxDiagnostics.push({
              id: `E0001:${span.line}:${span.col}:${diagIdx++}`,
              code: "E0001",
              hpm_code: "HPM-E0001",
              severity: "error",
              span,
              message: `Unexpected closing delimiter \`${ch}\`.`,
              help: `Remove the extra \`${ch}\` or add a matching opening delimiter.`,
              quick_fixes: [
                {
                  title: `Remove unexpected \`${ch}\``,
                  applicability: "maybe_incorrect",
                  edits: [{ span, replacement: "" }],
                },
              ],
            });
          }
        }
      }
    } else {
      mask[i] = isUnicodeWsCode(c) ? CH_SPACE : MASK_NON_ASCII;
    }
    i += 1;
  }

  if (collectDiags) {
    for (let s = stackCh.length - 1; s >= 0; s--) {
      const openCode = stackCh[s];
      const openPos = stackPos[s];
      if (openCode === undefined || openPos === undefined) continue;
      const openCh = openCode === CH_LBRACE ? "{" : openCode === CH_LPAREN ? "(" : "[";
      const closer = openCode === CH_LBRACE ? "}" : openCode === CH_LPAREN ? ")" : "]";
      const span = lineIndex.spanFromUtf16(openPos, openPos + 1);
      syntaxDiagnostics.push({
        id: `E0001:${span.line}:${span.col}:${diagIdx++}`,
        code: "E0001",
        hpm_code: "HPM-E0001",
        severity: "error",
        span,
        message: `Unclosed delimiter \`${openCh}\` — expected matching \`${closer}\`.`,
        help: `Insert \`${closer}\` to close the block or expression.`,
        quick_fixes: [
          {
            title: `Insert missing \`${closer}\``,
            applicability: "machine_applicable",
            edits: [
              {
                span: lineIndex.spanFromUtf16(len, len),
                replacement: `\n${closer}`,
              },
            ],
          },
        ],
      });
    }
  }

  const blocks = parseTopLevelBlocks(source, mask);
  return { blocks, syntaxDiagnostics };
}

function parseAttrsInRange(
  source: string,
  mask: Uint8Array,
  start: number,
  end: number,
): readonly ParsedAttr[] {
  const attrs: ParsedAttr[] = [];
  let pos = start;
  let depth = 0;

  while (pos < end) {
    const c = mask[pos] ?? 0;
    if (c === CH_LBRACE || c === CH_LPAREN || c === CH_LBRACKET) {
      depth += 1;
      pos += 1;
      continue;
    }
    if (c === CH_RBRACE || c === CH_RPAREN || c === CH_RBRACKET) {
      depth = depth > 0 ? depth - 1 : 0;
      pos += 1;
      continue;
    }
    if (depth === 0 && isIdentStartCode(c)) {
      const keyStart = pos;
      pos += 1;
      while (pos < end && isIdentContCode(mask[pos] ?? 0)) pos += 1;
      const keyEnd = pos;
      const key = source.slice(keyStart, keyEnd);

      let probe = pos;
      while (probe < end) {
        const pc = mask[probe] ?? 0;
        if (pc !== CH_SPACE && pc !== CH_TAB) break;
        probe += 1;
      }
      if (probe < end && mask[probe] === CH_EQ && mask[probe + 1] !== CH_EQ) {
        probe += 1;
        while (probe < end) {
          const pc = mask[probe] ?? 0;
          if (pc !== CH_SPACE && pc !== CH_TAB) break;
          probe += 1;
        }
        const valStart = probe;
        let vDepth = 0;
        while (probe < end) {
          const vc = mask[probe] ?? 0;
          if (vc === CH_LBRACE || vc === CH_LPAREN || vc === CH_LBRACKET) {
            vDepth += 1;
          } else if (vc === CH_RBRACE || vc === CH_RPAREN || vc === CH_RBRACKET) {
            if (vDepth === 0) break;
            vDepth -= 1;
          } else if (vc === CH_LF && vDepth === 0) {
            break;
          }
          probe += 1;
        }
        let valEnd = probe;
        while (valEnd > valStart && isAsciiWsCode(mask[valEnd - 1] ?? 0)) valEnd -= 1;
        const rawValue = source.slice(valStart, valEnd).trim();
        attrs.push({
          key,
          keyStart,
          keyEnd,
          rawValue,
          valueStart: valStart,
          valueEnd: valEnd,
          stringValue: unquote(rawValue),
        });
        pos = probe;
        continue;
      }
    }
    pos += 1;
  }

  return attrs;
}

function parseTopLevelBlocks(source: string, mask: Uint8Array): readonly ParsedBlock[] {
  const blocks: ParsedBlock[] = [];
  let pos = 0;
  const len = mask.length;

  while (pos < len) {
    while (pos < len && isAsciiWsCode(mask[pos] ?? 0)) pos += 1;
    if (pos >= len) break;

    if (!isIdentStartCode(mask[pos] ?? 0)) {
      pos += 1;
      continue;
    }

    const kindStart = pos;
    pos += 1;
    while (pos < len && isIdentContCode(mask[pos] ?? 0)) pos += 1;
    const kindEnd = pos;
    const kind = source.slice(kindStart, kindEnd);

    while (pos < len) {
      const hc = mask[pos] ?? 0;
      if (hc !== CH_SPACE && hc !== CH_TAB) break;
      pos += 1;
    }

    let label: string | null = null;
    let labelStart = kindStart;
    let labelEnd = kindEnd;

    if (pos < len && mask[pos] === CH_QUOTE) {
      labelStart = pos;
      pos += 1;
      while (pos < len) {
        const lc = mask[pos] ?? 0;
        if (lc === CH_QUOTE || lc === CH_LF) break;
        pos += 1;
      }
      if (pos < len && mask[pos] === CH_QUOTE) pos += 1;
      labelEnd = pos;
      label = unquote(source.slice(labelStart, labelEnd));
      while (pos < len) {
        const hc = mask[pos] ?? 0;
        if (hc !== CH_SPACE && hc !== CH_TAB) break;
        pos += 1;
      }
    }

    // Skip optional second label if present
    if (pos < len && mask[pos] === CH_QUOTE) {
      pos += 1;
      while (pos < len) {
        const lc = mask[pos] ?? 0;
        if (lc === CH_QUOTE || lc === CH_LF) break;
        pos += 1;
      }
      if (pos < len && mask[pos] === CH_QUOTE) pos += 1;
      while (pos < len) {
        const hc = mask[pos] ?? 0;
        if (hc !== CH_SPACE && hc !== CH_TAB) break;
        pos += 1;
      }
    }

    if (pos >= len || mask[pos] !== CH_LBRACE) {
      // Advance to next line
      while (pos < len && mask[pos] !== CH_LF) pos += 1;
      continue;
    }

    const bodyStart = pos + 1;
    let depth = 1;
    pos += 1;
    while (pos < len && depth > 0) {
      const bc = mask[pos] ?? 0;
      if (bc === CH_LBRACE) depth += 1;
      else if (bc === CH_RBRACE) depth -= 1;
      pos += 1;
    }
    const bodyEnd = depth === 0 ? pos - 1 : len;
    const end = pos;

    const attrs = parseAttrsInRange(source, mask, bodyStart, bodyEnd);
    const paramsAttr = attrs.find((a) => a.key === "params");
    let paramsAttrs: readonly ParsedAttr[] = [];
    if (paramsAttr) {
      let openBrace = -1;
      for (let k = paramsAttr.valueStart; k < paramsAttr.valueEnd; k++) {
        if (mask[k] === CH_LBRACE) {
          openBrace = k;
          break;
        }
      }
      if (openBrace !== -1) {
        let closeBrace = -1;
        const maxEnd = Math.min(paramsAttr.valueEnd, len - 1);
        for (let k = maxEnd; k > openBrace; k--) {
          if (mask[k] === CH_RBRACE) {
            closeBrace = k;
            break;
          }
        }
        if (closeBrace > openBrace) {
          paramsAttrs = parseAttrsInRange(source, mask, openBrace + 1, closeBrace);
        }
      }
    }

    blocks.push({
      kind,
      kindStart,
      kindEnd,
      label,
      labelStart,
      labelEnd,
      start: kindStart,
      bodyStart,
      bodyEnd,
      end,
      attrs,
      paramsAttrs,
    });
  }

  return blocks;
}

function getAttr(block: ParsedBlock | undefined, key: string): ParsedAttr | undefined {
  return block?.attrs.find((a) => a.key === key);
}

/**
 * Formats an exact decimal integer string scaled by `decimals` using pure base-10 digit shifting (zero floats).
 */
export function formatBigIntScaled(rawDigits: string, decimals: number): string {
  const clean = rawDigits.includes("_") ? rawDigits.replace(/_/g, "") : rawDigits;
  if (
    !DIGITS_ONLY_RE.test(clean) ||
    !Number.isInteger(decimals) ||
    decimals <= 0 ||
    decimals > MAX_SCALED_DECIMALS
  ) {
    return clean;
  }
  let start = 0;
  const len = clean.length;
  while (start < len && clean.charCodeAt(start) === 0x30) {
    start += 1;
  }
  if (start === len) {
    return "0.0";
  }
  const sigLen = len - start;
  if (sigLen <= decimals) {
    let fracEnd = len;
    while (fracEnd > start && clean.charCodeAt(fracEnd - 1) === 0x30) {
      fracEnd -= 1;
    }
    const leadingZeros = decimals - sigLen;
    return `0.${"0".repeat(leadingZeros)}${clean.slice(start, fracEnd)}`;
  }
  const split = len - decimals;
  const whole = clean.slice(start, split);
  let fracEnd = len;
  while (fracEnd > split && clean.charCodeAt(fracEnd - 1) === 0x30) {
    fracEnd -= 1;
  }
  if (fracEnd === split) {
    return `${whole}.0`;
  }
  return `${whole}.${clean.slice(split, fracEnd)}`;
}

function inferChainFromTemplateOrLabel(name: string): string | null {
  const lower = name.toLowerCase();
  if (lower.includes("mainnet") || lower.endsWith("_eth")) return "mainnet";
  if (lower.includes("arbitrum") || lower.endsWith("_arb")) return "arbitrum";
  if (lower.includes("optimism") || lower.endsWith("_op")) return "optimism";
  if (lower.includes("base")) return "base";
  return null;
}

function extractFallbackGraph(
  source: string,
  blocks: readonly ParsedBlock[],
  diagnostics: readonly IntelDiagnosticDto[],
  lineIndex: LineByteIndex,
  cursorUtf16?: number,
): { readonly graph: LiveGraphDto; readonly activeNodeId: string | null } {
  const workspaceBlock = blocks.find((b) => b.kind === "workspace" || b.kind === "strategy");
  const defaultBackend = getAttr(workspaceBlock, "default_backend")?.stringValue ?? "multicall3";
  const asyncStrategyRaw = getAttr(workspaceBlock, "async_strategy")?.stringValue;
  const asyncStrategy: LiveGraphDto["async_strategy"] =
    asyncStrategyRaw === "sequential_source_first"
      ? "sequential_source_first"
      : "parallel_pre_async";

  const assetChains = new Map<string, string>();
  const assetDecimals = new Map<string, number>();
  for (const b of blocks) {
    if (b.kind === "asset" && b.label) {
      const ch = getAttr(b, "chain")?.stringValue ?? "base";
      assetChains.set(b.label, ch);
      const decRaw = getAttr(b, "decimals")?.rawValue;
      if (decRaw && /^\d{1,2}$/.test(decRaw)) {
        const parsed = Number.parseInt(decRaw, 10);
        if (parsed <= MAX_SCALED_DECIMALS) {
          assetDecimals.set(b.label, parsed);
        }
      }
    }
  }

  const baseCurrencyRef = getAttr(workspaceBlock, "base_currency")?.rawValue ?? "";
  const defaultChain =
    (baseCurrencyRef.startsWith("asset.")
      ? assetChains.get(baseCurrencyRef.slice("asset.".length))
      : undefined) ??
    assetChains.values().next().value ??
    "base";

  interface TempNode {
    id: string;
    block: ParsedBlock;
    label: string;
    kind: string;
    category: LiveGraphNodeDto["category"];
    chain: string;
    destChain: string | null;
    protocol: string | null;
    stage: LiveGraphNodeDto["stage"];
    positionId: string | null;
    inputs: string[];
    outputs: string[];
    parentPos: string | null;
    refs: string[];
  }

  const tempNodes: TempNode[] = [];
  const positionNodeIds = new Map<string, string>();
  const blockNameToNodeId = new Map<string, string>();
  let nextDot = source.indexOf(".");

  for (const b of blocks) {
    if (
      b.kind !== "position" &&
      b.kind !== "use" &&
      b.kind !== "action" &&
      b.kind !== "call" &&
      b.kind !== "read" &&
      b.kind !== "guard"
    ) {
      continue;
    }

    const label = b.label ?? `${b.kind}_${tempNodes.length}`;
    let tplName: string | null = null;
    let attrChain: string | null = null;
    let attrDestChain: string | null = null;
    let attrDestChainLong: string | null = null;
    let attrProtocol: string | null = null;
    let attrKind: string | null = null;
    let attrParentRaw: string | null = null;
    let attrAmountRaw: string | null = null;
    let attrValueRaw: string | null = null;
    let attrReceiptAssetRaw: string | null = null;

    for (let ai = 0; ai < b.attrs.length; ai++) {
      const a = b.attrs[ai];
      if (!a) continue;
      switch (a.key) {
        case "template":
          if (tplName === null) tplName = a.stringValue;
          break;
        case "chain":
          if (attrChain === null) attrChain = a.stringValue;
          break;
        case "dest_chain":
          if (attrDestChain === null) attrDestChain = a.stringValue;
          break;
        case "destination_chain":
          if (attrDestChainLong === null) attrDestChainLong = a.stringValue;
          break;
        case "protocol":
          if (attrProtocol === null) attrProtocol = a.stringValue;
          break;
        case "kind":
          if (attrKind === null) attrKind = a.stringValue;
          break;
        case "parent":
          if (attrParentRaw === null) attrParentRaw = a.rawValue;
          break;
        case "amount":
          if (attrAmountRaw === null) attrAmountRaw = a.rawValue;
          break;
        case "value":
          if (attrValueRaw === null) attrValueRaw = a.rawValue;
          break;
        case "receipt_asset":
          if (attrReceiptAssetRaw === null) attrReceiptAssetRaw = a.rawValue;
          break;
      }
    }

    let paramChain: string | null = null;
    let paramSourceChain: string | null = null;
    let paramDestChain: string | null = null;
    let paramDestChainLong: string | null = null;
    let paramParentRaw: string | null = null;
    let paramAmountRaw: string | null = null;
    let paramWrappedAssetRaw: string | null = null;

    for (let pi = 0; pi < b.paramsAttrs.length; pi++) {
      const p = b.paramsAttrs[pi];
      if (!p) continue;
      switch (p.key) {
        case "chain":
          if (paramChain === null) paramChain = p.stringValue;
          break;
        case "source_chain":
          if (paramSourceChain === null) paramSourceChain = p.stringValue;
          break;
        case "dest_chain":
          if (paramDestChain === null) paramDestChain = p.stringValue;
          break;
        case "destination_chain":
          if (paramDestChainLong === null) paramDestChainLong = p.stringValue;
          break;
        case "parent":
          if (paramParentRaw === null) paramParentRaw = p.rawValue;
          break;
        case "amount":
          if (paramAmountRaw === null) paramAmountRaw = p.rawValue;
          break;
        case "wrapped_asset":
          if (paramWrappedAssetRaw === null) paramWrappedAssetRaw = p.rawValue;
          break;
      }
    }

    const tplSpec = tplName ? KNOWN_TEMPLATES_BY_NAME.get(tplName) : undefined;
    const explicitChain = attrChain ?? paramChain ?? paramSourceChain ?? null;
    const destChain = attrDestChain ?? attrDestChainLong ?? paramDestChain ?? paramDestChainLong ?? null;

    const assetMatches: string[] = [];
    const posMatches: string[] = [];
    const otherRefs: string[] = [];
    // `blocks` are strictly non-overlapping and in source order, so the monotonic `nextDot`
    // cursor scans disjoint forward ranges totaling <= source.length (O(N) even on dot-free docs).
    if (nextDot !== -1 && nextDot < b.bodyStart) {
      nextDot = source.indexOf(".", b.bodyStart);
    }
    if (nextDot !== -1 && nextDot < b.bodyEnd) {
      const allBodyText = source.slice(b.bodyStart, b.bodyEnd);
      BODY_REF_RE.lastIndex = 0;
      let rm: RegExpExecArray | null = BODY_REF_RE.exec(allBodyText);
      while (rm !== null) {
        const ns = rm[1] ?? "";
        const refId = rm[2] ?? "";
        if (ns === "asset") {
          assetMatches.push(refId);
        } else if (ns === "position") {
          posMatches.push(refId);
        } else {
          otherRefs.push(refId);
        }
        rm = BODY_REF_RE.exec(allBodyText);
      }
    }

    let inferredAssetChain: string | null = null;
    for (let ai = 0; ai < assetMatches.length; ai++) {
      const ch = assetChains.get(assetMatches[ai] ?? "");
      if (ch) {
        inferredAssetChain = ch;
        break;
      }
    }
    const chain =
      explicitChain ??
      tplSpec?.defaultChain ??
      inferChainFromTemplateOrLabel(tplName ?? label) ??
      inferredAssetChain ??
      defaultChain;

    let protocol = attrProtocol;
    if (protocol === null && tplName !== null) {
      const dotPos = tplName.indexOf(".");
      if (dotPos !== -1) {
        protocol = tplName.slice(0, dotPos);
      }
    }

    let category: LiveGraphNodeDto["category"] = "action";
    let kind: string = b.kind;
    let stage: LiveGraphNodeDto["stage"] = "TX";
    let id = `ast:${b.kind}:${label}`;
    let positionId: string | null = null;

    if (b.kind === "position" || tplSpec?.category === "position" || tplName?.endsWith(".position")) {
      category = "position";
      kind = "position";
      stage = "CONST";
      id = `pos:${label}`;
      positionId = label;
      positionNodeIds.set(label, id);
    } else if (
      b.kind === "read"
    ) {
      category = "read";
      kind = "offchain_read";
      stage = "SNAP";
    } else if (b.kind === "guard") {
      category = "assert";
      kind = "assert";
      stage = "RCPT";
    } else if (
      destChain !== null ||
      tplSpec?.category === "bridge" ||
      BRIDGE_NAME_RE.test(tplName ?? label)
    ) {
      category = "bridge";
      kind = "bridge";
      stage = "TX";
    } else {
      category = "action";
      kind = tplSpec?.kind ?? attrKind ?? (b.kind === "use" ? "use" : "call");
      stage = "TX";
    }

    blockNameToNodeId.set(label, id);

    const parentRaw = attrParentRaw ?? paramParentRaw ?? "";
    const parentPos = parentRaw.startsWith("position.") ? parentRaw.slice("position.".length) : null;

    const amountRaw = attrAmountRaw ?? paramAmountRaw ?? attrValueRaw ?? null;
    const inputs: string[] = [];
    if (amountRaw && DIGITS_ONLY_RE.test(amountRaw)) {
      const refAsset = assetMatches[0];
      const dec = (refAsset ? assetDecimals.get(refAsset) : undefined) ?? 18;
      const assetTag = refAsset ? refAsset.replace(CHAIN_SUFFIX_RE, "").toUpperCase() : "ETH";
      inputs.push(`${formatBigIntScaled(amountRaw, dec)} ${assetTag}`);
    } else if (assetMatches.length === 1) {
      const only = assetMatches[0];
      if (only !== undefined) inputs.push(only);
    } else if (assetMatches.length > 1) {
      for (const a of Array.from(new Set(assetMatches)).slice(0, 2)) {
        inputs.push(a);
      }
    }

    const wrappedRef = paramWrappedAssetRaw ?? attrReceiptAssetRaw;
    const outputs: string[] = [];
    if (wrappedRef && wrappedRef.startsWith("asset.")) {
      outputs.push(wrappedRef.slice("asset.".length));
    }

    tempNodes.push({
      id,
      block: b,
      label,
      kind,
      category,
      chain,
      destChain,
      protocol,
      stage,
      positionId,
      inputs,
      outputs,
      parentPos,
      refs:
        posMatches.length === 0
          ? otherRefs
          : otherRefs.length === 0
            ? posMatches
            : [...posMatches, ...otherRefs],
    });
  }

  // Assign waves: bridges create async boundaries advancing downstream/dest_chain nodes to wave 1
  const bridgeNodes: TempNode[] = [];
  const destChainsAfterBridge = new Set<string>();
  for (const n of tempNodes) {
    if (n.category === "bridge") {
      bridgeNodes.push(n);
      if (n.destChain && n.destChain !== n.chain) {
        destChainsAfterBridge.add(n.destChain);
      }
    }
  }

  const nodeWave = new Map<string, number>();
  const wave1ByChain = new Map<string, TempNode[]>();
  for (const n of tempNodes) {
    if (n.category !== "bridge" && destChainsAfterBridge.has(n.chain)) {
      nodeWave.set(n.id, 1);
      let list = wave1ByChain.get(n.chain);
      if (!list) {
        list = [];
        wave1ByChain.set(n.chain, list);
      }
      list.push(n);
    } else {
      nodeWave.set(n.id, 0);
    }
  }

  // Build atomic bundles for executable nodes per (wave, chain)
  const bundleKeyToId = new Map<string, number>();
  const bundleNodesMap = new Map<number, { wave: number; chain: string; nodeIds: string[] }>();
  const nodeBundle = new Map<string, number | null>();

  for (const n of tempNodes) {
    if (n.category === "position") {
      nodeBundle.set(n.id, null);
      continue;
    }
    const wave = nodeWave.get(n.id) ?? 0;
    const key = `${wave}:${n.chain}`;
    let bId = bundleKeyToId.get(key);
    if (bId === undefined) {
      bId = bundleKeyToId.size;
      bundleKeyToId.set(key, bId);
      bundleNodesMap.set(bId, { wave, chain: n.chain, nodeIds: [] });
    }
    bundleNodesMap.get(bId)?.nodeIds.push(n.id);
    nodeBundle.set(n.id, bId);
  }

  // Build boundaries for cross-chain bridges
  const boundaries: LiveGraphBoundaryDto[] = [];
  const bundleRequiredBoundaries = new Map<number, number[]>();

  for (const br of bridgeNodes) {
    const dest = br.destChain ?? "arbitrum";
    if (dest === br.chain) continue;
    const boundaryId = boundaries.length;
    const srcBundle = nodeBundle.get(br.id) ?? 0;
    const depBundles: number[] = [];
    for (const [bId, bMeta] of bundleNodesMap.entries()) {
      if (bMeta.wave >= 1 && bMeta.chain === dest) {
        depBundles.push(bId);
        const existing = bundleRequiredBoundaries.get(bId) ?? [];
        existing.push(boundaryId);
        bundleRequiredBoundaries.set(bId, existing);
      }
    }
    boundaries.push({
      boundary_id: boundaryId,
      from_wave: 0,
      to_wave: 1,
      source_chain: br.chain,
      dest_chain: dest,
      bridge_protocol: br.protocol ?? "bridge",
      source_bundle_id: srcBundle,
      dependent_bundle_ids: depBundles,
      eta_p50_secs: 45,
      eta_p95_secs: 180,
    });
  }

  // Build edges
  const edges: LiveGraphEdgeDto[] = [];
  const seenEdges = new Set<string>();
  const hasIncoming = new Set<string>();
  const addEdge = (
    from: string,
    to: string,
    kind: LiveGraphEdgeDto["kind"],
    label: string | null = null,
  ) => {
    if (from === to) return;
    const key = `${from}->${to}:${kind}`;
    if (seenEdges.has(key)) return;
    seenEdges.add(key);
    hasIncoming.add(to);
    edges.push({
      id: `e:${edges.length}`,
      from,
      to,
      kind,
      label,
      asset: null,
      amount_display: null,
    });
  };

  for (const n of tempNodes) {
    if (n.parentPos) {
      const parentId = positionNodeIds.get(n.parentPos);
      if (parentId) {
        addEdge(parentId, n.id, "position_parent", "parent");
      }
    }
    for (const ref of n.refs) {
      if (ref === n.parentPos) continue;
      const targetId = blockNameToNodeId.get(ref);
      if (targetId && targetId !== n.id) {
        if (n.category === "assert") {
          addEdge(targetId, n.id, "guard", "guard");
        } else {
          addEdge(targetId, n.id, "data_flow", null);
        }
      }
    }
  }

  // Connect cross-chain bridge nodes to wave 1 nodes on their dest_chain (pre-bucketed by chain)
  for (const br of bridgeNodes) {
    const dest = br.destChain;
    if (!dest) continue;
    const destWave1Nodes = wave1ByChain.get(dest);
    if (!destWave1Nodes) continue;
    for (const n of destWave1Nodes) {
      if (n.id !== br.id) {
        addEdge(br.id, n.id, "async_bridge", br.protocol ?? "bridge");
      }
    }
  }

  // If a same-chain action has no incoming edge but there is a position on the same chain, connect asset_flow
  const chainRootPositions = new Map<string, string>();
  for (const n of tempNodes) {
    if (n.category === "position") {
      chainRootPositions.set(n.chain, n.id);
    }
  }
  for (const n of tempNodes) {
    if (n.category === "action" && !hasIncoming.has(n.id)) {
      const posId = chainRootPositions.get(n.chain);
      if (posId) {
        addEdge(posId, n.id, "asset_flow", n.inputs[0] ?? null);
      }
    }
  }

  // Bucket diagnostics to enclosing block spans in O(B + D) amortized / O(B + D log B) worst case
  // (`tempNodes` are strictly ordered by non-overlapping block interiors `[start, end]`), without
  // mutating or reordering the returned `diagnostics` list.
  const nodeCount = tempNodes.length;
  const diagCounts = new Uint32Array(nodeCount);
  // Bit 1 = error, Bit 2 = warning
  const diagFlags = new Uint8Array(nodeCount);

  if (nodeCount > 0 && diagnostics.length > 0) {
    const recordDiag = (idx: number, severity: IntelDiagnosticDto["severity"]) => {
      diagCounts[idx] = (diagCounts[idx] ?? 0) + 1;
      if (severity === "error") {
        diagFlags[idx] = (diagFlags[idx] ?? 0) | 1;
      } else if (severity === "warning") {
        diagFlags[idx] = (diagFlags[idx] ?? 0) | 2;
      }
    };

    let hint = 0;
    for (let dIdx = 0; dIdx < diagnostics.length; dIdx++) {
      const d = diagnostics[dIdx];
      if (!d) continue;
      const pos = d.span.start_utf16;

      let idx = -1;
      const hintNode = tempNodes[hint];
      const nextNode = hint + 1 < nodeCount ? tempNodes[hint + 1] : undefined;
      if (
        hintNode &&
        hintNode.block.start <= pos &&
        (nextNode === undefined || nextNode.block.start > pos)
      ) {
        idx = hint;
      } else if (
        nextNode &&
        nextNode.block.start <= pos &&
        (hint + 2 >= nodeCount || (tempNodes[hint + 2]?.block.start ?? Infinity) > pos)
      ) {
        idx = hint + 1;
      } else {
        let lo = 0;
        let hi = nodeCount - 1;
        while (lo <= hi) {
          const mid = (lo + hi) >>> 1;
          const midNode = tempNodes[mid];
          if (midNode && midNode.block.start <= pos) {
            idx = mid;
            lo = mid + 1;
          } else {
            hi = mid - 1;
          }
        }
      }

      if (idx >= 0) {
        hint = idx;
        const matched = tempNodes[idx];
        if (matched && pos <= matched.block.end) {
          recordDiag(idx, d.severity);
        }
        // Touching blocks (`prev.end === curr.start === pos`) both contain `pos` inclusively
        if (idx > 0) {
          const prev = tempNodes[idx - 1];
          if (prev && pos <= prev.block.end) {
            recordDiag(idx - 1, d.severity);
          }
        }
      }
    }
  }

  // Assemble nodes with diagnostics & active cursor match in a single linear pass
  let activeNodeId: string | null = null;
  let positionCount = 0;
  let actionCount = 0;
  let maxWave = -1;
  const chainsSet = new Set<string>();
  const nodes: LiveGraphNodeDto[] = [];

  for (let idx = 0; idx < nodeCount; idx++) {
    const n = tempNodes[idx];
    if (!n) continue;
    const span = lineIndex.spanFromUtf16(n.block.start, n.block.end);
    const flags = diagFlags[idx] ?? 0;
    const hasError = (flags & 1) !== 0;
    const hasWarn = (flags & 2) !== 0;
    const count = diagCounts[idx] ?? 0;
    const wave = nodeWave.get(n.id) ?? 0;

    if (
      cursorUtf16 !== undefined &&
      cursorUtf16 >= n.block.start &&
      cursorUtf16 <= n.block.end
    ) {
      activeNodeId = n.id;
    }

    if (n.category === "position") {
      positionCount += 1;
    } else {
      actionCount += 1;
    }
    if (wave > maxWave) {
      maxWave = wave;
    }
    chainsSet.add(n.chain);

    nodes.push({
      id: n.id,
      label: n.label,
      kind: n.kind,
      category: n.category,
      chain: n.chain,
      protocol: n.protocol,
      wave,
      bundle_id: nodeBundle.get(n.id) ?? null,
      stage: n.stage,
      state: hasError ? "failed" : "ready",
      position_id: n.positionId,
      inputs: n.inputs,
      outputs: n.outputs,
      span,
      diagnostic_severity: hasError ? "error" : hasWarn ? "warning" : null,
      diagnostic_count: count,
    });
  }

  const bundles: LiveGraphBundleDto[] = Array.from(bundleNodesMap.entries()).map(([bId, meta]) => ({
    bundle_id: bId,
    wave: meta.wave,
    chain: meta.chain,
    target: defaultBackend,
    node_ids: meta.nodeIds,
    required_boundaries: bundleRequiredBoundaries.get(bId) ?? [],
  }));

  for (const b of boundaries) {
    chainsSet.add(b.source_chain);
    chainsSet.add(b.dest_chain);
  }
  const chains = Array.from(chainsSet);
  const waveCount = nodeCount === 0 ? 0 : maxWave + 1;

  const graph: LiveGraphDto = {
    mode: nodeCount === 0 ? "empty" : "ast_fallback",
    plan_id: null,
    async_strategy: asyncStrategy,
    chains,
    nodes,
    edges,
    bundles,
    boundaries,
    summary: {
      node_count: nodeCount,
      edge_count: edges.length,
      position_count: positionCount,
      action_count: actionCount,
      wave_count: waveCount,
      bundle_count: bundles.length,
      async_boundary_count: boundaries.length,
      chains,
      pooled_reads: 0,
      coalesced_approvals: 0,
      netted_flows: 0,
      merged_swaps: 0,
      eliminated_bridges: 0,
    },
  };

  return { graph, activeNodeId };
}

/**
 * Pure TypeScript fallback for `analyze`.
 */
export function analyzeFallback(
  req: HclAnalyzeRequest,
  catalogModules: readonly ProtocolModuleEntry[] = [],
): HclAnalyzeResponse {
  const { source, version, cursor_utf16 } = req;
  const lineIndex = new LineByteIndex(source);
  const { blocks, syntaxDiagnostics } = scanSyntaxAndBlocks(source, lineIndex);
  // A top-level block ending before EOF has a closing brace outside
  // strings and comments. Keep one bounded prefix ending at such a brace.
  const boundary =
    source.length >= 16_384 && source.length <= 2 * 1024 * 1024
      ? blocks.findLast((block) => block.end <= source.length - COMPLETION_TAIL)
      : undefined;
  completionPrefix = boundary ? source.slice(0, boundary.end) : "";
  // A local suggestion normally precedes lint. Seed the same document
  // index the full completion would have left for later hover and F12.
  if (source === pendingCompletion) getCachedFallbackDocIndex(source, blocks);
  pendingCompletion = null;
  const diagnostics: IntelDiagnosticDto[] = [...syntaxDiagnostics];
  let diagIdx = diagnostics.length;

  const declaredAssets = new Set<string>();
  const declaredPositions = new Set<string>();
  const declaredModules = new Set<string>();
  const catalogByPath = new Map<string, ProtocolModuleEntry>();
  let checkedTo = 0;
  let inLineComment = false;
  for (const mod of catalogModules) {
    catalogByPath.set(mod.path, mod);
  }

  for (const b of blocks) {
    if (b.kind === "asset" && b.label) declaredAssets.add(b.label);
    if (b.kind === "position" && b.label) declaredPositions.add(b.label);
    if (b.kind === "module" && b.label) declaredModules.add(b.label);
  }

  let commentLineIdx = 0;
  let declaredAssetsList: string[] | null = null;
  let declaredPositionsList: string[] | null = null;
  const closestKindCache = new Map<string, string | null>();
  const closestAttrCache = new Map<string, string | null>();
  const closestEnumCache = new Map<string, string | null>();
  const closestRefCache = new Map<string, string | null>();
  let schemaGen: "v1" | "v2" = "v1";
  let nextRefDot =
    declaredAssets.size > 0 || declaredPositions.size > 0 ? source.indexOf(".") : -1;

  for (const b of blocks) {
    if (b.kind === "account" || b.kind === "policy" || b.kind === "strategy") {
      schemaGen = "v2";
    }
    const allowed = BLOCK_ATTRS[b.kind];
    if (!allowed) {
      const span = lineIndex.spanFromUtf16(b.kindStart, b.kindEnd);
      let closest = closestKindCache.get(b.kind);
      if (closest === undefined) {
        closest = findClosest(b.kind, TOP_LEVEL_BLOCKS, 2);
        closestKindCache.set(b.kind, closest);
      }
      const quickFixes: QuickFixDto[] = closest
        ? [
            {
              title: `Replace \`${b.kind}\` with \`${closest}\``,
              applicability: "machine_applicable",
              edits: [{ span, replacement: closest }],
            },
          ]
        : [];
      diagnostics.push({
        id: `E1001:${span.line}:${span.col}:${diagIdx++}`,
        code: "E1001",
        hpm_code: "HPM-E1001",
        severity: "error",
        span,
        message: `Unknown top-level block \`${b.kind}\`.`,
        help: closest
          ? `Did you mean \`${closest}\`? Allowed blocks: ${TOP_LEVEL_BLOCKS.slice(0, 10).join(", ")}.`
          : `Allowed top-level blocks: ${TOP_LEVEL_BLOCKS.slice(0, 10).join(", ")}.`,
        quick_fixes: quickFixes,
      });
      continue;
    }

    const allowedSet = BLOCK_ATTR_SETS[b.kind];
    for (const attr of b.attrs) {
      if (allowed.length > 0 && allowedSet && !allowedSet.has(attr.key)) {
        const span = lineIndex.spanFromUtf16(attr.keyStart, attr.keyEnd);
        const cacheKey = `${b.kind}\0${attr.key}`;
        let closest = closestAttrCache.get(cacheKey);
        if (closest === undefined) {
          closest = findClosest(attr.key, allowed, 2);
          closestAttrCache.set(cacheKey, closest);
        }
        const quickFixes: QuickFixDto[] = closest
          ? [
              {
                title: `Rename \`${attr.key}\` to \`${closest}\``,
                applicability: "machine_applicable",
                edits: [{ span, replacement: closest }],
              },
            ]
          : [];
        diagnostics.push({
          id: `E1002:${span.line}:${span.col}:${diagIdx++}`,
          code: "E1002",
          hpm_code: "HPM-E1002",
          severity: "error",
          span,
          message: `Unknown attribute \`${attr.key}\` on \`${b.kind}\` block.`,
          help: closest
            ? `Did you mean \`${closest}\`? Allowed: ${allowed.join(", ")}.`
            : `Allowed attributes: ${allowed.join(", ")}.`,
          quick_fixes: quickFixes,
        });
      }

      // Enum checks
      const enumOptions = ENUM_VALUES[attr.key];
      const enumSet = ENUM_VALUE_SETS[attr.key];
      if (enumOptions && enumSet && attr.stringValue !== null && !enumSet.has(attr.stringValue)) {
        const span = lineIndex.spanFromUtf16(attr.valueStart, attr.valueEnd);
        const cacheKey = `${attr.key}\0${attr.stringValue}`;
        let closest = closestEnumCache.get(cacheKey);
        if (closest === undefined) {
          closest = findClosest(attr.stringValue, enumOptions, 3);
          closestEnumCache.set(cacheKey, closest);
        }
        diagnostics.push({
          id: `E1004:${span.line}:${span.col}:${diagIdx++}`,
          code: "E1004",
          hpm_code: "HPM-E1004",
          severity: "error",
          span,
          message: `Invalid ${attr.key} \`"${attr.stringValue}"\`.`,
          help: `Expected one of: ${enumOptions.join(", ")}.`,
          quick_fixes: closest
            ? [
                {
                  title: `Use \`"${closest}"\``,
                  applicability: "machine_applicable",
                  edits: [{ span, replacement: `"${closest}"` }],
                },
              ]
            : [],
        });
      }

      // EVM address syntax check
      if (attr.key === "address" && attr.stringValue !== null) {
        if (!EVM_ADDRESS_RE.test(attr.stringValue)) {
          const span = lineIndex.spanFromUtf16(attr.valueStart, attr.valueEnd);
          diagnostics.push({
            id: `E1005:${span.line}:${span.col}:${diagIdx++}`,
            code: "E1005",
            hpm_code: "HPM-E1005",
            severity: "error",
            span,
            message: `Invalid EVM address \`"${attr.stringValue}"\`.`,
            help: "Provide a 0x-prefixed 40-hex EIP-55 checksummed EVM address.",
            quick_fixes: [],
          });
        }
      }
    }

    // Module SHA-256 verification against live catalog
    if (b.kind === "module") {
      const sourceAttr = getAttr(b, "source");
      const shaAttr = getAttr(b, "sha256");
      const modEntry = sourceAttr?.stringValue ? catalogByPath.get(sourceAttr.stringValue) : undefined;
      if (modEntry && shaAttr?.stringValue) {
        const expected = `sha256:${modEntry.sha256}`;
        if (shaAttr.stringValue !== expected && modEntry.sha256.length > 0) {
          const span = lineIndex.spanFromUtf16(shaAttr.valueStart, shaAttr.valueEnd);
          diagnostics.push({
            id: `E2011:${span.line}:${span.col}:${diagIdx++}`,
            code: "E2011",
            hpm_code: "HPM-E2011",
            severity: "error",
            span,
            message: `Module SHA-256 pin mismatch for \`${modEntry.path}\`.`,
            help: `Pin matches catalog digest \`${expected.slice(0, 19)}…\`.`,
            quick_fixes: [
              {
                title: `Update sha256 pin to catalog digest`,
                applicability: "machine_applicable",
                edits: [{ span, replacement: `"${expected}"` }],
              },
            ],
          });
        }
      }
    }

    // Unresolved asset.* and position.* references in block body.
    // `blocks` are strictly non-overlapping and in source order, so the monotonic `nextRefDot`
    // cursor scans disjoint forward ranges totaling <= source.length (O(N) even on dot-free docs).
    if (nextRefDot !== -1 && nextRefDot < b.bodyStart) {
      nextRefDot = source.indexOf(".", b.bodyStart);
    }
    if (nextRefDot !== -1 && nextRefDot < b.bodyEnd) {
      const bodySlice = source.slice(b.bodyStart, b.bodyEnd);
      UNRESOLVED_REF_RE.lastIndex = 0;
      let m: RegExpExecArray | null = UNRESOLVED_REF_RE.exec(bodySlice);
      while (m !== null) {
        const ns = m[1] ?? "";
        const refName = m[2] ?? "";
        const isAsset = ns === "asset";
        const table = isAsset ? declaredAssets : declaredPositions;
        if (table.size > 0 && !table.has(refName)) {
          const refStart = b.bodyStart + m.index;
          // References arrive in source order and start with "a" or "p" (never splitting "//").
          // Advance the line cursor on precomputed `lineStarts` and scan only the new part of the
          // current line once per character so thousands of refs on one line stay strictly O(N).
          const lineStarts = lineIndex.lineStarts;
          if (
            commentLineIdx + 1 < lineStarts.length &&
            (lineStarts[commentLineIdx + 1] ?? Infinity) <= refStart
          ) {
            if (
              commentLineIdx + 2 < lineStarts.length &&
              (lineStarts[commentLineIdx + 2] ?? Infinity) <= refStart
            ) {
              let lo = commentLineIdx + 1;
              let hi = lineStarts.length - 1;
              while (lo < hi) {
                const mid = (lo + hi + 1) >>> 1;
                if ((lineStarts[mid] ?? Infinity) <= refStart) lo = mid;
                else hi = mid - 1;
              }
              commentLineIdx = lo;
            } else {
              commentLineIdx += 1;
            }
          }
          const lineStartIdx = lineStarts[commentLineIdx] ?? 0;
          if (lineStartIdx > checkedTo) {
            inLineComment = false;
            checkedTo = lineStartIdx;
          }
          if (!inLineComment) {
            for (let k = checkedTo; k < refStart; k++) {
              const cc = source.charCodeAt(k);
              if (
                cc === CH_HASH ||
                (cc === CH_SLASH && k + 1 < refStart && source.charCodeAt(k + 1) === CH_SLASH)
              ) {
                inLineComment = true;
                break;
              }
            }
          }
          checkedTo = refStart;
          if (!inLineComment) {
            const nameStart = refStart + ns.length + 1;
            const nameEnd = nameStart + refName.length;
            const span = lineIndex.spanFromUtf16(nameStart, nameEnd);
            const cacheKey = `${ns}\0${refName}`;
            let closest = closestRefCache.get(cacheKey);
            if (closest === undefined) {
              const list = isAsset
                ? (declaredAssetsList ??= Array.from(declaredAssets))
                : (declaredPositionsList ??= Array.from(declaredPositions));
              closest = findClosest(refName, list, 3);
              closestRefCache.set(cacheKey, closest);
            }
            diagnostics.push({
              id: `E2001:${span.line}:${span.col}:${diagIdx++}`,
              code: "E2001",
              hpm_code: "HPM-E2001",
              severity: "error",
              span,
              message: `Unresolved ${ns} reference \`${ns}.${refName}\`.`,
              help: closest
                ? `Did you mean \`${ns}.${closest}\`?`
                : `Declare \`${ns} "${refName}" { ... }\` before referencing it.`,
              quick_fixes: closest
                ? [
                    {
                      title: `Replace with \`${ns}.${closest}\``,
                      applicability: "machine_applicable",
                      edits: [{ span, replacement: closest }],
                    },
                  ]
                : [],
            });
          }
        }
        m = UNRESOLVED_REF_RE.exec(bodySlice);
      }
    }
  }

  const { graph, activeNodeId } = extractFallbackGraph(
    source,
    blocks,
    diagnostics,
    lineIndex,
    cursor_utf16,
  );
  const ok = diagnostics.every((d) => d.severity !== "error");

  return {
    schema_version: "1.0.0",
    version,
    ok,
    program_id: null,
    schema_generation: schemaGen,
    diagnostics,
    graph,
    active_node_id: activeNodeId,
  };
}

function makeCompletion(
  label: string,
  insert_text: string,
  kind: CompletionKind,
  detail: string,
  documentation: string | null = null,
  boost = 0,
): CompletionItemDto {
  return {
    label,
    insert_text,
    kind,
    detail,
    documentation,
    replace_span: null,
    boost,
  };
}

const KNOWN_TEMPLATE_BY_NAME = new Map(KNOWN_TEMPLATES.map((t) => [t.name, t]));
const FALLBACK_DOC_INDEX_CACHE_MAX = 2;
const COMPLETION_TAIL = 4096;
let completionPrefix = "";
let pendingCompletion: string | null = null;

interface FallbackDocIndex {
  readonly blocks: readonly ParsedBlock[];
  readonly blocksByKind: ReadonlyMap<string, readonly ParsedBlock[]>;
  readonly firstBlockByKindLabel: ReadonlyMap<string, ReadonlyMap<string, ParsedBlock>>;
  readonly importedModules: ReadonlySet<string>;
  readonly disjointBodyOrder: boolean;
}

/**
 * Bounded exact-string-equality cache (`source === key`) for parsed fallback block indexes.
 * Any single-character document edit misses immediately (zero stale hits) and FIFO eviction
 * caps retained memory to at most `FALLBACK_DOC_INDEX_CACHE_MAX` snapshots.
 */
const fallbackDocIndexCache = new Map<string, FallbackDocIndex>();

function getCachedFallbackDocIndex(
  source: string,
  parsed?: readonly ParsedBlock[],
): FallbackDocIndex {
  const cached = fallbackDocIndexCache.get(source);
  if (cached !== undefined) {
    return cached;
  }
  const blocks = parsed ?? scanSyntaxAndBlocks(source).blocks;
  const blocksByKind = new Map<string, ParsedBlock[]>();
  const firstBlockByKindLabel = new Map<string, Map<string, ParsedBlock>>();
  const importedModules = new Set<string>();
  let disjointBodyOrder = true;
  let prevBodyEnd = -1;

  for (let i = 0; i < blocks.length; i += 1) {
    const b = blocks[i]!;
    if (b.bodyStart <= prevBodyEnd || b.bodyEnd < b.bodyStart) {
      disjointBodyOrder = false;
    }
    prevBodyEnd = b.bodyEnd;

    let kindList = blocksByKind.get(b.kind);
    if (!kindList) {
      kindList = [];
      blocksByKind.set(b.kind, kindList);
    }
    kindList.push(b);

    if (b.label) {
      if (b.kind === "module") {
        importedModules.add(b.label);
      }
      let labelMap = firstBlockByKindLabel.get(b.kind);
      if (!labelMap) {
        labelMap = new Map<string, ParsedBlock>();
        firstBlockByKindLabel.set(b.kind, labelMap);
      }
      if (!labelMap.has(b.label)) {
        labelMap.set(b.label, b);
      }
    }
  }

  const index: FallbackDocIndex = {
    blocks,
    blocksByKind,
    firstBlockByKindLabel,
    importedModules,
    disjointBodyOrder,
  };
  if (fallbackDocIndexCache.size >= FALLBACK_DOC_INDEX_CACHE_MAX) {
    const oldest = fallbackDocIndexCache.keys().next().value;
    if (oldest !== undefined) fallbackDocIndexCache.delete(oldest);
  }
  fallbackDocIndexCache.set(source, index);
  return index;
}

function findEnclosingBlockByBody(
  index: FallbackDocIndex,
  cursor: number,
): ParsedBlock | undefined {
  const { blocks } = index;
  if (index.disjointBodyOrder) {
    let lo = 0;
    let hi = blocks.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const b = blocks[mid]!;
      if (cursor < b.bodyStart) {
        hi = mid - 1;
      } else if (cursor > b.bodyEnd) {
        lo = mid + 1;
      } else {
        return b;
      }
    }
    return undefined;
  }
  return blocks.find((b) => cursor >= b.bodyStart && cursor <= b.bodyEnd);
}

/**
 * Pure TypeScript fallback for `complete`.
 */
export function completeFallback(
  req: HclCursorRequest,
  catalogModules: readonly ProtocolModuleEntry[] = [],
): HclCompletionsResponse {
  const { source, cursor_utf16 } = req;
  const cursor = Math.max(0, Math.min(cursor_utf16, source.length));

  const lineStart = source.lastIndexOf("\n", Math.max(0, cursor - 1)) + 1;
  const linePrefix = source.slice(lineStart, cursor);

  // 1. Namespace member completion: asset. / position. / module. / var. / locals. / action. / use.
  const memberMatch = /\b(asset|position|module|var|variable|locals|action|use)\.([a-zA-Z0-9_]*)$/.exec(
    linePrefix,
  );
  if (memberMatch) {
    const ns = memberMatch[1] ?? "";
    const prefix = memberMatch[2] ?? "";
    const replaceFrom = cursor - prefix.length;
    const targetKind = ns === "var" ? "variable" : ns;
    const kindTag: CompletionKind =
      ns === "asset"
        ? "asset"
        : ns === "position"
          ? "position"
          : ns === "module"
            ? "module"
            : ns === "var" || ns === "variable"
              ? "variable"
              : ns === "locals"
                ? "local"
                : "action";
    const items: CompletionItemDto[] = [];
    const kindBlocks = getCachedFallbackDocIndex(source).blocksByKind.get(targetKind);
    if (kindBlocks) {
      for (const b of kindBlocks) {
        if (b.label && b.label.startsWith(prefix)) {
          const ch = getAttr(b, "chain")?.stringValue;
          const dec = getAttr(b, "decimals")?.rawValue;
          const src = getAttr(b, "source")?.stringValue;
          const tpl = getAttr(b, "template")?.stringValue;
          const detail =
            [ch, dec ? `${dec} dec` : null, src, tpl].filter(Boolean).join(" · ") || targetKind;
          items.push(makeCompletion(b.label, b.label, kindTag, detail, null, 20));
        }
      }
    }
    return { items, replace_from_utf16: replaceFrom };
  }

  // 2. Quoted attribute value completion: template = "...", chain = "...", default_backend = "...", etc.
  const quotedAttrMatch = /\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"([^"]*)$/.exec(linePrefix);
  if (quotedAttrMatch) {
    const attrKey = quotedAttrMatch[1] ?? "";
    const typed = quotedAttrMatch[2] ?? "";
    const replaceFrom = cursor - typed.length;

    if (attrKey === "template") {
      const importedMods = getCachedFallbackDocIndex(source).importedModules;
      const typedLower = typed.toLowerCase();
      const items: CompletionItemDto[] = KNOWN_TEMPLATES.filter((t) =>
        t.name.toLowerCase().includes(typedLower),
      ).map((t) =>
        makeCompletion(
          t.name,
          t.name,
          "template",
          importedMods.has(t.moduleId) ? `imported · ${t.moduleId}` : t.moduleId,
          t.summary,
          importedMods.has(t.moduleId) ? 30 : 5,
        ),
      );
      return { items, replace_from_utf16: replaceFrom };
    }

    if (attrKey === "source") {
      const typedLower = typed.toLowerCase();
      const items = catalogModules
        .filter((m) => m.path.toLowerCase().includes(typedLower))
        .slice(0, 30)
        .map((m) =>
          makeCompletion(
            m.path,
            m.path,
            "module",
            `${m.kind} · v${m.version}`,
            `SHA-256: sha256:${m.sha256}`,
            15,
          ),
        );
      return { items, replace_from_utf16: replaceFrom };
    }

    const enumOpts = ENUM_VALUES[attrKey];
    if (enumOpts) {
      const items = enumOpts
        .filter((v) => v.startsWith(typed))
        .map((v) => makeCompletion(v, v, "value", attrKey, null, 25));
      return { items, replace_from_utf16: replaceFrom };
    }
  }

  const wordMatch = /[a-zA-Z_][a-zA-Z0-9_]*$/.exec(linePrefix);
  const word = wordMatch?.[0] ?? "";
  const replaceFrom = cursor - word.length;

  // 4. Value position after `=` -> builtins + namespace roots (skip completed literals/delimiters)
  if (linePrefix.includes("=")) {
    const eqIdx = linePrefix.lastIndexOf("=");
    const rhsTrimmed = linePrefix.slice(eqIdx + 1).trimEnd();
    const rhsLast = rhsTrimmed[rhsTrimmed.length - 1] ?? "";
    if (rhsLast === '"' || rhsLast === ")" || rhsLast === "]" || rhsLast === "}") {
      return { items: [], replace_from_utf16: cursor };
    }
    const items: CompletionItemDto[] = [];
    for (const ns of ["asset", "position", "module", "var", "locals", "action", "use"]) {
      if (ns.startsWith(word)) {
        items.push(makeCompletion(ns, `${ns}.`, "value", "reference namespace", null, 20));
      }
    }
    for (const fn of HCL_BUILTINS) {
      if (fn.name.startsWith(word)) {
        items.push(
          makeCompletion(
            fn.name,
            `${fn.name}(`,
            "function",
            fn.returnType,
            `${fn.signature}\n\n${fn.summary}`,
            10,
          ),
        );
      }
    }
    return { items, replace_from_utf16: replaceFrom };
  }

  // Only block-local suggestions reach here. Restart at a known closing
  // brace if the entire preceding text still matches the previous analysis.
  // Keep the replacement range in document coordinates.
  const end = completionPrefix.length;
  const restart =
    end > 0 && cursor >= end && source.length - end <= 2 * COMPLETION_TAIL &&
    source.slice(0, end) === completionPrefix && !fallbackDocIndexCache.has(source)
      ? end
      : 0;
  if (restart > 0) pendingCompletion = source;
  const localCursor = cursor - restart;
  const enclosing = findEnclosingBlockByBody(
    getCachedFallbackDocIndex(source.slice(restart)),
    localCursor,
  );

  // 3. Inside `params = { ... }` of a `use` block
  if (enclosing && enclosing.kind === "use") {
    const paramsAttr = getAttr(enclosing, "params");
    if (paramsAttr && localCursor >= paramsAttr.valueStart && localCursor <= paramsAttr.valueEnd + 2) {
      const tplName = getAttr(enclosing, "template")?.stringValue;
      const tpl = tplName ? KNOWN_TEMPLATE_BY_NAME.get(tplName) : undefined;
      if (tpl) {
        const existing = new Set(enclosing.paramsAttrs.map((a) => a.key));
        const items = tpl.params
          .filter((p) => !existing.has(p.key) && p.key.startsWith(word))
          .map((p) => makeCompletion(p.key, `${p.key} = `, "param", p.detail, tpl.summary, 35));
        if (items.length > 0) {
          return { items, replace_from_utf16: replaceFrom };
        }
      }
    }
  }

  // 5. Inside a block body -> remaining allowed attributes
  if (enclosing) {
    const allowed = BLOCK_ATTRS[enclosing.kind] ?? [];
    const present = new Set(enclosing.attrs.map((a) => a.key));
    const items = allowed
      .filter((k) => !present.has(k) && k.startsWith(word))
      .map((k) => makeCompletion(k, `${k} = `, "attribute", `${enclosing.kind} attr`, null, 25));
    return { items, replace_from_utf16: replaceFrom };
  }

  // 6. Top-level -> HCL block snippets
  const snippets: readonly { readonly key: string; readonly insert: string; readonly detail: string }[] = [
    { key: "workspace", insert: 'workspace "strategy" {\n  schema_version  = "1.0.0"\n  default_backend = "multicall3"\n}', detail: "Workspace root" },
    { key: "module", insert: 'module "name" {\n  source  = "protocols/weth/protocol.hcl"\n  version = "1.0.0"\n  sha256  = "sha256:"\n}', detail: "SHA-256 ADR-025 module" },
    { key: "asset", insert: 'asset "token_base" {\n  chain    = "base"\n  address  = "0x"\n  decimals = 18\n}', detail: "Typed EVM asset" },
    { key: "position", insert: 'position "pos_name" {\n  chain            = "base"\n  receipt_standard = "erc20"\n  receipt_asset    = asset.weth_base\n  base_currency    = asset.usdc_base\n  layer_kind       = "vault_deposit"\n}', detail: "Nested position claim" },
    { key: "use", insert: 'use "step_name" {\n  template = "weth.wrap_base"\n  params = {\n    amount = 1000000000000000000\n  }\n}', detail: "Instantiate protocol template" },
    { key: "action", insert: 'action "step_name" {\n  chain = "base"\n}', detail: "Direct protocol action" },
    { key: "guard", insert: 'guard "balance_floor" {\n  chain = "base"\n}', detail: "Post-condition assertion" },
    { key: "read", insert: 'read "snapshot" {\n  chain = "base"\n}', detail: "Stage-1 snapshot read" },
    { key: "variable", insert: 'variable "amount" {\n  type = "uint256"\n}', detail: "Strategy input variable" },
    { key: "locals", insert: "locals {\n  \n}", detail: "Local Stage-0 expressions" },
  ];

  const items = snippets
    .filter((s) => s.key.startsWith(word))
    .map((s) => makeCompletion(s.key, s.insert, "block", s.detail, null, 20));

  return { items, replace_from_utf16: replaceFrom };
}

function tokenBoundsAt(source: string, cursor: number): {
  readonly start: number;
  readonly end: number;
  readonly text: string;
} {
  let start = cursor;
  let end = cursor;
  while (start > 0 && isTokenCharCode(source.charCodeAt(start - 1))) start -= 1;
  while (end < source.length && isTokenCharCode(source.charCodeAt(end))) end += 1;
  return { start, end, text: source.slice(start, end) };
}

/**
 * Pure TypeScript fallback for `hover`.
 * Only quantities and references need the document index. Build spans only on hits.
 */
export function hoverFallback(
  req: HclCursorRequest,
  catalogModules: readonly ProtocolModuleEntry[] = [],
): HclHoverResponse {
  const { source, cursor_utf16 } = req;
  const cursor = Math.max(0, Math.min(cursor_utf16, source.length));

  // Check if inside a quoted string (e.g. template name)
  const lineStart = source.lastIndexOf("\n", Math.max(0, cursor - 1)) + 1;
  const lineEndIdx = source.indexOf("\n", cursor);
  const lineEnd = lineEndIdx === -1 ? source.length : lineEndIdx;
  const lineText = source.slice(lineStart, lineEnd);
  const relPos = cursor - lineStart;

  const quoteRe = /"([^"]+)"/g;
  let qm: RegExpExecArray | null = quoteRe.exec(lineText);
  while (qm !== null) {
    const qStart = qm.index;
    const qEnd = qm.index + qm[0].length;
    if (relPos >= qStart && relPos <= qEnd) {
      const inner = qm[1] ?? "";
      const tpl = KNOWN_TEMPLATE_BY_NAME.get(inner);
      if (tpl) {
        const hover: HoverInfoDto = {
          title: tpl.name,
          kind: "template",
          signature: `template "${tpl.name}"`,
          summary: tpl.summary,
          facts: [
            { key: "Module", value: tpl.moduleId },
            { key: "Parameters", value: tpl.params.map((p) => p.key).join(", ") || "none" },
          ],
          span: spanFromUtf16(source, lineStart + qStart, lineStart + qEnd),
        };
        return { hover };
      }
      const modEntry = catalogModules.find((m) => m.path === inner);
      if (modEntry) {
        const hover: HoverInfoDto = {
          title: modEntry.id,
          kind: "module",
          signature: modEntry.path,
          summary: `Verified ADR-025 ${modEntry.kind} module (v${modEntry.version}).`,
          facts: [
            { key: "Version", value: modEntry.version },
            { key: "SHA-256", value: `sha256:${modEntry.sha256.slice(0, 16)}…` },
            ...(modEntry.protocols.length > 0
              ? [{ key: "Protocols", value: modEntry.protocols.join(", ") }]
              : []),
          ],
          span: spanFromUtf16(source, lineStart + qStart, lineStart + qEnd),
        };
        return { hover };
      }
    }
    qm = quoteRe.exec(lineText);
  }

  const tok = tokenBoundsAt(source, cursor);
  if (!tok.text) return { hover: null };

  // Raw wei / base-unit integer literal scaling
  if (/^\d{6,}$/.test(tok.text)) {
    // A numeric label in the header also inherits the block's template.
    const { blocks } = getCachedFallbackDocIndex(source);
    const enclosing = blocks.find((b) => cursor >= b.start && cursor <= b.end);
    const tpl = enclosing ? getAttr(enclosing, "template")?.stringValue : null;
    const isUsdc = Boolean(tpl && /usdc|usdt/i.test(tpl));
    const facts: HoverFactDto[] = [
      { key: "Raw integer", value: tok.text },
      { key: "18 decimals (ETH/WETH)", value: formatBigIntScaled(tok.text, 18) },
      { key: "6 decimals (USDC)", value: formatBigIntScaled(tok.text, 6) },
    ];
    return {
      hover: {
        title: isUsdc
          ? `${formatBigIntScaled(tok.text, 6)} (6 dec)`
          : `${formatBigIntScaled(tok.text, 18)} (18 dec)`,
        kind: "quantity",
        signature: `uint256(${tok.text})`,
        summary: "Exact integer smallest-unit literal (zero floating-point rounding).",
        facts,
        span: spanFromUtf16(source, tok.start, tok.end),
      },
    };
  }

  // A block kind cannot start with a digit, so decimals need no lookup.
  const dotIdx = tok.text.indexOf(".");
  if (dotIdx > 0 && !/^\d/.test(tok.text)) {
    const ns = tok.text.slice(0, dotIdx);
    const name = tok.text.slice(dotIdx + 1);
    const targetKind = ns === "var" ? "variable" : ns;
    const index = getCachedFallbackDocIndex(source);
    // The label index skips empty strings, but `asset.` can match `asset ""`.
    const decl =
      name === ""
        ? index.blocksByKind.get(targetKind)?.find((b) => b.label === "")
        : index.firstBlockByKindLabel.get(targetKind)?.get(name);
    if (decl) {
      const facts: HoverFactDto[] = decl.attrs
        .filter((a) => a.key !== "params")
        .slice(0, 6)
        .map((a) => ({ key: a.key, value: a.stringValue ?? a.rawValue }));
      return {
        hover: {
          title: `${ns}.${name}`,
          kind: targetKind,
          signature: `${targetKind} "${name}"`,
          summary: `Declared ${targetKind} block in current strategy.`,
          facts,
          span: spanFromUtf16(source, tok.start, tok.end),
        },
      };
    }
  }

  // Builtin function hover
  const builtin = HCL_BUILTINS.find((f) => f.name === tok.text);
  if (builtin) {
    return {
      hover: {
        title: builtin.name,
        kind: "function",
        signature: builtin.signature,
        summary: builtin.summary,
        facts: [
          { key: "Return type", value: builtin.returnType },
          { key: "Evaluation", value: "Stage 0 (Const)" },
        ],
        span: spanFromUtf16(source, tok.start, tok.end),
      },
    };
  }

  return { hover: null };
}

/**
 * Pure TypeScript fallback for `definition`.
 */
export function definitionFallback(req: HclCursorRequest): HclDefinitionResponse {
  const { source, cursor_utf16 } = req;
  const cursor = Math.max(0, Math.min(cursor_utf16, source.length));

  const tok = tokenBoundsAt(source, cursor);
  const dotIdx = tok.text.indexOf(".");

  if (dotIdx > 0) {
    const ns = tok.text.slice(0, dotIdx);
    const name = tok.text.slice(dotIdx + 1);
    const targetKind = ns === "var" ? "variable" : ns;
    const docIndex = getCachedFallbackDocIndex(source);
    const decl = docIndex.firstBlockByKindLabel.get(targetKind)?.get(name);
    if (decl) {
      const def: DefinitionLocationDto = {
        target_span: spanFromUtf16(source, decl.labelStart, decl.labelEnd),
        external_module_path: null,
        external_line: null,
        symbol_name: `${ns}.${name}`,
        symbol_kind: targetKind,
      };
      return { definition: def };
    }

    // Template prefix inside `"weth.wrap_base"` -> jump to `module "weth"`
    const modDecl = docIndex.firstBlockByKindLabel.get("module")?.get(ns);
    if (modDecl) {
      const extPath = getAttr(modDecl, "source")?.stringValue ?? null;
      return {
        definition: {
          target_span: spanFromUtf16(source, modDecl.labelStart, modDecl.labelEnd),
          external_module_path: extPath,
          external_line: 1,
          symbol_name: tok.text,
          symbol_kind: "template",
        },
      };
    }
  }

  return { definition: null };
}
