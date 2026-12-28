/**
 * Pure Rust `hpm-api` OpenAPI 3.1 -> Firn & Ice View-Model Adapters.
 *
 * - Converts asset-specific base-unit raw integers (`"42804010000"` -> `"42804.01"`)
 *   cleanly without IEEE-754 precision loss.
 * - Strictly fail-closed: `passed`, `can_approve`, and `signable` default to `false` whenever
 *   absent or ambiguous — NEVER synthesizes passing state or fake digests!
 * - Zero hardcoded domain fixtures or held-out addresses (`SPEC-11 §1.3 Rule 4`, `ADR-010`).
 */

import {
  formatUtcIsoDate,
  getCachedIntlNumberFormat,
  scaleRawToDecimalString,
  type ValuationOutcomeKind,
} from "@/lib/format/amount";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { computeCeilBpsFromDecimals, RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import type {
  CostBasisLotRow,
  CostBasisMethod,
  FleetPositionRow,
  HistoricalAnalyticsPayload,
  HistoricalCheckpoint,
  LatestReviewPayload,
  NetAssetFlowRow,
  PinnedBlockInfo,
  PortfolioData,
  PortfolioValuation,
  ProceedsBridgeStep,
  ProtocolModuleEntry,
  RailAsyncBoundaryData,
  RailBundleData,
  RailDagData,
  RailEdgeData,
  RailNodeData,
  ReviewDeskData,
  RiskAlertItem,
  SafetyGuardCheck,
  SankeyLinkData,
  SankeyNodeData,
  StrataNodeData,
} from "@/lib/api/types";

type JsonRecord = Record<string, unknown>;

function asRec(val: unknown): JsonRecord | null {
  return typeof val === "object" && val !== null && !Array.isArray(val)
    ? (val as JsonRecord)
    : null;
}

function asArr(val: unknown): unknown[] {
  return Array.isArray(val) ? val : [];
}

function strVal(val: unknown, fallback = ""): string {
  return typeof val === "string" ? val : fallback;
}

function numVal(val: unknown, fallback = 0): number {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim() !== "") {
    const parsed = Number(val);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallback;
}

function nullableNum(val: unknown): number | null {
  if (val === null || val === undefined) return null;
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim() !== "") {
    const parsed = Number(val);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

const DECIMAL_OR_INT_RE = /^[+-]?\d+(?:\.\d+)?$/;
const EMPTY_STRING_ARRAY: readonly string[] = [];

/**
 * Normalizes either a Rust integer base-unit string (`"42804010000"` = 6 decimals)
 * OR an already-decimal string (`"42804.01"`).
 */
export function normalizeBaseCurrencyDecimal(
  raw: unknown,
  decimals: number | null,
): string | null {
  if (decimals === null) return null;
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw)) return null;
    return scaleRawToDecimalString(String(raw), decimals);
  }
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!DECIMAL_OR_INT_RE.test(trimmed)) return null;
  if (trimmed.includes(".")) {
    return trimmed;
  }
  return scaleRawToDecimalString(trimmed, decimals);
}

export function normalizeChainDisplay(raw: unknown): string {
  const s = strVal(raw, "base").toLowerCase();
  if (s === "mainnet" || s === "ethereum" || s === "1" || s === "ethereum mainnet") {
    return "Ethereum Mainnet";
  }
  if (s === "base" || s === "8453") return "Base";
  if (s === "optimism" || s === "op" || s === "10") return "Optimism";
  if (s === "arbitrum" || s === "arb" || s === "42161" || s === "arbitrum one") {
    return "Arbitrum One";
  }
  return strVal(raw, "Base");
}

function normalizeOutcome(raw: unknown): ValuationOutcomeKind {
  const s = strVal(raw, "valued").toLowerCase();
  if (
    s === "locked" ||
    s === "unpriced" ||
    s === "no_executable_route" ||
    s === "incomplete"
  ) {
    return s;
  }
  return "valued";
}

export function formatTokenQtyFromRaw(raw: string, decimals: number, fixedFractionDigits?: number): string {
  const dec = scaleRawToDecimalString(raw, decimals);
  if (dec.startsWith("0.0000")) return dec;
  const minFrac = fixedFractionDigits ?? (Number(dec) < 10 ? 4 : 2);
  const maxFrac = fixedFractionDigits ?? 4;
  // Intl accepts decimal strings losslessly, even beyond MAX_SAFE_INTEGER.
  return getCachedIntlNumberFormat("en-US", minFrac, maxFrac).format(dec as unknown as number);
}

/** Lot Ledger quantities share ONE fixed precision down the column (`11.6000`, `7.1200`). */
const LOT_QTY_FRACTION_DIGITS = 4;

/**
 * Pure string exact decimal formatter with `en-US` integer thousands grouping.
 *
 * Uses `scaleRawToDecimalString` (exact string scaling, ZERO IEEE-754 `Number(...)` rounding)
 * and preserves every significant fractional digit without truncation or rounding.
 */
export function formatExactDecimalWithGrouping(raw: string, decimals: number): string {
  const trimmed = raw.trim();
  if (!/^[+-]?\d+$/.test(trimmed)) return trimmed;
  const dec = scaleRawToDecimalString(trimmed, decimals);
  const neg = dec.startsWith("-");
  const unsigned = neg ? dec.slice(1) : dec;
  const dotIdx = unsigned.indexOf(".");
  const intPart = dotIdx >= 0 ? unsigned.slice(0, dotIdx) : unsigned;
  const fracPart = dotIdx >= 0 ? unsigned.slice(dotIdx + 1) : "";
  const groupedInt = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const sign = neg ? "-" : "";
  return fracPart ? `${sign}${groupedInt}.${fracPart}` : `${sign}${groupedInt}`;
}

interface CanonicalAssetMeta {
  readonly symbol: string;
  readonly decimals: number;
}

/**
 * Canonical 4-chain (Ethereum Mainnet, Optimism, Base, Arbitrum One) verified token metadata,
 * keyed by `<chain_id>:<lowercase_address>` so unknown ERC-20s fail closed (`decimals: null`)
 * and cross-chain address collisions never mis-scale raw amounts.
 */
const CANONICAL_ASSET_META: Readonly<Record<string, CanonicalAssetMeta>> = {
  // Ethereum Mainnet (1)
  "1:0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": { symbol: "WETH", decimals: 18 },
  "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": { symbol: "USDC", decimals: 6 },
  "1:0xdac17f958d2ee523a2206206994597c13d831ec7": { symbol: "USDT", decimals: 6 },
  "1:0x6b175474e89094c44da98b954eedeac495271d0f": { symbol: "DAI", decimals: 18 },
  "1:0xae7ab96520de3a18e5e111b5eaab095312d7fe84": { symbol: "stETH", decimals: 18 },
  "1:0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0": { symbol: "wstETH", decimals: 18 },
  "1:0xae78736cd615f374d3085123a210448e74fc6393": { symbol: "rETH", decimals: 18 },
  "1:0xbe9895146f7af43049ca1c1ae358b0541ea49704": { symbol: "cbETH", decimals: 18 },
  "1:0xcd5fe23c85820f7b72d0926fc9b05b43e359b7ee": { symbol: "weETH", decimals: 18 },
  "1:0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": { symbol: "WBTC", decimals: 8 },
  "1:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": { symbol: "cbBTC", decimals: 8 },
  "1:0x4c9edd5852cd905f086c759e8383e09bff1e68b3": { symbol: "USDe", decimals: 18 },
  "1:0x9d39a5de30e57443bff2a8307a4256c8797a3497": { symbol: "sUSDe", decimals: 18 },
  "1:0xdc035d45d973e3ec169d2276ddab16f1e407384f": { symbol: "USDS", decimals: 18 },

  // Optimism (10)
  "10:0x4200000000000000000000000000000000000006": { symbol: "WETH", decimals: 18 },
  "10:0x0b2c639c533813f4aa9d7837caf62653d097ff85": { symbol: "USDC", decimals: 6 },
  "10:0x7f5c764cbc14f9669b88837ca1490cca17c31607": { symbol: "USDC.e", decimals: 6 },
  "10:0x94b008aa00579c1307b0ef2c499ad98a8ce58e58": { symbol: "USDT", decimals: 6 },
  "10:0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": { symbol: "DAI", decimals: 18 },
  "10:0x1f32b1c2345538c0c6f582fcb022739c4a194ebb": { symbol: "wstETH", decimals: 18 },
  "10:0x68f180fcce6836688e9084f035309e29bf0a2095": { symbol: "WBTC", decimals: 8 },
  "10:0x9560e827af36c94d2ac33a39bce1fe78631088db": { symbol: "VELO", decimals: 18 },
  "10:0x8ae125e8653821e851f12a49f7765db9a9ce7384": { symbol: "DOLA", decimals: 18 },

  // Base (8453)
  "8453:0x4200000000000000000000000000000000000006": { symbol: "WETH", decimals: 18 },
  "8453:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": { symbol: "USDC", decimals: 6 },
  "8453:0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca": { symbol: "USDbC", decimals: 6 },
  "8453:0xfde4c96c8593536e31f229ea8f37b2ada2699bb2": { symbol: "USDT", decimals: 6 },
  "8453:0xc1cba3fcea344f92d9239c08c0568f6f2f0ee452": { symbol: "wstETH", decimals: 18 },
  "8453:0x2ae3f1ec7f1f5012cfeab0185bfc7aa3cf0dec22": { symbol: "cbETH", decimals: 18 },
  "8453:0x04c0599ae5a44757c0af6f9ec3b93da8976c150a": { symbol: "weETH", decimals: 18 },
  "8453:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": { symbol: "cbBTC", decimals: 8 },
  "8453:0x820c137fa70c8691f0e44dc420a5e53c168921dc": { symbol: "USDS", decimals: 18 },
  "8453:0xe00bd3df25fb187d6abbb620b3dfd19839947b81": { symbol: "PT-mooAeroCLM", decimals: 18 },
  "8453:0x1c7877051af66a0bc519f1245eb1facfdb2f2a41": { symbol: "mooAeroCLM", decimals: 18 },
  "8453:0x940181a94a35a4569e4529a3cdfb74e38fd98631": { symbol: "AERO", decimals: 18 },

  // Arbitrum One (42161)
  "42161:0x82af49447d8a07e3bd95bd0d56f35241523fbab1": { symbol: "WETH", decimals: 18 },
  "42161:0xaf88d065e77c8cc2239327c5edb3a432268e5831": { symbol: "USDC", decimals: 6 },
  "42161:0xff970a61a04b1ca14834a43f5de4533ebddb5cc8": { symbol: "USDC.e", decimals: 6 },
  "42161:0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9": { symbol: "USDT", decimals: 6 },
  "42161:0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": { symbol: "DAI", decimals: 18 },
  "42161:0x5979d7b546e38e414f7e9822514be443a4800529": { symbol: "wstETH", decimals: 18 },
  "42161:0x2f2a2543b76a4166549f7aab2e75bef0aefc5b0f": { symbol: "WBTC", decimals: 8 },
  "42161:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": { symbol: "cbBTC", decimals: 8 },
  "42161:0x0a1a1a107e45b7ced86833863f482bc5f4ed82ef": { symbol: "USDai", decimals: 18 },
  "42161:0x0b2b2b2076d95dda7817e785989fe353fe955ef9": { symbol: "sUSDai", decimals: 18 },
};

const NATIVE_ETH_META: CanonicalAssetMeta = { symbol: "ETH", decimals: 18 };
const SUPPORTED_NATIVE_CHAIN_KEYS = new Set(["1", "10", "8453", "42161"]);
const MAX_ASSET_LABEL_CACHE_SIZE = 256;

/** O(1) lookup tables derived once from `CANONICAL_ASSET_META` (first-match semantics preserved). */
const CANONICAL_ASSET_BY_KEY = new Map<string, CanonicalAssetMeta>(
  Object.entries(CANONICAL_ASSET_META),
);
const CANONICAL_ASSET_BY_SYMBOL = new Map<string, CanonicalAssetMeta>();
for (const meta of Object.values(CANONICAL_ASSET_META)) {
  const symLower = meta.symbol.toLowerCase();
  if (!CANONICAL_ASSET_BY_SYMBOL.has(symLower)) {
    CANONICAL_ASSET_BY_SYMBOL.set(symLower, meta);
  }
}
const ASSET_LABEL_CACHE = new Map<string, { symbol: string; decimals: number | null }>();

export function normalizeAssetChainKey(prefix: string): string {
  const normalized = prefix.trim().toLowerCase();
  switch (normalized) {
    case "1":
    case "eth":
    case "mainnet":
    case "ethereum":
    case "ethereum-mainnet":
    case "ethereum_mainnet":
    case "ethereum mainnet":
      return "1";
    case "10":
    case "op":
    case "optimism":
    case "op-mainnet":
    case "op_mainnet":
    case "op mainnet":
    case "optimism-mainnet":
    case "optimism_mainnet":
    case "optimism mainnet":
      return "10";
    case "8453":
    case "base":
    case "base-mainnet":
    case "base_mainnet":
    case "base mainnet":
      return "8453";
    case "42161":
    case "arb":
    case "arbitrum":
    case "arbitrum-one":
    case "arbitrum_one":
    case "arbitrum one":
      return "42161";
    default:
      return normalized;
  }
}

function resolveAssetLabelUncached(assetId: string): { symbol: string; decimals: number | null } {
  const trimmed = assetId.trim();
  const lower = trimmed.toLowerCase();
  if (
    lower === "native" ||
    lower === "eth" ||
    (lower.endsWith(":native") &&
      SUPPORTED_NATIVE_CHAIN_KEYS.has(normalizeAssetChainKey(lower.slice(0, -7))))
  ) {
    return NATIVE_ETH_META;
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx >= 0) {
    const chainKey = normalizeAssetChainKey(lower.slice(0, colonIdx));
    const addrLower = lower.slice(colonIdx + 1);
    const known = CANONICAL_ASSET_BY_KEY.get(`${chainKey}:${addrLower}`);
    if (known) return known;
  }
  // Bare symbols are used by the compact API. Never resolve a chain-qualified
  // address by suffix, substring or a token from another chain.
  if (colonIdx < 0) {
    const meta = CANONICAL_ASSET_BY_SYMBOL.get(lower);
    if (meta) return meta;
  }
  const suffix = colonIdx >= 0 ? trimmed.slice(colonIdx + 1) : trimmed;
  if (suffix.startsWith("0x") && suffix.length > 12) {
    return { symbol: `${suffix.slice(0, 6)}…${suffix.slice(-4)}`, decimals: null };
  }
  return { symbol: suffix || "TOKEN", decimals: null };
}

export function assetLabelFromId(assetId: string): { symbol: string; decimals: number | null } {
  const cached = ASSET_LABEL_CACHE.get(assetId);
  if (cached !== undefined) return cached;
  const resolved = resolveAssetLabelUncached(assetId);
  if (ASSET_LABEL_CACHE.size >= MAX_ASSET_LABEL_CACHE_SIZE) {
    const oldestKey = ASSET_LABEL_CACHE.keys().next().value;
    if (oldestKey !== undefined) ASSET_LABEL_CACHE.delete(oldestKey);
  }
  ASSET_LABEL_CACHE.set(assetId, resolved);
  return resolved;
}

function baseUnit(raw: unknown) {
  const asset = assetLabelFromId(strVal(raw));
  const decimal = (value: unknown) => normalizeBaseCurrencyDecimal(value, asset.decimals);
  function numeric(value: unknown): number | null {
    const scaled = decimal(value);
    return scaled !== null && Number.isFinite(Number(scaled)) ? Number(scaled) : null;
  }
  return { ...asset, decimal, numeric };
}

export function normalizeBaseSymbol(raw: unknown): string {
  return baseUnit(raw).symbol;
}

export function formatModuleImportSnippet(mod: ProtocolModuleEntry): string {
  if (mod.importSnippet) return mod.importSnippet;
  const alias = mod.protocols[0] ?? mod.id.replace(/^(protocol_|archetype_|provider_)/, "");
  return [
    `module "${alias}" {`,
    `  source  = "${mod.path}"`,
    `  version = "${mod.version}"`,
    `  sha256  = "sha256:${mod.sha256}"`,
    `}`,
  ].join("\n");
}

// ============================================================================
// Execution DAG -> Rail Map View Model Adapter
// ============================================================================

/** Layout constants shared with the Rail Map view (world units, pre-zoom). */
export const RAIL_LANE_HEIGHT = 228;
export const RAIL_NODE_W = 216;
export const RAIL_NODE_H = 120;
export const RAIL_NODE_GAP_X = 36;
export const RAIL_NODE_TOP = 74;
export const RAIL_ORIGIN_X = 36;

function prettifyArrows(label: string): string {
  if (!label.includes("->") && !label.includes("=>")) return label;
  return label.replace(/\s*->\s*/g, " → ").replace(/\s*=>\s*/g, " ⇒ ");
}

function firstNonEmptyString(...vals: unknown[]): string | null {
  for (const v of vals) {
    if (typeof v === "string" && v.trim() !== "") return v.trim();
  }
  return null;
}

/** Real lowered call evidence carried by the DTO (never synthesized). */
function extractLoweredCall(rec: JsonRecord): string | null {
  const direct = firstNonEmptyString(
    rec.lowered_call,
    rec.loweredCall,
    rec.abi_call,
    rec.abiCall,
    rec.call_signature,
    rec.decoded_call,
  );
  if (direct) return direct;
  const call = asRec(rec.call) ?? asRec(rec.contract_call);
  const method = firstNonEmptyString(rec.method_name, call?.method_name);
  const selector = firstNonEmptyString(rec.selector_hex, call?.selector_hex);
  const target = firstNonEmptyString(rec.target, call?.target);
  const calldata = firstNonEmptyString(
    rec.encoded_calldata_hex,
    rec.calldata_hex,
    rec.calldata,
    rec.data_hex,
    call?.encoded_calldata_hex,
  );
  const parts: string[] = [];
  if (method || selector) {
    parts.push(`${method ?? "fn"}${selector ? ` [${selector}]` : ""}`);
  }
  if (target) parts.push(`target ${target}`);
  if (calldata) parts.push(`calldata ${calldata}`);
  return parts.length > 0 ? parts.join("\n") : null;
}

function formatFlowItem(item: unknown): string | null {
  const t = asRec(item);
  if (!t) return null;
  const asset = strVal(t.asset);
  const meta = assetLabelFromId(asset);
  const amountRaw = strVal(t.amount_raw).trim();
  if (amountRaw) {
    return meta.decimals !== null
      ? `${formatTokenQtyFromRaw(amountRaw, meta.decimals)} ${meta.symbol}`
      : `${amountRaw} raw ${meta.symbol}`;
  }
  const display = strVal(t.display).trim();
  return display || null;
}

function formatFlowList(list: unknown[]): string | null {
  if (list.length === 0) return null;
  if (list.length === 1) return formatFlowItem(list[0]);
  const parts: string[] = [];
  for (let i = 0; i < list.length; i += 1) {
    const formatted = formatFlowItem(list[i]);
    if (formatted !== null) parts.push(formatted);
  }
  return parts.length > 0 ? parts.join(" + ") : null;
}

function formatMinFlowItem(item: unknown): string | null {
  const t = asRec(item);
  if (!t) return null;
  const asset = strVal(t.asset);
  const meta = assetLabelFromId(asset);
  const amountRaw = strVal(t.amount_raw).trim();
  if (amountRaw) {
    if (meta.decimals !== null) {
      return `min ${formatExactDecimalWithGrouping(amountRaw, meta.decimals)} ${meta.symbol}`;
    }
    return `min ${amountRaw} raw ${meta.symbol}`;
  }
  const display = strVal(t.display).trim();
  if (!display) return null;
  return /^min(\b|_)/i.test(display) ? display : `min ${display}`;
}

export function normalizeRailDag(
  planRaw: unknown,
  simRaw?: unknown,
): RailDagData | null {
  const plan = asRec(planRaw);
  if (!plan) return null;

  // Support pre-normalized RailDagData directly (e.g. from E2E mock route)
  if (Array.isArray(plan.nodes) && Array.isArray(plan.edges) && Array.isArray(plan.bundles)) {
    return plan as unknown as RailDagData;
  }

  const dag = asRec(plan.dag);
  if (!dag) return null;

  const rawNodes = asArr(dag.nodes);
  const rawEdges = asArr(dag.edges);
  const rawBundles = asArr(dag.atomic_bundles);
  const rawBoundaries = asArr(dag.async_boundaries);

  if (rawNodes.length === 0) return null;

  const sim = asRec(simRaw);
  const guardReceipts = asArr(sim?.guard_pin_receipts);
  const primaryGuardAddr = strVal(asRec(guardReceipts[0])?.guard_address);
  const unit = baseUnit(plan.base_currency);
  const baseCurrency = unit.symbol;

  const planId = strVal(plan.plan_id, "plan");
  const asyncStrategy =
    strVal(plan.async_strategy) === "sequential_source_first"
      ? "sequential_source_first"
      : "parallel_pre_async";

  // Discover distinct chains in order with O(1) lane lookup
  const chainOrder: string[] = [];
  const chainLaneIndex = new Map<string, number>();
  for (const rn of rawNodes) {
    const ch = normalizeChainDisplay(asRec(rn)?.chain);
    if (!chainLaneIndex.has(ch)) {
      chainLaneIndex.set(ch, chainOrder.length);
      chainOrder.push(ch);
    }
  }
  if (chainOrder.length === 0) {
    chainLaneIndex.set("Base", 0);
    chainOrder.push("Base");
  }

  // Map node index -> bundle (real lowering evidence: target backend + calldata hash)
  const nodeBundleMap = new Map<
    number,
    { id: string; wave: number; target: string; calldataHash: string | null }
  >();
  for (const rb of rawBundles) {
    const b = asRec(rb);
    if (!b) continue;
    const bid = `B${numVal(b.bundle_id, 1)}`;
    const wave = numVal(b.wave, 0);
    const target = strVal(b.target, "weiroll");
    const calldataHash = firstNonEmptyString(b.calldata_hash);
    for (const idx of asArr(b.node_indices)) {
      nodeBundleMap.set(numVal(idx, -1), { id: bid, wave, target, calldataHash });
    }
  }

  const nodeIdByIndex = new Map<number, string>();
  const labelByIndex = new Map<number, string>();
  rawNodes.forEach((rn, i) => {
    const rec = asRec(rn);
    const idx = numVal(rec?.idx ?? rec?.index, i);
    nodeIdByIndex.set(idx, `n-${idx}`);
    labelByIndex.set(idx, prettifyArrows(strVal(rec?.label, `#${idx + 1}`)));
  });

  // Single O(E) pass over rawEdges: pre-index dependencies, incoming predecessor indices,
  // first incoming/outgoing edges per node, and normalized RailEdgeData[] together.
  const depsByNode = new Map<number, string[]>();
  const incomingFromByNode = new Map<number, number[]>();
  const firstIncomingEdgeByNode = new Map<number, JsonRecord>();
  const firstOutgoingEdgeByNode = new Map<number, JsonRecord>();
  const edges: RailEdgeData[] = [];
  let firstAsyncBridgeFromId: string | null = null;

  for (let i = 0; i < rawEdges.length; i += 1) {
    const e = asRec(rawEdges[i]);
    if (!e) continue;
    const fromIdx = numVal(e.from, -1);
    const toIdx = numVal(e.to, -1);

    if (!firstIncomingEdgeByNode.has(toIdx)) {
      firstIncomingEdgeByNode.set(toIdx, e);
    }
    if (!firstOutgoingEdgeByNode.has(fromIdx)) {
      firstOutgoingEdgeByNode.set(fromIdx, e);
    }

    let inList = incomingFromByNode.get(toIdx);
    if (!inList) {
      inList = [];
      incomingFromByNode.set(toIdx, inList);
    }
    inList.push(fromIdx);

    const fromLabel = labelByIndex.get(fromIdx);
    if (fromLabel) {
      let depList = depsByNode.get(toIdx);
      if (!depList) {
        depList = [];
        depsByNode.set(toIdx, depList);
      }
      depList.push(`#${fromIdx + 1} ${fromLabel}`);
    }

    const fromId = nodeIdByIndex.get(fromIdx);
    const toId = nodeIdByIndex.get(toIdx);
    if (!fromId || !toId) continue;

    const rawKind = strVal(e.kind, "token_flow");
    const kind: RailEdgeData["kind"] =
      rawKind === "async_bridge_arrival"
        ? "async_bridge"
        : rawKind === "snapshot_guard"
          ? "guard"
          : rawKind === "resource_order"
            ? "order"
            : "data";
    const rawEdgeState = strVal(e.state ?? e.status, "").toLowerCase();
    if (kind === "async_bridge" && firstAsyncBridgeFromId === null) {
      firstAsyncBridgeFromId = fromId;
    }
    edges.push({
      id: `e-${i}`,
      from: fromId,
      to: toId,
      kind,
      live: kind === "async_bridge" && (rawEdgeState === "in_flight" || rawEdgeState === "live"),
    });
  }

  // Deterministic column layout: per-lane cursor; cross-lane (async) dependents drop straight
  // down under their source column; same-lane dependents sit one column to the right.
  const laneCursors = new Map<string, number>();
  const columnByIndex = new Map<number, number>();
  const chainByIndex = new Map<number, string>();
  const nodes: RailNodeData[] = [];
  const nodeById = new Map<string, RailNodeData>();
  const nodeCoords = new Map<number, { x: number; y: number; chain: string }>();
  let maxNodeX = RAIL_ORIGIN_X + RAIL_NODE_W;
  let firstKindBridgeNode: RailNodeData | undefined;

  rawNodes.forEach((rn, i) => {
    const rec = asRec(rn) ?? {};
    const idx = numVal(rec.idx ?? rec.index, i);
    const chain = normalizeChainDisplay(rec.chain);
    chainByIndex.set(idx, chain);
    const laneIdx = chainLaneIndex.get(chain) ?? 0;
    const bundleInfo = nodeBundleMap.get(idx);
    const wave = numVal(rec.wave, bundleInfo?.wave ?? 0);

    let col = laneCursors.get(chain) ?? 0;
    const incomingFrom = incomingFromByNode.get(idx);
    if (incomingFrom) {
      for (let j = 0; j < incomingFrom.length; j += 1) {
        const fromIdx = incomingFrom[j]!;
        const srcCol = columnByIndex.get(fromIdx);
        if (srcCol === undefined) continue;
        const sameLane = chainByIndex.get(fromIdx) === chain;
        const candidate = sameLane ? srcCol + 1 : srcCol;
        if (candidate > col) col = candidate;
      }
    }
    columnByIndex.set(idx, col);
    laneCursors.set(chain, col + 1);

    const x = RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X);
    const y = RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT;
    nodeCoords.set(idx, { x, y, chain });
    const rightEdge = x + RAIL_NODE_W;
    if (i === 0 || rightEdge > maxNodeX) {
      maxNodeX = rightEdge;
    }

    const kindStr = strVal(rec.kind, "deposit");
    const stageRaw = strVal(rec.stage).toLowerCase();
    const stage: RailNodeData["stage"] =
      kindStr === "compile_pure" || stageRaw === "constant"
        ? "CONST"
        : kindStr === "offchain_read" || stageRaw === "snapshot"
          ? "SNAP"
          : kindStr === "assert" || stageRaw === "receipt"
            ? "RCPT"
            : "TX";

    // Truthful pre-broadcast status (P0-3): NEVER infer "succeeded" for wave 0, "live" for bridges,
    // or "final-sealed" for guards before broadcast. Map ONLY explicit backend-reported execution
    // states; pre-broadcast planned/ready steps share one honest "simulated" status.
    const rawState = strVal(rec.execution_status ?? rec.status ?? rec.state, "simulated").toLowerCase();
    const status: StatusGlyphState =
      rawState === "failed" || rawState === "reverted"
        ? "failed"
        : rawState === "blocked" || rawState === "critical"
          ? "critical"
          : rawState === "caution" || rawState === "warning"
            ? "caution"
            : rawState === "live" || rawState === "broadcasting" || rawState === "executing"
              ? "live"
              : rawState === "succeeded" || rawState === "confirmed"
                ? "succeeded"
                : rawState === "final_sealed" || rawState === "finalized" || rawState === "settled"
                  ? "final-sealed"
                  : rawState === "skipped"
                    ? "skipped"
                    : "simulated";

    const incomingEdge = firstIncomingEdgeByNode.get(idx) ?? null;
    const outgoingEdge = firstOutgoingEdgeByNode.get(idx) ?? null;

    const rawTokenIn = asArr(rec.token_in);
    const rawTokenOut = asArr(rec.token_out);
    const explicitTokenInAssets =
      rawTokenIn.length === 0
        ? EMPTY_STRING_ARRAY
        : rawTokenIn
            .map((item) => strVal(asRec(item)?.asset).trim())
            .filter((asset) => asset !== "");
    const explicitTokenOutAssets =
      rawTokenOut.length === 0
        ? EMPTY_STRING_ARRAY
        : rawTokenOut
            .map((item) => strVal(asRec(item)?.asset).trim())
            .filter((asset) => asset !== "");

    const tokenIn =
      formatFlowList(rawTokenIn) ??
      (incomingEdge?.asset ? formatFlowItem(incomingEdge) : null);
    const minOutRec = asRec(rec.min_amount_out);
    const minAmountOut = formatMinFlowItem(rec.min_amount_out);
    const minAmountOutRaw =
      minAmountOut !== null && minOutRec ? strVal(minOutRec.amount_raw).trim() || null : null;
    const minAmountOutAsset =
      minAmountOut !== null && minOutRec ? strVal(minOutRec.asset).trim() || null : null;
    // Nodes carrying an explicit swap `min_amount_out` take `tokenOut` STRICTLY from explicit
    // `rec.token_out` — NEVER fall back to `outgoingEdge` (which may represent one downstream
    // split allocation smaller than the swap floor).
    const explicitTokenOut = formatFlowList(rawTokenOut);
    const tokenOut =
      explicitTokenOut ??
      (minAmountOut === null && outgoingEdge?.asset ? formatFlowItem(outgoingEdge) : null);

    const valRaw = outgoingEdge?.base_value_raw ?? incomingEdge?.base_value_raw;
    const valueBase = unit.decimal(valRaw);

    const node: RailNodeData = {
      id: `n-${idx}`,
      stepIndex: idx + 1,
      label: labelByIndex.get(idx) ?? `#${idx + 1}`,
      protocol: firstNonEmptyString(rec.protocol, rec.protocol_slug),
      kind: kindStr,
      chain,
      wave,
      bundleId: bundleInfo?.id ?? null,
      stage,
      status,
      tokenIn,
      tokenOut,
      explicitTokenInAssets,
      explicitTokenOutAssets,
      minAmountOut,
      minAmountOutRaw,
      minAmountOutAsset,
      valueBase,
      baseCurrency,
      x,
      y,
      dependsOn: depsByNode.get(idx) ?? [],
      abiCall: extractLoweredCall(rec),
      bundleCalldataHash: bundleInfo?.calldataHash ?? null,
      executionTarget: bundleInfo?.target ?? null,
      guardPin: kindStr === "assert" && primaryGuardAddr ? primaryGuardAddr : undefined,
    };
    nodes.push(node);
    if (!nodeById.has(node.id)) {
      nodeById.set(node.id, node);
    }
    if (firstKindBridgeNode === undefined && kindStr === "bridge") {
      firstKindBridgeNode = node;
    }
  });

  const bundles: RailBundleData[] = [];
  for (const rb of rawBundles) {
    const b = asRec(rb);
    if (!b) continue;
    const rawIndices = asArr(b.node_indices);
    const indices: number[] = [];
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let matchedCoords = 0;

    for (let j = 0; j < rawIndices.length; j += 1) {
      const idx = numVal(rawIndices[j], -1);
      indices.push(idx);
      const c = nodeCoords.get(idx);
      if (c !== undefined) {
        matchedCoords += 1;
        if (c.x < minX) minX = c.x;
        const right = c.x + RAIL_NODE_W;
        if (right > maxX) maxX = right;
        if (c.y < minY) minY = c.y;
      }
    }
    if (matchedCoords === 0) continue;

    const bid = `B${numVal(b.bundle_id, 1)}`;
    const wave = numVal(b.wave, 0);
    const target = strVal(b.target, "weiroll");

    bundles.push({
      id: bid,
      label: `${bid} · ${target}`,
      chain: normalizeChainDisplay(b.chain),
      wave,
      target,
      nodeIds: indices.map((idx) => `n-${idx}`),
      x: minX - 16,
      y: minY - 30,
      width: maxX - minX + 32,
      height: RAIL_NODE_H + 40,
    });
  }

  const resolvedBridgeNode =
    (firstAsyncBridgeFromId !== null ? nodeById.get(firstAsyncBridgeFromId) : undefined) ??
    firstKindBridgeNode;
  const boundaryX = resolvedBridgeNode
    ? resolvedBridgeNode.x + RAIL_NODE_W / 2
    : RAIL_ORIGIN_X + RAIL_NODE_W;

  const boundaries: RailAsyncBoundaryData[] = [];
  rawBoundaries.forEach((rab, i) => {
    const ab = asRec(rab);
    if (!ab) return;
    const rawStatus = strVal(ab.status, "pending").toLowerCase();
    // Pre-broadcast plans never fabricate an attested/live bridge before broadcast unless
    // the backend explicitly reports settled/approved/in_flight execution progress.
    const status: RailAsyncBoundaryData["status"] =
      rawStatus === "settled" || rawStatus === "approved"
        ? "bridge-finalized"
        : rawStatus === "in_flight"
          ? "bridge-attested"
          : "bridge-pending";
    const p50 = nullableNum(ab.expected_arrival_p50_secs);
    const p95 = nullableNum(ab.expected_arrival_p95_secs);

    boundaries.push({
      id: `AB-${numVal(ab.boundary_id, i + 1)}`,
      label: `${normalizeChainDisplay(ab.source_chain)} → ${normalizeChainDisplay(ab.dest_chain)}`,
      protocol: strVal(ab.bridge_protocol, "bridge"),
      status,
      scheduledEta:
        p50 !== null && p95 !== null ? `p50 ${p50} s · p95 ${p95} s` : "—",
      actualElapsed: rawStatus,
      x: boundaryX,
      y: RAIL_LANE_HEIGHT + 4,
    });
  });

  const worldWidth = maxNodeX + 40;
  const worldHeight = Math.max(260, chainOrder.length * RAIL_LANE_HEIGHT);

  return {
    planId,
    asyncStrategy,
    chains: chainOrder,
    nodes,
    edges,
    bundles,
    boundaries,
    worldWidth,
    worldHeight,
  };
}

// ============================================================================
// GET /v1/review/latest -> ReviewDeskData Adapter
// ============================================================================

export function normalizeLatestReviewResponse(raw: unknown): LatestReviewPayload {
  const rec = asRec(raw);
  if (!rec) {
    return {
      status: "empty",
      passed: false,
      signable: false,
      serverUnixSecs: Math.floor(Date.now() / 1000),
      review: null,
      railDag: null,
    };
  }

  const serverUnixSecs = numVal(
    rec.server_unix_secs ?? rec.frozen_unix_secs,
    Math.floor(Date.now() / 1000),
  );
  const statusRaw = strVal(rec.status, "empty").toLowerCase();
  const status: LatestReviewPayload["status"] =
    statusRaw === "ready" ||
    statusRaw === "preview_offline" ||
    statusRaw === "blocked" ||
    statusRaw === "expired"
      ? statusRaw
      : "empty";

  // Fail-closed booleans (NEVER default to true!). Top-level `passed: false`, `signable: false`
  // or any status other than "ready" is authoritative: nested simulation payloads can only ever
  // DOWNGRADE the verdict, never upgrade it.
  const isLive = !("source" in rec) || rec.source === "live";
  const topPassed = rec.passed === true;
  const topSignable = rec.signable === true && isLive && statusRaw === "ready" &&
    Number.isSafeInteger(rec.server_unix_secs) && serverUnixSecs > 0 &&
    (!("guard_verified_onchain" in rec) || rec.guard_verified_onchain === true);

  if (status === "empty" && !rec.simulation && !rec.review) {
    return {
      status: "empty",
      passed: false,
      signable: false,
      serverUnixSecs,
      review: null,
      railDag: null,
    };
  }

  // If Playwright or caller passed a pre-normalized `review` object directly, preserve safely
  const preNormalized = asRec(rec.review);
  if (preNormalized && typeof preNormalized.planId === "string") {
    const nestedPassed = preNormalized.passed === true;
    const nestedSignable = preNormalized.signable === true && rec.guard_verified_onchain === true;
    const reviewData = {
      ...(preNormalized as unknown as ReviewDeskData),
      passed: topPassed && nestedPassed,
      signable: topSignable && nestedSignable && topPassed && nestedPassed,
    };
    const railDag = rec.railDag
      ? (rec.railDag as RailDagData)
      : normalizeRailDag(rec.plan, rec.simulation);
    return {
      status: status === "empty" ? "ready" : status,
      passed: reviewData.passed,
      signable: reviewData.signable,
      serverUnixSecs,
      review: reviewData,
      railDag,
    };
  }

  // Normalize canonical Rust `LatestReviewResponse` (`plan: PlanApiResponse`, `simulation: SimulateResponse`)
  const sim = asRec(rec.simulation);
  const plan = asRec(rec.plan);
  if (!sim) {
    return {
      status: "empty",
      passed: false,
      signable: false,
      serverUnixSecs,
      review: null,
      railDag: normalizeRailDag(plan, null),
    };
  }

  const report = asRec(sim.report) ?? {};
  const dv = asRec(sim.dual_valuation) ?? asRec(report.dual_valuation) ?? {};
  const fb = asRec(dv.friction_breakdown) ?? {};
  const cert = asRec(sim.certificate) ?? asRec(report.certificate);
  const blockRef = asRec(cert?.block_ref) ?? asRec(report.block_ref);
  const gas = asRec(report.gas_breakdown) ?? {};

  const unit = baseUnit(dv.base_currency ?? plan?.base_currency);
  const baseCurrency = unit.symbol;
  const onchainMarkBase = unit.decimal(dv.onchain_mark_base);
  const swapRealizableBase = unit.decimal(dv.swap_realizable_base);
  const rawJointRealizable = unit.decimal(dv.joint_realizable_base);
  const hasJointQuote = rawJointRealizable !== null;
  const jointRealizableBase = rawJointRealizable ?? swapRealizableBase;
  const rawMandateCap = nullableNum(
    sim.mandate_cap_bps ?? report.mandate_cap_bps ?? dv.mandate_cap_bps,
  );
  const mandateCapBps = rawMandateCap !== null && rawMandateCap > 0 ? rawMandateCap : null;

  const markNum = Number(onchainMarkBase ?? "0");
  const exitNum = Number(swapRealizableBase ?? "0");
  const rawGap = unit.decimal(dv.inefficiency_gap_base);
  const inefficiencyGapBase = rawGap !== null
    ? rawGap === "0" ? "0" : "-" + rawGap.replace(/^[+-]/, "")
    : onchainMarkBase !== null && swapRealizableBase !== null ? Number((exitNum - markNum).toFixed(6)).toString() : null;
  const inefficiencyGapBps = nullableNum(dv.inefficiency_gap_bps);

  const slippageNum = Math.abs(Number(unit.decimal(fb.slippage_base) ?? "0"));
  const protoFeeNum = Math.abs(
    Number(unit.decimal(fb.protocol_exit_fees_base) ?? "0"),
  );
  const gasFeeNum = Math.abs(Number(unit.decimal(fb.gas_cost_base) ?? "0"));
  const leakNum = Math.abs(Number(unit.decimal(fb.unexplained_leak_base) ?? "0"));

  const bridgeSteps: ProceedsBridgeStep[] = [];
  if (onchainMarkBase !== null) {
    bridgeSteps.push({
      id: "gross",
      kind: "gross",
      deltaBase: markNum,
      pattern: "principal",
    });
  }
  if (slippageNum > 0) {
    bridgeSteps.push({
      id: "slippage",
      kind: "slippage",
      deltaBase: -slippageNum,
      pattern: "costs",
    });
  }
  if (protoFeeNum > 0) {
    bridgeSteps.push({
      id: "protocol_fees",
      kind: "protocol_fees",
      deltaBase: -protoFeeNum,
      pattern: "costs",
    });
  }
  if (gasFeeNum > 0) {
    bridgeSteps.push({
      id: "gas",
      kind: "gas",
      deltaBase: -gasFeeNum,
      pattern: "costs",
    });
  }
  if (leakNum > 0) {
    bridgeSteps.push({
      id: "leak",
      kind: "leak",
      deltaBase: -leakNum,
      pattern: "costs",
    });
  }
  if (swapRealizableBase !== null) {
    bridgeSteps.push({
      id: "net",
      kind: "net",
      deltaBase: exitNum,
      pattern: "yield",
    });
  }

  // Build Net Asset Flows from `report.token_deltas`
  const blockChain = normalizeChainDisplay(blockRef?.chain ?? "base");
  const blockNum = numVal(blockRef?.number, 0);
  const pinnedBlocks: PinnedBlockInfo[] = blockRef
    ? [
        {
          chain: blockChain,
          number: blockNum,
          hash: strVal(blockRef.hash),
          timestamp: numVal(blockRef.timestamp, serverUnixSecs),
        },
      ]
    : [];

  const flows: NetAssetFlowRow[] = [];
  const tokenDeltas = asArr(report.token_deltas);
  let assignedPrimaryOut = false;
  let assignedPrimaryIn = false;

  tokenDeltas.forEach((td, i) => {
    const recTd = asRec(td);
    if (!recTd) return;
    const assetRaw = strVal(recTd.asset);
    const assetMeta = assetLabelFromId(assetRaw);
    const deltaRaw = strVal(recTd.delta_raw_signed ?? recTd.delta_raw, "0");
    const isOut = deltaRaw.startsWith("-");
    const absRaw = deltaRaw.replace(/^[+-]/, "");

    // Parse exact display label & symbol from backend `display` field (e.g. "+148.200000 AERO")
    const displayStr = strVal(recTd.display).trim();
    const displayParts = displayStr ? displayStr.split(/\s+/) : [];
    const parsedSymbol =
      displayParts.length >= 2 ? displayParts.slice(1).join(" ") : assetMeta.symbol;
    const rawQtyPart =
      assetMeta.decimals !== null && /^[0-9]+$/.test(absRaw)
        ? `${isOut ? "−" : "+"}${formatExactDecimalWithGrouping(absRaw, assetMeta.decimals)}`
        : displayParts.length >= 1 && displayParts[0]
          ? displayParts[0].replace(/^-/, "−")
          : `${isOut ? "−" : "+"}${absRaw} raw`;

    // Derive chain per delta from `<chain_id>:<address>` prefix when available
    const colonIdx = assetRaw.indexOf(":");
    const deltaChain =
      colonIdx > 0 ? normalizeChainDisplay(assetRaw.slice(0, colonIdx)) : blockChain;

    const explicitValBase = unit.decimal(recTd.value_base_raw);
    let markBase: string | null = explicitValBase;
    let exitBase: string | null = explicitValBase;
    let rowMarkOutcome = normalizeOutcome(dv.mark_outcome);
    let rowUnwindOutcome = normalizeOutcome(dv.unwind_outcome);

    if (explicitValBase === null) {
      if (isOut && !assignedPrimaryOut) {
        assignedPrimaryOut = true;
        markBase = onchainMarkBase ? `-${onchainMarkBase}` : null;
        exitBase = onchainMarkBase ? `-${onchainMarkBase}` : null;
      } else if (!isOut && !assignedPrimaryIn) {
        assignedPrimaryIn = true;
        markBase = onchainMarkBase;
        exitBase = swapRealizableBase;
      } else {
        // Secondary reward / ancillary leg without individual base valuation: NEVER duplicate portfolio mark!
        markBase = null;
        exitBase = null;
        rowMarkOutcome = "unpriced";
        rowUnwindOutcome = "unpriced";
      }
    }

    flows.push({
      id: `flow-${i}`,
      direction: isOut ? "out" : "in",
      chain: deltaChain,
      asset: parsedSymbol,
      formattedQty: rawQtyPart,
      markBase,
      exitBase,
      markOutcome: rowMarkOutcome,
      unwindOutcome: rowUnwindOutcome,
      source: "Local REVM simulation",
      block: blockNum > 0 ? `${deltaChain} #${blockNum.toLocaleString("en-US")}` : deltaChain,
      method: isOut
        ? "Wallet funding transfer"
        : markBase !== null
          ? "Simulated receipt & unwind check"
          : "Secondary protocol incentive delta",
    });
  });

  if (flows.length === 0 && onchainMarkBase !== null) {
    flows.push(
      {
        id: "flow-in-summary",
        direction: "out",
        chain: blockChain,
        asset: "Strategy funding",
        formattedQty: "1 bundle",
        markBase: `-${onchainMarkBase}`,
        exitBase: `-${onchainMarkBase}`,
        markOutcome: normalizeOutcome(dv.mark_outcome),
        unwindOutcome: normalizeOutcome(dv.unwind_outcome),
        source: "Local REVM simulation",
        block: blockNum > 0 ? `${blockChain} #${blockNum.toLocaleString("en-US")}` : blockChain,
        method: "Declared funding input",
      },
      {
        id: "flow-out-summary",
        direction: "in",
        chain: blockChain,
        asset: "Simulated position output",
        formattedQty: "1 receipt",
        markBase: onchainMarkBase,
        exitBase: swapRealizableBase,
        markOutcome: normalizeOutcome(dv.mark_outcome),
        unwindOutcome: normalizeOutcome(dv.unwind_outcome),
        source: "Local REVM simulation",
        block: blockNum > 0 ? `${blockChain} #${blockNum.toLocaleString("en-US")}` : blockChain,
        method: "Dual-valuation output",
      },
    );
  }

  // Risk alerts
  const rawAlerts = asArr(report.risk_alerts);
  const riskAlerts: RiskAlertItem[] = rawAlerts.map((ra, idx) => {
    const a = asRec(ra) ?? {};
    const sev = strVal(a.severity, "warning").toLowerCase();
    const alertId = strVal(a.alert_id, `alert-${idx}`);
    const details = asRec(a.details) ?? {};
    const evidence = Object.entries(details)
      .filter(([key, value]) => key !== "kind" && value !== null && value !== undefined)
      .map(([key, value]) => ({
        key,
        value:
          typeof value === "string" || typeof value === "number" || typeof value === "boolean"
            ? String(value)
            : JSON.stringify(value),
      }));
    const rawStepRef = a.step_id ?? a.node_id ?? a.node_index ?? a.step_index;
    const stepRef =
      typeof rawStepRef === "number"
        ? `n-${rawStepRef}`
        : typeof rawStepRef === "string" && rawStepRef.trim()
          ? rawStepRef.trim()
          : alertId;
    const summary = strVal(a.summary ?? a.message, "Simulation risk alert flagged.")
      // The slab headline already says "Do not sign."; drop the shouted severity prefix.
      .replace(/^\s*(?:CRITICAL|WARNING|INFO)\s*:\s*/i, "")
      .replace(/2\s*\^\s*256\s*-\s*1/g, "2\u00B2\u2075\u2076 \u2212 1");
    return {
      alert_id: alertId,
      severity: sev === "critical" ? "critical" : sev === "info" ? "info" : "warning",
      blocks_approval: a.blocks_approval === true,
      summary,
      counterfactual: strVal(a.counterfactual ?? a.detail) || undefined,
      decodedCall: strVal(a.decoded_call) || undefined,
      stateDiff: strVal(a.state_diff) || undefined,
      evidence,
      stepRef,
    };
  });

  // Guard checks derived truthfully from simulation report & guard receipts
  const guardReceipts = asArr(sim.guard_pin_receipts);
  const hasBlocking = riskAlerts.some((a) => a.blocks_approval);
  const hasWarning = riskAlerts.some((a) => a.severity === "warning");
  const approvalDeltas = asArr(report.approval_deltas);
  const postcondFailed = sim.guard_verified_onchain !== true ||
    [rec, report].some((source) => "guard_verified_onchain" in source && source.guard_verified_onchain !== true) ||
    guardReceipts.some((g) => asRec(g)?.status !== "enforced_verified");
  const guards: SafetyGuardCheck[] = [
    {
      id: "g-revm",
      status: report.success === false ? "critical" : "pass",
      detailKind: report.success === false ? "revm_fail" : "revm_pass",
    },
    {
      id: "g-approvals",
      status: hasBlocking ? "critical" : "pass",
      detailKind: hasBlocking
        ? "approvals_blocked"
        : approvalDeltas.length > 0
          ? "approvals_count"
          : "approvals_none",
      count: approvalDeltas.length,
    },
    {
      id: "g-postcond",
      status: postcondFailed ? "critical" : guardReceipts.length > 0 ? "pass" : "warning",
      detailKind: postcondFailed
        ? "postcond_failed"
        : guardReceipts.length > 0
          ? "postcond_verified"
          : "postcond_missing",
      count: guardReceipts.length,
    },
    {
      id: "g-friction",
      status: hasBlocking ? "critical" : hasWarning ? "warning" : "pass",
      detailKind: inefficiencyGapBps !== null ? "friction_spread" : "friction_outcome",
      bps: inefficiencyGapBps ?? undefined,
      outcome: normalizeOutcome(dv.unwind_outcome),
    },
  ];

  const postConditionPins = guardReceipts.map((gr, idx) => {
    const g = asRec(gr) ?? {};
    return {
      index: idx + 1,
      minOutChecks: numVal(g.min_output_check_count, 0),
      codehashPins: numVal(g.codehash_pin_count, 0),
      status: strVal(g.status, "unknown"),
      guardAddress: strVal(g.guard_address),
    };
  }).filter((pin) => pin.guardAddress !== "");

  // Sankey nodes & links derived mathematically from mark/exit/friction
  const totalFriction = Math.max(0, markNum - exitNum);
  const sankeyNodes: SankeyNodeData[] = [
    {
      id: "sk-in",
      label: flows[0]?.asset ?? "Declared funding",
      column: 0,
      markValue: markNum,
      exitValue: markNum,
      kind: "input",
    },
    {
      id: "sk-route",
      label: `${blockChain} · Local REVM`,
      column: 1,
      markValue: markNum,
      exitValue: Math.max(0, exitNum),
      kind: "intermediate",
    },
    {
      id: "sk-out",
      label: flows[flows.length - 1]?.asset ?? "Realizable output",
      column: 2,
      markValue: markNum,
      exitValue: Math.max(0, exitNum),
      kind: "output",
    },
    ...(totalFriction > 0
      ? [
          {
            id: "sk-leak",
            label: "Slippage, fees & gas",
            column: 2 as const,
            markValue: totalFriction,
            exitValue: totalFriction,
            kind: "leakage" as const,
          },
        ]
      : []),
  ];

  const sankeyLinks: SankeyLinkData[] = [
    {
      id: "skl-1",
      source: "sk-in",
      target: "sk-route",
      markValue: markNum,
      exitValue: markNum,
    },
    {
      id: "skl-2",
      source: "sk-route",
      target: "sk-out",
      markValue: markNum,
      exitValue: Math.max(0, exitNum),
    },
    ...(totalFriction > 0
      ? [
          {
            id: "skl-leak",
            source: "sk-route",
            target: "sk-leak",
            markValue: totalFriction,
            exitValue: totalFriction,
            isLeakage: true,
          },
        ]
      : []),
  ];

  // Gas breakdown (supports BOTH *_base fields AND Rust wei fields proportioned to total_fee_base_raw!)
  const txGasUsed = numVal(gas.tx_gas_used ?? report.gas_used, 0);
  const gasScaleDecimals = Math.min(unit.decimals ?? 6, 8);
  const parseDecimalUnits = (decimalText: string, scale: number): bigint => {
    const clean = decimalText.trim().replace(/^\+/, "");
    if (!/^\d+(?:\.\d+)?$/.test(clean)) return 0n;
    const [intPart = "0", fracPart = ""] = clean.split(".");
    const fracPadded = fracPart.slice(0, scale).padEnd(scale, "0");
    return BigInt(`${intPart}${fracPadded}`);
  };
  const toWeiBigInt = (rawVal: unknown, fallback = 0n): bigint => {
    if (typeof rawVal === "string" && /^\d+$/.test(rawVal.trim())) return BigInt(rawVal.trim());
    if (typeof rawVal === "number" && Number.isFinite(rawVal) && rawVal >= 0) {
      return BigInt(Math.round(rawVal));
    }
    return fallback;
  };
  const formatScaledUnits = (units: bigint, scale: number): string => {
    const raw = scaleRawToDecimalString(units.toString(), scale);
    if (raw === "0") return "0.00";
    if (!raw.includes(".")) return `${raw}.00`;
    const [i, f = ""] = raw.split(".");
    return f.length < 2 ? `${i}.${f.padEnd(2, "0")}` : raw;
  };

  const gasLimit = numVal(gas.gas_limit, Math.max(txGasUsed, 21000));
  const totalFeeStr =
    unit.decimal(gas.total_fee_base_raw ?? gas.total_fee_base) ??
    (gasFeeNum > 0 ? Number(gasFeeNum.toFixed(gasScaleDecimals)).toString() : "0.00");
  const totalFeeUnits = parseDecimalUnits(totalFeeStr, gasScaleDecimals);

  let execFee = unit.decimal(gas.execution_fee_base);
  let l1Fee = unit.decimal(gas.l1_data_fee_base);
  let opFee = unit.decimal(gas.operator_fee_base);
  let blobFee = unit.decimal(gas.blob_fee_base);

  if (execFee === null && l1Fee === null && opFee === null && totalFeeUnits > 0n) {
    const execWei = toWeiBigInt(gas.execution_fee_wei, 0n);
    const l1Wei = toWeiBigInt(gas.l1_data_fee_wei, 0n);
    const opWei = toWeiBigInt(gas.operator_fee_wei, 0n);
    const blobWei = toWeiBigInt(gas.blob_fee_wei, 0n);
    const totalWei = toWeiBigInt(
      gas.total_native_fee_wei,
      execWei + l1Wei + opWei + blobWei,
    );

    if (totalWei > 0n) {
      const mulDivRound = (part: bigint) => (part * totalFeeUnits + totalWei / 2n) / totalWei;
      const execUnits = mulDivRound(execWei);
      const opUnits = mulDivRound(opWei);
      const blobUnits = mulDivRound(blobWei);
      const l1Units =
        l1Wei > 0n
          ? totalFeeUnits > execUnits + opUnits + blobUnits
            ? totalFeeUnits - execUnits - opUnits - blobUnits
            : 0n
          : 0n;
      const finalExecUnits =
        l1Wei > 0n
          ? execUnits
          : totalFeeUnits > opUnits + blobUnits
            ? totalFeeUnits - opUnits - blobUnits
            : 0n;

      execFee = formatScaledUnits(finalExecUnits, gasScaleDecimals);
      l1Fee = formatScaledUnits(l1Units, gasScaleDecimals);
      opFee = formatScaledUnits(opUnits, gasScaleDecimals);
      blobFee = formatScaledUnits(blobUnits, gasScaleDecimals);
    }
  }

  execFee = execFee ?? "0.00";
  l1Fee = l1Fee ?? "0.00";
  opFee = opFee ?? "0.00";
  blobFee = blobFee ?? "0.00";
  const totalFee = totalFeeStr;

  const expiry = nullableNum(cert?.expires_at_unix_secs);
  const expiresAt = expiry !== null && Number.isSafeInteger(expiry) && expiry >= 0 && expiry <= 8640000000000
    ? expiry : null;
  const issuedAt = numVal(blockRef?.timestamp, serverUnixSecs);
  const passed = topPassed && report.success === true && report.passed !== false &&
    sim.passed !== false && sim.can_approve === true && !hasBlocking;
  const certificateMatches = (value: unknown) => {
    const binding = asRec(value);
    return binding !== null && binding.execution_id === sim.execution_id &&
      binding.approval_digest === sim.approval_digest && binding.expires_at_unix_secs === expiresAt;
  };
  const signable = topSignable && passed && sim.signable === true &&
    sim.simulation_mode === "live_fork" && (!("simulation_mode" in rec) || rec.simulation_mode === "live_fork") &&
    !postcondFailed && guardReceipts.length > 0 && postConditionPins.length === guardReceipts.length &&
    unit.decimals !== null && expiresAt !== null && expiresAt > serverUnixSecs &&
    certificateMatches(sim.certificate) && (!("certificate" in report) || certificateMatches(report.certificate)) &&
    (!("plan_id" in report) || report.plan_id === sim.plan_id) &&
    (!("approval_digest" in report) || report.approval_digest === sim.approval_digest);
  const rawTier = strVal(sim.confirmation_tier ?? sim.verdict_tier).toLowerCase();
  const verdictTier: ReviewDeskData["verdictTier"] =
    rawTier === "tier_1_clean" || rawTier === "tier_2_caution_digest" || rawTier === "blocked_hazard"
      ? rawTier
      : null;
  const approvalDigest = strVal(sim.approval_digest);
  const declaredSuffix = strVal(sim.approval_digest_suffix).toLowerCase();
  const approvalDigestSuffix = /^[0-9a-f]{6}$/.test(declaredSuffix)
    ? declaredSuffix
    : approvalDigest.slice(-6).toLowerCase();

  const review: ReviewDeskData = {
    planId: strVal(sim.plan_id ?? plan?.plan_id),
    backendLabel: `Local REVM · ${blockChain}`,
    simulationMode: strVal(sim.simulation_mode, "offline_sandbox_witness"),
    asyncStrategy:
      strVal(plan?.async_strategy) === "sequential_source_first"
        ? "sequential_source_first"
        : "parallel_pre_async",
    baseCurrency,
    pinnedBlocks,
    snapshotUnixSecs: issuedAt,
    certificateIssuedAtUnixSecs: issuedAt,
    certificateExpiresAtUnixSecs: expiresAt,
    executionId: strVal(sim.execution_id),
    approvalDigest,
    approvalDigestSuffix,
    verdictTier,
    passed,
    signable: signable && (!declaredSuffix || declaredSuffix === approvalDigest.slice(-6).toLowerCase()),
    markOutcome: unit.decimals === null ? "unpriced" : normalizeOutcome(dv.mark_outcome),
    unwindOutcome: unit.decimals === null ? "unpriced" : normalizeOutcome(dv.unwind_outcome),
    onchainMarkBase,
    swapRealizableBase,
    jointRealizableBase,
    hasJointQuote,
    mandateCapBps,
    inefficiencyGapBase,
    inefficiencyGapBps,
    absoluteValueBase: Math.max(markNum, exitNum),
    flows,
    bridgeSteps,
    sankeyNodes,
    sankeyLinks,
    guards,
    riskAlerts,
    gasBreakdown: {
      chain: blockChain,
      txGasUsed,
      gasLimit,
      executionFeeBase: execFee,
      l1DataFeeBase: l1Fee,
      operatorFeeBase: opFee,
      blobFeeBase: blobFee,
      totalFeeBase: totalFee,
      predictedTotalBase: totalFee,
      label: "simulated",
    },
    postConditionPins,
    rawCertificate: cert,
  };

  return {
    // `preview_offline`, `blocked` and `expired` pass through verbatim (never relabelled).
    status: status === "empty" ? (passed ? "ready" : "blocked") : status,
    // NOTE: a derived "ready" never makes the plan signable — `signable` above requires the
    // backend's own top-level `status: "ready"` + `signable: true` + `passed: true`.
    passed: review.passed,
    signable: review.signable,
    serverUnixSecs,
    review,
    railDag: normalizeRailDag(plan, sim),
  };
}

// ============================================================================
// GET /v1/positions -> PortfolioData (Strata Tree + Fleet Rows) Adapter
// ============================================================================

function signedWireToDecimalWithUnit(
  wire: unknown,
  unit: ReturnType<typeof baseUnit>,
): string {
  const amount = asRec(wire);
  const reported = amount?.denom ? baseUnit(amount.denom) : unit;
  if (reported.symbol !== unit.symbol || reported.decimals === null) return "—";
  return reported.decimal(amount?.raw_signed ?? wire) ?? "0.00";
}

function normalizePositionNode(
  raw: unknown,
  defaultBlock: string,
  inheritedBase: unknown,
  inheritedUnit: ReturnType<typeof baseUnit>,
): StrataNodeData {
  const n = asRec(raw) ?? {};
  // Support already-normalized StrataNodeData directly
  if (typeof n.positionId === "string") {
    return n as unknown as StrataNodeData;
  }

  const dv = asRec(n.dual_valuation) ?? {};
  const chain = normalizeChainDisplay(n.chain);
  const protocol = strVal(n.protocol, "protocol");
  const denomination = dv.base_currency ?? n.base_currency ?? inheritedBase;
  const unit = denomination === inheritedBase ? inheritedUnit : baseUnit(denomination);
  const baseCurrency = unit.symbol;
  const markBase = unit.decimal(dv.onchain_mark_base);
  const exitBase = unit.decimal(dv.swap_realizable_base);
  const markOutcome = normalizeOutcome(dv.mark_outcome);
  const unwindOutcome = normalizeOutcome(dv.unwind_outcome);
  const gapBps = markOutcome === "valued" && unwindOutcome === "valued" &&
    markBase !== null && exitBase !== null
    ? nullableNum(dv.inefficiency_gap_bps)
    : null;
  const receiptAsset = assetLabelFromId(strVal(n.receipt_asset));
  const receiptRaw = strVal(n.receipt_quantity_raw, "0");
  const receiptQty =
    receiptAsset.decimals !== null
      ? formatTokenQtyFromRaw(receiptRaw, receiptAsset.decimals)
      : `${receiptRaw} raw`;
  const rawFlags = asArr(n.risk_flags);
  const riskFlags =
    rawFlags.length === 0 ? EMPTY_STRING_ARRAY : rawFlags.map((f) => strVal(f)).filter(Boolean);

  // Extract debt from yield_breakdown if present
  let debtBase = "0.00";
  const yieldBreakdown = asArr(n.yield_breakdown);
  for (let i = 0; i < yieldBreakdown.length; i += 1) {
    const item = asRec(yieldBreakdown[i]);
    if (item && strVal(item.kind) === "borrow_interest_paid") {
      debtBase = signedWireToDecimalWithUnit(item.amount_base, unit);
    }
  }

  const maturityFlag =
    riskFlags.length === 0
      ? undefined
      : riskFlags.find((f) => f.toLowerCase().includes("maturity"));
  const rawChildren = asArr(n.children);
  const children =
    rawChildren.length === 0
      ? []
      : rawChildren.map((c) => normalizePositionNode(c, defaultBlock, denomination, unit));

  return {
    positionId: strVal(n.position_id, "pos"),
    label: strVal(n.label, strVal(n.position_id, "Position")),
    chain,
    protocol,
    layerDepth: numVal(n.layer_depth, 0),
    layerKind: strVal(n.layer_kind, "position"),
    isLookThroughOnly: n.is_look_through_only === true,
    receiptAsset: receiptAsset.symbol,
    receiptQty,
    baseCurrency,
    markBase,
    exitBase,
    markOutcome,
    unwindOutcome,
    gapBps,
    principalBase: signedWireToDecimalWithUnit(n.principal_base, unit),
    yieldBase: signedWireToDecimalWithUnit(n.accrued_yield_base, unit),
    incentivesBase: signedWireToDecimalWithUnit(n.incentives_base, unit),
    feesBase: signedWireToDecimalWithUnit(n.fees_base, unit),
    realizedPnlBase:
      n.realized_pnl_base === null || n.realized_pnl_base === undefined
        ? null
        : signedWireToDecimalWithUnit(n.realized_pnl_base, unit),
    unrealizedPnlBase:
      n.unrealized_pnl_base === null || n.unrealized_pnl_base === undefined
        ? null
        : signedWireToDecimalWithUnit(n.unrealized_pnl_base, unit),
    debtBase,
    healthFactorBps: nullableNum(n.health_factor_bps),
    // Raw backend flag (e.g. `pendle_maturity_27d`); the view humanizes + localizes it.
    maturityDate: maturityFlag,
    riskFlags,
    provenance: {
      source: `Onchain ${protocol} + local REVM`,
      block: defaultBlock || chain,
      method: "Claim-graph look-through and realizable unwind",
      freshness: "Pinned snapshot",
    },
    children,
  };
}

function flattenStrataToFleet(nodes: readonly StrataNodeData[]): FleetPositionRow[] {
  const out: FleetPositionRow[] = [];
  const walk = (list: readonly StrataNodeData[]) => {
    for (const node of list) {
      if (!node.isLookThroughOnly) {
        const mark = node.markOutcome === "valued" ? nullableNum(node.markBase) : null;
        const exit = node.unwindOutcome === "valued" ? nullableNum(node.exitBase) : null;
        const gap = mark !== null && exit !== null
          ? node.gapBps ?? computeCeilBpsFromDecimals(node.markBase, node.exitBase)
          : null;
        const hf = node.healthFactorBps;
        const hasRisk = node.riskFlags.length > 0;
        const riskBand: FleetPositionRow["riskBand"] =
          (gap !== null && gap >= RISK_THRESHOLDS.spreadCapBps) ||
          (hf !== null && hf < RISK_THRESHOLDS.healthCriticalBps)
            ? "critical"
            : (gap !== null && gap >= RISK_THRESHOLDS.spreadElevatedBps) ||
                (hf !== null && hf < RISK_THRESHOLDS.healthCautionBps)
              ? "elevated"
              : (gap !== null && gap >= RISK_THRESHOLDS.spreadCautionBps) || hasRisk
                ? "caution"
                : gap === null
                  ? "unassessed"
                  : "nominal";
        const status: StatusGlyphState =
          riskBand === "critical"
            ? "critical"
            : riskBand === "elevated" || riskBand === "caution"
              ? "caution"
              : riskBand === "unassessed"
                ? "incomplete"
                : "succeeded";

        const principal = Number(node.principalBase);
        const yieldVal = Number(node.yieldBase);
        const incentives = Number(node.incentivesBase);
        // Accrued (not annualized) yield share — the holding period is unknown here, so no APY.
        const accruedYieldBps =
          principal > 0 ? Math.round(((yieldVal + incentives) / principal) * 10000) : null;

        // Deduplicated machine reason codes (views translate to concise plain language).
        const reasonCodes: string[] = [];
        const hasFrictionCode = (list: readonly string[]) =>
          list.some((c) => c.includes("friction") || c.includes("spread"));
        const hasHealthCode = (list: readonly string[]) => list.some((c) => c.includes("health"));
        for (const flag of node.riskFlags) {
          if (flag.includes("friction") || flag.includes("spread")) {
            if (!hasFrictionCode(reasonCodes)) reasonCodes.push(flag);
          } else if (flag.includes("health")) {
            if (!hasHealthCode(reasonCodes)) reasonCodes.push(flag);
          } else if (!reasonCodes.includes(flag)) {
            reasonCodes.push(flag);
          }
        }
        if (gap !== null && gap >= RISK_THRESHOLDS.spreadCapBps && !hasFrictionCode(reasonCodes)) {
          reasonCodes.push("high_exit_friction");
        } else if (gap !== null && gap >= RISK_THRESHOLDS.spreadElevatedBps && !hasFrictionCode(reasonCodes)) {
          reasonCodes.push("exit_friction_band");
        }
        if (hf !== null && hf < RISK_THRESHOLDS.healthCautionBps && !hasHealthCode(reasonCodes)) {
          reasonCodes.push("health_factor_low");
        }
        const isException = riskBand === "critical" || riskBand === "elevated" || hasRisk;

        out.push({
          positionId: node.positionId,
          label: node.label,
          chain: node.chain,
          protocol: node.protocol,
          archetype: node.layerKind,
          strategy: node.layerKind.replace(/_/g, " "),
          riskBand,
          status,
          markBase: mark,
          exitBase: exit,
          markOutcome: node.markOutcome,
          unwindOutcome: node.unwindOutcome,
          gapBps: gap,
          principalBase: principal,
          yieldBase: yieldVal,
          incentivesBase: incentives,
          feesBase: Number(node.feesBase),
          debtBase: Number(node.debtBase),
          accruedYieldBps,
          healthFactorBps: hf,
          reasonCodes: isException ? reasonCodes : [],
          exceptionNote: isException ? reasonCodes.join(" · ") || "exit_friction_band" : null,
        });
      }
      walk(node.children);
    }
  };
  walk(nodes);
  return out;
}

function collectOwnedDenominations(nodes: readonly StrataNodeData[]): Set<string> {
  const denoms = new Set<string>();
  const walk = (list: readonly StrataNodeData[]) => {
    for (const node of list) {
      if (!node.isLookThroughOnly) denoms.add(node.baseCurrency);
      walk(node.children);
    }
  };
  walk(nodes);
  return denoms;
}

function normalizePortfolioValuation(
  raw: unknown,
  rows: readonly FleetPositionRow[],
  unit: ReturnType<typeof baseUnit>,
  ownedDenoms: ReadonlySet<string>,
): PortfolioValuation {
  const reported = asRec(raw);
  const mixedDenomination =
    ownedDenoms.size > 1 ||
    (ownedDenoms.size === 1 && !ownedDenoms.has(unit.symbol));
  const total = (field: "markBase" | "exitBase", wireKey: string, outcomeKey: string) => {
    if (rows.length === 0 || rows.some((row) => row[field] == null)) return null;
    if (reported) {
      return normalizeOutcome(reported[outcomeKey]) === "valued"
        ? unit.decimal(reported[wireKey])
        : null;
    }
    if (unit.decimals === null || mixedDenomination) return null;
    const sum = rows.reduce((acc, row) => acc + (row[field] ?? 0), 0);
    const scale = Math.min(unit.decimals, 6);
    const text = Number(sum.toFixed(scale)).toString();
    return text.includes(".") ? text : `${text}.00`;
  };
  const markBase = total("markBase", "onchain_mark_base", "mark_outcome");
  const exitBase = total("exitBase", "swap_realizable_base", "unwind_outcome");
  const mark = Number(markBase);
  return {
    markBase,
    exitBase,
    gapBps: markBase !== null && exitBase !== null && mark > 0
      ? Math.max(0, ((mark - Number(exitBase)) / mark) * 10_000)
      : null,
    unvaluedCount: rows.filter((row) => row.markBase == null || row.exitBase == null).length,
  };
}

export function normalizePortfolioResponse(raw: unknown): PortfolioData {
  const root = asRec(raw) ?? {};
  // Handle wrapped `{ portfolio: ... }` (from fixtures/ui/03 or 04) OR direct `PortfolioSnapshotDto`
  const rec = asRec(root.portfolio) ?? root;

  const blockRefs: PinnedBlockInfo[] = asArr(rec.block_refs).map((b) => {
    const br = asRec(b) ?? {};
    return {
      chain: normalizeChainDisplay(br.chain),
      number: numVal(br.number, 0),
      hash: strVal(br.hash),
      timestamp: numVal(br.timestamp, 0),
    };
  });

  const defaultBlock =
    blockRefs.length > 0
      ? blockRefs.map((b) => `${b.chain} #${b.number.toLocaleString("en-US")}`).join(" · ")
      : "Pinned snapshot";

  const rawPositions = asArr(rec.positions);
  const denomination = asRec(rec.total_dual_valuation)?.base_currency ?? rec.base_currency;
  const unit = baseUnit(denomination);
  const strataTree = rawPositions.map((p) =>
    normalizePositionNode(p, defaultBlock, denomination, unit),
  );

  // If pre-normalized `fleetRows` provided, use directly; else flatten from `positions`
  const fleetRows = rawPositions.length === 0 && Array.isArray(rec.fleetRows)
    ? (rec.fleetRows as FleetPositionRow[])
    : flattenStrataToFleet(strataTree);

  return {
    owner: strVal(rec.owner),
    baseCurrency: unit.symbol,
    completeness: strVal(rec.completeness, "complete"),
    blockRefs,
    valuation: normalizePortfolioValuation(
      rec.total_dual_valuation,
      fleetRows,
      unit,
      collectOwnedDenominations(strataTree),
    ),
    strataTree,
    fleetRows,
  };
}

// ============================================================================
// POST /v1/analyze -> HistoricalAnalyticsPayload Adapter
// ============================================================================

function normalizeCostBasisMethod(raw: unknown): CostBasisMethod {
  const s = strVal(raw, "fifo").toLowerCase();
  if (s === "weighted_average" || s === "specific_id") return s;
  return "fifo";
}

export interface HistoryResponse {
  readonly payload: HistoricalAnalyticsPayload;
  readonly scope: {
    readonly walletAddress: string;
    readonly exportAddress: string;
    readonly chain: string;
    readonly costBasisMethod: string;
    readonly fromUnixSecs: number | null;
    readonly toUnixSecs: number | null;
  };
}

function historyTimestamp(raw: unknown): number | null {
  return typeof raw === "number" &&
    Number.isSafeInteger(raw) &&
    raw >= 0 &&
    raw <= 253402300799
    ? raw
    : null;
}

export function normalizeAnalyzeResponse(raw: unknown): HistoryResponse | null {
  const rec = asRec(raw);
  if (!rec) return null;

  // Canonical Rust `AnalyzeResponse` (`export: HistoricalAnalyticsExportDto`, `lots: TaxLotDto[]`)
  const exp = asRec(rec.export);
  if (!exp || !Array.isArray(exp.series) || !asRec(exp.summary)) return null;

  // Capture the response identity independently of formatting defaults.
  const scope: HistoryResponse["scope"] = {
    walletAddress: strVal(rec.address),
    exportAddress: strVal(exp.address),
    chain: typeof rec.chain === "string" ? normalizeChainDisplay(rec.chain) : "",
    costBasisMethod: strVal(exp.cost_basis_method),
    fromUnixSecs: historyTimestamp(exp.from_unix_secs),
    toUnixSecs: historyTimestamp(exp.to_unix_secs),
  };

  const summaryRec = asRec(exp.summary) ?? {};
  const rawSeries = exp.series;
  const rawLots = asArr(rec.lots);
  const unit = baseUnit(exp.base_currency);
  // Unknown precision cannot support a reconciled series or an export.
  if (unit.decimals === null) return null;
  const baseCurrency = unit.symbol;

  // NOTE: attribution fields in `series` (yield, fees, incentives, gas, PnL) are CUMULATIVE
  // to each checkpoint. Consumers must read the final value — never sum across checkpoints.
  const checkpoints: HistoricalCheckpoint[] = rawSeries.map((row) => {
    const r = asRec(row) ?? {};
    const ts = numVal(r.timestamp_unix_secs, 0);
    const markStr = unit.decimal(r.onchain_mark_base_raw);
    const exitStr = unit.decimal(r.swap_realizable_base_raw);
    const rawComp = strVal(r.completeness, "complete").toLowerCase();
    const completeness: HistoricalCheckpoint["completeness"] =
      rawComp === "unavailable" || rawComp === "unpriced" || markStr === null
        ? "unpriced"
        : rawComp === "partial"
          ? "partial"
          : "complete";
    const twrBps = nullableNum(r.cumulative_twr_bps);
    const extCf = Number(unit.decimal(r.external_cashflow_base_raw) ?? "0");
    const borrow = unit.numeric(r.borrow_interest_base_raw ?? r.borrow_interest_paid_base_raw);

    return {
      timestampUnixSecs: ts,
      dateLabel: ts > 0 ? formatUtcIsoDate(ts) : "—",
      chain: normalizeChainDisplay(r.chain),
      blockNumber: numVal(r.block_number, 0),
      blockHash: strVal(r.block_hash),
      onchainMarkBase: completeness !== "unpriced" && markStr !== null ? Number(markStr) : null,
      swapRealizableBase: completeness !== "unpriced" && exitStr !== null ? Number(exitStr) : null,
      exitGapBps: completeness !== "unpriced" && exitStr !== null ? nullableNum(r.inefficiency_gap_bps) : null,
      twrIndex: completeness !== "unpriced" && twrBps !== null ? Number((100 * (1 + twrBps / 10000)).toFixed(2)) : null,
      mwrBps: nullableNum(r.cumulative_mwr_bps),
      externalCashflowBase: extCf,
      nativeYieldBase: Number(unit.decimal(r.native_yield_base_raw) ?? "0"),
      swapFeesBase: Number(unit.decimal(r.swap_fees_base_raw) ?? "0"),
      incentivesBase: Number(unit.decimal(r.incentives_base_raw) ?? "0"),
      protocolFeesBase: -Math.abs(
        Number(unit.decimal(r.protocol_fees_base_raw) ?? "0"),
      ),
      gasFeesBase: -Math.abs(Number(unit.decimal(r.gas_fees_base_raw) ?? "0")),
      borrowInterestBase: borrow === null ? null : -Math.abs(borrow),
      realizedPnlBase: unit.numeric(r.realized_pnl_base_raw),
      unrealizedPnlBase: unit.numeric(r.unrealized_pnl_base_raw),
      eventTag: extCf > 0 ? "deposit" : extCf < 0 ? "withdraw" : undefined,
      completeness,
    };
  });

  const lots: CostBasisLotRow[] = rawLots.map((l) => {
    const lr = asRec(l) ?? {};
    const acq = numVal(lr.acquired_unix_secs, 0);
    const disposed = numVal(lr.disposed_unix_secs, 0);
    const assetMeta = assetLabelFromId(strVal(lr.asset));
    const costBasis = Number(unit.decimal(lr.cost_basis_base_raw) ?? "0");
    return {
      lotId: `LOT-${numVal(lr.lot_id, 0)}`,
      acquiredUtc: acq > 0 ? formatUtcIsoDate(acq) : "—",
      disposedUtc: disposed > 0 ? formatUtcIsoDate(disposed) : null,
      asset: assetMeta.symbol,
      // Never substitute the chain name for an unknown protocol.
      protocol: strVal(lr.protocol),
      qty: (() => {
        const rawQty = strVal(lr.remaining_quantity_raw ?? lr.original_quantity_raw, "0");
        return assetMeta.decimals !== null
          ? formatTokenQtyFromRaw(rawQty, assetMeta.decimals, LOT_QTY_FRACTION_DIGITS)
          : `${rawQty} raw`;
      })(),
      costBasisBase: costBasis,
      proceedsBase: unit.numeric(lr.proceeds_base_raw),
      // Unknown lot PnL stays `null` (rendered "—") — never fabricated as 0.00.
      realizedPnlBase: unit.numeric(lr.realized_pnl_base_raw),
      unrealizedPnlBase: unit.numeric(lr.unrealized_pnl_base_raw),
    };
  });

  // Missing summary fields stay `null` (rendered "—") — never defaulted to 0.
  const startNav = unit.numeric(summaryRec.start_nav_base_raw);
  const endNav = unit.numeric(summaryRec.end_nav_base_raw);
  const netCf = unit.numeric(summaryRec.net_external_cashflow_base_raw);
  const totalPnl = unit.numeric(summaryRec.total_pnl_base_raw);
  const windowTwrBps = nullableNum(summaryRec.cumulative_twr_bps);
  const windowMwrBps = nullableNum(summaryRec.cumulative_mwr_bps);

  let lastValued: HistoricalCheckpoint | undefined;
  let finalPriced: HistoricalCheckpoint | undefined;
  for (let i = checkpoints.length - 1; i >= 0; i -= 1) {
    const cp = checkpoints[i]!;
    if (lastValued === undefined && cp.exitGapBps !== null) {
      lastValued = cp;
    }
    if (finalPriced === undefined && cp.completeness !== "unpriced") {
      finalPriced = cp;
    }
    if (lastValued !== undefined && finalPriced !== undefined) break;
  }
  // Final cumulative values (last priced checkpoint, else last checkpoint) — never summed.
  const finalCp = finalPriced ?? checkpoints[checkpoints.length - 1];
  const finalGrossYield = finalCp
    ? Math.max(0, finalCp.nativeYieldBase) +
      Math.max(0, finalCp.swapFeesBase) +
      Math.max(0, finalCp.incentivesBase)
    : 0;
  const incentivesSharePct =
    finalCp && finalGrossYield > 0
      ? Math.round((Math.max(0, finalCp.incentivesBase) / finalGrossYield) * 100)
      : null;

  const costBasisMethod = normalizeCostBasisMethod(exp.cost_basis_method);

  const pricedCount = checkpoints.filter((c) => c.completeness !== "unpriced").length;
  const expectedCheckpoints = nullableNum(
    exp.expected_checkpoints ??
      exp.expected_checkpoint_count ??
      summaryRec.expected_checkpoints ??
      rec.expected_checkpoints,
  );

  const payload: HistoricalAnalyticsPayload = {
    address: scope.exportAddress,
    chain: scope.chain || "—",
    baseCurrency,
    costBasisMethod,
    fromDate: scope.fromUnixSecs !== null ? formatUtcIsoDate(scope.fromUnixSecs) : "—",
    toDate: scope.toUnixSecs !== null ? formatUtcIsoDate(scope.toUnixSecs) : "—",
    // Honest backfill: priced checkpoints over the expected count, so one unpriced checkpoint
    // reads "30 / 31" (never "31 / 31").
    backfillCompleted: pricedCount,
    backfillTotal: Math.max(expectedCheckpoints ?? checkpoints.length, checkpoints.length, 1),
    latestBlock: checkpoints[checkpoints.length - 1]?.blockNumber ?? 0,
    summary: {
      startNavBase: startNav,
      endNavBase: endNav,
      netContributionsBase: netCf,
      totalPnlBase: totalPnl,
      windowTwrBps,
      windowMwrBps,
      currentGapBps: lastValued?.exitGapBps ?? null,
      incentivesSharePct,
      hasIncompleteCheckpoints: checkpoints.some((c) => c.completeness !== "complete"),
    },
    checkpoints,
    lots,
    reconciliationCsv: strVal(rec.reconciliation_csv) || undefined,
    reconciliationJson: strVal(rec.reconciliation_json) || undefined,
  };
  return { payload, scope };
}
