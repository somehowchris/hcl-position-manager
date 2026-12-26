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
  if (!/^[+-]?\d+(?:\.\d+)?$/.test(trimmed)) return null;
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

const MAX_QTY_FORMATTER_CACHE = 64;
const QTY_FORMATTER_CACHE = new Map<number, Intl.NumberFormat>();

function getCachedQtyFormatter(
  minimumFractionDigits: number,
  maximumFractionDigits: number,
): Intl.NumberFormat {
  const key = (minimumFractionDigits << 8) | maximumFractionDigits;
  let formatter = QTY_FORMATTER_CACHE.get(key);
  if (formatter === undefined) {
    if (QTY_FORMATTER_CACHE.size >= MAX_QTY_FORMATTER_CACHE) {
      const oldestKey = QTY_FORMATTER_CACHE.keys().next().value;
      if (oldestKey !== undefined) QTY_FORMATTER_CACHE.delete(oldestKey);
    }
    formatter = new Intl.NumberFormat("en-US", {
      minimumFractionDigits,
      maximumFractionDigits,
    });
    QTY_FORMATTER_CACHE.set(key, formatter);
  }
  return formatter;
}

export function formatTokenQtyFromRaw(raw: string, decimals: number, fixedFractionDigits?: number): string {
  const dec = scaleRawToDecimalString(raw, decimals);
  if (dec.startsWith("0.0000")) return dec;
  const minFrac = fixedFractionDigits ?? (Number(dec) < 10 ? 4 : 2);
  const maxFrac = fixedFractionDigits ?? 4;
  // Intl accepts decimal strings losslessly, even beyond MAX_SAFE_INTEGER.
  return getCachedQtyFormatter(minFrac, maxFrac).format(dec as unknown as number);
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

export function assetLabelFromId(assetId: string): { symbol: string; decimals: number | null } {
  const trimmed = assetId.trim();
  const lower = trimmed.toLowerCase();
  if (lower === "native" || lower === "eth" ||
      (lower.endsWith(":native") && ["1", "10", "8453", "42161"].includes(normalizeAssetChainKey(lower.slice(0, -7))))) {
    return { symbol: "ETH", decimals: 18 };
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx >= 0) {
    const chainKey = normalizeAssetChainKey(lower.slice(0, colonIdx));
    const addrLower = lower.slice(colonIdx + 1);
    const known = CANONICAL_ASSET_META[`${chainKey}:${addrLower}`];
    if (known) return known;
  }
  // Bare symbols are used by the compact API. Never resolve a chain-qualified
  // address by suffix, substring or a token from another chain.
  if (colonIdx < 0) {
    const meta = Object.values(CANONICAL_ASSET_META).find((asset) => asset.symbol.toLowerCase() === lower);
    if (meta) return meta;
  }
  const suffix = colonIdx >= 0 ? trimmed.slice(colonIdx + 1) : trimmed;
  if (suffix.startsWith("0x") && suffix.length > 12) {
    return { symbol: `${suffix.slice(0, 6)}…${suffix.slice(-4)}`, decimals: null };
  }
  return { symbol: suffix || "TOKEN", decimals: null };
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

function formatFlowList(list: unknown[]): string | null {
  const parts = list
    .map((item) => {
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
    })
    .filter((p): p is string => p !== null);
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

  // Discover distinct chains in order
  const chainOrder: string[] = [];
  for (const rn of rawNodes) {
    const ch = normalizeChainDisplay(asRec(rn)?.chain);
    if (!chainOrder.includes(ch)) chainOrder.push(ch);
  }
  if (chainOrder.length === 0) chainOrder.push("Base");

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

  const depsByNode = new Map<number, string[]>();
  for (const re of rawEdges) {
    const e = asRec(re);
    if (!e) continue;
    const fromIdx = numVal(e.from, -1);
    const toIdx = numVal(e.to, -1);
    const list = depsByNode.get(toIdx) ?? [];
    const fromLabel = labelByIndex.get(fromIdx);
    if (fromLabel) list.push(`#${fromIdx + 1} ${fromLabel}`);
    depsByNode.set(toIdx, list);
  }

  // Deterministic column layout: per-lane cursor; cross-lane (async) dependents drop straight
  // down under their source column; same-lane dependents sit one column to the right.
  const laneCursors = new Map<string, number>();
  const columnByIndex = new Map<number, number>();
  const chainByIndex = new Map<number, string>();
  const nodes: RailNodeData[] = [];
  const nodeCoords = new Map<number, { x: number; y: number; chain: string }>();

  rawNodes.forEach((rn, i) => {
    const rec = asRec(rn) ?? {};
    const idx = numVal(rec.idx ?? rec.index, i);
    const chain = normalizeChainDisplay(rec.chain);
    chainByIndex.set(idx, chain);
    const laneIdx = Math.max(0, chainOrder.indexOf(chain));
    const bundleInfo = nodeBundleMap.get(idx);
    const wave = numVal(rec.wave, bundleInfo?.wave ?? 0);

    let col = laneCursors.get(chain) ?? 0;
    for (const re of rawEdges) {
      const e = asRec(re);
      if (!e || numVal(e.to, -1) !== idx) continue;
      const fromIdx = numVal(e.from, -1);
      const srcCol = columnByIndex.get(fromIdx);
      if (srcCol === undefined) continue;
      const sameLane = chainByIndex.get(fromIdx) === chain;
      col = Math.max(col, sameLane ? srcCol + 1 : srcCol);
    }
    columnByIndex.set(idx, col);
    laneCursors.set(chain, col + 1);

    const x = RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X);
    const y = RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT;
    nodeCoords.set(idx, { x, y, chain });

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

    const incomingEdge = asRec(rawEdges.find((e) => numVal(asRec(e)?.to, -1) === idx));
    const outgoingEdge = asRec(rawEdges.find((e) => numVal(asRec(e)?.from, -1) === idx));

    const rawTokenIn = asArr(rec.token_in);
    const rawTokenOut = asArr(rec.token_out);
    const explicitTokenInAssets = rawTokenIn
      .map((item) => strVal(asRec(item)?.asset).trim())
      .filter((asset) => asset !== "");
    const explicitTokenOutAssets = rawTokenOut
      .map((item) => strVal(asRec(item)?.asset).trim())
      .filter((asset) => asset !== "");

    const tokenIn =
      formatFlowList(rawTokenIn) ??
      (incomingEdge?.asset ? formatFlowList([incomingEdge]) : null);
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
      (minAmountOut === null && outgoingEdge?.asset ? formatFlowList([outgoingEdge]) : null);

    const valRaw = outgoingEdge?.base_value_raw ?? incomingEdge?.base_value_raw;
    const valueBase = unit.decimal(valRaw);

    nodes.push({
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
    });
  });

  const edges: RailEdgeData[] = [];
  rawEdges.forEach((re, i) => {
    const e = asRec(re);
    if (!e) return;
    const fromIdx = numVal(e.from, -1);
    const toIdx = numVal(e.to, -1);
    const fromId = nodeIdByIndex.get(fromIdx);
    const toId = nodeIdByIndex.get(toIdx);
    if (!fromId || !toId) return;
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
    edges.push({
      id: `e-${i}`,
      from: fromId,
      to: toId,
      kind,
      live: kind === "async_bridge" && (rawEdgeState === "in_flight" || rawEdgeState === "live"),
    });
  });

  const bundles: RailBundleData[] = [];
  for (const rb of rawBundles) {
    const b = asRec(rb);
    if (!b) continue;
    const indices = asArr(b.node_indices).map((x) => numVal(x, -1));
    const coords = indices
      .map((idx) => nodeCoords.get(idx))
      .filter((c): c is { x: number; y: number; chain: string } => c !== undefined);
    if (coords.length === 0) continue;

    const minX = Math.min(...coords.map((c) => c.x));
    const maxX = Math.max(...coords.map((c) => c.x + RAIL_NODE_W));
    const minY = Math.min(...coords.map((c) => c.y));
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
    const bridgeEdge = edges.find((e) => e.kind === "async_bridge");
    const bridgeNode =
      nodes.find((n) => n.id === bridgeEdge?.from) ?? nodes.find((n) => n.kind === "bridge");
    const x = bridgeNode ? bridgeNode.x + RAIL_NODE_W / 2 : RAIL_ORIGIN_X + RAIL_NODE_W;
    const y = RAIL_LANE_HEIGHT + 4;

    boundaries.push({
      id: `AB-${numVal(ab.boundary_id, i + 1)}`,
      label: `${normalizeChainDisplay(ab.source_chain)} → ${normalizeChainDisplay(ab.dest_chain)}`,
      protocol: strVal(ab.bridge_protocol, "bridge"),
      status,
      scheduledEta:
        p50 !== null && p95 !== null ? `p50 ${p50} s · p95 ${p95} s` : "—",
      actualElapsed: rawStatus,
      x,
      y,
    });
  });

  const maxNodeX = Math.max(...nodes.map((n) => n.x + RAIL_NODE_W));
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

  const formattedBlockNum = blockNum > 0 ? blockNum.toLocaleString("en-US") : "";
  const defaultBlockLabel = blockNum > 0 ? `${blockChain} #${formattedBlockNum}` : blockChain;
  const defaultMarkOutcome = normalizeOutcome(dv.mark_outcome);
  const defaultUnwindOutcome = normalizeOutcome(dv.unwind_outcome);
  const blockLabelByChain = new Map<string, string>([[blockChain, defaultBlockLabel]]);
  const deltaChainByPrefix = new Map<string, string>();
  const assetMetaCache = new Map<string, { symbol: string; decimals: number | null }>();

  const formatUnsignedExactGrouped = (digits: string, decimals: number): string => {
    const len = digits.length;
    let start = 0;
    while (start < len - 1 && digits.charCodeAt(start) === 48) start += 1;
    const sigLen = len - start;

    let intPart: string;
    let fracPart: string;
    if (decimals <= 0) {
      intPart = start === 0 ? digits : digits.slice(start);
      fracPart = "";
    } else if (sigLen <= decimals) {
      intPart = "0";
      let fracEnd = len;
      while (fracEnd > start && digits.charCodeAt(fracEnd - 1) === 48) fracEnd -= 1;
      if (fracEnd === start) {
        fracPart = "";
      } else {
        const leadingZeros = decimals - sigLen;
        const tail = digits.slice(start, fracEnd);
        fracPart = leadingZeros > 0 ? `${"0".repeat(leadingZeros)}${tail}` : tail;
      }
    } else {
      const splitIdx = len - decimals;
      intPart = digits.slice(start, splitIdx);
      let fracEnd = len;
      while (fracEnd > splitIdx && digits.charCodeAt(fracEnd - 1) === 48) fracEnd -= 1;
      fracPart = fracEnd > splitIdx ? digits.slice(splitIdx, fracEnd) : "";
    }

    const intLen = intPart.length;
    let groupedInt = intPart;
    if (intLen > 3) {
      const rem = intLen % 3;
      let out = rem > 0 ? intPart.slice(0, rem) : intPart.slice(0, 3);
      for (let pos = rem > 0 ? rem : 3; pos < intLen; pos += 3) {
        out += `,${intPart.slice(pos, pos + 3)}`;
      }
      groupedInt = out;
    }
    return fracPart ? `${groupedInt}.${fracPart}` : groupedInt;
  };

  for (let i = 0; i < tokenDeltas.length; i += 1) {
    const recTd = asRec(tokenDeltas[i]);
    if (!recTd) continue;
    const assetRaw = strVal(recTd.asset);
    let assetMeta = assetMetaCache.get(assetRaw);
    if (assetMeta === undefined) {
      assetMeta = assetLabelFromId(assetRaw);
      assetMetaCache.set(assetRaw, assetMeta);
    }
    const deltaRaw = strVal(recTd.delta_raw_signed ?? recTd.delta_raw, "0");
    const firstCode = deltaRaw.charCodeAt(0);
    const isOut = firstCode === 45;
    const absRaw = firstCode === 45 || firstCode === 43 ? deltaRaw.slice(1) : deltaRaw;

    // Parse exact display label & symbol from backend `display` field (e.g. "+148.200000 AERO")
    const displayStr = strVal(recTd.display).trim();
    let parsedSymbol = assetMeta.symbol;
    let firstDisplayToken = "";
    if (displayStr) {
      const spIdx = displayStr.indexOf(" ");
      if (
        spIdx > 0 &&
        displayStr.indexOf(" ", spIdx + 1) === -1 &&
        displayStr.indexOf("\t") === -1 &&
        displayStr.indexOf("\n") === -1 &&
        displayStr.indexOf("\r") === -1
      ) {
        firstDisplayToken = displayStr.slice(0, spIdx);
        parsedSymbol = displayStr.slice(spIdx + 1);
      } else {
        const displayParts = displayStr.split(/\s+/);
        firstDisplayToken = displayParts[0] ?? "";
        if (displayParts.length >= 2) {
          parsedSymbol = displayParts.slice(1).join(" ");
        }
      }
    }

    let isAsciiDigits = absRaw.length > 0;
    for (let k = 0; k < absRaw.length; k += 1) {
      const c = absRaw.charCodeAt(k);
      if (c < 48 || c > 57) {
        isAsciiDigits = false;
        break;
      }
    }
    const rawQtyPart =
      assetMeta.decimals !== null && isAsciiDigits
        ? `${isOut ? "−" : "+"}${formatUnsignedExactGrouped(absRaw, assetMeta.decimals)}`
        : firstDisplayToken
          ? firstDisplayToken.charCodeAt(0) === 45
            ? `−${firstDisplayToken.slice(1)}`
            : firstDisplayToken
          : `${isOut ? "−" : "+"}${absRaw} raw`;

    // Derive chain per delta from `<chain_id>:<address>` prefix when available
    const colonIdx = assetRaw.indexOf(":");
    let deltaChain: string;
    if (colonIdx > 0) {
      const prefix = assetRaw.slice(0, colonIdx);
      const cachedChain = deltaChainByPrefix.get(prefix);
      if (cachedChain !== undefined) {
        deltaChain = cachedChain;
      } else {
        deltaChain = normalizeChainDisplay(prefix);
        deltaChainByPrefix.set(prefix, deltaChain);
      }
    } else {
      deltaChain = blockChain;
    }

    let blockLabel = blockLabelByChain.get(deltaChain);
    if (blockLabel === undefined) {
      blockLabel = blockNum > 0 ? `${deltaChain} #${formattedBlockNum}` : deltaChain;
      blockLabelByChain.set(deltaChain, blockLabel);
    }

    const explicitValBase = unit.decimal(recTd.value_base_raw);
    let markBase: string | null = explicitValBase;
    let exitBase: string | null = explicitValBase;
    let rowMarkOutcome = defaultMarkOutcome;
    let rowUnwindOutcome = defaultUnwindOutcome;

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
      block: blockLabel,
      method: isOut
        ? "Wallet funding transfer"
        : markBase !== null
          ? "Simulated receipt & unwind check"
          : "Secondary protocol incentive delta",
    });
  }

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
        markOutcome: defaultMarkOutcome,
        unwindOutcome: defaultUnwindOutcome,
        source: "Local REVM simulation",
        block: defaultBlockLabel,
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
        markOutcome: defaultMarkOutcome,
        unwindOutcome: defaultUnwindOutcome,
        source: "Local REVM simulation",
        block: defaultBlockLabel,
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

function normalizePositionNode(raw: unknown, defaultBlock: string, inheritedBase: unknown): StrataNodeData {
  const n = asRec(raw) ?? {};
  // Support already-normalized StrataNodeData directly
  if (typeof n.positionId === "string") {
    return n as unknown as StrataNodeData;
  }

  const dv = asRec(n.dual_valuation) ?? {};
  const chain = normalizeChainDisplay(n.chain);
  const protocol = strVal(n.protocol, "protocol");
  const denomination = dv.base_currency ?? n.base_currency ?? inheritedBase;
  const unit = baseUnit(denomination);
  const baseCurrency = unit.symbol;
  const signedWireToDecimal = (wire: unknown) => {
    const amount = asRec(wire);
    const reported = amount?.denom ? baseUnit(amount.denom) : unit;
    if (reported.symbol !== unit.symbol || reported.decimals === null) return "—";
    return reported.decimal(amount?.raw_signed ?? wire) ?? "0.00";
  };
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
  const riskFlags = asArr(n.risk_flags).map((f) => strVal(f)).filter(Boolean);

  // Extract debt from yield_breakdown if present
  let debtBase = "0.00";
  for (const yb of asArr(n.yield_breakdown)) {
    const item = asRec(yb);
    if (item && strVal(item.kind) === "borrow_interest_paid") {
      debtBase = signedWireToDecimal(item.amount_base);
    }
  }

  const maturityFlag = riskFlags.find((f) => f.toLowerCase().includes("maturity"));
  const children = asArr(n.children).map((c) => normalizePositionNode(c, defaultBlock, denomination));
  const pnlWire = (wire: unknown): string | null =>
    wire === null || wire === undefined ? null : signedWireToDecimal(wire);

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
    principalBase: signedWireToDecimal(n.principal_base),
    yieldBase: signedWireToDecimal(n.accrued_yield_base),
    incentivesBase: signedWireToDecimal(n.incentives_base),
    feesBase: signedWireToDecimal(n.fees_base),
    realizedPnlBase: pnlWire(n.realized_pnl_base),
    unrealizedPnlBase: pnlWire(n.unrealized_pnl_base),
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
        const isException = riskBand === "critical" || riskBand === "elevated" || hasRisk;
        let reasonCodes: string[] = [];
        let exceptionNote: string | null = null;
        if (isException) {
          let hasFriction = false;
          let hasHealth = false;
          for (let fIdx = 0; fIdx < node.riskFlags.length; fIdx += 1) {
            const flag = node.riskFlags[fIdx]!;
            if (flag.includes("friction") || flag.includes("spread")) {
              if (!hasFriction) {
                hasFriction = true;
                reasonCodes.push(flag);
              }
            } else if (flag.includes("health")) {
              if (!hasHealth) {
                hasHealth = true;
                reasonCodes.push(flag);
              }
            } else if (!reasonCodes.includes(flag)) {
              reasonCodes.push(flag);
            }
          }
          if (gap !== null && gap >= RISK_THRESHOLDS.spreadCapBps && !hasFriction) {
            reasonCodes.push("high_exit_friction");
          } else if (gap !== null && gap >= RISK_THRESHOLDS.spreadElevatedBps && !hasFriction) {
            reasonCodes.push("exit_friction_band");
          }
          if (hf !== null && hf < RISK_THRESHOLDS.healthCautionBps && !hasHealth) {
            reasonCodes.push("health_factor_low");
          }
          exceptionNote = reasonCodes.join(" · ") || "exit_friction_band";
        }

        out.push({
          positionId: node.positionId,
          label: node.label,
          chain: node.chain,
          protocol: node.protocol,
          archetype: node.layerKind,
          strategy: node.layerKind.includes("_")
            ? node.layerKind.replace(/_/g, " ")
            : node.layerKind,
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
          reasonCodes,
          exceptionNote,
        });
      }
      if (node.children.length > 0) walk(node.children);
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
      if (node.children.length > 0) walk(node.children);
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

  let hasMissingMark = rows.length === 0;
  let hasMissingExit = rows.length === 0;
  let markSum = 0;
  let exitSum = 0;
  let unvaluedCount = 0;
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    const m = row.markBase;
    const e = row.exitBase;
    if (m == null) {
      hasMissingMark = true;
    } else {
      markSum += m;
    }
    if (e == null) {
      hasMissingExit = true;
    } else {
      exitSum += e;
    }
    if (m == null || e == null) {
      unvaluedCount += 1;
    }
  }

  const formatFallbackSum = (sum: number): string | null => {
    if (unit.decimals === null || mixedDenomination) return null;
    const scale = Math.min(unit.decimals, 6);
    const text = Number(sum.toFixed(scale)).toString();
    return text.includes(".") ? text : `${text}.00`;
  };

  const markBase = hasMissingMark
    ? null
    : reported
      ? normalizeOutcome(reported.mark_outcome) === "valued"
        ? unit.decimal(reported.onchain_mark_base)
        : null
      : formatFallbackSum(markSum);
  const exitBase = hasMissingExit
    ? null
    : reported
      ? normalizeOutcome(reported.unwind_outcome) === "valued"
        ? unit.decimal(reported.swap_realizable_base)
        : null
      : formatFallbackSum(exitSum);
  const mark = Number(markBase);
  return {
    markBase,
    exitBase,
    gapBps: markBase !== null && exitBase !== null && mark > 0
      ? Math.max(0, ((mark - Number(exitBase)) / mark) * 10_000)
      : null,
    unvaluedCount,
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
  const strataTree = rawPositions.map((p) => normalizePositionNode(p, defaultBlock, denomination));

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

const ANALYZE_POW10: readonly number[] = [
  1, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17,
  1e18,
];

/** Exact UTC civil date (`YYYY-MM-DD`) matching `formatUtcIsoDate` without `Date` allocation. */
function fastAnalyzeUtcIsoDate(unixSecs: number): string {
  if (unixSecs <= 0) return "—";
  if (unixSecs > 253402300799) return formatUtcIsoDate(unixSecs);
  const z = Math.floor(unixSecs / 86400) + 719468;
  const era = Math.floor((z >= 0 ? z : z - 146096) / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor(
    (doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365,
  );
  let y = yoe + era * 400;
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2) y += 1;
  return `${y}-${m < 10 ? `0${m}` : m}-${d < 10 ? `0${d}` : d}`;
}

/**
 * Exact IEEE-754 safe-integer base-unit scaling: for `|n| <= 2^53 - 1` and `0 <= decimals <= 18`,
 * `10^decimals` is exact in IEEE-754 binary64, so `n / POW10[decimals]` is guaranteed bit-identical
 * to `Number(scaleRawToDecimalString(String(n), decimals))` (with `n === 0` normalized to `+0`).
 */
function fastUnitNumeric(
  raw: unknown,
  decimals: number,
  unit: ReturnType<typeof baseUnit>,
): number | null {
  if (raw === null || raw === undefined) return null;
  if (decimals >= 0 && decimals < ANALYZE_POW10.length) {
    const scale = ANALYZE_POW10[decimals]!;
    if (typeof raw === "number") {
      if (!Number.isSafeInteger(raw)) return null;
      return raw === 0 ? 0 : raw / scale;
    }
    if (typeof raw === "string") {
      const len = raw.length;
      if (len > 0) {
        const c0 = raw.charCodeAt(0);
        const cLast = raw.charCodeAt(len - 1);
        if (c0 > 0x20 && c0 < 0x7f && cLast > 0x20 && cLast < 0x7f) {
          let i = 0;
          let neg = false;
          if (c0 === 45) {
            neg = true;
            i = 1;
          } else if (c0 === 43) {
            i = 1;
          }
          if (i < len) {
            let val = 0;
            let sig = 0;
            let ok = true;
            for (; i < len; i += 1) {
              const ch = raw.charCodeAt(i);
              if (ch < 48 || ch > 57) {
                ok = false;
                break;
              }
              const d = ch - 48;
              if (sig > 0 || d !== 0) {
                sig += 1;
                if (sig > 15) {
                  ok = false;
                  break;
                }
                val = val * 10 + d;
              }
            }
            if (ok) {
              return val === 0 ? 0 : (neg ? -val : val) / scale;
            }
          }
        }
      }
    }
  }
  const dec = unit.decimal(raw);
  return dec === null ? null : Number(dec);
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
  const unitDecimals = unit.decimals;
  const baseCurrency = unit.symbol;

  const chainDisplayCache = new Map<string, string>();
  const resolveChainDisplay = (rawChain: unknown): string => {
    if (typeof rawChain === "string") {
      let cached = chainDisplayCache.get(rawChain);
      if (cached === undefined) {
        cached = normalizeChainDisplay(rawChain);
        chainDisplayCache.set(rawChain, cached);
      }
      return cached;
    }
    return normalizeChainDisplay(rawChain);
  };

  // NOTE: attribution fields in `series` (yield, fees, incentives, gas, PnL) are CUMULATIVE
  // to each checkpoint. Consumers must read the final value — never sum across checkpoints.
  const checkpoints: HistoricalCheckpoint[] = [];
  for (let i = 0; i < rawSeries.length; i += 1) {
    const r = asRec(rawSeries[i]) ?? {};
    const ts = numVal(r.timestamp_unix_secs, 0);
    const markVal = fastUnitNumeric(r.onchain_mark_base_raw, unitDecimals, unit);
    const exitVal = fastUnitNumeric(r.swap_realizable_base_raw, unitDecimals, unit);
    const rawComp = strVal(r.completeness, "complete").toLowerCase();
    const completeness: HistoricalCheckpoint["completeness"] =
      rawComp === "unavailable" || rawComp === "unpriced" || markVal === null
        ? "unpriced"
        : rawComp === "partial"
          ? "partial"
          : "complete";
    const isPriced = completeness !== "unpriced";
    const twrBps = nullableNum(r.cumulative_twr_bps);
    const extCf = fastUnitNumeric(r.external_cashflow_base_raw, unitDecimals, unit) ?? 0;
    const borrow = fastUnitNumeric(
      r.borrow_interest_base_raw ?? r.borrow_interest_paid_base_raw,
      unitDecimals,
      unit,
    );
    const protoFee = fastUnitNumeric(r.protocol_fees_base_raw, unitDecimals, unit) ?? 0;
    const gasFee = fastUnitNumeric(r.gas_fees_base_raw, unitDecimals, unit) ?? 0;

    let twrIndex: number | null = null;
    if (isPriced && twrBps !== null) {
      twrIndex =
        Number.isSafeInteger(twrBps) && twrBps >= -10_000_000 && twrBps <= 10_000_000
          ? (10000 + twrBps) / 100
          : Number((100 * (1 + twrBps / 10000)).toFixed(2));
    }

    checkpoints.push({
      timestampUnixSecs: ts,
      dateLabel: fastAnalyzeUtcIsoDate(ts),
      chain: resolveChainDisplay(r.chain),
      blockNumber: numVal(r.block_number, 0),
      blockHash: strVal(r.block_hash),
      onchainMarkBase: isPriced && markVal !== null ? markVal : null,
      swapRealizableBase: isPriced && exitVal !== null ? exitVal : null,
      exitGapBps: isPriced && exitVal !== null ? nullableNum(r.inefficiency_gap_bps) : null,
      twrIndex,
      mwrBps: nullableNum(r.cumulative_mwr_bps),
      externalCashflowBase: extCf,
      nativeYieldBase: fastUnitNumeric(r.native_yield_base_raw, unitDecimals, unit) ?? 0,
      swapFeesBase: fastUnitNumeric(r.swap_fees_base_raw, unitDecimals, unit) ?? 0,
      incentivesBase: fastUnitNumeric(r.incentives_base_raw, unitDecimals, unit) ?? 0,
      protocolFeesBase: -Math.abs(protoFee),
      gasFeesBase: -Math.abs(gasFee),
      borrowInterestBase: borrow === null ? null : -Math.abs(borrow),
      realizedPnlBase: fastUnitNumeric(r.realized_pnl_base_raw, unitDecimals, unit),
      unrealizedPnlBase: fastUnitNumeric(r.unrealized_pnl_base_raw, unitDecimals, unit),
      eventTag: extCf > 0 ? "deposit" : extCf < 0 ? "withdraw" : undefined,
      completeness,
    });
  }

  const lotAssetCache = new Map<string, { symbol: string; decimals: number | null }>();
  const lots: CostBasisLotRow[] = rawLots.map((l) => {
    const lr = asRec(l) ?? {};
    const acq = numVal(lr.acquired_unix_secs, 0);
    const disposed = numVal(lr.disposed_unix_secs, 0);
    const assetStr = strVal(lr.asset);
    let assetMeta = lotAssetCache.get(assetStr);
    if (assetMeta === undefined) {
      assetMeta = assetLabelFromId(assetStr);
      lotAssetCache.set(assetStr, assetMeta);
    }
    const costBasis = fastUnitNumeric(lr.cost_basis_base_raw, unitDecimals, unit) ?? 0;
    return {
      lotId: `LOT-${numVal(lr.lot_id, 0)}`,
      acquiredUtc: fastAnalyzeUtcIsoDate(acq),
      disposedUtc: disposed > 0 ? fastAnalyzeUtcIsoDate(disposed) : null,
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

  const lastValued = [...checkpoints].reverse().find((c) => c.exitGapBps !== null);
  // Final cumulative values (last priced checkpoint, else last checkpoint) — never summed.
  const finalCp =
    [...checkpoints].reverse().find((c) => c.completeness !== "unpriced") ??
    checkpoints[checkpoints.length - 1];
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
