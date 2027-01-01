"use client";

/** Execution DAG canvas and the evidence for its selected operation (ADR-026 / SPEC-10 §6.2). */

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { defaultRangeExtractor, useWindowVirtualizer } from "@tanstack/react-virtual";
import { flushSync } from "react-dom";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import type { ViewportState } from "@/lib/rail-viewport/createViewport";
import { useRailViewport, type SemanticZoomTier } from "@/lib/rail-viewport/useRailViewport";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import { STATUS_GLYPH_META, type StatusGlyphState } from "@/lib/domain/glyphForState";
import {
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  HairlineRows,
  PageHeader,
  ToggleDivider,
  type HairlineRow,
} from "@/components/glacier/Surfaces";
import { AddressChip } from "@/components/glacier/FinancialPrimitives";
import { fetchLatestReview } from "@/lib/api/client";
import {
  getReviewCacheVersion,
  hydrateLatestReviewCache,
  reconcileInitialLatestReview,
  subscribeReviewInvalidation,
} from "@/lib/api/workbenchCache";
import { type CanDisplay, useInvalidationRefresh } from "@/lib/api/useInvalidationRefresh";
import { advanceClock, clockSample } from "@/lib/domain/certificate";
import {
  assetLabelFromId,
  normalizeAssetChainKey,
  RAIL_LANE_HEIGHT,
  RAIL_NODE_GAP_X,
  RAIL_NODE_H,
  RAIL_NODE_TOP,
  RAIL_NODE_W,
  RAIL_ORIGIN_X,
} from "@/lib/api/adapters";
import type {
  ApiResult,
  LatestReviewPayload,
  RailAsyncBoundaryData,
  RailBundleData,
  RailEdgeData,
  RailNodeData,
} from "@/lib/api/types";
import { toChecksumAddress } from "@/lib/evm/eip1559Hash";
import { formatDecimalString, scaleRawToDecimalString, type AppLocale } from "@/lib/format/amount";
import { humanizeIdentifier, splitDecodedCall } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import { railSnapshot } from "./railSnapshot";
import "./rail-map.css";

/** Minimum rendered (post-zoom) text size the canvas guarantees (SPEC-11 E6). */
const TEXT_FLOOR_PX = 11.5;
const METRO_NODE = 56;
const FIT_PADDING = 16;
const WINDOW_AFTER_STEPS = 128;

type CanvasWindow = Readonly<{ left: number; right: number }>;

// SSR and hydration start at 100% near the origin. Cover the 93rem workbench
// even with enlarged text. The first measurement replaces this range entirely.
const INITIAL_CANVAS_WINDOW: CanvasWindow = { left: 0, right: 8192 };

function intersects(range: CanvasWindow | null, left: number, right: number) {
  return !range || (left <= range.right && right >= range.left);
}

type Point = Readonly<{ x: number; y: number }>;

function railConnection(
  src: RailNodeData,
  dst: RailNodeData,
  kind: RailEdgeData["kind"],
  width: number,
  height: number,
) {
  const horizontalDirection = dst.x >= src.x ? 1 : -1;
  let from: Point = { x: src.x + (horizontalDirection > 0 ? width : 0), y: src.y + height / 2 };
  let to: Point = { x: dst.x + (horizontalDirection > 0 ? 0 : width), y: dst.y + height / 2 };
  let direction: Point = { x: horizontalDirection, y: 0 };
  let path: string;
  if (src.y !== dst.y && (kind === "async_bridge" || kind === "order")) {
    const down = src.y < dst.y;
    from = { x: src.x + width / 2, y: src.y + (down ? height : 0) };
    to = { x: dst.x + width / 2, y: dst.y + (down ? 0 : height) };
    direction = { x: 0, y: down ? 1 : -1 };
    const midY = (from.y + to.y) / 2;
    path = `M ${from.x} ${from.y} V ${midY} H ${to.x} V ${to.y}`;
  } else if (from.y === to.y) {
    path = `M ${from.x} ${from.y} H ${to.x}`;
  } else {
    const midX = (from.x + to.x) / 2;
    path = `M ${from.x} ${from.y} H ${midX} V ${to.y} H ${to.x}`;
  }
  return { from, to, direction, path };
}

function arrowAt(to: Point, direction: Point, size: number) {
  const tipX = to.x - direction.x * 3;
  const tipY = to.y - direction.y * 3;
  const baseX = tipX - direction.x * size;
  const baseY = tipY - direction.y * size;
  const side = size * .52;
  return `M ${baseX - direction.y * side} ${baseY + direction.x * side}
    L ${tipX} ${tipY} L ${baseX + direction.y * side} ${baseY - direction.x * side}`;
}

type RailRelation = "inbound" | "outbound";

type AsyncStrategy = "parallel_pre_async" | "sequential_source_first";
type RailViewMode = "canvas" | "steps";

const COMPACT_RAIL_QUERY = "(max-width: 47.999rem)";

function subscribeCompactRail(listener: () => void) {
  const media = window.matchMedia(COMPACT_RAIL_QUERY);
  media.addEventListener("change", listener);
  return () => media.removeEventListener("change", listener);
}

function compactRailSnapshot() {
  return window.matchMedia(COMPACT_RAIL_QUERY).matches;
}

function desktopRailSnapshot() {
  return false;
}

function stepControlId(stepId: string) {
  return `rail-step-control-${stepId}`;
}

function focusRailEvidence(id: string) {
  const element = document.getElementById(id);
  element?.focus({ preventScroll: true });
  element?.scrollIntoView({ block: "nearest" });
}

/** Compact pills show up to this many label lines before clamping (full text stays in `title`). */
const COMPACT_LABEL_LINES = 3;

/** ASCII `...` elisions from the backend render as a true ellipsis. */
function tidyEllipsis(text: string): string {
  return text.replace(/\.\.\./g, "…");
}

/**
 * Soft-wraps long dotted / camelCase / PascalCase identifiers (`AcrossV3SpokePool.depositV3`)
 * at semantic boundaries (`.`, `_`, `/`, camelCase) with `<wbr>`, preventing mid-word breaks.
 */
function softBreakLabel(label: string): React.ReactNode {
  return label.split(/(\s+)/).map((token, idx) => {
    if ((token.length < 10 && !/[._/]/.test(token)) || /^\s+$/.test(token)) return token;
    const pieces = token.split(/(?<=[._/])|(?<=[a-z0-9])(?=[A-Z])/);
    return (
      <React.Fragment key={`${idx}-${token}`}>
        {pieces.map((piece, pIdx) => (
          <React.Fragment key={`${pIdx}-${piece}`}>
            {pIdx > 0 && <wbr />}
            {piece}
          </React.Fragment>
        ))}
      </React.Fragment>
    );
  });
}

const KNOWN_TOKEN_DECIMALS: Readonly<Record<string, number>> = {
  USDC: 6,
  "USDC.E": 6,
  USDBC: 6,
  USDT: 6,
  EURC: 6,
  WBTC: 8,
  CBBTC: 8,
  WETH: 18,
  ETH: 18,
  WSTETH: 18,
  STETH: 18,
  CBETH: 18,
  RETH: 18,
  WEETH: 18,
  DAI: 18,
  DOLA: 18,
  USDS: 18,
  USDE: 18,
  SUSDE: 18,
  USDAI: 18,
  SUSDAI: 18,
  AERO: 18,
  SAERO: 18,
  VELO: 18,
  MOOAEROCLM: 18,
  "PT-MOOAEROCLM": 18,
};

const ZERO_EVM_ADDRESS = "0x0000000000000000000000000000000000000000";
const SUPPORTED_SYMBOLIC_CHAINS = new Set(["1", "10", "8453", "42161"]);

/**
 * Canonical wrapped-native (WETH) asset IDs for the 4 supported chains.
 * Across V3 SpokePool (`depositV3`) encodes native ETH inputs/outputs using each chain's
 * canonical WETH address (`crates/hpm-bridge/src/adapters.rs`).
 */
const CANONICAL_WRAPPED_NATIVE_BY_CHAIN: Readonly<Record<string, string>> = {
  "1": "1:0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
  "8453": "8453:0x4200000000000000000000000000000000000006",
  "10": "10:0x4200000000000000000000000000000000000006",
  "42161": "42161:0x82af49447d8a07e3bd95bd0d56f35241523fbab1",
};

const ACROSS_V3_CONTRACT_NAMES = new Set([
  "acrossv3spokepool",
  "acrossv3 spokepool",
  "acrossspokepool",
  "spokepool",
  "spokepoolv3",
]);
const ACROSS_V3_METHODS = new Set(["depositv3", "depositv3now"]);
const ACROSS_V3_PROTOCOLS = new Set(["across_v3", "acrossv3", "across"]);

function stripCallValueSuffix(fn: string): string {
  return fn
    .trim()
    .replace(/\s*\{value:\s*[0-9]+(?:\.[0-9]+)?(?:\s+[A-Za-z0-9]+)?\s*\}\s*$/i, "")
    .trim();
}

function isAcrossV3SpokePoolDeposit(
  fn: string,
  protocol: string | null | undefined,
  kind: string | null | undefined,
): boolean {
  if ((kind ?? "").trim().toLowerCase() !== "bridge") {
    return false;
  }
  const normalizedProtocol = (protocol ?? "").trim().toLowerCase();
  if (normalizedProtocol && !ACROSS_V3_PROTOCOLS.has(normalizedProtocol)) {
    return false;
  }
  const cleanedFn = stripCallValueSuffix(fn);
  const dotParts = cleanedFn.split(".");
  if (dotParts.length !== 2) {
    return false;
  }
  const fnContract = (dotParts[0] ?? "").trim().toLowerCase();
  const fnMethod = (dotParts[1] ?? "").trim().toLowerCase();
  return ACROSS_V3_CONTRACT_NAMES.has(fnContract) && ACROSS_V3_METHODS.has(fnMethod);
}

function extractCallContractName(fn: string): string {
  const cleanedFn = stripCallValueSuffix(fn);
  const dotIdx = cleanedFn.lastIndexOf(".");
  return dotIdx > 0 ? cleanedFn.slice(0, dotIdx).trim().toLowerCase() : "";
}

function extractCallMethodName(fn: string): string {
  const cleanedFn = stripCallValueSuffix(fn);
  const dotIdx = cleanedFn.lastIndexOf(".");
  return (dotIdx >= 0 ? cleanedFn.slice(dotIdx + 1) : cleanedFn).trim().toLowerCase();
}

const MORPHO_BLUE_CONTRACT_NAMES = new Set(["morphoblue", "morpho", "morpho blue", "imorpho"]);
const MORPHO_BLUE_VIRTUAL_SHARE_METHODS = new Set(["supply", "repay", "borrow", "withdraw"]);

function isMorphoBlueVirtualSharesCall(
  fnContract: string,
  fnMethod: string,
  protocol: string | null | undefined,
): boolean {
  if (!MORPHO_BLUE_VIRTUAL_SHARE_METHODS.has(fnMethod)) {
    return false;
  }
  if (MORPHO_BLUE_CONTRACT_NAMES.has(fnContract)) {
    return true;
  }
  return !fnContract && (protocol ?? "").trim().toLowerCase() === "morpho_blue";
}

const STARGATE_V2_CONTRACT_NAMES = new Set([
  "stargatev2pool",
  "stargatepool",
  "stargatepoolnative",
  "stargatepoolusdc",
]);
const STARGATE_V2_PROTOCOLS = new Set(["stargate_v2", "stargatev2"]);
const STARGATE_V2_SEND_METHODS = new Set(["send", "sendtoken", "redeemsend"]);
const STARGATE_SEND_PARAM_FIELDS: ReadonlySet<string> = new Set(["amountld", "minamountld"]);

function isStargateV2Call(fnContract: string, protocol: string | null | undefined): boolean {
  if (STARGATE_V2_CONTRACT_NAMES.has(fnContract)) {
    return true;
  }
  return !fnContract && STARGATE_V2_PROTOCOLS.has((protocol ?? "").trim().toLowerCase());
}

const PENDLE_ROUTER_CONTRACT_NAMES = new Set(["pendlerouterv4", "ipallactionv3", "pendlerouter"]);
const PENDLE_OUTPUT_TUPLE_METHODS = new Set([
  "swapexactptfortoken",
  "swapexactytfortoken",
  "removeliquiditysingletoken",
  "removeliquiditydualtokenandpt",
  "exitpostexptotoken",
  "exitpreexptotoken",
  "redeempytotoken",
  "redeemsytotoken",
]);
const PENDLE_OUTPUT_TUPLE_FIELDS: ReadonlySet<string> = new Set(["tokenout", "mintokenout"]);
const PENDLE_INPUT_TUPLE_METHODS = new Set([
  "swapexacttokenforpt",
  "swapexacttokenforptsimple",
  "swapexacttokenforyt",
  "swapexacttokenforytsimple",
  "swaptokentotokenviasy",
  "mintpyfromtoken",
  "mintsyfromtoken",
  "addliquiditysingletoken",
  "addliquiditysingletokensimple",
  "addliquiditysingletokenkeepyt",
  "addliquiditydualtokenandpt",
]);
const PENDLE_INPUT_TUPLE_FIELDS: ReadonlySet<string> = new Set(["tokenin", "nettokenin"]);

const UNISWAP_V3_ROUTER_CONTRACT_NAMES = new Set([
  "uniswapv3swaprouter02",
  "swaprouter02",
  "swaprouter",
  "clswaprouter",
]);
const UNISWAP_V3_EXACT_IN_SINGLE_FIELDS: ReadonlySet<string> = new Set([
  "tokenin",
  "tokenout",
  "amountin",
  "amountoutminimum",
]);
const UNISWAP_V3_EXACT_IN_FIELDS: ReadonlySet<string> = new Set(["amountin", "amountoutminimum"]);
const UNISWAP_V3_EXACT_OUT_SINGLE_FIELDS: ReadonlySet<string> = new Set([
  "tokenin",
  "tokenout",
  "amountout",
  "amountinmaximum",
]);
const UNISWAP_V3_EXACT_OUT_FIELDS: ReadonlySet<string> = new Set(["amountout", "amountinmaximum"]);
const UNISWAP_V3_ROUTER_LIQ_FIELDS: ReadonlySet<string> = new Set([
  "token0",
  "token1",
  "amount0min",
  "amount1min",
]);

const UNISWAP_V3_NFPM_CONTRACT_NAMES = new Set([
  "uniswapv3nfpm",
  "nonfungiblepositionmanager",
  "inonfungiblepositionmanager",
  "clnonfungiblepositionmanager",
]);
const UNISWAP_V3_NFPM_MINT_FIELDS: ReadonlySet<string> = new Set([
  "token0",
  "token1",
  "amount0desired",
  "amount1desired",
  "amount0min",
  "amount1min",
]);
const UNISWAP_V3_NFPM_INCREASE_FIELDS: ReadonlySet<string> = new Set([
  "amount0desired",
  "amount1desired",
  "amount0min",
  "amount1min",
]);
const UNISWAP_V3_NFPM_DECREASE_FIELDS: ReadonlySet<string> = new Set(["amount0min", "amount1min"]);
const UNISWAP_V3_NFPM_COLLECT_FIELDS: ReadonlySet<string> = new Set(["amount0max", "amount1max"]);

const BALANCER_V3_ADD_LIQ_FIELDS: ReadonlySet<string> = new Set(["pool", "minbptamountout"]);
const BALANCER_V3_REMOVE_LIQ_FIELDS: ReadonlySet<string> = new Set(["pool", "maxbptamountin"]);
const PERMIT2_TRANSFER_DETAILS_FIELDS: ReadonlySet<string> = new Set(["requestedamount"]);
const PERMIT2_PERMITTED_FIELDS: ReadonlySet<string> = new Set(["token", "amount"]);
const BEEFY_CLM_CONTRACT_NAMES = new Set(["beefyclmvault", "beefyvaultconcliq", "beefyvaultv7"]);

const LOCAL_ONLY_OUTPUT_CONTRACTS = new Set([
  ...PENDLE_ROUTER_CONTRACT_NAMES,
  "pendlestandardizedyield",
  "pendlemarketv3",
  ...UNISWAP_V3_ROUTER_CONTRACT_NAMES,
  ...UNISWAP_V3_NFPM_CONTRACT_NAMES,
  "uniswapv2router02",
  "aerodromerouter",
  "velodromerouter",
  "aerodromeclswaprouter",
  "balancerv3router",
  "balancerv3vault",
  "convexroutemerger",
  "curvestableswapngpool",
  "spectraprincipaltoken",
  "spectrarouter",
  "merc20delegator",
  ...BEEFY_CLM_CONTRACT_NAMES,
]);

function normalizeDottedKey(key: string): string {
  const segments = key
    .trim()
    .toLowerCase()
    .split(".")
    .map((seg) => seg.trim().replace(/_/g, ""));
  if (segments.some((seg) => !seg)) {
    return "";
  }
  return segments.join(".");
}

function parseTupleFields(
  rawValue: string,
): readonly { readonly key: string | null; readonly value: string }[] | null {
  const trimmed = rawValue.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  const stack: string[] = [];
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === "{") stack.push("}");
    else if (ch === "(") stack.push(")");
    else if (ch === "[") stack.push("]");
    else if (ch === "}" || ch === ")" || ch === "]") {
      if (stack.length === 0 || stack[stack.length - 1] !== ch) {
        return null;
      }
      stack.pop();
      if (stack.length === 0 && i < trimmed.length - 1) {
        return null;
      }
    }
  }
  if (stack.length !== 0) {
    return null;
  }

  const inner = trimmed.slice(1, -1).trim();
  if (!inner) {
    return null;
  }

  const parts: string[] = [];
  let buf = "";
  let depth = 0;
  for (const ch of inner) {
    if (ch === "(" || ch === "[" || ch === "{") depth += 1;
    else if (ch === ")" || ch === "]" || ch === "}") depth -= 1;
    if (ch === "," && depth === 0) {
      parts.push(buf.trim());
      buf = "";
    } else {
      buf += ch;
    }
  }
  parts.push(buf.trim());
  if (parts.length === 0) {
    return null;
  }

  return parts.map((part) => {
    const eq = part.search(/[=:]/);
    if (eq > 0 && /^[A-Za-z_][\w.]*$/.test(part.slice(0, eq).trim())) {
      return { key: part.slice(0, eq).trim(), value: part.slice(eq + 1).trim() };
    }
    return { key: null, value: part };
  });
}

function getAllowedTupleFields(
  fnContract: string,
  fnMethod: string,
  tupleArgKey: string,
  protocol: string | null | undefined,
): ReadonlySet<string> | null {
  const tupleParam = tupleArgKey.trim().toLowerCase().replace(/^_+/, "").replace(/_/g, "");
  if (!tupleParam) {
    return null;
  }

  if (
    isStargateV2Call(fnContract, protocol) &&
    STARGATE_V2_SEND_METHODS.has(fnMethod) &&
    tupleParam === "sendparam"
  ) {
    return STARGATE_SEND_PARAM_FIELDS;
  }

  if (PENDLE_ROUTER_CONTRACT_NAMES.has(fnContract)) {
    if (tupleParam === "output" && PENDLE_OUTPUT_TUPLE_METHODS.has(fnMethod)) {
      return PENDLE_OUTPUT_TUPLE_FIELDS;
    }
    if (tupleParam === "input" && PENDLE_INPUT_TUPLE_METHODS.has(fnMethod)) {
      return PENDLE_INPUT_TUPLE_FIELDS;
    }
  }

  if (UNISWAP_V3_ROUTER_CONTRACT_NAMES.has(fnContract) && tupleParam === "params") {
    switch (fnMethod) {
      case "exactinputsingle":
        return UNISWAP_V3_EXACT_IN_SINGLE_FIELDS;
      case "exactinput":
        return UNISWAP_V3_EXACT_IN_FIELDS;
      case "exactoutputsingle":
        return UNISWAP_V3_EXACT_OUT_SINGLE_FIELDS;
      case "exactoutput":
        return UNISWAP_V3_EXACT_OUT_FIELDS;
      case "mint":
      case "increaseliquidity":
        return UNISWAP_V3_ROUTER_LIQ_FIELDS;
      default:
        return null;
    }
  }

  if (UNISWAP_V3_NFPM_CONTRACT_NAMES.has(fnContract) && tupleParam === "params") {
    switch (fnMethod) {
      case "mint":
        return UNISWAP_V3_NFPM_MINT_FIELDS;
      case "increaseliquidity":
        return UNISWAP_V3_NFPM_INCREASE_FIELDS;
      case "decreaseliquidity":
        return UNISWAP_V3_NFPM_DECREASE_FIELDS;
      case "collect":
        return UNISWAP_V3_NFPM_COLLECT_FIELDS;
      default:
        return null;
    }
  }

  if (fnContract === "balancerv3vault" && tupleParam === "params") {
    if (fnMethod === "addliquidity") return BALANCER_V3_ADD_LIQ_FIELDS;
    if (fnMethod === "removeliquidity") return BALANCER_V3_REMOVE_LIQ_FIELDS;
  }

  if (
    fnContract === "permit2" &&
    tupleParam === "transferdetails" &&
    (fnMethod === "permittransferfrom" || fnMethod === "permitwitnesstransferfrom")
  ) {
    return PERMIT2_TRANSFER_DETAILS_FIELDS;
  }

  return null;
}

function normalizeUnsignedDecimal(rawValue: string): string | null {
  const trimmed = rawValue.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  return trimmed.replace(/^0+(?=\d)/, "");
}

function admitCorroboratedSlots<T extends string>(
  fieldGroups: ReadonlyMap<string, { readonly slot: T; readonly values: readonly string[] }>,
): Set<T> {
  const slotValidity = new Map<T, boolean>();
  for (const { slot, values } of fieldGroups.values()) {
    let groupValid = values.length > 0;
    let firstNormalized: string | null = null;
    for (const rawValue of values) {
      const normalized = normalizeUnsignedDecimal(rawValue);
      if (normalized === null) {
        groupValid = false;
        break;
      }
      if (firstNormalized === null) {
        firstNormalized = normalized;
      } else if (normalized !== firstNormalized) {
        groupValid = false;
        break;
      }
    }
    const prev = slotValidity.get(slot);
    slotValidity.set(slot, prev === undefined ? groupValid : prev && groupValid);
  }
  const admitted = new Set<T>();
  for (const [slot, isValid] of slotValidity) {
    if (isValid) {
      admitted.add(slot);
    }
  }
  return admitted;
}

function extractAllowlistedDottedLeaf(
  semanticKey: string,
  fnContract: string,
  fnMethod: string,
  protocol: string | null | undefined,
): string | null {
  const normalized = normalizeDottedKey(semanticKey);
  if (!normalized || !normalized.includes(".")) {
    return null;
  }
  const segments = normalized.split(".");
  if (segments.length === 2) {
    const [tupleName, fieldKey] = segments;
    if (!tupleName || !fieldKey) return null;
    const allowedFields = getAllowedTupleFields(fnContract, fnMethod, tupleName, protocol);
    if (allowedFields && allowedFields.has(fieldKey)) {
      return fieldKey;
    }
  }
  if (
    segments.length === 3 &&
    fnContract === "permit2" &&
    (fnMethod === "permittransferfrom" || fnMethod === "permitwitnesstransferfrom") &&
    segments[0] === "permit" &&
    segments[1] === "permitted" &&
    segments[2] &&
    PERMIT2_PERMITTED_FIELDS.has(segments[2])
  ) {
    return segments[2];
  }
  return null;
}

type PendleTokenRole = "sy" | "pt" | "yt" | "py" | "lp";

/**
 * Exact closed set of generic swap/bridge/vault output amount keys (normalized by lowercasing
 * and stripping `_`), audited across all 112 pinned ABIs in `contracts/abis/`. Any key outside
 * these closed sets and anchored indexed-slot matchers fails closed to raw integer display.
 */
const EXPLICIT_GENERIC_OUT_KEYS = new Set([
  "outputamount",
  "amountout",
  "outamount",
  "minout",
  "minoutput",
  "minamountout",
  "amountoutmin",
  "amountoutminimum",
  "minimumamountout",
  "minoutputamount",
  "outputamountmin",
  "minamountreceived",
  "minreceived",
  "minreturn",
  "minreturnamount",
  "minshares",
  "minsharesout",
  "sharesout",
  "minassets",
  "assetsout",
  "minassetsout",
  "minbptamountout",
  "mindy",
  "minmintamount",
  "minibt",
  "minibts",
  "borrowamount",
  "withdrawamount",
  "exactamountout",
  "expectedamountout",
  "netamountout",
  "tokenoutamount",
  "amounttokenout",
  "mintokenout",
  "nettokenout",
]);

/**
 * Exact closed map of role-specific Pendle/LP output amount keys (normalized `compactKey` ->
 * Pendle role). These keys resolve ONLY against a matching role-specific token arg
 * (`pt`/`sy`/`yt`/`py`/`lp`/`market`) and NEVER borrow generic `tokenOut`/`outputToken`.
 */
const ROLE_SPECIFIC_OUT_ROLE: ReadonlyMap<string, PendleTokenRole> = new Map([
  ["minsyout", "sy"],
  ["netsyout", "sy"],
  ["amountsyout", "sy"],
  ["exactsyout", "sy"],
  ["minptout", "pt"],
  ["netptout", "pt"],
  ["amountptout", "pt"],
  ["exactptout", "pt"],
  ["minytout", "yt"],
  ["netytout", "yt"],
  ["amountytout", "yt"],
  ["exactytout", "yt"],
  ["minpyout", "py"],
  ["netpyout", "py"],
  ["amountpyout", "py"],
  ["exactpyout", "py"],
  ["minlpout", "lp"],
  ["netlpout", "lp"],
  ["amountlpout", "lp"],
  ["exactlpout", "lp"],
]);

/**
 * Exact closed map of role-specific Pendle/LP input amount keys. Mirrors `ROLE_SPECIFIC_OUT_ROLE`
 * so multi-input Pendle calls never borrow generic `tokenIn`/`inputToken` for `exactPtIn`/`netPtIn`/`netLpIn`.
 */
const ROLE_SPECIFIC_IN_ROLE: ReadonlyMap<string, PendleTokenRole> = new Map([
  ["exactsyin", "sy"],
  ["exactptin", "pt"],
  ["exactytin", "yt"],
  ["exactpyin", "py"],
  ["exactlpin", "lp"],
  ["netsyin", "sy"],
  ["netptin", "pt"],
  ["netytin", "yt"],
  ["netpyin", "py"],
  ["netlpin", "lp"],
  ["netlptoremove", "lp"],
  ["netlptoburn", "lp"],
  ["netptdesired", "pt"],
  ["netsydesired", "sy"],
  ["amountsyin", "sy"],
  ["amountptin", "pt"],
  ["amountytin", "yt"],
  ["amountpyin", "py"],
  ["amountlpin", "lp"],
  ["maxsyin", "sy"],
  ["maxptin", "pt"],
  ["maxytin", "yt"],
  ["maxpyin", "py"],
  ["maxlpin", "lp"],
  ["syamountin", "sy"],
  ["ptamountin", "pt"],
  ["ytamountin", "yt"],
  ["pyamountin", "py"],
  ["lpamountin", "lp"],
]);

/**
 * Exact closed map of token-named input amount keys (`_stETHAmount` -> `"STETH"`,
 * `_wstETHAmount` -> `"WSTETH"`). These resolve ONLY when the inferred input token symbol
 * matches the expected symbol exactly — never labeling `stETHAmount` as `USDC` or `wstETH`.
 */
const TOKEN_SPECIFIC_IN_SYMBOL: ReadonlyMap<string, string> = new Map([
  ["stethamount", "STETH"],
  ["wstethamount", "WSTETH"],
]);

/**
 * Exact closed set of input / generic single-asset amount keys (normalized `compactKey`),
 * audited across all 112 pinned ABIs in `contracts/abis/`. Direction-sensitive vault/bridge keys
 * (`assets`, `shares`, `amountld`, `minamountld`, `ibts`, `redeemamount`) are classified via `classifyAmountKey`.
 */
const EXPLICIT_IN_KEYS = new Set([
  "inputamount",
  "amountin",
  "inamount",
  "exactamountin",
  "exacttokenin",
  "maxamountin",
  "maxtokenin",
  "amountinmax",
  "amountinmaximum",
  "maximumamountin",
  "netamountin",
  "nettokenin",
  "tokeninamount",
  "amounttokenin",
  "amounttokentodeposit",
  "amountsharestoredeem",
  "amount",
  "value",
  "wad",
  "dx",
  "burnamount",
  "maxburnamount",
  "maxbptamountin",
  "maxshares",
  "assetamount",
  "deposit",
  "depositamount",
  "principal",
  "qty",
  "quantity",
  "netamount",
  "repayamount",
  "stakeamount",
  "mintamount",
  "redeemtokens",
  "requestedamount",
]);

const OUTPUT_SHARES_ROLE_KEYS = new Set(["minshares", "minsharesout", "sharesout"]);
const OUTPUT_ASSETS_ROLE_KEYS = new Set(["minassets", "assetsout", "minassetsout"]);
const INPUT_SHARES_ROLE_KEYS = new Set(["maxshares", "amountsharestoredeem", "redeemtokens"]);
const LOCAL_ONLY_GENERIC_OUT_KEYS = new Set([
  "minibt",
  "minibts",
  "minbptamountout",
  "borrowamount",
  "withdrawamount",
]);

const V2_PAIR_LIQUIDITY_METHODS = new Set([
  "addliquidity",
  "removeliquidity",
  "removeliquiditywithpermit",
]);
const V2_ETH_LIQUIDITY_METHOD_RE =
  /^(?:addliquidityeth|removeliquidityeth(?:withpermit)?(?:supportingfeeontransfertokens)?)$/;

type ClassifiedAmountKey =
  | { readonly kind: "indexed"; readonly slot: string; readonly direction: "out" | "in" | "neutral" }
  | { readonly kind: "pair_letter"; readonly slot: "a" | "b"; readonly direction: "in" | "out" }
  | { readonly kind: "pair_token"; readonly direction: "in" | "out" }
  | { readonly kind: "pair_eth"; readonly direction: "in" | "out" }
  | { readonly kind: "generic_out"; readonly roleBucket: string; readonly localOutputOnly?: boolean }
  | { readonly kind: "role_out"; readonly role: PendleTokenRole; readonly roleBucket: string }
  | { readonly kind: "role_in"; readonly role: PendleTokenRole; readonly roleBucket: string }
  | { readonly kind: "token_specific_in"; readonly expectedSymbol: string; readonly roleBucket: string }
  | { readonly kind: "generic_in"; readonly roleBucket: string };

function classifyAmountKey(
  compactKey: string,
  fnContract: string,
  fnMethod: string,
  protocol: string | null | undefined,
): ClassifiedAmountKey | null {
  const indexed = matchIndexedAmountKey(compactKey);
  if (indexed) {
    return { kind: "indexed", slot: indexed.slot, direction: indexed.direction };
  }

  // Direction-sensitive ERC-4626 / Spectra / Morpho / Beefy keys:
  // - `assets` is local same-chain OUTPUT on `withdraw*`/`borrow*`, otherwise INPUT (`deposit`/`supply`/`repay`/`lock`)
  // - `shares` is excluded on Morpho Blue virtual share methods (`supply`/`repay`/`borrow`/`withdraw`),
  //   local same-chain OUTPUT on `mint` (`ERC4626.mint(shares)`), otherwise INPUT (`redeem`/`withdraw`)
  if (compactKey === "assets") {
    return /^(?:withdraw|borrow)/i.test(fnMethod)
      ? { kind: "generic_out", roleBucket: "assets", localOutputOnly: true }
      : { kind: "generic_in", roleBucket: "assets" };
  }
  if (compactKey === "shares") {
    if (isMorphoBlueVirtualSharesCall(fnContract, fnMethod, protocol)) {
      return null;
    }
    return /^mint(?:$|\b)/i.test(fnMethod)
      ? { kind: "generic_out", roleBucket: "shares", localOutputOnly: true }
      : { kind: "generic_in", roleBucket: "shares" };
  }

  // Stargate V2 Local Decimals (`amountLD` / `minAmountLD`):
  // Direction overrides are gated strictly on Stargate V2 contract identity:
  // - `amountLD` is local destination OUTPUT on Stargate V2 `retryReceiveToken`, else INPUT
  // - `minAmountLD` is source-pool INPUT on Stargate V2 `send`/`sendToken`/`redeemSend` (sharing
  //   "generic" bucket with `amountLD`), else OUTPUT
  if (compactKey === "amountld") {
    return isStargateV2Call(fnContract, protocol) && fnMethod === "retryreceivetoken"
      ? { kind: "generic_out", roleBucket: "generic", localOutputOnly: true }
      : { kind: "generic_in", roleBucket: "generic" };
  }
  if (compactKey === "minamountld") {
    return isStargateV2Call(fnContract, protocol) && STARGATE_V2_SEND_METHODS.has(fnMethod)
      ? { kind: "generic_in", roleBucket: "generic" }
      : { kind: "generic_out", roleBucket: "generic" };
  }

  // Spectra `ibts` (strictly scoped to `depositIBT` / `withdrawIBT`)
  if (compactKey === "ibts") {
    if (fnMethod === "depositibt") {
      return { kind: "generic_in", roleBucket: "ibt" };
    }
    if (fnMethod === "withdrawibt") {
      return { kind: "generic_out", roleBucket: "ibt", localOutputOnly: true };
    }
    return null;
  }

  // Compound / Moonwell `redeemAmount` (strictly scoped to `redeemUnderlying`)
  if (compactKey === "redeemamount") {
    return fnMethod === "redeemunderlying"
      ? { kind: "generic_out", roleBucket: "generic", localOutputOnly: true }
      : null;
  }

  // Uniswap V2 / Aerodrome / Velodrome pair liquidity methods
  if (V2_PAIR_LIQUIDITY_METHODS.has(fnMethod)) {
    const direction: "in" | "out" = fnMethod === "addliquidity" ? "in" : "out";
    if (compactKey === "amountamin" || compactKey === "amountadesired") {
      return { kind: "pair_letter", slot: "a", direction };
    }
    if (compactKey === "amountbmin" || compactKey === "amountbdesired") {
      return { kind: "pair_letter", slot: "b", direction };
    }
  }
  if (V2_ETH_LIQUIDITY_METHOD_RE.test(fnMethod)) {
    const direction: "in" | "out" = fnMethod === "addliquidityeth" ? "in" : "out";
    if (compactKey === "amounttokendesired" || compactKey === "amounttokenmin") {
      return { kind: "pair_token", direction };
    }
    if (compactKey === "amountethmin") {
      return { kind: "pair_eth", direction };
    }
  }

  if (EXPLICIT_GENERIC_OUT_KEYS.has(compactKey)) {
    const roleBucket = OUTPUT_SHARES_ROLE_KEYS.has(compactKey)
      ? "shares"
      : OUTPUT_ASSETS_ROLE_KEYS.has(compactKey)
        ? "assets"
        : compactKey === "minbptamountout"
          ? "bpt"
          : compactKey === "minibt" || compactKey === "minibts"
            ? "ibt"
            : "generic";
    return LOCAL_ONLY_GENERIC_OUT_KEYS.has(compactKey)
      ? { kind: "generic_out", roleBucket, localOutputOnly: true }
      : { kind: "generic_out", roleBucket };
  }

  const roleOut = ROLE_SPECIFIC_OUT_ROLE.get(compactKey);
  if (roleOut !== undefined) {
    return { kind: "role_out", role: roleOut, roleBucket: `role:${roleOut}` };
  }

  const roleIn = ROLE_SPECIFIC_IN_ROLE.get(compactKey);
  if (roleIn !== undefined) {
    return { kind: "role_in", role: roleIn, roleBucket: `role:${roleIn}` };
  }

  const expectedSymbol = TOKEN_SPECIFIC_IN_SYMBOL.get(compactKey);
  if (expectedSymbol !== undefined) {
    return {
      kind: "token_specific_in",
      expectedSymbol,
      roleBucket: `token:${expectedSymbol.toLowerCase()}`,
    };
  }

  if (EXPLICIT_IN_KEYS.has(compactKey)) {
    const roleBucket = INPUT_SHARES_ROLE_KEYS.has(compactKey)
      ? "shares"
      : compactKey === "assetamount"
        ? "assets"
        : compactKey === "maxbptamountin"
          ? "bpt"
          : "generic";
    return { kind: "generic_in", roleBucket };
  }

  return null;
}

const GENERIC_OUT_TOKEN_KEYS: readonly string[] = [
  "outputtoken",
  "tokenout",
  "output_token",
  "token_out",
  "outputasset",
  "assetout",
  "output_asset",
  "asset_out",
  "currencyout",
  "currency_out",
];

const GENERIC_IN_TOKEN_KEYS: readonly string[] = [
  "inputtoken",
  "tokenin",
  "input_token",
  "token_in",
  "inputasset",
  "assetin",
  "input_asset",
  "asset_in",
  "currencyin",
  "currency_in",
  "burntoken",
  "burn_token",
  "asset",
  "token",
];

const DEST_CHAIN_KEYS: readonly string[] = [
  "destinationchainid",
  "destination_chain_id",
  "destchainid",
  "dest_chain_id",
  "dstchainid",
  "dst_chain_id",
  "destinationchain",
  "destination_chain",
  "destchain",
  "dest_chain",
  "dstchain",
  "dst_chain",
];

function getRoleTokenKeys(role: PendleTokenRole): readonly string[] {
  switch (role) {
    case "pt":
      return ["pt", "pttoken", "pt_token"];
    case "sy":
      return ["sy", "sytoken", "sy_token"];
    case "yt":
      return ["yt", "yttoken", "yt_token"];
    case "py":
      return ["py", "pytoken", "py_token"];
    case "lp":
      return ["lp", "lptoken", "lp_token", "market"];
  }
}

/**
 * Anchored full-key matcher for indexed slot amount keys (`amount0`, `minAmount0`, `amount0Min`,
 * `amount0Desired`, `amountOut0`, `amountIn1`, `minOut0`, `token0Amount`, `token0Out`, ...).
 * Returns `{ slot, direction }` or `null`; any ambiguous/unrecognized numbered key returns `null`.
 */
function matchIndexedAmountKey(
  compactKey: string,
): { readonly slot: string; readonly direction: "out" | "in" | "neutral" } | null {
  if (!/\d/.test(compactKey)) {
    return null;
  }

  // Explicitly output-indexed slot keys (`amountout0`, `minout0`, `minamountout0`, `amountoutmin0`,
  // `amount0out`, `token0out`, `token0amountout`). Never matches combined `in`+`out` keys.
  const outPrefixMatch =
    /^(?:(?:min|minimum|exact|expected|net|desired)?(?:amounts?|assets|shares)(?:out|output)(?:min|minimum)?|(?:min|minimum|exact|expected|net|desired)(?:out|output)(?:amounts?|assets|shares)?(?:min|minimum)?|(?:out|output)(?:amounts?|assets|shares)(?:min|minimum)?)(\d+)(?:min|minimum)?$/.exec(
      compactKey,
    );
  if (outPrefixMatch?.[1]) {
    return { slot: outPrefixMatch[1], direction: "out" };
  }
  const outSuffixMatch =
    /^(?:(?:min|minimum|exact|expected|net|desired)?(?:amounts?|assets|shares)|(?:token|asset|currency))(\d+)(?:min|minimum)?(?:amounts?|qty)?(?:out|output)(?:min|minimum)?$/.exec(
      compactKey,
    );
  if (outSuffixMatch?.[1]) {
    return { slot: outSuffixMatch[1], direction: "out" };
  }

  // Explicitly input-indexed slot keys (`amountin0`, `maxamountin0`, `amountinmax0`, `inamount0`,
  // `inputamount0`, `amount0in`, `token0in`, `token0amountin`).
  const inPrefixMatch =
    /^(?:(?:max|maximum|exact|net|desired)?(?:amounts?|assets|shares)(?:in|input)(?:max|maximum)?|(?:max|maximum|exact|net|desired)(?:in|input)(?:amounts?|assets|shares)?(?:max|maximum)?|(?:in|input)(?:amounts?|assets|shares)(?:max|maximum)?)(\d+)(?:max|maximum)?$/.exec(
      compactKey,
    );
  if (inPrefixMatch?.[1]) {
    return { slot: inPrefixMatch[1], direction: "in" };
  }
  const inSuffixMatch =
    /^(?:(?:max|maximum|exact|net|desired)?(?:amounts?|assets|shares)|(?:token|asset|currency))(\d+)(?:max|maximum)?(?:amounts?|qty)?(?:in|input)(?:max|maximum)?$/.exec(
      compactKey,
    );
  if (inSuffixMatch?.[1]) {
    return { slot: inSuffixMatch[1], direction: "in" };
  }

  // Direction-neutral indexed pair/slot keys (`amount0`, `minamount0`, `amount0min`,
  // `amount0desired`, `amount0owed`, `amount0requested`, `assets0`, `shares0`, `token0amount`).
  const neutralMatch =
    /^(?:(?:min|minimum|max|maximum)?(?:amounts?|assets|shares))(\d+)(?:min|minimum|max|maximum|desired|delta|received|owed|requested)?$/.exec(
      compactKey,
    ) ??
    /^(?:token|asset|currency)(\d+)(?:min|minimum|max|maximum)?(?:amounts?|qty|desired)(?:min|minimum|max|maximum)?$/.exec(
      compactKey,
    );
  if (neutralMatch?.[1]) {
    return { slot: neutralMatch[1], direction: "neutral" };
  }

  return null;
}

interface TokenMeta {
  readonly symbol: string;
  readonly decimals: number;
}

interface TokenArgHint {
  readonly known: TokenMeta | null;
  readonly canonicalAssetId: string | null;
  readonly explicitChainKey: string | null;
  readonly explicitUnknown: boolean;
}

function normalizeCanonicalAssetId(assetId: string): string | null {
  const trimmed = assetId.trim();
  if (!trimmed) return null;
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx < 0) return null;
  const chainKey = normalizeAssetChainKey(trimmed.slice(0, colonIdx));
  const suffix = trimmed.slice(colonIdx + 1).trim().toLowerCase();
  if (!chainKey || !suffix) return null;
  return `${chainKey}:${suffix}`;
}

function assetsMatch(assetA: string, assetB: string): boolean {
  const normA = normalizeCanonicalAssetId(assetA);
  const normB = normalizeCanonicalAssetId(assetB);
  if (normA !== null && normB !== null) {
    return normA === normB;
  }
  return assetA.trim().toLowerCase() === assetB.trim().toLowerCase();
}

const EMPTY_TOKEN_HINT: TokenArgHint = {
  known: null,
  canonicalAssetId: null,
  explicitChainKey: null,
  explicitUnknown: false,
};

const UNKNOWN_TOKEN_HINT: TokenArgHint = {
  known: null,
  canonicalAssetId: null,
  explicitChainKey: null,
  explicitUnknown: true,
};

function tokenHintsAgree(a: TokenArgHint, b: TokenArgHint): boolean {
  if (!a.known || !b.known) {
    return false;
  }
  if (a.explicitChainKey && b.explicitChainKey && a.explicitChainKey !== b.explicitChainKey) {
    return false;
  }
  if (
    a.canonicalAssetId &&
    b.canonicalAssetId &&
    !assetsMatch(a.canonicalAssetId, b.canonicalAssetId)
  ) {
    return false;
  }
  return (
    a.known.symbol.toUpperCase() === b.known.symbol.toUpperCase() &&
    a.known.decimals === b.known.decimals
  );
}

function resolveAliasTokenHint(
  argLookup: ReadonlyMap<string, readonly string[]>,
  keys: readonly string[],
  expectedChain: string,
): TokenArgHint {
  let resolved: TokenArgHint | null = null;
  let hasBlank = false;
  let hasNonBlank = false;
  for (const key of keys) {
    const rawValues = argLookup.get(key);
    if (!rawValues || rawValues.length === 0) continue;
    for (const rawVal of rawValues) {
      if (!rawVal.trim()) {
        hasBlank = true;
        continue;
      }
      hasNonBlank = true;
      const next = resolveTokenHintFromArg(rawVal, expectedChain);
      if (next.explicitUnknown) {
        return UNKNOWN_TOKEN_HINT;
      }
      if (!next.known) continue;
      if (!resolved) {
        resolved = next;
      } else if (!tokenHintsAgree(resolved, next)) {
        return UNKNOWN_TOKEN_HINT;
      } else {
        const prev: TokenArgHint = resolved;
        const useNextKnown = !prev.canonicalAssetId && Boolean(next.canonicalAssetId);
        const canonicalAssetId = prev.canonicalAssetId ?? next.canonicalAssetId;
        const explicitChainKey = prev.explicitChainKey ?? next.explicitChainKey;
        if (
          useNextKnown ||
          canonicalAssetId !== prev.canonicalAssetId ||
          explicitChainKey !== prev.explicitChainKey
        ) {
          resolved = {
            known: useNextKnown ? next.known : prev.known,
            canonicalAssetId,
            explicitChainKey,
            explicitUnknown: false,
          };
        }
      }
    }
  }
  if (hasBlank && hasNonBlank) {
    return UNKNOWN_TOKEN_HINT;
  }
  return resolved ?? EMPTY_TOKEN_HINT;
}

interface ResolvedDestinationChain {
  readonly chain: string | null;
  readonly chainKey: string | null;
  readonly conflict: boolean;
}

function resolveDestinationChain(
  argLookup: ReadonlyMap<string, readonly string[]>,
): ResolvedDestinationChain {
  let chain: string | null = null;
  let chainKey: string | null = null;
  let hasBlank = false;
  let hasNonBlank = false;
  for (const key of DEST_CHAIN_KEYS) {
    const rawValues = argLookup.get(key);
    if (!rawValues || rawValues.length === 0) continue;
    for (const rawVal of rawValues) {
      const trimmed = rawVal.trim();
      if (!trimmed) {
        hasBlank = true;
        continue;
      }
      hasNonBlank = true;
      const normalized = normalizeAssetChainKey(trimmed);
      if (!normalized || !/^(?:[1-9]\d*|[a-z][a-z0-9 _-]*)$/i.test(normalized)) {
        return { chain: null, chainKey: null, conflict: true };
      }
      if (chainKey === null) {
        chain = trimmed;
        chainKey = normalized;
      } else if (chainKey !== normalized) {
        return { chain: null, chainKey: null, conflict: true };
      }
    }
  }
  if (hasBlank && hasNonBlank) {
    return { chain: null, chainKey: null, conflict: true };
  }
  return { chain, chainKey, conflict: false };
}

function resolveTokenHintFromArg(argVal: string | undefined, expectedChain: string): TokenArgHint {
  if (!argVal) {
    return { known: null, canonicalAssetId: null, explicitChainKey: null, explicitUnknown: false };
  }
  const trimmed = argVal.trim();
  if (!trimmed) {
    return { known: null, canonicalAssetId: null, explicitChainKey: null, explicitUnknown: false };
  }

  const expectedChainKey = normalizeAssetChainKey(expectedChain);

  // 1. Unqualified 20-byte EVM address (`0x...`) resolved strictly on `expectedChainKey`.
  // Zero address (`0x000...000`) is unresolved evidence and always fails closed to raw rather
  // than silently inheriting an ERC-20 structured floor.
  if (isFullEvmAddress(trimmed)) {
    if (trimmed.toLowerCase() === ZERO_EVM_ADDRESS) {
      return { known: null, canonicalAssetId: null, explicitChainKey: null, explicitUnknown: true };
    }
    if (!expectedChainKey) {
      return { known: null, canonicalAssetId: null, explicitChainKey: null, explicitUnknown: true };
    }
    const canonicalAssetId = `${expectedChainKey}:${trimmed.toLowerCase()}`;
    const meta = assetLabelFromId(canonicalAssetId);
    return meta.decimals !== null
      ? {
          known: { symbol: meta.symbol, decimals: meta.decimals },
          canonicalAssetId,
          explicitChainKey: expectedChainKey,
          explicitUnknown: false,
        }
      : {
          known: null,
          canonicalAssetId,
          explicitChainKey: expectedChainKey,
          explicitUnknown: true,
        };
  }

  // 2. Explicit chain-qualified `<chain>:<addr|native>` (`1:0xa0b8...`, `mainnet:0x...`, `8453:native`).
  const qualifiedMatch = /^([0-9]+|[a-z][a-z0-9 _-]*):(native|0x[0-9a-fA-F]{40})$/i.exec(trimmed);
  if (qualifiedMatch && qualifiedMatch[1] && qualifiedMatch[2]) {
    const argChainKey = normalizeAssetChainKey(qualifiedMatch[1]);
    if (!expectedChainKey || argChainKey !== expectedChainKey) {
      return {
        known: null,
        canonicalAssetId: null,
        explicitChainKey: argChainKey || null,
        explicitUnknown: true,
      };
    }
    const suffixLower = qualifiedMatch[2].toLowerCase();
    const canonicalAssetId = `${argChainKey}:${suffixLower}`;
    if (suffixLower === "native" && !SUPPORTED_SYMBOLIC_CHAINS.has(argChainKey)) {
      return {
        known: null,
        canonicalAssetId,
        explicitChainKey: argChainKey,
        explicitUnknown: true,
      };
    }
    const meta = assetLabelFromId(canonicalAssetId);
    return meta.decimals !== null
      ? {
          known: { symbol: meta.symbol, decimals: meta.decimals },
          canonicalAssetId,
          explicitChainKey: argChainKey,
          explicitUnknown: false,
        }
      : {
          known: null,
          canonicalAssetId,
          explicitChainKey: argChainKey,
          explicitUnknown: true,
        };
  }

  // 3. Bare known symbol (`WETH`, `USDC`, `mooAeroCLM`, `PT-mooAeroCLM`, ...), strictly on supported chains.
  if (SUPPORTED_SYMBOLIC_CHAINS.has(expectedChainKey)) {
    const directDecimals = KNOWN_TOKEN_DECIMALS[trimmed.toUpperCase()];
    if (directDecimals !== undefined) {
      return {
        known: { symbol: trimmed, decimals: directDecimals },
        canonicalAssetId: null,
        explicitChainKey: null,
        explicitUnknown: false,
      };
    }

    // 4. Symbolic `<SYMBOL>_<CHAIN>` (`WETH_BASE`, `USDC_MAINNET`, ...): chain suffix MUST match `expectedChainKey`
    // and is preserved on `explicitChainKey` for cross-checking against structured asset IDs.
    const chainTagged = /^([A-Za-z][A-Za-z0-9.-]{1,18})_([A-Za-z0-9_-]+)$/.exec(trimmed);
    if (chainTagged && chainTagged[1] && chainTagged[2]) {
      const argChainKey = normalizeAssetChainKey(chainTagged[2].replace(/_/g, " "));
      if (argChainKey !== expectedChainKey) {
        return {
          known: null,
          canonicalAssetId: null,
          explicitChainKey: argChainKey || null,
          explicitUnknown: true,
        };
      }
      const decimals = KNOWN_TOKEN_DECIMALS[chainTagged[1].toUpperCase()];
      if (decimals !== undefined) {
        return {
          known: { symbol: chainTagged[1], decimals },
          canonicalAssetId: null,
          explicitChainKey: argChainKey,
          explicitUnknown: false,
        };
      }
    }
  }

  return { known: null, canonicalAssetId: null, explicitChainKey: null, explicitUnknown: true };
}

function isAcrossCanonicalWrappedNativeMatch(
  argHint: TokenArgHint,
  structuredAssetId: string,
): boolean {
  if (!argHint.known) return false;
  const structCanonical = normalizeCanonicalAssetId(structuredAssetId);
  if (!structCanonical || !structCanonical.endsWith(":native")) return false;
  const chainKey = structCanonical.slice(0, -":native".length);
  const canonicalWrapped = CANONICAL_WRAPPED_NATIVE_BY_CHAIN[chainKey];
  if (!canonicalWrapped) return false;
  if (argHint.canonicalAssetId) {
    return assetsMatch(argHint.canonicalAssetId, canonicalWrapped);
  }
  return (
    argHint.known.symbol.toUpperCase() === "WETH" &&
    argHint.known.decimals === 18 &&
    (argHint.explicitChainKey === null || argHint.explicitChainKey === chainKey)
  );
}

function resolveConsistentTokenMeta(
  argHint: TokenArgHint,
  structuredAssetId: string | null,
  explicitExpectedChainKey?: string | null,
  allowAcrossWrappedNative = false,
): TokenMeta | null {
  if (argHint.explicitUnknown) {
    return null;
  }

  if (
    explicitExpectedChainKey &&
    argHint.explicitChainKey &&
    explicitExpectedChainKey !== argHint.explicitChainKey
  ) {
    return null;
  }
  const requiredChainKey = explicitExpectedChainKey ?? argHint.explicitChainKey;

  let structMeta: TokenMeta | null = null;
  if (structuredAssetId) {
    if (requiredChainKey) {
      const structCanonical = normalizeCanonicalAssetId(structuredAssetId);
      if (!structCanonical) {
        return null;
      }
      const colonIdx = structCanonical.indexOf(":");
      const structChainKey = colonIdx >= 0 ? structCanonical.slice(0, colonIdx) : "";
      if (structChainKey !== requiredChainKey) {
        return null;
      }
    }
    const rawMeta = assetLabelFromId(structuredAssetId);
    if (rawMeta.decimals === null) {
      return null;
    }
    structMeta = { symbol: rawMeta.symbol, decimals: rawMeta.decimals };
  }

  if (argHint.known && structMeta) {
    if (
      allowAcrossWrappedNative &&
      structuredAssetId &&
      isAcrossCanonicalWrappedNativeMatch(argHint, structuredAssetId)
    ) {
      return argHint.known;
    }
    if (argHint.canonicalAssetId && structuredAssetId) {
      if (!assetsMatch(argHint.canonicalAssetId, structuredAssetId)) {
        return null;
      }
    }
    if (
      argHint.known.symbol.toUpperCase() !== structMeta.symbol.toUpperCase() ||
      argHint.known.decimals !== structMeta.decimals
    ) {
      return null;
    }
    return structMeta;
  }

  if (structMeta) {
    return structMeta;
  }
  if (argHint.known) {
    return argHint.known;
  }
  return null;
}

function shouldSuppressScalarFloorOnMultiOutput(
  hint: TokenArgHint,
  minAmountOutAsset: string | null | undefined,
  explicitTokenOutAssets: readonly string[] | undefined,
  explicitDestChainKey: string | null,
  allowAcrossWrappedNative: boolean,
): boolean {
  const explicitOuts = explicitTokenOutAssets ?? [];
  const minOut = minAmountOutAsset?.trim() || null;
  if (!minOut || explicitOuts.length <= 1 || !hint.known) {
    return false;
  }
  if (!explicitOuts.some((asset) => assetsMatch(minOut, asset))) {
    return false;
  }
  return explicitOuts.some(
    (asset) =>
      !assetsMatch(minOut, asset) &&
      resolveConsistentTokenMeta(hint, asset, explicitDestChainKey, allowAcrossWrappedNative) !== null,
  );
}

function resolvePairSlotTokenMeta(
  hint: TokenArgHint,
  structuredAssets: readonly string[] | undefined,
  sourceChainKey: string | null,
): TokenMeta | null {
  if (!hint.known || hint.explicitUnknown) {
    return null;
  }
  const assets = structuredAssets ?? [];
  if (assets.length === 0) {
    return hint.known;
  }
  for (const asset of assets) {
    const matched = resolveConsistentTokenMeta(hint, asset, sourceChainKey, false);
    if (matched) {
      return matched;
    }
  }
  return null;
}

function resolvePairSlotOutputTokenMeta(
  hint: TokenArgHint,
  abiOutputSlotHints: readonly TokenArgHint[],
  minAmountOutAsset: string | null | undefined,
  explicitTokenOutAssets: readonly string[] | undefined,
  sourceChainKey: string | null,
): TokenMeta | null {
  if (!hint.known || hint.explicitUnknown) {
    return null;
  }
  const explicitOuts = explicitTokenOutAssets ?? [];
  const minOut = minAmountOutAsset?.trim() || null;
  if (minOut) {
    const floorMatchesAnyAbiSlot = abiOutputSlotHints.some(
      (slotHint) =>
        slotHint.known !== null &&
        !slotHint.explicitUnknown &&
        resolveConsistentTokenMeta(slotHint, minOut, sourceChainKey, false) !== null,
    );
    if (!floorMatchesAnyAbiSlot) {
      return null;
    }
  }
  if (explicitOuts.length === 0) {
    if (minOut) {
      return resolveConsistentTokenMeta(hint, minOut, sourceChainKey, false);
    }
    return hint.known;
  }
  if (minOut && !explicitOuts.some((asset) => assetsMatch(minOut, asset))) {
    return null;
  }
  for (const asset of explicitOuts) {
    const matched = resolveConsistentTokenMeta(hint, asset, sourceChainKey, false);
    if (matched) {
      return matched;
    }
  }
  return null;
}

function resolveConsistentOutputMeta(
  outArgHint: TokenArgHint,
  minAmountOutAsset: string | null | undefined,
  explicitTokenOutAssets: readonly string[] | undefined,
  explicitDestChainKey: string | null,
  allowAcrossWrappedNative = false,
): TokenMeta | null {
  if (outArgHint.explicitUnknown) return null;
  const explicitOuts = explicitTokenOutAssets ?? [];
  const minOutAsset = minAmountOutAsset?.trim() || null;

  if (minOutAsset) {
    if (explicitOuts.length === 1) {
      const onlyOut = explicitOuts[0];
      if (onlyOut && !assetsMatch(minOutAsset, onlyOut)) {
        return null;
      }
    } else if (explicitOuts.length > 1) {
      if (!explicitOuts.some((asset) => assetsMatch(minOutAsset, asset))) {
        return null;
      }
    }
    return resolveConsistentTokenMeta(
      outArgHint,
      minOutAsset,
      explicitDestChainKey,
      allowAcrossWrappedNative,
    );
  }

  if (explicitOuts.length === 1) {
    return resolveConsistentTokenMeta(
      outArgHint,
      explicitOuts[0] ?? null,
      explicitDestChainKey,
      allowAcrossWrappedNative,
    );
  }
  if (explicitOuts.length > 1) {
    if (!outArgHint.known) return null;
    for (const asset of explicitOuts) {
      const matched = resolveConsistentTokenMeta(
        outArgHint,
        asset,
        explicitDestChainKey,
        allowAcrossWrappedNative,
      );
      if (matched) return matched;
    }
    return null;
  }
  return resolveConsistentTokenMeta(
    outArgHint,
    null,
    explicitDestChainKey,
    allowAcrossWrappedNative,
  );
}

function resolveConsistentInputMeta(
  inArgHint: TokenArgHint,
  explicitTokenInAssets: readonly string[] | undefined,
  sourceChainKey: string | null,
  allowAcrossWrappedNative = false,
): TokenMeta | null {
  if (inArgHint.explicitUnknown) return null;
  const explicitIns = explicitTokenInAssets ?? [];
  if (explicitIns.length === 1) {
    return resolveConsistentTokenMeta(
      inArgHint,
      explicitIns[0] ?? null,
      sourceChainKey,
      allowAcrossWrappedNative,
    );
  }
  if (explicitIns.length > 1) {
    if (!inArgHint.known) return null;
    for (const asset of explicitIns) {
      const matched = resolveConsistentTokenMeta(
        inArgHint,
        asset,
        sourceChainKey,
        allowAcrossWrappedNative,
      );
      if (matched) return matched;
    }
    return null;
  }
  return resolveConsistentTokenMeta(
    inArgHint,
    null,
    sourceChainKey,
    allowAcrossWrappedNative,
  );
}

function isFullEvmAddress(raw: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(raw.trim());
}

function boundaryStatusKey(raw: string): MessageKey {
  switch (raw) {
    case "in_flight":
      return "rails.boundary.in_flight";
    case "awaiting_resimulation":
      return "rails.boundary.awaiting_resimulation";
    case "settled":
      return "rails.boundary.settled";
    case "approved":
      return "rails.boundary.approved";
    default:
      return "rails.boundary.pending";
  }
}

function tierKey(tier: SemanticZoomTier): MessageKey {
  return tier === "full" ? "rails.tier.full" : tier === "compact" ? "rails.tier.compact" : "rails.tier.metro";
}

function ChevronIcon({ direction }: { readonly direction: "left" | "right" }) {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d={direction === "left" ? "M10 3.5L5.5 8L10 12.5" : "M6 3.5L10.5 8L6 12.5"}
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ZoomIcon({ sign }: { readonly sign: "plus" | "minus" }) {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d={sign === "plus" ? "M3.5 8H12.5M8 3.5V12.5" : "M3.5 8H12.5"}
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

function ResetMapIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d="M2.5 3.5v3h3M2.8 6.4a5.2 5.2 0 1 1 .8 5.1"
        stroke="currentColor"
        strokeWidth="1.45"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

type Translator = (key: MessageKey) => string;

interface CrossDrop {
  readonly srcY: number;
  readonly dstY: number;
  readonly dropX: number;
}

interface BundleBaseLabel {
  readonly bundle: RailBundleData;
  readonly baseX: number;
}

interface NodeDisplayData {
  readonly formattedValue: string;
  readonly tokenIn: string;
  readonly tokenOut: string;
  readonly softLabel: React.ReactNode;
  readonly ariaLabel: string;
  readonly title: string;
}

function statusToneFor(
  status: StatusGlyphState,
): "neutral" | "signal" | "lagoon" | "saffron" | "ember" | "garnet" {
  switch (status) {
    case "succeeded":
    case "final-sealed":
      return "lagoon";
    case "caution":
      return "saffron";
    case "failed":
      return "ember";
    case "critical":
      return "garnet";
    case "live":
      return "signal";
    case "awaiting-approval":
      return "saffron";
    default:
      return "neutral";
  }
}

function formatNodeValue(
  node: Pick<RailNodeData, "valueBase" | "baseCurrency">,
  locale: AppLocale,
): string {
  return node.valueBase !== null && node.valueBase !== undefined
    ? `${formatDecimalString(node.valueBase, {
        locale,
        minimumFractionDigits: 2,
        maximumFractionDigits: 2,
      })} ${node.baseCurrency ?? ""}`.trim()
    : "—";
}

function formatTokenOut(node: RailNodeData, t: Translator): string {
  return (
    node.tokenOut ??
    node.minAmountOut ??
    (node.stage === "RCPT" ? t("rails.balanceFloor") : t("rails.receiptPosition"))
  );
}

function formatTokenIn(node: RailNodeData, t: Translator): string {
  return node.tokenIn ?? t("rails.declaredFunding");
}

function formatBoundaryText(ab: RailAsyncBoundaryData, t: Translator): string {
  return `${humanizeIdentifier(ab.protocol)} · ${t(boundaryStatusKey(ab.actualElapsed))} · ${ab.scheduledEta}`;
}

function buildCrossDrops(
  edges: readonly RailEdgeData[],
  nodeMap: ReadonlyMap<string, RailNodeData>,
  nodeW: number,
): readonly CrossDrop[] {
  const drops: CrossDrop[] = [];
  for (const edge of edges) {
    const src = nodeMap.get(edge.from);
    const dst = nodeMap.get(edge.to);
    if (!src || !dst || Math.abs(src.y - dst.y) <= 40) continue;
    drops.push({ srcY: src.y, dstY: dst.y, dropX: dst.x + nodeW / 2 });
  }
  drops.sort((a, b) => a.dropX - b.dropX);
  return drops;
}

function computeBundleLabelX(
  bundle: RailBundleData,
  minX: number,
  crossDrops: readonly CrossDrop[],
): number | null {
  let labelX = Math.max(bundle.x + 18, minX);
  if (labelX >= bundle.x + bundle.width) return null;
  if (crossDrops.length === 0) return labelX;

  let lo = 0;
  let hi = crossDrops.length;
  const threshold = labelX - 6;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((crossDrops[mid]?.dropX ?? Number.POSITIVE_INFINITY) < threshold) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }

  for (let i = lo; i < crossDrops.length; i += 1) {
    const drop = crossDrops[i];
    if (!drop) continue;
    if (drop.dropX > labelX + 240) break;
    if (drop.srcY < bundle.y && drop.dstY >= bundle.y && drop.dropX >= labelX - 6) {
      labelX = drop.dropX + 14;
    }
  }

  return labelX;
}

interface RailSelectionBarProps {
  readonly selectedNode: RailNodeData;
  readonly selectedIndex: number;
  readonly totalSteps: number;
  readonly display: NodeDisplayData;
  readonly onSelectStepAt: (index: number) => void;
  readonly t: Translator;
}

const RailSelectionBar = React.memo(function RailSelectionBar({
  selectedNode,
  selectedIndex,
  totalSteps,
  display,
  onSelectStepAt,
  t,
}: RailSelectionBarProps) {
  return (
    <section
      className="rail-selection"
      aria-labelledby="rail-selected-step"
    >
      <div className="rail-selection-chrome">
        <p className="rail-selection-meta type-caption">
          <span>
            {t("rails.step")} {selectedNode.stepIndex} {t("rails.of")} {totalSteps}
            {" · "}{selectedNode.chain}{" · "}{t("rails.wave")} {selectedNode.wave}
            {selectedNode.bundleId ? ` · ${selectedNode.bundleId}` : ""}
          </span>
        </p>
        <StatusBadge
          state={selectedNode.status}
          label={t(STATUS_GLYPH_META[selectedNode.status].labelKey as MessageKey)}
          tone={statusToneFor(selectedNode.status)}
        />
      </div>
      <div className="rail-selection-body">
        <h2 id="rail-selected-step" tabIndex={-1} className="rail-selection-title">
          {display.softLabel}
        </h2>
        <div className="rail-selection-actions">
          <button
            type="button"
            aria-label={t("rails.previousStep")}
            className="firn-ghost-btn min-h-11 min-w-11 disabled:text-ink-3"
            disabled={selectedIndex < 1}
            onClick={() => onSelectStepAt(selectedIndex - 1)}
          >
            <ChevronIcon direction="left" />
          </button>
          <button
            type="button"
            aria-label={t("rails.nextStep")}
            className="firn-ghost-btn min-h-11 min-w-11 disabled:text-ink-3"
            disabled={selectedIndex >= totalSteps - 1}
            onClick={() => onSelectStepAt(selectedIndex + 1)}
          >
            <ChevronIcon direction="right" />
          </button>
          <a
            href="#rail-detail-heading"
            className="rail-selection-link firn-ghost-btn min-h-11 type-caption"
            onClick={(ev) => {
              ev.preventDefault();
              focusRailEvidence("rail-detail-heading");
            }}
          >
            {t("rails.detailLink")}
          </a>
        </div>
      </div>
      <dl className="rail-mobile-evidence type-caption">
        <div><dt>{t("rails.inspector.input")}</dt><dd>{display.tokenIn}</dd></div>
        <div><dt>{t("rails.out")}</dt><dd>{display.tokenOut}</dd></div>
        <div><dt>{t("rails.value")}</dt><dd><bdi dir="ltr">{display.formattedValue}</bdi></dd></div>
      </dl>
    </section>
  );
});

interface RailStepControlProps {
  readonly node: RailNodeData;
  readonly index: number;
  readonly isSelected: boolean;
  readonly onSelectStep: (node: RailNodeData) => void;
  readonly onStepKeys: (ev: React.KeyboardEvent<HTMLButtonElement>, index: number) => void;
}

interface RailStepRowProps extends Pick<RailNodeData,
  "id" | "stepIndex" | "label" | "chain" | "wave" | "bundleId" | "status" | "valueBase" | "baseCurrency"
> {
  readonly dependencies: string;
  readonly measureRow?: MeasureStep;
  readonly index: number;
  readonly isSelected: boolean;
  readonly locale: AppLocale;
  readonly t: Translator;
  readonly onSelectStepAt: (index: number) => void;
  readonly onStepKeys: RailStepControlProps["onStepKeys"];
}

// Fresh reviews replace every node object. Pass only the fields shown in
// the grid so an execution update repaints the steps that actually changed.
const RailStepRow = React.memo(function RailStepRow(node: RailStepRowProps) {
  const { index, isSelected, locale, t, onSelectStepAt, onStepKeys } = node;
  return (
    <tr
      ref={node.measureRow}
      data-index={node.measureRow ? index : undefined}
      aria-rowindex={node.measureRow ? index + 2 : undefined}
      aria-selected={isSelected}
      className="rail-step-row"
    >
      <td className="relative py-3 ps-4 pe-3 type-caption text-ink-2" data-ui-number="true">
        #{node.stepIndex}
      </td>
      <td className="min-w-0 py-1 pe-3">
        <button
          type="button"
          id={stepControlId(node.id)}
          tabIndex={isSelected ? 0 : -1}
          onClick={() => onSelectStepAt(index)}
          onKeyDown={(ev) => onStepKeys(ev, index)}
          aria-pressed={isSelected}
          className="min-h-11 w-full text-start hover:underline"
        >
          <span className="block type-body-sm font-medium text-ink">
            {softBreakLabel(node.label)}
          </span>
          <span className="block type-caption text-ink-2 xl:hidden">
            {node.chain} · {t("rails.wave")} {node.wave}
          </span>
        </button>
      </td>
      <td className="hidden py-3 pe-3 type-caption text-ink-2 xl:table-cell">
        {node.chain} · {t("rails.wave")} {node.wave}
      </td>
      <td className="hidden py-3 pe-3 type-caption text-ink-2 xl:table-cell">{node.bundleId ?? "—"}</td>
      <td className="hidden py-3 pe-3 type-caption text-ink-2 xl:table-cell">
        {node.dependencies}
      </td>
      <td className="py-3 pe-3">
        <StatusGlyph state={node.status} />
      </td>
      <td className="hidden py-3 pe-4 text-end type-body-sm text-ink whitespace-nowrap sm:table-cell" data-ui-number="true">
        {formatNodeValue(node, locale)}
      </td>
    </tr>
  );
});

type MeasureStep = (element: HTMLTableRowElement | null) => void;

function WindowedStepRows({
  nodes,
  selectedIndex,
  children,
}: {
  readonly nodes: readonly RailNodeData[];
  readonly selectedIndex: number;
  readonly children: (node: RailNodeData, index: number, measure: MeasureStep) => React.ReactNode;
}) {
  const body = useRef<HTMLTableSectionElement>(null);
  const [margin, setMargin] = useState(0);
  const [printing, setPrinting] = useState(false);
  useEffect(() => {
    const before = () => flushSync(() => setPrinting(true));
    const after = () => setPrinting(false);
    window.addEventListener("beforeprint", before);
    window.addEventListener("afterprint", after);
    return () => {
      window.removeEventListener("beforeprint", before);
      window.removeEventListener("afterprint", after);
    };
  }, []);

  // A narrower viewport can push the focused row below the fold as text
  // wraps. Respect a deliberate scroll away from the pinned tab stop.
  useEffect(() => {
    const button = body.current?.querySelector<HTMLButtonElement>('button[tabindex="0"]');
    if (!button) return;
    let visible = false;
    let frame = 0;
    const observer = new IntersectionObserver(([entry]) => {
      visible = Boolean(entry?.isIntersecting);
    });
    observer.observe(button);
    const reveal = () => {
      if (document.activeElement !== button) return;
      const rect = button.getBoundingClientRect();
      if (rect.top >= window.innerHeight || rect.bottom <= 0) {
        button.scrollIntoView({ block: "center", inline: "nearest" });
      }
    };
    const resize = () => {
      if (!visible || document.activeElement !== button) return;
      cancelAnimationFrame(frame);
      // Let the virtualizer measure wrapped rows before checking visibility.
      frame = requestAnimationFrame(() => {
        frame = requestAnimationFrame(reveal);
      });
    };
    window.addEventListener("resize", resize);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
      window.removeEventListener("resize", resize);
    };
  }, [selectedIndex, nodes]);

  const rows = useWindowVirtualizer<HTMLTableRowElement>({
    count: nodes.length,
    estimateSize: () => 53, // 44px button plus padding and a hairline. Wrapped rows are measured.
    initialRect: { height: 900, width: 0 },
    overscan: 8,
    scrollMargin: margin,
    getItemKey: useCallback((index: number) => nodes[index]?.id ?? index, [nodes]),
    rangeExtractor: (range) => {
      // Expand in place so the focused button survives the print dialog.
      if (printing) return nodes.map((_, index) => index);
      // Keep the roving tab stop mounted while the operator scrolls elsewhere.
      const indices = defaultRangeExtractor(range);
      if (!indices.includes(selectedIndex)) {
        if (selectedIndex < range.startIndex) indices.unshift(selectedIndex);
        else indices.push(selectedIndex);
      }
      return indices;
    },
  });

  useLayoutEffect(() => {
    const element = body.current;
    if (element) setMargin(Math.round(element.getBoundingClientRect().top + window.scrollY));
  });

  const items = rows.getVirtualItems();
  const spacer = (height: number) => height > 0 && (
    <tr aria-hidden="true" style={{ height }}><td colSpan={7} /></tr>
  );
  return (
    <tbody ref={body} className="divide-y divide-rule">
      {items.map((item, i) => {
        const node = nodes[item.index];
        if (!node) return null;
        return (
          <React.Fragment key={node.id}>
            {spacer(item.start - (items[i - 1]?.end ?? margin))}
            {children(node, item.index, rows.measureElement)}
          </React.Fragment>
        );
      })}
      {spacer(rows.getTotalSize() + margin - (items.at(-1)?.end ?? margin))}
    </tbody>
  );
}

interface RailNodeButtonProps extends RailStepControlProps {
  readonly tier: SemanticZoomTier;
  readonly relation: "selected" | "inbound" | "outbound" | "remote";
  readonly isGlowing: boolean;
  readonly nodeW: number;
  readonly nodeH: number;
  readonly compactPx: number;
  readonly compactLine: number;
  readonly offscreen: boolean;
  readonly display: NodeDisplayData;
  readonly outLabel: string;
  readonly valueLabel: string;
}

const RailNodeButton = React.memo(function RailNodeButton({
  node,
  index,
  tier,
  isSelected,
  relation,
  isGlowing,
  nodeW,
  nodeH,
  compactPx,
  compactLine,
  offscreen,
  display,
  outLabel,
  valueLabel,
  onSelectStep,
  onStepKeys,
}: RailNodeButtonProps) {
  return (
    <div
      style={offscreen ? undefined : {
        left: node.x,
        top: node.y,
        width: nodeW,
        height: nodeH,
      }}
      className={offscreen ? "contents" : "absolute z-10"}
    >
      <button
        type="button"
        data-testid={`rail-node-${node.id}`}
        aria-pressed={isSelected}
        aria-label={display.ariaLabel}
        aria-describedby={isSelected ? "rail-step-keys" : undefined}
        title={display.title}
        id={stepControlId(node.id)}
        tabIndex={isSelected ? 0 : -1}
        onClick={() => onSelectStep(node)}
        onFocus={(ev) => {
          if (ev.currentTarget.matches(":focus-visible")) onSelectStep(node);
        }}
        onKeyDown={(ev) => onStepKeys(ev, index)}
        data-glow={isGlowing ? "true" : undefined}
        data-tier={offscreen ? undefined : tier}
        data-state={node.status}
        data-relation={relation}
        className={offscreen ? "sr-only" : `rail-node h-full w-full text-start ${
          tier === "metro"
            ? "flex items-center justify-center"
            : tier === "compact"
              ? "flex items-center gap-2.5 px-3"
              : "flex flex-col px-3.5 py-2.5"
        }`}
      >
        {offscreen ? null : tier === "metro" ? (
          <StatusGlyph state={node.status} size={20} decorative />
        ) : tier === "compact" ? (
          <>
            <StatusGlyph state={node.status} size={20} decorative />
            <span
              style={{
                fontSize: `${compactPx}px`,
                lineHeight: `${compactLine}px`,
              }}
              className="min-w-0 flex-1 font-medium text-ink line-clamp-3"
            >
              {display.softLabel}
            </span>
          </>
        ) : (
          <>
            <span className="flex items-start gap-2 min-w-0">
              <StatusGlyph state={node.status} size={16} decorative className="mt-0.5" />
              <span className="min-w-0 flex-1 type-body-sm font-medium text-ink line-clamp-2">
                {display.softLabel}
              </span>
              <span className="type-caption text-ink-3 shrink-0" data-ui-number="true">
                #{node.stepIndex}
              </span>
            </span>
            <span className="mt-auto block space-y-0.5 pt-2 border-t border-rule type-caption">
              <span className="flex items-center justify-between gap-2">
                <span className="text-ink-3 shrink-0">{outLabel}</span>
                <span className="text-ink font-medium truncate" title={display.tokenOut}>
                  {display.tokenOut}
                </span>
              </span>
              <span className="flex items-center justify-between gap-2">
                <span className="text-ink-3 shrink-0">{valueLabel}</span>
                <span className="text-ink shrink-0" data-ui-number="true">
                  {display.formattedValue}
                </span>
              </span>
            </span>
          </>
        )}
      </button>
    </div>
  );
});

interface RailGraphSvgProps {
  readonly canvasWindow: CanvasWindow | null;
  readonly bundles: readonly RailBundleData[];
  readonly bundleBaseLabels: readonly BundleBaseLabel[];
  readonly edges: readonly RailEdgeData[];
  readonly nodeMap: ReadonlyMap<string, RailNodeData>;
  readonly selectedNodeId: string;
  readonly nodeW: number;
  readonly nodeH: number;
  readonly zoom: number;
  readonly labelPx: number;
  readonly worldWidth: number;
  readonly worldHeight: number;
  readonly waveLabel: string;
  readonly getBundleLabelRef: (id: string) => (el: SVGTextElement | null) => void;
}

const RailGraphSvg = React.memo(function RailGraphSvg({
  canvasWindow,
  bundles,
  bundleBaseLabels,
  edges,
  nodeMap,
  selectedNodeId,
  nodeW,
  nodeH,
  zoom,
  labelPx,
  worldWidth,
  worldHeight,
  waveLabel,
  getBundleLabelRef,
}: RailGraphSvgProps) {
  const routedEdges = useMemo(() => {
    const out: {
      readonly edge: RailEdgeData;
      readonly from: Point;
      readonly to: Point;
      readonly direction: Point;
      readonly path: string;
    }[] = [];
    for (const edge of edges) {
      const src = nodeMap.get(edge.from);
      const dst = nodeMap.get(edge.to);
      if (!src || !dst) continue;
      // A long dependency can cross the stage with both endpoints out of view.
      if (!intersects(canvasWindow, Math.min(src.x, dst.x), Math.max(src.x, dst.x) + nodeW)) continue;
      const conn = railConnection(src, dst, edge.kind, nodeW, nodeH);
      out.push({ edge, ...conn });
    }
    return out;
  }, [edges, nodeMap, nodeW, nodeH, canvasWindow]);

  const invZoom = 1 / zoom;
  const dotRadius = 3 * invZoom;
  const dotOffset = 3 * invZoom;
  const arrowOffset = 4 * invZoom;

  return (
    <svg
      width={worldWidth}
      height={worldHeight}
      viewBox={`0 0 ${worldWidth} ${worldHeight}`}
      className="absolute inset-0 pointer-events-none overflow-visible"
      aria-hidden="true"
    >
      {bundles.map((b) => {
        const tick = 14;
        const x1 = b.x;
        const y1 = b.y;
        const x2 = b.x + b.width;
        const y2 = b.y + nodeH + 38;
        return (
          <g key={b.id} className="rail-bundle" data-selected={b.nodeIds.includes(selectedNodeId)}>
            <path
              d={`M ${x1} ${y1 + tick} L ${x1} ${y1} L ${x1 + tick} ${y1}
                  M ${x2 - tick} ${y1} L ${x2} ${y1} L ${x2} ${y1 + tick}
                  M ${x1} ${y2 - tick} L ${x1} ${y2} L ${x1 + tick} ${y2}
                  M ${x2 - tick} ${y2} L ${x2} ${y2} L ${x2} ${y2 - tick}`}
              fill="none"
              stroke="currentColor"
              strokeWidth="1"
              vectorEffect="non-scaling-stroke"
            />
          </g>
        );
      })}

      {routedEdges.map(({ edge, from, to, direction, path }) => {
        const relation: RailRelation | "context" = edge.to === selectedNodeId ? "inbound"
          : edge.from === selectedNodeId ? "outbound" : "context";
        const arrowSize = (relation === "context" ? 4 : 5) * invZoom;
        return (
          <g
            key={edge.id}
            className="rail-edge"
            data-live={edge.live}
            data-rail-direction={relation}
            data-kind={edge.kind}
          >
            <path
              d={path}
              fill="none"
              stroke="currentColor"
              vectorEffect="non-scaling-stroke"
              className={`rail-edge-line${edge.live ? " glacier-edge-live" : ""}`}
            />
            <circle cx={from.x + direction.x * dotOffset} cy={from.y + direction.y * dotOffset} r={dotRadius} fill="currentColor" />
            <circle cx={to.x - direction.x * dotOffset} cy={to.y - direction.y * dotOffset} r={dotRadius} fill="currentColor" />
            <path
              d={arrowAt({ x: to.x - direction.x * arrowOffset, y: to.y - direction.y * arrowOffset }, direction, arrowSize)}
              fill="none"
              stroke="currentColor"
              vectorEffect="non-scaling-stroke"
              className="rail-edge-arrow"
            />
          </g>
        );
      })}

      {/* Bundle header labels positioned clear of any vertical cross-chain drop line */}
      {bundleBaseLabels.map(({ bundle: b, baseX }) => (
        <text
          key={`lbl-${b.id}`}
          ref={getBundleLabelRef(b.id)}
          data-bundle-label-id={b.id}
          x={baseX}
          y={b.y + labelPx * 0.35}
          textAnchor="start"
          fill="var(--ink-2)"
          stroke="var(--canvas)"
          strokeWidth="5"
          strokeLinejoin="round"
          paintOrder="stroke"
          fontSize={labelPx}
          fontWeight="500"
        >
          {`${waveLabel} ${b.wave} · ${b.label}`}
        </text>
      ))}
    </svg>
  );
});

interface RailInspectorProps {
  readonly selectedNode: RailNodeData;
  readonly activeNodes: readonly RailNodeData[];
  readonly nodeDisplayMap: ReadonlyMap<string, NodeDisplayData>;
  readonly relationships: { readonly inbound: ReadonlySet<string>; readonly outbound: ReadonlySet<string> };
  readonly inspectorRows: readonly HairlineRow[];
  readonly loweredCallRows: readonly HairlineRow[];
  readonly onSelectStep: (node: RailNodeData) => void;
  readonly t: Translator;
}

const RailInspector = React.memo(function RailInspector({
  selectedNode,
  activeNodes,
  nodeDisplayMap,
  relationships,
  inspectorRows,
  loweredCallRows,
  onSelectStep,
  t,
}: RailInspectorProps) {
  const selectedDisplay = nodeDisplayMap.get(selectedNode.id);

  const connectedByDirection = useMemo(() => {
    const inboundNodes: RailNodeData[] = [];
    const outboundNodes: RailNodeData[] = [];
    for (const node of activeNodes) {
      if (relationships.inbound.has(node.id)) inboundNodes.push(node);
      if (relationships.outbound.has(node.id)) outboundNodes.push(node);
    }
    return { inbound: inboundNodes, outbound: outboundNodes };
  }, [activeNodes, relationships]);

  return (
    <aside className="rail-inspector" aria-label={t("rails.inspectorTitle")} data-testid="rail-node-inspector">
      <div className="rail-inspector-heading">
        <div className="min-w-0 space-y-0.5">
          <h2 id="rail-detail-heading" tabIndex={-1} className="type-title break-words">
            {selectedDisplay?.softLabel ?? softBreakLabel(selectedNode.label)}
          </h2>
          <p className="type-caption rail-inspector-sub">
            {t("rails.step")} {selectedNode.stepIndex} · {selectedNode.chain} · {t("rails.wave")}{" "}
            {selectedNode.wave}
            {selectedNode.bundleId ? ` · ${selectedNode.bundleId}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge
            state={selectedNode.status}
            label={t(STATUS_GLYPH_META[selectedNode.status].labelKey as MessageKey)}
            tone={statusToneFor(selectedNode.status)}
          />
          <a
            href="#rail-selected-step"
            className="firn-ghost-btn min-h-11 type-caption"
            onClick={(ev) => {
              ev.preventDefault();
              focusRailEvidence("rail-selected-step");
            }}
          >
            {t("rails.backToStep")}
          </a>
        </div>
      </div>

      <div className="rail-inspector-body">
      {(relationships.inbound.size > 0 || relationships.outbound.size > 0) && (
        <div data-testid="rail-relationships" className="rail-relationships">
          {(["inbound", "outbound"] as const).map((direction) => {
            const connected = connectedByDirection[direction];
            if (connected.length === 0) return null;
            return (
              <div key={direction}>
                <h3 className="rail-relationship-title type-caption">
                  {t(direction === "inbound" ? "rails.inbound" : "rails.outbound")}
                </h3>
                <ul>
                  {connected.map((node) => (
                    <li key={node.id}>
                      <button
                        type="button"
                        data-rail-direction={direction}
                        className="rail-relationship-button type-body-sm"
                        onClick={() => {
                          onSelectStep(node);
                          focusRailEvidence("rail-selected-step");
                        }}
                      >
                        <span data-ui-number="true" className="rail-relationship-number">#{node.stepIndex}</span>
                        <span className="min-w-0 wrap-anywhere">
                          {nodeDisplayMap.get(node.id)?.softLabel ?? softBreakLabel(node.label)}
                        </span>
                        <ChevronIcon direction="right" />
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      )}

      <div className="rail-inspector-evidence">
        <HairlineRows rows={inspectorRows} className="min-w-0" />

        <div className="min-w-0 space-y-4">
          <section className="space-y-1.5" aria-labelledby="rail-lowered-heading">
            <h3 id="rail-lowered-heading" className="type-caption font-medium text-ink-2">
              {t("rails.inspector.lowered")}
            </h3>
            {loweredCallRows.length > 0 ? (
              <HairlineRows
                layout="stack"
                rows={loweredCallRows}
                ariaLabel={t("rails.inspector.lowered")}
                className="border-t border-rule"
              />
            ) : (
              <div className="space-y-1 border-t border-rule pt-2.5">
                <p className="type-body-sm font-medium text-ink">{t("rails.inspector.loweredUnavailable")}</p>
                {selectedNode.bundleCalldataHash && (
                  <p className="type-caption text-ink-2">{t("rails.inspector.loweredHint")}</p>
                )}
              </div>
            )}
            {selectedNode.bundleCalldataHash && (
              <HairlineRows
                layout="stack"
                rows={[
                  {
                    id: "bundle-hash",
                    term: t("rails.inspector.bundleHash"),
                    detail: (
                      <AddressChip
                        address={selectedNode.bundleCalldataHash}
                        head={8}
                        tail={6}
                      />
                    ),
                  },
                ]}
                className="border-t border-rule"
              />
            )}
          </section>

          {selectedNode.guardPin && (
            <section className="space-y-1.5" aria-labelledby="rail-guard-heading">
              <h3 id="rail-guard-heading" className="type-caption font-medium text-ink-2">
                {t("rails.guardPins")}
              </h3>
              <HairlineRows
                layout="stack"
                rows={[
                  {
                    id: "guard",
                    term: t("rails.guardLabel"),
                    detail: <bdi dir="ltr">{selectedNode.guardPin}</bdi>,
                    mono: true,
                  },
                ]}
                className="border-t border-rule"
              />
            </section>
          )}
        </div>
      </div>
      </div>
    </aside>
  );
});

export interface RailMapViewProps {
  readonly initialResult: ApiResult<LatestReviewPayload> | null;
}

export function RailMapView({ initialResult }: RailMapViewProps) {
  const { locale, t } = usePreferences();
  const [initialResolved] = useState(() => {
    const { result, shouldFetch } = reconcileInitialLatestReview(initialResult);
    return { result: railSnapshot(null, result), shouldFetch };
  });
  const [result, setResult] = useState(initialResolved.result);
  const dag = result?.ok ? result.data : null;
  const [strategyOverride, setStrategyOverride] = useState<{ planId: string; strategy: AsyncStrategy } | null>(null);
  const compactRail = useSyncExternalStore(subscribeCompactRail, compactRailSnapshot, desktopRailSnapshot);
  const [viewOverride, setViewOverride] = useState<RailViewMode | null>(null);
  const viewMode = viewOverride ?? (compactRail ? "steps" : "canvas");
  const [selection, setSelection] = useState<{ planId: string; stepId: string } | null>(null);

  const laneOverlayRef = useRef<HTMLDivElement | null>(null);
  const bundleLabelRefs = useRef<Map<string, SVGTextElement>>(new Map());
  const bundleLabelRefCallbacks = useRef<Map<string, (el: SVGTextElement | null) => void>>(new Map());
  const shiftedBundleIdsRef = useRef<Set<string>>(new Set());
  const lastLiveViewportRef = useRef<ViewportState>({ x: 16, y: 12, zoom: 1 });
  const settledViewportRef = useRef(lastLiveViewportRef.current);
  const liveOverlayDataRef = useRef<{
    bundles: readonly BundleBaseLabel[];
    crossDrops: readonly CrossDrop[];
  }>({ bundles: [], crossDrops: [] });

  const applyBundleLabelOffset = useCallback(
    (item: BundleBaseLabel, el: SVGTextElement, vp: ViewportState, crossDrops: readonly CrossDrop[]) => {
      const safeZoom = Math.max(vp.zoom, 0.01);
      const inset = Math.max(0, -vp.x) / safeZoom;
      const minLabelX = inset + 10 / safeZoom;
      const shifted = shiftedBundleIdsRef.current;
      if (inset <= 0 || minLabelX <= item.baseX) {
        if (shifted.has(item.bundle.id) || el.style.display !== "" || el.style.transform !== "") {
          el.style.display = "";
          el.style.transform = "";
          shifted.delete(item.bundle.id);
        }
        return;
      }
      const nextX = computeBundleLabelX(item.bundle, minLabelX, crossDrops);
      shifted.add(item.bundle.id);
      if (nextX === null) {
        el.style.display = "none";
        el.style.transform = "";
      } else {
        const dx = nextX - item.baseX;
        el.style.display = "";
        el.style.transform = dx === 0 ? "" : `translateX(${dx.toFixed(2)}px)`;
      }
    },
    [],
  );

  const registerBundleLabelRef = useCallback(
    (id: string, el: SVGTextElement | null) => {
      if (el) {
        bundleLabelRefs.current.set(id, el);
        const { bundles, crossDrops } = liveOverlayDataRef.current;
        const item = bundles.find((b) => b.bundle.id === id);
        if (item) {
          applyBundleLabelOffset(item, el, settledViewportRef.current, crossDrops);
        }
      } else {
        const prev = bundleLabelRefs.current.get(id);
        if (prev) {
          prev.style.display = "";
          prev.style.transform = "";
        }
        bundleLabelRefs.current.delete(id);
        shiftedBundleIdsRef.current.delete(id);
      }
    },
    [applyBundleLabelOffset],
  );

  const getBundleLabelRef = useCallback(
    (id: string) => {
      let cb = bundleLabelRefCallbacks.current.get(id);
      if (!cb) {
        cb = (el: SVGTextElement | null) => registerBundleLabelRef(id, el);
        bundleLabelRefCallbacks.current.set(id, cb);
      }
      return cb;
    },
    [registerBundleLabelRef],
  );

  const windowed = (dag?.nodes.length ?? 0) > WINDOW_AFTER_STEPS;
  const [fullGridPlan, setFullGridPlan] = useState<string | null>(null);
  const windowSteps = windowed && fullGridPlan !== dag?.planId;

  const stageWidthRef = useRef(0);
  const [canvasWindow, setCanvasWindow] = useState(INITIAL_CANVAS_WINDOW);
  const liveWindow = useRef<CanvasWindow | null>(null);

  // Leave one stage on either side in world coordinates. Only replenish the
  // drawing window when less than half a stage remains in either direction.
  const syncLaneOverlay = useCallback((vp: ViewportState, stageWidth = stageWidthRef.current) => {
    lastLiveViewportRef.current = vp;
    stageWidthRef.current = stageWidth;
    if (!windowed) {
      liveWindow.current = null;
    } else if (stageWidth) {
      const width = stageWidth / vp.zoom;
      const left = -vp.x / vp.zoom;
      const prev = liveWindow.current;
      if (!prev || left < prev.left + width / 2 || left + width > prev.right - width / 2) {
        liveWindow.current = { left: left - width, right: left + 2 * width };
        setCanvasWindow(liveWindow.current);
      }
    }
    const overlay = laneOverlayRef.current;
    if (overlay) {
      const ox = Math.max(0, vp.x);
      overlay.style.transform = `translate3d(${ox.toFixed(2)}px, ${vp.y.toFixed(2)}px, 0)`;
    }
  }, [windowed]);

  // Deferred settle hook (runs once at drag end / zoom / reset, never during active drag frames).
  const syncBundleLabels = useCallback(
    (vp: ViewportState) => {
      settledViewportRef.current = vp;
      const { bundles, crossDrops } = liveOverlayDataRef.current;
      for (const item of bundles) {
        const el = bundleLabelRefs.current.get(item.bundle.id);
        if (!el) continue;
        applyBundleLabelOffset(item, el, vp, crossDrops);
      }
    },
    [applyBundleLabelOffset],
  );

  // `Reset 100%` honestly returns to 1.0x; the initial view is fitted to content on mount.
  const viewport = useRailViewport({
    initial: { x: 16, y: 12, zoom: 1 },
    minZoom: 0.45,
    maxZoom: 2.0,
    onLiveTransform: syncLaneOverlay,
    onTransformSettle: syncBundleLabels,
  });
  const { cancelGesture, fitBounds, revealBounds } = viewport;
  useEffect(() => {
    if (viewMode === "steps") cancelGesture();
  }, [viewMode, cancelGesture]);

  const read = useCallback(async (signal: AbortSignal, canDisplay: CanDisplay, version: number) => {
    const start = clockSample();
    const fresh = await fetchLatestReview(signal);
    if (!canDisplay(fresh)) return;
    if (fresh.ok && fresh.source === "live" && version === getReviewCacheVersion()) {
      const now = clockSample();
      const rev = fresh.data.review;
      const key = rev
        ? [
            rev.planId,
            rev.executionId.trim().toLowerCase(),
            rev.approvalDigest.trim().toLowerCase(),
            rev.certificateExpiresAtUnixSecs ?? "no-expiry",
          ].join("|")
        : null;
      hydrateLatestReviewCache(
        fresh,
        { start: now, serverMs: advanceClock(fresh.data.serverUnixSecs, start, now), key },
        version,
      );
    }
    setResult((previous) => railSnapshot(previous, fresh));
  }, []);
  const refresh = useInvalidationRefresh(
    initialResolved.shouldFetch,
    subscribeReviewInvalidation,
    getReviewCacheVersion,
    read,
    "view",
  );

  const isDemo = Boolean(result?.ok && result.source === "demo");
  const certifiedStrategy: AsyncStrategy = dag?.asyncStrategy ?? "parallel_pre_async";
  const strategy = strategyOverride && strategyOverride.planId === dag?.planId
    ? strategyOverride.strategy
    : certifiedStrategy;
  const selectedId = selection && selection.planId === dag?.planId ? selection.stepId : null;
  const isStrategyPreview = dag !== null && strategy !== certifiedStrategy;

  // Derive ONE consistent graph (nodes, edges, bundles, boundaries, worldWidth) for the selected strategy.
  const derivedGraph = useMemo(() => {
    if (!dag) {
      return {
        nodes: [] as RailNodeData[],
        edges: [] as RailEdgeData[],
        bundles: [] as RailBundleData[],
        boundaries: [] as RailAsyncBoundaryData[],
        worldWidth: 640,
      };
    }

    if (strategy === certifiedStrategy) {
      return {
        nodes: dag.nodes,
        edges: dag.edges,
        bundles: dag.bundles,
        boundaries: dag.boundaries,
        worldWidth: dag.worldWidth,
      };
    }

    const firstChain = dag.chains[0];
    const bridgeEdge = dag.edges.find((e) => e.kind === "async_bridge");
    const bridgeNode =
      dag.nodes.find((n) => n.id === bridgeEdge?.from) ??
      dag.nodes.find((n) => n.kind === "bridge") ??
      null;
    const bridgeCol = bridgeNode
      ? Math.round((bridgeNode.x - RAIL_ORIGIN_X) / (RAIL_NODE_W + RAIL_NODE_GAP_X))
      : 2;

    const shiftedIds = new Set<string>();
    const updatedNodes: RailNodeData[] = dag.nodes.map((n) => {
      if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave === 0) {
        shiftedIds.add(n.id);
        return {
          ...n,
          wave: 1,
          dependsOn: n.dependsOn.length > 0 ? n.dependsOn : [t("rails.asyncBoundaryDep")],
        };
      }
      if (
        strategy === "parallel_pre_async" &&
        n.chain !== firstChain &&
        n.wave === 1 &&
        n.dependsOn.length === 0
      ) {
        return { ...n, wave: 0 };
      }
      return n;
    });

    // Build consistent edges for the derived strategy (adding explicit ordering edge for shifted pre-async steps)
    const derivedEdges: RailEdgeData[] = [...dag.edges];
    const incomingByTarget = new Map<string, RailEdgeData[]>();
    for (const e of derivedEdges) {
      const list = incomingByTarget.get(e.to);
      if (list !== undefined) {
        list.push(e);
      } else {
        incomingByTarget.set(e.to, [e]);
      }
    }
    if (strategy === "sequential_source_first" && bridgeNode) {
      for (const shiftedId of shiftedIds) {
        if (!incomingByTarget.has(shiftedId)) {
          const orderEdge: RailEdgeData = {
            id: `e-seq-${bridgeNode.id}-${shiftedId}`,
            from: bridgeNode.id,
            to: shiftedId,
            kind: "order",
            live: false,
          };
          derivedEdges.push(orderEdge);
          incomingByTarget.set(shiftedId, [orderEdge]);
        }
      }
    }

    // Recompute non-overlapping X coordinates per lane consistently from derived edges & waves
    const chainIndexByName = new Map<string, number>();
    for (let i = 0; i < dag.chains.length; i++) {
      const chain = dag.chains[i];
      if (chain !== undefined && !chainIndexByName.has(chain)) {
        chainIndexByName.set(chain, i);
      }
    }
    const laneCursors = new Map<string, number>();
    const colById = new Map<string, number>();
    const chainById = new Map<string, string>();
    for (const n of updatedNodes) chainById.set(n.id, n.chain);

    const nodeLookup = new Map<string, RailNodeData>();
    let maxNodeX = Number.NEGATIVE_INFINITY;
    const laidOutNodes: RailNodeData[] = updatedNodes.map((n) => {
      const laneIdx = chainIndexByName.get(n.chain) ?? 0;
      let col = laneCursors.get(n.chain) ?? 0;
      if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave >= 1) {
        col = Math.max(col, bridgeCol);
      }
      const incoming = incomingByTarget.get(n.id);
      if (incoming !== undefined) {
        for (const e of incoming) {
          const srcCol = colById.get(e.from);
          if (srcCol === undefined) continue;
          const sameLane = chainById.get(e.from) === n.chain;
          col = Math.max(col, sameLane ? srcCol + 1 : srcCol);
        }
      }
      colById.set(n.id, col);
      laneCursors.set(n.chain, col + 1);
      const x = RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X);
      const y = RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT;
      maxNodeX = Math.max(maxNodeX, x + RAIL_NODE_W);
      const laidOut: RailNodeData = {
        ...n,
        x,
        y,
      };
      nodeLookup.set(laidOut.id, laidOut);
      return laidOut;
    });

    // Recompute bundle brackets directly around the derived node coordinates & updated waves
    const derivedBundles: RailBundleData[] = [];
    for (const b of dag.bundles) {
      let memberCount = 0;
      let minX = Number.POSITIVE_INFINITY;
      let maxX = Number.NEGATIVE_INFINITY;
      let minY = Number.POSITIVE_INFINITY;
      let wave = Number.NEGATIVE_INFINITY;
      for (const id of b.nodeIds) {
        const member = nodeLookup.get(id);
        if (member === undefined) continue;
        memberCount += 1;
        minX = Math.min(minX, member.x);
        maxX = Math.max(maxX, member.x + RAIL_NODE_W);
        minY = Math.min(minY, member.y);
        wave = Math.max(wave, member.wave);
      }
      if (memberCount === 0) continue;
      derivedBundles.push({
        ...b,
        wave,
        x: minX - 16,
        y: minY - 26,
        width: maxX - minX + 32,
        height: RAIL_NODE_H + 38,
      });
    }

    // Position every async boundary badge on its OWN bridge edge midpoint (supports multi-bridge plans cleanly!)
    const asyncBridgeEdges: RailEdgeData[] = [];
    const bridgeEdgesByPair = new Map<string, RailEdgeData[]>();
    for (const e of derivedEdges) {
      if (e.kind !== "async_bridge") continue;
      asyncBridgeEdges.push(e);
      const s = nodeLookup.get(e.from);
      const d = nodeLookup.get(e.to);
      if (s !== undefined && d !== undefined) {
        const pairKey = `${s.chain.toLowerCase()}\0${d.chain.toLowerCase()}`;
        const bucket = bridgeEdgesByPair.get(pairKey);
        if (bucket !== undefined) {
          bucket.push(e);
        } else {
          bridgeEdgesByPair.set(pairKey, [e]);
        }
      }
    }
    const usedEdgeIds = new Set<string>();
    const pairCursor = new Map<string, number>();
    const derivedBoundaries: RailAsyncBoundaryData[] = dag.boundaries.map((ab, idx) => {
      const arrowIdx = ab.label.indexOf("→");
      let srcLabel: string;
      let dstLabel: string;
      if (arrowIdx === -1) {
        srcLabel = ab.label.trim().toLowerCase();
        dstLabel = "";
      } else {
        srcLabel = ab.label.slice(0, arrowIdx).trim().toLowerCase();
        const secondArrowIdx = ab.label.indexOf("→", arrowIdx + 1);
        dstLabel = (
          secondArrowIdx === -1
            ? ab.label.slice(arrowIdx + 1)
            : ab.label.slice(arrowIdx + 1, secondArrowIdx)
        )
          .trim()
          .toLowerCase();
      }
      const pairKey = `${srcLabel}\0${dstLabel}`;
      const bucket = bridgeEdgesByPair.get(pairKey);
      let matchedEdge: RailEdgeData | null = null;
      if (bucket !== undefined) {
        let cursor = pairCursor.get(pairKey) ?? 0;
        while (cursor < bucket.length) {
          const candidate = bucket[cursor];
          cursor += 1;
          if (candidate !== undefined && !usedEdgeIds.has(candidate.id)) {
            matchedEdge = candidate;
            break;
          }
        }
        pairCursor.set(pairKey, cursor);
      }
      if (matchedEdge === null) {
        matchedEdge = asyncBridgeEdges[idx] ?? null;
      }
      if (matchedEdge !== null) usedEdgeIds.add(matchedEdge.id);
      const srcNode = matchedEdge ? nodeLookup.get(matchedEdge.from) : null;
      const dstNode = matchedEdge ? nodeLookup.get(matchedEdge.to) : null;
      const midX =
        srcNode && dstNode
          ? (srcNode.x + dstNode.x) / 2 + RAIL_NODE_W / 2
          : srcNode
            ? srcNode.x + RAIL_NODE_W / 2
            : ab.x;
      const midY =
        srcNode && dstNode
          ? (srcNode.y + RAIL_NODE_H + dstNode.y) / 2
          : RAIL_LANE_HEIGHT + 4;
      return {
        ...ab,
        x: midX,
        y: midY,
      };
    });

    return {
      nodes: laidOutNodes,
      edges: derivedEdges,
      bundles: derivedBundles,
      boundaries: derivedBoundaries,
      worldWidth: maxNodeX + 40,
    };
  }, [dag, strategy, certifiedStrategy, t]);

  const activeNodes = derivedGraph.nodes;

  // Single Cherenkov glow claimed only by a genuinely live executing node (never pre-broadcast)
  const hasLiveNode = Boolean(activeNodes.some((n) => n.status === "live"));
  const { isGlowing: isLiveNodeGlowing } = useGlowClaim("rail-live-node", "live-node", hasLiveNode);

  const selectedNode = useMemo(
    () =>
      activeNodes.find((n) => n.id === selectedId) ??
      activeNodes.find((n) => n.status === "live") ??
      activeNodes.find((n) => n.kind === "bridge") ??
      activeNodes[0] ??
      null,
    [activeNodes, selectedId],
  );

  const nodeMap = useMemo(() => {
    const map = new Map<string, RailNodeData>();
    for (const n of activeNodes) map.set(n.id, n);
    return map;
  }, [activeNodes]);

  const relationships = useMemo(() => {
    const inbound = new Set<string>();
    const outbound = new Set<string>();
    for (const edge of derivedGraph.edges) {
      if (edge.to === selectedNode?.id) inbound.add(edge.from);
      if (edge.from === selectedNode?.id) outbound.add(edge.to);
    }
    return { inbound, outbound };
  }, [derivedGraph.edges, selectedNode]);

  // Content bounds: every lane plus the right edge of the furthest derived node.
  const planId = dag?.planId ?? null;
  const maxX = useMemo(() => {
    if (activeNodes.length === 0) return null;
    let maxRight = Number.NEGATIVE_INFINITY;
    for (const n of activeNodes) {
      maxRight = Math.max(maxRight, n.x + RAIL_NODE_W);
    }
    return maxRight + 24;
  }, [activeNodes]);
  const maxY = (dag?.chains.length ?? 0) * RAIL_LANE_HEIGHT;

  const fitCanvas = useCallback(() => {
    if (maxX !== null) fitBounds({ minX: 0, minY: 0, maxX, maxY }, FIT_PADDING);
  }, [maxX, maxY, fitBounds]);

  // Re-observing triggers an initial fit. Keep pan and zoom when a refresh
  // returns a new object for the same plan and layout.
  const stage = viewport.containerRef;
  useEffect(() => {
    const canvas = stage.current;
    if (planId === null || viewMode !== "canvas" || !canvas) return;
    let initial: ViewportState | null = lastLiveViewportRef.current;
    const resize = new ResizeObserver(() => {
      const start = initial;
      initial = null;
      if (!liveWindow.current) return fitCanvas();
      // Don't undo a keyboard reveal, pan or zoom made before the first fit.
      const vp = lastLiveViewportRef.current;
      if (start && (vp.x !== start.x || vp.y !== start.y || vp.zoom !== start.zoom)) return;
      // Fit can jump to the middle of a wide graph. Commit its drawing
      // window before the browser paints the new imperative transform.
      flushSync(fitCanvas);
    });
    resize.observe(canvas);
    return () => resize.disconnect();
  }, [planId, strategy, viewMode, fitCanvas, stage]);

  const zoom = viewport.state.zoom;
  const tier = viewport.zoomTier;
  // Counter-scaled world type so rendered text stays >= TEXT_FLOOR_PX at any zoom.
  const labelPx = Math.max(12, TEXT_FLOOR_PX / Math.max(zoom, 0.01));
  const compactPx = Math.max(13, TEXT_FLOOR_PX / Math.max(zoom, 0.01));
  const compactLine = Math.round(compactPx * 1.3);
  const compactH = Math.min(RAIL_NODE_H, Math.round(compactLine * COMPACT_LABEL_LINES + 16));
  const nodeW = tier === "metro" ? METRO_NODE : RAIL_NODE_W;
  const nodeH = tier === "metro" ? METRO_NODE : tier === "compact" ? compactH : RAIL_NODE_H;

  // Keep dependency text stable during keyboard navigation, even on dense plans.
  const stepDependencies = useMemo(
    () => viewMode === "steps" ? activeNodes.map((node) => node.dependsOn.join(" · ")) : [],
    [activeNodes, viewMode],
  );

  const nodeDisplayMap = useMemo(() => {
    const map = new Map<string, NodeDisplayData>();
    if (viewMode === "steps") return map;
    const total = activeNodes.length;
    const stepWord = t("rails.step");
    const ofWord = t("rails.of");
    const onWord = t("rails.on");
    for (const node of activeNodes) {
      const formattedValue = formatNodeValue(node, locale);
      const tokenIn = formatTokenIn(node, t);
      const tokenOut = formatTokenOut(node, t);
      const softLabel = softBreakLabel(node.label);
      map.set(node.id, {
        formattedValue,
        tokenIn,
        tokenOut,
        softLabel,
        ariaLabel: `${stepWord} ${node.stepIndex} ${ofWord} ${total}, ${node.label} ${onWord} ${node.chain}, ${formattedValue}`,
        title: `${node.label} · ${formattedValue}`,
      });
    }
    return map;
  }, [activeNodes, locale, t, viewMode]);

  const crossDrops = useMemo(
    () => buildCrossDrops(derivedGraph.edges, nodeMap, nodeW),
    [derivedGraph.edges, nodeMap, nodeW],
  );

  const drawWindow = windowed ? canvasWindow : null;
  const canvasBundles = useMemo(
    () => drawWindow
      ? derivedGraph.bundles.filter((b) => intersects(drawWindow, b.x, b.x + b.width))
      : derivedGraph.bundles,
    [derivedGraph.bundles, drawWindow],
  );
  const bundleBaseLabels = useMemo<readonly BundleBaseLabel[]>(() => {
    const baseMinX = 10 / Math.max(zoom, 0.01);
    const out: BundleBaseLabel[] = [];
    for (const bundle of canvasBundles) {
      const baseX = computeBundleLabelX(bundle, baseMinX, crossDrops);
      if (baseX !== null) {
        out.push({ bundle, baseX });
      }
    }
    return out;
  }, [canvasBundles, crossDrops, zoom]);

  liveOverlayDataRef.current = { bundles: bundleBaseLabels, crossDrops };

  useLayoutEffect(() => {
    const activeIds = new Set(bundleBaseLabels.map((item) => item.bundle.id));
    for (const id of bundleLabelRefCallbacks.current.keys()) {
      if (!activeIds.has(id)) {
        bundleLabelRefCallbacks.current.delete(id);
      }
    }
    for (const id of shiftedBundleIdsRef.current) {
      const el = bundleLabelRefs.current.get(id);
      if (el) {
        el.style.display = "";
        el.style.transform = "";
      }
    }
    shiftedBundleIdsRef.current.clear();
    syncLaneOverlay(lastLiveViewportRef.current);
    // Window changes can mount labels mid-drag. Keep their last settled
    // positions until pointer-up, just like labels that stayed mounted.
    syncBundleLabels(settledViewportRef.current);
  }, [bundleBaseLabels, syncLaneOverlay, syncBundleLabels]);

  const nodeDimsRef = useRef({ nodeW, nodeH });
  nodeDimsRef.current = { nodeW, nodeH };
  const selectStep = useCallback(
    (node: RailNodeData) => {
      if (planId) {
        setSelection((prev) =>
          prev && prev.planId === planId && prev.stepId === node.id
            ? prev
            : { planId, stepId: node.id },
        );
      }
      if (viewMode === "canvas") {
        const dims = nodeDimsRef.current;
        revealBounds({
          minX: node.x,
          minY: node.y,
          maxX: node.x + dims.nodeW,
          maxY: node.y + dims.nodeH,
        });
      }
    },
    [planId, viewMode, revealBounds],
  );

  // Row handlers can outlive a live refresh. Resolve their indices against
  // the committed order, including the current strategy's canvas coordinates.
  const committedNodes = useRef(activeNodes);
  useLayoutEffect(() => {
    committedNodes.current = activeNodes;
  }, [activeNodes]);

  const selectStepAt = useCallback(
    (index: number) => {
      const node = committedNodes.current[index];
      if (node) selectStep(node);
    },
    [selectStep],
  );

  const onStepKeys = useCallback(
    (ev: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
      const navigationNodes = committedNodes.current;
      let nextIndex: number;
      switch (ev.key) {
        case "ArrowRight":
        case "ArrowDown":
          nextIndex = Math.min(navigationNodes.length - 1, index + 1);
          break;
        case "ArrowLeft":
        case "ArrowUp":
          nextIndex = Math.max(0, index - 1);
          break;
        case "Home":
          nextIndex = 0;
          break;
        case "End":
          nextIndex = navigationNodes.length - 1;
          break;
        default:
          return;
      }
      ev.preventDefault();
      ev.stopPropagation();
      const node = navigationNodes[nextIndex];
      if (!node) return;
      const control = stepControlId(node.id);
      // Home and End can land beyond the mounted rows. Commit selection
      // first so the new tab stop is in the document before moving focus.
      if (viewMode === "steps" && !document.getElementById(control)) {
        flushSync(() => selectStep(node));
      } else {
        selectStep(node);
      }
      document.getElementById(control)?.focus({ preventScroll: viewMode === "canvas" });
    },
    [selectStep, viewMode],
  );

  const inspectorRows = useMemo<HairlineRow[]>(() => {
    if (!selectedNode) return [];
    const display = nodeDisplayMap.get(selectedNode.id);
    const minOutTooltip = [
      selectedNode.minAmountOutRaw ? `${selectedNode.minAmountOutRaw} raw` : null,
      selectedNode.minAmountOutAsset ?? null,
    ]
      .filter((part): part is string => part !== null)
      .join(" · ");

    const rows: HairlineRow[] = [
      { id: "in", term: t("rails.inspector.input"), detail: display?.tokenIn ?? formatTokenIn(selectedNode, t) },
      ...(selectedNode.tokenOut !== null || !selectedNode.minAmountOut
        ? [
            {
              id: "out",
              term: t("rails.inspector.output"),
              detail: selectedNode.tokenOut ?? display?.tokenOut ?? formatTokenOut(selectedNode, t),
            },
          ]
        : []),
      ...(selectedNode.minAmountOut
        ? [
            {
              id: "min-out",
              term: t("rails.inspector.minOutput"),
              detail: (
                <span data-ui-number="true" title={minOutTooltip || undefined}>
                  {selectedNode.minAmountOut}
                </span>
              ),
            },
          ]
        : []),
      {
        id: "value",
        term: t("rails.inspector.value"),
        detail: <span data-ui-number="true">{display?.formattedValue ?? formatNodeValue(selectedNode, locale)}</span>,
      },
      { id: "kind", term: t("rails.inspector.kind"), detail: humanizeIdentifier(selectedNode.kind ?? "") },
      {
        id: "protocol",
        term: t("rails.inspector.protocol"),
        detail: selectedNode.protocol ? (
          <span className="type-code">{selectedNode.protocol}</span>
        ) : (
          <span className="text-ink-3">{t("rails.inspector.protocolUnknown")}</span>
        ),
      },
      {
        id: "stage",
        term: t("rails.inspector.stage"),
        detail: t(`rails.stage.${selectedNode.stage}` as MessageKey),
      },
      {
        id: "deps",
        term: <span className="whitespace-nowrap">{t("rails.dependencies")}</span>,
        detail:
          selectedNode.dependsOn.length > 0 ? (
            <span className="text-ink-2">{selectedNode.dependsOn.join(" · ")}</span>
          ) : (
            <span className="text-ink-2">{t("rails.root")}</span>
          ),
      },
    ];
    if (selectedNode.executionTarget) {
      const targetVal = selectedNode.executionTarget.trim();
      rows.push({
        id: "target",
        term: t("rails.inspector.target"),
        detail: isFullEvmAddress(targetVal) ? (
          <AddressChip address={toChecksumAddress(targetVal)} />
        ) : (
          <span className="type-code">{softBreakLabel(targetVal)}</span>
        ),
      });
    }
    return rows;
  }, [selectedNode, nodeDisplayMap, locale, t]);

  // Lowered call, one argument per line with semantic <wbr> breaks, copyable EIP-55 addresses,
  // and human-formatted token amounts paired with exact raw wei.
  const loweredCallRows = useMemo<HairlineRow[]>(() => {
    if (!selectedNode?.abiCall) return [];
    const parts = splitDecodedCall(selectedNode.abiCall);
    if (!parts) {
      return [
        {
          id: "call",
          term: t("review.hazard.function"),
          detail: softBreakLabel(tidyEllipsis(selectedNode.abiCall)),
          mono: true,
        },
      ];
    }

    const isAcrossV3Call = isAcrossV3SpokePoolDeposit(
      parts.fn,
      selectedNode.protocol,
      selectedNode.kind,
    );
    const sourceChainKey = normalizeAssetChainKey(selectedNode.chain) || null;
    const fnContract = extractCallContractName(parts.fn);
    const fnMethod = extractCallMethodName(parts.fn);

    interface ExpandedCallArg {
      readonly displayKey: string | null;
      readonly semanticKey: string | null;
      readonly value: string;
      readonly rawOnly?: boolean;
    }

    const isPermit2TransferMethod =
      fnContract === "permit2" &&
      (fnMethod === "permittransferfrom" || fnMethod === "permitwitnesstransferfrom");

    let permit2OpaqueToken = false;
    let permit2HasFlattenedPermitArg = false;
    let permit2HasNonBlankCanonicalToken = false;
    const expandedArgs: ExpandedCallArg[] = [];
    const expandPermit2Permitted = (
      prefix: string,
      rawValue: string,
    ): { readonly expanded: boolean; readonly extractedToken: boolean } => {
      const permittedFields = parseTupleFields(rawValue);
      if (!permittedFields || permittedFields.length === 0) {
        permit2OpaqueToken = true;
        return { expanded: false, extractedToken: false };
      }
      let fieldExtractedToken = false;
      let hasInvalidField = false;
      permittedFields.forEach((nested, nIdx) => {
        if (!nested.key || (nested.key.includes(".") && !normalizeDottedKey(nested.key))) {
          hasInvalidField = true;
        }
        const compactNestedKey = (nested.key ?? "").trim().toLowerCase().replace(/_/g, "");
        const allowed = Boolean(nested.key) && PERMIT2_PERMITTED_FIELDS.has(compactNestedKey);
        if (allowed && compactNestedKey === "token" && nested.value.trim()) {
          fieldExtractedToken = true;
        }
        expandedArgs.push({
          displayKey: nested.key ? `${prefix}.${nested.key}` : `${prefix}[${nIdx}]`,
          semanticKey: allowed ? compactNestedKey : null,
          value: nested.value,
          rawOnly: !allowed,
        });
      });
      if (!fieldExtractedToken || hasInvalidField) {
        permit2OpaqueToken = true;
      }
      return { expanded: true, extractedToken: fieldExtractedToken };
    };

    for (let argIdx = 0; argIdx < parts.args.length; argIdx += 1) {
      const arg = parts.args[argIdx];
      if (!arg) continue;
      const tupleParam = (arg.key ?? "").trim().toLowerCase().replace(/^_+/, "").replace(/_/g, "");
      if (isPermit2TransferMethod) {
        if (arg.key && tupleParam === "permit") {
          let extractedPermitToken = false;
          const permitFields = parseTupleFields(arg.value);
          if (permitFields && permitFields.length > 0) {
            permitFields.forEach((field, fIdx) => {
              if (!field.key) {
                permit2OpaqueToken = true;
              }
              const compactFieldKey = (field.key ?? "").trim().toLowerCase().replace(/_/g, "");
              const normalizedFieldDotted = field.key ? normalizeDottedKey(field.key) : "";
              if (field.key && field.key.includes(".") && !normalizedFieldDotted) {
                permit2OpaqueToken = true;
              }
              if (field.key && compactFieldKey === "permitted") {
                const res = expandPermit2Permitted(`${arg.key}.${field.key}`, field.value);
                if (res.extractedToken) {
                  extractedPermitToken = true;
                  permit2HasNonBlankCanonicalToken = true;
                }
                if (res.expanded) {
                  return;
                }
              }
              if (field.key && normalizedFieldDotted === "permitted.token") {
                if (field.value.trim()) {
                  extractedPermitToken = true;
                  permit2HasNonBlankCanonicalToken = true;
                }
                expandedArgs.push({
                  displayKey: `${arg.key}.${field.key}`,
                  semanticKey: "permit.permitted.token",
                  value: field.value,
                  rawOnly: false,
                });
                return;
              }
              if (field.key && normalizedFieldDotted === "permitted.amount") {
                expandedArgs.push({
                  displayKey: `${arg.key}.${field.key}`,
                  semanticKey: "amount",
                  value: field.value,
                  rawOnly: false,
                });
                return;
              }
              expandedArgs.push({
                displayKey: field.key ? `${arg.key}.${field.key}` : `${arg.key}[${fIdx}]`,
                semanticKey: null,
                value: field.value,
                rawOnly: true,
              });
            });
            if (!extractedPermitToken) {
              permit2OpaqueToken = true;
            }
            continue;
          }
          permit2OpaqueToken = true;
        } else if (arg.key && arg.key.includes(".")) {
          const firstDotSegment = arg.key
            .trim()
            .toLowerCase()
            .split(".")[0]
            ?.trim()
            .replace(/_/g, "");
          if (firstDotSegment === "permit") {
            permit2HasFlattenedPermitArg = true;
            const normalizedDotted = normalizeDottedKey(arg.key);
            if (!normalizedDotted) {
              permit2OpaqueToken = true;
            } else if (normalizedDotted === "permit.permitted") {
              const res = expandPermit2Permitted(arg.key, arg.value);
              if (res.extractedToken) {
                permit2HasNonBlankCanonicalToken = true;
              }
              if (res.expanded) {
                continue;
              }
            } else if (normalizedDotted === "permit.permitted.token" && arg.value.trim()) {
              permit2HasNonBlankCanonicalToken = true;
            }
          }
        } else if (arg.key === null) {
          const trimmedVal = arg.value.trim();
          const lhsFirstSegment = trimmedVal
            .split(/[.=:\u2026\s[({]/, 1)[0]
            ?.trim()
            .toLowerCase()
            .replace(/_/g, "");
          if (argIdx === 0 || lhsFirstSegment === "permit") {
            permit2OpaqueToken = true;
          }
        }
      }

      const allowedFields = arg.key
        ? getAllowedTupleFields(fnContract, fnMethod, arg.key, selectedNode.protocol)
        : null;
      const tupleFields = allowedFields ? parseTupleFields(arg.value) : null;
      if (arg.key && allowedFields && tupleFields && tupleFields.length > 0) {
        tupleFields.forEach((field, fIdx) => {
          const compactFieldKey = (field.key ?? "").trim().toLowerCase().replace(/_/g, "");
          const allowed = Boolean(field.key) && allowedFields.has(compactFieldKey);
          expandedArgs.push({
            displayKey: field.key ? `${arg.key}.${field.key}` : `${arg.key}[${fIdx}]`,
            semanticKey: allowed ? compactFieldKey : null,
            value: field.value,
            rawOnly: !allowed,
          });
        });
      } else {
        expandedArgs.push({
          displayKey: arg.key,
          semanticKey: arg.key,
          value: arg.value,
          rawOnly: false,
        });
      }
    }

    if (isPermit2TransferMethod && permit2HasFlattenedPermitArg && !permit2HasNonBlankCanonicalToken) {
      permit2OpaqueToken = true;
    }

    const argLookup = new Map<string, string[]>();
    const recordArgLookup = (lookupKey: string, value: string): void => {
      if (!lookupKey) return;
      const trimmed = value.trim();
      const list = argLookup.get(lookupKey);
      if (list) {
        list.push(trimmed);
      } else {
        argLookup.set(lookupKey, [trimmed]);
      }
    };
    for (const a of expandedArgs) {
      if (a.semanticKey) {
        const lower = a.semanticKey.trim().toLowerCase();
        recordArgLookup(lower, a.value);
        const stripped = lower.replace(/^_+/, "");
        if (stripped && stripped !== lower) {
          recordArgLookup(stripped, a.value);
        }
        if (lower.includes(".")) {
          const dotted = normalizeDottedKey(lower);
          if (dotted && dotted !== lower && dotted !== stripped) {
            recordArgLookup(dotted, a.value);
          }
        } else {
          const compact = lower.replace(/_/g, "");
          if (compact && compact !== lower && compact !== stripped) {
            recordArgLookup(compact, a.value);
          }
        }
      }
    }

    const isUniswapV3LiqContract =
      UNISWAP_V3_NFPM_CONTRACT_NAMES.has(fnContract) ||
      UNISWAP_V3_ROUTER_CONTRACT_NAMES.has(fnContract);
    const isUniswapV3LiqInputMethod =
      isUniswapV3LiqContract && (fnMethod === "mint" || fnMethod === "increaseliquidity");
    const isUniswapV3LiqOutputMethod =
      isUniswapV3LiqContract && (fnMethod === "decreaseliquidity" || fnMethod === "collect");
    const isUniswapV3LiqMethod =
      (UNISWAP_V3_ROUTER_CONTRACT_NAMES.has(fnContract) &&
        (fnMethod === "mint" || fnMethod === "increaseliquidity")) ||
      (UNISWAP_V3_NFPM_CONTRACT_NAMES.has(fnContract) &&
        (fnMethod === "mint" ||
          fnMethod === "increaseliquidity" ||
          fnMethod === "decreaseliquidity" ||
          fnMethod === "collect"));
    const isBeefyClmDeposit = BEEFY_CLM_CONTRACT_NAMES.has(fnContract) && fnMethod === "deposit";
    const isBeefyClmWithdraw =
      BEEFY_CLM_CONTRACT_NAMES.has(fnContract) &&
      (fnMethod === "withdraw" || fnMethod === "withdrawall");
    const isPendleOutputTupleCall =
      PENDLE_ROUTER_CONTRACT_NAMES.has(fnContract) && PENDLE_OUTPUT_TUPLE_METHODS.has(fnMethod);
    const isPendleInputTupleCall =
      PENDLE_ROUTER_CONTRACT_NAMES.has(fnContract) && PENDLE_INPUT_TUPLE_METHODS.has(fnMethod);
    const isUniswapV3SingleSwapCall =
      UNISWAP_V3_ROUTER_CONTRACT_NAMES.has(fnContract) &&
      (fnMethod === "exactinputsingle" || fnMethod === "exactoutputsingle");
    const isLocalOnlyUniversalRouterSwap =
      fnContract === "universalrouter" &&
      fnMethod === "execute" &&
      /^(?:convex_swap|swap)$/i.test((selectedNode.kind ?? "").trim());
    const isLocalOnlyContract =
      LOCAL_ONLY_OUTPUT_CONTRACTS.has(fnContract) || isLocalOnlyUniversalRouterSwap;

    const resolveClassifiedKey = (semanticKey: string | null): string => {
      if (!semanticKey) return "";
      if (semanticKey.includes(".")) {
        return (
          extractAllowlistedDottedLeaf(
            semanticKey,
            fnContract,
            fnMethod,
            selectedNode.protocol,
          ) ?? ""
        );
      }
      return semanticKey.trim().toLowerCase().replace(/_/g, "");
    };

    const distinctOutputRoles = new Set<string>();
    const distinctInputRoles = new Set<string>();
    const indexedOutFieldValues = new Map<
      string,
      { readonly slot: string; readonly values: string[] }
    >();
    const pairOutFieldValues = new Map<
      string,
      { readonly slot: "a" | "b"; readonly values: string[] }
    >();
    const ethPairOutFieldValues = new Map<
      string,
      { readonly slot: "token" | "eth"; readonly values: string[] }
    >();
    const recordOutFieldValue = <T extends string>(
      map: Map<string, { readonly slot: T; readonly values: string[] }>,
      slot: T,
      compactKey: string,
      rawValue: string,
    ): void => {
      const groupKey = `${slot}\0${compactKey}`;
      const existing = map.get(groupKey);
      if (existing) {
        existing.values.push(rawValue);
      } else {
        map.set(groupKey, { slot, values: [rawValue] });
      }
    };
    for (const arg of expandedArgs) {
      if (arg.rawOnly) continue;
      const compactKey = resolveClassifiedKey(arg.semanticKey);
      if (!compactKey) continue;
      const classified = classifyAmountKey(compactKey, fnContract, fnMethod, selectedNode.protocol);
      if (!classified) continue;
      switch (classified.kind) {
        case "indexed":
          if (classified.direction === "out") {
            distinctOutputRoles.add(`slot:${classified.slot}`);
            recordOutFieldValue(indexedOutFieldValues, classified.slot, compactKey, arg.value);
          } else if (classified.direction === "in") {
            distinctInputRoles.add(`slot:${classified.slot}`);
          } else if (isBeefyClmWithdraw) {
            distinctOutputRoles.add(`slot:${classified.slot}`);
            recordOutFieldValue(indexedOutFieldValues, classified.slot, compactKey, arg.value);
          } else if (isUniswapV3LiqOutputMethod) {
            recordOutFieldValue(indexedOutFieldValues, classified.slot, compactKey, arg.value);
          }
          break;
        case "pair_letter":
          if (classified.direction === "out") {
            distinctOutputRoles.add(`slot:${classified.slot}`);
            recordOutFieldValue(pairOutFieldValues, classified.slot, compactKey, arg.value);
          } else {
            distinctInputRoles.add(`slot:${classified.slot}`);
          }
          break;
        case "pair_token":
          if (classified.direction === "out") {
            distinctOutputRoles.add("slot:token");
            recordOutFieldValue(ethPairOutFieldValues, "token", compactKey, arg.value);
          } else {
            distinctInputRoles.add("slot:token");
          }
          break;
        case "pair_eth":
          if (classified.direction === "out") {
            distinctOutputRoles.add("slot:eth");
            recordOutFieldValue(ethPairOutFieldValues, "eth", compactKey, arg.value);
          } else {
            distinctInputRoles.add("slot:eth");
          }
          break;
        case "generic_out":
        case "role_out":
          distinctOutputRoles.add(classified.roleBucket);
          break;
        case "role_in":
        case "token_specific_in":
        case "generic_in":
          distinctInputRoles.add(classified.roleBucket);
          break;
      }
    }
    const presentIndexedOutputSlots = admitCorroboratedSlots(indexedOutFieldValues);
    const presentPairOutputSlots = admitCorroboratedSlots(pairOutFieldValues);
    const presentEthPairOutputSlots = admitCorroboratedSlots(ethPairOutFieldValues);

    const isMultiOutputMethod =
      (/(?:dual|multi)/i.test(fnMethod) && !/^(?:add|deposit|enter|supply|provide)/i.test(fnMethod)) ||
      /keepyt/i.test(fnMethod);
    const isMultiInputMethod =
      (/(?:dual|multi)/i.test(fnMethod) && !/^(?:remove|withdraw|redeem|claim|burn)/i.test(fnMethod)) ||
      /^exit(?:post|pre)exp/i.test(fnMethod);

    const isMultiOutputCall =
      (selectedNode.explicitTokenOutAssets?.length ?? 0) > 1 ||
      distinctOutputRoles.size > 1 ||
      isMultiOutputMethod;
    const isMultiInputCall =
      (selectedNode.explicitTokenInAssets?.length ?? 0) > 1 ||
      distinctInputRoles.size > 1 ||
      isMultiInputMethod;

    const destChain = resolveDestinationChain(argLookup);

    const getIndexedSlotKeys = (slot: string): readonly string[] => [
      `token${slot}`,
      `token_${slot}`,
      `asset${slot}`,
      `asset_${slot}`,
      `currency${slot}`,
      `currency_${slot}`,
      ...(isUniswapV3LiqMethod ? [`params.token${slot}`] : []),
    ];

    const getPresentIndexedOutputSlotHints = (): readonly TokenArgHint[] =>
      [...presentIndexedOutputSlots].map((s) =>
        resolveAliasTokenHint(argLookup, getIndexedSlotKeys(s), selectedNode.chain),
      );

    const formatArgDetail = (
      key: string | null,
      rawValue: string,
      rawOnly = false,
    ): { detail: React.ReactNode; mono: boolean } => {
      const trimmed = rawValue.trim();
      if (rawOnly) {
        return {
          detail: isFullEvmAddress(trimmed) ? trimmed : softBreakLabel(tidyEllipsis(trimmed)),
          mono: true,
        };
      }
      if (isFullEvmAddress(trimmed)) {
        return { detail: <AddressChip address={toChecksumAddress(trimmed)} />, mono: false };
      }

      const compactKey = resolveClassifiedKey(key);

      if (compactKey && /^\d{5,}$/.test(trimmed)) {
        const classified = classifyAmountKey(
          compactKey,
          fnContract,
          fnMethod,
          selectedNode.protocol,
        );

        let inferred: TokenMeta | null = null;

        if (classified?.kind === "indexed") {
          // Rule A: Anchored indexed slot keys (`amount0`, `minAmount0`, `amount0Min`,
          // `amount0Desired`, `amountOut0`, `amountIn1`, `minOut0`, `token0Amount`, `token0Out`, ...).
          // Resolve strictly from matching `token{slot}` / `asset{slot}` / `currency{slot}` arg;
          // Uniswap V3 liquidity slots, Beefy CLM deposit/withdraw slots, and local-only indexed
          // slots cross-check against structured node assets on `sourceChainKey`.
          const { slot, direction } = classified;
          const slotKeys = getIndexedSlotKeys(slot);
          if (
            (isUniswapV3LiqInputMethod && direction !== "out") ||
            (isBeefyClmDeposit && direction !== "out") ||
            (direction === "in" && isLocalOnlyContract)
          ) {
            if (!sourceChainKey) {
              inferred = null;
            } else {
              const indexedTokenHint = resolveAliasTokenHint(argLookup, slotKeys, selectedNode.chain);
              inferred = resolvePairSlotTokenMeta(
                indexedTokenHint,
                selectedNode.explicitTokenInAssets,
                sourceChainKey,
              );
            }
          } else if (
            (isUniswapV3LiqOutputMethod && direction !== "in") ||
            (isBeefyClmWithdraw && direction !== "in") ||
            (direction === "out" && isLocalOnlyContract)
          ) {
            if (!sourceChainKey) {
              inferred = null;
            } else {
              const indexedTokenHint = resolveAliasTokenHint(argLookup, slotKeys, selectedNode.chain);
              inferred = resolvePairSlotOutputTokenMeta(
                indexedTokenHint,
                getPresentIndexedOutputSlotHints(),
                selectedNode.minAmountOutAsset,
                selectedNode.explicitTokenOutAssets,
                sourceChainKey,
              );
            }
          } else if (direction === "out" && destChain.conflict) {
            inferred = null;
          } else {
            const slotChain =
              direction === "out" ? (destChain.chain ?? selectedNode.chain) : selectedNode.chain;
            const indexedTokenHint = resolveAliasTokenHint(argLookup, slotKeys, slotChain);
            if (!indexedTokenHint.explicitUnknown) {
              inferred = indexedTokenHint.known;
            }
          }
        } else if (classified?.kind === "pair_letter") {
          // Rule A2: Uniswap V2 / Aerodrome / Velodrome liquidity pair slots (`amountAMin`,
          // `amountADesired`, `amountBMin`, `amountBDesired`). Bind strictly to `tokenA`/`tokenB`
          // on `selectedNode.chain`, verified against structured assets (and scalar floor for outputs).
          const tokenAHint = resolveAliasTokenHint(
            argLookup,
            ["tokena", "token_a"],
            selectedNode.chain,
          );
          const tokenBHint = resolveAliasTokenHint(
            argLookup,
            ["tokenb", "token_b"],
            selectedNode.chain,
          );
          const pairHint = classified.slot === "a" ? tokenAHint : tokenBHint;
          const presentPairSlotHints: TokenArgHint[] = [];
          if (presentPairOutputSlots.has("a")) presentPairSlotHints.push(tokenAHint);
          if (presentPairOutputSlots.has("b")) presentPairSlotHints.push(tokenBHint);
          inferred =
            classified.direction === "out"
              ? resolvePairSlotOutputTokenMeta(
                  pairHint,
                  presentPairSlotHints,
                  selectedNode.minAmountOutAsset,
                  selectedNode.explicitTokenOutAssets,
                  sourceChainKey,
                )
              : resolvePairSlotTokenMeta(
                  pairHint,
                  selectedNode.explicitTokenInAssets,
                  sourceChainKey,
                );
        } else if (classified?.kind === "pair_token") {
          // Rule A3a: Uniswap V2 / Aero / Velo `addLiquidityETH` / `removeLiquidityETH*` token slot
          // (`amountTokenDesired` / `amountTokenMin`). Bind strictly to `token` arg on `selectedNode.chain`.
          const tokenHint = resolveAliasTokenHint(argLookup, ["token"], selectedNode.chain);
          const nativeEthHint: TokenArgHint =
            sourceChainKey && SUPPORTED_SYMBOLIC_CHAINS.has(sourceChainKey)
              ? {
                  known: { symbol: "ETH", decimals: 18 },
                  canonicalAssetId: `${sourceChainKey}:native`,
                  explicitChainKey: sourceChainKey,
                  explicitUnknown: false,
                }
              : EMPTY_TOKEN_HINT;
          const presentEthPairSlotHints: TokenArgHint[] = [];
          if (presentEthPairOutputSlots.has("token")) presentEthPairSlotHints.push(tokenHint);
          if (presentEthPairOutputSlots.has("eth")) presentEthPairSlotHints.push(nativeEthHint);
          inferred =
            classified.direction === "out"
              ? resolvePairSlotOutputTokenMeta(
                  tokenHint,
                  presentEthPairSlotHints,
                  selectedNode.minAmountOutAsset,
                  selectedNode.explicitTokenOutAssets,
                  sourceChainKey,
                )
              : resolvePairSlotTokenMeta(
                  tokenHint,
                  selectedNode.explicitTokenInAssets,
                  sourceChainKey,
                );
        } else if (classified?.kind === "pair_eth") {
          // Rule A3b: Uniswap V2 / Aero / Velo `amountETHMin` on supported EVM ETH chains.
          if (sourceChainKey && SUPPORTED_SYMBOLIC_CHAINS.has(sourceChainKey)) {
            const tokenHint = resolveAliasTokenHint(argLookup, ["token"], selectedNode.chain);
            const nativeEthHint: TokenArgHint = {
              known: { symbol: "ETH", decimals: 18 },
              canonicalAssetId: `${sourceChainKey}:native`,
              explicitChainKey: sourceChainKey,
              explicitUnknown: false,
            };
            const presentEthPairSlotHints: TokenArgHint[] = [];
            if (presentEthPairOutputSlots.has("token")) presentEthPairSlotHints.push(tokenHint);
            if (presentEthPairOutputSlots.has("eth")) presentEthPairSlotHints.push(nativeEthHint);
            inferred =
              classified.direction === "out"
                ? resolvePairSlotOutputTokenMeta(
                    nativeEthHint,
                    presentEthPairSlotHints,
                    selectedNode.minAmountOutAsset,
                    selectedNode.explicitTokenOutAssets,
                    sourceChainKey,
                  )
                : resolvePairSlotTokenMeta(
                    nativeEthHint,
                    selectedNode.explicitTokenInAssets,
                    sourceChainKey,
                  );
          }
        } else if (classified?.kind === "generic_out") {
          // Rule B1: Exact generic/swap/bridge/vault output keys (including local-only same-chain
          // outputs `assets` on `withdraw`/`borrow`, `shares` on `mint`, `amountLD` on Stargate V2
          // `retryReceiveToken`, `ibts` on `withdrawIBT`, `redeemAmount` on `redeemUnderlying`,
          // `minIBT`/`minIBTs`, `minBptAmountOut`, `borrowAmount`, `withdrawAmount`, and outputs on
          // allowlisted local-only DeFi contracts). On multi-output calls (`isMultiOutputCall`),
          // REQUIRE an explicit matching output token arg and suppress scalar `minAmountOutAsset`
          // ONLY when multiple structured outputs corroborate another leg.
          const localOnly = classified.localOutputOnly === true || isLocalOnlyContract;
          if (localOnly ? !sourceChainKey : destChain.conflict) {
            inferred = null;
          } else {
            const effectiveOutChain = localOnly
              ? selectedNode.chain
              : (destChain.chain ?? selectedNode.chain);
            const effectiveDestChainKey = localOnly ? sourceChainKey : destChain.chainKey;
            const outTokenKeys = [
              ...GENERIC_OUT_TOKEN_KEYS,
              ...(isPendleOutputTupleCall ? ["output.tokenout"] : []),
              ...(isUniswapV3SingleSwapCall ? ["params.tokenout"] : []),
              ...(classified.roleBucket === "bpt" &&
              fnContract === "balancerv3vault" &&
              fnMethod === "addliquidity"
                ? ["pool", "params.pool"]
                : []),
            ];
            const outArgHint = resolveAliasTokenHint(argLookup, outTokenKeys, effectiveOutChain);
            const effectiveMinOutAsset = shouldSuppressScalarFloorOnMultiOutput(
              outArgHint,
              selectedNode.minAmountOutAsset,
              selectedNode.explicitTokenOutAssets,
              effectiveDestChainKey,
              isAcrossV3Call,
            )
              ? null
              : selectedNode.minAmountOutAsset;
            inferred =
              isMultiOutputCall && !outArgHint.known
                ? null
                : resolveConsistentOutputMeta(
                    outArgHint,
                    effectiveMinOutAsset,
                    selectedNode.explicitTokenOutAssets,
                    effectiveDestChainKey,
                    isAcrossV3Call,
                  );
          }
        } else if (classified?.kind === "role_out") {
          // Rule B2: Exact role-specific Pendle/LP output keys (`minPtOut`, `minPyOut`, `minSyOut`,
          // `minYtOut`, `minLpOut`, `exactPtOut`, ...). Look ONLY for a matching role-specific token
          // arg — NEVER borrow generic `tokenOut`/`outputToken` — and on multi-output calls
          // (`isMultiOutputCall`) REQUIRE that role-specific arg rather than falling back to
          // `explicitTokenOutAssets[0]` or a scalar `minAmountOutAsset`.
          const localOnly = isLocalOnlyContract;
          if (localOnly ? !sourceChainKey : destChain.conflict) {
            inferred = null;
          } else {
            const effectiveOutChain = localOnly
              ? selectedNode.chain
              : (destChain.chain ?? selectedNode.chain);
            const effectiveDestChainKey = localOnly ? sourceChainKey : destChain.chainKey;
            const roleOutArgHint = resolveAliasTokenHint(
              argLookup,
              getRoleTokenKeys(classified.role),
              effectiveOutChain,
            );
            const effectiveMinOutAsset = shouldSuppressScalarFloorOnMultiOutput(
              roleOutArgHint,
              selectedNode.minAmountOutAsset,
              selectedNode.explicitTokenOutAssets,
              effectiveDestChainKey,
              isAcrossV3Call,
            )
              ? null
              : selectedNode.minAmountOutAsset;
            inferred =
              isMultiOutputCall && !roleOutArgHint.known
                ? null
                : resolveConsistentOutputMeta(
                    roleOutArgHint,
                    effectiveMinOutAsset,
                    selectedNode.explicitTokenOutAssets,
                    effectiveDestChainKey,
                    isAcrossV3Call,
                  );
          }
        } else if (classified?.kind === "role_in") {
          // Rule C1: Exact role-specific Pendle/LP input keys (`exactPtIn`, `netPtIn`, `netSyIn`,
          // `netYtIn`, `netPyIn`, `netLpIn`, `netLpToRemove`, ...). Look ONLY for a matching
          // role-specific token arg — NEVER borrow generic `tokenIn`/`inputToken` — and on
          // multi-input calls (`isMultiInputCall`) REQUIRE that role-specific arg rather than
          // falling back to `explicitTokenInAssets[0]`.
          const roleInArgHint = resolveAliasTokenHint(
            argLookup,
            getRoleTokenKeys(classified.role),
            selectedNode.chain,
          );
          inferred =
            isMultiInputCall && !roleInArgHint.known
              ? null
              : resolveConsistentInputMeta(
                  roleInArgHint,
                  selectedNode.explicitTokenInAssets,
                  sourceChainKey,
                  isAcrossV3Call,
                );
        } else if (classified?.kind === "token_specific_in") {
          // Rule C2a: Token-named input keys (`_stETHAmount` -> STETH, `_wstETHAmount` -> WSTETH).
          // Fail closed to raw whenever the resolved input token symbol does not match exactly.
          const inArgHint = resolveAliasTokenHint(argLookup, GENERIC_IN_TOKEN_KEYS, selectedNode.chain);
          const candidate =
            isMultiInputCall && !inArgHint.known
              ? null
              : resolveConsistentInputMeta(
                  inArgHint,
                  selectedNode.explicitTokenInAssets,
                  sourceChainKey,
                  isAcrossV3Call,
                );
          inferred =
            candidate && candidate.symbol.toUpperCase() === classified.expectedSymbol
              ? candidate
              : null;
        } else if (classified?.kind === "generic_in") {
          // Rule C2b: Exact input / generic single-asset keys ONLY (`inputAmount`, `amountIn`,
          // `amountLD`/`minAmountLD` on Stargate V2 sends, `netTokenIn`, `amount`, `value`, `wad`,
          // `dx`, `maxShares`, `maxBptAmountIn`, `ibts` on `depositIBT`, plus direction-sensitive
          // `assets`/`shares` on input methods). On multi-input calls (`isMultiInputCall`), REQUIRE
          // an explicit matching input token arg.
          const inTokenKeys = [
            ...GENERIC_IN_TOKEN_KEYS,
            ...(isPendleInputTupleCall ? ["input.tokenin"] : []),
            ...(isUniswapV3SingleSwapCall ? ["params.tokenin"] : []),
            ...(isPermit2TransferMethod ? ["permit.permitted.token"] : []),
            ...(classified.roleBucket === "bpt" &&
            fnContract === "balancerv3vault" &&
            fnMethod === "removeliquidity"
              ? ["pool", "params.pool"]
              : []),
          ];
          const inArgHint =
            isPermit2TransferMethod && permit2OpaqueToken
              ? UNKNOWN_TOKEN_HINT
              : resolveAliasTokenHint(argLookup, inTokenKeys, selectedNode.chain);
          inferred =
            isMultiInputCall && !inArgHint.known
              ? null
              : resolveConsistentInputMeta(
                  inArgHint,
                  selectedNode.explicitTokenInAssets,
                  sourceChainKey,
                  isAcrossV3Call,
                );
        } else {
          // Closed-set fail-closed guard: EVERY unrecognized key (`inputAmountUSD`, `exoticAmountOut`,
          // `minFoobar`, `amountInA`, `amountInUSD`, `inputOutputAmount`, `amount_in_out`,
          // `amountSD`, `minAmountSD`, `updatedOutputAmount`, Morpho Blue virtual `shares`, ...)
          // stays strictly raw integer.
          inferred = null;
        }

        if (
          inferred &&
          ((inferred.decimals === 18 && trimmed.length >= 15) ||
            (inferred.decimals === 8 && trimmed.length >= 7) ||
            (inferred.decimals === 6 && trimmed.length >= 5))
        ) {
          const scaled = scaleRawToDecimalString(trimmed, inferred.decimals);
          const human = formatDecimalString(scaled, {
            locale,
            minimumFractionDigits: 2,
            maximumFractionDigits: 4,
          });
          return {
            mono: false,
            detail: (
              <span className="inline-flex flex-col items-end gap-0.5">
                <span className="type-body-sm font-medium text-ink" data-ui-number="true">
                  {inferred.symbol ? `${human} ${inferred.symbol}` : human}
                </span>
                <span className="type-caption type-hash text-ink-3" data-ui-number="true">
                  {trimmed} {inferred.decimals === 18 ? "wei" : "base units"}
                </span>
              </span>
            ),
          };
        }
      }

      return { detail: softBreakLabel(tidyEllipsis(trimmed)), mono: true };
    };

    return [
      {
        id: "fn",
        term: t("review.hazard.function"),
        detail: softBreakLabel(tidyEllipsis(parts.fn)),
        mono: true,
      },
      ...expandedArgs.map((arg, idx) => {
        const formatted = formatArgDetail(arg.semanticKey, arg.value, arg.rawOnly);
        return {
          id: `arg-${idx}`,
          term: arg.displayKey
            ? softBreakLabel(tidyEllipsis(arg.displayKey))
            : `${t("review.hazard.argument")} ${idx + 1}`,
          detail: formatted.detail,
          mono: formatted.mono,
        };
      }),
    ];
  }, [selectedNode, locale, t]);

  const worldHeight = (dag?.chains.length ?? 0) * RAIL_LANE_HEIGHT;
  const worldLayerStyle = useMemo<React.CSSProperties>(
    () => ({
      transform: viewport.transform,
      transformOrigin: "0 0",
      width: `${derivedGraph.worldWidth}px`,
      height: `${worldHeight}px`,
    }),
    [viewport.transform, derivedGraph.worldWidth, worldHeight],
  );
  const laneOverlayFontPx = Math.max(12 * zoom, TEXT_FLOOR_PX);
  const compactPropPx = tier === "compact" ? compactPx : 0;
  const compactPropLine = tier === "compact" ? compactLine : 0;

  if (!result) {
    return (
      <div
        key="rails-loading"
        className="workbench-content workbench-route-content"
        aria-busy="true"
      />
    );
  }

  if (!result.ok) {
    return (
      <div key="rails-offline" className="workbench-content workbench-route-content space-y-6">
        <OfflineStateCard
          onRetry={refresh}
          status={result.status}
          title={result.title}
          detail={result.detail}
        />
      </div>
    );
  }

  if (!dag || activeNodes.length === 0 || !selectedNode) {
    return (
      <div key="rails-empty" className="workbench-content workbench-route-content space-y-6">
        {isDemo && <DemoModeBanner />}
        <EmptyStateCard
          title={t("rails.emptyTitle")}
          detail={t("rails.emptyDetail")}
          testId="rails-empty-state"
        />
      </div>
    );
  }

  const selectedIndex = activeNodes.findIndex((node) => node.id === selectedNode.id);
  const renderStepRow = (node: RailNodeData, index: number, measure?: MeasureStep) => (
    <RailStepRow
      key={node.id}
      measureRow={measure}
      id={node.id}
      stepIndex={node.stepIndex}
      label={node.label}
      chain={node.chain}
      wave={node.wave}
      bundleId={node.bundleId}
      dependencies={node.dependsOn.length ? (stepDependencies[index] ?? "") : t("rails.root")}
      status={node.status}
      valueBase={node.valueBase}
      baseCurrency={node.baseCurrency}
      index={index}
      isSelected={selectedNode.id === node.id}
      locale={locale}
      t={t}
      onSelectStepAt={selectStepAt}
      onStepKeys={onStepKeys}
    />
  );
  const selectedDisplay = nodeDisplayMap.get(selectedNode.id) ?? {
    formattedValue: formatNodeValue(selectedNode, locale),
    tokenIn: formatTokenIn(selectedNode, t),
    tokenOut: formatTokenOut(selectedNode, t),
    softLabel: softBreakLabel(selectedNode.label),
    ariaLabel: selectedNode.label,
    title: selectedNode.label,
  };
  const strategyLabel =
    strategy === "parallel_pre_async" ? t("rails.strategyParallel") : t("rails.strategySequential");
  const certifiedStrategyShort =
    certifiedStrategy === "parallel_pre_async"
      ? t("rails.strategyParallel")
      : t("rails.strategySequential");
  const outLabel = t("rails.out");
  const valueLabel = t("rails.value");
  const waveLabel = t("rails.wave");

  return (
    <div key={`rails-${dag.planId}`} className="rail-workbench">
      <PageHeader
        title={t("rails.titleLead")}
        subtitle={t("rails.titleContext")}
        rightSlot={
          <div className="operate-glass-tray">
            <div role="group" aria-label={t("rails.strategyLabel")} className="inline-flex flex-wrap items-center gap-4">
              <button
                type="button"
                data-testid="async-mode-parallel"
                aria-pressed={strategy === "parallel_pre_async"}
                onClick={() => setStrategyOverride({ planId: dag.planId, strategy: "parallel_pre_async" })}
                className="operate-glass-tab"
              >
                {t("rails.strategyParallel")}
              </button>
              <button
                type="button"
                data-testid="async-mode-sequential"
                aria-pressed={strategy === "sequential_source_first"}
                onClick={() => setStrategyOverride({ planId: dag.planId, strategy: "sequential_source_first" })}
                className="operate-glass-tab"
              >
                {t("rails.strategySequential")}
              </button>
            </div>
            <span aria-hidden="true" className="operate-glass-divider hidden sm:block" />
            <div role="group" aria-label={t("rails.modeLabel")} className="inline-flex items-center gap-4">
              <button
                type="button"
                data-testid="rails-view-canvas"
                aria-pressed={viewMode === "canvas"}
                onClick={() => setViewOverride("canvas")}
                className="operate-glass-tab"
              >
                {t("rails.viewCanvas")}
              </button>
              <button
                type="button"
                data-testid="rails-view-steps"
                aria-pressed={viewMode === "steps"}
                onClick={() => setViewOverride("steps")}
                className="operate-glass-tab"
              >
                {t("rails.viewSteps")}
              </button>
            </div>
            {/* Announces the strategy switch for screen readers (no duplicate visible pill). */}
            <span data-testid="dag-async-mode-badge" role="status" className="sr-only">
              {t("rails.strategyStatus")}: {strategyLabel}
            </span>
          </div>
        }
      />

      <div className="workbench-content workbench-route-content space-y-4">
        {isDemo && <DemoModeBanner />}

        <div className="rail-workspace" data-view={viewMode}>
          {isStrategyPreview && (
            <div data-testid="rail-scheduling-preview" role="status" className="rail-schedule rail-preview-banner flex flex-wrap items-center justify-between gap-2 type-caption text-saffron-ink">
              <span className="inline-flex items-center gap-2">
                <StatusGlyph state="caution" size={14} decorative />
                <span>{t("rails.previewBadge")} · {t("rails.certifiedLabel")}: {certifiedStrategyShort}</span>
              </span>
              <button
                type="button"
                className="firn-ghost-btn min-h-11 type-caption"
                onClick={() => setStrategyOverride(null)}
              >
                {t("rails.returnSchedule")}
              </button>
            </div>
          )}

          <RailSelectionBar
            selectedNode={selectedNode}
            selectedIndex={selectedIndex}
            totalSteps={activeNodes.length}
            display={selectedDisplay}
            onSelectStepAt={selectStepAt}
            t={t}
          />

        <div className="rail-map-pane">
          <p id="rail-step-keys" className="sr-only">{t("rails.stepKeys")}</p>
          {viewMode === "canvas" && (
            <div
              data-testid="plan-toolbar"
              className="rail-map-tools"
            >
              <p id="rail-gestures" className="rail-map-help type-caption text-ink-2">
                {t("rails.dragHelp")}
              </p>
              <div className="rail-camera-controls">
                <button
                  type="button"
                  data-testid="rail-pan-left"
                  aria-label={t("rails.panLeft")}
                  onClick={() => viewport.panBy(64, 0)}
                  className="firn-ghost-btn min-h-11 min-w-11 type-caption"
                >
                  <ChevronIcon direction="left" />
                </button>
                <button
                  type="button"
                  data-testid="rail-pan-right"
                  aria-label={t("rails.panRight")}
                  onClick={() => viewport.panBy(-64, 0)}
                  className="firn-ghost-btn min-h-11 min-w-11 type-caption"
                >
                  <ChevronIcon direction="right" />
                </button>
                <button
                  type="button"
                  data-testid="rail-zoom-out"
                  aria-label={t("rails.zoomOut")}
                  onClick={viewport.zoomOut}
                  className="firn-ghost-btn min-h-11 min-w-11 type-caption"
                >
                  <ZoomIcon sign="minus" />
                </button>
                <span
                  data-testid="rail-zoom-readout"
                  data-ui-number="true"
                  aria-live="polite"
                  className="rail-zoom-readout min-w-11 text-center type-caption font-medium text-ink"
                  title={t(tierKey(tier))}
                >
                  {viewport.zoomPercent}%
                </span>
                <button
                  type="button"
                  data-testid="rail-zoom-in"
                  aria-label={t("rails.zoomIn")}
                  onClick={viewport.zoomIn}
                  className="firn-ghost-btn min-h-11 min-w-11 type-caption"
                >
                  <ZoomIcon sign="plus" />
                </button>
                <ToggleDivider className="rail-camera-divider mx-1" />
                <button
                  type="button"
                  data-testid="rail-fit-bounds"
                  onClick={fitCanvas}
                  className="rail-map-fit firn-ghost-btn min-h-11 type-caption whitespace-nowrap"
                >
                  {t("rails.fitBounds")}
                </button>
                <button
                  type="button"
                  data-testid="rail-reset-view"
                  aria-label={t("rails.resetView")}
                  title={t("rails.resetView")}
                  onClick={viewport.reset}
                  className="rail-map-reset firn-ghost-btn min-h-11 min-w-11 type-caption whitespace-nowrap"
                >
                  <ResetMapIcon />
                  <span>{t("rails.resetView")}</span>
                </button>
              </div>
            </div>
          )}

          {viewMode === "canvas" ? (
            <div
              ref={viewport.containerRef}
              tabIndex={0}
              role="region"
              aria-label={t("rails.canvasAria")}
              aria-describedby="rail-gestures"
              data-testid="rail-map-canvas"
              data-dragging={viewport.isDragging ? "true" : "false"}
              {...viewport.bindContainer}
              style={{
                aspectRatio: `${derivedGraph.worldWidth} / ${dag.chains.length * RAIL_LANE_HEIGHT + FIT_PADDING * 2}`,
                touchAction: "pan-y pinch-zoom",
              }}
              className={`rail-stage ${
                viewport.isDragging ? "cursor-grabbing" : "cursor-grab"
              }`}
            >
              {/* Sticky chain lane labels in a lightweight compositor-only sibling overlay */}
              <div
                ref={laneOverlayRef}
                aria-hidden="true"
                className="rail-lane-overlay"
                style={{
                  transform: `translate3d(${Math.max(0, viewport.state.x).toFixed(2)}px, ${viewport.state.y.toFixed(2)}px, 0)`,
                }}
              >
                {dag.chains.map((chainName, laneIdx) => (
                  <span
                    key={chainName}
                    data-active={selectedNode.chain === chainName}
                    style={{
                      top: `${laneIdx * RAIL_LANE_HEIGHT * zoom}px`,
                      fontSize: `${laneOverlayFontPx}px`,
                      lineHeight: 1.25,
                    }}
                    className="rail-lane-name absolute px-4 py-1.5 font-medium"
                  >
                    {chainName}
                  </span>
                ))}
              </div>

              {/* Transformed World Layer */}
              <div
                ref={viewport.worldRef}
                data-testid="rail-world-layer"
                style={worldLayerStyle}
                className="rail-world-layer relative"
              >
                {/* Whisper-tinted horizontal chain swimlanes */}
                {dag.chains.map((chainName, laneIdx) => (
                  <div
                    key={chainName}
                    style={{ top: `${laneIdx * RAIL_LANE_HEIGHT}px`, height: `${RAIL_LANE_HEIGHT}px` }}
                    className="rail-lane absolute inset-x-0 pointer-events-none"
                    data-active={selectedNode.chain === chainName}
                  />
                ))}

                {/* Brackets group atomic bundles. Directional strokes connect their operations. */}
                <RailGraphSvg
                  canvasWindow={drawWindow}
                  bundles={canvasBundles}
                  bundleBaseLabels={bundleBaseLabels}
                  edges={derivedGraph.edges}
                  nodeMap={nodeMap}
                  selectedNodeId={selectedNode.id}
                  nodeW={nodeW}
                  nodeH={nodeH}
                  zoom={zoom}
                  labelPx={labelPx}
                  worldWidth={derivedGraph.worldWidth}
                  worldHeight={worldHeight}
                  waveLabel={waveLabel}
                  getBundleLabelRef={getBundleLabelRef}
                />

                {/* Cross-chain async boundary checkpoints, centred on their bridge drop line */}
                {derivedGraph.boundaries.map((ab) => {
                  const text = formatBoundaryText(ab, t);
                  return (
                    <div
                      key={ab.id}
                      title={text}
                      style={{
                        left: ab.x,
                        top: ab.y,
                        transform: "translate(-50%, -50%)",
                        fontSize: `${labelPx}px`,
                        lineHeight: 1.3,
                      }}
                      className="rail-boundary absolute z-10 inline-flex items-center gap-2 whitespace-nowrap px-3 py-1"
                    >
                      <StatusGlyph state={ab.status} size={16} decorative />
                      <span className="font-medium text-ink">{text}</span>
                    </div>
                  );
                })}

                {/* Semantic zoom never changes operation order, selection, or relationship. */}
                {activeNodes.map((node, index) => {
                  const isSelected = selectedNode.id === node.id;
                  // Keep the same labelled button mounted for focus and assistive technology.
                  const draw = isSelected || intersects(drawWindow, node.x, node.x + RAIL_NODE_W);
                  const relation = isSelected ? "selected" : relationships.inbound.has(node.id) ? "inbound"
                    : relationships.outbound.has(node.id) ? "outbound" : "remote";
                  const display = nodeDisplayMap.get(node.id) ?? selectedDisplay;

                  return (
                    <RailNodeButton
                      key={node.id}
                      node={node}
                      index={index}
                      offscreen={!draw}
                      tier={draw ? tier : "metro"}
                      isSelected={isSelected}
                      relation={relation}
                      isGlowing={node.status === "live" && isLiveNodeGlowing}
                      nodeW={draw ? nodeW : METRO_NODE}
                      nodeH={draw ? nodeH : METRO_NODE}
                      compactPx={draw ? compactPropPx : 0}
                      compactLine={draw ? compactPropLine : 0}
                      display={display}
                      outLabel={outLabel}
                      valueLabel={valueLabel}
                      onSelectStep={selectStep}
                      onStepKeys={onStepKeys}
                    />
                  );
                })}
              </div>
            </div>
          ) : (
            /* Synchronized accessible Steps grid */
            <EditorialSheet className="rail-steps-card">
              {windowed && (
                <label className="inline-flex min-h-11 items-center gap-2 type-caption text-ink-2 print:hidden">
                  <input
                    type="checkbox"
                    checked={!windowSteps}
                    onChange={(event) => setFullGridPlan(event.target.checked ? dag.planId : null)}
                  />
                  {t("rails.grid.showAll")}
                </label>
              )}
              <div className="overflow-x-auto">
                <table role="grid" aria-rowcount={windowSteps ? activeNodes.length + 1 : undefined} aria-label={t("rails.grid.aria")} aria-describedby="rail-step-keys" className="w-full table-auto border-collapse text-start">
                  <thead className="rail-steps-head">
                    <tr aria-rowindex={windowSteps ? 1 : undefined} className="border-b border-rule">
                      <th className="py-2.5 ps-4 pe-3 type-th text-start">{t("rails.grid.step")}</th>
                      <th className="py-2.5 pe-3 type-th text-start">{t("rails.grid.operation")}</th>
                      <th className="hidden py-2.5 pe-3 type-th text-start xl:table-cell">{t("rails.grid.chainWave")}</th>
                      <th className="hidden py-2.5 pe-3 type-th text-start xl:table-cell">{t("rails.grid.bundle")}</th>
                      <th className="hidden py-2.5 pe-3 type-th text-start xl:table-cell">{t("rails.dependencies")}</th>
                      <th className="py-2.5 pe-3 type-th text-start">{t("rails.grid.status")}</th>
                      <th className="hidden py-2.5 pe-4 type-th text-end sm:table-cell">{t("rails.grid.value")}</th>
                    </tr>
                  </thead>
                  {windowSteps ? (
                    <WindowedStepRows nodes={activeNodes} selectedIndex={selectedIndex}>
                      {renderStepRow}
                    </WindowedStepRows>
                  ) : (
                    <tbody className="divide-y divide-rule">
                      {activeNodes.map((node, index) => renderStepRow(node, index))}
                    </tbody>
                  )}
                </table>
              </div>
            </EditorialSheet>
          )}

          {/* Edge/bundle legend only applies to the spatial Canvas view (hidden in Steps Grid) */}
          {viewMode === "canvas" && (
            <ul
              aria-label={t("rails.legend.aria")}
              data-testid="rail-map-legend"
              className="rail-legend flex flex-wrap items-center gap-x-5 gap-y-1.5 type-caption text-ink-2"
            >
              <li className="inline-flex items-center gap-1.5">
                <StatusGlyph state="simulated" size={14} decorative />
                <span>{t("rails.legend.simulated")}</span>
              </li>
              <li className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="inline-block w-5 border-t border-line-control" />
                <span>{t("rails.legend.solidEdge")}</span>
              </li>
              <li className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="inline-block w-5 border-t border-dotted border-line-control" />
                <span>{t("rails.legend.guardEdge")}</span>
              </li>
              <li className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="inline-block w-5 border-t-2 border-dashed border-glacier" />
                <span>{t("rails.legend.dashedEdge")}</span>
              </li>
              <li className="inline-flex items-center gap-1.5">
                <StatusGlyph state="atomic-bundle" size={14} decorative />
                <span>{t("rails.legend.bundle")}</span>
              </li>
            </ul>
          )}
        </div>

        <RailInspector
          selectedNode={selectedNode}
          activeNodes={activeNodes}
          nodeDisplayMap={nodeDisplayMap}
          relationships={relationships}
          inspectorRows={inspectorRows}
          loweredCallRows={loweredCallRows}
          onSelectStep={selectStep}
          t={t}
        />
        </div>
      </div>
    </div>
  );
}
