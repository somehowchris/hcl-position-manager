/**
 * Route-Scoped SSR Portfolio Slicing & Lossless Compact Strata Codec.
 *
 * Eliminates the monolithic double-projection RSC Flight payload on large portfolios (> 80 nodes):
 * - `/fleet` strips unused `strataTree` and tags `hydratedSlices: "fleet"`.
 * - `/positions` & `/strata` drop `fleetRows`, intern repeated metadata strings, and pack
 *   `StrataNodeData` into a quote-free flat string (`|` fields, `^` rows) so React Flight parses
 *   one string instead of ~150,000 nested keys/objects, with 100% lossless round-trip parity.
 * - `deriveFleetRowsFromStrata` lazily promotes a `"strata"` cache entry to `"full"` on
 *   `/positions -> /fleet` client navigation with zero `/v1/positions` network refetches.
 */

import type {
  ApiResult,
  DataSourceKind,
  FleetPositionRow,
  PinnedBlockInfo,
  PortfolioData,
  PortfolioValuation,
  StrataNodeData,
} from "@/lib/api/types";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { computeCeilBpsFromDecimals, RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import type { ValuationOutcomeKind } from "@/lib/format/amount";

/** Compact SSR threshold (aligned with `StrataView` `VIRTUALIZE_THRESHOLD`). */
export const COMPACT_SSR_STRATA_THRESHOLD = 80;

const FIELD_SEP = "|";
const ROW_SEP = "^";
const NULL_TOKEN = "~N";
const UNDEF_TOKEN = "~U";
const EMPTY_FLAGS: readonly string[] = [];
const EMPTY_CHILDREN: readonly StrataNodeData[] = [];

export interface CompactStrataPortfolioSsr {
  readonly v: 1;
  readonly source: DataSourceKind;
  readonly owner: string;
  readonly baseCurrency: string;
  readonly completeness: string;
  readonly blockRefs: readonly PinnedBlockInfo[];
  readonly valuation: PortfolioValuation;
  readonly strings: readonly string[];
  readonly rows: string;
}

export function countStrataNodes(nodes: readonly StrataNodeData[]): number {
  let total = 0;
  const stack: (readonly StrataNodeData[])[] = [nodes];
  while (stack.length > 0) {
    const list = stack.pop()!;
    for (let i = 0; i < list.length; i += 1) {
      total += 1;
      if (list[i]!.children.length > 0) stack.push(list[i]!.children);
    }
  }
  return total;
}

function escapeField(value: string): string {
  if (!value.includes("~") && !value.includes(FIELD_SEP) && !value.includes(ROW_SEP)) {
    return value;
  }
  let out = "";
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!;
    out += ch === "~" ? "~a" : ch === FIELD_SEP ? "~b" : ch === ROW_SEP ? "~c" : ch;
  }
  return out;
}

function unescapeField(raw: string): string {
  if (!raw.includes("~")) return raw;
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === "~" && i + 1 < raw.length) {
      const code = raw[i + 1]!;
      if (code === "a" || code === "b" || code === "c") {
        out += code === "a" ? "~" : code === "b" ? FIELD_SEP : ROW_SEP;
        i += 1;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

const encNullStr = (v: string | null): string => (v === null ? NULL_TOKEN : escapeField(v));
const decNullStr = (r: string): string | null => (r === NULL_TOKEN ? null : unescapeField(r));
const encOptStr = (v: string | null | undefined): string =>
  v === undefined ? UNDEF_TOKEN : v === null ? NULL_TOKEN : escapeField(v);
const decOptStr = (r: string): string | null | undefined =>
  r === UNDEF_TOKEN ? undefined : r === NULL_TOKEN ? null : unescapeField(r);
const encNullNum = (v: number | null): string => (v === null ? "" : String(v));
const decNullNum = (r: string): number | null => (r.length === 0 ? null : Number(r));

/** Strips unused `strataTree` on `/fleet` SSR when node count exceeds 80. */
export function stripStrataForFleetSsr(
  result: ApiResult<PortfolioData> | null,
): ApiResult<PortfolioData> | null {
  if (!result || !result.ok) return result;
  if (
    result.data.fleetRows.length === 0 ||
    result.data.strataTree.length === 0 ||
    countStrataNodes(result.data.strataTree) <= COMPACT_SSR_STRATA_THRESHOLD
  ) {
    return result;
  }
  return { ...result, data: { ...result.data, strataTree: [], hydratedSlices: "fleet" } };
}

/** Packs a portfolio response for `/positions` (`/strata`) SSR, omitting `fleetRows`. */
export function packStrataPortfolioSsr(
  result: Extract<ApiResult<PortfolioData>, { readonly ok: true }>,
): CompactStrataPortfolioSsr {
  const strings: string[] = [];
  const stringMap = new Map<string, number>();
  const intern = (s: string): string => {
    const existing = stringMap.get(s);
    if (existing !== undefined) return String(existing);
    const idx = strings.length;
    strings.push(s);
    stringMap.set(s, idx);
    return String(idx);
  };

  const rows: string[] = [];
  const walk = (list: readonly StrataNodeData[], parentIdx: number): void => {
    for (let i = 0; i < list.length; i += 1) {
      const n = list[i]!;
      const myIdx = rows.length;
      rows.push(
        [
          String(parentIdx),
          escapeField(n.positionId),
          escapeField(n.label),
          intern(n.chain),
          intern(n.protocol),
          String(n.layerDepth),
          intern(n.layerKind),
          n.isLookThroughOnly ? "1" : "0",
          intern(n.receiptAsset),
          escapeField(n.receiptQty),
          intern(n.baseCurrency),
          encNullStr(n.markBase),
          encNullStr(n.exitBase),
          intern(n.markOutcome),
          intern(n.unwindOutcome),
          encNullNum(n.gapBps),
          escapeField(n.principalBase),
          escapeField(n.yieldBase),
          escapeField(n.incentivesBase),
          escapeField(n.feesBase),
          encOptStr(n.realizedPnlBase),
          encOptStr(n.unrealizedPnlBase),
          escapeField(n.debtBase),
          encNullNum(n.healthFactorBps),
          n.maturityDate === undefined ? "" : intern(n.maturityDate),
          n.riskFlags.length === 0 ? "" : n.riskFlags.map(intern).join(","),
          intern(n.provenance.source),
          intern(n.provenance.block),
          intern(n.provenance.method),
          intern(n.provenance.freshness),
        ].join(FIELD_SEP),
      );
      if (n.children.length > 0) walk(n.children, myIdx);
    }
  };
  walk(result.data.strataTree, -1);

  return {
    v: 1,
    source: result.source,
    owner: result.data.owner,
    baseCurrency: result.data.baseCurrency,
    completeness: result.data.completeness,
    blockRefs: result.data.blockRefs,
    valuation: result.data.valuation,
    strings,
    rows: rows.join(ROW_SEP),
  };
}

/** Unpacks a compact SSR Strata payload into a bit-exact `ApiResult<PortfolioData>`. */
export function unpackStrataPortfolioSsr(
  packed: CompactStrataPortfolioSsr,
): Extract<ApiResult<PortfolioData>, { readonly ok: true }> {
  const { strings, rows } = packed;
  const roots: StrataNodeData[] = [];
  if (rows.length > 0) {
    const nodes: StrataNodeData[] = [];
    const mutableChildren: (StrataNodeData[] | null)[] = [];
    const provCache = new Map<string, StrataNodeData["provenance"]>();
    const totalLen = rows.length;
    let pos = 0;

    while (pos < totalLen) {
      let rowEnd = rows.indexOf(ROW_SEP, pos);
      if (rowEnd === -1) rowEnd = totalLen;
      let cursor = pos;
      const next = (): string => {
        const sep = rows.indexOf(FIELD_SEP, cursor);
        if (sep === -1 || sep >= rowEnd) {
          const slice = rows.slice(cursor, rowEnd);
          cursor = rowEnd;
          return slice;
        }
        const slice = rows.slice(cursor, sep);
        cursor = sep + 1;
        return slice;
      };
      const str = (): string => strings[Number(next())] ?? "";

      const parentIdx = Number(next());
      const positionId = unescapeField(next());
      const label = unescapeField(next());
      const chain = str();
      const protocol = str();
      const layerDepth = Number(next());
      const layerKind = str();
      const isLookThroughOnly = next() === "1";
      const receiptAsset = str();
      const receiptQty = unescapeField(next());
      const baseCurrency = str();
      const markBase = decNullStr(next());
      const exitBase = decNullStr(next());
      const markOutcome = (str() || "valued") as ValuationOutcomeKind;
      const unwindOutcome = (str() || "valued") as ValuationOutcomeKind;
      const gapBps = decNullNum(next());
      const principalBase = unescapeField(next());
      const yieldBase = unescapeField(next());
      const incentivesBase = unescapeField(next());
      const feesBase = unescapeField(next());
      const realizedPnlBase = decOptStr(next());
      const unrealizedPnlBase = decOptStr(next());
      const debtBase = unescapeField(next());
      const healthFactorBps = decNullNum(next());
      const maturityRaw = next();
      const riskRaw = next();
      const p0 = next();
      const p1 = next();
      const p2 = next();
      const p3 = next();
      const provKey = `${p0},${p1},${p2},${p3}`;
      let provenance = provCache.get(provKey);
      if (provenance === undefined) {
        provenance = {
          source: strings[Number(p0)] ?? "",
          block: strings[Number(p1)] ?? "",
          method: strings[Number(p2)] ?? "",
          freshness: strings[Number(p3)] ?? "",
        };
        provCache.set(provKey, provenance);
      }

      const node: StrataNodeData = {
        positionId,
        label,
        chain,
        protocol,
        layerDepth,
        layerKind,
        isLookThroughOnly,
        receiptAsset,
        receiptQty,
        baseCurrency,
        markBase,
        exitBase,
        markOutcome,
        unwindOutcome,
        gapBps,
        principalBase,
        yieldBase,
        incentivesBase,
        feesBase,
        ...(realizedPnlBase !== undefined ? { realizedPnlBase } : {}),
        ...(unrealizedPnlBase !== undefined ? { unrealizedPnlBase } : {}),
        debtBase,
        healthFactorBps,
        ...(maturityRaw.length > 0 ? { maturityDate: strings[Number(maturityRaw)] ?? "" } : {}),
        riskFlags:
          riskRaw.length === 0
            ? EMPTY_FLAGS
            : riskRaw.split(",").map((idx) => strings[Number(idx)] ?? ""),
        provenance,
        children: EMPTY_CHILDREN,
      };

      nodes.push(node);
      mutableChildren.push(null);
      if (parentIdx < 0) {
        roots.push(node);
      } else {
        let list = mutableChildren[parentIdx];
        if (!list) {
          list = [];
          mutableChildren[parentIdx] = list;
          (nodes[parentIdx]! as { children: readonly StrataNodeData[] }).children = list;
        }
        list.push(node);
      }
      pos = rowEnd + 1;
    }
  }

  return {
    ok: true,
    source: packed.source,
    data: {
      owner: packed.owner,
      baseCurrency: packed.baseCurrency,
      completeness: packed.completeness,
      blockRefs: packed.blockRefs,
      valuation: packed.valuation,
      strataTree: roots,
      fleetRows: [],
      hydratedSlices: "strata",
    },
  };
}

function parseNullableFinite(val: string | null): number | null {
  if (val === null) return null;
  const trimmed = val.trim();
  if (trimmed === "") return null;
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

/**
 * Lazily derives `FleetPositionRow[]` from a hydrated `strataTree` with 100% bit-exact parity
 * to `adapters.ts::flattenStrataToFleet`, eliminating refetches on `/positions -> /fleet`.
 */
export function deriveFleetRowsFromStrata(
  nodes: readonly StrataNodeData[],
): FleetPositionRow[] {
  const out: FleetPositionRow[] = [];
  const hasFriction = (items: readonly string[]) =>
    items.some((c) => c.includes("friction") || c.includes("spread"));
  const hasHealth = (items: readonly string[]) => items.some((c) => c.includes("health"));

  const walk = (list: readonly StrataNodeData[]) => {
    for (let i = 0; i < list.length; i += 1) {
      const node = list[i]!;
      if (!node.isLookThroughOnly) {
        const mark = node.markOutcome === "valued" ? parseNullableFinite(node.markBase) : null;
        const exit = node.unwindOutcome === "valued" ? parseNullableFinite(node.exitBase) : null;
        const gap =
          mark !== null && exit !== null
            ? (node.gapBps ?? computeCeilBpsFromDecimals(node.markBase, node.exitBase))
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
        const accruedYieldBps =
          principal > 0 ? Math.round(((yieldVal + incentives) / principal) * 10000) : null;

        const reasonCodes: string[] = [];
        for (const flag of node.riskFlags) {
          if (flag.includes("friction") || flag.includes("spread")) {
            if (!hasFriction(reasonCodes)) reasonCodes.push(flag);
          } else if (flag.includes("health")) {
            if (!hasHealth(reasonCodes)) reasonCodes.push(flag);
          } else if (!reasonCodes.includes(flag)) {
            reasonCodes.push(flag);
          }
        }
        if (gap !== null && gap >= RISK_THRESHOLDS.spreadCapBps && !hasFriction(reasonCodes)) {
          reasonCodes.push("high_exit_friction");
        } else if (
          gap !== null &&
          gap >= RISK_THRESHOLDS.spreadElevatedBps &&
          !hasFriction(reasonCodes)
        ) {
          reasonCodes.push("exit_friction_band");
        }
        if (hf !== null && hf < RISK_THRESHOLDS.healthCautionBps && !hasHealth(reasonCodes)) {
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
      if (node.children.length > 0) walk(node.children);
    }
  };
  walk(nodes);
  return out;
}

/** Selects compact SSR encoding for `/positions` (`/strata`) above 80 nodes. */
export function prepareStrataPageSsrProps(result: ApiResult<PortfolioData> | null): {
  readonly initialResult: ApiResult<PortfolioData> | null;
  readonly initialCompactPortfolio: CompactStrataPortfolioSsr | null;
} {
  if (!result || !result.ok || countStrataNodes(result.data.strataTree) <= COMPACT_SSR_STRATA_THRESHOLD) {
    return { initialResult: result, initialCompactPortfolio: null };
  }
  return { initialResult: null, initialCompactPortfolio: packStrataPortfolioSsr(result) };
}
