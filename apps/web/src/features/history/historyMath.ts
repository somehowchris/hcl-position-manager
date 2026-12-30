/**
 * Pure O(N) mathematical and CSV reconciliation helpers for `/analytics/history`.
 *
 * Zero React/DOM dependencies so Node unit tests can directly verify 100k+ row
 * stack-overflow safety and exact parity.
 */

import type { HistoricalCheckpoint } from "@/lib/api/types";

export interface PeriodBarRow {
  readonly idx: number;
  readonly unpriced: boolean;
  readonly dYield: number;
  readonly dSwap: number;
  readonly dInc: number;
  readonly dCost: number;
}

export interface PeriodBarsResult {
  readonly rows: readonly PeriodBarRow[];
  readonly scale: number;
}

export interface ReconcileRow {
  readonly dateLabel: string;
  readonly hpmExit: number;
  readonly externalVal: number;
  readonly deltaBps: number;
}

export const MAX_TOLERANCE_BPS = 500;

export interface SkippedRow {
  readonly dateLabel: string;
  readonly reason: "noCheckpoint" | "invalidValue";
}

export interface ReconcileResult {
  readonly rows: readonly ReconcileRow[];
  readonly skipped: readonly SkippedRow[];
  countInBand(toleranceBps: number): number;
}

/**
 * Computes chart min/max in a single O(N) pass without spread arguments (`Math.max(...arr)`),
 * preventing `RangeError: Maximum call stack size exceeded` on 50k+ checkpoints.
 */
export function computeChartMinMax(
  pts: readonly HistoricalCheckpoint[],
  curveMode: "value" | "twr",
): { readonly hasValued: boolean; readonly rawMin: number; readonly rawMax: number } {
  let rawMin = Number.POSITIVE_INFINITY;
  let rawMax = Number.NEGATIVE_INFINITY;
  for (let i = 0; i < pts.length; i++) {
    const c = pts[i];
    if (!c) continue;
    if (curveMode === "value") {
      if (c.onchainMarkBase !== null) {
        if (c.onchainMarkBase < rawMin) rawMin = c.onchainMarkBase;
        if (c.onchainMarkBase > rawMax) rawMax = c.onchainMarkBase;
      }
      if (c.swapRealizableBase !== null) {
        if (c.swapRealizableBase < rawMin) rawMin = c.swapRealizableBase;
        if (c.swapRealizableBase > rawMax) rawMax = c.swapRealizableBase;
      }
    } else if (c.twrIndex !== null) {
      if (c.twrIndex < rawMin) rawMin = c.twrIndex;
      if (c.twrIndex > rawMax) rawMax = c.twrIndex;
    }
  }
  const hasValued = rawMin <= rawMax;
  return hasValued
    ? { hasValued: true, rawMin, rawMax }
    : { hasValued: false, rawMin: 0, rawMax: 100 };
}

/**
 * Computes max exit-gap bps in O(N) without `Math.max(...spread)`.
 */
export function computeMaxGapBps(pts: readonly HistoricalCheckpoint[], floor = 80): number {
  let maxBps = floor;
  for (let i = 0; i < pts.length; i++) {
    const bps = pts[i]?.exitGapBps ?? 0;
    if (bps > maxBps) maxBps = bps;
  }
  return maxBps;
}

/**
 * Derives per-period increments and chart Y-axis scale in a single O(N) loop without
 * `Math.max(...valid.map(...))` spread calls (safe at 100,000+ checkpoints).
 */
export function computePeriodBars(pts: readonly HistoricalCheckpoint[]): PeriodBarsResult {
  const rows: PeriodBarRow[] = [];
  let scale = 1;
  for (let idx = 1; idx < pts.length; idx++) {
    const prev = pts[idx - 1];
    const c = pts[idx];
    if (!prev || !c) continue;
    const dYield = c.nativeYieldBase - prev.nativeYieldBase;
    const dSwap = c.swapFeesBase - prev.swapFeesBase;
    const dInc = c.incentivesBase - prev.incentivesBase;
    const dCost =
      c.protocolFeesBase -
      prev.protocolFeesBase +
      (c.gasFeesBase - prev.gasFeesBase) +
      ((c.borrowInterestBase ?? 0) - (prev.borrowInterestBase ?? 0));
    const posSum = Math.max(0, dYield) + Math.max(0, dSwap) + Math.max(0, dInc);
    const negMag = Math.abs(Math.min(0, dCost));
    if (posSum > scale) scale = posSum;
    if (negMag > scale) scale = negMag;
    rows.push({ idx, unpriced: c.completeness === "unpriced", dYield, dSwap, dInc, dCost });
  }
  return { rows, scale };
}

/**
 * Pre-indexes checkpoint `swapRealizableBase` values by UTC date label once per loaded payload.
 */
export function buildCheckpointExitByDate(
  checkpoints: readonly HistoricalCheckpoint[],
): ReadonlyMap<string, number> {
  const byDate = new Map<string, number>();
  for (let i = 0; i < checkpoints.length; i++) {
    const c = checkpoints[i];
    if (c && c.swapRealizableBase !== null) {
      byDate.set(c.dateLabel, c.swapRealizableBase);
    }
  }
  return byDate;
}

export function isInBand(row: ReconcileRow, toleranceBps: number): boolean {
  return Math.abs(row.deltaBps) <= toleranceBps;
}

/** Reconciles browser-local external CSV rows (`date,nav_usdc`) against pre-indexed HPM checkpoints. */
export function reconcileExternalCsv(
  csvText: string,
  checkpointExitByDate: ReadonlyMap<string, number>,
): ReconcileResult {
  const rows: ReconcileRow[] = [];
  const skipped: SkippedRow[] = [];
  const trimmed = csvText.trim();

  // Skip the header line without allocating an intermediate full-line array for empty/trailing lines.
  let pos = trimmed.indexOf("\n");
  if (pos === -1) {
    return { rows, skipped, countInBand: () => 0 };
  }
  pos += 1;

  // Deltas are rounded to whole bps. A bounded histogram keeps tolerance edits
  // independent of CSV length without sorting or reordering the display rows.
  const counts = new Uint32Array(MAX_TOLERANCE_BPS + 1);
  const len = trimmed.length;
  while (pos <= len) {
    let nextNl = trimmed.indexOf("\n", pos);
    if (nextNl === -1) nextNl = len;
    const rawLine =
      nextNl > pos && trimmed.charCodeAt(nextNl - 1) === 13
        ? trimmed.slice(pos, nextNl - 1)
        : trimmed.slice(pos, nextNl);
    pos = nextNl + 1;

    const line = rawLine.trim();
    if (!line) continue;

    const commaIdx = line.indexOf(",");
    const rawDate = commaIdx >= 0 ? line.slice(0, commaIdx) : line;
    const rawVal = commaIdx >= 0 ? line.slice(commaIdx + 1) : "";
    // Match `line.split(",")` behavior for lines with more than 2 columns (take 2nd column only)
    const secondComma = rawVal.indexOf(",");
    const colVal = secondComma >= 0 ? rawVal.slice(0, secondComma) : rawVal;

    const dateLabel = rawDate.trim();
    if (!dateLabel) continue;
    const valStr = colVal.trim();
    const ext = Number(valStr);
    if (!valStr || !Number.isFinite(ext)) {
      skipped.push({ dateLabel, reason: "invalidValue" });
      continue;
    }
    const hpm = checkpointExitByDate.get(dateLabel);
    if (hpm === undefined) {
      skipped.push({ dateLabel, reason: "noCheckpoint" });
      continue;
    }
    const deltaBps = Math.round(((hpm - ext) / Math.max(1, ext)) * 10000);
    const magnitude = Math.abs(deltaBps);
    if (magnitude <= MAX_TOLERANCE_BPS) counts[magnitude] = (counts[magnitude] ?? 0) + 1;
    rows.push({
      dateLabel,
      hpmExit: hpm,
      externalVal: ext,
      deltaBps,
    });
  }

  return {
    rows,
    skipped,
    countInBand(toleranceBps) {
      let count = 0;
      if (toleranceBps > MAX_TOLERANCE_BPS) {
        // The number input's max does not prevent typing larger values.
        for (const row of rows) {
          if (isInBand(row, toleranceBps)) count++;
        }
      } else {
        for (let bps = 0; bps <= toleranceBps; bps++) count += counts[bps] ?? 0;
      }
      return count;
    },
  };
}
