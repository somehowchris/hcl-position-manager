import type { FleetPositionRow } from "@/lib/api/types";
import type { LedgerSortKey } from "./VirtualizedFleetGrid";

export interface IndexedFleetRow {
  readonly sourceIndex: number;
  readonly row: FleetPositionRow;
  readonly hay: string;
  readonly labelLower: string;
  readonly protocolLower: string;
  readonly chainSlug: string;
  readonly isExc: boolean;
}

const PREVIEW_LIMIT = 4;
const SEVERITY_RANK: Record<FleetPositionRow["riskBand"], number> = {
  critical: 0,
  elevated: 1,
  caution: 2,
  nominal: 3,
  unassessed: 4,
};

function compareExceptions(a: FleetPositionRow, b: FleetPositionRow): number {
  return (
    SEVERITY_RANK[a.riskBand] - SEVERITY_RANK[b.riskBand] ||
    (b.gapBps ?? -1) - (a.gapBps ?? -1) ||
    (b.exitBase ?? -1) - (a.exitBase ?? -1)
  );
}

/** Count every exception in the snapshot, keeping only the four visible rows in order. */
export function selectExceptionPreview(entries: readonly IndexedFleetRow[]) {
  let exceptionTotal = 0;
  const queuePreview: FleetPositionRow[] = [];
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    if (!entry.isExc) continue;
    exceptionTotal += 1;

    // Insert after equal rows to preserve snapshot order, including at the cutoff.
    const row = entry.row;
    let index = queuePreview.length;
    while (index > 0 && compareExceptions(row, queuePreview[index - 1]!) < 0) index -= 1;
    if (index === PREVIEW_LIMIT) continue;
    if (queuePreview.length === PREVIEW_LIMIT) queuePreview.pop();
    queuePreview.splice(index, 0, row);
  }
  return { exceptionTotal, queuePreview };
}

/**
 * One snapshot and sort setting. Filter in snapshot order for locality and stable ties.
 * A new order starts with just the matches, so sorting or refreshing a narrow search
 * doesn't pay for a full sort. Any subset of that order is already sorted.
 */
export function createFleetOrder(
  entries: readonly IndexedFleetRow[],
  key: LedgerSortKey,
  direction: "asc" | "desc",
  labelCollator: Intl.Collator | null,
) {
  const dir = direction === "desc" ? -1 : 1;
  function compare(a: IndexedFleetRow, b: IndexedFleetRow): number {
    if (key === "label") {
      if (labelCollator) return dir * labelCollator.compare(a.row.label, b.row.label);
      if (a.labelLower !== b.labelLower) return a.labelLower < b.labelLower ? -dir : dir;
      if (a.row.label !== b.row.label) return a.row.label < b.row.label ? -dir : dir;
      return 0;
    }
    const aValue = a.row[key];
    const bValue = b.row[key];
    if (aValue == null || bValue == null) {
      return Number(aValue == null) - Number(bValue == null);
    }
    return dir * (aValue - bValue);
  }

  // Keep only the last membership and one sorted set of source indices. Never mutate
  // a returned array: useStableLedger may still be displaying it during inspection.
  const included = new Uint8Array(entries.length);
  let order: readonly number[] = [];
  let previous: readonly FleetPositionRow[] = [];

  return (matches: (entry: IndexedFleetRow) => boolean): readonly FleetPositionRow[] => {
    let changed = false;
    let count = 0;
    for (let i = 0; i < entries.length; i += 1) {
      const match = Number(matches(entries[i]!));
      if (included[i] !== match) changed = true;
      included[i] = match;
      count += match;
    }
    // Preserve the grid's rows and ID map even when the query text changes.
    if (!changed) return previous;

    let rows: FleetPositionRow[] = [];
    if (count > 0 && count <= order.length) {
      for (const index of order) {
        if (included[index]) rows.push(entries[index]!.row);
      }
    }
    if (rows.length !== count) {
      // The query grew or switched to rows outside the cached order.
      const sorted = entries.filter((_, i) => included[i]).sort(compare);
      order = sorted.map((entry) => entry.sourceIndex);
      rows = sorted.map((entry) => entry.row);
    }
    previous = rows;
    return rows;
  };
}
