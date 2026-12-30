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

  // Appending plain text to an unfiltered search cannot add matches. Keep
  // only a small set of those matches, already in display order.
  const sparseLimit = 1024;
  let sparse: IndexedFleetRow[] | null = null;
  let prefix = "";
  return (
    matches: (entry: IndexedFleetRow) => boolean,
    plainText = "",
  ): readonly FleetPositionRow[] => {
    const narrow = sparse !== null && prefix !== "" && plainText.startsWith(prefix);
    prefix = plainText;
    if (sparse !== null && narrow) {
      const kept = sparse.filter((entry) => {
        if (matches(entry)) return true;
        included[entry.sourceIndex] = 0;
        return false;
      });
      if (kept.length !== sparse.length) {
        sparse = kept;
        previous = kept.map((entry) => entry.row);
      }
      return previous;
    }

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

    sparse = plainText && count <= sparseLimit ? [] : null;
    let rows: FleetPositionRow[] = [];
    if (count > 0 && count <= order.length) {
      for (const index of order) {
        if (included[index]) {
          const entry = entries[index]!;
          rows.push(entry.row);
          sparse?.push(entry);
        }
      }
    }
    if (rows.length !== count) {
      // The query grew or switched to rows outside the cached order.
      const sorted = entries.filter((_, i) => included[i]).sort(compare);
      order = sorted.map((entry) => entry.sourceIndex);
      rows = sorted.map((entry) => entry.row);
      if (sparse) sparse = sorted;
    }
    previous = rows;
    return rows;
  };
}
