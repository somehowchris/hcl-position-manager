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
 * One snapshot and sort column. Filter in snapshot order for locality and stable ties.
 * A new order starts with just the matches, so sorting or refreshing a narrow search
 * doesn't pay for a full sort. Any subset of that order is already sorted.
 */
export function createFleetOrder(
  entries: readonly IndexedFleetRow[],
  key: LedgerSortKey,
  direction: "asc" | "desc",
  labelCollator: Intl.Collator | null,
) {
  let dir = direction === "desc" ? -1 : 1;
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

  // Reverse groups, preserving snapshot order within ties. The comparator
  // also recognises distinct spellings that collate to the same label.
  function reverseLabels(indices: readonly number[]): readonly number[] {
    const reversed: number[] = [];
    let end = indices.length;
    while (end > 0) {
      let start = end - 1;
      const last = entries[indices[start]!]!;
      while (start > 0 && compare(entries[indices[start - 1]!]!, last) === 0) start--;
      for (let i = start; i < end; i++) reversed.push(indices[i]!);
      end = start;
    }
    return reversed;
  }

  // Keep only the last membership and at most two directions for one order. Never mutate
  // a returned array: useStableLedger may still be displaying it during inspection.
  const included = new Uint8Array(entries.length);
  let order: readonly number[] = [];
  let opposite: readonly number[] | undefined;
  let previous: readonly FleetPositionRow[] = [];

  return (
    matches: (entry: IndexedFleetRow) => boolean,
    requestedDirection = direction,
  ): readonly FleetPositionRow[] => {
    const nextDir = requestedDirection === "desc" ? -1 : 1;
    let changed = nextDir !== dir;
    let count = 0;
    for (let i = 0; i < entries.length; i += 1) {
      const match = Number(matches(entries[i]!));
      if (included[i] !== match) changed = true;
      included[i] = match;
      count += match;
    }
    // Preserve the grid's rows and ID map even when the query text changes.
    if (!changed) return previous;

    if (nextDir !== dir) {
      dir = nextDir;
      if (key === "label" && count === order.length) {
        const prior = order;
        order = opposite ?? reverseLabels(prior);
        opposite = prior;
      } else {
        // Keep the normal filtered sort for numeric columns and narrow matches.
        order = [];
        opposite = undefined;
      }
    }

    let rows: FleetPositionRow[] = [];
    if (count > 0 && count <= order.length) {
      for (const index of order) {
        if (included[index]) rows.push(entries[index]!.row);
      }
    }
    if (rows.length !== count) {
      // The query grew or switched to rows outside the cached order.
      const sorted = entries.filter((_, i) => included[i]).sort(compare);
      opposite = undefined;
      order = sorted.map((entry) => entry.sourceIndex);
      rows = sorted.map((entry) => entry.row);
    }
    // Inspection may still hold the old rows, but this selector can no longer reuse their index.
    rowIndexes.delete(previous);
    previous = rows;
    return rows;
  };
}

// Switching columns resets the direction to descending. Keep the current
// and previous column only, scoped to one indexed snapshot and collator.
export function createFleetColumnOrders(
  entries: readonly IndexedFleetRow[],
  labelCollator: Intl.Collator | null,
) {
  type Column = { key: LedgerSortKey; select: ReturnType<typeof createFleetOrder> };
  let current: Column | undefined;
  let previous: Column | undefined;
  return (key: LedgerSortKey) => {
    if (current?.key === key) return current.select;
    const next = previous?.key === key
      ? previous
      : { key, select: createFleetOrder(entries, key, "desc", labelCollator) };
    previous = current;
    current = next;
    return next.select;
  };
}

// The ordering and inspection helpers never mutate returned arrays.
// A discarded order must not be kept alive by its selection index.
const rowIndexes = new WeakMap<readonly FleetPositionRow[], ReadonlyMap<string, number>>();

export function fleetRowIndex(rows: readonly FleetPositionRow[]): ReadonlyMap<string, number> {
  const previous = rowIndexes.get(rows);
  if (previous) return previous;
  const map = new Map<string, number>();
  for (let i = 0; i < rows.length; i += 1) map.set(rows[i]!.positionId, i);
  rowIndexes.set(rows, map);
  return map;
}
