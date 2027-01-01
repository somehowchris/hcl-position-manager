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
 * Distinct positions can share a pool label. Sort a representative of each
 * spelling and emit its positions in snapshot order. Bound the number of
 * buckets so mostly unique labels fall back to the normal sort early.
 */
function groupLabelOrder(
  entries: readonly IndexedFleetRow[],
  included: Uint8Array,
  count: number,
  compare: (a: IndexedFleetRow, b: IndexedFleetRow) => number,
) {
  const limit = Math.min(1024, Math.floor(count / 8));
  const groups = new Map<string, IndexedFleetRow[]>();
  for (let i = 0; i < entries.length; i++) {
    if (!included[i]) continue;
    const entry = entries[i]!;
    const group = groups.get(entry.row.label);
    if (group) group.push(entry);
    else {
      if (groups.size === limit) return null;
      groups.set(entry.row.label, [entry]);
    }
  }
  const ordered = Array.from(groups.values()).sort((a, b) => compare(a[0]!, b[0]!));
  // Different spellings can collate equally. Only the ordinary stable sort
  // can emit their interleaved ties without merging groups.
  for (let i = 1; i < ordered.length; i++) {
    if (compare(ordered[i - 1]![0]!, ordered[i]![0]!) === 0) return null;
  }
  const order: number[] = [];
  const rows: FleetPositionRow[] = [];
  order.length = count;
  rows.length = count;
  let at = 0;
  for (const group of ordered) {
    for (const entry of group) {
      order[at] = entry.sourceIndex;
      rows[at++] = entry.row;
    }
  }
  return { order, rows };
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
      opposite = undefined;
      const grouped = key === "label" && labelCollator && count >= 2048
        ? groupLabelOrder(entries, included, count, compare)
        : null;
      if (grouped) {
        order = grouped.order;
        rows = grouped.rows;
      } else {
        const sorted = entries.filter((_, i) => included[i]).sort(compare);
        order = sorted.map((entry) => entry.sourceIndex);
        rows = sorted.map((entry) => entry.row);
      }
    }
    previous = rows;
    return rows;
  };
}
