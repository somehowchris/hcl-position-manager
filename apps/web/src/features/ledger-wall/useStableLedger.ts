import { useEffect, useLayoutEffect, useMemo, useState } from "react";
import type { FleetPositionRow } from "@/lib/api/types";

// Freeze rank, never financial evidence. Rows that disappear must leave at
// once, and a deliberate sort or filter establishes a new inspection order.
export function useStableLedger(sorted: readonly FleetPositionRow[], query: string) {
  const [over, setOver] = useState(false);
  const [focused, setFocused] = useState(false);
  const [snapshot, setSnapshot] = useState<{ query: string; ids: string[] } | null>(null);
  const inspecting = over || focused;

  useLayoutEffect(() => {
    if (inspecting && snapshot?.query !== query) {
      setSnapshot({ query, ids: sorted.map(row => row.positionId) });
    }
  }, [inspecting, query, sorted, snapshot]);
  useEffect(() => {
    if (inspecting || !snapshot) return;
    const timer = window.setTimeout(() => setSnapshot(null), 800);
    return () => window.clearTimeout(timer);
  }, [inspecting, snapshot]);

  const rows = useMemo(() => {
    if (snapshot?.query !== query) return sorted;
    const latest = new Map(sorted.map(row => [row.positionId, row]));
    const pinned: FleetPositionRow[] = [];
    for (const id of snapshot.ids) {
      const row = latest.get(id);
      if (row) pinned.push(row);
      latest.delete(id);
    }
    return pinned.concat([...latest.values()]);
  }, [sorted, snapshot, query]);

  const pending = rows === sorted ? 0 : rows.reduce((count, row, i) => count + Number(row !== sorted[i]), 0);
  return { rows, pending, setOver, setFocused };
}
