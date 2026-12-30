import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { FleetPositionRow } from "@/lib/api/types";

export interface StableLedgerResult {
  readonly rows: readonly FleetPositionRow[];
  readonly pending: number;
}

/**
 * Pure Still Water row-order reconciliation:
 * - O(1) reference fast path when `sorted === frozenOrder`.
 * - Zero-allocation O(N) unchanged-order fast path when every `positionId` remains at the
 *   exact same index (financial values still update in place with zero Map/array allocation).
 * - Slow path (only when ranks actually move, disappear, or appear): freezes surviving rows
 *   in place, drops vanished rows immediately, and appends newcomers while counting moves.
 */
export function reconcileStableRows(
  sorted: readonly FleetPositionRow[],
  frozenOrder: readonly FleetPositionRow[] | null,
): StableLedgerResult {
  if (!frozenOrder || frozenOrder === sorted) {
    return { rows: sorted, pending: 0 };
  }

  const len = sorted.length;
  if (len === frozenOrder.length) {
    let sameOrder = true;
    for (let i = 0; i < len; i += 1) {
      if (sorted[i]!.positionId !== frozenOrder[i]!.positionId) {
        sameOrder = false;
        break;
      }
    }
    if (sameOrder) {
      return { rows: sorted, pending: 0 };
    }
  }

  const latest = new Map<string, FleetPositionRow>();
  for (let i = 0; i < len; i += 1) {
    const row = sorted[i]!;
    latest.set(row.positionId, row);
  }

  const pinned: FleetPositionRow[] = [];
  for (let i = 0; i < frozenOrder.length; i += 1) {
    const id = frozenOrder[i]!.positionId;
    const row = latest.get(id);
    if (row) {
      pinned.push(row);
      latest.delete(id);
    }
  }
  for (const extra of latest.values()) {
    pinned.push(extra);
  }

  let pending = 0;
  for (let i = 0; i < pinned.length; i += 1) {
    if (pinned[i] !== sorted[i]) {
      pending += 1;
    }
  }
  return { rows: pinned, pending };
}

// Freeze rank, never financial evidence. Rows that disappear must leave at
// once, and a deliberate sort or filter establishes a new inspection order.
//
// Ref-backed snapshot + zero-allocation unchanged-order fast path:
// - Pointer enter/leave and focus/blur mutate refs only (zero synchronous
//   useLayoutEffect setState double-renders on hover, focus, sort, or search).
// - React state updates ONLY when releasing a frozen order whose `pending > 0`.
const useInspection = function useInspection(sorted: readonly FleetPositionRow[], query: string) {
  const overRef = useRef(false);
  const focusedRef = useRef(false);
  const snapshotRef = useRef<{ query: string; order: readonly FleetPositionRow[] } | null>(null);
  const latestRef = useRef<{ sorted: readonly FleetPositionRow[]; query: string }>({
    sorted,
    query,
  });
  const pendingRef = useRef(0);
  const timerRef = useRef<number | null>(null);
  const [, setReleaseTick] = useState(0);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const scheduleRelease = useCallback(() => {
    clearTimer();
    if (overRef.current || focusedRef.current || snapshotRef.current === null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      if (overRef.current || focusedRef.current) return;
      const hadPending = pendingRef.current > 0;
      snapshotRef.current = null;
      if (hadPending) {
        setReleaseTick((n) => n + 1);
      }
    }, 800);
  }, [clearTimer]);

  const syncInspectionState = useCallback(() => {
    if (overRef.current || focusedRef.current) {
      clearTimer();
      const cur = latestRef.current;
      if (snapshotRef.current?.query !== cur.query) {
        snapshotRef.current = { query: cur.query, order: cur.sorted };
      }
    } else {
      scheduleRelease();
    }
  }, [clearTimer, scheduleRelease]);

  const setOver = useCallback(
    (next: boolean) => {
      if (overRef.current === next) return;
      overRef.current = next;
      syncInspectionState();
    },
    [syncInspectionState],
  );

  const setFocused = useCallback(
    (next: boolean) => {
      if (focusedRef.current === next) return;
      focusedRef.current = next;
      syncInspectionState();
    },
    [syncInspectionState],
  );

  const applyPending = useCallback(() => {
    clearTimer();
    const hadPending = pendingRef.current > 0;
    snapshotRef.current =
      overRef.current || focusedRef.current
        ? { query: latestRef.current.query, order: latestRef.current.sorted }
        : null;
    if (hadPending) {
      setReleaseTick((n) => n + 1);
    }
  }, [clearTimer]);

  useEffect(() => () => clearTimer(), [clearTimer]);

  return { latestRef, snapshotRef, overRef, focusedRef, pendingRef, setOver, setFocused, applyPending };
};

export function useStableLedger(sorted: readonly FleetPositionRow[], query: string) {
  // The handlers should only retain the refs, not the first sorted array.
  const { latestRef, snapshotRef, overRef, focusedRef, pendingRef, setOver, setFocused, applyPending } =
    useInspection(sorted, query);

  useLayoutEffect(() => {
    latestRef.current = { sorted, query };
    if ((overRef.current || focusedRef.current) && snapshotRef.current?.query !== query) {
      snapshotRef.current = { query, order: sorted };
    }
  }, [sorted, query, latestRef, snapshotRef, overRef, focusedRef]);

  const activeOrder =
    snapshotRef.current && snapshotRef.current.query === query ? snapshotRef.current.order : null;

  const { rows, pending } = useMemo(
    () => reconcileStableRows(sorted, activeOrder),
    [sorted, activeOrder],
  );

  useLayoutEffect(() => {
    pendingRef.current = pending;
  }, [pending, pendingRef]);

  return { rows, pending, setOver, setFocused, applyPending };
}
