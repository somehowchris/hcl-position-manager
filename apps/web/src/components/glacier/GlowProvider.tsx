"use client";

/**
 * Cherenkov Protocol Deterministic Single-Glow Arbitration (SPEC-10 §4.1 / SPEC-11 B5).
 *
 * Strict priority order:
 *   1. `armed-sign`       (priority 4 — clean ready-to-sign CTA)
 *   2. `live-node`        (priority 3 — actively simulating or executing DAG node / Pearl Chain step)
 *   3. `now-marker`       (priority 2 — current time marker on timeline)
 *   4. `active-selection` (priority 1 — selected node or row)
 *
 * Guarantees `count([data-glow="true"]) <= 1` per viewport by construction.
 * Non-winning active claimants render a calm static `1.5px solid var(--signal-ink)` stroke.
 */

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

export type GlowClaimKind =
  | "armed-sign"
  | "live-node"
  | "now-marker"
  | "active-selection";

const PRIORITY_ORDER: readonly GlowClaimKind[] = [
  "armed-sign",
  "live-node",
  "now-marker",
  "active-selection",
];

/**
 * O(1) deterministic single-glow arbitrator backed by a `Map<id, kind>` and 4 insertion-ordered
 * priority `Set` buckets (strict priority order, FIFO registration tie-breaking within each tier).
 */
export class GlowArbitrator {
  private readonly kinds = new Map<string, GlowClaimKind>();
  private readonly buckets: Record<GlowClaimKind, Set<string>> = {
    "armed-sign": new Set<string>(),
    "live-node": new Set<string>(),
    "now-marker": new Set<string>(),
    "active-selection": new Set<string>(),
  };
  private currentWinner: string | null = null;

  get winnerId(): string | null {
    return this.currentWinner;
  }

  register(id: string, kind: GlowClaimKind): string | null {
    const prevKind = this.kinds.get(id);
    if (prevKind === kind) return this.currentWinner;
    if (prevKind !== undefined) {
      this.buckets[prevKind].delete(id);
    }
    this.kinds.set(id, kind);
    this.buckets[kind].add(id);
    this.recomputeWinner();
    return this.currentWinner;
  }

  unregister(id: string): string | null {
    const prevKind = this.kinds.get(id);
    if (prevKind === undefined) return this.currentWinner;
    this.kinds.delete(id);
    this.buckets[prevKind].delete(id);
    this.recomputeWinner();
    return this.currentWinner;
  }

  private recomputeWinner(): void {
    for (let i = 0; i < PRIORITY_ORDER.length; i += 1) {
      const bucket = this.buckets[PRIORITY_ORDER[i]!];
      if (bucket.size > 0) {
        const first = bucket.values().next().value;
        this.currentWinner = first ?? null;
        return;
      }
    }
    this.currentWinner = null;
  }
}

interface GlowContextValue {
  readonly winnerId: string | null;
  readonly register: (id: string, kind: GlowClaimKind) => void;
  readonly unregister: (id: string) => void;
}

const GlowContext = createContext<GlowContextValue | null>(null);

export function GlowProvider({ children }: { readonly children: React.ReactNode }) {
  const arbitratorRef = useRef<GlowArbitrator | null>(null);
  if (arbitratorRef.current === null) {
    arbitratorRef.current = new GlowArbitrator();
  }
  const [winnerId, setWinnerId] = useState<string | null>(null);

  const register = useCallback((id: string, kind: GlowClaimKind) => {
    const next = arbitratorRef.current!.register(id, kind);
    setWinnerId((prev) => (prev === next ? prev : next));
  }, []);

  const unregister = useCallback((id: string) => {
    const next = arbitratorRef.current!.unregister(id);
    setWinnerId((prev) => (prev === next ? prev : next));
  }, []);

  const value = useMemo<GlowContextValue>(
    () => ({ winnerId, register, unregister }),
    [winnerId, register, unregister],
  );

  return <GlowContext.Provider value={value}>{children}</GlowContext.Provider>;
}

export function useGlowClaim(
  id: string,
  kind: GlowClaimKind,
  active: boolean,
): { readonly isGlowing: boolean } {
  const ctx = useContext(GlowContext);

  useEffect(() => {
    if (!ctx) return;
    if (active) {
      ctx.register(id, kind);
      return () => ctx.unregister(id);
    }
    ctx.unregister(id);
    return undefined;
  }, [ctx, id, kind, active]);

  return {
    isGlowing: Boolean(ctx && active && ctx.winnerId === id),
  };
}
