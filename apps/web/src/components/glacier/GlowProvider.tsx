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
  useState,
} from "react";

export type GlowClaimKind =
  | "armed-sign"
  | "live-node"
  | "now-marker"
  | "active-selection";

const GLOW_PRIORITY: Record<GlowClaimKind, number> = {
  "armed-sign": 4,
  "live-node": 3,
  "now-marker": 2,
  "active-selection": 1,
};

interface GlowClaim {
  readonly id: string;
  readonly kind: GlowClaimKind;
}

interface GlowContextValue {
  readonly winnerId: string | null;
  readonly register: (id: string, kind: GlowClaimKind) => void;
  readonly unregister: (id: string) => void;
}

const GlowContext = createContext<GlowContextValue | null>(null);

export function GlowProvider({ children }: { readonly children: React.ReactNode }) {
  const [claims, setClaims] = useState<readonly GlowClaim[]>([]);

  const register = useCallback((id: string, kind: GlowClaimKind) => {
    setClaims((prev) => {
      const existing = prev.find((c) => c.id === id);
      if (existing && existing.kind === kind) return prev;
      const filtered = prev.filter((c) => c.id !== id);
      return [...filtered, { id, kind }];
    });
  }, []);

  const unregister = useCallback((id: string) => {
    setClaims((prev) => {
      if (!prev.some((c) => c.id === id)) return prev;
      return prev.filter((c) => c.id !== id);
    });
  }, []);

  const winnerId = useMemo(() => {
    let best: GlowClaim | null = null;
    for (const c of claims) {
      if (!best || GLOW_PRIORITY[c.kind] > GLOW_PRIORITY[best.kind]) {
        best = c;
      }
    }
    return best?.id ?? null;
  }, [claims]);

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
