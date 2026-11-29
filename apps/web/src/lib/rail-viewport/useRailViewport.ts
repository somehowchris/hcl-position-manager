"use client";

/**
 * `useRailViewport()` Seam Hook (SPEC-10 §2.1.1, GD-01).
 *
 * Wraps `createViewport` cleanly behind a single React hook providing pointer drag + inertia,
 * wheel zoom, multi-touch pinch zoom, keyboard `+/-`/`0`/Arrow navigation, `fitBounds`,
 * semantic zoom tier classification, and CSS transform string.
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createViewport,
  type ViewportBounds,
  type ViewportController,
  type ViewportOptions,
  type ViewportState,
} from "@/lib/rail-viewport/createViewport";

export type SemanticZoomTier = "metro" | "compact" | "full";

export function classifyZoomTier(zoom: number): SemanticZoomTier {
  if (zoom < 0.5) return "metro";
  if (zoom < 0.9) return "compact";
  return "full";
}

export interface UseRailViewportResult {
  readonly containerRef: React.RefObject<HTMLDivElement | null>;
  readonly state: ViewportState;
  readonly zoomPercent: number;
  readonly zoomTier: SemanticZoomTier;
  readonly transform: string;
  readonly isDragging: boolean;
  readonly zoomIn: () => void;
  readonly zoomOut: () => void;
  readonly reset: () => void;
  readonly panBy: (dx: number, dy: number) => void;
  readonly fitBounds: (bounds: ViewportBounds, padding?: number) => void;
  readonly bindContainer: {
    readonly onPointerDown: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onPointerMove: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onPointerUp: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onPointerCancel: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onWheel: (ev: React.WheelEvent<HTMLDivElement>) => void;
    readonly onKeyDown: (ev: React.KeyboardEvent<HTMLDivElement>) => void;
  };
}

export function useRailViewport(options: ViewportOptions = {}): UseRailViewportResult {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const controllerRef = useRef<ViewportController | null>(null);

  if (!controllerRef.current) {
    controllerRef.current = createViewport(options);
  }

  const [state, setState] = useState<ViewportState>(() =>
    controllerRef.current ? controllerRef.current.getState() : { x: 24, y: 24, zoom: 1 },
  );
  const [isDragging, setIsDragging] = useState(false);

  const pointersRef = useRef<Map<number, { x: number; y: number }>>(new Map());
  const dragVelocityRef = useRef<{ vx: number; vy: number }>({ vx: 0, vy: 0 });
  const lastPinchDistRef = useRef<number | null>(null);

  useEffect(() => {
    const ctrl = controllerRef.current;
    if (!ctrl) return;
    const unsub = ctrl.subscribe((detail) => {
      setState(detail.state);
    });
    return () => {
      unsub();
      ctrl.destroy();
    };
  }, []);

  const getContainerCenter = useCallback(() => {
    const el = containerRef.current;
    if (!el) return { x: 420, y: 240 };
    const rect = el.getBoundingClientRect();
    return { x: rect.width / 2, y: rect.height / 2 };
  }, []);

  const zoomIn = useCallback(() => {
    controllerRef.current?.zoomIn(getContainerCenter(), "keyboard");
  }, [getContainerCenter]);

  const zoomOut = useCallback(() => {
    controllerRef.current?.zoomOut(getContainerCenter(), "keyboard");
  }, [getContainerCenter]);

  const reset = useCallback(() => {
    controllerRef.current?.reset("keyboard");
  }, []);

  const panBy = useCallback((dx: number, dy: number) => {
    controllerRef.current?.panBy(dx, dy, "keyboard");
  }, []);

  const fitBounds = useCallback((bounds: ViewportBounds, padding = 36) => {
    const el = containerRef.current;
    const width = el ? Math.max(320, el.clientWidth) : 960;
    const height = el ? Math.max(320, el.clientHeight) : 520;
    controllerRef.current?.fitBounds(bounds, { width, height }, padding, "programmatic");
  }, []);

  const onPointerDown = useCallback((ev: React.PointerEvent<HTMLDivElement>) => {
    // Allow interactive buttons inside nodes to receive normal clicks without hijacking drag
    if ((ev.target as HTMLElement).closest("button, a, input, select")) {
      return;
    }
    controllerRef.current?.stopMomentum();
    ev.currentTarget.setPointerCapture(ev.pointerId);
    pointersRef.current.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
    dragVelocityRef.current = { vx: 0, vy: 0 };
    if (pointersRef.current.size === 1) {
      setIsDragging(true);
    } else if (pointersRef.current.size === 2) {
      const pts = Array.from(pointersRef.current.values());
      const p0 = pts[0];
      const p1 = pts[1];
      if (p0 && p1) {
        lastPinchDistRef.current = Math.hypot(p1.x - p0.x, p1.y - p0.y);
      }
    }
  }, []);

  const onPointerMove = useCallback((ev: React.PointerEvent<HTMLDivElement>) => {
    const prev = pointersRef.current.get(ev.pointerId);
    if (!prev) return;
    const next = { x: ev.clientX, y: ev.clientY };
    pointersRef.current.set(ev.pointerId, next);

    if (pointersRef.current.size === 1) {
      const dx = next.x - prev.x;
      const dy = next.y - prev.y;
      dragVelocityRef.current = { vx: dx, vy: dy };
      controllerRef.current?.panBy(dx, dy, ev.pointerType === "touch" ? "touch" : "mouse");
    } else if (pointersRef.current.size === 2) {
      const pts = Array.from(pointersRef.current.values());
      const p0 = pts[0];
      const p1 = pts[1];
      const rect = containerRef.current?.getBoundingClientRect();
      if (p0 && p1 && rect) {
        const dist = Math.hypot(p1.x - p0.x, p1.y - p0.y);
        if (lastPinchDistRef.current && lastPinchDistRef.current > 0) {
          const factor = dist / lastPinchDistRef.current;
          const midX = (p0.x + p1.x) / 2 - rect.left;
          const midY = (p0.y + p1.y) / 2 - rect.top;
          const curZoom = controllerRef.current?.getState().zoom ?? 1;
          controllerRef.current?.zoomAt(curZoom * factor, midX, midY, "touch");
        }
        lastPinchDistRef.current = dist;
      }
    }
  }, []);

  const endPointer = useCallback((ev: React.PointerEvent<HTMLDivElement>) => {
    if (!pointersRef.current.has(ev.pointerId)) return;
    pointersRef.current.delete(ev.pointerId);
    if (pointersRef.current.size < 2) {
      lastPinchDistRef.current = null;
    }
    if (pointersRef.current.size === 0) {
      setIsDragging(false);
      const { vx, vy } = dragVelocityRef.current;
      controllerRef.current?.startMomentum(vx, vy);
    }
  }, []);

  const onWheel = useCallback((ev: React.WheelEvent<HTMLDivElement>) => {
    if (!ev.ctrlKey && !ev.metaKey && Math.abs(ev.deltaY) < 4 && Math.abs(ev.deltaX) < 4) {
      return;
    }
    ev.preventDefault();
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const focalX = ev.clientX - rect.left;
    const focalY = ev.clientY - rect.top;
    const curZoom = controllerRef.current?.getState().zoom ?? 1;
    const scale = ev.deltaY < 0 ? 1.1 : 1 / 1.1;
    controllerRef.current?.zoomAt(curZoom * scale, focalX, focalY, "wheel");
  }, []);

  const onKeyDown = useCallback(
    (ev: React.KeyboardEvent<HTMLDivElement>) => {
      const step = 48;
      if (ev.key === "+" || ev.key === "=") {
        ev.preventDefault();
        zoomIn();
      } else if (ev.key === "-" || ev.key === "_") {
        ev.preventDefault();
        zoomOut();
      } else if (ev.key === "0") {
        ev.preventDefault();
        reset();
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        panBy(step, 0);
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault();
        panBy(-step, 0);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        panBy(0, step);
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        panBy(0, -step);
      }
    },
    [zoomIn, zoomOut, reset, panBy],
  );

  const transform = useMemo(() => {
    const z = state.zoom.toFixed(4);
    return `matrix(${z}, 0, 0, ${z}, ${state.x.toFixed(2)}, ${state.y.toFixed(2)})`;
  }, [state]);

  return {
    containerRef,
    state,
    zoomPercent: Math.round(state.zoom * 100),
    zoomTier: classifyZoomTier(state.zoom),
    transform,
    isDragging,
    zoomIn,
    zoomOut,
    reset,
    panBy,
    fitBounds,
    bindContainer: {
      onPointerDown,
      onPointerMove,
      onPointerUp: endPointer,
      onPointerCancel: endPointer,
      onWheel,
      onKeyDown,
    },
  };
}
