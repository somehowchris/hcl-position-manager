"use client";

/**
 * `useRailViewport()` Seam Hook (SPEC-10 §2.1.1, GD-01).
 *
 * The map owns mouse dragging and horizontal touch dragging. Page scrolling and
 * browser pinch zoom retain their native behavior.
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
  readonly revealBounds: (bounds: ViewportBounds, padding?: number) => void;
  readonly cancelGesture: () => void;
  readonly bindContainer: {
    readonly onPointerDown: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onPointerMove: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onPointerUp: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onPointerCancel: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onLostPointerCapture: (ev: React.PointerEvent<HTMLDivElement>) => void;
    readonly onBlur: (ev: React.FocusEvent<HTMLDivElement>) => void;
    readonly onKeyDown: (ev: React.KeyboardEvent<HTMLDivElement>) => void;
  };
}

function revealOffset(start: number, end: number, size: number, padding: number): number {
  if (end - start > size - 2 * padding) return (size - start - end) / 2;
  if (start < padding) return padding - start;
  if (end > size - padding) return size - padding - end;
  return 0;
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

  const pointer = useRef<{ id: number; x: number; y: number; dragging: boolean } | null>(null);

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
    const width = el ? el.clientWidth : 960;
    const height = el ? el.clientHeight : 520;
    controllerRef.current?.fitBounds(bounds, { width, height }, padding, "programmatic");
  }, []);

  const revealBounds = useCallback((bounds: ViewportBounds, padding = 12) => {
    const container = containerRef.current;
    const controller = controllerRef.current;
    if (!container || !controller) return;

    const { x, y, zoom } = controller.getState();
    const dx = revealOffset(x + bounds.minX * zoom, x + bounds.maxX * zoom, container.clientWidth, padding);
    const dy = revealOffset(y + bounds.minY * zoom, y + bounds.maxY * zoom, container.clientHeight, padding);

    controller.stopMomentum();
    controller.setState({ x: x + dx, y: y + dy }, "reveal", "programmatic");
  }, []);

  const cancelGesture = useCallback(() => {
    const active = pointer.current;
    pointer.current = null;
    setIsDragging(false);
    const container = containerRef.current;
    if (active && container?.hasPointerCapture(active.id)) {
      container.releasePointerCapture(active.id);
    }
  }, []);

  useEffect(() => {
    window.addEventListener("blur", cancelGesture);
    return () => window.removeEventListener("blur", cancelGesture);
  }, [cancelGesture]);

  const onPointerDown = useCallback((ev: React.PointerEvent<HTMLDivElement>) => {
    if (
      pointer.current ||
      !ev.isPrimary ||
      ev.button !== 0 ||
      (ev.target instanceof Element && ev.target.closest("button, a, input, select"))
    ) return;

    controllerRef.current?.stopMomentum();
    ev.currentTarget.setPointerCapture(ev.pointerId);
    pointer.current = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, dragging: false };
  }, []);

  const onPointerMove = useCallback((ev: React.PointerEvent<HTMLDivElement>) => {
    const active = pointer.current;
    if (!active || active.id !== ev.pointerId) return;

    const dx = ev.clientX - active.x;
    const isTouch = ev.pointerType === "touch";
    const dy = ev.clientY - active.y;
    if (!active.dragging) {
      const distance = isTouch ? Math.abs(dx) : Math.hypot(dx, dy);
      if (distance < 6 || (isTouch && Math.abs(dy) >= Math.abs(dx))) return;
      active.dragging = true;
      setIsDragging(true);
    }

    controllerRef.current?.panBy(dx, isTouch ? 0 : dy, isTouch ? "touch" : "mouse");
    active.x = ev.clientX;
    active.y = ev.clientY;
  }, []);

  const endPointer = useCallback((ev: React.PointerEvent<HTMLDivElement>) => {
    if (pointer.current?.id === ev.pointerId) cancelGesture();
  }, [cancelGesture]);

  const onBlur = useCallback((ev: React.FocusEvent<HTMLDivElement>) => {
    if (pointer.current && !ev.currentTarget.contains(ev.relatedTarget)) {
      cancelGesture();
    }
  }, [cancelGesture]);

  const onKeyDown = useCallback(
    (ev: React.KeyboardEvent<HTMLDivElement>) => {
      if (ev.key === "Escape" && pointer.current) {
        cancelGesture();
        return;
      }
      if (ev.target !== ev.currentTarget) return;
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
    [cancelGesture, zoomIn, zoomOut, reset, panBy],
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
    revealBounds,
    cancelGesture,
    bindContainer: {
      onPointerDown,
      onPointerMove,
      onPointerUp: endPointer,
      onPointerCancel: endPointer,
      onLostPointerCapture: endPointer,
      onBlur,
      onKeyDown,
    },
  };
}
