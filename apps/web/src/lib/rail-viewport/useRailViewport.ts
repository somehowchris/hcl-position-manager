"use client";

/**
 * `useRailViewport()` Seam Hook (SPEC-10 §2.1.1, GD-01).
 *
 * The map owns mouse dragging and horizontal touch dragging. Page scrolling and
 * browser pinch zoom retain their native behavior.
 *
 * When a consumer attaches `worldRef` to the transformed world container, active
 * pan gestures update the element directly via GPU-composited
 * `translate3d(...) scale(...)` coalesced on `requestAnimationFrame` — triggering
 * 0 React re-renders and 0 layout passes per drag frame. React state only syncs
 * when zoom changes (for zoom readout / semantic zoom tiers). Consumers that omit
 * `worldRef` continue to receive reactive `state` / `transform` updates.
 */

import React, {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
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

export function formatViewportTransform(state: ViewportState): string {
  return `translate3d(${state.x.toFixed(2)}px, ${state.y.toFixed(2)}px, 0) scale(${state.zoom.toFixed(4)})`;
}

export interface UseRailViewportOptions extends ViewportOptions {
  /**
   * Optional imperative frame callback invoked whenever the live GPU transform
   * updates (coalesced via `requestAnimationFrame` during pointer drag, immediate
   * on gesture end / zoom / programmatic moves). On resize the same callback
   * receives the new stage width, avoiding layout reads during a drag.
   */
  readonly onLiveTransform?: (state: ViewportState, resizedWidth?: number) => void;
  /**
   * Optional callback invoked once a drag gesture ends or a non-drag viewport
   * transition settles (zoom, reset, fitBounds, revealBounds, keyboard pan).
   * Ideal for deferred secondary overlay alignment (e.g. SVG bundle labels)
   * without touching the SVG DOM during active drag frames.
   */
  readonly onTransformSettle?: (state: ViewportState) => void;
}

export interface UseRailViewportResult {
  readonly containerRef: React.RefObject<HTMLDivElement | null>;
  /**
   * Attach to the transformed world container to enable zero-re-render GPU
   * composited pan/zoom via `translate3d(...) scale(...)`.
   */
  readonly worldRef: (node: HTMLDivElement | null) => void;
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

export function useRailViewport(options: UseRailViewportOptions = {}): UseRailViewportResult {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const worldNodeRef = useRef<HTMLDivElement | null>(null);
  const containerSizeRef = useRef<{ width: number; height: number } | null>(null);
  const containerResizeObserverRef = useRef<ResizeObserver | null>(null);
  const controllerRef = useRef<ViewportController | null>(null);
  const onLiveTransformRef = useRef(options.onLiveTransform);
  onLiveTransformRef.current = options.onLiveTransform;
  const onTransformSettleRef = useRef(options.onTransformSettle);
  onTransformSettleRef.current = options.onTransformSettle;

  if (!controllerRef.current) {
    controllerRef.current = createViewport(options);
  }

  const [state, setState] = useState<ViewportState>(() =>
    controllerRef.current ? controllerRef.current.getState() : { x: 24, y: 24, zoom: 1 },
  );
  const [isDragging, setIsDragging] = useState(false);

  const lastReactZoomRef = useRef(state.zoom);
  const liveRafRef = useRef<number | null>(null);
  const toggledGrabClassRef = useRef(false);
  const pointer = useRef<{ id: number; x: number; y: number; dragging: boolean } | null>(null);

  const readContainerSize = useCallback((): { readonly width: number; readonly height: number } | null => {
    const cached = containerSizeRef.current;
    if (cached && cached.width > 0 && cached.height > 0) {
      return cached;
    }
    const container = containerRef.current;
    if (!container) return null;
    const width = container.clientWidth;
    const height = container.clientHeight;
    if (width > 0 && height > 0) {
      containerSizeRef.current = { width, height };
      return containerSizeRef.current;
    }
    return { width, height };
  }, []);

  const applyLiveTransform = useCallback(() => {
    if (liveRafRef.current !== null && typeof cancelAnimationFrame !== "undefined") {
      cancelAnimationFrame(liveRafRef.current);
      liveRafRef.current = null;
    }
    const ctrl = controllerRef.current;
    const world = worldNodeRef.current;
    if (!ctrl || !world) return;
    const cur = ctrl.getState();
    world.style.transform = formatViewportTransform(cur);
    onLiveTransformRef.current?.(cur);
  }, []);

  const scheduleLiveTransform = useCallback(() => {
    if (liveRafRef.current !== null) return;
    if (typeof requestAnimationFrame === "undefined") {
      applyLiveTransform();
      return;
    }
    liveRafRef.current = requestAnimationFrame(() => {
      liveRafRef.current = null;
      const ctrl = controllerRef.current;
      const world = worldNodeRef.current;
      if (!ctrl || !world) return;
      const cur = ctrl.getState();
      world.style.transform = formatViewportTransform(cur);
      onLiveTransformRef.current?.(cur);
    });
  }, [applyLiveTransform]);

  const worldRef = useCallback((node: HTMLDivElement | null) => {
    worldNodeRef.current = node;
    if (containerResizeObserverRef.current) {
      containerResizeObserverRef.current.disconnect();
      containerResizeObserverRef.current = null;
    }
    containerSizeRef.current = null;
    if (node) {
      const container = containerRef.current ?? node.parentElement;
      if (container && typeof ResizeObserver !== "undefined") {
        const ro = new ResizeObserver((entries) => {
          const entry = entries[0];
          if (!entry) return;
          const w = Math.round(entry.contentRect.width);
          const h = Math.round(entry.contentRect.height);
          if (w > 0 && h > 0) {
            containerSizeRef.current = { width: w, height: h };
            if (controllerRef.current) {
              onLiveTransformRef.current?.(controllerRef.current.getState(), w);
            }
          }
        });
        ro.observe(container);
        containerResizeObserverRef.current = ro;
      }
      if (controllerRef.current) {
        const cur = controllerRef.current.getState();
        node.style.transform = formatViewportTransform(cur);
        onLiveTransformRef.current?.(cur);
        onTransformSettleRef.current?.(cur);
      }
    }
  }, []);

  useEffect(() => {
    const ctrl = controllerRef.current;
    if (!ctrl) return;
    const unsub = ctrl.subscribe((detail) => {
      if (worldNodeRef.current) {
        if (pointer.current?.dragging) {
          scheduleLiveTransform();
        } else {
          applyLiveTransform();
          onTransformSettleRef.current?.(detail.state);
        }
        if (detail.state.zoom !== lastReactZoomRef.current) {
          lastReactZoomRef.current = detail.state.zoom;
          setState(detail.state);
        }
      } else {
        lastReactZoomRef.current = detail.state.zoom;
        setState(detail.state);
      }
    });
    return () => {
      unsub();
      if (liveRafRef.current !== null && typeof cancelAnimationFrame !== "undefined") {
        cancelAnimationFrame(liveRafRef.current);
        liveRafRef.current = null;
      }
      if (containerResizeObserverRef.current) {
        containerResizeObserverRef.current.disconnect();
        containerResizeObserverRef.current = null;
      }
      ctrl.destroy();
    };
  }, [applyLiveTransform, scheduleLiveTransform]);

  // Keep live DOM transform & drag chrome in sync whenever React commits a zoom/mount update.
  useLayoutEffect(() => {
    const ctrl = controllerRef.current;
    const world = worldNodeRef.current;
    if (ctrl && world) {
      const cur = ctrl.getState();
      world.style.transform = formatViewportTransform(cur);
      onLiveTransformRef.current?.(cur);
      if (!pointer.current?.dragging) {
        onTransformSettleRef.current?.(cur);
      }
    }
    if (pointer.current?.dragging && world && containerRef.current) {
      containerRef.current.dataset.dragging = "true";
      if (toggledGrabClassRef.current) {
        containerRef.current.classList.remove("cursor-grab");
        containerRef.current.classList.add("cursor-grabbing");
      }
    }
  }, [state]);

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
    const size = readContainerSize();
    const width = size ? size.width : 960;
    const height = size ? size.height : 520;
    controllerRef.current?.fitBounds(bounds, { width, height }, padding, "programmatic");
  }, [readContainerSize]);

  const revealBounds = useCallback((bounds: ViewportBounds, padding = 12) => {
    const size = readContainerSize();
    const controller = controllerRef.current;
    if (!size || !controller) return;

    const { x, y, zoom } = controller.getState();
    const dx = revealOffset(x + bounds.minX * zoom, x + bounds.maxX * zoom, size.width, padding);
    const dy = revealOffset(y + bounds.minY * zoom, y + bounds.maxY * zoom, size.height, padding);
    if (dx === 0 && dy === 0) return;

    controller.stopMomentum();
    controller.setState({ x: x + dx, y: y + dy }, "reveal", "programmatic");
  }, [readContainerSize]);

  const cancelGesture = useCallback(() => {
    const active = pointer.current;
    const wasDragging = Boolean(active?.dragging);
    pointer.current = null;

    if (worldNodeRef.current) {
      if (wasDragging) {
        applyLiveTransform();
        if (controllerRef.current) {
          onTransformSettleRef.current?.(controllerRef.current.getState());
        }
      }
      const container = containerRef.current;
      if (container) {
        if (wasDragging) {
          container.dataset.dragging = "false";
        }
        if (toggledGrabClassRef.current) {
          container.classList.remove("cursor-grabbing");
          container.classList.add("cursor-grab");
          toggledGrabClassRef.current = false;
        }
        if (active && container.hasPointerCapture(active.id)) {
          container.releasePointerCapture(active.id);
        }
      }
    } else {
      setIsDragging(false);
      const container = containerRef.current;
      if (active && container?.hasPointerCapture(active.id)) {
        container.releasePointerCapture(active.id);
      }
    }
  }, [applyLiveTransform]);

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
      if (worldNodeRef.current) {
        const container = containerRef.current;
        if (container) {
          container.dataset.dragging = "true";
          if (container.classList.contains("cursor-grab")) {
            container.classList.remove("cursor-grab");
            container.classList.add("cursor-grabbing");
            toggledGrabClassRef.current = true;
          }
        }
      } else {
        setIsDragging(true);
      }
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

  const transform = useMemo(() => formatViewportTransform(state), [state]);

  return {
    containerRef,
    worldRef,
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
