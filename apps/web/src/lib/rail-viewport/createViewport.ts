/**
 * Internalized `ui-sdk.dev` `createViewport` Primitive (SPEC-10 §2.1.1, GD-01).
 *
 * Clean, zero-dependency 2D camera viewport controller supporting:
 * - Pointer drag panning with inertial momentum decay (cancelled under reduced motion)
 * - Wheel zoom anchored to pointer coordinates
 * - Two-finger pinch-to-zoom via Pointer Events
 * - Keyboard navigation (`+`/`=`, `-`, `0`, Arrow pan keys)
 * - `fitBounds(bounds, container, padding)` and CSS 2D transform matrix output
 * - Explicit `{ reason, source }` change metadata
 */

export interface ViewportState {
  readonly x: number;
  readonly y: number;
  readonly zoom: number;
}

export interface ViewportBounds {
  readonly minX: number;
  readonly minY: number;
  readonly maxX: number;
  readonly maxY: number;
}

export interface ViewportContainerSize {
  readonly width: number;
  readonly height: number;
}

export type ViewportChangeSource = "mouse" | "touch" | "wheel" | "keyboard" | "programmatic";

export interface ViewportChangeDetail {
  readonly state: ViewportState;
  readonly reason: string;
  readonly source: ViewportChangeSource;
}

export interface ViewportOptions {
  readonly initial?: Partial<ViewportState>;
  readonly minZoom?: number;
  readonly maxZoom?: number;
  readonly panStepPx?: number;
  readonly zoomFactor?: number;
  readonly momentum?: boolean;
  readonly onChange?: (detail: ViewportChangeDetail) => void;
}

export interface ViewportController {
  getState: () => ViewportState;
  setState: (next: Partial<ViewportState>, reason: string, source: ViewportChangeSource) => void;
  panBy: (dx: number, dy: number, source: ViewportChangeSource) => void;
  zoomAt: (nextZoom: number, focalX: number, focalY: number, source: ViewportChangeSource) => void;
  zoomIn: (center?: { x: number; y: number }, source?: ViewportChangeSource) => void;
  zoomOut: (center?: { x: number; y: number }, source?: ViewportChangeSource) => void;
  reset: (source?: ViewportChangeSource) => void;
  fitBounds: (
    bounds: ViewportBounds,
    container: ViewportContainerSize,
    padding?: number,
    source?: ViewportChangeSource,
  ) => void;
  toCssTransform: () => string;
  toMatrix: () => readonly [number, number, number, number, number, number];
  startMomentum: (vx: number, vy: number) => void;
  stopMomentum: () => void;
  subscribe: (listener: (detail: ViewportChangeDetail) => void) => () => void;
  destroy: () => void;
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || !window.matchMedia) return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function createViewport(options: ViewportOptions = {}): ViewportController {
  const minZoom = options.minZoom ?? 0.3;
  const maxZoom = options.maxZoom ?? 2.4;
  const zoomFactor = options.zoomFactor ?? 1.2;
  const initial: ViewportState = {
    x: options.initial?.x ?? 24,
    y: options.initial?.y ?? 24,
    zoom: clamp(options.initial?.zoom ?? 1, minZoom, maxZoom),
  };

  let state: ViewportState = { ...initial };
  let rafId: number | null = null;
  let velocityX = 0;
  let velocityY = 0;
  const listeners = new Set<(detail: ViewportChangeDetail) => void>();

  if (options.onChange) {
    listeners.add(options.onChange);
  }

  const emit = (reason: string, source: ViewportChangeSource) => {
    const detail: ViewportChangeDetail = { state: { ...state }, reason, source };
    for (const listener of listeners) {
      listener(detail);
    }
  };

  const stopMomentum = () => {
    if (rafId !== null && typeof cancelAnimationFrame !== "undefined") {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    velocityX = 0;
    velocityY = 0;
  };

  const setState = (
    next: Partial<ViewportState>,
    reason: string,
    source: ViewportChangeSource,
  ) => {
    const clampedZoom = clamp(next.zoom ?? state.zoom, minZoom, maxZoom);
    const nx = next.x ?? state.x;
    const ny = next.y ?? state.y;
    if (nx === state.x && ny === state.y && clampedZoom === state.zoom) return;
    state = { x: nx, y: ny, zoom: clampedZoom };
    emit(reason, source);
  };

  const panBy = (dx: number, dy: number, source: ViewportChangeSource) => {
    setState({ x: state.x + dx, y: state.y + dy }, "pan", source);
  };

  const zoomAt = (
    nextZoomRaw: number,
    focalX: number,
    focalY: number,
    source: ViewportChangeSource,
  ) => {
    stopMomentum();
    const nextZoom = clamp(nextZoomRaw, minZoom, maxZoom);
    if (nextZoom === state.zoom) return;
    const ratio = nextZoom / state.zoom;
    const nextX = focalX - (focalX - state.x) * ratio;
    const nextY = focalY - (focalY - state.y) * ratio;
    setState({ x: nextX, y: nextY, zoom: nextZoom }, "zoom", source);
  };

  const zoomIn = (
    center: { x: number; y: number } = { x: 400, y: 240 },
    source: ViewportChangeSource = "keyboard",
  ) => {
    zoomAt(state.zoom * zoomFactor, center.x, center.y, source);
  };

  const zoomOut = (
    center: { x: number; y: number } = { x: 400, y: 240 },
    source: ViewportChangeSource = "keyboard",
  ) => {
    zoomAt(state.zoom / zoomFactor, center.x, center.y, source);
  };

  const reset = (source: ViewportChangeSource = "programmatic") => {
    stopMomentum();
    setState({ ...initial }, "reset", source);
  };

  const fitBounds = (
    bounds: ViewportBounds,
    container: ViewportContainerSize,
    padding = 36,
    source: ViewportChangeSource = "programmatic",
  ) => {
    stopMomentum();
    const contentW = Math.max(1, bounds.maxX - bounds.minX);
    const contentH = Math.max(1, bounds.maxY - bounds.minY);
    const availW = Math.max(1, container.width - padding * 2);
    const availH = Math.max(1, container.height - padding * 2);
    const nextZoom = clamp(Math.min(availW / contentW, availH / contentH, 1.15), minZoom, maxZoom);
    const nextX = (container.width - contentW * nextZoom) / 2 - bounds.minX * nextZoom;
    const nextY = (container.height - contentH * nextZoom) / 2 - bounds.minY * nextZoom;
    setState({ x: nextX, y: nextY, zoom: nextZoom }, "fit-bounds", source);
  };

  const startMomentum = (vx: number, vy: number) => {
    stopMomentum();
    if (options.momentum === false || prefersReducedMotion()) return;
    if (Math.hypot(vx, vy) < 0.4) return;
    velocityX = vx;
    velocityY = vy;
    const step = () => {
      velocityX *= 0.91;
      velocityY *= 0.91;
      if (Math.hypot(velocityX, velocityY) < 0.25) {
        stopMomentum();
        return;
      }
      state = {
        x: state.x + velocityX,
        y: state.y + velocityY,
        zoom: state.zoom,
      };
      emit("momentum", "mouse");
      rafId = requestAnimationFrame(step);
    };
    if (typeof requestAnimationFrame !== "undefined") {
      rafId = requestAnimationFrame(step);
    }
  };

  const toMatrix = (): readonly [number, number, number, number, number, number] => [
    state.zoom,
    0,
    0,
    state.zoom,
    state.x,
    state.y,
  ];

  const toCssTransform = (): string => {
    const [a, b, c, d, e, f] = toMatrix();
    return `matrix(${a.toFixed(4)}, ${b}, ${c}, ${d.toFixed(4)}, ${e.toFixed(2)}, ${f.toFixed(2)})`;
  };

  const subscribe = (listener: (detail: ViewportChangeDetail) => void) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  };

  const destroy = () => {
    stopMomentum();
    listeners.clear();
  };

  return {
    getState: () => ({ ...state }),
    setState,
    panBy,
    zoomAt,
    zoomIn,
    zoomOut,
    reset,
    fitBounds,
    toCssTransform,
    toMatrix,
    startMomentum,
    stopMomentum,
    subscribe,
    destroy,
  };
}
