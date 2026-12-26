"use client";

import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import "./affectui.css";

/*
 * Segmented Control (Clean) – switch between two to six options, in a single self-contained file.
 * Clean style: "buttons" (the default): separate quiet chips with a hairline, the active one filled light gray;
 * "tray": a compact light-gray track with a white raised pill; "underline": text tabs with a sliding line.
 * The indicator slides to the picked option, short and crisp – its leading edge runs a touch ahead.
 * Labels keep one weight, so nothing shifts; when a label or count changes the control morphs to its new size.
 * Arrow keys, Home and End move and select; press the pill and drag it across the options to pick as you go.
 * If it doesn't fit (phones), it scrolls sideways with soft edges and keeps the active option in view.
 * The styles are injected below, so no extra files are needed.
 */

export type SegmentOption<T extends string = string> = {
  value: T;
  label?: ReactNode;
  icon?: ReactNode;
  /** A small gray number after the label, e.g. unread items */
  count?: number | string;
  /** A small tinted tag after the label, e.g. "Save 20%" */
  badge?: ReactNode;
  disabled?: boolean;
  /** Accessible name – needed when the option only shows an icon */
  ariaLabel?: string;
  /** With kind="tabs": the id of the panel this tab shows */
  controls?: string;
};

export type SegmentedControlProps<T extends string = string> = {
  options: SegmentOption<T>[];
  /** Controlled value */
  value?: T;
  /** Starting value when uncontrolled – defaults to the first enabled option */
  defaultValue?: T;
  onChange?: (value: T) => void;
  size?: "sm" | "md" | "lg";
  /** "buttons" = separate chips, the active one filled; "tray" = light track with a raised pill; "underline" = text tabs with a sliding line */
  variant?: "buttons" | "tray" | "underline";
  /** Fill the container with equal segments */
  fullWidth?: boolean;
  /** "radio" (a radiogroup, the default) or "tabs" (a tablist that switches panels) */
  kind?: "radio" | "tabs";
  disabled?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  className?: string;
};

/**
 * O(log N) binary-search lookup for the nearest horizontal segment index given interleaved
 * `[left_0, right_0, left_1, right_1, ...]` bounds (supports both LTR ascending and RTL descending
 * layouts with exact lower-index tie-breaking parity against a left-to-right linear scan).
 */
export function findNearestOptionIndex(
  bounds: Float64Array,
  count: number,
  clientX: number,
): number {
  if (count <= 0) return -1;
  if (count === 1) return 0;

  const isAscending = bounds[0]! < bounds[2]!;
  if (!isAscending) {
    // RTL / overlapping fallback: preserve exact lowest-index tie-breaking.
    let best = 0;
    let bestDist = Infinity;
    for (let i = 0; i < count; i += 1) {
      const left = bounds[i * 2]!;
      const right = bounds[i * 2 + 1]!;
      const d = clientX < left ? left - clientX : clientX > right ? clientX - right : 0;
      if (d < bestDist) {
        bestDist = d;
        best = i;
      }
    }
    return best;
  }

  if (clientX <= bounds[1]!) return 0;
  const lastIdx = count - 1;
  if (clientX > bounds[lastIdx * 2 + 1]!) return lastIdx;

  // Binary search for the smallest index `lo` with `right_lo >= clientX`.
  let lo = 0;
  let hi = lastIdx;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (bounds[mid * 2 + 1]! >= clientX) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  const leftLo = bounds[lo * 2]!;
  if (clientX >= leftLo || lo === 0) return lo;
  const distPrev = clientX - bounds[(lo - 1) * 2 + 1]!;
  const distLo = leftLo - clientX;
  return distLo < distPrev ? lo : lo - 1;
}

export interface OptionBoundsSnapshot {
  readonly bounds: Float64Array;
  readonly count: number;
  readonly scrollLeft: number;
  readonly windowScrollX: number;
  readonly isLtr: boolean;
}

/**
 * Resolves the nearest option index from a gesture-start viewport bounds snapshot, translating
 * `clientX` by any horizontal scroll displacement (`scroller.scrollLeft` / `window.scrollX`) that
 * occurred after `pointerdown` (for example, when `reveal()` centers a newly selected option).
 */
export function findNearestOptionInSnapshot(
  snapshot: OptionBoundsSnapshot,
  clientX: number,
  currentScrollLeft: number,
  currentWindowScrollX = 0,
): number {
  const adjustedX =
    clientX +
    (currentScrollLeft - snapshot.scrollLeft) +
    (currentWindowScrollX - snapshot.windowScrollX);
  return findNearestOptionIndex(snapshot.bounds, snapshot.count, adjustedX);
}

export function SegmentedControl<T extends string = string>({
  options: rawOptions,
  value,
  defaultValue,
  onChange,
  size: sizeProp = "md",
  variant: variantProp = "buttons",
  fullWidth = false,
  kind = "radio",
  disabled = false,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledby,
  className,
}: SegmentedControlProps<T>) {
  // Gaps and repeated values are dropped – one value, one option
  const options = useMemo(() => {
    const seen = new Set<string>();
    return (Array.isArray(rawOptions) ? rawOptions : []).filter((o): o is SegmentOption<T> => {
      if (!o || o.value == null || seen.has(String(o.value))) return false;
      seen.add(String(o.value));
      return true;
    });
  }, [rawOptions]);
  // Unknown sizes and variants fall back to the defaults
  const size = sizeProp === "sm" || sizeProp === "lg" ? sizeProp : "md";
  const variant = variantProp === "tray" || variantProp === "underline" ? variantProp : "buttons";
  const [inner, setInner] = useState<T | undefined>(() => defaultValue ?? options.find((o) => !o.disabled)?.value);
  const current = value !== undefined ? value : inner;

  const root = useRef<HTMLDivElement>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const track = useRef<HTMLDivElement>(null);
  const pill = useRef<HTMLSpanElement>(null);
  // Latest value without waiting for a render – dragging picks several options in one frame
  const latest = useRef(current);
  latest.current = current;
  const gliding = useRef(false);
  const glideTimer = useRef(0);
  const placed = useRef<T | undefined>(undefined);
  const press = useRef<{ id: number; touch: boolean; drag: boolean; x: number; moved: boolean } | null>(null);
  const pressBounds = useRef<OptionBoundsSnapshot | null>(null);

  const buttons = () => Array.from(track.current?.querySelectorAll<HTMLElement>(":scope > .ui-segc__opt") ?? []);
  const activeIndex = options.findIndex((o) => o.value === current);
  const tabbable = activeIndex >= 0 ? activeIndex : options.findIndex((o) => !o.disabled);

  const select = (v: T) => {
    const opt = options.find((o) => o.value === v);
    if (!opt || opt.disabled || disabled || v === latest.current) return;
    latest.current = v;
    if (value === undefined) setInner(v);
    onChange?.(v);
  };

  /** Moves the pill (or line) under the active option. Without `animate` it follows at once – unless a glide is still running */
  const place = (animate: boolean) => {
    const t = track.current;
    const p = pill.current;
    if (!t || !p) return;
    const btn = t.querySelector<HTMLElement>(":scope > .ui-segc__opt[data-active]");
    const btnWidth = btn ? btn.offsetWidth : 0;
    if (!btn || !btnWidth) {
      p.style.opacity = "0";
      return;
    }
    let x = btn.offsetLeft;
    let w = btnWidth;
    const trackWidth = t.clientWidth;
    // The line sits under the text only, not under the whole button
    if (variant === "underline") {
      const content = btn.firstElementChild as HTMLElement;
      x += content.offsetLeft;
      w = content.offsetWidth;
    }
    const wasReady = p.dataset.ready === "1";
    const instant = !wasReady || (!animate && !gliding.current);
    const prev = parseFloat(p.style.left) || 0;
    // The edge facing the target leads, the other one trails – the stretch
    if (!instant && x !== prev) p.dataset.dir = x > prev ? "right" : "left";
    if (instant) p.style.transition = "none";
    p.style.opacity = "1";
    p.style.left = `${x}px`;
    p.style.right = `${trackWidth - x - w}px`;
    if (instant) {
      p.dataset.ready = "1";
      if (!wasReady) {
        requestAnimationFrame(() => {
          if (pill.current) pill.current.style.transition = "";
        });
      } else {
        p.style.transition = "";
      }
    }
  };

  /** Soft edges only on the sides that can scroll */
  const fades = () => {
    const s = scroller.current;
    if (!s) return;
    const max = s.scrollWidth - s.clientWidth;
    const scrollLeft = s.scrollLeft;
    root.current?.toggleAttribute("data-overflow", max > 1);
    s.style.setProperty("--ui-segc-fade-l", scrollLeft > 1 ? "24px" : "0px");
    s.style.setProperty("--ui-segc-fade-r", scrollLeft < max - 1 ? "24px" : "0px");
  };

  /** Keeps the active option in view when the control scrolls */
  const reveal = (smooth: boolean) => {
    const s = scroller.current;
    const t = track.current;
    const btn = t?.querySelector<HTMLElement>(":scope > .ui-segc__opt[data-active]");
    if (!s || !t || !btn || s.scrollWidth <= s.clientWidth + 1) return;
    const left = t.offsetLeft + btn.offsetLeft - (s.clientWidth - btn.offsetWidth) / 2;
    const allowMotion = smooth && !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    s.scrollTo({ left: Math.max(0, left), behavior: allowMotion ? "smooth" : "auto" });
  };

  // Sizes: measured on mount and whenever a label, the container or the font changes.
  // All DOM layout reads are batched BEFORE any DOM style writes so `sync()` triggers 0 forced reflows.
  useLayoutEffect(() => {
    const t = track.current;
    const s = scroller.current;
    if (!t || !s) return;
    const sync = () => {
      pressBounds.current = null;
      const els = buttons();
      const first = els[0];
      const p = pill.current;
      if (!first) {
        if (p) p.style.opacity = "0";
        return;
      }

      // === Phase 1: ALL DOM reads (zero interleaved writes) ===
      const cs = getComputedStyle(first);
      const pad = parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight);
      const trackCs = getComputedStyle(t);
      const gap = parseFloat(trackCs.columnGap || trackCs.gap) || 0;
      const trackPadL = parseFloat(trackCs.paddingLeft) || 0;
      const trackPadR = parseFloat(trackCs.paddingRight) || 0;
      const scrollerCs = getComputedStyle(s);
      const sPadL = parseFloat(scrollerCs.paddingLeft) || 0;
      const sPadR = parseFloat(scrollerCs.paddingRight) || 0;

      const count = els.length;
      const widths = new Float64Array(count);
      const contentWidths = new Float64Array(count);
      let maxWidth = 0;
      let totalWidths = 0;
      let activeIdx = -1;
      for (let i = 0; i < count; i += 1) {
        const b = els[i]!;
        const content = b.firstElementChild as HTMLElement;
        const cw = content.offsetWidth;
        const bw = cw + pad;
        contentWidths[i] = cw;
        widths[i] = bw;
        if (bw > maxWidth) maxWidth = bw;
        totalWidths += bw;
        if (b.hasAttribute("data-active")) activeIdx = i;
      }
      const scrollerClientW = s.clientWidth;
      const scrollerScrollLeft = s.scrollLeft;
      const scrollerContentW = Math.max(0, scrollerClientW - sPadL - sPadR);

      // Compute post-write geometry analytically from the read snapshot (zero post-write reflow!).
      let nextTrackWidth = scrollerContentW;
      let pillX = 0;
      let pillW = 0;
      if (fullWidth) {
        const minGridW = trackPadL + count * maxWidth + gap * Math.max(0, count - 1) + trackPadR;
        nextTrackWidth = Math.max(scrollerContentW, minGridW);
        const colW = (nextTrackWidth - trackPadL - trackPadR - gap * Math.max(0, count - 1)) / count;
        if (activeIdx >= 0) {
          pillX = trackPadL + activeIdx * (colW + gap);
          pillW = colW;
          if (variant === "underline") {
            const cw = contentWidths[activeIdx]!;
            pillX += Math.max(0, (colW - cw) / 2);
            pillW = cw;
          }
        }
      } else {
        const contentTotal = trackPadL + totalWidths + gap * Math.max(0, count - 1) + trackPadR;
        nextTrackWidth = Math.max(scrollerContentW, contentTotal);
        if (activeIdx >= 0) {
          let xAcc = trackPadL;
          for (let i = 0; i < activeIdx; i += 1) {
            xAcc += widths[i]! + gap;
          }
          pillX = xAcc;
          pillW = widths[activeIdx]!;
          if (variant === "underline") {
            const cw = contentWidths[activeIdx]!;
            pillX += Math.max(0, (pillW - cw) / 2);
            pillW = cw;
          }
        }
      }

      const nextScrollW = Math.max(scrollerClientW, sPadL + nextTrackWidth + sPadR);
      const maxScroll = nextScrollW - scrollerClientW;

      // === Phase 2: ALL DOM writes (zero subsequent reads) ===
      if (fullWidth) {
        t.style.setProperty("--ui-segc-min", `${maxWidth}px`);
        for (let i = 0; i < count; i += 1) {
          if (els[i]!.style.width !== "") els[i]!.style.width = "";
        }
      } else {
        for (let i = 0; i < count; i += 1) {
          const targetW = `${widths[i]!}px`;
          if (els[i]!.style.width !== targetW) els[i]!.style.width = targetW;
        }
      }

      if (p) {
        if (activeIdx < 0 || !pillW) {
          p.style.opacity = "0";
        } else {
          const wasReady = p.dataset.ready === "1";
          const instant = !wasReady || !gliding.current;
          if (instant) p.style.transition = "none";
          p.style.opacity = "1";
          p.style.left = `${pillX}px`;
          p.style.right = `${nextTrackWidth - pillX - pillW}px`;
          if (instant) {
            p.dataset.ready = "1";
            if (!wasReady) {
              requestAnimationFrame(() => {
                if (pill.current) pill.current.style.transition = "";
              });
            } else {
              p.style.transition = "";
            }
          }
        }
      }

      root.current?.toggleAttribute("data-overflow", maxScroll > 1);
      s.style.setProperty("--ui-segc-fade-l", scrollerScrollLeft > 1 ? "24px" : "0px");
      s.style.setProperty("--ui-segc-fade-r", scrollerScrollLeft < maxScroll - 1 ? "24px" : "0px");
    };
    sync();
    // Width transitions only after the first measure, so nothing grows in on load
    const ready = requestAnimationFrame(() => root.current?.setAttribute("data-ready", ""));
    // One frame later, so setting widths inside the observer never loops
    let frame = 0;
    const ro = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(sync);
    });
    ro.observe(s);
    ro.observe(t);
    t.querySelectorAll(".ui-segc__opt, .ui-segc__content").forEach((el) => ro.observe(el));
    return () => {
      ro.disconnect();
      cancelAnimationFrame(frame);
      cancelAnimationFrame(ready);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [options.length, fullWidth, variant, size]);

  // A new value: the pill glides there, focus follows if it was inside, and a scrolling control brings it into view
  useLayoutEffect(() => {
    if (placed.current === current) return;
    const first = placed.current === undefined;
    placed.current = current;
    if (!first) {
      gliding.current = true;
      clearTimeout(glideTimer.current);
      glideTimer.current = window.setTimeout(() => (gliding.current = false), 240);
    }
    place(!first);
    reveal(!first);
    const t = track.current;
    if (!first && t && t.contains(document.activeElement)) buttons()[activeIndex]?.focus({ preventScroll: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current]);

  useEffect(() => () => clearTimeout(glideTimer.current), []);

  /* ---------- Keyboard ---------- */

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const enabled = options.filter((o) => !o.disabled);
    if (!enabled.length || disabled) return;
    const prevKeys = kind === "radio" ? ["ArrowLeft", "ArrowUp"] : ["ArrowLeft"];
    const nextKeys = kind === "radio" ? ["ArrowRight", "ArrowDown"] : ["ArrowRight"];
    const at = enabled.findIndex((o) => o.value === latest.current);
    let target: SegmentOption<T> | undefined;
    if (prevKeys.includes(e.key)) target = enabled[(at - 1 + enabled.length) % enabled.length];
    else if (nextKeys.includes(e.key)) target = enabled[(at + 1) % enabled.length];
    else if (e.key === "Home") target = enabled[0];
    else if (e.key === "End") target = enabled[enabled.length - 1];
    if (!target) return;
    e.preventDefault();
    select(target.value);
    buttons()[options.indexOf(target)]?.focus();
  };

  /* ---------- Pointer: press feedback and dragging across options ---------- */

  /** Captures horizontal bounding boxes once per drag gesture into a compact Float64Array. */
  const captureOptionBounds = (): OptionBoundsSnapshot => {
    const els = buttons();
    const count = els.length;
    const bounds = new Float64Array(count * 2);
    for (let i = 0; i < count; i += 1) {
      const r = els[i]!.getBoundingClientRect();
      bounds[i * 2] = r.left;
      bounds[i * 2 + 1] = r.right;
    }
    const scrollLeft = scroller.current?.scrollLeft ?? 0;
    const windowScrollX = typeof window !== "undefined" ? window.scrollX : 0;
    const isLtr = count < 2 || bounds[0]! < bounds[2]!;
    return { bounds, count, scrollLeft, windowScrollX, isLtr };
  };

  /** The option under (or nearest to) a horizontal pointer position via O(log N) binary search. */
  const optionAt = (clientX: number) => {
    const currentScrollLeft = scroller.current?.scrollLeft ?? 0;
    const currentWindowScrollX = typeof window !== "undefined" ? window.scrollX : 0;
    let snapshot = pressBounds.current;
    if (!snapshot) {
      snapshot = captureOptionBounds();
      if (press.current) pressBounds.current = snapshot;
    } else if (
      !snapshot.isLtr &&
      (currentScrollLeft !== snapshot.scrollLeft || currentWindowScrollX !== snapshot.windowScrollX)
    ) {
      // RTL scrollLeft conventions can differ across engines; re-snapshot when scrolled.
      snapshot = captureOptionBounds();
      pressBounds.current = snapshot;
    }
    const idx = findNearestOptionInSnapshot(
      snapshot,
      clientX,
      currentScrollLeft,
      currentWindowScrollX,
    );
    return idx >= 0 ? options[idx] : undefined;
  };

  const endPress = () => {
    press.current = null;
    pressBounds.current = null;
    root.current?.removeAttribute("data-pressed");
  };

  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (disabled || e.button !== 0) return;
    pressBounds.current = captureOptionBounds();
    const opt = optionAt(e.clientX);
    if (!opt || opt.disabled) {
      pressBounds.current = null;
      return;
    }
    const touch = e.pointerType === "touch";
    // Touch: picks on lift (so swiping to scroll doesn't pick), but the pill itself can be dragged right away
    const drag = !touch || opt.value === latest.current;
    press.current = { id: e.pointerId, touch, drag, x: e.clientX, moved: false };
    if (drag) root.current?.setAttribute("data-pressed", "");
    if (!touch) {
      select(opt.value);
      try {
        e.currentTarget.setPointerCapture(e.pointerId);
      } catch {
        /* capture is a nicety */
      }
    }
  };

  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const p = press.current;
    if (!p || p.id !== e.pointerId) return;
    if (!p.moved && Math.abs(e.clientX - p.x) < (p.touch ? 8 : 3)) return;
    p.moved = true;
    if (!p.drag) return;
    const opt = optionAt(e.clientX);
    if (opt && !opt.disabled) select(opt.value);
  };

  const onPointerUp = (e: ReactPointerEvent<HTMLDivElement>) => {
    const p = press.current;
    if (!p || p.id !== e.pointerId) return;
    if (p.touch && !p.moved) {
      const opt = optionAt(e.clientX);
      if (opt) select(opt.value);
    }
    endPress();
  };

  const isTabs = kind === "tabs";

  return (
    <div
      ref={root}
      className={["ui-segc", className].filter(Boolean).join(" ")}
      data-size={size}
      data-variant={variant}
      data-full={fullWidth || undefined}
      data-disabled={disabled || undefined}
    >
      <div ref={scroller} className="ui-segc__scroller" onScroll={fades}>
        <div
          ref={track}
          className="ui-segc__track"
          role={isTabs ? "tablist" : "radiogroup"}
          aria-label={ariaLabel}
          aria-labelledby={ariaLabelledby}
          aria-disabled={disabled || undefined}
          aria-orientation={isTabs ? "horizontal" : undefined}
          onKeyDown={onKeyDown}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={endPress}
          onLostPointerCapture={endPress}
        >
          <span ref={pill} className="ui-segc__pill" aria-hidden="true" />
          {options.map((o, i) => {
            const active = i === activeIndex;
            // Without a label or icon the value names the option; NaN counts show nothing
            const label = o.label ?? (o.icon ? null : String(o.value));
            const count = countText(o.count);
            return (
              <button
                key={String(o.value)}
                type="button"
                className="ui-segc__opt"
                role={isTabs ? "tab" : "radio"}
                aria-checked={isTabs ? undefined : active}
                aria-selected={isTabs ? active : undefined}
                aria-controls={isTabs ? o.controls : undefined}
                aria-label={o.ariaLabel}
                data-active={active || undefined}
                disabled={o.disabled || disabled}
                tabIndex={i === tabbable ? 0 : -1}
                // Keyboard (Enter / Space) and screen readers – pointers are handled on the track
                onClick={() => select(o.value)}
              >
                <span className="ui-segc__content">
                  {o.icon && (
                    <span className="ui-segc__icon" onErrorCapture={(e) => ((e.target as HTMLElement).style.visibility = "hidden")}>
                      {o.icon}
                    </span>
                  )}
                  {/* One weight for both states – only the color changes, so nothing shifts */}
                  {label != null && (
                    <span className="ui-segc__label" dir="auto">
                      {label}
                    </span>
                  )}
                  {count != null && count !== "" && (
                    <span key={String(count)} className="ui-segc__count">
                      {count}
                    </span>
                  )}
                  {o.badge != null && <span className="ui-segc__badge">{o.badge}</span>}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}


/** 1284 → "1,284"; NaN and Infinity show nothing */
const countText = (c: number | string | undefined) => (typeof c === "number" ? (Number.isFinite(c) ? c.toLocaleString("en-US") : null) : c);
