import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";

type Option = "A" | "B" | "C";

interface StudioCompareProps {
  /** CSF family ID or the Compare story's context.id. Siblings export OptionA/B/C. */
  storyId: string;
  order?: readonly [Option, Option, Option];
  blinded?: boolean;
  allowReveal?: boolean;
}

interface CompareSwitchDetail {
  readonly storyId: string;
  readonly order?: readonly [Option, Option, Option];
  readonly blinded?: boolean;
  readonly allowReveal?: boolean;
  readonly forceFresh?: boolean;
}

interface CompareGlobals {
  readonly scheme: string;
  readonly contrast: string;
  readonly cvd: string;
  readonly density: string;
  readonly locale: string;
  readonly manualA11y: boolean;
}

interface StorybookPreviewChannel {
  emit?: (event: string, payload: unknown) => void;
  handleEvent?: (event: { type: string; args: unknown[]; from: string }) => void;
}

interface StorybookPreviewWindow extends Window {
  __STORYBOOK_PREVIEW__?: {
    channel?: StorybookPreviewChannel;
  };
}

const MAX_CHANNEL_RETRY_FRAMES = 12;
const DEFAULT_ORDER: readonly [Option, Option, Option] = ["A", "B", "C"];

function hasManualA11yParam(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const rawGlobals = new URLSearchParams(window.location.search).get("globals") ?? "";
    return /(?:^|;)a11y\.manual:!true(?:;|$)/.test(rawGlobals);
  } catch {
    return false;
  }
}

function serializeGlobals(globals: CompareGlobals): string {
  const base = `scheme:${globals.scheme};contrast:${globals.contrast};cvd:${globals.cvd};density:${globals.density};locale:${globals.locale}`;
  return globals.manualA11y ? `${base};a11y.manual:!true` : base;
}

function buildFrameUrl(storyId: string, serializedGlobals: string): string {
  return `./iframe.html?id=${encodeURIComponent(storyId)}&viewMode=story&globals=${serializedGlobals}`;
}

function toChannelGlobals(globals: CompareGlobals): Record<string, unknown> {
  const nextGlobals: Record<string, unknown> = {
    scheme: globals.scheme,
    contrast: globals.contrast,
    cvd: globals.cvd,
    density: globals.density,
    locale: globals.locale,
  };
  if (globals.manualA11y) {
    nextGlobals.a11y = { manual: true };
  }
  return nextGlobals;
}

/**
 * Dispatch a Storybook preview event locally inside a child candidate iframe
 * WITHOUT forwarding it via `postMessage` to `window.parent` (which is itself
 * the host `iframe.html` running `StudioCompare`).
 */
function dispatchLocalChannelEvent(
  channel: StorybookPreviewChannel,
  type: string,
  payload: unknown,
): boolean {
  if (typeof channel.handleEvent === "function") {
    channel.handleEvent({ type, args: [payload], from: "studio-compare" });
    return true;
  }
  if (typeof channel.emit === "function") {
    channel.emit(type, payload);
    return true;
  }
  return false;
}

function waitForChildRoot(
  doc: Document,
  predicate: () => boolean,
  isStale: () => boolean,
): Promise<boolean> {
  if (isStale()) return Promise.resolve(false);
  if (predicate()) return Promise.resolve(true);
  const root = doc.documentElement;
  return new Promise<boolean>((resolve) => {
    const observer = new MutationObserver(() => {
      if (isStale()) {
        observer.disconnect();
        resolve(false);
        return;
      }
      if (predicate()) {
        observer.disconnect();
        resolve(true);
      }
    });
    observer.observe(root, {
      attributes: true,
      attributeFilter: ["data-story-id", "data-story-render-seq"],
    });
  });
}

function resetChildFrameState(win: Window): void {
  try {
    win.scrollTo(0, 0);
    win.getSelection()?.removeAllRanges();
    const doc = win.document;
    const active = doc.activeElement as { blur?: () => void } | null;
    if (active && active !== doc.body && typeof active.blur === "function") {
      active.blur();
    }
    doc.documentElement.style.fontSize = "";
    for (const el of doc.querySelectorAll('style[data-hpm-test-style="true"]')) {
      el.remove();
    }
  } catch {
    // Ignore cross-origin or torn-down child windows.
  }
}

/** Compare: { render: (_, { id }) => <StudioCompare storyId={id} /> } */
export function StudioCompare({
  storyId: propStoryId,
  order: propOrder = DEFAULT_ORDER,
  blinded: propBlinded = true,
  allowReveal: propAllowReveal = true,
}: StudioCompareProps) {
  const { scheme, contrast, cvd, density, locale } = usePreferences();
  const [override, setOverride] = useState<{
    readonly storyId: string;
    readonly order: readonly [Option, Option, Option];
    readonly blinded: boolean;
    readonly allowReveal: boolean;
    readonly resetEpoch: number;
  } | null>(null);

  // Clear any in-place override if Storybook mounts new props directly.
  const prevPropStoryIdRef = useRef(propStoryId);
  if (prevPropStoryIdRef.current !== propStoryId) {
    prevPropStoryIdRef.current = propStoryId;
    if (override !== null) {
      setOverride(null);
    }
  }

  const storyId = override?.storyId ?? propStoryId;
  const order = override?.order ?? propOrder;
  const blinded = override?.blinded ?? propBlinded;
  const allowReveal = override?.allowReveal ?? propAllowReveal;
  const resetEpoch = override?.resetEpoch ?? 0;

  const [hidden, setHidden] = useState(blinded);
  const manualA11y = useMemo(() => hasManualA11yParam(), []);
  const family = storyId.split("--")[0] ?? storyId;

  const slotStoryIds = useMemo(
    () => order.map((option) => `${family}--option-${option.toLowerCase()}`),
    [family, order],
  );
  const slotStoryKey = slotStoryIds.join("|");

  const currentGlobals: CompareGlobals = useMemo(
    () => ({ scheme, contrast, cvd, density, locale, manualA11y }),
    [scheme, contrast, cvd, density, locale, manualA11y],
  );
  const currentGlobalsSerialized = useMemo(() => serializeGlobals(currentGlobals), [currentGlobals]);

  // Reset blinded state whenever the compared family or explicit reset epoch
  // changes while keeping the three child iframes mounted across families.
  useEffect(() => {
    setHidden(blinded);
  }, [storyId, blinded, resetEpoch]);

  // Keep each candidate slot's initial `src` stable across preference and
  // family switches so updates flow in-place via each child iframe's local
  // Storybook preview channel instead of tearing down and rebooting three iframes.
  const initialSrcBySlotRef = useRef<Map<number, string>>(new Map());
  const [fallbackSrcBySlot, setFallbackSrcBySlot] = useState<Record<number, string>>({});
  const iframeRefs = useRef<Map<number, HTMLIFrameElement>>(new Map());
  const loadedSlotsRef = useRef<Set<number>>(new Set());
  const appliedStoryBySlotRef = useRef<Map<number, string>>(new Map());
  const appliedGlobalsBySlotRef = useRef<Map<number, string>>(new Map());
  const retryTimersRef = useRef<Map<number, number>>(new Map());
  const slotGenRef = useRef<Map<number, number>>(new Map());
  const appliedResetEpochRef = useRef(0);

  const latestStoryIdsRef = useRef(slotStoryIds);
  const latestGlobalsRef = useRef(currentGlobals);
  const latestSerializedRef = useRef(currentGlobalsSerialized);
  const latestStoryIdRef = useRef(storyId);
  const latestBlindedRef = useRef(blinded);
  latestStoryIdsRef.current = slotStoryIds;
  latestGlobalsRef.current = currentGlobals;
  latestSerializedRef.current = currentGlobalsSerialized;
  latestStoryIdRef.current = storyId;
  latestBlindedRef.current = blinded;

  const cancelRetry = useCallback((slotIndex: number) => {
    const handle = retryTimersRef.current.get(slotIndex);
    if (handle !== undefined) {
      window.cancelAnimationFrame(handle);
      retryTimersRef.current.delete(slotIndex);
    }
  }, []);

  const syncSlot = useCallback(
    (slotIndex: number, attempt = 0, forceRemount = false) => {
      cancelRetry(slotIndex);
      const targetStoryId = latestStoryIdsRef.current[slotIndex];
      if (!targetStoryId) return;
      const targetSerialized = latestSerializedRef.current;
      const targetGlobals = latestGlobalsRef.current;
      const prevStoryId = appliedStoryBySlotRef.current.get(slotIndex);
      const prevSerialized = appliedGlobalsBySlotRef.current.get(slotIndex);
      const storyChanged = prevStoryId !== targetStoryId;
      const globalsChanged = prevSerialized !== targetSerialized;
      if (!storyChanged && !globalsChanged && !forceRemount) return;

      const iframe = iframeRefs.current.get(slotIndex) ?? null;
      if (!iframe) return;

      let win: StorybookPreviewWindow | null = null;
      let channel: StorybookPreviewChannel | undefined;
      try {
        win = iframe.contentWindow as StorybookPreviewWindow | null;
        const candidate = win?.__STORYBOOK_PREVIEW__?.channel;
        if (candidate && (typeof candidate.handleEvent === "function" || typeof candidate.emit === "function")) {
          channel = candidate;
        }
      } catch {
        win = null;
        channel = undefined;
      }

      if (win && channel) {
        const gen = (slotGenRef.current.get(slotIndex) ?? 0) + 1;
        slotGenRef.current.set(slotIndex, gen);
        const isStale = () => slotGenRef.current.get(slotIndex) !== gen;
        const nextUrl = buildFrameUrl(targetStoryId, targetSerialized);
        try {
          win.history.replaceState(null, "", nextUrl);
        } catch {
          // Ignore opaque/cross-origin child history restrictions.
        }
        if (storyChanged || forceRemount) {
          resetChildFrameState(win);
        }

        const channelGlobals = toChannelGlobals(targetGlobals);
        const childDoc = win.document;
        if (storyChanged && globalsChanged) {
          const prevSeq = Number(childDoc.documentElement.dataset.storyRenderSeq ?? "0");
          appliedStoryBySlotRef.current.set(slotIndex, targetStoryId);
          dispatchLocalChannelEvent(channel, "setCurrentStory", { storyId: targetStoryId, viewMode: "story" });
          void waitForChildRoot(
            childDoc,
            () =>
              childDoc.documentElement.dataset.storyId === targetStoryId &&
              Number(childDoc.documentElement.dataset.storyRenderSeq ?? "0") > prevSeq,
            isStale,
          ).then((stillCurrent) => {
            if (!stillCurrent) return;
            appliedGlobalsBySlotRef.current.set(slotIndex, targetSerialized);
            dispatchLocalChannelEvent(channel, "updateGlobals", { globals: channelGlobals });
          });
        } else if (storyChanged) {
          appliedStoryBySlotRef.current.set(slotIndex, targetStoryId);
          dispatchLocalChannelEvent(channel, "setCurrentStory", { storyId: targetStoryId, viewMode: "story" });
        } else if (globalsChanged) {
          const emitGlobalsAndMaybeRemount = () => {
            appliedGlobalsBySlotRef.current.set(slotIndex, targetSerialized);
            dispatchLocalChannelEvent(channel, "updateGlobals", { globals: channelGlobals });
            if (forceRemount) {
              const prevSeq = Number(childDoc.documentElement.dataset.storyRenderSeq ?? "0");
              void waitForChildRoot(
                childDoc,
                () => Number(childDoc.documentElement.dataset.storyRenderSeq ?? "0") > prevSeq,
                isStale,
              ).then((stillCurrent) => {
                if (!stillCurrent) return;
                dispatchLocalChannelEvent(channel, "forceRemount", { storyId: targetStoryId });
              });
            }
          };
          if (childDoc.documentElement.dataset.storyId !== targetStoryId) {
            void waitForChildRoot(
              childDoc,
              () => childDoc.documentElement.dataset.storyId === targetStoryId,
              isStale,
            ).then((stillCurrent) => {
              if (!stillCurrent) return;
              emitGlobalsAndMaybeRemount();
            });
          } else {
            emitGlobalsAndMaybeRemount();
          }
        } else if (forceRemount) {
          dispatchLocalChannelEvent(channel, "forceRemount", { storyId: targetStoryId });
        }
        return;
      }

      // If the iframe has not finished its initial `load` event yet, `onLoad`
      // will trigger `syncSlot(slotIndex, 0)` as soon as it mounts.
      if (!loadedSlotsRef.current.has(slotIndex)) return;
      if (attempt < MAX_CHANNEL_RETRY_FRAMES) {
        const nextHandle = window.requestAnimationFrame(() =>
          syncSlot(slotIndex, attempt + 1, forceRemount),
        );
        retryTimersRef.current.set(slotIndex, nextHandle);
        return;
      }
      // Safe fallback for non-Storybook hosts without `__STORYBOOK_PREVIEW__`.
      const fallbackUrl = buildFrameUrl(targetStoryId, targetSerialized);
      initialSrcBySlotRef.current.set(slotIndex, fallbackUrl);
      appliedStoryBySlotRef.current.set(slotIndex, targetStoryId);
      appliedGlobalsBySlotRef.current.set(slotIndex, targetSerialized);
      setFallbackSrcBySlot((prev) =>
        prev[slotIndex] === fallbackUrl ? prev : { ...prev, [slotIndex]: fallbackUrl },
      );
    },
    [cancelRetry],
  );

  useEffect(() => {
    const forceRemount = appliedResetEpochRef.current !== resetEpoch;
    appliedResetEpochRef.current = resetEpoch;
    for (let index = 0; index < latestStoryIdsRef.current.length; index++) {
      const targetStoryId = latestStoryIdsRef.current[index];
      if (
        forceRemount ||
        appliedStoryBySlotRef.current.get(index) !== targetStoryId ||
        appliedGlobalsBySlotRef.current.get(index) !== currentGlobalsSerialized
      ) {
        syncSlot(index, 0, forceRemount);
      }
    }
  }, [slotStoryKey, currentGlobalsSerialized, resetEpoch, syncSlot]);

  useEffect(() => {
    const onSwitch = (event: Event) => {
      const detail = (event as CustomEvent<CompareSwitchDetail>).detail;
      if (!detail || typeof detail.storyId !== "string") return;
      const nextBlinded = detail.blinded ?? true;
      const nextAllowReveal = detail.allowReveal ?? true;
      const nextOrder = detail.order ?? DEFAULT_ORDER;
      const wantReset = Boolean(detail.forceFresh) && detail.storyId === latestStoryIdRef.current;
      setOverride((prev) => ({
        storyId: detail.storyId,
        order: nextOrder,
        blinded: nextBlinded,
        allowReveal: nextAllowReveal,
        resetEpoch: (prev?.resetEpoch ?? 0) + (wantReset ? 1 : 0),
      }));
    };
    const onReset = () => {
      setHidden(latestBlindedRef.current);
      for (let index = 0; index < latestStoryIdsRef.current.length; index++) {
        syncSlot(index, 0, true);
      }
    };
    window.addEventListener("hpm:studio-compare-switch", onSwitch);
    window.addEventListener("hpm:studio-compare-reset", onReset);
    return () => {
      window.removeEventListener("hpm:studio-compare-switch", onSwitch);
      window.removeEventListener("hpm:studio-compare-reset", onReset);
    };
  }, [syncSlot]);

  useEffect(() => {
    const timers = retryTimersRef.current;
    return () => {
      for (const handle of timers.values()) {
        window.cancelAnimationFrame(handle);
      }
      timers.clear();
    };
  }, []);

  return (
    <main className="studio-compare">
      <header className="studio-field">
        <h1 className="studio-type-section">Compare candidates</h1>
        {allowReveal && (
          <button type="button" className="studio-type-control" onClick={() => setHidden(!hidden)}>
            {hidden ? "Show identities" : "Hide identities"}
          </button>
        )}
      </header>
      <div className="studio-frames">
        {order.map((option, index) => {
          const label = hidden ? `Candidate ${index + 1}` : `Option ${option}`;
          const id = slotStoryIds[index] ?? `${family}--option-${option.toLowerCase()}`;
          let initialSrc = fallbackSrcBySlot[index] ?? initialSrcBySlotRef.current.get(index);
          if (initialSrc === undefined) {
            initialSrc = buildFrameUrl(id, currentGlobalsSerialized);
            initialSrcBySlotRef.current.set(index, initialSrc);
            appliedStoryBySlotRef.current.set(index, id);
            appliedGlobalsBySlotRef.current.set(index, currentGlobalsSerialized);
          }
          return (
            <section key={index}>
              <h2 className="studio-type-title">{label}</h2>
              <iframe
                ref={(node) => {
                  if (node) {
                    iframeRefs.current.set(index, node);
                  } else {
                    cancelRetry(index);
                    iframeRefs.current.delete(index);
                    loadedSlotsRef.current.delete(index);
                  }
                }}
                onLoad={() => {
                  loadedSlotsRef.current.add(index);
                  const wantStory = latestStoryIdsRef.current[index];
                  if (
                    appliedStoryBySlotRef.current.get(index) !== wantStory ||
                    appliedGlobalsBySlotRef.current.get(index) !== latestSerializedRef.current
                  ) {
                    syncSlot(index, 0);
                  }
                }}
                data-target-story-id={id}
                title={label}
                src={initialSrc}
              />
            </section>
          );
        })}
      </div>
    </main>
  );
}
