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

interface CompareGlobals {
  readonly scheme: string;
  readonly contrast: string;
  readonly cvd: string;
  readonly density: string;
  readonly locale: string;
  readonly manualA11y: boolean;
}

interface StorybookPreviewWindow extends Window {
  __STORYBOOK_PREVIEW__?: {
    channel?: {
      emit?: (event: string, payload: unknown) => void;
    };
  };
}

const MAX_CHANNEL_RETRY_FRAMES = 12;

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

function emitGlobalsToFrame(iframe: HTMLIFrameElement | null, globals: CompareGlobals): boolean {
  if (!iframe) return false;
  try {
    const win = iframe.contentWindow as StorybookPreviewWindow | null;
    const channel = win?.__STORYBOOK_PREVIEW__?.channel;
    if (typeof channel?.emit !== "function") return false;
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
    channel.emit("updateGlobals", { globals: nextGlobals });
    return true;
  } catch {
    return false;
  }
}

/** Compare: { render: (_, { id }) => <StudioCompare storyId={id} /> } */
export function StudioCompare({
  storyId, order = ["A", "B", "C"], blinded = true, allowReveal = true,
}: StudioCompareProps) {
  const { scheme, contrast, cvd, density, locale } = usePreferences();
  const [hidden, setHidden] = useState(blinded);
  const manualA11y = useMemo(() => hasManualA11yParam(), []);
  const family = storyId.split("--")[0];

  const currentGlobals: CompareGlobals = useMemo(
    () => ({ scheme, contrast, cvd, density, locale, manualA11y }),
    [scheme, contrast, cvd, density, locale, manualA11y],
  );
  const currentGlobalsSerialized = useMemo(() => serializeGlobals(currentGlobals), [currentGlobals]);

  // Keep each candidate iframe's initial `src` stable across preference switches
  // so Storybook theme updates flow in-place via the child preview channel
  // instead of tearing down and rebooting all three candidate frames.
  const initialSrcGlobalsRef = useRef<Map<string, string>>(new Map());
  const [fallbackGlobalsById, setFallbackGlobalsById] = useState<Record<string, string>>({});
  const iframeRefs = useRef<Map<string, HTMLIFrameElement>>(new Map());
  const loadedFramesRef = useRef<Set<string>>(new Set());
  const appliedGlobalsRef = useRef<Map<string, string>>(new Map());
  const retryTimersRef = useRef<Map<string, number>>(new Map());
  const latestGlobalsRef = useRef(currentGlobals);
  const latestSerializedRef = useRef(currentGlobalsSerialized);
  latestGlobalsRef.current = currentGlobals;
  latestSerializedRef.current = currentGlobalsSerialized;

  const cancelRetry = useCallback((id: string) => {
    const handle = retryTimersRef.current.get(id);
    if (handle !== undefined) {
      window.cancelAnimationFrame(handle);
      retryTimersRef.current.delete(id);
    }
  }, []);

  const syncFrame = useCallback(
    (id: string, attempt = 0) => {
      cancelRetry(id);
      const targetSerialized = latestSerializedRef.current;
      if (appliedGlobalsRef.current.get(id) === targetSerialized) return;
      const iframe = iframeRefs.current.get(id) ?? null;
      if (!iframe) return;
      if (emitGlobalsToFrame(iframe, latestGlobalsRef.current)) {
        appliedGlobalsRef.current.set(id, targetSerialized);
        return;
      }
      // If the iframe has not finished its initial `load` event yet, `onLoad`
      // will trigger `syncFrame(id, 0)` as soon as it mounts.
      if (!loadedFramesRef.current.has(id)) return;
      if (attempt < MAX_CHANNEL_RETRY_FRAMES) {
        const nextHandle = window.requestAnimationFrame(() => syncFrame(id, attempt + 1));
        retryTimersRef.current.set(id, nextHandle);
        return;
      }
      // Safe fallback for non-Storybook hosts without `__STORYBOOK_PREVIEW__`.
      initialSrcGlobalsRef.current.set(id, targetSerialized);
      appliedGlobalsRef.current.set(id, targetSerialized);
      setFallbackGlobalsById((prev) =>
        prev[id] === targetSerialized ? prev : { ...prev, [id]: targetSerialized },
      );
    },
    [cancelRetry],
  );

  useEffect(() => {
    for (const option of order) {
      const id = `${family}--option-${option.toLowerCase()}`;
      if (appliedGlobalsRef.current.get(id) !== currentGlobalsSerialized) {
        syncFrame(id, 0);
      }
    }
  }, [family, order, currentGlobalsSerialized, syncFrame]);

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
          const id = `${family}--option-${option.toLowerCase()}`;
          let srcGlobals = fallbackGlobalsById[id] ?? initialSrcGlobalsRef.current.get(id);
          if (srcGlobals === undefined) {
            srcGlobals = currentGlobalsSerialized;
            initialSrcGlobalsRef.current.set(id, srcGlobals);
            appliedGlobalsRef.current.set(id, srcGlobals);
          }
          return (
            <section key={id}>
              <h2 className="studio-type-title">{label}</h2>
              <iframe
                ref={(node) => {
                  if (node) {
                    iframeRefs.current.set(id, node);
                  } else {
                    cancelRetry(id);
                    iframeRefs.current.delete(id);
                    loadedFramesRef.current.delete(id);
                  }
                }}
                onLoad={() => {
                  loadedFramesRef.current.add(id);
                  if (appliedGlobalsRef.current.get(id) !== latestSerializedRef.current) {
                    syncFrame(id, 0);
                  }
                }}
                title={label}
                src={`./iframe.html?id=${encodeURIComponent(id)}&viewMode=story&globals=${srcGlobals}`}
              />
            </section>
          );
        })}
      </div>
    </main>
  );
}
