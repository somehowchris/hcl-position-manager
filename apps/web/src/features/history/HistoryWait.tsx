"use client";

import React, { useEffect, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";

/** Most analyses are done before this, so the panel does not flash up for them. */
const SHOW_AFTER_SECS = 2;

function formatElapsed(secs: number): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${Math.floor(secs / 60)}:${two(secs % 60)}`;
}

/** Says that an analysis is still running, for how long, and lets the user stop waiting. */
export function HistoryWait({
  startedAt,
  onCancel,
}: {
  readonly startedAt: number;
  readonly onCancel: () => void;
}) {
  const { t } = usePreferences();
  // Measured, not counted: a hidden or sleeping tab misses ticks.
  const [now, setNow] = useState(startedAt);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const elapsed = Math.max(0, Math.floor((now - startedAt) / 1000));
  const shown = elapsed >= SHOW_AFTER_SECS;

  return (
    <section
      className={shown ? "history-query-failure" : "sr-only"}
      data-testid={shown ? "history-wait" : undefined}
    >
      <div className="min-w-0">
        {/* Mounted empty and filled once. The clock stays outside, or it would be read every second. */}
        <div role="status">
          {shown && (
            <>
              <h2 className="type-body-medium">{t("history.waitTitle")}</h2>
              <p className="type-body-sm text-ink-2">{t("history.waitDetail")}</p>
            </>
          )}
        </div>
        {shown && (
          <p className="type-body-sm text-ink-2">
            {t("history.waitElapsed")}{" "}
            <span role="timer" data-testid="history-wait-elapsed" data-ui-number="true">
              {formatElapsed(elapsed)}
            </span>
          </p>
        )}
      </div>
      {shown && (
        <button
          type="button"
          data-testid="history-cancel-btn"
          className="history-quiet-action history-edit-action"
          onClick={onCancel}
        >
          {t("history.cancelWait")}
        </button>
      )}
    </section>
  );
}
