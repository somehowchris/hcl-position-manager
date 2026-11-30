import { useCallback, useState } from "react";

/** Measure the plot's own column so SVG axis labels keep their CSS-pixel size. */
export function usePlotWidth(initialWidth: number) {
  const [width, setWidth] = useState(initialWidth);
  const ref = useCallback((element: HTMLElement | null) => {
    if (!element) return;
    const update = (inlineSize: number) => {
      if (inlineSize > 0) setWidth(Math.max(220, Math.round(inlineSize)));
    };
    update(element.getBoundingClientRect().width);
    const observer = new ResizeObserver(([entry]) => {
      if (entry) update(entry.contentRect.width);
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  return { ref, width };
}
