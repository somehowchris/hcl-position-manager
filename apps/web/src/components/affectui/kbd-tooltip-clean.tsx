"use client";

/**
 * Affect UI-inspired MIT Kbd & Tooltip helpers styled strictly with canonical Glacier OKLCH tokens.
 * Zero external runtime dependencies, accessible focus/hover/Escape dismissal, forced-colors safe.
 */

import React, { useId, useState } from "react";

export function Kbd({
  children,
  className = "",
  decorative = false,
}: {
  readonly children: React.ReactNode;
  readonly className?: string;
  readonly decorative?: boolean;
}) {
  return (
    <kbd
      aria-hidden={decorative ? "true" : undefined}
      className={`firn-kbd ${className}`.trim()}
    >
      {children}
    </kbd>
  );
}

export function GlacierTooltip({
  content,
  children,
  align = "center",
}: {
  readonly content: string;
  readonly children: React.ReactElement<{
    "aria-describedby"?: string;
    onMouseEnter?: React.MouseEventHandler;
    onMouseLeave?: React.MouseEventHandler;
    onFocus?: React.FocusEventHandler;
    onBlur?: React.FocusEventHandler;
    onKeyDown?: React.KeyboardEventHandler;
  }>;
  readonly align?: "start" | "center" | "end";
}) {
  const [open, setOpen] = useState(false);
  const tooltipId = useId();
  const alignClass =
    align === "start"
      ? "start-0"
      : align === "end"
        ? "end-0"
        : "start-1/2 -translate-x-1/2";

  const trigger = React.cloneElement(children, {
    "aria-describedby": open
      ? [children.props["aria-describedby"], tooltipId].filter(Boolean).join(" ")
      : children.props["aria-describedby"],
    onMouseEnter: (ev: React.MouseEvent) => {
      setOpen(true);
      children.props.onMouseEnter?.(ev);
    },
    onMouseLeave: (ev: React.MouseEvent) => {
      setOpen(false);
      children.props.onMouseLeave?.(ev);
    },
    onFocus: (ev: React.FocusEvent) => {
      setOpen(true);
      children.props.onFocus?.(ev);
    },
    onBlur: (ev: React.FocusEvent) => {
      setOpen(false);
      children.props.onBlur?.(ev);
    },
    onKeyDown: (ev: React.KeyboardEvent) => {
      if (ev.key === "Escape") setOpen(false);
      children.props.onKeyDown?.(ev);
    },
  });

  return (
    <span className="relative inline-flex items-center">
      {trigger}
      {open && (
        <span
          id={tooltipId}
          role="tooltip"
          className={`firn-popover pointer-events-none absolute bottom-full z-40 mb-2 max-w-xs whitespace-normal px-2.5 py-1.5 type-caption text-ink ${alignClass}`}
        >
          {content}
        </span>
      )}
    </span>
  );
}
