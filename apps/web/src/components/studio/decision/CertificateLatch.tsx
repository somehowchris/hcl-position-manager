import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { formatUtcTimestamp } from "@/lib/format/amount";
import { useReview, type Option } from "./Review";

function Seal({ ratio, gap, warning }: { ratio: number; gap: number; warning: boolean }) {
  // The countdown consumes the clockwise arc from its far end. The independent
  // entrance stroke never delays the real deadline or replays on a tick.
  const duration = 120 + Math.round(220 * gap);
  return (
    <svg className="d-seal" viewBox="0 0 52 52" aria-hidden="true" fill="none" strokeWidth="3">
      <g transform="rotate(-90 26 26)">
        <circle cx="26" cy="26" r="22" stroke="var(--hairline)" />
        <circle className="d-seal-entry" cx="26" cy="26" r="22" pathLength="100" strokeDasharray="100"
          stroke="currentColor" style={{ strokeDashoffset: 100 * gap, animationDuration: duration + "ms" }} />
        <circle className="d-countdown" cx="26" cy="26" r="22" pathLength="100" strokeDasharray="100"
          strokeDashoffset={100 * (1 - ratio)} style={{ animationDelay: duration + "ms" }} />
      </g>
      <path d={warning ? "M26 16v12m0 4v3" : "M19 26l5 5 10-11"} stroke="currentColor" strokeWidth="2.5" />
    </svg>
  );
}

export function CertificateLatch({ variant }: { variant?: Option }) {
  const { seconds, deadline, lifetime, sealGap, option } = useReview();
  if (deadline === null || seconds === null) return null;
  const style = variant ?? option;
  const band = seconds === 0 ? "expired" : seconds <= 20 ? "warning" : "nominal";
  const ratio = Math.min(1, seconds / lifetime);
  const label = band === "expired" ? "Expired · Export locked" : band === "warning" ? "Expires soon" : "Time left";
  const absolute = formatUtcTimestamp(deadline / 1000);
  return (
    <div className={"d-ttl d-ttl-" + style} data-band={band}>
      {style === "A" && <Seal ratio={ratio} gap={sealGap} warning={band !== "nominal"} />}
      {style === "C" && <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true" stroke="currentColor" fill="none" strokeWidth="1.7">
        <circle cx="12" cy="12" r="9" /><path d="M12 5v7l4 2" />
      </svg>}
      <div className="d-time">
        <span className="d-row d-label">
          {band !== "nominal" && <StatusGlyph state={band === "warning" ? "caution" : "critical"} decorative />}
          {label}
        </span>
        <span role="timer" aria-live="off" className="d-seconds">{seconds}s</span>
      </div>
      {style === "B" && <div className="d-meter" aria-hidden="true"><span style={{ width: ratio * 100 + "%" }} /></div>}
      {style !== "A" && <time dateTime={new Date(deadline).toISOString()} className="studio-type-code">
        {style === "B" ? absolute : absolute.slice(11)}
      </time>}
    </div>
  );
}
