import type { ReactNode } from "react";
import "./execution.css";

export type Option = "A" | "B" | "C";
export type Candidate = { option: Option };

const paths = {
  map: "M3 6h5l3 6h4l3-6h3M3 18h5l3-6m4 0 3 6h3",
  bridge: "M2 17h20M6 21V4m12 17V4M2 12l4-6q6 12 12 0l4 6",
  score: "M8 6l-6 6 6 6m8-12 6 6-6 6M14 3l-4 18",
  fit: "M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6M8 12h8",
  reset: "M4 4v6h6M4 10a8.2 8.2 0 1 1 1 7",
  plus: "M5 12h14M12 5v14",
  minus: "M5 12h14",
  check: "M4 12l5 5L20 6",
  pending: "M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
  caution: "M12 3 1.5 21h21ZM12 9v5m0 2v2",
  block: "M8 2h8l6 6v8l-6 6H8l-6-6V8ZM7 12h10",
  error: "M4 4h16v16H4ZM9 9l6 6m0-6-6 6",
  next: "M4 12h16m-7-7 7 7-7 7",
  steps: "M8 5h13M8 12h13M8 19h13M2 5h2M2 12h2M2 19h2",
};

export function Icon({ name }: { name: keyof typeof paths }) {
  return (
    <svg
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      aria-hidden="true"
    >
      <path d={paths[name]} />
    </svg>
  );
}

export function Flag({
  tone,
  children,
}: {
  tone: "check" | "pending" | "caution" | "block" | "error";
  children: ReactNode;
}) {
  return (
    <span className="ex-flag" data-tone={tone}>
      <Icon name={tone} />
      {children}
    </span>
  );
}

export function Frame({
  title,
  section,
  context,
  children,
}: {
  title: string;
  section: "map" | "bridge" | "score";
  context: ReactNode;
  children: ReactNode;
}) {
  return (
    <main className="ex">
      <header className="ex-header">
        <div className="ex-line">
          <span className="ex-mark">
            <Icon name={section} />
          </span>
          <span className="ex-cap">
            HPM &nbsp; / &nbsp; {{ map: "Execution", bridge: "Settlement", score: "Strategy" }[section]}
          </span>
          <span className="ex-note">Offline preview · Export locked</span>
        </div>
        <div className="ex-line">
          <h1 className="studio-type-page">{title}</h1>
          <div className="ex-group">{context}</div>
        </div>
      </header>
      {children}
    </main>
  );
}

export function num(index: number) {
  return String(index + 1).padStart(2, "0");
}
