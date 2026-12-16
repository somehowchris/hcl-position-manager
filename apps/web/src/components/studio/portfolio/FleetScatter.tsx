import { useId, useState, type KeyboardEvent } from "react";
import { usePlotWidth } from "@/lib/usePlotWidth";
import { type Candidate, Num, Page, Risk, Ruler, cap, explanation, fleet, label, tag } from "./Portfolio";
import "./scatter.css";

const points = fleet.filter(row => row.markBase !== null && row.markBase > 0 && row.gapBps !== null)
  .sort((a, b) => a.markBase! - b.markBase!);
const exceptions = points.filter(row => row.gapBps! > cap);
const labels = [exceptions[0], exceptions.at(-1)];
const initial = points.indexOf(exceptions.at(-1)!);

export function FleetScatter({ option }: Candidate) {
  const [index, setIndex] = useState(initial);
  const { ref, width } = usePlotWidth(600);
  const hint = useId();
  const row = points[index]!;
  const height = option === "C" ? 225 : width < 500 ? 280 : 334;
  const left = 37, right = width - 16, floor = height - 29;
  const x = (amount: number) => left + (right - left) * Math.log(amount / 2000) / Math.log(160000 / 2000);
  const y = (gap: number) => floor - gap * (floor - 40) / 320;
  const marks = points.map(p => ({ row: p, x: x(p.markBase!), y: y(p.gapBps!) }));
  const selected = marks[index]!;
  const tickValues = width < 480 ? [2500, 10000, 50000, 125000] : [2500, 5000, 10000, 25000, 50000, 100000];
  const pageSize = option === "C" ? 11 : 5;
  const start = Math.min(points.length - pageSize, Math.max(0, index - Math.floor(pageSize / 2)));
  function navigate(event: KeyboardEvent) {
    const dest = {
      ArrowRight: index + 1, ArrowLeft: index - 1, ArrowDown: index + 1, ArrowUp: index - 1,
      Home: 0, End: points.length - 1, PageDown: index + pageSize, PageUp: index - pageSize,
    }[event.key];
    if (dest === undefined) return;
    event.preventDefault();
    setIndex(Math.max(0, Math.min(points.length - 1, dest)));
  }

  const chart = <div className="pf-map">
    <div className="pf-between"><strong>Exit gap · bp</strong><small>Mark · USDC, log scale</small></div>
    <div ref={ref} role="slider" tabIndex={0} aria-label="Select Fleet point by mark" aria-describedby={hint}
      aria-valuemin={1} aria-valuemax={points.length} aria-valuenow={index + 1}
      aria-valuetext={row.label + ", " + row.gapBps + " bp"} onKeyDown={navigate}
      className="pf-plot" onClick={event => {
        const bounds = event.currentTarget.getBoundingClientRect();
        const distance = (point: typeof selected) =>
          Math.hypot(point.x - event.clientX + bounds.x, point.y - event.clientY + bounds.y);
        let closest = 0;
        marks.forEach((mark, i) => { if (distance(mark) < distance(marks[closest]!)) closest = i; });
        setIndex(closest);
        event.currentTarget.focus({ preventScroll: true });
      }}>
      <svg width="100%" height={height} aria-hidden="true">
        {[0, 100, 200, 310].map(value => <g key={value}>
          <line x1={left} x2={right} y1={y(value)} y2={y(value)} stroke="var(--hairline)" />
          <text x={left - 9} y={y(value) + 4} textAnchor="end">{value}</text>
        </g>)}
        {tickValues.map(value => <text key={value} x={x(value)} y={height - 6} textAnchor="middle">{value / 1000}k</text>)}
        <line x1={left} x2={right} y1={y(cap)} y2={y(cap)} stroke="var(--line-control)" strokeDasharray="4 4" />
        <text x={left} y={y(cap) + 15}>Cap {cap}</text>
        {marks.map(p => <g key={p.row.positionId} transform={"translate(" + p.x + " " + p.y + ")"}>
          {p.row.gapBps! > cap ? <path d="M0 -5 5 0 0 5 -5 0Z" fill="var(--loss-mark)" /> :
            p.row.exceptionNote ? <path d="M0 -4 4 3 -4 3Z" fill="var(--tone-saffron-border)" /> :
            <circle r={option === "A" ? 2.75 : 2} fill="var(--tone-slate-solid)" />}
        </g>)}
        {option === "A" && labels.map((p, i) => <g key={p!.positionId}>
          <path d={"M" + x(p!.markBase!) + " " + (y(p!.gapBps!) - 10) + " v-12"} stroke="var(--brand)" />
          <text x={x(p!.markBase!)} y={17} textAnchor={i ? "end" : "start"}>{tag(p!)} · {p!.gapBps} bp</text>
        </g>)}
        <line x1={selected.x} x2={selected.x} y1={selected.y + 9} y2={floor} stroke="var(--brand)" strokeDasharray="2 3"/>
        <circle cx={selected.x} cy={selected.y} r="8" stroke="var(--brand)" strokeWidth="2" fill="none" />
      </svg>
    </div>
    <div className="pf-between pf-key"><span>○ Within policy</span><span>▲ Review</span><span>◆ Above cap</span></div>
    <small id={hint}>Tap a point or use arrow keys to inspect adjacent positions.</small>
  </div>;

  const evidence = <aside className="pf-point" aria-label="Selected point">
    <div className="pf-between"><span className="pf-id">{tag(row)}</span><Risk row={row} /></div>
    <h2 className="studio-type-section">{label(row)}</h2>
    <p>{row.chain} · {explanation(row)}</p>
    <dl className="pf-pairs">
      <div><dt>Mark</dt><dd><Num value={row.markBase} unit=" USDC" /></dd></div>
      <div><dt>Solo exit</dt><dd><Num value={row.exitBase} unit=" USDC" /></dd></div>
      <div><dt>Gap</dt><dd><Ruler gap={row.gapBps} /></dd></div>
    </dl>
  </aside>;

  const records = <div className="pf-nearby">
    <div className="pf-between pf-foot"><strong>Fleet · by mark</strong><span>{index + 1} / {points.length}</span></div>
    <div role="grid" aria-label="Nearby Fleet positions" aria-rowcount={points.length + 1}
      className="studio-type-table" onKeyDown={navigate}>
      <div role="row" className="pf-neighbor" aria-rowindex={1}>
        {["Position", "Mark", "Solo exit", "Gap"].map(name => <span role="columnheader" key={name}>{name}</span>)}
      </div>
      {points.slice(start, start + pageSize).map((p, i) => <div role="row" key={p.positionId} className="pf-neighbor"
        aria-rowindex={start + i + 2} aria-selected={p === row} tabIndex={p === row ? 0 : -1}
        onClick={() => setIndex(start + i)} ref={element => {
          if (element && p === row && element.parentElement?.contains(document.activeElement)) element.focus({ preventScroll: true });
        }}>
        <span role="rowheader">{tag(p)} <span>{label(p)}</span></span>
        <span role="gridcell"><Num value={p.markBase} /></span>
        <span role="gridcell"><Num value={p.exitBase} /></span>
        <span role="gridcell">{p.gapBps} bp</span>
      </div>)}
    </div>
  </div>;

  return <Page section="Fleet" title="Exit friction" actions={<>
    <span>{exceptions.length} above {cap} bp</span>
    <button onClick={() => setIndex(points.indexOf(exceptions.find(p => p.markBase! > row.markBase!) ?? exceptions[0]!))}>Next outlier →</button>
  </>}>
    <section className="pf-scatter pf-plane" data-option={option}>
      {option === "C" ? <>{records}<div>{chart}{evidence}</div></> : <><div className="pf-map-layout">{chart}{evidence}</div>{records}</>}
    </section>
  </Page>;
}
