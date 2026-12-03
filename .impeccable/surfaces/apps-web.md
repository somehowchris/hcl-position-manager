---
version: 1
slug: "apps-web"
primary_target: "apps/web"
related_targets: ["apps/web/src/app/page.tsx","apps/web/src/features/review-desk/ReviewDeskView.tsx","apps/web/src/features/rail-map/RailMapView.tsx","apps/web/src/features/strata/StrataView.tsx","apps/web/src/features/ledger-wall/LedgerWallView.tsx","apps/web/src/features/history/HistoricalAnalyticsView.tsx","apps/web/src/features/score/ScoreEditorView.tsx"]
---

# Surface Brief — Glacier Ledger Workbench (`apps/web`)

- **Scope:** Full 6-route Glacier Ledger local DeFi signing & analytics workbench (`/`, `/rails`, `/positions`, `/fleet`, `/analytics/history`, `/score`).
- **Visitor mode:** Operate (high-stakes financial review, verification, and strategy authoring workstation).
- **Job & audience:** DeFi treasury operators, risk officers, quant/protocol engineers, and portfolio analysts verifying local REVM realizable-exit plans before external EIP-1559 signing, tracing nested claim-graph strata, monitoring 500+ position fleets, and reconstructing RPC-only wallet history.
- **Outcome & proof:** Operator decides in seconds whether a simulated execution plan is safe to sign (or why it is blocked/expired/offline), verifies exact Accounting Mark vs. Realizable Exit friction, inspects multi-wave cross-chain DAG bundles, audits owned vs. look-through strata totals without double-counting, and exports strictly unsigned EIP-1559 payloads or RFC 4180 CSV/JSON reports.
- **States & ranges:** Live `hpm serve` plans (Clean Tier 1, Caution Tier 2, Critical HazardSlab Tier 3, Incomplete Exit, Expired TTL <=0s & Warning <=20s), Empty onboarding (zero plans queued), Offline HTTP 503 (`HPM-API-OFFLINE`, signing locked), `HPM_DEMO=1` non-signable preview banner, 1–520+ fleet positions, 4-layer nested claim trees, archive windows with unpriced gaps, Light/Dark/CVD+, `en-US`/`de-CH`/`pseudo`, `320px`/`390px`/`1440px`.
- **Untouched invariants & anti-goals:** Never compromise `INV-CLI-06` (zero key custody), `ADR-001` (RPC-only), `ADR-010` (zero hardcoded held-out addresses), fail-closed HTTP 503/simulation guards, Garnet HazardSlab authority, CVD+ separability, or tabular numeral legibility. Never regress into 1990s Silverlight double-bezel grey chrome, decorative texture behind numbers, uppercase mono chrome eyebrows, or production fixture switchers.

## Design direction

Float the top navigation and right utility controls (theme toggles + locale selector) directly inside the Velvet Dusk-Plum field with bare left brand mark, unboxed centered route links, razor active underlines, subtle hairline separators, and zero framed boxes.

Center the certified Review Desk verdict, concise subtitle, quiet plan/block metadata, and twin flat borderless CTAs seated directly astride the luminous curved stippled contour crest so the artwork dissolves seamlessly into warm parchment right above the monochrome verification stack strip.

Present the centerpiece Unsigned Export certificate as a single flat, un-nested Swiss sheet (`~340px` wide, whisper-thin `1px` hairline border, zero drop shadow, zero nested dark box or pill cages): slim top header, unified valuation figure and hairline TTL/mark breakdown directly on the sheet, clean full-width export button, and borderless inline receipt digests. Connect it edge-to-edge with four delicate diagonal hairline rays, light hairline-bordered interactive evidence chips, and completely unboxed typographic context callouts directly on the warm parchment canvas.

Keep all five Operate routes (`/rails`, `/positions`, `/score`, `/analytics/history`, `/fleet`) and the public Vocs landing page (`apps/docs/`) strictly flat, open, and timeless in the preserved Plum / Poppy-Coral / Sand palette: unboxed Dusk-Plum header bands with bare metrics, underline tabs, and borderless quiet-tint controls; open parchment canvases separated only by `1px` horizontal and vertical hairlines (zero heavy card frames, zero boxed KPI tiles, zero nested sub-boxes, zero drop-shadow clouds); minimal bottom-ruled form inputs; borderless tonal status badges; and flat top-hairline editorial grids on the docs home page. Keep phone usability, keyboard focus, forced-colors outlines, reduced motion, CVD+ patterns, and zero-custody gates intact throughout.

The [workbench visualization design](../../DESIGN.md#workbench-visualizations) records the methods and artwork provenance.
