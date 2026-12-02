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

Float the top navigation directly inside the Velvet Dusk-Plum field with bare left brand mark, unboxed centered route links (razor active underline, no boxed pill capsule), and two compact flat low-radius right utility controls (hairline wireframe toggle chip + solid cream locale chip).

Center the certified Review Desk verdict (`Instrument Serif` display), concise subtitle, quiet hairline plan/block metadata, and twin low-radius (`4px`) rectangular buttons seated directly astride the luminous curved stippled contour crest so the artwork dissolves seamlessly into warm parchment right above the monochrome verification stack strip.

Frame the centerpiece Unsigned Export certificate as a compact Swiss instrument (`~340px` wide, crisp `2px` plum ink border, zero diffuse drop-shadow cloud, slim warm-sand top bar with emblem badge, deep-plum inner readout chamber with crisp white pill and inset summary box, slim warm-sand bottom footer containing the integrated full-width dark-plum pill export bar and compact hairline receipt proof). Connect it edge-to-edge with **four clean diagonal hairline rays** (no horizontal dead lines), each carrying an inner solid deep-plum interactive evidence pill, an outer translucent dusty-plum context pill, and crisp circular waypoint dots mathematically locked onto the ray line. Follow tightly with the centered four-point star, mixed sans/italic-serif editorial statement, lifecycle strip, and hairline evidence sections.

Unify the five Operate routes (`/rails`, `/positions`, `/score`, `/analytics/history`, `/fleet`) and the public Vocs landing page (`apps/docs/`) around the same crisp architectural component grammar in the preserved Plum / Poppy-Coral / Sand palette: seamless Dusk-Plum header bands with flat `4px` wireframe/solid controls, crisp `1.5px` plum structural card frames (no blurry SaaS drop-shadow fog), dual-register sand-header + deep-plum focal chambers, connected hairline rails with waypoint dots, and full-bleed horizon framing on the docs home page. Keep phone usability, keyboard focus, forced-colors outlines, reduced motion, CVD+ patterns, and zero-custody gates intact throughout.

The [workbench visualization design](../../DESIGN.md#workbench-visualizations) records the methods and artwork provenance.
