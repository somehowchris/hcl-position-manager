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

Center the certified verdict and its actions in the plum field shared with the header. Bring a curved stippled contour landscape up to its lower edge, then let the artwork fade into paper. Center the certificate in that workspace and connect it to the four evidence links. On phones the links follow the certificate and the export dock keeps the primary action in reach. Coral picks out the realizable series. Ink, hatching, glyphs and text identify data and state.

Put the interaction where the user reads the data. Trace the selected operation and its dependencies, pin a dated checkpoint from the timeline or keyboard selector, and use a labeled Fleet outlier to jump to the ledger. Keep the selected value and the relevant action legible on phones. Reduced motion stops transitions. Forced colors retains explicit focus outlines, labels and patterns.

The [workbench visualization design](../../DESIGN.md#workbench-visualizations) records the methods and artwork provenance.
