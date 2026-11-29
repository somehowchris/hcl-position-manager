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

## Direction contract

THESIS: Replace generic multi-box enterprise crypto chrome with an editorial, alpine-material execution workbench ("Firn & Ice") where unrealized accounting mark (stippled Firn) and verified realizable exit (solid Ice) are legible at a glance and signing authority sits in one unmistakable Cobalt-Glacier focal band and rail.

OWN-WORLD: Warm sunlit bone paper (`#f8f2ea`) with a subtle Dune micro-dot field and deep alpine blue-black night (`#070d17`), paired with one crisp alabaster/night sheet (`1px --rule` hairlines, max one elevated rail card per view), committed Cobalt-Glacier brand ink (`#1542ba` / `#6da5f8`), self-hosted `Instrument Serif` editorial display headlines paired with `Geist Sans` tabular figures and surgical `Geist Mono` hashes/code/ticks, 3-strata alpine peak mark, Firn-stipple vs. Ice-solid data fills, underline tabs, and Dune solid Cobalt pill primary CTAs.

STORY: The operator lands on a calm editorial canvas, immediately reads the verdict hero band and live certificate countdown, verifies the Gap Lens and proportional Proceeds Bridge waterfall, inspects asset flows or the Lonser pill-and-dot Rail Map if needed, and exports a verified unsigned EIP-1559 payload — or immediately understands why signing is locked on Critical HazardSlab, Expired TTL, Empty, or Offline 503 states.

FIRST VIEWPORT: Top minimal hairline bar (3-strata mark + `Glacier` serif wordmark + live stream pill + Light/Dark, CVD+, locale controls) and slim left route nav; 1px horizontal dot-connector lifecycle strip (`Compile → Final`); full-bleed sculptural Cobalt-Glacier Verdict Hero Band (`Instrument Serif` headline, two-voice summary, plan ID + live `expires in m:ss`, unobstructed right-edge stippled alpine horizon) wrapped in an undistorted Seal ring; below it, 2-column asymmetrical layout with open editorial sheet (Dual Valuation Gap Lens + Proceeds Bridge waterfall) on left and the single elevated Sign Rail card (live TTL bar, tabular summary, copyable digests, Dune Cobalt pill Sign CTA, borderless secondary actions) on right.

FORM: Firn & Ice (`ADR-026`, established world retained by explicit user pin) · seed: none (pinned) — "Full 6-route Glacier Ledger workbench — keep Firn & Ice (ADR-026) and have Opus critique & elevate craft across all views; anchored on elsewhere, Chekkit, BookDem, Lonser, and especially Dune".

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
