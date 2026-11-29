# 11 — Measurable Automated & Agent-Executable UX/UI Validation Framework

- **Spec ID**: `SPEC-11`
- **Status**: `FINAL` (Updated for **`ADR-026` "Firn & Ice"** Brand Identity, Claude Opus 5.5 `xhigh` Round-1 Audit, `ui-sdk.dev` Testing Contracts & Provenance-Verified `ux:evidence` Protocol)
- **Owner**: `@ui-ux-architect` / `@ui-spec-reconciler` / `@plan-governor`
- **Aligned With**: [09-cli-and-api.md](09-cli-and-api.md), [10-ui-ux-design-system.md](10-ui-ux-design-system.md), [026-firn-and-ice-brand-identity.md](../adr/026-firn-and-ice-brand-identity.md), [DEVSECOPS_AND_TOOLING.md](../research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md), [opus55-ux-personality-brief.md](../reviews/opus55-ux-personality-brief.md), [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md), [opus55-phase4-ui-audit.md](../reviews/opus55-phase4-ui-audit.md), [palette-validator.py](../reviews/palette-validator.py)

---

## 1. Mission, Pass Rule & Deterministic Rendering Contract

> **"It should be impossible for an AI coding subagent to ship a broken, generic, inaccessible, or off-brand UI."**

### 1.1 Binding Pass Rule

No UI PR, component, view, or token change inside `apps/web` or `packages/ui` may merge unless ALL THREE conditions hold simultaneously:
1. **Zero `Blocker` gate failures** across Categories `A` through `J`.
2. **Zero unwaived `Major` gate failures** across Categories `A` through `J` (any temporary waiver MUST link an open tracking issue, named owner, rationale, and expiry date `≤ 14` days).
3. **Baseline Matrix & Provenance Green**: All DOM/policy/a11y gates pass across the view matrix, all 5 reduced-matrix baseline screenshots pass, and the PR's real Before/After visual evidence passes `scripts/verify-ux-evidence` (§7).

The **100-point weighted UX Scorecard** (`A`–`J`, summing cleanly to `100` points) is computed on every run and tracked as a **trend metric** (target `≥ 92 / 100`), replacing brittle per-category percentage cutoffs that previously turned single Minor/Major variations into arithmetic noise.

### 1.2 Reduced Baseline Screenshot Matrix (5 Shots per Primary View)

Visual pixel-diff baselines (`I1`) cover **5 deterministic snapshots per primary view** (25 total across the 5 primary views), keeping CI fast and flake-free while DOM/policy gates and nightly jobs cover the wider cross-product:
1. `1440×900` · `data-scheme="light"` · `data-cvd="off"` · `Standard`
2. `1440×900` · `data-scheme="dark"` · `data-cvd="off"` · `Standard`
3. `1440×900` · `data-scheme="light"` · `data-cvd="plus"` (`CVD+`) · `Standard`
4. `390×844` · `data-scheme="light"` · `data-cvd="off"` · `Standard` (Mobile)
5. `1440×900` · `data-scheme="light"` · `data-cvd="off"` · `Dense`

Remaining viewports (`1024px`, `320px` WCAG 1.4.10 reflow) and preferences (`Calm`, `data-contrast="more"`, full CDP vision-deficiency matrix) are enforced via deterministic DOM/policy gates in `ux:render` plus the `nightly` smoke suite.

### 1.3 Deterministic Rendering Contract (Mandatory for `ux:render`, `ux:visual`, `ux:evidence`)

Every Playwright run asserting layout, `stableBounds`, or pixel diffs MUST satisfy ALL FIVE invariants:
1. **Pinned Container & Bundled Fonts**: Run inside the pinned Playwright Linux Docker image with self-hosted `Instrument Serif` (or `Newsreader` for Swiss-German diacritics), `Geist`, `Geist Mono`, and locale fonts baked into the image (never fetching external font CDNs).
2. **Production Build Only**: Target `next build && next start` (NEVER `next dev` / Fast Refresh / HMR overlays).
3. **Frozen Clock**: Call `await page.clock.install({ time: new Date('2026-11-28T14:30:00Z') })` before navigation so relative timestamps, expiry hairlines, and countdowns are deterministic.
4. **Network-Layer Golden Fixtures**: Intercept `/api/hpm/**` via Playwright `page.route()` (or MSW) serving Rust-emitted golden JSON from `apps/web/tests/fixtures/*.json` (`cargo xtask emit-ui-fixtures`, [09-cli-and-api.md](09-cli-and-api.md) §4.6.1). **Zero test hooks or fixture branches in production `apps/web/src/`.**
5. **Frozen Motion & Caret**: Capture screenshots with `{ animations: 'disabled', caret: 'hide' }` after awaiting `[data-app-ready]` and `document.fonts.ready`.

All machine-readable evidence (`scorecard.json`, `lintapple-src.json`, `lintapple-ui.json`, `impeccable-src.sarif`, `palette-report.json`, `axe-report.json`, `manifest.json`, and screenshot composites) writes to `apps/web/test-results/ux-gates/`.

---

## 2. Executable Pipeline & CI Job Topology

```text
Stage 1 — Static Code, Token & Anti-Slop Hygiene (`ux:static`)
  tsc --strict · oxlint --deny-warnings · stylelint (logical CSS) · lintapple source (@shadcn/lint)
  impeccable detect --sarif · palette-validator.py --check --json · i18n & src/ guards · OpenAPI codegen --check
        │ (Exit 0)
        ▼
Stage 2 — Rendered Geometry, ARIA Patterns & Design Policy (`ux:render`)
  Production build in pinned Playwright container + frozen clock + network-layer Rust fixtures
  lintapple expectUI · @axe-core/playwright · @ui-sdk/core/testing (checkPattern, checkDirection, checkServer)
  GlowProvider arbitration & Glow-Off · Carbon 3-of-4 SVG shapes · Domain safety & Verdict state machine
        │ (Exit 0)
        ▼
Stage 3 — Reduced Visual Regression Matrix (`ux:visual`)
  5 deterministic baselines per primary view (maxDiffPixelRatio: 0.001) + squint/hue heuristics
        │ (Exit 0)
        ▼
Stage 4 — Provenance-Verified PR Visual Evidence (`ux:evidence`)
  Same-container Base SHA vs Head SHA Before|After|Diff composites + sha256 manifest + verify-ux-evidence
        │ (Exit 0)
        ▼
Stage 5 — Nightly Runtime Perf, Heap & Full-Matrix Smoke (`ux:nightly`) + Opus 5.5 Escalation (§5)
  Playwright/CDP lab perf traces (throttled CPU), detached-DOM heap leak checks, full 4-CVD & data-contrast="more" smoke
```

### 2.1 Stage-4 Execution Governance (Tooling Boundaries)

- **Playwright is the sole PR CI browser executor** (covering both E2E specs and `@playwright/experimental-ct-react` component tests per `SPEC-10` `GD-02`).
- **`chrome-devtools-mcp`** is reserved for **agent-time runtime diagnostics** and **`ux:nightly`** lab performance / heap-snapshot audits (never a flaky per-PR gate).
- **MIT `cua-driver`** is dropped from web CI gates and retained strictly for optional real-browser extension wallet popup tests if a native browser-extension popup cannot be driven by Playwright.

### 2.2 CI Jobs Summary

| CI Job | Cadence | Exact Checks |
|---|---|---|
| `ux:static` | Every PR | `tsc --strict`, `oxlint --deny-warnings`, `stylelint` (logical properties), `lintapple source`, `impeccable detect --sarif`, `palette-validator.py --check`, `lint:i18n`, `lint:guards` (`src/` only), `@hpm/api-client codegen --check`, Rust/Web number golden parity (`C9`). |
| `ux:render` | Every PR | Production build in pinned Playwright container; `lintapple` `expectUI`, `@axe-core/playwright`, custom DOM gates (`A3`–`J3`), `@ui-sdk/core/testing` `checkPattern` / `checkDirection` / `checkServer`, Playwright CT (`G2`, `M4`). |
| `ux:visual` | Every PR | Reduced 5-shot baseline matrix per primary view under Deterministic Rendering Contract (`I1`–`I3`). |
| `ux:evidence` | Every UI PR | Renders Base SHA + Head SHA in the same container -> `Before \| After \| diff` composites + `manifest.json` + sticky PR comment + `scripts/verify-ux-evidence` (§7). |
| `ux:nightly` | Nightly | Throttled-CPU lab perf (`CLS`, `LCP`, `INP`, `p95`), 20-cycle heap-leak diff (`chrome-devtools-mcp` / CDP), full 4-deficiency CDP emulation matrix (`B8`), `data-contrast="more"` smoke, `320px` & `1024px` full sweep. |

---

## 3. Complete 10-Category, 100-Point Validation Rubric (`A`–`J`)

Weight distribution across all 10 categories: `A(10) + B(18) + C(10) + D(10) + E(14) + F(18) + G(5) + H(5) + I(5) + J(5) = 100`.

### Category A — Tokens & Source Hygiene (10 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| `A1` | Zero raw colors in component TSX (`bg-white`, `text-gray-500`, hex/oklch literals) | `0` | `lintapple source` · `shadcn/no-raw-colors` | **Blocker** |
| `A2` | Zero arbitrary values; static classes; zero primitive restyling; strict TS & `oxlint` clean | `0` | `shadcn/*`, `tsc --strict`, `oxlint --deny-warnings` | Major |
| `A3` | Computed margin, padding, and gap on first-party `[data-slot]` elements ∈ `4px` ladder (`0,2,4,8,12,16,20,24,32,40,48,64,96`); third-party subtrees (`.cm-editor`) excluded | `100%` | Scoped Playwright computed-style scan | Major |
| `A4` | Radius ∈ Firn & Ice ladder (`0` full-bleed hairline sheets / `4` inner chips / `6` badges / `8` inputs & Rail Map corner-ticks / `12` sticky Sign Rail or Inspector card / `pill` Dune Cobalt primary CTA & Lonser Rail Map nodes); zero double-bezel `.glacier-mount` frames | `100%` | `lintapple` `data-ui-radius` / DOM class audit | Major |
| `A5` | Three-voice typography on scoped `[data-slot]` elements: self-hosted editorial display serif (`Instrument Serif` / `Newsreader`, weight `400`, `-0.03em` tracking) strictly on Brand Wordmark, Verdict Hero Lead (`44–60px`), and Route View Headlines; `Geist` Sans (`{400, 500}`) on all financial figures, controls, labels, tables & prose; `Geist Mono` strictly on hashes, blocks, HCL code (`.cm-scroller`), and chart axis ticks — ZERO uppercase mono micro-chrome labels; bans Inter/Roboto/Arial/Helvetica | `100%` | Scoped computed-style scan + `lintapple` | Major |
| `A6` | Scoped `[data-slot]` zero `transition: all`; durations ∈ `{80, 120, 200, 320, 480}ms`; easing ∈ tokens | `0` violations | Stylelint + `oxlint` custom rule | Minor |
| `A7` | Zero background gradients, zero `background-clip: text`, zero one-sided borders on rounded boxes, zero Unicode pictograph/emoji status icons in web DOM, zero low-contrast `<3:1` focus rings (Trope #20), zero OpenAPI drift, zero forbidden non-RPC APIs, zero hardcoded held-out benchmark addresses in `apps/web/src/` (`tests/` E2E specs permitted) | `0` | DOM scan + `lint:guards` (`src/` only) + `codegen --check` | **Blocker** (guards) / Major |

### Category B — Contrast, Color, Neon Discipline & Color Blindness (18 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| `B1` | `axe-core` with `wcag2a, wcag2aa, wcag21aa, wcag22aa` | `0` violations | `@axe-core/playwright` | **Blocker** |
| `B2` | Normative WCAG 2.2: body/UI text `≥ 4.5:1` (`≥ 3:1` large); decision-critical text (`<Amount>`, verdict, Sign rail) rendered in `--ink` **`≥ 7:1` AAA** by construction. APCA-W3 `Lc` logged as advisory using `fontLookupAPCA` | `100%` | Computed-color contrast walker | Major |
| `B3` | Non-text WCAG 1.4.11 `≥ 3:1` (borders, focus rings, SVG chart marks) across `canvas`, `surface`, `well`, AND `raised`; Light `saffron-mark` & `signal-core` carry mandatory ink-grade outlines | `100%` | SVG fill/stroke vs. backdrop scan | Major |
| `B4` | Focus ring `2px solid var(--signal-ink)` (`≥ 3:1`, never translucent grey, never neon); NEVER occluded by sticky header, mobile Sign bar, or Execution Dock (WCAG 2.4.11, 2.4.13) | `0` obscured | Keyboard Tab-walk + bounding-box intersection | **Blocker** |
| `B5` | **Cherenkov Neon Arbitration & Glow-Off (`M1`)**: `GlowProvider` guarantees `≤ 1` `[data-glow]` besides `:focus-visible` following `armed-sign > live-node > now-marker > active-selection`; neon pixels (excluding `[data-logo]`) `≤ 1.5%` light / `≤ 2.5%` dark; `≤ 1` pulse; stripping `[data-glow]` halos leaves armed & live states identifiable by stroke + label (`M1`) | Pass | DOM arbitration assertion + pixel histogram + Glow-Off test | **Blocker** |
| `B6` | **Carbon 3-of-4 via SVG `<StatusGlyph>`**: every status renders inline SVG with unique `data-shape` enum + localized `aria-label`; `<GlyphSetProvider>` enforces zero mixing of outlined & filled indicators in one view | `100%` | DOM check | **Blocker** |
| `B7` | **66-Token "Firn & Ice" Palette Math Gate (`palette-validator.py`, `ADR-026` & `M7`)**: parses `tokens.css` (and SPEC-10 `--from-spec`) with **ZERO out-of-gamut allow-lists**; validates 100% sRGB gamut across all `66` tokens (`33` Light + `33` Dark), Firn & Ice brand AAA checks (`--glacier` on `canvas`/`surface` `≥ 7.00:1`, `--on-glacier` on `--glacier-field` `≥ 7.00:1`, primary CTA `≥ 7.00:1`, `ΔE_OK ≥ 0.10` from `--signal-core`), text on `canvas`/`surface`/`well`/`raised`/own `wash`, marks & `line-control` on `canvas`/`surface`/`well`/`raised`, per-scheme `CVD+` (`≥ 3:1` + `ΔL ≥ 0.20` + mutual lum CR `≥ 2:1` + Machado `≥ 0.20`), Firn stipple-vs-Ice solid density contrast, ink ramp step ratios (`≥ 1.45` light / `≥ 1.50` dark), dark `signal-ink != signal-core` & signal exclusivity (`ΔE_OK ≥ 0.10`), Machado-2009 key pairs (`≥ 0.090`), advisory APCA, `--json` output | Exit `0` | `docs/reviews/palette-validator.py --check` (`scripts/verify-palette.sh`) | **Blocker** |
| `B8` | Unique `data-shape` enum per distinct status state asserted in DOM + nightly CDP `Emulation.setEmulatedVisionDeficiency` pass (`protanopia`, `deuteranopia`, `tritanopia`, `achromatopsia`) verifying zero state collapse | Pass | DOM assertion + nightly CDP pass | Major |
| `B9` | `forced-colors: active`: SVG `<StatusGlyph>` uses `currentColor`, SVG `<pattern>` fills survive, focus remains visible | `0` info loss | `page.emulateMedia({ forcedColors: 'active' })` | Major |

### Category C — Typography & Financial Numbers (10 points)

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| `C1` | Every `<Amount>` renders in `--ink`, carries `data-ui-number` + `tabular-nums lining-nums` + `<bdi dir="ltr">` | `100%` | Major |
| `C2` | Numeric columns right-aligned; final digit x-position constant within `±0.5px` per column | `100%` | Major |
| `C3` | Every signed number uses explicit `+` or Unicode minus `−` (`U+2212`); directional arrows appear ONLY on standalone time deltas (never inside `Δ` columns) | `100%` | Minor |
| `C4` | Unpriced-asset fixture (`ValuationOutcome::Unpriced`) renders `—` + `"unpriced"` chip, NEVER `"0"`; partial totals prefix `"≥"` with `<StatusGlyph state="incomplete" />` | Pass | **Blocker** |
| `C5` | Zero `K`/`M` compact notation and zero mixed currencies inside Review Desk, Plan Inspector, or Approval DOM | `0` | Major |
| `C6` | Letter-spacing `≥ -0.03em`; uppercase `micro` strictly on stage chips, axis ticks, legend keys (table headers are Sans `12px/500` sentence case); zero eyebrows above `h1`–`h3` | `0` | Minor |
| `C7` | Prose measure `≤ 75ch`; `text-wrap: balance` on headings, `text-wrap: pretty` on prose | `100%` | Minor |
| `C8` | Live update cycle: `lintapple` `stableBounds` width delta `≤ 1px` | Pass | Major |
| `C9` | **Number Golden Parity (`M5`)**: shared golden table runs through BOTH Rust and Web (`src/format/amount.ts`) formatters across `en-US`, `de-CH`, `fr-CH`, `ja` covering `-0`, subscript tiny values (`0.0₅42`), `> 1e9`, 18-decimal precision, and `Unpriced` | `100%` match | Major |
| `C10` | **Long-Content Truncation (`M6`)**: long identifiers (`PT-aBasWstETH-25DEC2025`, long ENS names, long protocol labels) middle-truncate cleanly without clipping and expose the full value on keyboard focus | Pass | Minor |

### Category D — Layout, Rhythm & Runtime Performance (10 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| `D1` | `lintapple` browser check: zero clipped text (`data-ui-content`), within viewport, control insets, gaps `≥ 8px` (`data-ui-actions`), alignment rules, tooltip Escape/focus/resize | `0` findings | `lintapple` / `expectUI` | Major |
| `D2` | Reflow at `320px`: zero horizontal page scroll (WCAG 1.4.10); tables scroll inside containers | Pass | Playwright viewport audit | **Blocker** |
| `D3` | Text-spacing injection (WCAG 1.4.12) & `200%`/`400%` zoom cause zero overlap or content loss | Pass | Playwright CSS injection | Major |
| `D4` | Targets `≥ 24×24px` (WCAG 2.5.8); primary actions `≥ 36px` desktop / `44px` touch | `100%` | Computed bounding-box scan | Major |
| `D5` | **Editorial Sheet + Hairline Surface Discipline (`ADR-026`)**: zero `.glacier-mount` double-bezel frames, zero grey-well pressed-pill segmented toggles, zero bordered card-in-card nesting; at most **ONE** elevated card per view (sticky Sign Rail / Inspector); Rail Map uses Lonser pill nodes + corner-tick atomic brackets (`≤ 2` levels deep); page-level verdict band switches cleanly between full-bleed Glacier-blue Clean band, Saffron-ruled paper Caution band, and 4-sided Garnet Hazard Slab | `0` | DOM nesting & class audit | Major |
| `D6` | `CLS ≤ 0.01` globally AND **`0` layout shifts originating inside signing surfaces**; **ZERO console errors / hydration warnings / failed or non-RPC network calls** (PR Blocker). Lab perf (`LCP ≤ 1800ms`, `INP < 200ms` @ 1,000 rows, scroll `p95 < 16.7ms`) measured under stated CPU throttling in pinned CI container; 20-cycle detached-DOM heap leak audit (`< 5 MiB`) runs in `ux:nightly` | Pass | Playwright PR assertions + `ux:nightly` CDP/`chrome-devtools-mcp` | **Blocker** (console/RPC/signing CLS) / Major |
| `D7` | Exactly ONE `[data-variant="primary"]` visible per view | Pass | DOM count check | Minor |
| `D8` | **Hierarchy Budget (`M2`)**: exactly `1` `h1`, `≤ 1` `display`, `≤ 4` `figure`, and a Two-Voice Header on all 5 primary views | Pass | DOM audit | Major |
| `D9` | **Mobile Review Desk (`M11`)**: at `390px`, sticky bottom Sign bar never occludes focused elements and 4-column Sign Rail collapses cleanly into sheet | Pass | Playwright `390px` Tab-walk | Major |

### Category E — Graph, Tree & Time-Series Clarity (14 points)

Tested on deterministic Rust-emitted fixtures of **10, 50, and 200 nodes**, 4-layer nested Strata, and 90-day multi-chain Historical Analytics:

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| `E1` | Node–node overlaps = `0`; edge segments crossing non-endpoint node boxes = `0` | `0` | **Blocker** |
| `E2` | Edge crossings do not regress vs. pinned fixture baseline; `≥ 95%` of segments orthogonal or `45°` | Pass | Major |
| `E3` | Status update moves `0` nodes `> 1px` (guaranteed by DAG-hash ELK layout cache); adding one node moves `≤ 10%` of nodes `> 8px` | Pass | Major |
| `E4` | Every SVG `atomic-bundle` Lock Bracket box encloses all of its atomic bundle members and zero outsiders | Pass | Major |
| `E5` | Every cross-chain edge carries `≥ 1` `bridge-*` checkpoint with text state (`parallel_pre_async` & `sequential_source_first` fixtures) | Pass | Major |
| `E6` | At every semantic zoom tier: zero rendered text `< 11px`; visible label boxes never intersect | Pass | Major |
| `E7` | Synchronized Steps `role="grid"` (with dependency column) exists; canvas Plate `<button>`s traverse in topological order via roving tabindex + `[`/`]` lane switching; Strata exposes `role="treegrid"`; drag/pan has keyboard/button alternatives via `useRailViewport()` (WCAG 2.5.7); verified with `checkPattern` | Pass | **Blocker** |
| `E8` | Collapsed Strata parent retains children's `caution` warnings and debt badges | Pass | Major |
| `E9` | Path hover dims non-path elements `≤ 0.35`; History hover shows readout only (zero fetches, zero CLS), while Pin loads exact per-chain `{chain: block_number, block_hash}` Strata in Inspector | Pass | Minor |

### Category F — Domain Truth & Safety UX (18 points)

| ID | Gate | Severity |
|---|---|---|
| `F1` | Critical anomaly fixture (unlimited approval or unexpected outflow) replaces verdict Mount with 4-sided Garnet **Hazard Slab** + true SVG octagon `<StatusGlyph state="critical" />`; header `"Do not sign."`; Sign disabled with `aria-describedby`; zero toast; override requires typed verification phrase (**paste allowed**, WCAG 3.3.8) | **Blocker** |
| `F2` | Every Review value displays a **Ghost & Solid** `onchain_mark_base` / `swap_realizable_base` pair OR `"exit unavailable"` (`Locked`/`NoExecutableRoute`) — oracle NEVER substituted | **Blocker** |
| `F3` | Gas displays EVM gas units, execution fee, Base L1 data fee + operator fee (on L2 fixtures), blob fee, and total in `base_currency`, each labeled predicted or simulated | **Blocker** |
| `F4` | Certificate expiry displays absolute + remaining time (via `--ink-3` hairline); warns at `T−20s`; on expiry Sign disables and `"Re-simulate"` becomes primary; zero flashing (WCAG 2.2.1) | **Blocker** |
| `F5` | Every `<Amount>` in Review Desk and Approval opens `<ProvenancePopover>` via keyboard (`i` / `Enter`) | Major |
| `F6` | Addresses are EIP-55 checksummed, middle-truncated `≥ 6+4` chars, copyable, full-readable on focus, wrapped in `<bdi dir="ltr">`; ENS always displays resolved address | Major |
| `F7` | Look-through fixture (`is_look_through_only = true` layers): portfolio totals equal sum of owned custody claims ONLY (zero double counting) | **Blocker** |
| `F8` | Illustrative figures carry `"illustrative"` label; Proceed Bridge & Attribution Bridge separate Net Contributions cleanly | Major |
| `F9` | **Verdict State Machine (`M3`)**: all 7 conditions in `SPEC-10` §6.1 `deriveVerdict(report, now)` verified end-to-end against golden fixtures for exact lead text, primary action, and Sign enablement | **Blocker** |
| `F10` | **Tiered Confirmation Parity**: Tier 2 warning, high-value, and incomplete-exit fixtures require typing last 6 hex characters of `approval_digest` with **paste allowed** before `<SignButton>` unlocks | **Blocker** |
| `F11` | **Historical Analytics Truth**: aligned Exit Gap (`bps`) strip rendered; Value/TWR toggle + single window MWR KPI; Net Contributions separated in Slate; zero interpolation across `Unpriced`/`Incomplete` checkpoints (`incomplete` glyph + `≥` totals); per-chain timestamp Pin; client-side Reconcile CSV/JSON parity with `hpm analyze --reconcile-export` | **Blocker** |

### Category G — Motion & Component States (5 points)

| ID | Gate | Severity |
|---|---|---|
| `G1` | Under `reducedMotion: 'reduce'`: zero transforms, zero pulses, `5s` discrete Snapshot Pin hairline; screenshots identical after `1s` | Major |
| `G2` | **Playwright Component Testing + View-Level State Inventory (`M4`)**: CT covers all 8 component states (`default`, `hover`, `focus-visible`, `active`, `disabled`, `loading`, `error`, `empty`) + Bencho interactions; full-page route-mocked specs capture all 6 view-level states (`empty`, `loading` with stage/fraction text, `partial`/`incomplete`, `stale`, `error`, `critical`) across all 5 primary views | Major |
| `G3` | Zero count-up animations; shimmer `≤ 2` cycles before stage text; lifecycle ops use `<PearlChain>` (`Timeline`), while checkpoint backfills use `<FractionHeader>` | Minor |
| `G4` | `aria-live="polite"` regions throttled `≤ 1` per `5s`; critical anomalies use `role="alert"` exactly once | Major |

### Category H — Internationalisation (5 points)

| ID | Gate | Severity |
|---|---|---|
| `H1` | `+40%` accented pseudo-locale causes zero truncation or overflow of critical labels (`lintapple` `data-ui-content`) | Major |
| `H2` | **RTL Structural Readiness**: logical CSS properties only (`stylelint-use-logical`) + `@ui-sdk/core/testing` `checkDirection` pass from Phase 4 Day 1; Phase 5 `ar`/`he` mirrors timelines & Flow Ledger while isolating numbers/addresses/HCL in `<bdi dir="ltr">` | **Blocker** (logical CSS & when RTL locales enabled) |
| `H3` | Phase 4 `en-US` & `de-CH` (Phase 5: `fr-CH`, `it-CH`, `ja`, `zh-Hans`) format exclusively via `Intl.NumberFormat` v3 string input with `U+2212` minus replacement; zero hardcoded separators | Major |
| `H4` | Zero tofu: `document.fonts.check()` passes for every active locale's bundled fonts (Geist + Phase 5 Noto script subsets) | Major |
| `H5` | Zero literal JSX strings (`lint:i18n`); ICU plural rules verified for active locales (including Arabic's 6 plural forms in Phase 5) | Major |

### Category I — Visual Regression & Aesthetic Heuristics (5 points)

| ID | Gate | Severity |
|---|---|---|
| `I1` | Playwright `toHaveScreenshot({ maxDiffPixelRatio: 0.001, animations: 'disabled', caret: 'hide' })` against approved baselines across the 5-shot-per-view reduced matrix under the Deterministic Rendering Contract (§1.3) | Major |
| `I2` | Distinct hue clusters (`C > 0.05`) per screenshot `≤ 5`, excluding `[data-logo]` protocol/token logos | Minor |
| `I3` | Blurred grayscale squint test (`σ = 6px`): Two-Voice verdict header and primary CTA rank among top 3 highest-contrast regions | Minor |
| `I4` | `npx impeccable detect --sarif` + `/impeccable audit` & `critique`: zero P0/P1 findings; craft-floor checklist green | Major |

### Category J — Agent Safety & Determinism (5 points)

| ID | Gate | Tool | Severity |
|---|---|---|---|
| `J1` | **Agent Safety Contract (`M8`)**: every signing, approval, hazard-override, and policy-cap control carries `data-agent-confirm="<non-empty consequence sentence>"` (never empty or boolean); session tokens, RPC keys, and sensitive inputs sit under `data-agent-hidden` / `data-agent-secret`; WebMCP read-only guard refuses `act` on `/plan` & `/executions/*` and returns `allow() => false` whenever `step.confirm` is set | Playwright DOM + unit test | **Blocker** |
| `J2` | **Hydration Determinism (`M9`)**: zero `Date.now()` / `Math.random()` in SSR render (`@ui-sdk/core/testing` `checkServer` pattern); relative times render client-only inside `<time dateTime>` whose SSR text is absolute UTC; cookie-backed `locale`/`baseCurrency`/`density` yield zero React hydration warnings | Playwright + `checkServer` | **Blocker** |
| `J3` | **ARIA APG Interaction Patterns (`M10`)**: `@ui-sdk/core/testing` `checkPattern` passes for `tabs`, `toolbar`, `listbox`, `dialog`, `alertdialog`, `menu`, `combobox`, and Strata `treegrid` | Playwright + `checkPattern` | Major |

---

## 4. Concrete Tooling Configs & Deterministic Test Harness

### 4.1 Valid Documented `apps/web/ui-policy.json` (`lintapple`)

```json
{
  "minControlGap": 8,
  "controlGapRules": [
    { "selector": "[data-slot='segmented-control']", "minGap": 2 },
    { "selector": "[data-slot='toggle-group']", "minGap": 2 },
    { "selector": "[data-ui-actions='review-sign-rail']", "minGap": 12 }
  ],
  "contentInsetRules": [
    {
      "selector": "[data-slot='mount']",
      "contentSelector": "[data-slot='mount-inner']",
      "insets": { "top": 6, "right": 6, "bottom": 6, "left": 6 }
    },
    {
      "selector": "[data-slot='plate']",
      "contentSelector": "[data-slot='plate-well']",
      "insets": { "top": 6, "right": 6, "bottom": 6, "left": 6 }
    },
    {
      "selector": "[data-slot='sidebar-row']",
      "contentSelector": ".icon, .label",
      "insets": { "left": 8, "right": 8 }
    }
  ],
  "iconSizeRules": [
    { "selector": "[data-status-glyph]", "sizes": [16, 20] },
    { "selector": "[data-slot='toolbar'] svg", "sizes": [16, 20] }
  ],
  "alignmentRules": [
    { "selector": "[data-slot='kpi-strip']", "itemSelector": "[data-ui-align-item]", "alignment": "start" },
    { "selector": "[data-slot='dual-val-row']", "itemSelector": "[data-ui-number]", "alignment": "end" }
  ],
  "layoutSeparationRules": [
    {
      "selector": "[data-slot='kpi-card']",
      "before": "[data-slot='kpi-label']",
      "after": "[data-slot='kpi-value']",
      "axis": "vertical",
      "minGap": 4,
      "maxGap": 12
    }
  ],
  "states": [
    {
      "name": "Live price tick keeps tabular width stable",
      "action": "click",
      "selector": "[data-testid='simulate-tick']",
      "ready": { "selector": "[data-testid='net-exit-figure']", "expectedText": "4,812.21" },
      "stableBounds": [
        { "selector": "[data-testid='net-exit-figure']", "properties": ["width"], "tolerance": 0.5 }
      ]
    },
    {
      "name": "Async strategy toggle keeps toolbar stable",
      "action": "click",
      "selector": "[data-testid='async-mode-sequential']",
      "ready": { "selector": "[data-testid='dag-async-mode-badge']", "expectedText": "sequential_source_first" },
      "stableBounds": [
        { "selector": "[data-testid='plan-toolbar']", "properties": ["height", "y"], "tolerance": 0.5 }
      ]
    }
  ]
}
```

### 4.2 Deterministic Playwright + `lintapple` + `axe-core` + `checkPattern` Harness (`apps/web/tests/ux-gates/ux.spec.ts`)

Serves Rust-emitted golden fixtures via `page.route('/api/hpm/**')` against the real `/plan` route (zero `/plans/fixture-*` route drift, zero test scaffolding in `src/`):

```ts
import fs from 'node:fs';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { expectUI } from 'lintapple/playwright';

const CRITICAL_PLAN = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../fixtures/plan-critical-unlimited-approval.json'), 'utf8'),
);

const MATRIX = [
  { name: 'light-1440', scheme: 'light', cvd: 'off', density: 'standard', viewport: { width: 1440, height: 900 } },
  { name: 'dark-1440', scheme: 'dark', cvd: 'off', density: 'standard', viewport: { width: 1440, height: 900 } },
  { name: 'cvd-plus-1440', scheme: 'light', cvd: 'plus', density: 'standard', viewport: { width: 1440, height: 900 } },
  { name: 'light-390', scheme: 'light', cvd: 'off', density: 'standard', viewport: { width: 390, height: 844 } },
  { name: 'dense-1440', scheme: 'light', cvd: 'off', density: 'dense', viewport: { width: 1440, height: 900 } },
] as const;

for (const cfg of MATRIX) {
  test(`review-desk critical ${cfg.name}`, async ({ page }, info) => {
    await page.setViewportSize(cfg.viewport);
    await page.clock.install({ time: new Date('2026-11-28T14:30:00Z') });
    await page.context().addCookies([
      { name: 'hpm_locale', value: 'en-US', domain: '127.0.0.1', path: '/' },
      { name: 'hpm_base_currency', value: 'USDC', domain: '127.0.0.1', path: '/' },
      { name: 'hpm_density', value: cfg.density, domain: '127.0.0.1', path: '/' },
    ]);
    await page.addInitScript(({ scheme, cvd }) => {
      document.documentElement.dataset.scheme = scheme;
      document.documentElement.dataset.cvd = cvd;
    }, { scheme: cfg.scheme, cvd: cfg.cvd });

    // Network-layer golden fixture emitted by `cargo xtask emit-ui-fixtures`
    await page.route('**/api/hpm/api/v1/plans/**', async (route) => {
      await route.fulfill({ json: CRITICAL_PLAN });
    });

    await page.goto('/plan');
    await page.locator('[data-app-ready]').waitFor();
    await page.evaluate(() => document.fonts.ready);

    await expectUI(page, info); // lintapple: A4, C1, C8, D1

    const axe = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(axe.violations).toEqual([]); // B1

    // Cherenkov arbitration (B5) & Hazard Slab verdict (F1/F9)
    expect(await page.locator('[data-glow]').count()).toBeLessThanOrEqual(1);
    await expect(page.getByRole('heading', { level: 1 })).toContainText(/Do not sign\./);
    await expect(page.locator('[data-status-glyph][data-shape="critical"]')).toBeVisible();

    // Agent safety contract (J1): every signing trigger carries non-empty consequence sentence
    const signBtn = page.getByTestId('sign-execute-btn');
    await expect(signBtn).toBeDisabled();
    const confirmAttr = await signBtn.getAttribute('data-agent-confirm');
    expect(confirmAttr && confirmAttr.trim().length).toBeGreaterThan(20);

    // Deterministic visual baseline (I1)
    await expect(page).toHaveScreenshot(`plan-critical-${cfg.name}.png`, {
      maxDiffPixelRatio: 0.001,
      animations: 'disabled',
      caret: 'hide',
    });
  });
}
```

### 4.3 Diagnostics & Nightly Audit Protocols (`chrome-devtools-mcp` & Optional `cua-driver`)

1. **`chrome-devtools-mcp` (Agent Diagnostics & `ux:nightly` Lab Performance / Heap Gate)**:
   - Run against the production build inside the pinned CI container with documented CPU throttling.
   - Verify `0` console errors / hydration warnings, `0` unexpected 4xx/5xx or unauthorized non-eRPC calls, `CLS ≤ 0.01` (`0` inside signing surfaces), `LCP ≤ 1800ms`, `INP < 200ms` (1,000-row virtualized Strata), scroll `p95 < 16.7ms`, and `< 5 MiB` heap growth / `0` detached DOM leaks across 20 cycles of Rail Map pan/zoom + SSE streams.
2. **Playwright E2E Journeys (Primary CI Executor; Optional MIT `cua-driver` Only for External Extension Popups)**:
   - **Journey 1**: HCL Authoring -> `miette` Quick-Fix -> Rail Map -> Review Desk (verify Hazard Slab replaces verdict Mount & blocks Sign; clean plan triggers `"The Seal"` and unlocks Tier 1 Sign; warning/high-value unlocks Tier 2 6-char digest with paste allowed).
   - **Journey 2**: Cross-Chain Async Boundary (`parallel_pre_async` vs `sequential_source_first` on ephemeral fork -> bridge arrival -> fresh local REVM re-sim -> explicit Phase B re-approval).
   - **Journey 3**: **Historical Analytics Generalization Proof** on `/analytics/history` against live Minikube `erpc` (testing arbitrary addresses and, during the Held-Out Validation Gate, the 3 held-out addresses `0xb001000000000000000000000000000000000001`, `0xb002000000000000000000000000000000000002`, `0xb003000000000000000000000000000000000003` verifying client-side Reconcile tab & CSV/JSON parity with `hpm analyze --reconcile-export`).
   - *(License Firewall if `cua-driver` is ever invoked for an external wallet extension popup: MIT core `cua-driver` + semantic snapshots ONLY; REJECT `cua-perception` / OmniParser AGPL-3.0.)*

---

## 5. Claude Opus 5.5 (`xhigh`) Visual Personality Escalation Protocol

### 5.1 Mandatory Escalation Triggers
Escalate with the full `ux:evidence` composite bundle (`1440` Light/Dark/CVD+ + `390` Mobile Light + `1440` Dense) + `scorecard.json` + `tokens.css` diff whenever:
1. Any of the 5 primary views (**The Review Desk**, **The Rail Map**, **Strata**, **The Ledger Wall / Historical Analytics**, **The Score**) is created or structurally redesigned.
2. Any token in `apps/web/src/styles/tokens.css` changes.
3. Trend Scorecard lands in `< 94` OR `/impeccable audit` flags any layout/hierarchy advisory.
4. Before `M4` (Web UI Complete) and `M5` (Minikube E2E Release) sign-offs.

### 5.2 Opus 5.5 (`xhigh`) 10-Point Personality & Anti-Slop Checklist (`PASS | REVISE | REJECT`)
- [ ] **P01 — Unmistakable "Firn & Ice" Originality (`ADR-026`)**: Warm sunlit bone `--paper` + Dune micro-dot field + crisp alabaster `--sheet` + committed Cobalt-Glacier `--glacier`/`--glacier-field` brand ink + editorial display serif (`Instrument Serif`/`Newsreader`) + calm dark ink hierarchy + single rationed Cherenkov neon live wire + three-strata alpine glacier peak mark (zero `<StatusGlyph>` collision) — NOT beveled Silverlight chrome, NOT monochrome shadcn, NOT crypto-casino neon.
- [ ] **P02 — Cherenkov Neon Restraint & Separation**: Dark `--signal-ink != --signal-core`, `GlowProvider` single-claimant arbitration, Glow-Off legibility, neon vanishes instantly on stale cert or critical alert.
- [ ] **P03 — Editorial Hairlines, Single-Card Ceiling & Stippled Horizon Restraint**: Zero `.glacier-mount` double bezels, zero grey-well pressed pills, full-width `1px` `--rule` hairlines + `40–48px` vertical rhythm, max ONE elevated card per view (Sign Rail / Inspector), bespoke stippled alpine horizon SVG strictly in empty/onboarding/offline/sealed states (NEVER behind figures), and page-level Hazard Slab on Critical.
- [ ] **P04 — Review Desk Gravitas & Firn-vs-Ice Clarity**: Sculptural Glacier-blue Clean Verdict Band (`--on-glacier` editorial serif lead) / Saffron-ruled Caution / Garnet Hazard Slab, `--ink` AAA `<Amount>`, Firn stipple (Ghost) vs Ice solid (Solid) bar with Gap Lens (`>= 48px`) and anchored `<DimensionLine>`, proportional floating Proceeds Bridge waterfall, Tier 2 6-char digest parity, and Dune Cobalt pill primary CTA make a $50k+ verdict unmistakable in `< 5s`.
- [ ] **P05 — Lonser-Style Rail Map Transit Clarity**: Crisp pill nodes joined by `1px` orthogonal/45° edges with circular port dots, whisper-tinted chain bands, corner-tick atomic brackets (`≤ 2` levels deep, zero edges crossing bracket labels), fit-to-content zoom floor `≥ 0.9` for text tier (`≥ 11px`), and Steps `role="grid"` read like a Swiss railway diagram.
- [ ] **P06 — Strata Anti-Double-Count Clarity**: Owned claims vs `"≈ exposure"` (`is_look_through_only`) look-through rows in `role="treegrid"` and inline Strata bars make 4-layer nested stacks immediately legible.
- [ ] **P07 — Historical Analytics Domain Truth**: Value/TWR curve + aligned Exit Gap (`bps`) strip, window MWR KPI, Net Contributions separated in Attribution Bridge + diverging Period Bars (zero stacked areas), no-interpolation gaps, timestamp-pinned Strata, and local Reconcile tab.
- [ ] **P08 — 100s-Position Fleet Calmness**: `"Needs you"` exception queue + virtualized Strata rows keep 500+ positions composed and free of badge clutter.
- [ ] **P09 — Authored Motion Restraint ("The Seal")**: Clockwise `480ms` certification ring plays strictly on new-certificate transition; zero count-up gimmicks; crisp reduced-motion parity.
- [ ] **P10 — Zero Banned Tropes**: Zero of the **20** banned tropes (`SPEC-10` §2.3) anywhere in screenshots or DOM.

> **Resolution Rule**: Any `REJECT` or `> 2` `REVISE` items block completion; iterate via `/impeccable polish` / `/distill` / `/layout`, re-run all CI jobs, and re-submit until approved.

---

## 6. Executable Scripts (`apps/web/package.json`)

```json
{
  "scripts": {
    "ux:static": "pnpm typecheck && npx oxlint --deny-warnings src && pnpm lint:css-logical && npx lintapple source 'src/**/*.tsx' --json > test-results/ux-gates/lintapple-src.json && npx impeccable detect --sarif src > test-results/ux-gates/impeccable-src.sarif && python3 ../../docs/reviews/palette-validator.py --check --json src/styles/tokens.css > test-results/ux-gates/palette-report.json && pnpm lint:i18n && pnpm lint:guards && pnpm --filter @hpm/api-client codegen --check && pnpm test:format-parity",
    "ux:render": "npx playwright test tests/ux-gates/render-policy-a11y.spec.ts tests/ux-gates/graph-safety-i18n.spec.ts --reporter=json && npx playwright test -c playwright-ct.config.ts --reporter=json",
    "ux:visual": "npx playwright test tests/ux-gates/ux.spec.ts --reporter=json",
    "ux:evidence": "tsx scripts/ux-evidence.ts --base-sha \"$BASE_SHA\" --head-sha \"$HEAD_SHA\" --out test-results/ux-gates/evidence",
    "ux:scorecard": "tsx scripts/ux-scorecard.ts --max-blockers 0 --max-unwaived-majors 0 --trend-target 92",
    "ux:nightly": "npx playwright test tests/ux-gates/nightly-perf-cvd-contrast.spec.ts --reporter=json",
    "ux:verify:all": "pnpm ux:static && pnpm ux:render && pnpm ux:visual && pnpm ux:scorecard"
  }
}
```

---

## 7. PR Visual Evidence Protocol (`ux:evidence` — Provenance-Verified Real Before & After Screenshots)

Real Before & After PR visual evidence is enforced as a **provenance-verified CI artifact** (eliminating unverified agent uploads and local dev-server screenshots):

1. **Identical Container & Build**: The `ux:evidence` CI job builds and starts **production builds** (`next build && next start` — NEVER `next dev`) for BOTH the PR's **base SHA** and **head SHA** inside the same pinned Playwright container, with the identical frozen clock (`page.clock.install`) and identical network-layer Rust golden fixtures (`tests/fixtures/*.json`).
2. **Tri-Panel Composites**: For every touched surface across the minimum required matrix (`1440px` light, dark, `CVD+`, plus `390px` mobile light), the job renders a single composite PNG: **`Before | After | Pixel Diff Heatmap`**. Brand-new surfaces render an explicit **`— (new)`** placeholder in the Before panel.
3. **Cryptographic `manifest.json`**: Writes `test-results/ux-gates/evidence/manifest.json` recording:
   - `base_sha`, `head_sha`, `harness_version`, `playwright_container_digest`, `chromium_version`
   - Per-surface `{ route, viewport, scheme, cvd, density, diff_pixel_ratio, composite_png, sha256 }`
4. **Artifact Publishing & Sticky PR Comment**: Publishes the composites and `manifest.json` to the `ux-evidence` artifact branch (or GitHub Pages) and updates a sticky PR comment embedding the top-N changed surfaces ordered by `diff_pixel_ratio` (minimum: every touched primary view at `1440` light/dark/`CVD+` and `390` light) plus a link to the full matrix.
5. **Fail-Closed Verification (`scripts/verify-ux-evidence`)**: A required PR status check parses every embedded image reference in the PR body/sticky comment and **fails the PR** if any image hash does not match the `manifest.json` generated by CI on the exact current `head_sha`.
6. **Production-Only Guard**: `ux:evidence` rejects any build artifact containing Next.js dev/HMR overlay elements (`nextjs-portal`, `/_next/webpack-hmr`).
7. **Zero Unverified Claims**: No human or AI agent may merge a UI PR with hand-edited, cropped, mocked, or dev-server screenshots; `scripts/verify-ux-evidence` is the sole authority certifying visual provenance.
