# 10 — UI/UX Design System & Next.js Application Architecture

- **Spec ID**: `SPEC-10`
- **Status**: `FINAL` (Reconciled with Claude Opus 5.5 `xhigh` Spec Review & `ui-sdk.dev` Deep Research)
- **Owner**: `@ui-ux-architect` / `@ui-spec-reconciler`
- **Visual Identity Codename**: **Glacier Ledger** (*"Calm by default, luminous by exception"* — Alabaster & Mineral Pastel Atelier with ONE rationed live wire of Cherenkov Neon Light Blue)
- **Aligned With**: [01-hcl-language.md](01-hcl-language.md), [02-flow-graph-and-execution.md](02-flow-graph-and-execution.md), [03-revm-and-fork-verification.md](03-revm-and-fork-verification.md), [04-position-accounting.md](04-position-accounting.md), [09-cli-and-api.md](09-cli-and-api.md), [11-ux-validation-framework.md](11-ux-validation-framework.md), [opus55-ux-personality-brief.md](../reviews/opus55-ux-personality-brief.md), [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md), [palette-validator.py](../reviews/palette-validator.py)

---

## 1. Empirical Reverse-Engineering of `paneloui.com`, `sakaniui.com` & `ui-sdk.dev`

All three external systems were inspected empirically over plain HTTP/2 (`200 OK`, zero CAPTCHA or anti-bot gate) AND headless Chromium computed-style + screenshot capture ([opus55-ux-personality-brief.md](../reviews/opus55-ux-personality-brief.md), [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md)):

### 1.1 PaneloUI — Measured Mechanics

| Mechanism | Empirically Measured Implementation | Adopt vs. Transcend Decision |
|---|---|---|
| **Concentric Double-Bezel "Mount"** | Hero/specimen frame uses outer `radius: 16px` with `6px` inset around an inner surface of `radius: 10px` (`16 = 10 + 6` concentric). Hairline ring shadow `0 0 0 1px rgb(10 10 10 / 5.5%), 0 1px 2px rgb(0 0 0 / 8%)` rather than thick borders; white card inside a recessed grey tray (`L≈96.5%`), capped by a Two-Voice caption. | **ADOPT & SCOPE STRICTLY (§4.4)** — The **Mount** (`16px` outer + `6px` inset -> `10px` inner) frames ONLY charts/specimens, the Review Desk verdict block, and empty-state compositions (`data-ui-radius` / `data-ui-radius-inner`). Strictly max ONE level deep; Rail Map nodes use **Plates** (`12px -> 6px` well), and Hazard Slabs replace the verdict Mount at page level. |
| **3-Tier Tailwind v4 CSS-First Tokens** | Tier 1 Primitives in `@theme`; Tier 2 Semantic tokens in `:root` exposed via `@theme inline`; Tier 3 Component tokens. Hard rule banning raw palette classes (`bg-white`, `text-gray-500`) in component TSX. | **ADOPT & ELEVATE (§3.5)** — Upgrade to native `light-dark()` + OKLCH + explicit `@layer ui-sdk, theme, base, tokens, components, utilities;` order + 3 orthogonal preference attributes (`data-scheme`, `data-contrast`, `data-cvd`). |
| **State Encoded by Fill & Stroke, Never Color Alone** | Schedule legend encodes states geometrically: confirmed = hollow square, in progress = solid ink inversion, completed = grey fill, missed = red dashed outline, at risk = peach fill. | **ADOPT AS CORE CVD SEED (§4.2)** — Directly informs our custom SVG `<StatusGlyph>` 13-state shape grammar + IBM Carbon 3-of-4 status rule. |
| **4-Token Pastel Tone Ramps** | Six hues structured as `--tone-{hue}-{bg,border,fg,solid}` with dark-mode `color-mix(in oklab, ...)`. | **ADOPT STRUCTURE, RE-ENGINEER HUES (§3.3)** — Evolve into 6 Machado-2009 CVD-validated pastel families (`Lagoon`, `Ember`, `Saffron`, `Garnet`, `Lilac`, `Slate`) structured as `wash / ink / mark`, passing WCAG 1.4.11 (`≥ 3:1`) across `canvas`, `surface`, `well`, and `raised`. |
| **Product UI Typography & Two-Tone Headlines** | Geist Sans (`5,454` nodes), Geist Mono (`86` nodes), `tabular-nums`, dense `11–14px` scale, Two-Tone headlines. Inter appears only in marketing chrome. | **ADOPT & REFINE (§4.3)** — Drop Inter completely (100% Geist Sans + Geist Mono + script fallbacks), cap display tracking at `-0.03em`, cap weights strictly at `{400, 500}`, and formalize the **Two-Voice Header** (`verdict in ink` + `context in ink-2`). |
| **Hairline-First Depth & Workflow Canvas** | Hairline elevation shadows, `16px` dot grid, `28px` zoom toolbar, `data-slot` and `data-agent-confirm` contracts. | **ADOPT** — `16px` dot grid for The Rail Map (bare canvas, not a Mount), hairline elevation `e0..e3`, `data-slot`, and `data-agent-confirm="<consequence sentence>"` on every signing/approval surface. |

### 1.2 SakaniUI — Measured Mechanics

- **Adopt**: Strict single-accent discipline (warm stone neutral ramp + ONE accent appearing ONLY on the active item), specimen framing with **Museum Label** captions (bold finding + muted sentence), and compact mono tool-call trace rows (`Thought 6s · call(...) · ✓ · 1.2s`).
- **Explicitly Reject**: Liquid Glass lenses, radial ring progress gauges, radar charts, choropleths, 3D-tilted mockups, red/green arrow-only KPI deltas, and mixed undeclared currencies (`₦` beside `$`).

### 1.3 `ui-sdk.dev` (`@ui-sdk/*`, Vercel Labs, Apache-2.0) — Measured Reality

Empirical audit of `https://ui-sdk.dev` (`vercel-labs/ui`, `0.1.0-beta.19`) confirmed that **`ui-sdk.dev` is NOT a streaming/SSE UI protocol** (do not confuse it with Vercel AI SDK UI). It is a framework-free headless behavior + agent-bridge + DOM testing library (`definePrimitive`, `createViewport`, `Timeline`, `Waterfall`, `createAgent`, `checkPattern`, `createPreference`). Its own site validates single-accent rationing (monochrome + electric blue on primary CTAs only) and hollow/solid/hatch state encoding, while exhibiting craft defects we explicitly reject: `1.3:1` translucent grey focus rings (WCAG 2.4.13 fail), 9–10px text nodes below our 11px floor, mono used as prose chrome, generic `150ms` ease, square brutalism, and overlapping Waterfall labels.

---

## 2. Multi-Reference Synthesis, `ui-sdk.dev` Matrix, Banned Tropes & Governor Decisions

### 2.1 Reference DNA Matrix

| Reference | Specific Mechanic Extracted into **Glacier Ledger** | Explicit Rejection |
|---|---|---|
| **Anthropic** | Warm alabaster paper canvas (zero optical glare), editorial calm, abstract geometric artwork, humane safety prose. | Warm terracotta accent (swapped for Cherenkov Neon Light Blue). |
| **Swisscom SDX + Moving Brands** | Traceable `ref -> sys -> component` token chain + ONE authored signature motion (**"The Seal"**, §4.6). | Heavy corporate marketing gradients. |
| **Apple HIG** | Concentric corner radii, Dynamic Type, Reduce Motion, Increase Contrast (`data-contrast="more"`), and **"Differentiate Without Color"** -> our `data-cvd="plus"` (`CVD+`) mode. | Decorative glassmorphism / Liquid Glass on data surfaces. |
| **PaneloUI** | Double-bezel **Mount** (`16 = 10 + 6`), hairline ring shadows, fill/stroke state encoding, Two-Voice Header, `data-slot` & `data-agent-confirm`. | Stark `#FFFFFF` canvas, generic cobalt `#4062e0`, Inter marketing font. |
| **SakaniUI** | Single-accent rationing discipline, Museum Label finding captions, compact mono tool-call rows. | Liquid Glass, radial/radar charts, mixed currencies, red/green KPI arrows. |
| **SBB Lyne Elements** | **Pearl Chain** lifecycle & cross-chain timeline, 4px spacing, 40ms motion multiples (`80–480ms`), `2px` focus ring (`3px` offset), native `light-dark()`, Swiss quadrilingual i18n lineage. | Transit-red primary branding. |
| **IBM Carbon** | **3-of-4 status signal rule** (`≥ 3` of icon, shape, color, label; never mix outlined & filled indicators in one view), enterprise grid discipline, productive motion feel. | Brutalist 0px sharp corners and heavy dark gray chrome. |
| **Shadcn UI + Base UI** | In-repo owned **Base UI** headless primitives (zero Radix), `data-slot` anatomy, `--background`/`--foreground` bridge, `@shadcn/lint` static rules. | Default monochrome zinc personality; routing destructive actions to `--garnet-ink`. |
| **DaisyUI** | Mandatory contrast-paired `--on-*` tokens + instant attribute-based preference switching without JS re-renders. | Opinionated utility overrides fighting Swiss geometry. |
| **Bencho.dev** | Required micro-interaction state inventory per component + optional earcons (OFF by default). | Halftone heroes and playful novelty animations (confetti, crumpled paper). |
| **AffectUI** | Agent-proposed plan **Approval Cards**, trace waterfalls, calm exception feeds, branching checkpoints. | Monolithic inline-styled components bypassing Tailwind v4 tokens. |
| **Vercel Geist** | **Geist Sans** (UI, headings, tabular financial amounts) + **Geist Mono** (HCL, calldata, hashes, micro chips/ticks); strict `{400, 500}` calm weights; script fallbacks. | Pure `#000000` void backgrounds; using Mono as a "technical costume" for prose or body figures. |
| **`ui-sdk.dev` (`@ui-sdk/*`, Apache-2.0)** | Agent-mark contract (`data-agent-confirm="<consequence>"`, `data-agent-hidden`, `data-agent-secret`), `@ui-sdk/core/testing` (`checkPattern`, `checkDirection`, `checkServer`), change-detail vocabulary `{reason, source, cancel}`, pre-paint preference script + cookie SSR pattern, dimension-line annotation grammar, fraction progress headers, explicit cascade layer order; behind-seam pilots (`createViewport`, `Timeline`, `Waterfall` call-trace, `createStickToBottom`, `stageChanges`/`undoSource('agent')`). | Visual skin (`web.css`, square brutalism, 1px black rules, mono as chrome, 9–10px text, 1.3:1 translucent focus ring, default 150ms ease), Bézier wires, swapping shadcn/Base UI before `1.0`, multi-framework adapter layer, and any agent `act` on signing/approval surfaces. |
| **`pbakaus/impeccable` & `elayadesign/ai-design-skills`** | Deterministic slop-detector (`impeccable detect --sarif`), offset+blur shadows only, tracking floor `-0.03em`, themed browser chrome (`::selection`/caret/scrollbar), `text-wrap: balance/pretty`, zero italics, weights `≤ 500`, `transform`/`opacity`-only animation, `cubic-bezier(0.22, 1, 0.36, 1)`. | Generic AI slop templates (purple-cyan auroras, nested cards, eyebrows over headings, side-stripe alerts). |
| **`gholtzap/lintapple`** | Rendered DOM policy (`data-ui-radius`/`-inner`, `data-ui-number`, `data-ui-stack`, `data-ui-actions`, `data-ui-content`, `stableBounds`) + `lintapple source` (`@shadcn/lint`). | — |

### 2.1.1 `ui-sdk.dev` Adopt / Adapt / Reject Matrix

| Decision | Item | Integration Target | Conditions & Constraints |
|---|---|---|---|
| **ADOPT** | Agent-mark contract: `data-agent-confirm="<consequence sentence>"`, `data-agent-hidden`, `data-agent-secret` | `<SignButton>`, Hazard override, boundary re-approve, policy caps; session token & RPC-key inputs | Non-empty consequence sentence (never a boolean), e.g., `"Signs ExecutionId 0x7c4e…b4f2: moves 12.5 WETH Mainnet→Base via Across v3"`. Any agent bridge MUST refuse by default when `step.confirm` is present. |
| **ADOPT** | `@ui-sdk/core/testing` (**devDependency ONLY**: `checkPattern`, `checkDirection`, `checkServer` pattern) | [SPEC-11](11-ux-validation-framework.md) `J2`, `J3`, `H2`, `E7` | Framework-agnostic DOM assertions; zero production bundle impact. Pin exact package version in `apps/web/package.json`. |
| **ADOPT (pattern)** | Change-detail vocabulary `{reason, source, cancel}` (`source: "mouse" \| "keyboard" \| "programmatic" \| "agent"`) | Preference/plan stores (async mode, density, base currency, policy caps) -> audit trail | Pattern only (zero dependency). Review Desk surfaces agent edits inline (e.g., `"Async mode changed by agent 12s ago"`). |
| **ADOPT (pattern)** | Pre-paint `<PrefsScript nonce>` attribute bootstrap + cookie-backed SSR text preferences | `data-scheme`, `data-contrast`, `data-cvd` attributes; `locale`, `baseCurrency`, `density` cookies | Eliminates theme FOUC and server/client number hydration mismatch (`SPEC-11` `J2`). |
| **ADOPT (visual)** | **Dimension-line annotation grammar** (`<DimensionLine>`) | Ghost & Solid exit gap bracket, slippage bounds, Proceeds Bridge deltas | Swiss technical drawing in `1px --ink-3` hairlines with perpendicular end ticks. |
| **ADOPT (visual)** | **Fraction progress headers** | Historical Analytics backfill (`"312 / 2,160 checkpoints · block 21,402,881 · ETA 3m"`), bundle execution (`"3 / 7 bundles final"`) | Replaces spinners and misused Pearl Chains for large checkpoint series; satisfies Trope #10. |
| **ADOPT** | Explicit `@layer` cascade order + `data-starting-style` / `data-ending-style` & `--anchor-width` / `--transform-origin` | `apps/web/src/styles/tokens.css`, popovers | Matches Base UI conventions cleanly. |
| **ADAPT (pilot behind seam)** | `createViewport` + `spatialMove` + `createRovingFocus` | Rail Map pan, zoom, and keyboard navigation behind `useRailViewport()` | Read-only Rail Map: ELK Web Worker positions + custom 90°/45° SVG rails + transformed world layer. Seam preserves zero-cost swap to in-house transform or `@xyflow/react`. |
| **ADAPT** | `Timeline` (`aria-current="step"`, horizontal orientation, single tab stop) | `<PearlChain>` lifecycle strip | Maps our 13 states through SVG `<StatusGlyph data-shape="..." />`. |
| **ADAPT** | `Waterfall` treegrid | REVM call-trace drawer (rows = call frames, bar = gas span, `WaterfallMark` = revert point / `"now"`) | MUST override `getBarLabel` so screen readers announce **gas units**, never `"ms"`. |
| **ADAPT** | `stageChanges` / `revert`, `createHistory`, `undoSource('agent')` | Agent-proposed *parameter* edits in The Score (async mode, caps, targets): Stage -> Review / Decline | Strictly for structured plan parameters; CodeMirror 6 owns HCL text buffer undo. |
| **ADAPT** | `createStickToBottom` / Scroll Area follow-to-end; `announce` | Execution log & SSE trace drawers; throttled polite live region (`≤ 1 / 5s`) | — |
| **ADAPT (flag-gated)** | WebMCP `registerTools` (**read-only `snapshot`/`query` ONLY**) | Analytics routes (`/positions`, `/positions/[id]`, `/analytics/history`) behind `HPM_ENABLE_WEBMCP_READONLY` (default `false`) | `act` is unconditionally refused on `/plan` & `/executions/*`; `allow(step)` MUST return `false` whenever `step.confirm` is set. |
| **REJECT** | Visual skin (`web.css`, square brutalism, 1px black rules, mono prose chrome, 9–10px text, `1.3:1` focus ring, generic `150ms` ease), Bézier wires, swapping shadcn/Base UI to `@ui-sdk/react` before `1.0`, multi-framework adapter layer, any agent `act` on signing/approval surfaces | — | Violates Glacier Ledger craft, WCAG 2.4.13, 90°/45° transit rails, and signing-app supply-chain safety. |

> **CSP & License Note (`@ui-sdk/*`)**: Any adopted runtime `@ui-sdk/*` piece that sets inline style transforms requires `style-src-attr 'unsafe-inline'` in CSP (test-only `@ui-sdk/core/testing` has zero CSP impact). `@ui-sdk/*` is **Apache-2.0**: add to the JS license allowlist and preserve its `NOTICE` file.

### 2.2 Deliberate Conflict Reconciliations

1. **Cherenkov Neon vs. `impeccable` "halo is decoration"**: Glow is permitted **strictly as a live/armed state signal**, ALWAYS with a y-offset (`0 2px 10px -2px`), ALWAYS anchored around an ink-grade stroke (`1.5px --signal-ink` light / `1px --signal-core` dark), and governed deterministically by `GlowProvider` (§4.1). Dark `--signal-ink` is deliberately separated from `--signal-core` so focus rings, selections, and strokes NEVER glow neon.
2. **Mono Micro Labels vs. Eyebrow Ban & Table Headers**: `11px` Geist Mono uppercase `+0.06em` (`micro`) is restricted strictly to **stage chips, chart axis ticks, and legend keys** — NEVER as a decorative kicker above a heading, and NEVER for table column headers (which use Geist Sans `12px/500` sentence case in `--ink-2` so multi-locale headers and 10-column Strata tables stay compact and legible).
3. **Mount vs. Nested-Cards Ban**: A **Mount** (`16 = 10 + 6`) frames ONLY (1) a chart or specimen, (2) the Review Desk verdict block, or (3) an empty-state composition — max 1 level deep. Rail Map nodes are **Plates** (`12px` radius with `6px` inner recessed well, no outer Mount bezel) on a bare dot-grid canvas. A firing **Hazard Slab** replaces the verdict Mount at page level rather than nesting inside it.
4. **Hero-Metric Ban vs. Fleet KPIs**: A KPI figure is legal ONLY when it pairs `onchain_mark_base` & `swap_realizable_base` (or method+window), a signed delta (with explicit `+`/`−` `U+2212`; directional arrow on standalone time deltas only, never inside `Δ` columns), and a freshness/provenance pin. Bare big numbers are banned.
5. **Display Tracking**: Capped at `-0.03em` (satisfying `impeccable`'s floor).

### 2.3 Twenty Banned Anti-Slop Tropes (Automatic Gate Failures in `SPEC-11`)

1. "Crypto aurora": pure black with purple-to-cyan gradients, gradient text, gradient borders, background blobs.
2. Cyberpunk neon: glowing text, neon borders on static cards, neon focus rings/selections, scanlines, glitch effects. *If everything glows, nothing is live.*
3. Green-up / red-down as the sole encoding of PnL; red/green tinted table rows.
4. Rockets, moons, 3D coins, confetti; **emoji or Unicode pictographs rendered as web UI icons** (web status glyphs MUST be custom SVG `<StatusGlyph>`; Unicode glyphs are CLI/TUI-only).
5. Bare giant `"APY 2,431%"` heroes lacking method, window, and provenance; decorative sparklines.
6. Donuts with `> 5` slices; radial, radar, or 3D charts; dual-axis charts; area-encoded bubbles for precise amounts.
7. Decorative glassmorphism, Liquid Glass lenses, 3D-tilted mockups inside the app.
8. Left accent stripes on alerts or cards (`border-left`, inset shadow, or pseudo-element).
9. Toast-only failures, `"Something went wrong"`, or auto-dismissing errors involving money.
10. Infinite shimmer skeletons without stage text (`≤ 2` cycles then stage text); unnamed spinners.
11. Grids of identical `icon + title + text` cards used as page structure.
12. Truncated addresses without EIP-55 checksum, copy button, and full-value access on focus; ENS without resolved address.
13. Ambiguous `"Confirm"` buttons; `"Max"` without displaying retained remainder; flashing urgency countdowns.
14. `K`/`M` compact notation or mixed currencies inside Review, Plan Inspector, or Approval views; `0` shown for an unpriced asset.
15. Unstyled default browser focus, selection, scrollbars, or caret; `transition: all`; raw `ease` or `linear` curves.
16. Mixing outlined and filled status indicators in the same view.
17. Tooltips as the sole location of decision-critical information.
18. Promo bars, drifting collages, or halftone backgrounds inside the product UI.
19. Count-up number animations — financial numbers in Review/Approval MUST be immediately legible at frame 0.
20. **Low-contrast focus rings (`< 3:1`), including translucent grey box-shadow rings** (e.g., `oklab(0.708 / 0.3)`). Focus rings MUST be solid `2px var(--signal-ink)` with `3px` offset (`≥ 5.18:1` light / `≥ 6.86:1` dark across all surfaces).

### 2.4 Resolved Phase 4 Governor Decisions (`GD-01`–`GD-04`)

Resolving all four open architecture decisions from [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md) §6 so Phase 4 engineers execute with zero ambiguity:

| ID | Decision Topic | Binding Phase 4 Resolution |
|---|---|---|
| **`GD-01`** | Rail Map Viewport Engine | **Pilot `@ui-sdk/core` `createViewport` + `spatialMove` + `createRovingFocus` behind a thin `useRailViewport()` seam.** Because The Rail Map is strictly **read-only**, `elkjs` (in a Web Worker) + our custom 90°/45° SVG rails + transformed world layer is far leaner than `@xyflow/react` and guarantees exact metro geometry. The seam allows a 1-file swap to an in-house transform or `@xyflow/react` if an interactive visual graph editor is ever added post-Phase 4. |
| **`GD-02`** | Component & View-State Harness (`G2`, `M4`) | **Adopt Playwright Component Testing (`@playwright/experimental-ct-react`) + route-mocked full-page Playwright view-state specs; do NOT add Storybook in Phase 4.** One pinned Playwright container renders all component states (`G2`), view-level states (`M4`), `lintapple`, `axe`, `checkPattern`, and `ux:evidence` screenshots with identical Tailwind v4 + font configuration and zero second-bundler drift. |
| **`GD-03`** | WebMCP (`registerTools`) Scope | **Ship read-only WebMCP (`snapshot` / `query` ONLY) behind an opt-in feature flag (`HPM_ENABLE_WEBMCP_READONLY`, default `false`) strictly on analytics pages (`/positions`, `/positions/[id]`, `/analytics/history`).** Unconditionally refuse `act` on `/plan`, `/executions/[runId]`, and any signing/approval control; `allow(step)` MUST return `false` whenever `step.confirm` (`data-agent-confirm`) is present. |
| **`GD-04`** | Phase 4 Locale Scope | **Phased rollout (S9): Phase 4 ships `en-US`, `de-CH`, and a `+40%` pseudo-locale** with full `Intl.NumberFormat` v3 string-input formatting, cookie-backed SSR determinism, and `stylelint-use-logical` + `checkDirection` RTL structural enforcement from Day 1. Phase 5 adds `fr-CH`, `it-CH`, `ja`, `zh-Hans`, `ar`, `he`, and self-hosted Noto Sans script subsets with zero component refactors. |

---

## 3. Mathematically Verified OKLCH Color System ("Glacier Ledger")

Every token below is **100% sRGB-safe** (`in_gamut == True`, **zero out-of-gamut allow-lists**), parsed directly from §3.5's `tokens.css` and verified fail-closed by [palette-validator.py](../reviews/palette-validator.py) & [verify-palette.sh](../../scripts/verify-palette.sh) against:
- **Normative WCAG 2.2** text contrast (`≥ 4.50:1` AA on `canvas`, `surface`, `well`, `raised`, and own `*-wash`; `≥ 7.00:1` AAA for `--ink` and `--on-signal`) and non-text contrast (`≥ 3.00:1` WCAG 1.4.11 across `canvas`, `surface`, `well`, and `raised`).
- **Advisory APCA-W3 (`0.0.98G-4g`)** `Lc` with `fontLookupAPCA` size/weight guidance (never overriding WCAG or flattening ink hierarchy).
- **Ink ramp step ratios** (`≥ 1.45` light / `≥ 1.50` dark on `canvas`).
- **Signal exclusivity** (`ΔE_OK ≥ 0.10` between `--signal-core` and `--signal-ink` AND every non-signal token in both schemes).
- **Machado 2009** full-severity protanopia, deuteranopia, and tritanopia separation (`≥ 0.090` key pairs; `≥ 0.200` per-scheme `CVD+` pairs).

### 3.1 Light Theme: "Alabaster" (`[data-scheme="light"]`) — Warm Paper + Cool Mineral Well

| Token | OKLCH | sRGB Hex | Role & Numerically Verified Contrast (WCAG / Advisory APCA) |
|---|---|---|---|
| `--canvas` | `oklch(0.975 0.004 85)` | `#f8f7f4` | Warm alabaster paper page |
| `--surface` | `oklch(0.993 0.002 85)` | `#fdfdfb` | Seated content card |
| `--raised` | `oklch(1.000 0.000 0)` | `#ffffff` | Popovers, command palette, menus |
| `--well` | `oklch(0.952 0.006 250)` | `#eceff3` | **Cool mineral** recessed Mount tray & Plate slots |
| `--ink` | `oklch(0.200 0.012 255)` | `#12161b` | **16.84:1 AAA** (`Lc +99.8`) canvas · **17.74:1** surface · **15.74:1** well · **18.10:1** raised |
| `--ink-2` | `oklch(0.430 0.012 255)` | `#4b5056` | **7.54:1 AAA** (`Lc +83.1`) canvas · **7.05:1** well (step ratio `ink/ink-2 = 2.23`) |
| `--ink-3` | `oklch(0.520 0.010 255)` | `#65696f` | **5.12:1 AA** (`Lc +72.5`) canvas · **4.79:1** well (step ratio `ink-2/ink-3 = 1.47`) |
| `--line-hair` | `oklch(0.885 0.006 255)` | `#d6d9dd` | Decorative structural dividers only |
| `--line-control` | `oklch(0.600 0.010 255)` | `#7c8186` | Control borders (**3.67:1** canvas · **3.87:1** surface · **3.43:1** well · **3.94:1** raised) |
| `--ring-hair` | `oklch(0.200 0.012 255 / 0.07)` | — | Hairline ring-shadow outline |
| **`--signal-core`** | `oklch(0.800 0.140 222)` | `#2bd1fe` | **Cherenkov Neon Light Blue** (P3: `oklch(0.80 0.15 222)`). Emitted light ONLY; MUST carry `--signal-ink` outline on light surfaces! |
| **`--signal-ink`** | `oklch(0.500 0.125 245)` | `#0268a5` | **5.54:1 AA+** (`Lc +74.1`) canvas · **5.83:1** surface · **5.18:1** well · **5.26:1** on wash (`ΔE_OK = 0.305` from `signal-core`) |
| **`--signal-wash`** | `oklch(0.955 0.030 222)` | `#dbf5ff` | Selection, live-row wash |
| **`--on-signal`** | `var(--ink)` | `#12161b` | **10.04:1 AAA** (`Lc +69.7`) ink seated on `--signal-core` fill |

### 3.2 Dark Theme: "Basalt" (`[data-scheme="dark"]`) — Blue-Graphite, Calm Ramp & Separated Signal Ink

Re-derived so dark ink hierarchy preserves calm visual separation (step ratios `1.69` and `1.61`, vs. flattened `1.34`/`1.40`) while keeping every ink `≥ 5.22:1` on all four surfaces including `--raised`, AND separating `--signal-ink` from `--signal-core` (`ΔE_OK = 0.120`) so focus rings, selections, and strokes NEVER glow neon:

| Token | OKLCH | sRGB Hex | Role & Numerically Verified Contrast (WCAG / Advisory APCA) |
|---|---|---|---|
| `--canvas` | `oklch(0.165 0.010 255)` | `#0b0f13` | Deep blue-graphite canvas (zero OLED halation) |
| `--surface` | `oklch(0.205 0.012 255)` | `#14171d` | Seated content |
| `--raised` | `oklch(0.245 0.012 255)` | `#1d2126` | Elevated popover (lighter = higher in dark mode) |
| `--well` | `oklch(0.135 0.010 255)` | `#06080c` | Recessed well (darker = recessed) |
| `--ink` | `oklch(0.955 0.004 85)` | `#f1f0ed` | **16.90:1 AAA** (`Lc −97.7`) canvas · **15.71:1** surface · **14.23:1** raised |
| `--ink-2` | `oklch(0.790 0.010 255)` | `#b6bbc1` | **9.97:1 AAA** (`Lc −65.1`) canvas · **9.27:1** surface · **8.39:1** raised (step ratio `ink/ink-2 = 1.69`) |
| `--ink-3` | `oklch(0.660 0.011 255)` | `#8e9399` | **6.20:1 AA+** (`Lc −43.3`) canvas · **5.76:1** surface · **5.22:1** raised (step ratio `ink-2/ink-3 = 1.61`) |
| `--line-hair` | `oklch(0.300 0.012 255)` | `#2a2e34` | Hairline divider |
| `--line-control` | `oklch(0.550 0.012 255)` | `#6d7279` | Control borders (**3.97:1** canvas · **3.69:1** surface · **3.35:1** raised · **4.13:1** well) |
| `--ring-hair` | `oklch(1 0 0 / 0.08)` | — | Plus top inner highlight `inset 0 1px 0 oklch(1 0 0 / 0.04)` |
| **`--signal-core`** | `oklch(0.840 0.115 218)` | `#66ddfc` | **12.18:1 AAA** canvas · P3: `oklch(0.84 0.13 218)` · **Emitted light ONLY (glow, LIVE badge fill)** |
| **`--signal-ink`** | `oklch(0.730 0.090 242)` | `#73afdc` | **8.15:1 AAA** (`Lc −55.3`) canvas · **7.58:1** surface · **6.86:1** raised · **6.33:1** on wash (`ΔE_OK = 0.120` from `signal-core`) · **Focus rings, selections, static signal strokes & text** |
| **`--signal-wash`** | `oklch(0.270 0.055 235)` | `#022a3d` | Live tint & selection wash |
| **`--on-signal`** | `var(--well)` | `#06080c` | **12.65:1 AAA** (`Lc +77.5`) ink on dark `--signal-core` fill |

### 3.3 Six Pastel Semantic Families (`wash / ink / mark` — Machado 2009 & `--well` Verified)

- **Amounts Rule (AAA by Construction)**: Decision-critical `<Amount>` figures ALWAYS render in `--ink` (**16.84:1** light / **16.90:1** dark — never pastel inks like `lagoon-ink` at `6.07:1`!). Polarity comes from explicit `+`/`−` (`U+2212`) + `<StatusGlyph>`; semantic color appears ONLY on non-text marks, patterns, and status badges.
- **Well & Surface Rule**: Every non-outlined `*-mark` achieves **≥ 3.00:1 WCAG 1.4.11** on `canvas`, `surface`, `well`, AND `raised`. Light `saffron-mark` and `signal-core` MUST carry a mandatory `saffron-ink` / `signal-ink` outline (`≥ 5.18:1` on `--well`). Recessed `--well` trays hold text/ink by default; any chart mark on `--well` either passes `≥ 3.00:1` directly or carries its `*-ink` outline.
- **Signal Exclusivity Rule**: Every non-signal token in BOTH schemes sits at **`ΔE_OK ≥ 0.100`** from `--signal-core` (closest non-signal token: Light `line-hair` `0.160`; Dark `lagoon-ink` `0.110`).

| Family | Domain Meaning | Light `wash` / `ink` (canvas CR) / `mark` (well CR) | Dark `wash` / `ink` (surface CR) / `mark` (raised CR) |
|---|---|---|---|
| **Lagoon** (`H≈174–180`) | Gain, organic yield, verified | `0.955 0.030 178` `#dcf7f0` / `0.470 0.085 180` `#016a5d` (**6.07:1**) / `0.610 0.110 178` `#0e9883` (**3.12:1**) | `0.270 0.040 185` `#0a2d29` / `0.770 0.110 174` `#5dcbaf` (**9.07:1**) / `0.720 0.110 178` `#46bba5` (**6.88:1**) |
| **Ember** (`H≈40–45`) | Loss, fees, slippage, failed, destructive | `0.955 0.022 45` `#feece4` / `0.500 0.140 40` `#a24019` (**5.95:1**) / `0.640 0.150 42` `#d5683b` (**3.10:1**) | `0.270 0.045 40` `#391e15` / `0.800 0.110 45` `#f9a782` (**9.26:1**) / `0.720 0.140 42` `#ed845b` (**6.22:1**) |
| **Saffron** (`H≈75–88`) | Caution, gas | `0.965 0.040 88` `#fff3d6` / `0.480 0.100 75` `#7e5403` (**6.19:1**) / `0.800 0.140 82` `#eab444` *(mandatory `saffron-ink` outline)* | `0.270 0.040 80` `#31240e` / `0.860 0.120 85` `#f5cb70` (**11.64:1**) / `0.820 0.140 82` `#f1ba4b` (**9.19:1**) |
| **Garnet** (`H≈8–10`) | **Critical anomaly, drain, scam ONLY** (reached strictly via `variant="hazard"`, NEVER `--destructive`) | `0.945 0.026 10` `#fee6e9` / `0.450 0.170 8` `#9c1143` (**7.61:1 AAA**) / `0.500 0.190 8` `#b4144e` (**5.80:1**) | `0.270 0.070 10` `#42151e` / `0.760 0.130 10` `#f78c9e` (**7.87:1 AAA**) / `0.620 0.200 8` `#e2406f` (**4.01:1**) |
| **Lilac** (`H≈300`) | Incentives, rewards (`AERO`, `PENDLE`) | `0.955 0.025 300` `#f2edff` / `0.480 0.130 300` `#6a499b` (**6.44:1**) / `0.640 0.120 300` `#987aca` (**3.06:1**) | `0.270 0.050 300` `#2a203b` / `0.800 0.100 300` `#c7aff5` (**9.30:1**) / `0.720 0.120 300` `#b093e5` (**6.28:1**) |
| **Slate** (`H≈255`) | Principal, net contributions, neutral | `mark`: `0.550 0.030 255` `#667383` (**4.21:1** well) | `mark`: `0.620 0.030 255` `#7a8798` (**4.46:1** raised) |

#### Machado 2009 Full-Severity CVD Separation (Honest Measured OKLab `ΔE_OK`)

| Pair | Light (`normal / protan / deutan / tritan`) | Dark (`normal / protan / deutan / tritan`) |
|---|---|---|
| **Gain (`lagoon-mark`) vs Loss (`ember-mark`)** | `0.243 / 0.103 / 0.122 / 0.295` | `0.232 / 0.116 / 0.108 / 0.297` |
| **Caution (`saffron-mark`) vs Loss (`ember-mark`)** | `0.189 / 0.203 / 0.161 / 0.178` | `0.139 / 0.143 / 0.106 / 0.121` |
| **Critical (`garnet-mark`) vs Loss (`ember-mark`)** | `0.176 / 0.197 / 0.155 / 0.128` | `0.152 / 0.164 / 0.114 / 0.118` |
| **Signal (`signal-core`) vs Gain (`lagoon-mark`)** | `0.214 / 0.220 / 0.207 / 0.201` | `0.143 / 0.144 / 0.136 / 0.122` |
| **Incentives (`lilac-mark`) vs Signal (`signal-core`)** | `0.229 / 0.217 / 0.157 / 0.235` | `0.195 / 0.177 / 0.121 / 0.198` |
| **`CVD+` Pair (`cvd-gain-mark` vs `cvd-loss-mark`)** | **`0.313 / 0.223 / 0.306 / 0.325`** | **`0.320 / 0.234 / 0.314 / 0.302`** |
| *(Advisory)* Text `signal-ink` vs `lagoon-ink` | `0.122 / 0.118 / 0.118 / 0.045` *(tritan converges -> shape + label carry status first!)* | `0.120 / 0.109 / 0.100 / 0.053` *(tritan converges -> shape + label carry status first!)* |

### 3.4 Three Orthogonal Preference Settings (Replacing Multi-Theme Presets)

All legacy per-dichromacy presets (`cvd-deuteranopia`, `cvd-protanopia`, `cvd-tritanopia`) and redundant `high-contrast-light` / `high-contrast-dark` themes are **deleted**. `<html ...>` exposes exactly **three independent visual preference attributes** (set before first paint via `<PrefsScript nonce>` — zero flash):

1. **`data-scheme="light" | "dark"`** (user preference: `light | dark | system`): Selects Alabaster or Basalt and sets CSS `color-scheme`.
2. **`data-contrast="standard" | "more"`**: Automatically enters `"more"` under `@media (prefers-contrast: more)` (NEVER coupled to CVD!). Promotes `--ink-3 -> --ink-2`, `--line-hair -> --line-control`, increases control borders to `1.5px`, and eliminates translucency.
3. **`data-cvd="off" | "plus"` (`CVD+` — Apple "Differentiate Without Color")**: Covers protanopia, deuteranopia, tritanopia, AND 100% achromatopsia simultaneously:
   - Activates mandatory SVG `<pattern>` fills on every categorical bar, Strata bar, and Sankey ribbon.
   - Enlarges `<StatusGlyph>` from `16px` to `20px`.
   - Remaps `--lagoon-mark -> var(--cvd-gain-mark)` and `--ember-mark -> var(--cvd-loss-mark)` using **per-scheme high-lightness-separation pairs** (`ΔL ≥ 0.20`, mutual luminance CR `≥ 2.44:1`, AND every mark `≥ 3.17:1` WCAG 1.4.11 across `canvas`, `surface`, `well`, and `raised`):
     - **Light `CVD+`**: Gain `oklch(0.390 0.065 215)` `#0a4e5b` (`8.16:1` on well) vs. Loss `oklch(0.630 0.140 60)` `#c57118` (`3.17:1` on well, reinforced with `ember-ink` outline + hatch) — `ΔL = 0.240`, mutual luminance CR `2.57:1`, min Machado `ΔE_OK = 0.223`.
     - **Dark `CVD+`**: Gain `oklch(0.600 0.095 200)` `#1f9197` (`4.29:1` on raised) vs. Loss `oklch(0.860 0.115 75)` `#fdc678` (`10.46:1` on raised) — `ΔL = 0.260`, mutual luminance CR `2.44:1`, min Machado `ΔE_OK = 0.234`.

Server-rendered text preferences (**`locale`**, **`baseCurrency`**, **`density`**) are stored in **HTTP cookies** so SSR and client hydration emit byte-identical formatted strings (`SPEC-11` `J2`).

### 3.5 Complete CSS-First Token Bridge (`apps/web/src/styles/tokens.css`)

Single canonical source of truth generated from `apps/web/src/styles/tokens.ts` and parsed directly by `docs/reviews/palette-validator.py` (tagged `@glacier-ledger-tokens` so `scripts/verify-palette.sh` validates this exact block today):

```css
/* @glacier-ledger-tokens — Canonical Glacier Ledger Tailwind v4 CSS-First Tokens */
@layer ui-sdk, theme, base, tokens, components, utilities;
@import "tailwindcss";
@custom-variant dark (&:where([data-scheme="dark"], [data-scheme="dark"] *));

@layer tokens {
  :root { color-scheme: light dark; }
  [data-scheme="light"] { color-scheme: light; }
  [data-scheme="dark"]  { color-scheme: dark; }

  :root {
    /* Surfaces */
    --canvas:        light-dark(oklch(0.975 0.004 85),  oklch(0.165 0.010 255));
    --surface:       light-dark(oklch(0.993 0.002 85),  oklch(0.205 0.012 255));
    --raised:        light-dark(oklch(1.000 0.000 0),   oklch(0.245 0.012 255));
    --well:          light-dark(oklch(0.952 0.006 250), oklch(0.135 0.010 255));

    /* Ink Ramp & Lines */
    --ink:           light-dark(oklch(0.200 0.012 255), oklch(0.955 0.004 85));
    --ink-2:         light-dark(oklch(0.430 0.012 255), oklch(0.790 0.010 255));
    --ink-3:         light-dark(oklch(0.520 0.010 255), oklch(0.660 0.011 255));
    --line-hair:     light-dark(oklch(0.885 0.006 255), oklch(0.300 0.012 255));
    --line-control:  light-dark(oklch(0.600 0.010 255), oklch(0.550 0.012 255));
    --ring-hair:     light-dark(oklch(0.200 0.012 255 / 0.07), oklch(1 0 0 / 0.08));

    /* Cherenkov Signal (signal-ink != signal-core in BOTH schemes) */
    --signal-core:   light-dark(oklch(0.800 0.140 222), oklch(0.840 0.115 218));
    --signal-ink:    light-dark(oklch(0.500 0.125 245), oklch(0.730 0.090 242));
    --signal-wash:   light-dark(oklch(0.955 0.030 222), oklch(0.270 0.055 235));
    --on-signal:     light-dark(var(--ink), var(--well));

    /* Six Semantic Pastel Families */
    --lagoon-wash:   light-dark(oklch(0.955 0.030 178), oklch(0.270 0.040 185));
    --lagoon-ink:    light-dark(oklch(0.470 0.085 180), oklch(0.770 0.110 174));
    --lagoon-mark:   light-dark(oklch(0.610 0.110 178), oklch(0.720 0.110 178));

    --ember-wash:    light-dark(oklch(0.955 0.022 45),  oklch(0.270 0.045 40));
    --ember-ink:     light-dark(oklch(0.500 0.140 40),  oklch(0.800 0.110 45));
    --ember-mark:    light-dark(oklch(0.640 0.150 42),  oklch(0.720 0.140 42));

    --saffron-wash:  light-dark(oklch(0.965 0.040 88),  oklch(0.270 0.040 80));
    --saffron-ink:   light-dark(oklch(0.480 0.100 75),  oklch(0.860 0.120 85));
    --saffron-mark:  light-dark(oklch(0.800 0.140 82),  oklch(0.820 0.140 82));

    --garnet-wash:   light-dark(oklch(0.945 0.026 10),  oklch(0.270 0.070 10));
    --garnet-ink:    light-dark(oklch(0.450 0.170 8),   oklch(0.760 0.130 10));
    --garnet-mark:   light-dark(oklch(0.500 0.190 8),   oklch(0.620 0.200 8));

    --lilac-wash:    light-dark(oklch(0.955 0.025 300), oklch(0.270 0.050 300));
    --lilac-ink:     light-dark(oklch(0.480 0.130 300), oklch(0.800 0.100 300));
    --lilac-mark:    light-dark(oklch(0.640 0.120 300), oklch(0.720 0.120 300));

    --slate-mark:    light-dark(oklch(0.550 0.030 255), oklch(0.620 0.030 255));

    /* Per-Scheme CVD+ High-Lightness-Separation Marks */
    --cvd-gain-mark: light-dark(oklch(0.390 0.065 215), oklch(0.600 0.095 200));
    --cvd-loss-mark: light-dark(oklch(0.630 0.140 60),  oklch(0.860 0.115 75));

    /* Per-scheme glow primitives (outside light-dark() because box-shadow is non-color) */
    --glow-stroke:   0 0 0 1.5px var(--signal-ink);
    --glow-halo:     0 2px 10px -2px oklch(0.800 0.140 222 / 0.55);
    --glow-shadow:   var(--glow-stroke), var(--glow-halo);

    /* shadcn/ui + Base UI semantic bridge (--destructive -> ember-ink; garnet is variant="hazard" ONLY!) */
    --background: var(--canvas);        --foreground: var(--ink);
    --card: var(--surface);             --card-foreground: var(--ink);
    --popover: var(--raised);           --popover-foreground: var(--ink);
    --muted: var(--well);               --muted-foreground: var(--ink-2);
    --border: var(--line-hair);         --input: var(--line-control);
    --ring: var(--signal-ink);          --destructive: var(--ember-ink);
    --primary: var(--ink);              --primary-foreground: var(--canvas);
    --accent: var(--signal-wash);       --accent-foreground: var(--ink);
  }

  [data-scheme="dark"] {
    --glow-stroke:   0 0 0 1px var(--signal-core);
    --glow-halo:     0 2px 14px -2px oklch(0.840 0.115 218 / 0.45);
    --glow-shadow:   var(--glow-stroke), var(--glow-halo);
  }

  [data-contrast="more"] {
    --ink-3: var(--ink-2);
    --line-hair: var(--line-control);
    --ring-hair: var(--line-control);
  }

  [data-cvd="plus"] {
    --lagoon-mark: var(--cvd-gain-mark);
    --ember-mark:  var(--cvd-loss-mark);
    --ink-3:       var(--ink-2);
    --line-hair:   var(--line-control);
  }

  @media (color-gamut: p3) {
    :root { --signal-core: light-dark(oklch(0.80 0.15 222), oklch(0.84 0.13 218)); }
  }
}

@layer base {
  /* Crafted browser chrome lives in @layer base so utilities can override cleanly */
  ::selection { background: var(--signal-wash); color: var(--ink); }
  :root { caret-color: var(--signal-ink); accent-color: var(--signal-ink); scrollbar-color: var(--line-control) transparent; }
  :focus-visible { outline: 2px solid var(--signal-ink); outline-offset: 3px; }
}

@theme {
  --font-sans: var(--font-geist-sans), ui-sans-serif, system-ui, sans-serif;
  --font-mono: var(--font-geist-mono), ui-monospace, "SFMono-Regular", Menlo, monospace;
  --spacing: 0.25rem; /* 4px Swiss baseline unit */
  --ease-enter: cubic-bezier(0.22, 1, 0.36, 1);
  --ease-move:  cubic-bezier(0.65, 0, 0.35, 1);
  --ease-exit:  cubic-bezier(0.55, 0, 1, 0.45);
}

@theme inline {
  --color-canvas: var(--canvas);             --color-surface: var(--surface);
  --color-raised: var(--raised);             --color-well: var(--well);
  --color-ink: var(--ink);                   --color-ink-2: var(--ink-2);
  --color-ink-3: var(--ink-3);               --color-line-hair: var(--line-hair);
  --color-line-control: var(--line-control);
  --color-signal-core: var(--signal-core);   --color-signal-ink: var(--signal-ink);
  --color-signal-wash: var(--signal-wash);   --color-on-signal: var(--on-signal);
  --color-lagoon-wash: var(--lagoon-wash);   --color-lagoon-ink: var(--lagoon-ink);   --color-lagoon-mark: var(--lagoon-mark);
  --color-ember-wash: var(--ember-wash);     --color-ember-ink: var(--ember-ink);     --color-ember-mark: var(--ember-mark);
  --color-saffron-wash: var(--saffron-wash); --color-saffron-ink: var(--saffron-ink); --color-saffron-mark: var(--saffron-mark);
  --color-garnet-wash: var(--garnet-wash);   --color-garnet-ink: var(--garnet-ink);   --color-garnet-mark: var(--garnet-mark);
  --color-lilac-wash: var(--lilac-wash);     --color-lilac-ink: var(--lilac-ink);     --color-lilac-mark: var(--lilac-mark);
  --color-slate-mark: var(--slate-mark);
}
```

---

## 4. The Cherenkov Protocol, Shape Grammar, Typography, Rhythm & Motion

### 4.1 The "Cherenkov Protocol" & Deterministic `GlowProvider` Arbitration

Neon Light Blue (`--signal-core` / `--glow-shadow`) signals **value in motion / live / armed** — and NOTHING else. Calm `--signal-ink` handles focus rings, active selection strokes, and non-glowing signal markers in BOTH Light and Dark schemes.

- **Exactly 5 Permitted Signal Uses**:
  1. The single **live** execution node or marching edge (`--signal-core` / glow eligible).
  2. Keyboard `:focus-visible` ring (`2px solid var(--signal-ink)`, `3px` offset — NEVER neon glow).
  3. The **armed "Sign & Execute" button** — lit ONLY while `SimulationCertificate` (`ExecutionId`) is fresh AND zero blocking alerts exist (glow vanishes instantly on expiry or critical alert).
  4. The **"now"** marker on historical and execution timelines (glow eligible when no higher claimant exists).
  5. Active selection (stroke only in `--signal-ink`, glow eligible only when nothing higher is active).
- **Deterministic Single-Glow Arbitration (`GlowProvider` / `useGlowClaim(kind)`)**:
  Because armed Sign, a live Pearl Chain step, and a `"now"` marker can coexist on `/plan`, `GlowProvider` enforces a strict single-winner priority order:
  1. **`armed-sign`** (highest priority — Tier 1 clean ready-to-sign CTA)
  2. **`live-node`** (actively simulating or executing DAG node / Pearl Chain step)
  3. **`now-marker`** (current time marker on execution/history timeline)
  4. **`active-selection`** (lowest priority — selected node/row)
  - `useGlowClaim(kind)` returns `{ isGlowing: boolean }`. **ONLY the single highest-priority active claimant sets `data-glow` and applies `box-shadow: var(--glow-shadow)`**. All lower claimants render a calm static `1.5px solid var(--signal-ink)` stroke with zero halo.
  - Because `GlowProvider` guarantees `count([data-glow]) <= 1` by construction, Gate `B5` asserts arbitration correctness AND verifies the **Glow-Off Test (`M1`)**: stripping `[data-glow]` halos MUST leave armed and live states unmistakably legible via stroke + label!
- **Hard Pixel & Pulse Budget (`SPEC-11` `B5`)**:
  - `≤ 1` `[data-glow]` element per viewport besides `:focus-visible`.
  - Neon-hue pixels (`H ∈ [205, 235]`, `C > 0.08`, `L > 0.70`, excluding `[data-logo]` protocol/chain marks) `≤ 1.5%` Light / `≤ 2.5%` Dark.
  - `≤ 1` pulsing element on screen (halo opacity `0.55 -> 1` over `2400ms`, pauses on `document.hidden`, collapses to a static double ring under `prefers-reduced-motion`).
  - "Highlighter" badge (`LIVE` / active step): `--on-signal` on `--signal-core` fill (**10.04:1 AAA** light / **12.65:1 AAA** dark).

### 4.2 Custom SVG `<StatusGlyph>` Grammar, CLI Parity & Pattern Fills (Shape First, Color Third)

IBM Carbon's **3-of-4 rule** is enforced universally: every status carries `≥ 3` of `{icon, shape, color, text label}`.

- **Web Status Glyphs (`<StatusGlyph state size={16|20} />`)**: Rendered strictly as crisp custom inline **SVG** (`currentColor`, `1.5px` stroke, fixed square viewBox `0 0 20 20`, exact `data-shape` enum, i18n `aria-label`). **Unicode pictographs (`⏸`, `⬣`, `◉`, `◌`, `⊘`, `⟦⟧`) are NEVER rendered in web UI DOM** (preventing emoji fallback rendering, wrong polygon geometry, and font-metric `stableBounds` drift!).
- **`<GlyphSetProvider variant="outlined" | "filled">`**: Wraps every view and refuses (dev throw + Gate `B6` failure) to mix outlined and filled status indicators in the same view.
- **CLI/TUI Parity**: The CLI/TUI ([09-cli-and-api.md](09-cli-and-api.md) §3.3) uses the dedicated **CLI/TUI Only** terminal glyphs below (where `⬣` is termed the CLI hazard glyph; web SVG renders a true **regular octagon**).

| State | Web SVG `data-shape` & Exact Geometry | CLI/TUI Only | Color Token | Semantics / Contract |
|---|---|---|---|---|
| Not started | `not-started` — hollow circle | `○` | `--ink-3` | Pending DAG step |
| Queued / pending | `queued` — dashed circle (`stroke-dasharray`) | `◌` | `--ink-2` | Waiting on dependency |
| Live (simulating / executing) | `live` — double ring + solid core | `◉` | `--signal-ink` / `--signal-core` | Glow-eligible (`live-node`) |
| Awaiting approval / signature | `awaiting-approval` — circle with two vertical bars | `⏸` | `--signal-ink` | Trigger MUST carry `data-agent-confirm` |
| Succeeded / simulated OK | `succeeded` — circle + check mark | `●` | `--lagoon-ink` | Verified step |
| Included -> **Final / Sealed** | `final-sealed` — filled core + outer seal ring | `●` (ring) | `--lagoon-ink` | Two-level finality (L2 included vs finalized) |
| Caution | `caution` — equilateral triangle + `!` | `▲` | `--saffron-mark` + `--saffron-ink` outline | Slippage / elevated friction |
| Failed / reverted | `failed` — rounded square + `×` | `■` | `--ember-ink` | Revert / execution error |
| **Critical anomaly / drain** | `critical` — **true regular octagon** + `!` | `⬣` (hazard glyph) | `--garnet-ink` + `6px` hazard hatch | Blocks signing; Hazard Slab |
| Incomplete / unpriced | `incomplete` — half-filled circle | `◐` | `--ink-3` | `Unpriced` / `Incomplete` |
| Skipped / no-op | `skipped` — circle with diagonal slash | `⊘` | `--ink-3` | Netted away / no-op |
| Bridge checkpoint | `bridge-finalized` / `bridge-pending` / `bridge-attested` — solid / hollow / half diamond | `◆` / `◇` | `--lagoon-ink` / `--ink-2` / `--signal-ink` | Cross-chain async boundary |
| Atomic bundle | `atomic-bundle` — SVG double lock brackets | `⟦ ⟧` | `--ink-2` | Encloses atomic Weiroll/Makina/Multicall3 ops |

- **Mandatory SVG `<pattern>` Fills (`4–6px` period, shared `<defs>` in `src/charts/Patterns.tsx`, always active in `CVD+` and value charts)**:
  `Principal / Net Contributions` = Slate solid · `NativeYield` = Lagoon solid · `IncentiveEmissions` = Lilac 45° stripes · `Costs (gas/fees/slippage)` = Ember horizontal lines · `Debt / Liability` = Ember-ink crosshatch **below zero axis** · `Inefficiency Gap` = `ink-3` 135° hatch · `Unpriced` = dotted outline, no fill · `Critical` = 6px Garnet 45° band on Hazard Slabs only.
- **Dimension-Line Annotation Grammar (`<DimensionLine>`)** *(adopted from `ui-sdk.dev`)*: `1px --ink-3` hairlines with perpendicular end ticks annotate the Ghost & Solid inefficiency gap, slippage tolerance bounds, and Proceeds Bridge step deltas.
- **Fraction Progress Headers** *(adopted from `ui-sdk.dev`)*: Large batch operations (historical backfill, multi-bundle execution) display a determinate fraction header (`"312 / 2,160 checkpoints · block 21,402,881 · ETA 3m"`, `"3 / 7 bundles final"`) with a thin progress rule (`--signal-ink`) rather than spinners or Pearl Chains.

### 4.3 Typography (`Geist Sans` + `Geist Mono`), Trimmed 10-Style Scale & Financial Number Rules

- **Strict Font & Weight Governance**: ONLY **Geist Sans** and **Geist Mono** (Geist Pixel allowed at most once as brand wordmark; **Inter, Roboto, Arial, Open Sans, Helvetica are banned**). Weights strictly **`{400, 500}`** (zero `600`, zero `700+`, zero italics in UI chrome). Calm `500` is the house display and emphasis voice. `text-wrap: balance` on headings; `text-wrap: pretty` on prose (`max 68ch`).
- **Amounts vs. Identifiers**: Financial amounts use **Geist Sans** with `font-variant-numeric: tabular-nums lining-nums` + `data-ui-number` in `--ink`. **Geist Mono** is reserved strictly for HCL source, calldata, hex addresses, tx hashes, block numbers, and `11px` uppercase `micro` chips/ticks/keys. Table column headers use **Geist Sans `12px / 500` sentence case in `--ink-2`**.

| Named Style | Size / Line | Weight | Tracking | Role |
|---|---|---|---|---|
| `display` | `40 / 48px` | `500` | `-0.03em` | Max ONE per view (e.g. Review Desk verdict amount) |
| `figure` | `32 / 40px` | `500 tnum` | `-0.02em` | KPI Mark/Exit pairs (max 4 per view) |
| `heading` | `24 / 32px` | `500` | `-0.015em` | Page **Two-Voice Header** (`h1`) |
| `title` | `18 / 26px` | `500` | `-0.01em` | Panel, card, and Rail Map Plate titles *(absorbs legacy `heading-sm`)* |
| `body-lg` | `16 / 24px` | `400` | `0` | Safety explanations & prose (`max 68ch`) |
| `body` | `14 / 20px` | `400` / `500` | `0` | Default UI text (`500` absorbs legacy `title-sm` sub-section labels) |
| `body-sm` | `13 / 20px` | `400` | `0` | Dense data tables |
| `caption` | `12 / 16px` | `400` / `500` | `0` | Provenance, timestamps (`400`); **table column headers** (`500`, sentence case, `--ink-2`) |
| `micro` | `11 / 16px Mono` | `500` | `+0.06em` UPPER | **Stage chips, chart axis ticks, legend keys ONLY** (never above headings, never table headers) |
| `code` | `13 / 20px Mono` (`12 / 16px` hashes) | `400` | `0` | HCL source, calldata; `12/16px` for checksummed addresses, tx hashes, block numbers *(absorbs legacy `hash`)* |

#### Ironclad Financial Number Rules & Formatting Ownership
- **Client-Side Formatting Ownership**: The Web UI formats ALL figures in `src/format/amount.ts` directly from exact raw decimal strings (`SignedBaseAmountDto.raw_signed` / `onchain_mark_base` / `swap_realizable_base`) using **`Intl.NumberFormat` v3 string input** (`roundingMode`, `signDisplay`), replacing the `minusSign` part from `formatToParts()` with true Unicode minus **`−` (`U+2212`)** (since `Intl` emits ASCII hyphen-minus `U+002D` for `en-US` and `de-CH`). `SignedBaseAmountDto.display` is reserved strictly for CLI and CSV/JSON exports. Locale & base currency live in cookies so SSR and client hydration produce byte-identical output.
- **Color & Polarity Rule**: `<Amount>` ALWAYS renders in `--ink` (**AAA `≥ 7:1` by construction**). Every signed number carries explicit `+` or `−` (`U+2212`). Directional arrows (`↑`/`↓`) appear **ONLY on standalone time deltas** (KPI tiles, headers) — NEVER inside table columns already labeled `Δ`.
- **Alignment & Precision**: Right-aligned numeric columns (`±0.5px` final-digit alignment); unit/ticker in its own left-aligned column (`--ink-3 caption`). Base currency: `2` decimals `≥ 1`, `4` sig figs `< 1`; token quantities: `6` sig figs (full precision on focus/copy); tiny non-zero values use subscript compression (`0.0₅42` with full `aria-label`); never round non-zero to `0` (`<0.0001`).
- **Unpriced & Partial Totals**: `ValuationOutcome::Unpriced` renders **`—` + `unpriced` chip** (NEVER `0`); affected totals render **`≥ X (N unpriced)`** with `<StatusGlyph state="incomplete" />`.
- **Compact Notation Ban & Stability**: `K`/`M` compact notation is permitted ONLY in fleet overview tiles — **forbidden in Review Desk, Plan Inspector, and Approval views**. Live numeric ticks preserve `stableBounds` (`≤ 1px` width delta) with a subtle `600ms` `--signal-wash` fade — NEVER green/red flashes, NEVER count-up animations.

### 4.4 Layout Rhythm, Mount Scope, Plates, App Shell & Hairline Elevation

- **Spacing Scale (`4px` base)**: `0 · 2 · 4 · 8 · 12 · 16 · 20 · 24 · 32 · 40 · 48 · 64 · 96` (intra-component multiples of `4`, inter-component multiples of `8`, sections `32/48/64`, space above heading `≥ 1.5×` space below). Computed spacing/type/motion scans (`SPEC-11` `A3`, `A5`, `A6`) are scoped strictly to first-party `[data-slot]` elements (excluding `.cm-editor` and third-party overrides).
- **Mount Scope (Zero Nesting Contradiction)**:
  - A **Mount** (`16px` outer + `6px` inset -> `10px` inner; `data-slot="mount"` / `data-slot="mount-inner"`, checked by `lintapple` `data-ui-radius="16"` / `data-ui-radius-inner="10"`) frames **ONLY three things**:
    1. A chart or data specimen.
    2. The Review Desk verdict block.
    3. An empty-state composition.
  - **Plates (Rail Map Nodes)**: Rail Map nodes are **Plates** (`data-slot="plate"`, `12px` outer radius, `e1` hairline, `6px` padding around a `6px`-radius recessed `--well` slot: `data-ui-radius="12"` / `data-ui-radius-inner="6"`, **NO outer Mount bezel**). The Rail Map canvas itself is a bare `16px` dot-grid surface, NOT a Mount.
  - **Hazard Slab Placement**: When a critical anomaly fires, the 4-sided Garnet **Hazard Slab replaces the Review Desk verdict Mount at page level** — it NEVER nests inside a Mount or card.
- **Responsive Grid & App Shell**: `≥ 1280px` 12 cols (`24px` gutter); `768–1279px` 8 cols (`16px` gutter); `< 768px` 4 cols (`16px` gutter); strict WCAG 1.4.10 reflow at `320px`.
  - `48px` top bar housing the **Snapshot Pin** (`@ block 21,483,201 · Base · 12s ago` with a depleting **`--ink-3` freshness hairline** — NEVER signal! — stepping discretely every `5s` under `prefers-reduced-motion`).
  - `56px` collapsible nav rail (`232px` expanded); resizable `320–560px` (`400px` default) right inspector; conditional `56px` bottom **Execution Dock** visible only while a run is active.
- **Density Modes**: `Calm` (`44px` row), `Standard` (`36px` row), `Dense` (`28px` row). Hit targets `≥ 24×24px` (WCAG 2.5.8); primary actions `36–40px` desktop / `44px` touch.
- **Concentric Radius Ladder**: `4px` (checkbox/inner chip) · `6px` (badge / Plate inner well) · `8px` (buttons/inputs; pills strictly for status) · `12px` (Plates / flat cards) · **Mount: `16px` outer + `6px` inset -> `10px` inner**.
- **Hairline Elevation**: `e0` flat · `e1` seated (`0 0 0 1px var(--ring-hair), 0 1px 1px oklch(0.2 0.01 255 / 0.05)`) · `e2` lifted (`+ 0 2px 4px -1px / 0.06, 0 8px 16px -4px / 0.08`) · `e3` floating (`0 0 0 1px var(--ring-hair), 0 12px 32px -8px / 0.16`). Dark mode elevates via lighter surface steps + `inset 0 1px 0 oklch(1 0 0 / 0.04)`. Zero background gradients except tokenized graph canvas edge-fade masks.

### 4.5 Six Abstract "Museum Geometry" Motifs

Every empty state, diagram, and structural cue derives from six Swiss constructive primitives rendered in custom SVG: **Pearl**, **Rail** (`1.5px` 90°/45° metro flow line), **Lock Bracket**, **Diamond** (cross-chain checkpoint), **Strata** (layered horizontal bands), and **Seal** (certified outer ring). Empty states compose these primitives quietly on alabaster with ONE neon pearl — zero mascots or 3D illustrations.

### 4.6 Motion Physics & The One Authored Moment ("The Seal")

- **Durations (`40ms` Lyne multiples)**: `instant 80ms` (press) · `quick 120ms` (hover/color) · `base 200ms` (popover/expand) · `deliberate 320ms` (panels/layout) · `narrative 480ms max` (graph relayout & The Seal).
- **Curves**: Enter `--ease-enter: cubic-bezier(0.22, 1, 0.36, 1)`; move `--ease-move: cubic-bezier(0.65, 0, 0.35, 1)`; exit `--ease-exit: cubic-bezier(0.55, 0, 1, 0.45)` at `0.7×` duration. Animate ONLY `transform`, `opacity`, `clip-path`, `mask` (NEVER `transition: all`).
- **The One Authored Moment — "The Seal"**: Fires ONLY on the state transition into a newly issued `SimulationCertificate` (`ExecutionId`) from local REVM: the verdict Mount ring draws itself clockwise in `--signal-ink` over `480ms` and settles into a static hairline with a `final-sealed` `<StatusGlyph>`. Nothing else performs.
- **Reduced Motion**: Under `prefers-reduced-motion: reduce`, all transforms and pulses drop to `0ms` (leaving `≤ 120ms` opacity fades, static double ring for pulse, and `5s` stepped Snapshot Pin hairline).

---

## 5. Next.js 16 Application Architecture, Directory Layout, Component Contracts & Live Data Flow

### 5.1 Pinned Phase 4 Technology Stack (Zero Ambiguity)

- **Framework**: **Next.js 16** (App Router) + **React 19.2**, TypeScript 5.8 (`strict`, `noUncheckedIndexedAccess`), Tailwind CSS v4.
- **Primitives**: **shadcn/ui on Base UI ONLY** (zero Radix dependencies).
- **Charts**: **Custom server-renderable SVG charts** powered by `d3-scale`, `d3-shape`, and `d3-sankey` (**ECharts rejected** — Canvas charts are opaque to `axe`, `lintapple`, SVG contrast/pattern gates `B3`/`B6`/`B9`, and SSR zero-CLS rendering).
- **Rail Map**: `elkjs` running in a **Web Worker** (layout positions cached by DAG content hash) + custom 90°/45° SVG rails + `useRailViewport()` wrapping `@ui-sdk/core` `createViewport` + `spatialMove` + `createRovingFocus` (`GD-01`).
- **Tables & Editor**: `@tanstack/react-table` v8 + `@tanstack/react-virtual` v3; CodeMirror 6 for HCL; `next-intl` for i18n (`GD-04`).
- **API & Live**: Generated `@hpm/api-client` (`openapi-fetch` + TanStack Query v5) + single-tab `EventSource` SSE store (`src/live/sse-store.ts`) + WebSocket HCL live-check channel.
- **Testing & Gates**: Playwright (E2E + `@playwright/experimental-ct-react` component testing per `GD-02`), `lintapple`, `@axe-core/playwright`, `@ui-sdk/core/testing` (devDependency), `impeccable`.
- **Minikube Runtime Networking**: Server-side `HPM_API_INTERNAL_URL` proxy (`app/api/hpm/[...path]/route.ts`, streaming SSE with zero buffering and keep-alive) + `/api/runtime-config` (`09-cli-and-api.md` §4.1).

### 5.2 Phase 4 `apps/web/` Directory Blueprint

```text
apps/web/
  app/layout.tsx                 # next/font Geist; <PrefsScript nonce>; <html data-scheme data-contrast data-cvd data-density>
  app/(shell)/layout.tsx         # TopBar(SnapshotPin) · NavRail · Inspector slot · ExecutionDock
  app/(shell)/{positions,positions/[id],analytics/history,plan,executions/[runId],settings}/page.tsx
                                 # Server-rendered initial fetch -> TanStack Query hydration -> client islands
  app/api/hpm/[...path]/route.ts # Runtime proxy; SSE passthrough (X-Accel-Buffering: no, keep-alive)
  app/api/runtime-config/route.ts
  src/styles/tokens.ts           # Single TypeScript token source
  src/styles/tokens.css          # Generated from tokens.ts -> parsed by palette-validator.py
  src/ui/        Mount, Plate, Well, StatusGlyph, GlyphSetProvider, Amount, Delta, Address, Hash,
                 ProvenancePopover, GlowProvider/useGlowClaim, TwoVoiceHeader, MuseumLabel,
                 PearlChain, HazardSlab, SignButton, CertificateExpiry, DimensionLine, FractionHeader
  src/charts/    Axis, Line, Bars, Patterns(<defs>), GhostSolidBar, Bridge, GapStrip, PeriodBars, Sankey
                 # Pure SVG, server-renderable (zero CLS, zero hydration mismatch)
  src/features/  review-desk, rail-map (ELK worker + useRailViewport seam), strata (TanStack Table + Virtual, treegrid),
                 ledger-wall, history (+ client-side reconcile importer), score (CodeMirror 6 + staged agent edits + Waterfall trace)
  src/live/      sse-store.ts (one EventSource/tab, Last-Event-ID, stream.resync_required -> query invalidate,
                 rAF coalescing, useSyncExternalStore selectors), announcer.ts (<=1 / 5s)
  src/format/    amount.ts (Intl.NumberFormat v3 string input, U+2212 via formatToParts, subscript tiny values, unpriced, >= totals)
  src/domain/    deriveVerdict.ts, glyphForState.ts (exhaustive switches + unit tests)
  tests/fixtures/*.json          # Emitted by `cargo xtask emit-ui-fixtures`, schema-checked against openapi.json
  tests/ux-gates/                # Playwright E2E + CT specs, page.route('/api/hpm/**') mocks, checkPattern, ux:evidence job
```

### 5.3 Core Component Contracts

- **`<Amount value="4812.20" denom="USDC" kind="base|token" outcome provenance />`**:
  - Always renders in `--ink` (AAA `≥ 7:1`); carries `data-ui-number`, `tabular-nums lining-nums`, and `<bdi dir="ltr">`.
  - Keyboard `i` or `Enter` opens `<ProvenancePopover>` (source, block, method, freshness).
  - `outcome="unpriced"` renders `—` + `unpriced` chip (NEVER `0`); partial totals prefix `≥` with `<StatusGlyph state="incomplete" />`.
- **`<StatusGlyph state size={16 | 20} />` + `<GlyphSetProvider variant>`**:
  - Crisp inline SVG (`currentColor`, `1.5px` stroke), exact `data-shape` enum, localized `aria-label`.
  - `<GlyphSetProvider>` enforces zero mixing of outlined and filled glyphs within any view.
- **`GlowProvider` & `useGlowClaim(kind)`**:
  - Priority order: `armed-sign > live-node > now-marker > active-selection`.
  - Returns `{ isGlowing }`; only the winning claimant sets `data-glow` and renders `--glow-shadow`.
- **`<SignButton report now />`**:
  - Enablement, label, and confirmation tier (`tier1` vs `tier2` 6-char digest suffix) come purely from `deriveVerdict(report, now)`.
  - Carries `data-agent-confirm={consequence}` (a non-empty domain consequence sentence naming `ExecutionId`, asset amounts, and chains/protocols).
  - "The Seal" (`480ms` clockwise ring) plays strictly on transition into a new `SimulationCertificate`.
- **`<RailMap dag />`**:
  - ELK layout executes in a Web Worker and caches `(nodeId -> {x, y})` keyed by DAG content hash; live status updates mutate attributes ONLY (`0px` displacement, satisfying `SPEC-11` `E3` by construction).
  - Pan/zoom runs through `useRailViewport()` (`@ui-sdk/core` `createViewport` pilot).
  - Keyboard model: **Steps grid** (`role="grid"`, primary accessible view with dependency column `"after: steps 2, 5"`) + roving-focus canvas `<button>` nodes (`Arrow` in topological order, `[`/`]` change chain swimlane).

### 5.4 Live Data Flow, SSR Determinism & Global Lifecycle Strip (`PearlChain`)

- **Data Flow**:
  1. Server Components fetch the initial snapshot via `HPM_API_INTERNAL_URL` using cookie-backed `locale`, `baseCurrency`, and `density` -> first paint has zero layout shift and zero spinners.
  2. Initial data hydrates TanStack Query (`initialData`).
  3. A single tab-scoped `EventSource` (`src/live/sse-store.ts`) connects to `/api/hpm/api/v1/events/stream`, sends `Last-Event-ID` on reconnect, merges events per topic with `requestAnimationFrame` coalescing, exposes fine-grained `useSyncExternalStore` selectors, and invalidates affected TanStack Query keys whenever `stream.resync_required` arrives.
  4. Fixtures in tests are served strictly at the network layer (`page.route('/api/hpm/**')` or MSW) from Rust-emitted `tests/fixtures/*.json` (`cargo xtask emit-ui-fixtures`) — **zero test hooks in production `src/`**.
- **Global Lifecycle Strip (`<PearlChain>`, adapting `@ui-sdk` `Timeline`)**:
  - Driven directly by saga `ExecutionRunState` ([09-cli-and-api.md](09-cli-and-api.md) §4.4):
    - Completed phases collapse to a single `final-sealed` pearl.
    - Cross-chain runs render the exact branching lifecycle: `Phase A [sealed] — [bridge-attested] Bridge — [live] Re-simulate — [not-started] Re-approve — [not-started] Phase B` (using SVG `<StatusGlyph>` and `aria-current="step"`, single tab stop).
    - At `390px` mobile width, collapses cleanly to `"Step 4 of 9 · Simulate"` (with `<StatusGlyph state="live" />`) and expands to the full strip on demand.

### 5.5 Route Inventory

| Route | View Blueprint | Core Responsibility |
|---|---|---|
| `/` & `/positions` | **The Ledger Wall** | Management-by-exception fleet view for 100s of positions, `"Needs you"` queue, Gap Map, virtualized Strata `treegrid`. |
| `/positions/[id]` | **Strata** | Hybrid nested position `treegrid` (`WETH -> wstETH -> Aerodrome v2 LP / Beefy ERC-4626 wrapper -> Pendle`), Attribution Bridge. |
| `/analytics/history` | **Historical Analytics Dashboard** | Arbitrary-address RPC-only equity curve (`onchain_mark_base` vs `swap_realizable_base`), aligned Exit Gap (bps) strip, Value/TWR + window MWR, Attribution Bridge + diverging Period Bars, timestamp-pinned Strata, client-side Reconcile tab & CSV/JSON export. |
| `/plan` | **The Score** + **The Rail Map** + **The Review Desk** | Split HCL Editor (monochrome-by-weight syntax + `miette` diagnostics + REVM `Waterfall` trace drawer) + Read-Only Execution DAG + Pre-Execution Safety Gate (`ExecutionId` signing). |
| `/executions/[runId]` | **Live Execution & Async Pearl Rail** | SSE real-time atomic bundle progress (`FractionHeader` + `PearlChain`), cross-chain bridge arrival checkpoints, post-arrival fresh local REVM re-sim & Phase B re-approval. |
| `/settings` | **Preferences & System Health** | Orthogonal `color-scheme`, `contrast`, `CVD+` toggles; cookie-backed `locale`, `baseCurrency`, `density`; Async Strategy default; Policy Guard caps; eRPC & Indexer health. |

---

## 6. Five Philosophy-Grounded View Blueprints

Grounded in **Bertin / Cleveland–McGill**, **Tufte**, **Shneiderman**, **Beck's Tube map** (90°/45° topology), **Sugiyama / Purchase**, **Gestalt**, and **Munzner**. **Global rules**: every `<Amount>` opens a keyboard-accessible `<ProvenancePopover>` (`i` / `Enter`); every graph has a synchronized table/grid alternative; collapsed parents ALWAYS surface children's `caution` warnings and debt.

### 6.1 Pre-Execution Simulation & Safety Review: "The Review Desk" (`/plan` Safety Gate)

#### Normative Verdict State Machine (`src/domain/deriveVerdict.ts` — First Match Wins)

Eliminates contradictory copy (never `"Ready to sign... 2 cautions"`!). Exhaustively unit-tested and gated by `SPEC-11` `F9`:

| Priority | Condition (First Match Wins) | Header Lead (`--ink`) | Primary Action | Sign Control & Tier |
|---:|---|---|---|---|
| 1 | Any `risk_alerts[].blocks_approval === true` | `"Do not sign."` | `Remove step` | **Disabled** + `aria-describedby` (Hazard Slab replaces verdict Mount) |
| 2 | Simulation reverted (`!report.success`) | `"Simulation reverted."` | `Inspect trace` | **Disabled** |
| 3 | Certificate expired (`now >= cert.expires_at`) | `"Simulation expired."` | `Re-simulate` | **Disabled** |
| 4 | Simulating in progress | `"Simulating…"` + stage text | — | **Disabled** |
| 5 | `unwind_outcome ∈ {Locked, NoExecutableRoute, Incomplete}` | `"Exit value incomplete."` | `Review exits` | **Tier 2** (type last 6 hex chars of `approval_digest`, paste allowed) |
| 6 | Warning alerts (`N > 0`) OR `abs(value) >= high_value_threshold` | `"Review N cautions before signing."` *(or `"Confirm high-value plan."`)* | `Review cautions` | **Tier 2** (type last 6 hex chars of `approval_digest`, paste allowed) |
| 7 | Clean (0 blockers, 0 warnings, valued exits, fresh cert) | `"Ready to sign."` | `Sign & Execute` (**armed glow**) | **Tier 1** (single click + wallet prompt) |

- **Layout & Mobile Review Desk (`SPEC-11` `D9`)**:
  - Two-Voice Header (`deriveVerdict` lead in `--ink` + crisp factual continuation in `--ink-2`), seated inside the single-level Verdict Mount (replaced at page level by the Hazard Slab on Condition 1).
  - Desktop sticky 4-column **Sign Rail**: `SimulationCertificate` sealed status, Net Exit (`--ink`), Mark (`--ink`), Gap, Gas, `<SignButton>` with `data-agent-confirm="<consequence sentence>"`, plus agent change-detail badge when applicable (`"Async mode changed by agent 12s ago"`).
  - **Mobile (`390px`)**: 4-column rail collapses into a sticky bottom bar showing Net Exit + `<SignButton>` (with `scroll-margin-block-end` so focused elements are NEVER occluded); full Sign Rail details open in an accessible sheet.
- **Tiered Confirmation Parity with CLI**: Tier 2 plans (Conditions 5 & 6) render an inline 6-char hex digest confirmation input (`approval_digest.slice(-6)`) with **clipboard paste explicitly allowed** (WCAG 3.3.8 — breaks double-Enter muscle memory without imposing a memory test).
- **Flow Ledger**: Aligned `SENT | Δ | RECEIVED` table of exact `SimulationReport.token_deltas` (all `<Amount>` in `--ink`, zero `K`/`M` compact notation, single `base_currency`).
- **Ghost & Solid Dual Valuation (`DualValuation`)**:
  - `onchain_mark_base`: crisp **ghost outline bar** (`mark_outcome`).
  - `swap_realizable_base` (and `joint_realizable_base` toggle): **solid aligned bar** on the identical scale (`unwind_outcome`).
  - `inefficiency_gap_base` / `inefficiency_gap_bps`: `135°`-hatched gap annotated with `<DimensionLine>` and `InefficiencyStatus`.
  - When `unwind_outcome` is `Locked` or `NoExecutableRoute`, the solid bar displays **`"exit unavailable"`** (plus padlock/countdown or liquidity explanation) — **NEVER substituting `onchain_mark_base`!**
- **Proceeds Bridge + Flow Tab Sankey**:
  - Primary verdict uses an aligned horizontal **Proceeds Bridge** (`Gross -> −repay -> −protocol fees -> −price impact -> −gas [exec / Base L1 DA / operator / blob] -> Net`, annotated with `<DimensionLine>` and predicted vs simulated ticks). *(Renamed from "Waterfall" so "Waterfall" refers unambiguously to the REVM call-trace drawer!)*
  - Secondary **Flow** tab hosts the SVG **Dual-Band In/Out Asset Sankey** (outer ghost ribbon = `onchain_mark_base`, inner solid ribbon = `swap_realizable_base`, downward Ember-patterned `"Leakage"` sink, max `12` nodes/column + `"+N more"`, hover path isolation).
- **Critical Anomaly ("Hazard Slab" — Condition 1)**:
  - **Replaces the verdict Mount at page level** (never nested inside a card/Mount!).
  - Full-width `--garnet-wash` slab with `2px --garnet-ink` border on **all four sides** (NEVER a left side-stripe), `6px` Garnet 45° hazard band, `<StatusGlyph state="critical" size={20} />` (true SVG octagon), decoded call + state diff, counterfactual `"If signed, you lose..."`, and actions (`Remove step` / `Block address` / `Export unsigned`).
  - Sign disables with `aria-describedby` (Cherenkov glow vanishes!). Any explicit policy override requires typing the shown verification phrase with **paste allowed** (WCAG 3.3.8). Never toast-only, never auto-dismissing.
- **Certificate Expiry**: Non-flashing depleting `--ink-3` hairline showing absolute time + remaining time (`@21,483,201 · expires 14:32:10 (00:42)`). At `T−20s`, displays calm caution + 1-key `Re-simulate` shortcut (WCAG 2.2.1); on expiry Sign disables and `Re-simulate` becomes primary.

### 6.2 Execution Flow DAG: "The Rail Map"

- **Bare Dot-Grid Canvas & Plates**: Bare `16px` dot-grid surface (NOT a Mount) with horizontal swimlanes per chain, 90°/45° SVG rails, node gap `≥ 24px`, rank gap `≥ 32px`.
- **Plate Anatomy**: `240px` **Plate** (`data-slot="plate"`, `12px` outer radius, `e1` hairline, `6px` padding around a `6px`-radius recessed `--well` holding `in -> out` value slots), top-left `<StatusGlyph>`, header `Verb · Protocol`, and a `micro` stage chip (`CONST`, `SNAP`, `TX`, `RCPT`).
- **Edge & Bundle Grammar**: `1.5px` solid for `Transaction<T>` data bindings (with port label), `1px` dotted for ordering-only, junction pearl `×N` for merged/pooled swaps (`OptimizationSummary`), SVG `atomic-bundle` Lock Bracket enclosure (`ATOMIC · WEIROLL · 7 OPS` / `ATOMIC · MAKINA`), dashed receipt barrier (`receipt barrier: replan`), and cross-chain edges crossing swimlanes via `bridge-*` checkpoints showing both **`parallel_pre_async`** (DEFAULT) and **`sequential_source_first`** (ALTERNATIVE) with scheduled (`500`) vs actual (`--ink-2`) times.
- **3-Tier Semantic Zoom & Stability**: `< 0.5` metro pearls on rails (text `< 11px` hidden, NEVER shrunk); `0.5–0.9` verb + amounts; `> 0.9` full slots. Hovering an edge dims non-path elements to `≤ 0.35` opacity. ELK Web Worker positions are cached by DAG content hash so live status updates move **`0` nodes `> 1px`** (`E3`).
- **Accessible DAG Navigation (Replacing `role="tree"`)**: Because merged junctions (`×N`) have multiple parents (violating APG single-parent tree semantics), the **Steps Table (`role="grid"`, with explicit `"after: steps 2, 5"` dependency column)** is the primary accessible view. Canvas Plates are focusable `<button>`s managed by `createRovingFocus` + `spatialMove` (`Arrow` in topological order, `[`/`]` to switch chain swimlane, `Enter` opens Inspector, template `aria-label`: `"Step 3 of 12, Swap 12.5 WETH on Mainnet, succeeded"`), plus keyboard/button pan-zoom controls via `useRailViewport()` (WCAG 2.5.7).

### 6.3 Nested Position Tree: "Strata"

- Hybrid **`role="treegrid"`** visualizing arbitrary nested stacks (`WETH (L0) -> wstETH (L1) -> Aerodrome v2 fungible LP or Beefy ERC-4626 wrapper vault over Aerodrome Slipstream NFT (L2) -> Pendle PT/YT/SY (L3)`), verified with `@ui-sdk/core/testing` `checkPattern(root, "treegrid")`.
- Left outline uses `1px` depth rails (`16px` indent, max `6` visible levels + breadcrumb drill-in); right numeric columns (Geist Sans `12/500` sentence-case headers) display `Qty · Mark · Realizable exit · Gap (bps) · Principal · Yield · Incentives · Fees · Debt · Freshness` (all `<Amount>` in `--ink`).
- **Claim-Graph Anti-Double-Counting (`is_look_through_only`)**: Owned outermost claim rows render in `--ink` and are the ONLY rows summed into `∑` (`"owned claims only"` footer). Decomposed look-through exposure layers (`is_look_through_only = true`) render in `--ink-3` with dotted rails and an `"≈ exposure"` tag — never double-counted.
- **Inline 120px Strata Bar**: `Principal`, `NativeYield` + `SwapFees`, and `IncentiveEmissions` stack right of a zero tick; `FeesPaid` (`ProtocolFeesPaid` + `GasFeesPaid` + `BorrowInterestPaid`) and `Debt` crosshatch left of zero. Collapsed parents retain children's `caution` and debt badges.
- **Inspector "Attribution Bridge"**: Vertical bridge tracing `PnL = NAV_end − NAV_start − net contributions` across all `8` `YieldComponentKind` buckets (`SPEC-04` §2.2), with Net Contributions set apart in Slate, plus maturity/lock glyphs with absolute dates.

### 6.4 Fleet Analytics (100s of Positions) & Historical Analytics Dashboard (`/analytics/history`)

#### 6.4.1 The Ledger Wall (`/positions`)
- **Two-Voice Header**: `"Portfolio 4.21M USDC realizable. Mark 4.29M; the 1.9% gap is concentrated in 3 Pendle positions."`
- **KPI Strip (Max 4 `figure` Tiles)**: Net Realizable, Mark-to-Exit Gap, Yield Run-Rate (method + window), Minimum Health Factor / Positions at Risk — each pairing Mark/Exit, 7d signed delta (with standalone time-delta arrow), and freshness pin.
- **"Needs you" Exception Queue**: Up to 7 rows surfacing risk-mandate breaches, stale prices, anomalies, maturities `< 7d`, and unclaimed incentives above threshold.
- **Virtualized Strata Table (`@tanstack/react-virtual`, 1,000-row smooth scroll)**: Group by chain/protocol/strategy/owner; sticky header + first column; Valuation/Yield/Risk presets; inline **Strata Bars** (zero sparklines); batched `2s` updates (`≤ 1` wash flash/cell/10s); `/` command filter (`protocol:pendle gap>1% chain:base`); side-by-side compare up to 4 positions.
- **Analytic Mounts with Museum Label Captions**: **Gap Map** (`x = log size`, `y = inefficiency_gap_bps`, shape = protocol archetype, outliers directly labeled), Look-Through Exposure bar, and chain small multiples.

#### 6.4.2 Historical Analytics Dashboard (`/analytics/history` — Domain-Truth Redesign, `H1`–`H10`)

Strict vertical hierarchy (`H10`): **Address & Window Bar -> Two-Voice Header -> `≤ 4` KPIs -> Value + Aligned Exit Gap Strip -> Attribution (Bridge / Period Bars) -> Pinned Strata in Inspector -> Tabs (`Positions | Reconcile | Export`)**:

1. **General Address & Window Bar (RPC-Only, Zero Held-Out Presets)**: Accepts ANY arbitrary EIP-55 EVM address, time/block window, cadence (`1h | 6h | 1d`), and base currency. The 3 held-out validation addresses MUST NEVER appear anywhere in `apps/web/src/` as presets, examples, or placeholders (scanned by Gate `A7`; E2E specs in `tests/` may exercise them).
2. **Determinate Backfill Progress (`H7`)**: Active archive backfills render a **Fraction Progress Header** (`"312 / 2,160 checkpoints · block 21,402,881 · ETA 3m"`) driven by SSE `history.backfill_progress`, streaming checkpoints progressively onto the chart with the Museum Label caption explicitly tagged `"partial"` until completion (NEVER a Pearl Chain).
3. **Two-Voice Verdict Header (`H9`)**: e.g. `"0x28e0…6e45 returned +4.2% TWR over 90 days. Exit trails mark by 38 bps; incentives were 61% of yield."`
4. **KPI Strip (`≤ 4` Figures, `H2`/`H10`)**: **(1) Window TWR (%)**, **(2) Window MWR / XIRR (%)** *(single figure for the selected window, naming XIRR method in caption — NEVER plotted as a misleading cumulative curve toggle!)*, **(3) Net Contributions** (cash flow separated from performance), **(4) Current Exit Gap (bps)**. *(The `mwr_bps` series remains available in the data table and CSV/JSON export.)*
5. **Dual-Valuation Curve + Aligned Exit Gap Strip (`H1`, `H2`, `H5`)**:
   - **Top Panel (Value / TWR Index Toggle)**: Single-axis SVG line chart toggling between **Value (`base_currency`)** and **TWR Index (`base = 100`)**. In Value mode, plots `onchain_mark_base` (dashed ghost line) and `swap_realizable_base` (solid line), marking position open/close events cleanly along the x-axis.
   - **Aligned Bottom Panel — Exit Gap (`bps`) Strip (`H1`)**: Directly beneath the value chart sharing the identical x-axis with its own dedicated `bps` y-axis (separate stacked panel — NOT a dual axis!), making a 30–50 bps exit spread immediately legible instead of a sub-pixel hatch on a 4M curve.
   - **No-Interpolation Gap Rule (`H5`)**: NEVER interpolate across `Unpriced` or `Incomplete` checkpoints. Break both lines across missing intervals, render `<StatusGlyph state="incomplete" />`, and prefix affected totals with `≥`.
6. **Separated Attribution Views (`H3`, `H4` — Never Stacked Areas!)**:
   - **(a) Attribution Bridge (Window Summary)**: Explicitly separates **Net Contributions** as its own Slate step set apart by whitespace (`PnL = NAV_end − NAV_start − net contributions`), followed by `NativeYield`, `SwapFees`, `IncentiveEmissions`, `PriceMoveAndIl`, `−BorrowInterestPaid`, `−ProtocolFeesPaid`, and `−GasFeesPaid`.
   - **(b) Per-Period Diverging Stacked Bars**: Yield, swap fees, and incentives stacked above zero; borrow interest, protocol fees, and gas stacked below zero (crisp patterned SVG bars — NEVER stacked areas!).
7. **Hover Readout vs. Explicit Timestamp Pin (`H6`)**: Hovering the chart displays a lightweight crosshair readout ONLY (zero network fetches, zero CLS). **Pinning** a checkpoint (click or `Enter`) resolves the timestamp to exact per-chain `{chain_id -> {block_number, block_hash}}`, displays them in the Snapshot Pin, and loads the corresponding Strata `treegrid` in the Inspector.
8. **Client-Side Reconciliation Tab (`H8`)**: Separate **Reconcile** tab allowing the operator to **import** an external CSV/JSON file 100% locally in-browser (never uploaded to any server), map columns, choose a configurable tolerance band (e.g., `±25 bps`), inspect per-row `Δ` with in-band / out-of-band `<StatusGlyph>` indicators and summary (`"142 / 150 checkpoints within ±25 bps"`), and export deterministic RFC 4180 CSV or JSON matching `hpm analyze --reconcile-export` 1:1.

### 6.5 HCL Live Plan Inspector: "The Score" (`/plan`)

- **Monochrome-by-Weight HCL Syntax Highlighting**: Syntax coloring NEVER borrows semantic live/gain hues (`--signal-ink` / `--lagoon-ink`):
  - Keywords: `--ink-2`, weight `500`
  - Identifiers: `--ink`, weight `400`
  - Strings: `--ink-2`, weight `400`
  - Numbers: `--ink`, weight `400`, `tabular-nums`
  - Comments: `--ink-3`, weight `400`
  - Color appears **strictly on diagnostics** (wavy `--ember-ink` underline + `failed` SVG gutter glyph for errors; dotted `--saffron-ink` underline + `caution` glyph for warnings) and active two-way source-span highlighting (`--signal-wash` + `2px --signal-ink` underline).
- **Right Workspace Tabs**: **Graph** (mini Rail Map), **Stages** (`Const` / `Snapshot` / `InTx` / `AfterReceipt` availability board), **Effects** (approvals/transfers/debt), **Diagnostics** (`miette` cards + 1-click `Remediation` quick-fixes), and **REVM Trace Drawer** (adapting `@ui-sdk` `Waterfall` treegrid: rows = call frames, bars = gas span, `WaterfallMark` = revert point, `getBarLabel` overridden for gas units + `createStickToBottom` log follow).
- **Agent-Proposed Parameter Edits**: Structured plan parameter changes (async mode, policy caps, targets) use staged changes (`stageChanges` / `revert` / `undoSource('agent')` pattern) surfaced as Review / Decline approval cards carrying `data-agent-confirm="<consequence sentence>"`. CodeMirror 6 retains sole ownership of HCL source buffer undo.

---

## 7. Internationalization (i18n), Script Fallbacks & RTL Readiness

- **Phased Locale Delivery (`GD-04`)**:
  - **Phase 4 (Required at Launch)**: `en-US`, `de-CH` (apostrophe grouping `’` `U+2019`), and a `+40%` accented pseudo-locale via `next-intl` + ICU MessageFormat (zero literal JSX strings). Cookie-backed `locale` guarantees SSR/client numeric parity.
  - **Phase 5 (Zero-Refactor Expansion)**: `fr-CH` (narrow NBSP `U+202F`), `it-CH`, `ja`, `zh-Hans`, `ar` (6 ICU plural forms), `he`, plus self-hosted `Noto Sans {JP, SC, TC, KR, Arabic, Hebrew}` loaded via `:lang()` + `unicode-range` subsets (`+0.1` line-height for CJK/Arabic; `letter-spacing: 0` for Arabic/CJK; uppercase `micro` restricted to Latin/Greek/Cyrillic).
- **Day-1 RTL Structural Readiness**: Logical CSS properties ONLY (`ms-*`, `me-*`, `ps-*`, `pe-*`, `start-*`, `end-*`, `border-s`, `text-start`; physical sides banned by `stylelint-use-logical` and checked via `@ui-sdk/core/testing` `checkDirection`). Horizontal timelines and In -> Out Flow Ledger mirror under `dir="rtl"`, while EVM addresses, signed numbers, tx hashes, and HCL code stay isolated in `<bdi dir="ltr">`.

---

## 8. WCAG 2.2 AA/AAA Accessibility Contract

| Criterion | Target | Concrete Implementation |
|---|---|---|
| **1.4.1 Use of Color** | A (Blocker) | Carbon 3-of-4 + SVG `<StatusGlyph>` 13-state shape grammar + `<GlyphSetProvider>` + 8 SVG `<pattern>` fills + per-scheme `CVD+` (`ΔL ≥ 0.20`, mutual luminance CR `≥ 2.44:1`). |
| **1.4.3 / 1.4.6 / 1.4.11 Contrast** | **AA+ / AAA (WCAG 2.2 Normative; APCA Advisory)** | Body `≥ 4.5:1`; decision-critical `<Amount>`, verdict, Sign rail ALWAYS in `--ink` (**`≥ 14.23:1` AAA** by construction); non-text controls & marks `≥ 3.0:1` across `canvas`, `surface`, `well`, `raised` (light `saffron-mark` / `signal-core` carry mandatory ink outlines). APCA-W3 `Lc` reported as advisory using `fontLookupAPCA`. |
| **1.4.10 / 1.4.12 Reflow & Spacing** | AA | Zero horizontal page scroll at `320px` width; zero overlap/clipping under 200%/400% zoom and WCAG 1.4.12 text-spacing overrides. |
| **2.2.1 Timing Adjustable** | A | Certificate expiry shows absolute + remaining time (never flashing), warns at `T−20s`, and offers 1-key `Re-simulate`. |
| **2.4.11 / 2.4.13 Focus Appearance** | AAA | `2px solid var(--signal-ink)` (`3px` offset, `≥ 5.18:1` light / `≥ 6.86:1` dark — never neon, never `< 3:1` translucent grey); sticky bars and mobile Sign bar NEVER obscure focused elements (`scroll-margin-block: 72px`). |
| **2.5.7 / 2.5.8 Dragging & Targets** | AA | Every Rail Map pan/zoom has keyboard/button alternatives (`useRailViewport()`); all hit targets `≥ 24×24px`, primary actions `≥ 36px` desktop / `44px` touch. |
| **3.3.8 Accessible Authentication** | AA | Both Tier 2 digest-suffix confirmation and Hazard Slab typed-phrase override ALWAYS allow clipboard paste. |
| **4.1.2 / 4.1.3 Screen Readers & Forced Colors** | AA | Rail Map Steps `role="grid"` + roving-focus canvas `<button>`s; Strata `role="treegrid"`; verified via `@ui-sdk/core/testing` `checkPattern`; polite `aria-live` throttled `≤ 1 / 5s`; `role="alert"` once for critical anomalies; `@media (forced-colors: active)` preserves `currentColor` SVGs, patterns, and focus. |
