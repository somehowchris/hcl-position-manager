# 10 — UI/UX Design System & Next.js Application Architecture

- **Spec ID**: `SPEC-10`
- **Status**: `FINAL` (Updated for [ADR-026](../adr/026-firn-and-ice-brand-identity.md) **"Firn & Ice"** Brand Identity & Editorial Surface Architecture; reconciled with Claude Opus 5.5 `xhigh` Reviews & `ui-sdk.dev` Deep Research)
- **Owner**: `@ui-ux-architect` / `@ui-spec-reconciler` / `@plan-governor`
- **Visual Identity Codename**: **Glacier Ledger — "Firn & Ice"** (*"Calm by default, luminous by exception"* — Warm Sunlit Bone Paper & Alabaster Editorial Sheet + Committed Dune Cobalt-Glacier Brand Ink + ONE rationed live wire of Cherenkov Neon Light Blue)
- **Aligned With**: [01-hcl-language.md](01-hcl-language.md), [02-flow-graph-and-execution.md](02-flow-graph-and-execution.md), [03-revm-and-fork-verification.md](03-revm-and-fork-verification.md), [04-position-accounting.md](04-position-accounting.md), [09-cli-and-api.md](09-cli-and-api.md), [11-ux-validation-framework.md](11-ux-validation-framework.md), [ADR-026](../adr/026-firn-and-ice-brand-identity.md), [opus55-ux-personality-brief.md](../reviews/opus55-ux-personality-brief.md), [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md), [opus55-phase4-ui-audit.md](../reviews/opus55-phase4-ui-audit.md), [palette-validator.py](../reviews/palette-validator.py)

---

## 1. Empirical Reverse-Engineering of `paneloui.com`, `sakaniui.com` & `ui-sdk.dev`

All three external systems were inspected empirically over plain HTTP/2 (`200 OK`, zero CAPTCHA or anti-bot gate) AND headless Chromium computed-style + screenshot capture ([opus55-ux-personality-brief.md](../reviews/opus55-ux-personality-brief.md), [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md)):

### 1.1 PaneloUI — Measured Mechanics

| Mechanism | Empirically Measured Implementation | Adopt vs. Transcend Decision |
|---|---|---|
| **Concentric Double-Bezel "Mount"** | Hero/specimen frame uses outer `radius: 16px` with `6px` inset around an inner surface of `radius: 10px` (`16 = 10 + 6` concentric). Hairline ring shadow `0 0 0 1px rgb(10 10 10 / 5.5%), 0 1px 2px rgb(0 0 0 / 8%)` rather than thick borders; white card inside a recessed grey tray (`L≈96.5%`), capped by a Two-Voice caption. | **RETIRED BY `ADR-026` (§4.4)** — Phase 4 Round-1 visual critique ([opus55-phase4-ui-audit.md](../reviews/opus55-phase4-ui-audit.md)) showed double-bezel `.glacier-mount` frames read as dated beveled chrome and created deep visual nesting. Replaced with the **"Firn & Ice" editorial sheet + `1px` hairline model** (`--paper` + `--sheet` + `--rule`, max ONE elevated surface card per view: sticky Sign Rail or Inspector). |
| **3-Tier Tailwind v4 CSS-First Tokens** | Tier 1 Primitives in `@theme`; Tier 2 Semantic tokens in `:root` exposed via `@theme inline`; Tier 3 Component tokens. Hard rule banning raw palette classes (`bg-white`, `text-gray-500`) in component TSX. | **ADOPT & ELEVATE (§3.5)** — Upgrade to native `light-dark()` + 66-token OKLCH (`33` Light + `33` Dark incl. `--glacier`, `--glacier-field`, `--on-glacier`) + explicit `@layer ui-sdk, theme, base, tokens, components, utilities;` order + 3 orthogonal preference attributes (`data-scheme`, `data-contrast`, `data-cvd`). |
| **State Encoded by Fill & Stroke, Never Color Alone** | Schedule legend encodes states geometrically: confirmed = hollow square, in progress = solid ink inversion, completed = grey fill, missed = red dashed outline, at risk = peach fill. | **ADOPT AS CORE CVD SEED (§4.2)** — Directly informs our custom SVG `<StatusGlyph>` 13-state shape grammar + Firn stipple vs. Ice solid dual-valuation density encoding + IBM Carbon 3-of-4 status rule. |
| **4-Token Pastel Tone Ramps** | Six hues structured as `--tone-{hue}-{bg,border,fg,solid}` with dark-mode `color-mix(in oklab, ...)`. | **ADOPT STRUCTURE, RE-ENGINEER HUES (§3.3)** — Evolve into 6 Machado-2009 CVD-validated pastel families (`Lagoon`, `Ember`, `Saffron`, `Garnet`, `Lilac`, `Slate`) structured as `wash / ink / mark`, passing WCAG 1.4.11 (`≥ 3:1`) across `canvas`, `surface`, `well`, and `raised`. |
| **Product UI Typography & Two-Tone Headlines** | Geist Sans (`5,454` nodes), Geist Mono (`86` nodes), `tabular-nums`, dense `11–14px` scale, Two-Tone headlines. Inter appears only in marketing chrome. | **EVOLVED TO THREE-VOICE TYPOGRAPHY (`ADR-026`, §4.3)** — Self-hosted editorial display serif (`Instrument Serif` / `Newsreader`, `44–60px/400`) strictly for Brand Wordmark, Verdict Hero Lead, and Route View Headlines; **Geist Sans** (`{400, 500}`, `tabular-nums`) for all financial numbers, controls, sentence-case headers, and prose; **Geist Mono** strictly for hashes, addresses, block numbers, HCL code, and chart axis ticks (ZERO uppercase mono micro-chrome). |
| **Hairline-First Depth & Workflow Canvas** | Hairline elevation shadows, `16px` dot grid, `28px` zoom toolbar, `data-slot` and `data-agent-confirm` contracts. | **ADOPT & REFINE** — Ultra-subtle Dune micro-dot field on warm bone `--paper`, Lonser pill-and-dot Rail Map with `1px` orthogonal/45° edges and corner-tick brackets, hairline elevation `e0..e3` (max 1 elevated card/view), `data-slot`, and `data-agent-confirm="<consequence sentence>"` on every signing/approval surface. |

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
| **Dune × Lonser × elsewhere × Chekkit ("Firn & Ice", `ADR-026`)** | Warm sunlit bone paper (`--paper`) with ultra-subtle micro-dot field + crisp alabaster sheet (`--sheet`) + full-width `1px` hairlines (`--rule`) + `40–48px` vertical rhythm; max ONE elevated surface card per view; committed Dune Cobalt-Glacier brand ink (`--glacier` / `--glacier-field`) for sculptural Clean Verdict Band & pill CTA; editorial display serif (`Instrument Serif` / `Newsreader`, `44–60px/400`) paired with `Geist` Sans; underline tabs & borderless secondary actions; `1px` dot-connector step strip; Lonser pill-and-dot Rail Map with corner-tick atomic bundle brackets; **Firn stipple vs. Ice solid** dual valuation + Gap Lens; bespoke stippled alpine horizon SVG strictly in empty/offline/sealed/docs states. | Halftone/stipple behind financial numbers or tables, marketing bloat, unverified third-party fonts loaded from external CDNs, low-contrast decorative illustrations over data. |
| **PaneloUI** | Hairline ring elevation (restricted to the single elevated card/view), fill/stroke state encoding, Two-Voice Header, `data-slot` & `data-agent-confirm`. | Double-bezel `.glacier-mount` frames (retired by `ADR-026`), grey-well pressed-pill toggles, stark `#FFFFFF` canvas, Inter marketing font. |
| **SakaniUI** | Single-accent rationing discipline, Museum Label finding captions, compact mono tool-call rows. | Liquid Glass, radial/radar charts, mixed currencies, red/green KPI arrows. |
| **SBB Lyne Elements** | **Pearl Chain** lifecycle & cross-chain timeline (`1px` dot-connector geometry), 4px spacing, 40ms motion multiples (`80–480ms`), `2px` focus ring (`3px` offset), native `light-dark()`, Swiss quadrilingual i18n lineage. | Transit-red primary branding. |
| **IBM Carbon** | **3-of-4 status signal rule** (`≥ 3` of icon, shape, color, label; never mix outlined & filled indicators in one view), enterprise grid discipline, productive motion feel. | Brutalist 0px sharp corners and heavy dark gray chrome. |
| **Shadcn UI + Base UI** | In-repo owned **Base UI** headless primitives (zero Radix), `data-slot` anatomy, `--background`/`--foreground` bridge, `@shadcn/lint` static rules. | Default monochrome zinc personality; routing destructive actions to `--garnet-ink`; `1.5px` dialog-style secondary buttons. |
| **DaisyUI** | Mandatory contrast-paired `--on-*` tokens (`--on-glacier`, `--on-signal`) + instant attribute-based preference switching without JS re-renders. | Opinionated utility overrides fighting Swiss geometry. |
| **Bencho.dev** | Required micro-interaction state inventory per component + optional earcons (OFF by default). | Halftone behind data/heroes and playful novelty animations (confetti, crumpled paper). |
| **AffectUI** | Agent-proposed plan **Approval Cards**, trace waterfalls, calm exception feeds, branching checkpoints. | Monolithic inline-styled components bypassing Tailwind v4 tokens. |
| **Vercel Geist** | **Geist Sans** (ALL financial amounts in `tabular-nums`, UI, controls, tables, prose) + **Geist Mono** (strictly HCL, calldata, hashes, block numbers, chart axis ticks); strict `{400, 500}` calm weights; script fallbacks. | Pure `#000000` void backgrounds; using Mono as a "technical costume" for uppercase micro-chrome labels, prose, or body figures. |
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

1. **Cherenkov Neon vs. `impeccable` "halo is decoration" & Cobalt Brand Ink (`ADR-026`)**: Glow is permitted **strictly as a live/armed state signal**, ALWAYS with a y-offset (`0 2px 10px -2px`), ALWAYS anchored around an ink-grade stroke (`1.5px --signal-ink` light / `1px --signal-core` dark), and governed deterministically by `GlowProvider` (§4.1). Committed brand cobalt (`--glacier` / `--glacier-field`) sits at `ΔE_OK >= 0.148` from `--signal-core` (`0.388` Light, `0.148` Dark), and dark `--signal-ink` is separated from `--signal-core` (`ΔE_OK = 0.120`) so brand surfaces, focus rings, selections, and strokes NEVER glow neon.
2. **Three-Voice Typography vs. Eyebrow & Mono-Chrome Ban (`ADR-026`)**: Self-hosted editorial display serif (`--font-display`: `Instrument Serif` / `Newsreader`, `44–60px / 400`, `-0.03em`) is strictly reserved for Brand Wordmark, Verdict Hero Lead, and Route View Headlines (`h1`). **Geist Sans** handles ALL financial amounts (`tabular-nums`), controls, buttons, tabs, sentence-case table headers (`12px/500`), and prose. **Geist Mono** is restricted strictly to **hashes, EVM addresses, block numbers, HCL source code, and chart axis ticks** — **ZERO uppercase monospace micro-chrome labels** above headings or across section chrome.
3. **Editorial Sheet + Hairline Surfaces vs. Nested-Cards Ban (`ADR-026`)**: v1 `.glacier-mount` double-bezel frames, grey-well pressed-pill segmented toggles, and `1.5px` dialog-style secondary buttons are **RETIRED**. Content sits directly on warm bone `--canvas`/`--paper` and crisp alabaster `--surface`/`--sheet` divided by full-width `1px` `--line-hair`/`--rule` hairlines and calm `40–48px` vertical rhythm. At most **ONE elevated surface card** is permitted per view (sticky Sign Rail on Review Desk, or Inspector drawer). Rail Map nodes are clean Lonser pill nodes joined by `1px` orthogonal/45° edges with circular port dots and corner-tick atomic bundle brackets (max 2 nesting levels deep). A firing **Hazard Slab** replaces the Clean/Caution verdict band at page level rather than nesting inside any card.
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
18. Promo bars, drifting collages, or **halftone/stipple backgrounds placed behind data, financial figures, tables, or signing controls** (`ADR-026` explicitly allows meaning-carrying **Firn** stipple strictly as the Ghost valuation fill and bespoke stippled alpine horizon SVG strictly in empty/onboarding, offline-503, sealed-success, and docs states — NEVER behind figures).
19. Count-up number animations — financial numbers in Review/Approval MUST be immediately legible at frame 0.
20. **Low-contrast focus rings (`< 3:1`), including translucent grey box-shadow rings** (e.g., `oklab(0.708 / 0.3)`). Focus rings MUST be solid `2px var(--signal-ink)` with `3px` offset (`≥ 5.58:1` light / `≥ 6.97:1` dark across all surfaces).

### 2.4 Resolved Phase 4 Governor Decisions (`GD-01`–`GD-04`)

Resolving all four open architecture decisions from [opus55-ui-review-and-uisdk.md](../reviews/opus55-ui-review-and-uisdk.md) §6 so Phase 4 engineers execute with zero ambiguity:

| ID | Decision Topic | Binding Phase 4 Resolution |
|---|---|---|
| **`GD-01`** | Rail Map Viewport Engine | **Pilot `@ui-sdk/core` `createViewport` + `spatialMove` + `createRovingFocus` behind a thin `useRailViewport()` seam.** Because The Rail Map is strictly **read-only**, `elkjs` (in a Web Worker) + our custom 90°/45° SVG rails + transformed world layer is far leaner than `@xyflow/react` and guarantees exact metro geometry. The seam allows a 1-file swap to an in-house transform or `@xyflow/react` if an interactive visual graph editor is ever added post-Phase 4. |
| **`GD-02`** | Component & View-State Harness (`G2`, `M4`) | **Adopt Playwright Component Testing (`@playwright/experimental-ct-react`) + route-mocked full-page Playwright view-state specs; do NOT add Storybook in Phase 4.** One pinned Playwright container renders all component states (`G2`), view-level states (`M4`), `lintapple`, `axe`, `checkPattern`, and `ux:evidence` screenshots with identical Tailwind v4 + font configuration and zero second-bundler drift. |
| **`GD-03`** | WebMCP (`registerTools`) Scope | **Ship read-only WebMCP (`snapshot` / `query` ONLY) behind an opt-in feature flag (`HPM_ENABLE_WEBMCP_READONLY`, default `false`) strictly on analytics pages (`/positions`, `/positions/[id]`, `/analytics/history`).** Unconditionally refuse `act` on `/plan`, `/executions/[runId]`, and any signing/approval control; `allow(step)` MUST return `false` whenever `step.confirm` (`data-agent-confirm`) is present. |
| **`GD-04`** | Phase 4 Locale Scope | **Phased rollout (S9): Phase 4 ships `en-US`, `de-CH`, and a `+40%` pseudo-locale** with full `Intl.NumberFormat` v3 string-input formatting, cookie-backed SSR determinism, and `stylelint-use-logical` + `checkDirection` RTL structural enforcement from Day 1. Phase 5 adds `fr-CH`, `it-CH`, `ja`, `zh-Hans`, `ar`, `he`, and self-hosted Noto Sans script subsets with zero component refactors. |

---

## 3. Mathematically Verified OKLCH Color System ("Firn & Ice" — 66 Tokens)

Every token below (**`66` tokens = `33` Light + `33` Dark**, `ADR-026`) is **100% sRGB-safe** (`in_gamut == True`, **zero out-of-gamut allow-lists**), parsed directly from §3.5's `tokens.css` and verified fail-closed by [palette-validator.py](../reviews/palette-validator.py) & [verify-palette.sh](../../scripts/verify-palette.sh) against:
- **Normative WCAG 2.2** text contrast (`≥ 4.50:1` AA on `canvas`, `surface`, `well`, `raised`, and own `*-wash`; `≥ 7.00:1` AAA for `--ink` and `--on-signal`) and non-text contrast (`≥ 3.00:1` WCAG 1.4.11 across `canvas`, `surface`, `well`, and `raised`).
- **Firn & Ice Brand AAA Contract (`ADR-026`)**: `--glacier` `≥ 7.00:1` AAA on `canvas` & `surface`, `--on-glacier` `≥ 7.00:1` AAA on `--glacier-field`, primary CTA (`--on-glacier` on `--glacier` Light / `--canvas` on `--glacier` Dark) `≥ 7.00:1` AAA, and `ΔE_OK ≥ 0.10` from `--signal-core`.
- **Advisory APCA-W3 (`0.0.98G-4g`)** `Lc` with `fontLookupAPCA` size/weight guidance (never overriding WCAG or flattening ink hierarchy).
- **Ink ramp step ratios** (`≥ 1.45` light / `≥ 1.50` dark on `canvas`).
- **Signal exclusivity** (`ΔE_OK ≥ 0.10` between `--signal-core` and `--signal-ink` AND every non-signal token in both schemes).
- **Machado 2009** full-severity protanopia, deuteranopia, and tritanopia separation (`≥ 0.090` key pairs; `≥ 0.200` per-scheme `CVD+` pairs).

### 3.1 Light Theme: "Warm Bone Paper & Glacier Cobalt" (`[data-scheme="light"]`, 33 Tokens)

| Token | OKLCH | sRGB Hex | Role & Numerically Verified Contrast (WCAG / Advisory APCA) |
|---|---|---|---|
| `--canvas` *(alias `--paper`)* | `oklch(0.964 0.013 82)` | `#f8f2ea` | Warm sunlit bone paper page (+ ultra-subtle Dune micro-dot field) |
| `--surface` *(alias `--sheet`)* | `oklch(0.994 0.004 85)` | `#fefdfa` | Crisp alabaster data sheet & single elevated card surface |
| `--raised` | `oklch(1.000 0.000 0)` | `#ffffff` | Popovers, command palette, menus |
| `--well` | `oklch(0.940 0.016 82)` | `#f1eadf` | Quiet bone recessed tray / code well |
| `--ink` | `oklch(0.190 0.016 262)` | `#10141b` | **16.63:1 AAA** (`Lc +97.9`) canvas · **18.16:1** surface · **15.48:1** well · **18.47:1** raised |
| `--ink-2` | `oklch(0.415 0.016 262)` | `#474c55` | **7.78:1 AAA** (`Lc +82.5`) canvas · **7.25:1** well (step ratio `ink/ink-2 = 2.14`) |
| `--ink-3` | `oklch(0.505 0.014 262)` | `#60656d` | **5.29:1 AA+** (`Lc +72.2`) canvas · **4.92:1** well (step ratio `ink-2/ink-3 = 1.47`) |
| `--line-hair` *(alias `--rule`)* | `oklch(0.865 0.014 82)` | `#d7d2c9` | Full-width `1px` editorial section hairlines & rules |
| `--line-control` | `oklch(0.580 0.016 262)` | `#757b84` | Control borders (**3.86:1** canvas · **4.21:1** surface · **3.59:1** well · **4.28:1** raised) |
| `--ring-hair` | `oklch(0.190 0.016 262 / 0.08)` | — | Single-card hairline ring-shadow outline |
| **`--glacier`** | `oklch(0.435 0.195 264)` | `#1542ba` | **Committed Brand Ink & Primary Pill CTA** (**7.54:1 AAA** canvas `Lc +80.8` · **8.23:1 AAA** surface `Lc +86.8`; `ΔE_OK = 0.388` vs `signal-core`) |
| **`--glacier-field`** | `oklch(0.420 0.190 264)` | `#123eb2` | **Sculptural Clean Verdict Band field** (`ΔE_OK = 0.401` vs `signal-core`) |
| **`--on-glacier`** | `oklch(0.985 0.006 85)` | `#fcfaf6` | **8.54:1 AAA** (`Lc −90.7`) on `--glacier-field` · **8.02:1 AAA** (`Lc −89.3`) primary CTA text on `--glacier` |
| **`--signal-core`** | `oklch(0.800 0.135 222)` | `#39d0fc` | **Cherenkov Neon Light Blue** (P3: `oklch(0.80 0.15 222)`). Emitted light ONLY; MUST carry `--signal-ink` outline on light surfaces! |
| **`--signal-ink`** | `oklch(0.475 0.125 248)` | `#065f9e` | **6.00:1 AA+** (`Lc +75.1`) canvas · **6.55:1** surface · **5.58:1** well · **5.71:1** on wash (`ΔE_OK = 0.330` from `signal-core`) |
| **`--signal-wash`** | `oklch(0.945 0.028 228)` | `#daf1fc` | Selection, live-row wash |
| **`--on-signal`** | `var(--ink)` | `#10141b` | **10.23:1 AAA** (`Lc +69.8`) ink seated on `--signal-core` fill |

### 3.2 Dark Theme: "Alpine Basalt Night" (`[data-scheme="dark"]`, 33 Tokens)

Deep blue-black night canvas preserving calm ink hierarchy (step ratios `1.73` and `1.61`), keeping every ink `≥ 5.30:1` on all four surfaces including `--raised`, seating `--glacier` at `≥ 7.27:1 AAA` (`--canvas` on `--glacier` primary CTA **7.81:1 AAA**; `--on-glacier` on `--glacier-field` **11.93:1 AAA**), AND separating `--signal-ink` from `--signal-core` (`ΔE_OK = 0.120`) so focus rings, selections, and strokes NEVER glow neon:

| Token | OKLCH | sRGB Hex | Role & Numerically Verified Contrast (WCAG / Advisory APCA) |
|---|---|---|---|
| `--canvas` *(alias `--paper`)* | `oklch(0.158 0.024 262)` | `#070d17` | Deep alpine blue-black canvas (zero OLED halation) |
| `--surface` *(alias `--sheet`)* | `oklch(0.200 0.026 262)` | `#101622` | Crisp dark editorial data sheet |
| `--raised` | `oklch(0.240 0.026 262)` | `#181f2c` | Elevated popover / single card (lighter = higher in dark mode) |
| `--well` | `oklch(0.128 0.022 262)` | `#040710` | Recessed code well (darker = recessed) |
| `--ink` | `oklch(0.962 0.010 84)` | `#f6f2eb` | **17.44:1 AAA** (`Lc −99.2`) canvas · **16.22:1** surface · **14.74:1** raised |
| `--ink-2` | `oklch(0.790 0.014 255)` | `#b5bbc4` | **10.08:1 AAA** (`Lc −65.1`) canvas · **9.38:1** surface · **8.52:1** raised (step ratio `ink/ink-2 = 1.73`) |
| `--ink-3` | `oklch(0.660 0.014 255)` | `#8d939b` | **6.27:1 AA+** (`Lc −43.4`) canvas · **5.83:1** surface · **5.30:1** raised (step ratio `ink-2/ink-3 = 1.61`) |
| `--line-hair` *(alias `--rule`)* | `oklch(0.300 0.022 262)` | `#282e39` | Full-width `1px` editorial hairline divider |
| `--line-control` | `oklch(0.555 0.020 262)` | `#6d737f` | Control borders (**4.10:1** canvas · **3.81:1** surface · **3.46:1** raised · **4.24:1** well) |
| `--ring-hair` | `oklch(1 0 0 / 0.09)` | — | Plus top inner highlight `inset 0 1px 0 oklch(1 0 0 / 0.04)` |
| **`--glacier`** | `oklch(0.720 0.135 258)` | `#6da5f8` | **Luminous Glacier Brand Ink & Primary Pill CTA** (**7.81:1 AAA** canvas `Lc −52.9` · **7.27:1 AAA** surface `Lc −52.3`; CTA `--canvas` on `--glacier` **7.81:1 AAA**; `ΔE_OK = 0.148` vs `signal-core`) |
| **`--glacier-field`** | `oklch(0.325 0.135 264)` | `#0e2b78` | **Sculptural Clean Verdict Band field** (`ΔE_OK = 0.524` vs `signal-core`) |
| **`--on-glacier`** | `oklch(0.975 0.008 84)` | `#f9f6f1` | **11.93:1 AAA** (`Lc −96.2`) text seated on `--glacier-field` |
| **`--signal-core`** | `oklch(0.840 0.115 218)` | `#66ddfc` | **12.31:1 AAA** canvas · P3: `oklch(0.84 0.13 218)` · **Emitted light ONLY (glow, LIVE badge fill)** |
| **`--signal-ink`** | `oklch(0.730 0.092 242)` | `#72afdd` | **8.24:1 AAA** (`Lc −55.3`) canvas · **7.67:1** surface · **6.97:1** raised · **6.45:1** on wash (`ΔE_OK = 0.120` from `signal-core`) · **Focus rings, selections, static signal strokes & text** |
| **`--signal-wash`** | `oklch(0.265 0.055 242)` | `#07283d` | Live tint & selection wash |
| **`--on-signal`** | `var(--well)` | `#040710` | **12.74:1 AAA** (`Lc +77.5`) ink on dark `--signal-core` fill |

### 3.3 Six Pastel Semantic Families (`wash / ink / mark` — Machado 2009 & `--well` Verified)

- **Amounts Rule (AAA by Construction)**: Decision-critical `<Amount>` figures ALWAYS render in `--ink` (**16.63:1** light / **17.44:1** dark — never pastel inks like `lagoon-ink` at `6.28:1`!). Polarity comes from explicit `+`/`−` (`U+2212`) + `<StatusGlyph>`; semantic color appears ONLY on non-text marks, patterns, and status badges.
- **Well & Surface Rule**: Every non-outlined `*-mark` achieves **≥ 3.00:1 WCAG 1.4.11** on `canvas`, `surface`, `well`, AND `raised`. Light `saffron-mark` and `signal-core` MUST carry a mandatory `saffron-ink` / `signal-ink` outline (`≥ 5.58:1` on `--well`). Recessed `--well` trays hold text/ink by default; any chart mark on `--well` either passes `≥ 3.00:1` directly or carries its `*-ink` outline.
- **Signal Exclusivity Rule**: Every non-signal token in BOTH schemes sits at **`ΔE_OK ≥ 0.100`** from `--signal-core` (closest non-signal token: Light `line-hair` `0.160`; Dark `lagoon-ink` `0.110`).

| Family | Domain Meaning | Light `wash` / `ink` (canvas CR) / `mark` (well CR) | Dark `wash` / `ink` (surface CR) / `mark` (raised CR) |
|---|---|---|---|
| **Lagoon** (`H≈174–180`) | Gain, organic yield, verified | `0.945 0.028 178` `#daf3ed` / `0.455 0.080 180` `#096558` (**6.28:1**) / `0.595 0.105 178` `#16937f` (**3.20:1**) | `0.265 0.040 185` `#082b28` / `0.770 0.110 174` `#5dcbaf` (**9.17:1**) / `0.720 0.110 178` `#46bba5` (**6.98:1**) |
| **Ember** (`H≈38–45`) | Loss, fees, slippage, failed, destructive | `0.948 0.024 44` `#fde9e1` / `0.485 0.145 38` `#a03814` (**6.17:1**) / `0.610 0.155 40` `#ce5c32` (**3.39:1**) | `0.265 0.045 40` `#381d14` / `0.800 0.110 45` `#f9a782` (**9.37:1**) / `0.720 0.140 42` `#ed845b` (**6.31:1**) |
| **Saffron** (`H≈74–86`) | Caution, gas | `0.955 0.042 86` `#fdefd1` / `0.465 0.095 74` `#795008` (**6.39:1**) / `0.785 0.142 82` `#e6af3b` *(mandatory `saffron-ink` outline)* | `0.265 0.040 80` `#2f230d` / `0.860 0.120 85` `#f5cb70` (**11.77:1**) / `0.820 0.140 82` `#f1ba4b` (**9.32:1**) |
| **Garnet** (`H≈8–12`) | **Critical anomaly, drain, scam ONLY** (reached strictly via `variant="hazard"`, NEVER `--destructive`) | `0.940 0.028 12` `#fde4e6` / `0.440 0.172 10` `#99073c` (**7.69:1 AAA**) / `0.485 0.192 10` `#b00446` (**5.97:1**) | `0.265 0.070 10` `#40141d` / `0.760 0.130 10` `#f78c9e` (**7.96:1 AAA**) / `0.620 0.200 8` `#e2406f` (**4.07:1**) |
| **Lilac** (`H≈300`) | Incentives, rewards (`AERO`, `PENDLE`) | `0.948 0.024 300` `#f0ebfc` / `0.465 0.132 300` `#664497` (**6.66:1**) / `0.615 0.122 300` `#9072c3` (**3.26:1**) | `0.265 0.050 300` `#291f3a` / `0.800 0.100 300` `#c7aff5` (**9.41:1**) / `0.720 0.120 300` `#b093e5` (**6.37:1**) |
| **Slate** (`H≈255–262`) | Principal, net contributions, neutral | `mark`: `0.530 0.032 262` `#626c7f` (**4.43:1** well) | `mark`: `0.620 0.030 255` `#7a8798` (**4.53:1** raised) |

#### Machado 2009 Full-Severity CVD Separation (Honest Measured OKLab `ΔE_OK`)

| Pair | Light (`normal / protan / deutan / tritan`) | Dark (`normal / protan / deutan / tritan`) |
|---|---|---|
| **Gain (`lagoon-mark`) vs Loss (`ember-mark`)** | `0.244 / 0.116 / 0.117 / 0.298` | `0.232 / 0.116 / 0.108 / 0.297` |
| **Caution (`saffron-mark`) vs Loss (`ember-mark`)** | `0.205 / 0.222 / 0.176 / 0.194` | `0.139 / 0.143 / 0.106 / 0.121` |
| **Critical (`garnet-mark`) vs Loss (`ember-mark`)** | `0.158 / 0.180 / 0.138 / 0.105` | `0.152 / 0.164 / 0.114 / 0.118` |
| **Signal (`signal-core`) vs Gain (`lagoon-mark`)** | `0.226 / 0.234 / 0.219 / 0.215` | `0.143 / 0.144 / 0.136 / 0.122` |
| **Incentives (`lilac-mark`) vs Signal (`signal-core`)** | `0.246 / 0.242 / 0.183 / 0.253` | `0.195 / 0.177 / 0.121 / 0.198` |
| **`CVD+` Pair (`cvd-gain-mark` vs `cvd-loss-mark`)** | **`0.306 / 0.211 / 0.298 / 0.321`** | **`0.320 / 0.234 / 0.314 / 0.302`** |
| *(Advisory)* Text `signal-ink` vs `lagoon-ink` | `0.122 / 0.119 / 0.120 / 0.038` *(tritan converges -> shape + label carry status first!)* | `0.121 / 0.111 / 0.101 / 0.052` *(tritan converges -> shape + label carry status first!)* |

### 3.4 Three Orthogonal Preference Settings (Replacing Multi-Theme Presets)

All legacy per-dichromacy presets (`cvd-deuteranopia`, `cvd-protanopia`, `cvd-tritanopia`) and redundant `high-contrast-light` / `high-contrast-dark` themes are **deleted**. `<html ...>` exposes exactly **three independent visual preference attributes** (set before first paint via `<PrefsScript nonce>` — zero flash):

1. **`data-scheme="light" | "dark"`** (user preference: `light | dark | system`): Selects Warm Bone Paper or Alpine Basalt Night and sets CSS `color-scheme`.
2. **`data-contrast="standard" | "more"`**: Automatically enters `"more"` under `@media (prefers-contrast: more)` (NEVER coupled to CVD!). Promotes `--ink-3 -> --ink-2`, `--line-hair -> --line-control`, increases control borders to `1.5px`, and eliminates translucency.
3. **`data-cvd="off" | "plus"` (`CVD+` — Apple "Differentiate Without Color")**: Covers protanopia, deuteranopia, tritanopia, AND 100% achromatopsia simultaneously:
   - Activates mandatory SVG `<pattern>` fills on every categorical bar, Strata bar, and Sankey ribbon (paired with Firn stipple vs. Ice solid dual valuation).
   - Enlarges `<StatusGlyph>` from `16px` to `20px`.
   - Remaps `--lagoon-mark -> var(--cvd-gain-mark)` and `--ember-mark -> var(--cvd-loss-mark)` using **per-scheme high-lightness-separation pairs** (`ΔL ≥ 0.20`, mutual luminance CR `≥ 2.44:1`, AND every mark `≥ 3.25:1` WCAG 1.4.11 across `canvas`, `surface`, `well`, and `raised`):
     - **Light `CVD+`**: Gain `oklch(0.385 0.064 215)` `#0a4c59` (`8.03:1` on well) vs. Loss `oklch(0.615 0.142 58)` `#c26b11` (`3.25:1` on well, reinforced with `ember-ink` outline + hatch) — `ΔL = 0.230`, mutual luminance CR `2.47:1`, min Machado `ΔE_OK = 0.211`.
     - **Dark `CVD+`**: Gain `oklch(0.600 0.095 200)` `#1f9197` (`4.35:1` on raised) vs. Loss `oklch(0.860 0.115 75)` `#fdc678` (`10.62:1` on raised) — `ΔL = 0.260`, mutual luminance CR `2.44:1`, min Machado `ΔE_OK = 0.234`.

Server-rendered text preferences (**`locale`**, **`baseCurrency`**, **`density`**) are stored in **HTTP cookies** so SSR and client hydration emit byte-identical formatted strings (`SPEC-11` `J2`).

### 3.5 Complete CSS-First Token Bridge (`apps/web/src/styles/tokens.css`)

Single canonical source of truth generated from `apps/web/src/styles/tokens.ts` and parsed directly by `docs/reviews/palette-validator.py` (tagged `@glacier-ledger-tokens` so `scripts/verify-palette.sh` validates all `66/66` tokens against this exact block):

```css
/* @glacier-ledger-tokens — Canonical Glacier Ledger ("Firn & Ice", ADR-026) 66-Token OKLCH CSS-First Tokens */
@layer ui-sdk, theme, base, tokens, components, utilities;
@import "tailwindcss";
@custom-variant dark (&:where([data-scheme="dark"], [data-scheme="dark"] *));

@layer tokens {
  :root { color-scheme: light dark; }
  [data-scheme="light"] { color-scheme: light; }
  [data-scheme="dark"]  { color-scheme: dark; }

  :root {
    /* Surfaces — Gonuova Sunlit Cream Parchment / Velvet Obsidian-Plum Night */
    --canvas:        light-dark(oklch(0.952 0.016 76),  oklch(0.170 0.022 334));
    --surface:       light-dark(oklch(0.990 0.005 76),  oklch(0.214 0.026 334));
    --raised:        light-dark(oklch(0.997 0.002 76),  oklch(0.256 0.028 334));
    --well:          light-dark(oklch(0.926 0.018 70),  oklch(0.138 0.020 334));

    /* Editorial Surface Aliases (ADR-026) */
    --paper:         var(--canvas);
    --sheet:         var(--surface);

    /* Ink Ramp & Editorial Hairlines */
    --ink:           light-dark(oklch(0.185 0.024 332), oklch(0.962 0.010 74));
    --ink-2:         light-dark(oklch(0.410 0.024 336), oklch(0.794 0.018 355));
    --ink-3:         light-dark(oklch(0.498 0.020 340), oklch(0.668 0.018 352));
    --line-hair:     light-dark(oklch(0.855 0.016 62),  oklch(0.315 0.026 336));
    --line-control:  light-dark(oklch(0.562 0.024 338), oklch(0.568 0.026 342));
    --ring-hair:     light-dark(oklch(0.185 0.024 332 / 0.10), oklch(0.962 0.010 74 / 0.12));
    --rule:          var(--line-hair);

    /* Brand Identity — Velvet Dusk Plum (Light) & Non-Interactive Poppy-Vermilion Brand Ink (Dark) */
    --glacier:       light-dark(oklch(0.310 0.082 338), oklch(0.760 0.135 36));
    --glacier-field: light-dark(oklch(0.208 0.038 329), oklch(0.278 0.050 338));
    --on-glacier:    light-dark(oklch(0.980 0.009 76),  oklch(0.978 0.008 76));

    /* Live Signal — Glacial Ice in BOTH schemes (signal-ink != signal-core; zero ember collision) */
    --signal-core:   light-dark(oklch(0.800 0.090 222), oklch(0.840 0.115 218));
    --signal-ink:    light-dark(oklch(0.465 0.110 244), oklch(0.742 0.095 240));
    --signal-wash:   light-dark(oklch(0.935 0.032 232), oklch(0.285 0.045 225));
    --on-signal:     light-dark(var(--ink), var(--well));

    /* Six Semantic Pastel Families */
    --lagoon-wash:   light-dark(oklch(0.942 0.028 178), oklch(0.272 0.040 185));
    --lagoon-ink:    light-dark(oklch(0.450 0.078 180), oklch(0.775 0.110 174));
    --lagoon-mark:   light-dark(oklch(0.588 0.104 178), oklch(0.725 0.110 178));

    --ember-wash:    light-dark(oklch(0.942 0.028 40),  oklch(0.272 0.048 36));
    --ember-ink:     light-dark(oklch(0.475 0.150 36),  oklch(0.805 0.115 42));
    --ember-mark:    light-dark(oklch(0.600 0.172 36),  oklch(0.725 0.145 38));

    --saffron-wash:  light-dark(oklch(0.950 0.042 86),  oklch(0.272 0.040 80));
    --saffron-ink:   light-dark(oklch(0.458 0.095 74),  oklch(0.862 0.120 85));
    --saffron-mark:  light-dark(oklch(0.785 0.142 82),  oklch(0.822 0.140 82));

    --garnet-wash:   light-dark(oklch(0.936 0.028 12),  oklch(0.272 0.072 12));
    --garnet-ink:    light-dark(oklch(0.435 0.170 10),  oklch(0.770 0.132 12));
    --garnet-mark:   light-dark(oklch(0.480 0.190 10),  oklch(0.630 0.200 10));

    --lilac-wash:    light-dark(oklch(0.942 0.026 320), oklch(0.272 0.052 318));
    --lilac-ink:     light-dark(oklch(0.455 0.122 318), oklch(0.804 0.100 318));
    --lilac-mark:    light-dark(oklch(0.595 0.124 320), oklch(0.725 0.120 318));

    --slate-mark:    light-dark(oklch(0.518 0.032 336), oklch(0.632 0.030 338));

    /* Per-Scheme CVD+ High-Lightness-Separation Marks */
    --cvd-gain-mark: light-dark(oklch(0.382 0.064 215), oklch(0.605 0.095 200));
    --cvd-loss-mark: light-dark(oklch(0.610 0.142 58),  oklch(0.862 0.115 75));

    /* Semantic interactive & editor role aliases (ADR-026 / Fable 5.2) */
    --action:           light-dark(var(--glacier), var(--ink));
    --on-action:        light-dark(var(--on-glacier), var(--canvas));
    --on-glacier-field: var(--on-glacier);
    --hcl-keyword:      light-dark(var(--glacier), oklch(0.880 0.045 338));
    --accent-system:    light-dark(var(--glacier), var(--signal-ink));
    --focus-line-wash:  var(--signal-wash);
    --cta-bg:           var(--action);
    --cta-fg:           var(--on-action);

    /* Per-scheme Ice glow primitives (outside light-dark() because box-shadow is non-color) */
    --glow-stroke:   0 0 0 1.5px var(--signal-ink);
    --glow-halo:     0 0 0 3px var(--signal-wash);
    --glow-shadow:   var(--glow-stroke), var(--glow-halo);

    /* shadcn/ui + Base UI semantic bridge (--destructive -> ember-ink; garnet is variant="hazard" ONLY!) */
    --background: var(--canvas);        --foreground: var(--ink);
    --card: var(--surface);             --card-foreground: var(--ink);
    --popover: var(--raised);           --popover-foreground: var(--ink);
    --muted: var(--well);               --muted-foreground: var(--ink-2);
    --border: var(--line-hair);         --input: var(--line-control);
    --ring: var(--signal-ink);          --destructive: var(--ember-ink);
    --primary: var(--action);           --primary-foreground: var(--on-action);
    --accent: var(--signal-wash);       --accent-foreground: var(--ink);
  }

  [data-scheme="dark"] {
    --cta-bg:        var(--ink);
    --cta-fg:        var(--canvas);
    --glow-stroke:   0 0 0 1.5px var(--signal-core);
    --glow-halo:     0 4px 20px -4px oklch(0.840 0.115 218 / 0.42);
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
    :root { --signal-core: light-dark(oklch(0.800 0.115 222), oklch(0.840 0.125 218)); }
  }
}

@layer base {
  /* Crafted browser chrome lives in @layer base so utilities can override cleanly */
  ::selection { background: var(--signal-wash); color: var(--ink); }
  :root { caret-color: var(--signal-ink); accent-color: var(--accent-system); scrollbar-color: var(--line-control) transparent; }
  :focus-visible { outline: 2px solid var(--signal-ink); outline-offset: 3px; }
}

@theme {
  --font-display: var(--font-display-serif), Georgia, "Times New Roman", serif;
  --font-sans: var(--font-geist-sans), ui-sans-serif, system-ui, sans-serif;
  --font-mono: var(--font-geist-mono), ui-monospace, "SFMono-Regular", Menlo, monospace;
  --spacing: 0.25rem; /* 4px Swiss baseline unit */
  --ease-enter: cubic-bezier(0.22, 1, 0.36, 1);
  --ease-move:  cubic-bezier(0.65, 0, 0.35, 1);
  --ease-exit:  cubic-bezier(0.55, 0, 1, 0.45);
}

@theme inline {
  --color-canvas: var(--canvas);             --color-surface: var(--surface);
  --color-paper: var(--paper);               --color-sheet: var(--sheet);
  --color-raised: var(--raised);             --color-well: var(--well);
  --color-ink: var(--ink);                   --color-ink-2: var(--ink-2);
  --color-ink-3: var(--ink-3);               --color-line-hair: var(--line-hair);
  --color-rule: var(--rule);                 --color-line-control: var(--line-control);
  --color-glacier: var(--glacier);           --color-glacier-field: var(--glacier-field);
  --color-on-glacier: var(--on-glacier);     --color-on-glacier-field: var(--on-glacier-field);
  --color-action: var(--action);             --color-on-action: var(--on-action);
  --color-hcl-keyword: var(--hcl-keyword);   --color-accent-system: var(--accent-system);
  --color-focus-line-wash: var(--focus-line-wash);
  --color-cta-bg: var(--cta-bg);             --color-cta-fg: var(--cta-fg);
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
  - "Highlighter" badge (`LIVE` / active step): `--on-signal` on `--signal-core` fill (**10.23:1 AAA** light / **12.74:1 AAA** dark).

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
  `Ghost / Unrealized Mark (Firn)` = **Firn stipple** pattern fill (`data-pattern="firn-stipple"`) · `Solid / Realizable Unwind (Ice)` = crisp solid **Ice** fill · `Principal / Net Contributions` = Slate solid · `NativeYield` = Lagoon solid · `IncentiveEmissions` = Lilac 45° stripes · `Costs (gas/fees/slippage)` = Ember horizontal lines · `Debt / Liability` = Ember-ink crosshatch **below zero axis** · `Inefficiency Gap` = `ink-3` 135° hatch · `Unpriced` = dotted outline, no fill · `Critical` = 6px Garnet 45° band on Hazard Slabs only.
- **Dimension-Line Annotation Grammar (`<DimensionLine>`)** *(adopted from `ui-sdk.dev`)*: `1px --ink-3` hairlines with perpendicular end ticks annotate the Firn-vs-Ice inefficiency gap (plus the zoomed **Gap Lens** when exit gap `< 15%`), slippage tolerance bounds, and Proceeds Bridge step deltas.
- **Fraction Progress Headers** *(adopted from `ui-sdk.dev`)*: Large batch operations (historical backfill, multi-bundle execution) display a determinate fraction header (`"312 / 2,160 checkpoints · block 21,402,881 · ETA 3m"`, `"3 / 7 bundles final"`) with a thin progress rule (`--signal-ink`) rather than spinners or Pearl Chains.

### 4.3 Three-Voice Editorial Typography (`ADR-026`), Trimmed Scale & Financial Number Rules

- **Strict Three-Voice Font & Weight Governance (100% Self-Hosted WOFF2, Zero External CDNs)**:
  1. **Editorial Display Serif (`--font-display` — self-hosted `Instrument Serif`, or `Newsreader` if German diacritics `ä ö ü Ä Ö Ü ß ’` require fuller glyph coverage)**: Used **strictly** for (a) the Brand Wordmark (`Glacier`), (b) the Verdict Hero Lead (`44–60px`, weight `400`, `-0.03em` tracking, `1.04` line-height), and (c) Route View Headlines (`h1`).
  2. **UI & Financial Sans (`Geist` Sans, weights strictly `{400, 500}`)**: Used for **ALL** financial amounts (`font-variant-numeric: tabular-nums lining-nums` + `data-ui-number` in `--ink`), buttons, tabs, labels, sentence-case table column headers (`12px / 500`, `--ink-2`), and body prose (`text-wrap: pretty`, `max 68ch`).
  3. **Technical Monospace (`Geist Mono`, weight `{400, 500}`)**: Reserved **strictly** for HCL source code (`.cm-scroller`), calldata, checksummed EVM addresses, tx hashes, block numbers, and SVG chart axis ticks. **ZERO uppercase monospace micro-chrome labels** above headings or across section chrome!
  - **Banned Fonts & Styles**: Inter, Roboto, Arial, Open Sans, and Helvetica are banned. Weights `>= 600` and italics in UI chrome are banned. `text-wrap: balance` on headings.

| Named Style | Font / Size / Line | Weight | Tracking | Role |
|---|---|---|---|---|
| `display` | **Display Serif** `44–60px / 1.04` | `400` | `-0.03em` | Max ONE per view: Brand Wordmark or Review Desk Verdict Hero Lead |
| `heading` | **Display Serif** `32–40px / 1.12` | `400` | `-0.025em` | Route View Headline (`h1`) paired with Geist Sans Two-Voice sub-line (`--ink-2`) |
| `figure` | Geist Sans `32 / 40px tnum` | `500` | `-0.02em` | KPI Mark/Exit pairs (max 4 per view, always in `--ink` AAA) |
| `title` | Geist Sans `18 / 26px` | `500` | `-0.01em` | Section, Sign Rail, Inspector, and diagram titles |
| `body-lg` | Geist Sans `16 / 24px` | `400` | `0` | Safety explanations & prose (`max 68ch`) |
| `body` | Geist Sans `14 / 20px` | `400` / `500` | `0` | Default UI text, tabs, controls, and sub-section labels |
| `body-sm` | Geist Sans `13 / 20px` | `400` | `0` | Dense data tables & secondary text buttons |
| `caption` | Geist Sans `12 / 16px` | `400` / `500` | `0` | Provenance, timestamps (`400`); **table column headers** (`500`, sentence case, `--ink-2`) |
| `axis-tick` | Geist Mono `11 / 16px` | `400` | `0` | **SVG chart axis ticks & compact stage code tags ONLY** (NEVER uppercase chrome kickers or section eyebrows!) |
| `code` | Geist Mono `13 / 20px` (`12 / 16px` hashes) | `400` | `0` | HCL source, calldata; `12/16px` for checksummed addresses, tx hashes, block numbers |

#### Ironclad Financial Number Rules & Formatting Ownership
- **Client-Side Formatting Ownership**: The Web UI formats ALL figures in `src/format/amount.ts` directly from exact raw decimal strings (`SignedBaseAmountDto.raw_signed` / `onchain_mark_base` / `swap_realizable_base`) using **`Intl.NumberFormat` v3 string input** (`roundingMode`, `signDisplay`), replacing the `minusSign` part from `formatToParts()` with true Unicode minus **`−` (`U+2212`)** (since `Intl` emits ASCII hyphen-minus `U+002D` for `en-US` and `de-CH`). `SignedBaseAmountDto.display` is reserved strictly for CLI and CSV/JSON exports. Locale & base currency live in cookies so SSR and client hydration produce byte-identical output.
- **Color & Polarity Rule**: `<Amount>` ALWAYS renders in `--ink` (**AAA `≥ 7:1` by construction**). Every signed number carries explicit `+` or `−` (`U+2212`). Directional arrows (`↑`/`↓`) appear **ONLY on standalone time deltas** (KPI tiles, headers) — NEVER inside table columns already labeled `Δ`.
- **Alignment & Precision**: Right-aligned numeric columns (`±0.5px` final-digit alignment); unit/ticker in its own left-aligned column (`--ink-3 caption`). Base currency: `2` decimals `≥ 1`, `4` sig figs `< 1`; token quantities: `6` sig figs (full precision on focus/copy); tiny non-zero values use subscript compression (`0.0₅42` with full `aria-label`); never round non-zero to `0` (`<0.0001`).
- **Unpriced & Partial Totals**: `ValuationOutcome::Unpriced` renders **`—` + `unpriced` chip** (NEVER `0`); affected totals render **`≥ X (N unpriced)`** with `<StatusGlyph state="incomplete" />`.
- **Compact Notation Ban & Stability**: `K`/`M` compact notation is permitted ONLY in fleet overview tiles — **forbidden in Review Desk, Plan Inspector, and Approval views**. Live numeric ticks preserve `stableBounds` (`≤ 1px` width delta) with a subtle `600ms` `--signal-wash` fade — NEVER green/red flashes, NEVER count-up animations.

### 4.4 Editorial Surfaces, Rhythm, Controls & App Shell (`ADR-026` "Firn & Ice")

- **Spacing Scale (`4px` base)**: `0 · 2 · 4 · 8 · 12 · 16 · 20 · 24 · 32 · 40 · 48 · 64 · 96` (intra-component multiples of `4`, inter-component multiples of `8`, editorial sections separated by **`40–48px`** vertical rhythm, space above heading `≥ 1.5×` space below). Computed spacing/type/motion scans (`SPEC-11` `A3`, `A5`, `A6`) are scoped strictly to first-party `[data-slot]` elements (excluding `.cm-editor` and third-party overrides).
- **Editorial Sheet + Hairline Surface Model (Retiring `.glacier-mount` Double Bezels)**:
  - **RETIRED**: `.glacier-mount` double-bezel frames (`16px` outer + `6px` grey inset + `10px` inner card), stacked grey-well pressed-pill segmented toggles, and `1.5px` dialog-style outlined secondary buttons.
  - **Paper + Sheet + Rule**: Views rest on warm sunlit bone `--canvas`/`--paper` carrying an ultra-subtle Dune micro-dot field (`opacity <= 0.08`, zero clutter behind figures), with primary data tables and workspaces on crisp alabaster `--surface`/`--sheet` separated by full-width `1px` `--line-hair`/`--rule` hairlines.
  - **One-Card Ceiling per View**: At most **ONE** elevated surface card (`e1`/`e2`) is permitted per view — specifically the sticky **Sign Rail** on Review Desk or the right **Inspector** drawer. All other sections sit flat on `--paper` / `--sheet` separated by `1px` `--rule` hairlines.
  - **Three-State Verdict Surface**:
    - *Clean (`Ready to sign.`)*: Full-bleed sculptural `--glacier-field` band with bone `--on-glacier` Display Serif lead and whisper alpine horizon stipple strictly along outer edges (NEVER behind numbers).
    - *Caution (`Review N cautions...` / `Exit value incomplete.`)*: Warm `--paper` sheet framed by crisp Saffron editorial rules (`--saffron-ink` / `--saffron-wash`).
    - *Critical (`Do not sign.`)*: Full-width 4-sided Garnet **Hazard Slab** replacing the verdict band at page level (NEVER nested inside a card).
- **Editorial Control Grammar**:
  - **Primary CTA**: Dune solid Cobalt pill (`--glacier` fill, `--on-glacier` Light / `--canvas` Dark text, `>= 7.00:1` AAA; `rounded-full`).
  - **Tabs & Mode Switches**: Clean bottom-underline editorial tabs (`2px` `--glacier` or `--ink` active indicator; retiring grey-well pressed pills).
  - **Secondary Actions**: Borderless text / quiet ghost buttons (`--ink` / `--ink-2`, subtle hover wash).
  - **Lifecycle Progress Strip**: `1px` horizontal dot-connector `<PearlChain>` step strip (retiring installer-wizard em-dash check circles).
- **Responsive Grid & App Shell**: `≥ 1280px` 12 cols (`24px` gutter); `768–1279px` 8 cols (`16px` gutter); `< 768px` 4 cols (`16px` gutter); strict WCAG 1.4.10 reflow at `320px`.
  - `48px` top bar housing the **3-strata Alpine Peak mark + `Glacier` Display Serif wordmark** and **Snapshot Pin** (`@ block 21,483,201 · Base · 12s ago` with a depleting **`--ink-3` freshness hairline** — NEVER signal! — stepping discretely every `5s` under `prefers-reduced-motion`).
  - `56px` collapsible nav rail (`232px` expanded); resizable `320–560px` (`400px` default) right inspector; conditional `56px` bottom **Execution Dock** visible only while a run is active.
- **Density Modes**: `Calm` (`44px` row), `Standard` (`36px` row), `Dense` (`28px` row). Hit targets `≥ 24×24px` (WCAG 2.5.8); primary actions `36–40px` desktop / `44px` touch.
- **Radius Ladder**: `4px` (checkbox/inner chip) · `6px` (status tag / code well) · `8px` (inputs / quiet ghost buttons) · `12px` (single elevated Sign Rail / Inspector card, Lonser Rail Map pill nodes) · `9999px` (primary Cobalt pill CTA & compact status pills).
- **Hairline Elevation**: `e0` flat (default for all editorial sheet sections) · `e1` seated single card (`0 0 0 1px var(--ring-hair), 0 1px 1px oklch(0.19 0.016 262 / 0.05)`) · `e2` lifted (`+ 0 2px 4px -1px / 0.06, 0 8px 16px -4px / 0.08`) · `e3` floating popover (`0 0 0 1px var(--ring-hair), 0 12px 32px -8px / 0.16`). Dark mode elevates via lighter surface steps + `inset 0 1px 0 oklch(1 0 0 / 0.04)`. Zero background gradients except tokenized graph canvas edge-fade masks.

### 4.5 Brand Mark, Alpine Horizon Illustration & Constructive SVG Motifs (`ADR-026`)

- **Distinct Brand Mark**: A custom three-strata stacked alpine glacier peak SVG mark (`20×20` / `24×24`, geometric stratified peak silhouette) paired with the editorial Display Serif `Glacier` wordmark — visually distinct from every `<StatusGlyph>` shape (zero collision with `"live"` concentric rings).
- **Bespoke Stippled Alpine Horizon Artwork**: Quiet editorial stippled alpine ridge/horizon SVG artwork used **strictly** in **empty/onboarding, offline-503, sealed-success, and docs** states — **NEVER placed behind financial figures, tables, charts, or signing controls**.
- **Six Constructive SVG Primitives**: **Pearl** (dot-connector node), **Rail** (`1px` 90°/45° Lonser flow line with circular port dots), **Corner-Tick Lock Bracket** (atomic bundle enclosure), **Diamond** (cross-chain checkpoint), **Strata** (Firn stipple / Ice solid horizontal bands), and **Seal** (certified outer ring). Zero mascots, emojis, or 3D illustrations.

### 4.6 Motion Physics & The One Authored Moment ("The Seal")

- **Durations (`40ms` Lyne multiples)**: `instant 80ms` (press) · `quick 120ms` (hover/color) · `base 200ms` (popover/expand) · `deliberate 320ms` (panels/layout) · `narrative 480ms max` (graph relayout & The Seal).
- **Curves**: Enter `--ease-enter: cubic-bezier(0.22, 1, 0.36, 1)`; move `--ease-move: cubic-bezier(0.65, 0, 0.35, 1)`; exit `--ease-exit: cubic-bezier(0.55, 0, 1, 0.45)` at `0.7×` duration. Animate ONLY `transform`, `opacity`, `clip-path`, `mask` (NEVER `transition: all`).
- **The One Authored Moment — "The Seal"**: Fires ONLY on the state transition into a newly issued `SimulationCertificate` (`ExecutionId`) from local REVM: the Sign Rail / Verdict certificate ring draws itself clockwise in `--signal-ink` over `480ms` and settles into a static hairline with a `final-sealed` `<StatusGlyph>`. Nothing else performs.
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
  app/layout.tsx                 # Self-hosted Display Serif + Geist Sans/Mono; <PrefsScript nonce>; <html data-scheme data-contrast data-cvd data-density>
  app/(shell)/layout.tsx         # TopBar(AlpinePeakMark + SnapshotPin) · NavRail · Inspector slot · ExecutionDock
  app/(shell)/{positions,positions/[id],analytics/history,plan,executions/[runId],settings}/page.tsx
                                 # Server-rendered initial fetch -> TanStack Query hydration -> client islands
  app/api/hpm/[...path]/route.ts # Runtime proxy; SSE passthrough (X-Accel-Buffering: no, keep-alive)
  app/api/runtime-config/route.ts
  public/fonts/                  # 100% self-hosted WOFF2 (Display Serif + Geist Sans + Geist Mono; zero external CDN)
  src/styles/tokens.ts           # Single TypeScript 66-token source (ADR-026)
  src/styles/tokens.css          # Generated from tokens.ts -> parsed by palette-validator.py (66/66)
  src/ui/        EditorialSheet, HairlineRule, BrandMark, AlpineHorizon, StatusGlyph, GlyphSetProvider,
                 Amount, Delta, Address, Hash, ProvenancePopover, GlowProvider/useGlowClaim, TwoVoiceHeader,
                 MuseumLabel, PearlChain, VerdictBand, HazardSlab, SignButton, CertificateExpiry,
                 DimensionLine, FractionHeader, UnderlineTabs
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
| 1 | Any `risk_alerts[].blocks_approval === true` | `"Do not sign."` | `Remove step` | **Disabled** + `aria-describedby` (4-sided Garnet Hazard Slab replaces verdict band) |
| 2 | Simulation reverted (`!report.success`) | `"Simulation reverted."` | `Inspect trace` | **Disabled** |
| 3 | Certificate expired (`now >= cert.expires_at`) | `"Simulation expired."` | `Re-simulate` | **Disabled** |
| 4 | Simulating in progress | `"Simulating…"` + stage text | — | **Disabled** |
| 5 | `unwind_outcome ∈ {Locked, NoExecutableRoute, Incomplete}` | `"Exit value incomplete."` | `Review exits` | **Tier 2** (type last 6 hex chars of `approval_digest`, paste allowed) |
| 6 | Warning alerts (`N > 0`) OR `abs(value) >= high_value_threshold` | `"Review N cautions before signing."` *(or `"Confirm high-value plan."`)* | `Review cautions` | **Tier 2** (type last 6 hex chars of `approval_digest`, paste allowed) |
| 7 | Clean (0 blockers, 0 warnings, valued exits, fresh cert) | `"Ready to sign."` | `Sign & Execute` (**Cobalt pill + armed glow**) | **Tier 1** (single click + wallet prompt) |

- **Three-State Verdict Surface & Mobile Review Desk (`ADR-026`, `SPEC-11` `D9`)**:
  - **Clean (`Condition 7`)**: Full-bleed sculptural `--glacier-field` **Verdict Band** with bone `--on-glacier` Display Serif hero lead (`44–60px/400`), factual Geist Sans continuation, and whisper stippled alpine horizon strictly along the outer edge (NEVER behind figures).
  - **Caution (`Conditions 5–6`)**: Warm `--paper` editorial band framed by crisp Saffron top/bottom rules (`--saffron-ink` / `--saffron-wash`), Display Serif lead in `--ink`, continuation in `--ink-2`.
  - **Critical (`Condition 1`)**: Full-width 4-sided Garnet **Hazard Slab** replaces the verdict band at page level.
  - Desktop sticky 4-column **Sign Rail** (the view's ONE elevated surface card): `SimulationCertificate` sealed status, Net Exit (`--ink`), Mark (`--ink`), Gap, Gas, Dune Cobalt pill `<SignButton>` with `data-agent-confirm="<consequence sentence>"`, plus agent change-detail badge when applicable (`"Async mode changed by agent 12s ago"`).
  - **Mobile (`390px`)**: 4-column rail collapses into a sticky bottom bar showing Net Exit + `<SignButton>` (with `scroll-margin-block-end` so focused elements are NEVER occluded); full Sign Rail details open in an accessible sheet.
- **Tiered Confirmation Parity with CLI**: Tier 2 plans (Conditions 5 & 6) render an inline 6-char hex digest confirmation input (`approval_digest.slice(-6)`) with **clipboard paste explicitly allowed** (WCAG 3.3.8 — breaks double-Enter muscle memory without imposing a memory test).
- **Flow Ledger**: Aligned `SENT | Δ | RECEIVED` table of exact `SimulationReport.token_deltas` (all `<Amount>` in `--ink`, zero `K`/`M` compact notation, single `base_currency`).
- **Firn & Ice Dual Valuation (`DualValuation` + Gap Lens)**:
  - `onchain_mark_base` (**Ghost / Firn**): stippled **Firn** SVG pattern bar (`mark_outcome`), expressing unrealized accounting mark through granular density rather than color alone.
  - `swap_realizable_base` (and `joint_realizable_base` toggle, **Solid / Ice**): crisp solid **Ice** bar on the identical scale (`unwind_outcome`).
  - `inefficiency_gap_base` / `inefficiency_gap_bps`: `135°`-hatched gap annotated with `<DimensionLine>` and `InefficiencyStatus`. Whenever exit friction is `< 15%`, renders a zoomed **Gap Lens** (broken-axis detail bar `≥ 48px` wide) so the Ghost–Solid spread is immediately perceptible across all color-vision profiles including achromatopsia.
  - When `unwind_outcome` is `Locked` or `NoExecutableRoute`, the solid bar displays **`"exit unavailable"`** (plus padlock/countdown or liquidity explanation) — **NEVER substituting `onchain_mark_base`!**
- **Proceeds Bridge + Flow Tab Sankey**:
  - Primary verdict uses an aligned horizontal **Proceeds Bridge** (`Gross -> −repay -> −protocol fees -> −price impact -> −gas [exec / Base L1 DA / operator / blob] -> Net`, annotated with `<DimensionLine>` and predicted vs simulated ticks). *(Renamed from "Waterfall" so "Waterfall" refers unambiguously to the REVM call-trace drawer!)*
  - Secondary **Flow** tab hosts the SVG **Dual-Band In/Out Asset Sankey** (outer Firn-stipple ghost ribbon = `onchain_mark_base`, inner solid Ice ribbon = `swap_realizable_base`, downward Ember-patterned `"Leakage"` sink, max `12` nodes/column + `"+N more"`, hover path isolation).
- **Critical Anomaly ("Hazard Slab" — Condition 1)**:
  - **Replaces the verdict band at page level** (never nested inside a card!).
  - Full-width `--garnet-wash` slab with `2px --garnet-ink` border on **all four sides** (NEVER a left side-stripe), `6px` Garnet 45° hazard band, `<StatusGlyph state="critical" size={20} />` (true SVG octagon), decoded call + state diff, counterfactual `"If signed, you lose..."`, and actions (`Remove step` / `Block address` / `Export unsigned`).
  - Sign disables with `aria-describedby` (Cherenkov glow vanishes!). Any explicit policy override requires typing the shown verification phrase with **paste allowed** (WCAG 3.3.8). Never toast-only, never auto-dismissing.
- **Certificate Expiry**: Non-flashing depleting `--ink-3` hairline showing absolute time + remaining time (`@21,483,201 · expires 14:32:10 (00:42)`). At `T−20s`, displays calm caution + 1-key `Re-simulate` shortcut (WCAG 2.2.1); on expiry Sign disables and `Re-simulate` becomes primary.

### 6.2 Execution Flow DAG: "The Rail Map" (Lonser Pill-and-Dot Editorial Diagram)

- **Quiet Micro-Dot Field & Whisper Chain Bands**: Clean `--paper` micro-dot canvas with whisper-tinted horizontal swimlane bands per chain, `1px` orthogonal/45° SVG rails with circular port dots, node gap `≥ 24px`, rank gap `≥ 32px`, and **max 2 nesting levels deep** (no double-bezel Mounts or recessed nested frames).
- **Lonser Pill Node Anatomy**: Crisp `220–240px` pill-edge node (`data-slot="rail-node"`, `12px` radius, `1px` `--line-hair` / `--line-control` stroke on `--sheet`, zero double bezel) carrying top-left `<StatusGlyph>`, `Verb · Protocol` title, compact `in -> out` values in Geist Sans `tabular-nums`, and a quiet stage code tag (`CONST`, `SNAP`, `TX`, `RCPT`).
- **Edge & Corner-Tick Atomic Bundle Grammar**: `1px` solid edges with circular port dots for `Transaction<T>` data bindings (with port label), `1px` dotted for ordering-only, junction pearl `×N` for merged/pooled swaps (`OptimizationSummary`), clean SVG **corner-tick lock brackets** enclosing atomic bundles (`ATOMIC · WEIROLL · 7 OPS` / `ATOMIC · MAKINA`), dashed receipt barrier (`receipt barrier: replan`), and cross-chain edges crossing swimlanes via `bridge-*` checkpoints showing both **`parallel_pre_async`** (DEFAULT) and **`sequential_source_first`** (ALTERNATIVE) with scheduled (`500`) vs actual (`--ink-2`) times.
- **3-Tier Semantic Zoom, Legible Text Floor & Stability**: Fit-to-content defaults to `>= 0.9` zoom for full text tier so rendered labels NEVER drop below `11px`! At `< 0.5` zoom renders metro pearls on rails (text `< 11px` hidden, NEVER shrunk); `0.5–0.9` verb + amounts; `>= 0.9` full slots. Hovering an edge dims non-path elements to `≤ 0.35` opacity. ELK Web Worker positions are cached by DAG content hash so live status updates move **`0` nodes `> 1px`** (`E3`).
- **Accessible DAG Navigation (Replacing `role="tree"`)**: Because merged junctions (`×N`) have multiple parents (violating APG single-parent tree semantics), the **Steps Table (`role="grid"`, with explicit `"after: steps 2, 5"` dependency column)** is the primary accessible view. Canvas nodes are focusable `<button>`s managed by `createRovingFocus` + `spatialMove` (`Arrow` in topological order, `[`/`]` to switch chain swimlane, `Enter` opens Inspector, template `aria-label`: `"Step 3 of 12, Swap 12.5 WETH on Mainnet, succeeded"`), plus keyboard/button pan-zoom controls via `useRailViewport()` (WCAG 2.5.7).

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
- **Editorial Analytic Sections with Museum Label Captions**: **Gap Map** (`x = log size`, `y = inefficiency_gap_bps`, shape = protocol archetype, outliers directly labeled), Look-Through Exposure bar (Firn stipple vs. Ice solid), and chain small multiples separated by `1px` `--rule` hairlines (zero nested cards).

#### 6.4.2 Historical Analytics Dashboard (`/analytics/history` — Domain-Truth Redesign, `H1`–`H10`)

Strict vertical hierarchy (`H10`): **Address & Window Bar -> Two-Voice Header -> `≤ 4` KPIs -> Value + Aligned Exit Gap Strip -> Attribution (Bridge / Period Bars) -> Pinned Strata in Inspector -> Tabs (`Positions | Reconcile | Export`)**:

1. **General Address & Window Bar (RPC-Only, Zero Held-Out Presets)**: Accepts ANY arbitrary EIP-55 EVM address, time/block window, cadence (`1h | 6h | 1d`), and base currency. The 3 held-out validation addresses MUST NEVER appear anywhere in `apps/web/src/` as presets, examples, or placeholders (scanned by Gate `A7`; E2E specs in `tests/` may exercise them).
2. **Determinate Backfill Progress (`H7`)**: Active archive backfills render a **Fraction Progress Header** (`"312 / 2,160 checkpoints · block 21,402,881 · ETA 3m"`) driven by SSE `history.backfill_progress`, streaming checkpoints progressively onto the chart with the Museum Label caption explicitly tagged `"partial"` until completion (NEVER a Pearl Chain).
3. **Two-Voice Verdict Header (`H9`)**: e.g. `"0xb001…0001 returned +4.2% TWR over 90 days. Exit trails mark by 38 bps; incentives were 61% of yield."`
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
| **1.4.3 / 1.4.6 / 1.4.11 Contrast** | **AA+ / AAA (WCAG 2.2 Normative; APCA Advisory)** | Body `≥ 4.5:1`; decision-critical `<Amount>`, verdict, Sign rail ALWAYS in `--ink` (**`≥ 14.74:1` AAA** by construction); Firn & Ice brand `--glacier` / `--on-glacier` / primary CTA **`≥ 7.00:1` AAA**; non-text controls & marks `≥ 3.00:1` across `canvas`, `surface`, `well`, `raised` (light `saffron-mark` / `signal-core` carry mandatory ink outlines). APCA-W3 `Lc` reported as advisory using `fontLookupAPCA`. |
| **1.4.10 / 1.4.12 Reflow & Spacing** | AA | Zero horizontal page scroll at `320px` width; zero overlap/clipping under 200%/400% zoom and WCAG 1.4.12 text-spacing overrides. |
| **2.2.1 Timing Adjustable** | A | Certificate expiry shows absolute + remaining time (never flashing), warns at `T−20s`, and offers 1-key `Re-simulate`. |
| **2.4.11 / 2.4.13 Focus Appearance** | AAA | `2px solid var(--signal-ink)` (`3px` offset, `≥ 5.58:1` light / `≥ 6.97:1` dark — never neon, never `< 3:1` translucent grey); sticky bars and mobile Sign bar NEVER obscure focused elements (`scroll-margin-block: 72px`). |
| **2.5.7 / 2.5.8 Dragging & Targets** | AA | Every Rail Map pan/zoom has keyboard/button alternatives (`useRailViewport()`); all hit targets `≥ 24×24px`, primary actions `≥ 36px` desktop / `44px` touch. |
| **3.3.8 Accessible Authentication** | AA | Both Tier 2 digest-suffix confirmation and Hazard Slab typed-phrase override ALWAYS allow clipboard paste. |
| **4.1.2 / 4.1.3 Screen Readers & Forced Colors** | AA | Rail Map Steps `role="grid"` + roving-focus canvas `<button>`s; Strata `role="treegrid"`; verified via `@ui-sdk/core/testing` `checkPattern`; polite `aria-live` throttled `≤ 1 / 5s`; `role="alert"` once for critical anomalies; `@media (forced-colors: active)` preserves `currentColor` SVGs, patterns, and focus. |
