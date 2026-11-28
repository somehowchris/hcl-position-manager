<!-- Source: Independent Third-Party UI Spec Review & ui-sdk.dev Deep Research by Claude Opus 5.5 (effort: xhigh) -->

# Glacier Ledger UI specs and ui-sdk.dev: review and research report

I edited nothing in the workspace. Scratch files are only in `/tmp/claude-1000/-vol-md1-hcl-position-manager/ba569a38-cd39-44c9-ae26-4a5492981ca9/scratchpad/uisdk/`. `apps/web/` does not exist yet, so everything below is a spec-level finding to fix before Phase 4 code starts.

**How I checked:**
- **Specs:** read SPEC-09, SPEC-10, SPEC-11, the original brief, `verify-palette.sh`, `palette-validator.py` and the PR template in full. I ran the palette gate (exit 0) and recomputed contrast for surface/mark combinations the gate never tests.
- **ui-sdk.dev:** fetched over plain HTTP (200, no CAPTCHA or bot gate), including its `llms.txt` doc bundles (Core, Agents, React, Guides). Read repo metadata through `gh api`.
- **Browser:** the Playwright MCP browser isn't installed here, so I drove the cached Chromium 1252 headless from the scratchpad. I measured computed styles, focus rings and layout shift (CLS), and screenshotted light, dark, 390px and component pages.

I don't treat the original brief as authoritative. Several defects below came from it.

---

## 0. Top 12 changes to make now

1. **The palette gate checks the wrong palette.** `palette-validator.py` hard-codes the old values: dark `ink-2 0.78` / `ink-3 0.66`, and light `signal-ink C 0.13`, which is out of gamut and allow-listed by `verify-palette.sh`. SPEC-10 ships `0.86` / `0.76` / `0.125`. Gate B7 says the validator parses `tokens.css` and checks CVD+ and APCA. It does none of those. **[P0]**
2. **Light chart marks on `--well` fail WCAG 1.4.11:** ember 2.87:1, lilac 2.83, saffron 1.64, signal-core 1.57, lagoon exactly 3.00. Wells hold Rail Map slots and Mount trays. **[P0]**
3. **The CVD+ loss colour `oklch(0.76 0.13 55)` is 2.07:1 on the light canvas.** The accessibility mode itself fails 1.4.11, and the pair isn't defined per colour scheme. **[P0]**
4. **In dark mode `--signal-ink` equals `--signal-core` (the neon).** Every focus ring, selection stroke and source-span underline, and every HCL number literal (§6.5 colours numbers with `--signal-ink`), glows neon. This breaks the Cherenkov rationing and the B5 pixel budget on The Score. **[P0]**
5. **No rule decides which element gets the single glow.** Armed Sign, the live pearl in the lifecycle strip and the "now" marker can all be on `/plan` at once. **[P0]**
6. **Status glyphs as Unicode on the web contradict our own bans.** `⏸` U+23F8 is an emoji code point and renders as a colour emoji on several platforms. `⬣` U+2B23 is a *hexagon*, not the octagon the spec names. `◉ ◌ ⊘ ⟦⟧` aren't in Geist, so fallback fonts change their metrics and break `stableBounds`. **[P0]**
7. **Mount nesting contradicts gate D5.** Every chart sits in a Mount and Rail Map nodes are "mini-Mounts", so the Rail Map inside a chart Mount is nested. The Hazard Slab (2px border on four sides) inside the Review Desk Mount is a bordered card inside a card. **[P0]**
8. **Split `data-theme` into three independent settings:** colour scheme, contrast and CVD. Delete the per-dichromacy presets and the two high-contrast themes, which SPEC-11 never tests. **[P1, simplify]**
9. **Decision-critical amounts at ≥7:1 can't use pastel inks** (lagoon is 6.07:1, signal-ink 5.54:1). Rule: amounts are always `--ink`; sign and glyph carry polarity. That is calmer and passes AAA by construction. **[P1]**
10. **Historical Analytics has four conceptual bugs:**
    - The exit gap is invisible at equity-curve scale.
    - A TWR/MWR toggle on one curve doesn't work, because MWR is a single number per window.
    - Principal is a cash flow, not performance.
    - Unpriced checkpoints have no gap or "no interpolation" rule.
    
    **[P0 domain truth]**
11. **The rubric needs a deterministic rendering contract:** frozen clock, network-layer fixtures, pinned container and fonts. Without it, I1 at `0.001` across the full matrix will be flaky from day one. Replace the 100-point arithmetic with "0 Blockers + 0 unwaived Majors". **[P0]**
12. **ui-sdk.dev is not a streaming UI protocol.** It's Vercel Labs' headless behaviour library plus an agent bridge, still in beta and one month old. Adopt its agent-mark contract, testing kit and preference pre-paint pattern now. Pilot `createViewport`, Timeline and Waterfall behind our own wrappers. Reject its visual skin, and don't swap the component library to it before 1.0.

---

## 1. Mandate 1: audit of the integrated specs

### 1.1 What came through faithfully (keep it)

| Pillar | Verdict |
|---|---|
| **Mount `16 = 10 + 6`**, hairline ring shadows, `data-ui-radius/-inner` lint hook | Faithful. Needs tighter scope (§1.2 D7). |
| **Cherenkov Protocol**: 5 uses, glow drawn around an ink-grade stroke, y-offset glow recipes, Sign armed only while the certificate is fresh and there are no critical alerts | Strong concept. The implementation has two holes (D4, D5). |
| **Ghost & Solid**, including "exit unavailable; never substitute the oracle" | Excellent. The best safety idea in the spec. F2 gates it correctly. |
| **Strata** owned claims vs `≈ exposure` look-through rows, summed rows marked "owned claims only" | Faithful. F7 gates it. Needs an ARIA role (`treegrid`). |
| **SBB Lyne Pearl Chain** | Faithful visually, but modelled as a linear 9-step strip that can't express the cross-chain Phase A → bridge → Phase B flow (S6). |
| **Carbon 3-of-4** + 13-state shape grammar + SVG pattern fills | Faithful in principle. The Unicode delivery is broken (D6). |
| **CVD+ / achromatopsia** | Right intent. The loss mark fails contrast and the pair isn't defined per scheme (D3). |
| 19 banned tropes, Two-Voice Header, Museum Label, The Seal, i18n discipline, WCAG table | Faithful. |

### 1.2 Defects and contradictions

**D1 [P0]: the palette gate passes the wrong palette.**
- `palette-validator.py` checks dark `ink-2 0.78` (9.63:1) and `ink-3 0.66` (6.20:1). SPEC-10 §3.2 ships `0.86` (12.60:1) and `0.76` (8.98:1).
- It checks light `signal-ink` at chroma `0.130` (out of gamut), and `verify-palette.sh` then allow-lists that one out-of-gamut token. The spec uses `0.125`, which I verified is in gamut at 5.54:1.
- The validator never reads `tokens.css`. There is no APCA, no CVD+ ΔL check and no test on `--well` or `--raised`, despite B7's claims.
- §3.3 says signal vs gain is "≥ 0.19 across all three models". That holds only for the light marks. Dark marks are 0.143 / 0.144 / 0.136 / 0.122 (normal / protan / deutan / tritan). Dark *text* inks, signal-ink vs lagoon-ink, are 0.085 / 0.087 / 0.082 / **0.051** (tritan). Shape still separates live from succeeded, but the spec's claim is false.
- **Fix:** make one token source the only truth (§3, patch B7). The validator parses it and fails on any out-of-gamut token, with no allow-lists.

**D2 [P0]: chart marks sitting on the cool `--well` fail 1.4.11.**
- Measured on light `--well`: lagoon 3.00, ember 2.87, lilac 2.83, saffron 1.64, signal-core 1.57.
- The spec puts `in → out` value slots and chips inside wells (Rail Map node §6.2, Mount trays).
- **Fix:** either "data marks never sit on `--well`; wells hold text and ink only", or give every mark on a well a mandatory `*-ink` outline. Add `well` and `raised` to every validator check.

**D3 [P0]: CVD+ fails its own mandate.**
- The loss colour `oklch(0.76 0.13 55)` is **2.07:1** on the light canvas.
- Gain vs loss luminance contrast is 2.78 (so they are distinguishable), but the loss mark fails 1.4.11.
- The dark-scheme gain is 3.12:1, which barely passes.
- **Fix:** define the CVD+ pair per scheme. Give the light loss mark a mandatory `ember-ink` outline (the same rule as `saffron-mark`), or re-derive the pair with the validator. I don't hand you numbers here: my quick candidates fell out of gamut, so let the tool pick them.

**D4 [P0]: dark `--signal-ink == --signal-core` dilutes Cherenkov.**
- §6.5 also colours HCL numbers `--signal-ink` and strings `--lagoon-ink`. Syntax highlighting borrows semantic colours ("blue = live", "teal = gain") and teaches the wrong mapping in both themes.
- **Fix:**
  1. Add a separate dark `--signal-ink`: a lower-chroma, less luminous blue for text, strokes and focus, still ≥4.5:1. Keep `--signal-core` exclusively for emitted light.
  2. Make syntax highlighting monochrome by weight:
     - keywords `ink-2` 500
     - identifiers `ink`
     - strings `ink-2`
     - numbers `ink`, tabular
     - comments `ink-3`
     
     Colour appears only on diagnostics.
  3. Validator rule: no non-signal token may sit within ΔE_OK 0.10 of `signal-core` in either scheme.

**D5 [P0]: there is no glow-arbitration rule.**
- **Fix:** a `GlowProvider` where components claim the glow with a priority:
  1. armed Sign
  2. live execution node
  3. "now" marker
  4. active selection
- Only the top claim renders `data-glow` and the halo. The others render the static `signal-ink` stroke with no halo.
- B5 then passes by construction, and the test checks the arbitration instead of counting pixels.

**D6 [P0]: Unicode glyphs vs the icon bans.**
- Trope #4 bans "Unicode emoji/pictographs as UI icons". A7 bans Extended_Pictographic code points in badges. The §4.2 glyph table relies on exactly those characters.
- **Fix:**
  - On the web, status glyphs come from one `<StatusGlyph state size={16|20}>` SVG set: `currentColor`, 1.5px stroke, `data-shape="live|succeeded|…"`.
  - Unicode glyphs are CLI-only.
  - Name the hazard shape once. Either draw a true octagon in SVG (CLI may keep `⬣` and call it the "hazard glyph"), or call it a hexagon everywhere.
  - Rewrite trope #4: "Emoji or Unicode pictographs rendered as **web** icons; status glyphs are SVG."

**D7 [P0]: Mount scope.**
- **Fix:** a Mount frames only three things:
  - a chart or specimen
  - the Review Desk verdict block
  - an empty-state composition
- Rail Map nodes become **Plates**: radius 12px, e1 hairline, a recessed well slot inside, no inset bezel. Specify the Plate's inner radius explicitly, or A4 can't check it.
- The Rail Map canvas is a bare surface, not a Mount.
- The **Hazard Slab replaces** the verdict Mount at page level when it fires; it never nests inside it.

**D8 [P1]: `--destructive: var(--garnet-ink)`.** This leaks garnet, which means "critical anomaly only", into every shadcn destructive button (Cancel run, Remove step). **Fix:** set `--destructive` to `--ember-ink`, and reach garnet only through a `variant="hazard"`.

**D9 [P1]: too many themes.**
- Today the list is `light`, `dark`, `cvd-plus`, `high-contrast-light/dark` and `cvd-deuteranopia/protanopia/tritanopia`, plus a separate `data-cvd="plus"`, plus "`prefers-contrast: more` turns on CVD+".
- That is roughly 10 palettes, and SPEC-11 tests 3.
- `prefers-contrast` is a contrast request, not a colour-vision request.
- **Fix:** three independent settings (patch §3.4). CVD+ already covers every dichromacy *and* achromatopsia, which is the whole point of putting shape first.

**D10 [P1]: the token code would be copied verbatim, and it's wrong.**
- `light-dark()` accepts colours only, so the per-scheme glow (1.5px vs 1px stroke) can't be expressed with it.
- `@layer tokens` declared after `@import "tailwindcss"` outranks `utilities`, so `::selection` and the caret rules sitting in that layer would beat any utility class.
- The snippet omits all six colour families and the CVD+ tokens.
- `--garnet-ink` is referenced but never defined.
- Tailwind's `dark:` variant isn't bound to our attribute.

**D11 [P1]: AAA amounts vs pastel inks.**
- B2 requires ≥7:1 for decision-critical text. lagoon-ink is 6.07, ember-ink 5.95, saffron-ink 6.19, lilac-ink 6.44 and signal-ink 5.54, so any coloured amount in the Review Desk fails.
- **Rule:** amounts are always `--ink`. Polarity comes from the sign (`+` / U+2212) plus the glyph. Semantic colour appears only on non-text marks.

**D12 [P1]: APCA used without its font lookup, and it flattened the dark hierarchy.**
- Fixed Lc thresholds (metadata ≥ Lc 60, body ≥ Lc 75) contradict APCA's own size and weight lookup, under which small text needs far *higher* Lc.
- Chasing Lc 60 raised dark `ink-2` / `ink-3` to step ratios of **1.34** (ink → ink-2) and **1.40** (ink-2 → ink-3). Light has 2.23 / 1.47. Dark mode now reads as "everything bright", with weak hierarchy.
- I authored that APCA upgrade in the brief. It was the wrong trade.
- **Fix:** WCAG 2.2 ratios are normative. APCA is advisory and uses the real lookup table (`apca-w3` `fontLookupAPCA`). Re-derive the dark ramp for a step ratio of at least ~1.5–1.6, using the validator, not by hand.

**D13 [P1]: the verdict copy contradicts itself.** "Ready to sign. …2 cautions to review." **Fix:** a pure, exhaustively tested `deriveVerdict(report, now)`; the table is in §4.

**D14 [P1]: the web lacks the CLI's tiered confirmation.** In the CLI, a warning or high-value plan requires typing the last 6 hex characters of the digest. The Review Desk has nothing equivalent. Add it, with paste allowed. It still prevents the double-Enter reflex.

**D15 [P1]: who formats numbers is undecided.**
- `SignedBaseAmountDto.display` is formatted on the server, while §7 says "100% `Intl` client-side, locale-aware".
- **Fix:** the web formats from the raw decimal strings using `Intl.NumberFormat` v3, whose string input is exact and supports `roundingMode` and `signDisplay`.
- Replace the `minusSign` part from `formatToParts` with U+2212. `Intl` emits U+002D for `en-US` and `de-CH`.
- `display` is for the CLI and exports only.
- Locale and base currency are **cookie** preferences, so the server and client render identical text and there is no hydration mismatch.

**D16 [P1]: the SPEC-09 safety screen breaks the web bans.**
- It shows `-$42,660.56` while the base currency is USDC. That is trope #14 (mixed or undeclared currency), and it uses a hyphen-minus.
- In 16-colour ANSI, `signal` is bright cyan (96) and `gain` is cyan. They are indistinguishable on most terminal themes.
- **Fix:** show amounts as `−42,660.56 USDC`, and leave gain uncoloured (glyph plus `+`).

**D17 [P1]: harness and routes have drifted.**
- The harness hits `/plans/fixture-critical/review`, which isn't a route. The inventory has `/plan`.
- The fixture mechanism is undefined, which invites test scaffolding into production code, which the PR template forbids.
- **Fix:** fixtures live at the network layer: Playwright `page.route('/api/hpm/**')` or MSW. They serve golden JSON emitted by Rust (§5.4), which also proves DTO parity.

**D18 [P1]: the stack is ambiguous.** "Next.js 15/16", "Base UI / Radix" and "echarts / custom SVG" are all undecided. Decide:
- one Next major (the current 16 line) with React 19.2
- **Base UI** only, as §5 already implies; delete the Radix mentions
- **custom SVG** charts, rejecting ECharts. Canvas charts are invisible to axe, lintapple, the B3 SVG scan, B6 and B9, and SVG `<pattern>` fills are trivial in SVG.
- `d3-scale`, `d3-shape` and `d3-sankey` cover every chart.
- Static charts render on the server, so zero CLS and zero hydration.

**D19 [P2]: `role="tree"` misdescribes a DAG.** Merged junctions (×N) have several parents, but the APG tree pattern assumes one. **Fix:**
- The **Steps table** (`role="grid"`, with columns "after: steps 2, 5") is the primary accessible view.
- Canvas nodes are focusable `button`s with roving tabindex, arrows in topological order, `[` and `]` to change lane, and labels like "Step 3 of 12, Swap … succeeded".
- Strata is `role="treegrid"`.

**D20 [P2]: the Snapshot Pin's freshness hairline must be `ink-3`, not signal.** It depletes in 5-second steps under reduced motion, not continuously.

### 1.3 Simplify now (cut list)

- **S1:** Pass rule = 0 Blockers + 0 Majors without a linked waiver and expiry. The score becomes a trend metric only. Today one Major in G (5 points, 4 gates) already drops the category below 80%, so the arithmetic adds nothing.
- **S2:** Remove the per-dichromacy presets and the two high-contrast themes; ship 3 settings (D9).
- **S3:** Weights are `{400, 500}` only. 600 has no defined use. Trim the type scale from 13 to 10 styles: merge `title-sm` into `body` at 500, `hash` = `code` at 12/16, and `heading-sm` = `title` at 18/26.
- **S4:** Table column headers are Geist Sans 12/500, sentence case, `ink-2`. Mono uppercase `micro` is only for stage chips, axis ticks and legend keys. Uppercase is Latin-only anyway, so headers would be inconsistent across locales, and Mono uppercase is too wide for 10 numeric Strata columns.
- **S5:** Every signed number shows its sign. Arrows appear only on standalone time deltas (KPI, header), never inside a column already labelled Δ. Arrows on 500 × 10 cells are noise.
- **S6:** The Pearl Chain is driven by the saga's `ExecutionRunState`:
  - completed phases collapse to one sealed pearl
  - the cross-chain path shows `Phase A ● ◆ Bridge ◉ Re-simulate ○ Re-approve ○ Phase B ○`
  - at 390px it reads "Step 4 of 9 · Simulate ◉" and expands on demand
- **S7:** Stage-4 tooling:
  - Playwright is the only CI executor.
  - `chrome-devtools-mcp` is for agent-time diagnostics, not a gate.
  - Drop `cua-driver` from web gates. Keep it only if a real browser-extension wallet popup can't be driven otherwise.
  - Delete the numerology ("47-tool", "14-tool", "62 rules"). Those counts change between versions.
- **S8:** Rename the financial "Waterfall" to **Bridge** ("Proceeds Bridge", "Attribution Bridge"). "Waterfall" means a *trace* waterfall in our trace drawer, in AffectUI and in ui-sdk's `Waterfall` component.
- **S9:** Phase the locales. Phase 4 ships `en-US`, `de-CH` and a pseudo-locale. RTL readiness stays enforced by the logical-properties lint. `ar`, `he`, `ja` and `zh` plus their Noto font subsets come in a later phase.
- **S10:** Spacing, type and motion scans (A3, A5, A6) cover only elements we own (`[data-slot]`). Exclude third-party subtrees (`.cm-editor`, the chart `<canvas>` if any, `tw-animate-css` defaults that we override).

### 1.4 Historical Analytics Dashboard (`/analytics/history`)

| # | Issue | Fix |
|---|---|---|
| H1 | **The gap is invisible.** A 40 bps exit gap on a 4M curve is ~0.4% of the y-range, a sub-pixel hatch. | Add an aligned **Exit gap (bps)** strip under the value chart, with a shared x-axis and its own bps y-axis. It is a separate panel, not a dual axis, so the ban stays intact. |
| H2 | **The TWR/MWR toggle on one curve is conceptually wrong.** MWR is an XIRR over a window (SPEC-04 §…298), and since-inception XIRR swings wildly early on. | Toggle **Value (base) / TWR index**. Show MWR as a figure for the selected window, with the method named in the caption. The `mwr_bps` series stays in the table and export. |
| H3 | **Principal is a flow, not performance.** A bridge that mixes deposits with yield misreads PnL. | Make "Net contributions" its own slate step, set apart by spacing, and show `PnL = NAV_end − NAV_start − net contributions` on the chart. |
| H4 | "Stacked" (mandate and API) vs "never stacked areas" (spec). | Two views: **(a) Attribution Bridge** for the window, **(b) per-period diverging stacked *bars*** (yield, fees and incentives above zero; borrow interest, protocol fees and gas below). Bars, never areas. |
| H5 | **No gap rule.** | Never interpolate across `Unpriced` / `Incomplete` checkpoints. Break the line, mark ◐, and prefix affected totals with `≥`. Mark position open and close events on the x-axis. |
| H6 | **Hover drives the Strata tree.** That means a fetch on every hover, churn, and a CLS risk. Multi-chain wallets have no single `block_number`. | Hover shows a readout only. **Pin** (click or Enter) loads Strata at a *timestamp*, resolved to per-chain `{chain: block_number, block_hash}`, shown in the Snapshot Pin. |
| H7 | **Wrong component for backfill progress.** The Pearl Chain is for lifecycle stages, not 2,160 checkpoints. | Use a determinate fraction header, "312 / 2,160 checkpoints · block 21,402,881 · ETA 3m", and render the curve progressively from SSE `history.backfill_progress`. The caption says "partial" until done. |
| H8 | **Reconciliation input is undefined.** The UI is RPC-only, so it can't fetch external tools. | **Import** an external CSV/JSON client-side (never uploaded anywhere), map its columns, choose a tolerance band (configurable), and show a per-row Δ with in-band/out-of-band glyphs plus a summary ("142/150 checkpoints within ±25 bps"). Put it on a separate **Reconcile** tab. Export uses the same schema as `hpm analyze --reconcile-export`. |
| H9 | **No verdict-first header.** | Two-Voice: "**0xb001…0001 returned +4.2% TWR over 90 days.** Exit trails mark by 38 bps; incentives were 61% of yield." |
| H10 | **Cognitive load.** Six panels sit at the same level. | Vertical order: address and window bar → header → ≤4 KPIs (TWR, MWR, net contributions, current gap) → Value + Gap (shared x) → Attribution (Bridge / Periods) → pinned Strata in the Inspector → tabs Positions / Reconcile / Export. |

Guard scoping: the held-out addresses must never appear as UI presets or placeholders. The A7 guard scans `src/` only; E2E specs may contain them.

### 1.5 Validation rubric audit (SPEC-11)

**Brittle gates:**
- **I1 (`maxDiffPixelRatio 0.001`).** It's only stable with all of the following:
  - a pinned Playwright Docker image with bundled fonts
  - a production build (`next build && next start`)
  - `page.clock.install()` with a fixed time
  - network fixtures
  - `animations: 'disabled'` and `caret: 'hide'`
  
  Shrink the baseline matrix to 5 per view: light, dark and CVD+ at 1440; light at 390; Dense light at 1440. Everything else is covered by DOM and lint gates.
- **D6.** "CLS = 0.000 on live updates", "LCP ≤ 1800ms" and heap checks per PR aren't defined against any lab conditions. Set:
  - CLS ≤ 0.01 globally, and **0** layout shifts originating inside signing surfaces
  - perf measured in the CI container with stated CPU throttling
  - heap and leak checks nightly, not per PR
- **B5.** Exclude `[data-logo]` regions from the pixel histogram, since protocol and chain logos include blues. With D5 in place, assert arbitration instead of counting pixels.
- **B8.** A perceptual hash of glyph crops is a weak metric. With SVG glyphs, assert a unique `data-shape` per state in the DOM, plus one emulated-deficiency screenshot pass.
- **E2.** "Crossings ≤ ELK baseline" is a tautology when ELK does the layout. Keep it only as a regression check.
- **A3/A5/A6.** Scope as in S10.
- **G2** references Storybook, which isn't in the stack. Choose Storybook or Playwright Component Testing and add it to §5.

**Missing gates:**

| ID | Gate |
|---|---|
| M1 | **Glow-off test.** Strip `[data-glow]` halos; armed and live must still be identifiable by stroke plus label. |
| M2 | **Hierarchy budget.** One `h1`; ≤1 `display`; ≤4 `figure`; a Two-Voice Header on all 5 primary views. |
| M3 | **Verdict state machine.** Each fixture produces the exact header string, primary action and Sign enablement. |
| M4 | **View-level states.** Empty, loading with stage text, partial or incomplete, stale, error and critical, captured per view, not just per component. |
| M5 | **Number golden parity.** A shared fixture table runs through the Rust formatter and the web formatter: `en-US`, `de-CH`, `fr-CH`, `ja`; negative zero, subscript tiny values, values >1e9, 18 decimals, unpriced. |
| M6 | **Long-content truncation.** e.g. `PT-aBasWstETH-25DEC2025`, ENS names, protocol names: middle-truncated, full value on focus. |
| M7 | **Ramp step ratios and signal exclusivity** checked by the validator. |
| M8 | **Agent safety.** Every signing control carries `data-agent-confirm="<consequence sentence>"` (a non-empty sentence, not a boolean). Key and session material sits under `data-agent-hidden` / `data-agent-secret`. |
| M9 | **Hydration determinism.** No clock or randomness in render. Relative times render client-only inside a `<time dateTime>` whose server text is absolute. |
| M10 | **ARIA pattern checks.** Run `checkPattern` for tabs, toolbar, listbox, dialog, alertdialog, menu, combobox and the Strata treegrid. |
| M11 | **Mobile Review Desk.** The sticky sign bar at 390px never covers focus, and the 4-column rail collapses. |

**PR "real Before & After screenshots" protocol.** The requirement is right, but as written it can't be enforced, and agents can't reliably upload images to a PR body. Make it a CI artifact with provenance:
1. A `ux-evidence` CI job renders the **base SHA** and the **head SHA** in the same container, with the same fixtures and clock.
2. It produces a composite PNG per surface: Before | After | diff heatmap.
3. It writes a `manifest.json` with base and head SHAs, harness version, browser build, viewport, scheme, CVD mode and the sha256 of every PNG.
4. It publishes to an `ux-evidence` branch (or Pages) and updates a sticky PR comment, so the PR body embeds the generated images.
5. `scripts/verify-ux-evidence` fails the PR if any image hash in the body doesn't match the manifest from the CI run on the head SHA. That is how "never faked" becomes enforceable.
6. Images come from a production build only, never a dev server with the hot-reload overlay. A new surface uses "— (new)" as its Before.
7. The body shows the top-N changed surfaces by diff ratio (minimum: each touched primary view at 1440 light, dark and CVD+, plus 390 light) and links the full matrix.

---

## 2. Mandate 2: ui-sdk.dev research

### 2.1 What it actually is

- **Identity:** Vercel Labs `@ui-sdk/*`, repo `vercel-labs/ui`, **Apache-2.0**.
  - Created 2026-10-26; 7,862 stars; 177 open issues.
  - Latest release `0.1.0-beta.19` (2026-11-27), after roughly 19 betas in about 4 weeks.
- **Core:** framework-free TypeScript behaviours. `definePrimitive({ state, api, slots, agent })` has typed slots that *require* `focus` / `press` / `keys` for interactive roles, and invalid ARIA fails at compile time. React, Vue, Svelte, Solid and Web Components render it through `createParts`.
- **Library size:** 50+ behaviours and about 57 React components, including **Timeline**, **Waterfall** (a time-axis treegrid), **Tree**, **Scroll Area** with follow-to-end, **Resizable** and **Command**.
- **State model:**
  - `createChange` / `createCommit` report `{reason, source: mouse|touch|pen|keyboard|virtual|programmatic|agent, cancel()}`.
  - `live` / `selects` / `direct` update attributes without re-rendering React.
  - Also: controllers, an undo stack, and `observe` (watch component changes).
- **Agent bridge** (`createAgent`):
  - `snapshot / act / query / subscribe`, with an `allow(step)` permission callback (it can return a Promise and times out after 5 minutes).
  - **`data-agent-confirm="sentence"`**: without `allow`, an agent step on it fails with "Needs a person". This is the same attribute name our spec already uses.
  - `data-agent-hidden`, and `data-agent-secret` (shown to the agent as `[redacted]`).
  - **WebMCP** `registerTools` via `document.modelContext`.
  - History: `createHistory`, `undoSource('agent')`, `stageChanges().revert()`.
- **Testing kit:** `checkPattern(root, "tabs"|"tree"|…)`, which works on *any* DOM widget, plus `mount`, `checkServer` (reports clock or randomness reads during render), `checkDirection` (RTL) and a strict mode.
- **Preferences:** `createPreference` with `preferencesScript` (sets attributes before first paint, with a CSP nonce), cookie storage for server-rendered text, and colour-scheme client hints.
- **What it is NOT:** it has no SSE or streaming UI protocol, no server state sync, no charts, no general column treegrid apart from Waterfall, and no theming tokens beyond a `web.css` starter. It is easy to confuse with the Vercel **AI SDK UI**, a different product. Our streaming simulation previews remain our own: an EventSource store plus TanStack Query.
- **Benchmark:** the vendor reports 2 vs 17 tool calls and 21.8k vs 291k tokens on one settings screen (Sonnet via Claude Code, 3 runs). The mechanism is plausible, but the benchmark is self-reported.

### 2.2 Visual and interaction craft (measured on their own site)

- **Palette:** monochrome. Canvas L 97.7, ink L 2.8, muted L 46.6, zero chroma. One electric blue, `lab(47.8 21 −82)`, appears only on primary calls to action (Copy Prompt, RUN). That confirms single-accent rationing.
- **Shape and rules:** square corners (one rounded element on the whole homepage) and 1px near-black rules (114 bordered elements). A Swiss "technical blueprint" look.
- **Type:** Geist Mono outnumbers Geist in text nodes, 247 to 226, so mono is used as chrome. About 160 text nodes are 9–10px, below our 11px floor. Display type is 72px at weight 450 with −0.045em tracking.
- **Motion:** Tailwind's default `150ms cubic-bezier(0.4,0,0.2,1)` on 100+ elements. Generic.
- **Focus:** a 3px box-shadow ring at `oklab(0.708 / 0.3)`, about **1.3:1**, which fails WCAG 2.4.13 and 1.4.11. Screenshot: `/tmp/claude-1000/-vol-md1-hcl-position-manager/ba569a38-cd39-44c9-ae26-4a5492981ca9/scratchpad/uisdk/shots/home_light_1440_focus.png`.
- **Craft defect:** in the Waterfall demo, the "DOMContentLoaded" mark label collides with the "0.8 sec" tick and is clipped. This is the class of bug our E6 and D1 gates exist to catch. Screenshot: `/tmp/claude-1000/-vol-md1-hcl-position-manager/ba569a38-cd39-44c9-ae26-4a5492981ca9/scratchpad/uisdk/shots/waterfall_light_1440_fold.png`.
- **Good ideas worth taking:**
  - State is encoded as hollow / solid / 45° hatch (calendar legend MEETING / FOCUS / AWAY), the same grammar as ours.
  - **Annotated specimens with dimension lines** ("ANCHOR WIDTH" with end ticks, a "⌶ 8" gap measure).
  - **Fraction progress headers** ("1/7 TASKS DONE").
  - Task cards with a mono tool-call subline ("→ grep Search") and a thin progress rule.
  - Flow-canvas nodes are `role=button` with roving tabindex and labels like "Trigger, New email". Ports are unlabelled, and wires are Béziers.
- **Stability:** CLS 0 on the homepage and 0.0049 on the Timeline docs page; 0 console errors; no horizontal overflow at 390px.

### 2.3 Adopt / Adapt / Reject matrix

| Decision | Item | Where it goes | Why / conditions |
|---|---|---|---|
| **ADOPT** | Agent-mark contract: `data-agent-confirm="<consequence sentence>"`, `data-agent-hidden`, `data-agent-secret` | Sign & Execute, Hazard override, boundary re-approve, policy caps; session token and RPC-key fields | Same attribute name we already use; align the semantics so any future bridge refuses by default. Example: `"Signs ExecutionId 0x7c4e…b4f2: moves 12.5 WETH Mainnet→Base via Across v3"`. |
| **ADOPT** | `@ui-sdk/core/testing` as a **devDependency** (`checkPattern`, `checkDirection`, and the `checkServer` idea) | SPEC-11 M9, M10, H2 | Works on any DOM, whatever primitive library we use, and adds nothing to the production bundle. Pin the exact beta. |
| **ADOPT (pattern)** | Change-detail vocabulary `{reason, source, cancel}`, including `source:"agent"` | Our own stores (async mode, density, base currency, policy caps) → audit trail; Review Desk shows "Async mode changed by agent 12s ago" | Pattern only; no dependency needed. |
| **ADOPT (pattern)** | Pre-paint preference attributes, plus cookies for anything that changes server-rendered text | Scheme, contrast and CVD as attributes; locale, base currency and density in cookies | Removes theme flash and number hydration mismatch (D15). |
| **ADOPT (visual)** | Dimension-line annotation grammar | Ghost & Solid gap bracket, slippage bounds, Proceeds Bridge deltas | Swiss technical drawing in `ink-3` hairlines with end ticks; a natural fit for "inefficiency gap". |
| **ADOPT (visual)** | Fraction progress headers | History backfill, execution progress ("3 / 7 bundles final") | Beats spinners; satisfies trope #10. |
| **ADOPT** | Explicit cascade-layer order; `data-starting-style` / `data-ending-style` and `--anchor-width` / `--transform-origin` conventions | `tokens.css`, popovers | Same conventions as Base UI. |
| **ADAPT (pilot behind a seam)** | `createViewport` + `spatialMove` + `createRovingFocus` | Rail Map pan, zoom and keyboard | The Rail Map is **read-only**: ELK positions + our SVG rails + a transformed "world" layer is leaner than React Flow and gives exact 90°/45° control. Wrap it in `useRailViewport()` so we can swap to an in-house version or xyflow. |
| **ADAPT** | `Timeline` (status, `aria-current="step"`, horizontal orientation, one tab stop) | Pearl Chain | Map our 13 states through `data-shape` on `TimelineMarker`. |
| **ADAPT** | `Waterfall` treegrid | REVM call-trace drawer (rows = call frames, bar = gas span); `WaterfallMark` = revert point or "now" | Override `getBarLabel` so screen readers hear *gas*, not "ms". |
| **ADAPT** | `stageChanges` / `revert`, `createHistory`, `undoSource('agent')` | Agent-proposed *parameter* edits in The Score (async mode, caps, targets): stage → Review / Decline | Not for HCL text; CodeMirror owns its own undo. |
| **ADAPT** | `createStickToBottom` / Scroll Area follow-to-end; `announce` | Execution log and SSE trace drawers; throttled live region | |
| **ADAPT (later)** | WebMCP `registerTools` with **read-only** `snapshot`/`query` | Analytics pages only, behind a flag | `act` is refused on `/plan` and `/executions`; `allow` returns `false` whenever `step.confirm` is set. |
| **REJECT** | The visual skin: square brutalism, black 1px rules, mono as chrome, 9–10px text, 30%-grey focus ring, default 150ms ease, `web.css` | | Conflicts with the Mount, hairline depth, the 11px floor, AAA focus and our motion tokens. |
| **REJECT** | Bézier wires | | We keep 90°/45° rails. |
| **REJECT (for now)** | Swapping the component library to `@ui-sdk/react` for Phase 4 (Dialog, Select, Popover…) | | Beta, one month old, 177 open issues, fast API churn: a supply-chain and churn risk in a signing app. Revisit at 1.0. Keep shadcn on Base UI. |
| **REJECT** | Any agent `act` on signing or approval surfaces; any `allow` that returns `true` without reading `step.confirm` | | Their own docs warn that this "answers yes for the person". |
| **REJECT** | The multi-framework adapter layer | | We're React-only, so it's indirection with no payoff. |
| **NOTE** | CSP: their server-rendered markup needs `style-src-attr 'unsafe-inline'` | | Acceptable only for adopted runtime pieces; test-only use has no impact. Apache-2.0 means adding it to the JS licence allowlist and keeping its NOTICE. |

---

## 3. Spec patch recommendations

### SPEC-10

- **§1/§2.1:** Add a ui-sdk.dev row to the reference matrix: adopt the agent-mark contract, testing kit, preference pre-paint and dimension-line annotation; reject the skin and Bézier wires.
- **§2.3:** Rewrite trope #4 (D6). Add trope #20: "Low-contrast focus rings (<3:1), including translucent grey box-shadow rings."
- **§3.1/3.2:**
  - Add a separate dark `--signal-ink` token (D4).
  - Re-derive dark `ink-2` / `ink-3` for a step ratio ≥ ~1.5 (D12).
  - Add per-scheme `--glow-stroke` / `--glow-halo` tokens outside `light-dark()`.
- **§3.3:**
  - Rule: "Amounts render in `--ink`; semantic colour only on non-text marks" (D11).
  - Rule: "Marks never sit on `--well` without an ink outline" (D2).
  - Correct the Machado claims to the measured values (D1).
- **§3.4:** Replace it with **Preference settings**:
  - `color-scheme`: `light | dark | system`
  - `data-contrast`: `standard | more`; `more` is set automatically from `prefers-contrast`
  - `data-cvd`: `off | plus`
  - Delete the `cvd-*` presets and the `high-contrast-*` themes.
  - Define the CVD+ pair per scheme, with an `ember-ink` outline on the light loss mark.
- **§3.5:** Make the token file complete: all six families, CVD+ tokens, `--glow-*`. Set `--destructive → ember-ink` (D8). Header:
  ```css
  @layer ui-sdk, theme, base, tokens, components, utilities; /* tokens = vars only */
  @import "tailwindcss";
  @custom-variant dark (&:where([data-scheme=dark], [data-scheme=dark] *));
  /* ::selection, caret, scrollbar → @layer base, not tokens */
  ```
- **§4.1:** Glow arbitration with a `GlowProvider` and a fixed priority order (D5).
- **§4.2:**
  - `StatusGlyph` is an SVG set, and `data-shape` takes an exact string enum.
  - Name the hazard shape consistently.
  - Unicode glyphs are CLI-only.
- **§4.3:** Weights `{400, 500}`; the trimmed 10-style scale (S3); column headers in Sans (S4); the arrow rule (S5); formatting owned by the client (D15).
- **§4.4:** Mount scope, Plates and Hazard Slab placement (D7). The A3 scan is scoped to `[data-slot]`.
- **§5:** Pin Next 16 + React 19.2. Base UI only. Custom SVG charts with d3. ELK in a Web Worker. Choose Storybook or Playwright CT. Fixtures via network-layer routing. Preferences via cookie or attribute.
- **§6.1:**
  - The verdict table (§4 below).
  - Tiered confirmation parity (D14).
  - Mobile Review Desk: sticky bottom bar with Net Exit and Sign; the full rail lives in a sheet.
  - Rename to "Proceeds Bridge".
  - The Hazard Slab replaces the verdict Mount.
- **§6.2:** Plates; the Steps grid as the primary accessible view; roving-focus nodes (D19); positions cached by DAG hash, so status updates never trigger a relayout (E3 holds by construction).
- **§6.3:** Strata is `role="treegrid"`.
- **§6.4.2:** Replace with H1–H10.
- **§6.5:** Monochrome syntax highlighting (D4); agent edits go through staged changes with Review / Decline.
- **§7:** Phase locales (S9).
- **§8:** WCAG 2.2 ratios are normative; APCA is advisory with its font lookup.

### SPEC-11

- **§1:**
  - Pass rule: 0 Blockers and 0 unwaived Majors; the score is a trend metric.
  - Matrix: baseline screenshots at 1440 light, dark and CVD+, 390 light, and Dense; the rest via DOM gates; high contrast as a nightly smoke test.
  - Add a **Deterministic Rendering Contract**: pinned Playwright image and fonts, production build, `page.clock.install`, network fixtures, animations disabled.
- **§2:** Stage 4 runs on Playwright only. DevTools MCP is diagnostics. Remove `cua-driver` unless a wallet-extension journey requires it. Delete the tool counts.
- **A3/A5/A6:** scoped. **A7:** the held-out guard scans `src/` only.
- **B2:** APCA advisory. **B3:** add `well` and `raised` backgrounds. **B5:** arbitration assertion, logo exclusion and the glow-off test (M1). **B7:** rewrite the validator contract:
  - parse `tokens.css` (or the generated `tokens.json`)
  - any out-of-gamut token fails, with no allow-list
  - text contrast on canvas, surface, well, raised and own wash
  - marks on canvas, surface and well
  - CVD+ pair per scheme (ΔL ≥ 0.20, each mark ≥ 3:1)
  - ramp step ratios
  - signal exclusivity (ΔE ≥ 0.10)
  - add `--json` output
  
  **B8:** simplified as in §1.5.
- **C:** add C9 (number golden parity, M5) and C10 (truncation, M6).
- **D6:** realistic thresholds; heap checks nightly.
- **E7:** the Steps grid plus roving-focus nodes, checked with `checkPattern`.
- **F:** F9 verdict state machine; F10 tiered confirmation; F11 History truth: no interpolation across unpriced checkpoints, contributions separated, per-chain block pin.
- **G2:** a view-level state inventory (M4).
- **New category J, "Agent Safety & Determinism"** (5 points, taken from I): M8, M9, M10.
- **§4.2 harness:** fix the route, add `data-cvd="plus"`, `clock.install`, route fixtures, and `checkPattern`.
- **New §7, PR Visual Evidence Protocol:** steps 1–7 from §1.5.

---

## 4. Verdict state machine (normative table for §6.1 and F9)

| Condition (first match wins) | Header lead (`ink`) | Primary action | Sign |
|---|---|---|---|
| Any `risk_alerts[].blocks_approval` | "Do not sign." | Remove step | disabled + `aria-describedby` |
| Simulation reverted | "Simulation reverted." | Inspect trace | disabled |
| Certificate expired | "Simulation expired." | Re-simulate | disabled |
| Simulating | "Simulating…" + stage text | — | disabled |
| `unwind_outcome ∈ {Locked, NoExecutableRoute, Incomplete}` | "Exit value incomplete." | Review exits | tier 2 (type the digest suffix) |
| Warning alerts, or value ≥ `high_value_threshold` | "Review N cautions before signing." | Review cautions | tier 2 |
| Clean | "Ready to sign." | Sign & Execute (armed glow) | tier 1 |

---

## 5. Phase 4 Next.js component and verification blueprint

### 5.1 Layout

```
apps/web/
  app/layout.tsx                 # next/font Geist; <PrefsScript nonce>; <html data-scheme data-contrast data-cvd data-density>
  app/(shell)/layout.tsx         # TopBar(SnapshotPin) · NavRail · Inspector slot · ExecutionDock
  app/(shell)/{positions,positions/[id],analytics/history,plan,executions/[runId],settings}/page.tsx  # server-rendered fetch → client islands
  app/api/hpm/[...path]/route.ts # proxy; SSE passthrough (no buffering, keep-alive)
  app/api/runtime-config/route.ts
  src/styles/tokens.css          # generated from tokens.ts (single source) → validator parses it
  src/ui/        Mount, Plate, Well, StatusGlyph, Amount, Delta, Address, Hash, ProvenancePopover,
                 GlowProvider/useGlowClaim, TwoVoiceHeader, MuseumLabel, PearlChain, HazardSlab,
                 SignButton, CertificateExpiry, DimensionLine
  src/charts/    Axis, Line, Bars, Patterns(<defs>), GhostSolidBar, Bridge, GapStrip, PeriodBars, Sankey  (SVG, server-renderable)
  src/features/  review-desk, rail-map (ELK worker + viewport seam), strata (TanStack Table + Virtual, treegrid),
                 ledger-wall, history (+ reconcile importer), score (CodeMirror 6)
  src/live/      sse-store.ts (one EventSource/tab, Last-Event-ID, resync → query invalidate,
                 rAF coalescing, useSyncExternalStore selectors), announcer.ts (≤1 / 5s)
  src/format/    amount.ts (Intl v3 string input, U+2212 via formatToParts, subscript tiny values, unpriced, ≥ totals)
  src/domain/    deriveVerdict.ts, glyphForState.ts (exhaustive switches + unit tests)
  tests/fixtures/*.json          # emitted by Rust, schema-checked against openapi.json
  tests/ux-gates/                # Playwright specs, route mocks, checkPattern, evidence job
```

### 5.2 Component contracts

- **`<Amount value="4812.20" denom="USDC" kind="base|token" outcome provenance />`**
  - Always `--ink`; `data-ui-number`; tabular figures.
  - `i` or Enter opens provenance.
  - `Unpriced` renders `—` plus an `unpriced` chip, never `0`.
- **`<StatusGlyph state size />`:** SVG; `data-shape`; the `aria-label` comes from i18n. A per-view `GlyphSetProvider` refuses to mix outlined and filled sets.
- **`useGlowClaim(kind)`:** returns `isGlowing`. Only the top-priority claimant sets `data-glow`.
- **`<SignButton report now />`:**
  - Enablement and tier come from `deriveVerdict`.
  - Carries `data-agent-confirm={consequence}`.
  - The Seal animation (480ms clockwise ring) plays only on the transition into a new certificate.
- **`<RailMap dag />`:**
  - ELK runs in a Web Worker; layout is cached by DAG hash.
  - Status updates only change attributes, never positions.
  - Keyboard model: roving-focus nodes plus the Steps grid.
  - Pan and zoom through `useRailViewport()` (the ui-sdk `createViewport` pilot).

### 5.3 Data flow

- Server components fetch the initial snapshot, so the first paint has no layout shift and no spinner.
- That data hydrates TanStack Query as initial data.
- The SSE store merges events per topic.
- `stream.resync_required` invalidates the relevant queries.
- Locale and base currency come from cookies, so server and client numbers match.

### 5.4 Fixture catalog

Emitted by `cargo xtask emit-ui-fixtures`, which runs the real Rust code paths:
- clean / cautions
- critical: unlimited approval
- critical: unexpected outflow
- expired certificate
- unpriced / locked exit / no executable route
- `parallel_pre_async` / `sequential_source_first`
- 4-layer look-through
- DAGs of 10 / 50 / 200 nodes
- 1,000-position fleet
- 90-day history with deposits, gaps and multi-chain

### 5.5 CI jobs

| Job | Contents |
|---|---|
| `ux:static` | tsc, oxlint, stylelint (logical properties), lintapple source, impeccable, the new validator, i18n, guards, codegen check |
| `ux:render` | Production build in the Playwright container; lintapple, axe, custom DOM gates, `checkPattern` |
| `ux:visual` | Reduced baseline matrix |
| `ux:evidence` | PR Before/After composites, manifest and sticky comment |
| nightly | Perf traces, heap, full matrix, CVD emulation, high-contrast smoke |

---

## 6. Decisions for the spec governor

1. **Rail Map viewport:** pilot ui-sdk `createViewport` behind the seam (my recommendation) or React Flow. Either way the Rail Map stays read-only.
2. **Storybook vs Playwright Component Testing** for G2 and M4.
3. **WebMCP:** ship read-only tools on analytics pages in Phase 4, or defer.
4. **Locale scope for Phase 4:** confirm S9.

**What I did not verify:** I didn't re-check the current APIs of `lintapple`, `impeccable` or `cua-driver`. `chrome-devtools-mcp` tool names are taken from the spec.

Evidence (screenshots, style JSON, scripts, downloaded docs) is in `/tmp/claude-1000/-vol-md1-hcl-position-manager/ba569a38-cd39-44c9-ae26-4a5492981ca9/scratchpad/uisdk/` (`shots/`, `meta/`, `scripts/`, `raw/`). The scratchpad can be cleared, so copy anything worth keeping into the repo.
