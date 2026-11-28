# 11 — Measurable Automated & Agent-Executable UX/UI Validation Framework

- **Spec ID**: `SPEC-11`
- **Status**: `FINAL-CANDIDATE` (Wave 1 OpenSpec Deliverable — Fused with Claude Opus 5.5 `xhigh` 9-Category Rubric & `palette-validator.py`)
- **Owner**: `@ui-ux-architect`
- **Aligned With**: `09-cli-and-api.md`, `10-ui-ux-design-system.md`, `DEVSECOPS_AND_TOOLING.md`, `docs/reviews/opus55-ux-personality-brief.md`, `docs/reviews/palette-validator.py`

---

## 1. Mission & Pass Rule

> **"It should be impossible for an AI coding subagent to ship a broken, generic, inaccessible, or off-brand UI."**

No UI PR, component, view, or token change inside `apps/web` or `packages/ui` may be marked done unless ALL THREE conditions hold simultaneously:
1. **Zero `Blocker` gate failures** across Categories `A` through `I` below.
2. **Weighted UX Scorecard ≥ 92 / 100** (and every category ≥ 80% of its weight).
3. **Full Matrix Green**: Every gate passes across **`light` ("Alabaster")**, **`dark` ("Basalt")**, and **`CVD+` ("Differentiate Without Color")** modes, at **`1440px`**, **`1024px`**, and **`390px`** widths (plus `320px` WCAG 1.4.10 reflow check), in both **`Calm`** and **`Dense`** density modes.

All evidence (JSON scorecard, `lintapple` JSON, `impeccable` SARIF, `palette-validator.py` output, `axe-core` report, `chrome-devtools-mcp` trace, and full screenshot matrix) is written to `apps/web/test-results/ux-gates/`.

---

## 2. Five-Stage Executable Subagent Pipeline

```text
Stage 1 — Static Code, Token & Anti-Slop Hygiene
  tsc --strict · oxlint --deny-warnings · lintapple source (@shadcn/lint) · stylelint (logical CSS)
  impeccable detect --sarif · palette-validator.py (Machado 2009 + APCA) · OpenAPI drift · RPC-only & held-out guards
        │ (Exit 0)
        ▼
Stage 2 — Rendered Geometry & Design Policy (`lintapple` + Playwright `expectUI`)
  ui-policy.json (documented fields only) · concentric Mount data-ui-radius · data-ui-number · stableBounds · tooltips
        │ (Exit 0)
        ▼
Stage 3 — Accessibility, Contrast (WCAG/APCA), Neon Budget & Simulated CVD
  @axe-core/playwright · computed WCAG/APCA · neon pixel histogram · Carbon 3-of-4 · CDP vision deficiency · forced-colors
        │ (Exit 0)
        ▼
Stage 4 — Chrome DevTools MCP + Playwright + MIT `cua-driver` Runtime & E2E Matrix
  47-tool CDP audit (CLS=0.00, INP<200ms @ 1,000 rows, p95<16.7ms, 0 console/network errors, 14-tool heap-leak check)
  MIT cua-driver isolated_new E2E journeys (incl. Minikube stack & Held-Out Historical Analytics generalization)
        │ (Exit 0)
        ▼
Stage 5 — 100-Point Rubric (`A1..I4` >= 92/100, 0 Blockers) + Opus 5.5 (`xhigh`) Personality Escalation
```

---

## 3. Complete 9-Category, 100-Point Quantifiable Validation Rubric (`A1`–`I4`)

### Category A — Tokens & Source Hygiene (10 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| `A1` | Zero raw colors in component TSX (`bg-white`, `text-gray-500`, hex/oklch literals) | `0` | `lintapple source` · `shadcn/no-raw-colors` | **Blocker** |
| `A2` | Zero arbitrary values; static classes; zero primitive restyling; strict TS & `oxlint` clean | `0` | `shadcn/no-arbitrary-values`, `require-static-classes`, `no-restyle`, `tsc --strict`, `npx oxlint --deny-warnings` | Major |
| `A3` | Computed margin, padding, and gap ∈ `4px` spacing ladder (`0,2,4,8,12,16,20,24,32,40,48,64,96`) | `100%` | Playwright computed-style scan | Major |
| `A4` | Radius ∈ ladder (`4/6/8/12/Mount 16→10/pill`); concentric `inner = outer − inset (±0.5px)` | `100%` | `lintapple` `data-ui-radius` / `data-ui-radius-inner` | Major |
| `A5` | Font family ∈ `{Geist, Geist Mono, Noto script fallbacks}` (bans Inter/Roboto/Arial/Helvetica); weight ∈ `{400, 500, 600}`; zero italics; named type scale only | `100%` | Computed style scan + `lintapple` font policy | Major |
| `A6` | Zero `transition: all`; durations ∈ `{80, 120, 200, 320, 480}ms`; easing ∈ tokens | `0` violations | Stylelint + `oxlint` custom rule | Minor |
| `A7` | Zero background gradients, zero `background-clip: text`, zero one-sided borders on rounded boxes, zero Extended_Pictographic emoji in buttons/badges, zero OpenAPI client drift, zero forbidden non-RPC APIs or hardcoded held-out benchmark addresses | `0` | DOM scan + `lint:guards` + `codegen --check` | **Blocker** (guards) / Major |

### Category B — Contrast, Color, Neon Discipline & Color Blindness (20 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| `B1` | `axe-core` with `wcag2a, wcag2aa, wcag21aa, wcag22aa` | `0` violations | `@axe-core/playwright` | **Blocker** |
| `B2` | Text `≥ 4.5:1` (`≥ 3:1` large); decision-critical text (verdict, amounts, Sign rail) **`≥ 7:1` AAA**; APCA: body `≥ Lc 75`, primary figures `≥ Lc 90`, metadata `≥ Lc 60` | `100%` | Computed-color contrast walker | Major |
| `B3` | Non-text `≥ 3:1` (borders, focus rings, chart marks); Light `saffron-mark` & `signal-core` MUST carry ink-grade outlines | `100%` | SVG fill/stroke vs. backdrop scan | Major |
| `B4` | Focus ring `≥ 2px`, `≥ 3:1` contrast; NEVER occluded by sticky header or Execution Dock (WCAG 2.4.11, 2.4.13) | `0` obscured | Keyboard Tab-walk + bounding-box intersection | **Blocker** |
| `B5` | **Cherenkov Neon Budget**: `≤ 1` `[data-glow]` besides `:focus-visible`; neon-hue pixels (`H ∈ [205,235]`, `C > 0.08`, `L > 0.70`) `≤ 1.5%` light / `≤ 2.5%` dark; `≤ 1` pulsing element; zero raw zero-offset neon halos | Pass | Screenshot pixel histogram + DOM scan | **Blocker** |
| `B6` | **Carbon 3-of-4**: every status carries distinct `data-shape`, icon, and text/`aria-label`; never mix outlined & filled indicators in one view | `100%` | DOM check | **Blocker** |
| `B7` | **Token Palette Math Gate (`palette-validator.py`)**: repo CI runs `python3 apps/web/scripts/palette-validator.py` (ported from `docs/reviews/palette-validator.py` with upgraded APCA dark `ink-2=0.86`/`ink-3=0.76` & `CVD+` checks) parsing `tokens.css`: 100% sRGB gamut, Machado-2009 co-occurring `ΔE_OK ≥ 0.08`, gain/loss `≥ 0.09`, `CVD+` gain/loss `ΔL ≥ 0.20` | Exit `0` | `apps/web/scripts/palette-validator.py` | Major |
| `B8` | Emulated `deuteranopia`, `protanopia`, `tritanopia`, and `achromatopsia` screenshots: every status pair remains distinguishable by perceptual-hash diff of glyph crops | Pass | Playwright CDP `Emulation.setEmulatedVisionDeficiency` | Major |
| `B9` | `forced-colors: active`: icons use `currentColor`, SVG patterns survive, focus remains visible | `0` info loss | `page.emulateMedia({ forcedColors: 'active' })` | Major |

### Category C — Typography & Financial Numbers (10 points)

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| `C1` | Every amount carries `data-ui-number` + equal digit widths (`tabular-nums lining-nums`) | `100%` | Major |
| `C2` | Numeric columns right-aligned; final digit x-position constant within `±0.5px` per column | `100%` | Major |
| `C3` | Signed deltas use Unicode minus `−` (`U+2212`), explicit `+`, and arrow glyph | `100%` | Minor |
| `C4` | Unpriced-asset fixture (`ValuationOutcome::Unpriced`) renders `"unpriced"` + `—`, NEVER `"0"`; totals prefix `"≥"` | Pass | **Blocker** |
| `C5` | Zero `K`/`M` compact notation and zero mixed currencies inside Review Desk, Plan Inspector, or Approval DOM | `0` | Major |
| `C6` | Letter-spacing `≥ -0.03em`; uppercase strictly on `micro ≤ 12px`; zero eyebrow elements before `h1`–`h3` | `0` | Minor |
| `C7` | Prose measure `≤ 75ch`; `text-wrap: balance` on headings, `text-wrap: pretty` on prose | `100%` | Minor |
| `C8` | Live update cycle: `lintapple` `stableBounds` width delta `≤ 1px` | Pass | Major |

### Category D — Layout, Rhythm & Runtime Performance (10 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| `D1` | `lintapple` browser check: zero clipped text (`data-ui-content`), within viewport, control insets, gaps `≥ 8px` (`data-ui-actions`), alignment rules, automatic tooltip Escape/focus/resize | `0` findings, `0` unresolved | `lintapple` / `expectUI` | Major |
| `D2` | Reflow at `320px`: zero horizontal page scroll (WCAG 1.4.10); tables scroll inside containers | Pass | Playwright viewport audit | **Blocker** |
| `D3` | Text-spacing injection (WCAG 1.4.12) & `200%`/`400%` zoom cause zero overlap or content loss | Pass | Playwright CSS injection | Major |
| `D4` | Targets `≥ 24×24px` (WCAG 2.5.8); primary actions `≥ 36px` desktop / `44px` touch | `100%` | Computed bounding-box scan | Major |
| `D5` | At most ONE Mount bezel level; zero bordered cards nested inside a card | `0` | DOM nesting check | Major |
| `D6` | `CLS = 0.000` on load & live updates; `LCP ≤ 1800ms`; `INP < 200ms` on 1,000-row virtualized table; scroll frame `p95 < 16.7ms`; Lighthouse a11y/BP `≥ 98`; **ZERO console errors / hydration warnings / failed or non-RPC network calls**; zero detached-DOM heap leaks | Pass | `chrome-devtools-mcp` (`lighthouse_audit`, `performance_*`, `list_console_messages`, `list_network_requests`, `compare_heapsnapshots`) | Major (**Blocker** for console/RPC) |
| `D7` | Exactly ONE `[data-variant="primary"]` visible per view | Pass | DOM count check | Minor |

### Category E — Graph, Tree & Time-Series Clarity (15 points)

Tested on deterministic fixtures of **10, 50, and 200 nodes** (plus 4-layer nested Strata & 90-day Historical Analytics):

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| `E1` | Node–node overlaps = `0`; edge segments crossing non-endpoint node boxes = `0` | `0` | **Blocker** |
| `E2` | Edge crossings `≤` ELK-layered baseline; `≥ 95%` of segments orthogonal or `45°` | Pass | Major |
| `E3` | Status update moves `0` nodes `> 1px`; adding one node moves `≤ 10%` of nodes `> 8px` | Pass | Major |
| `E4` | Every `⟦ ⟧` Lock Bracket box encloses all of its atomic bundle members and zero outsiders | Pass | Major |
| `E5` | Every cross-chain edge carries `≥ 1` `◆`/`◇` checkpoint with text state (`parallel_pre_async` & `sequential_source_first` fixtures) | Pass | Major |
| `E6` | At every semantic zoom tier: zero rendered text `< 11px`; visible label boxes never intersect | Pass | Major |
| `E7` | Keyboard traversal visits every node in topological order; `aria-label` follows template; synchronized Steps list/table exists; drag/pan has keyboard/button alternatives (WCAG 2.5.7) | Pass | **Blocker** |
| `E8` | Collapsed Strata parent retains children's `▲` warnings and debt badges | Pass | Major |
| `E9` | Path hover dims non-path elements to opacity `≤ 0.35`; Historical Analytics crosshair synchronizes equity curve + waterfall + Strata tree with zero CLS | Pass | Minor |

### Category F — Domain Truth & Safety UX (20 points)

| ID | Gate | Severity |
|---|---|---|
| `F1` | Critical anomaly fixture (unlimited approval to unknown spender or unexpected outflow) renders: `"Do not sign"` header; Sign button disabled with `aria-describedby` explanation; 4-sided Garnet **Hazard Slab** with `⬣` octagon; zero toast; zero dismiss without typed phrase (**paste allowed**, WCAG 3.3.8) | **Blocker** |
| `F2` | Every Review value displays a **Ghost & Solid** `onchain_mark_base` / `swap_realizable_base` pair OR `"exit unavailable"` (`Locked`/`NoExecutableRoute`) — oracle NEVER substituted | **Blocker** |
| `F3` | Gas displays EVM gas units, execution fee, Base L1 data fee + operator fee (on L2 fixtures), blob fee, and total in `base_currency`, each labeled predicted or simulated | **Blocker** |
| `F4` | Certificate expiry displays absolute + remaining time; warns at `T−20s`; on expiry Sign disables and `"Re-simulate"` becomes primary; zero flashing (WCAG 2.2.1) | **Blocker** |
| `F5` | Every numeric value in Review Desk and Approval opens its provenance popover via keyboard (`i` / `Enter`) | Major |
| `F6` | Addresses are EIP-55 checksummed, middle-truncated `≥ 6+4` chars, copyable, full-readable on focus, wrapped in `<bdi dir="ltr">`; ENS always displays resolved address | Major |
| `F7` | Look-through fixture (`is_look_through_only = true` layers): portfolio totals equal sum of owned custody claims ONLY (zero double counting) | **Blocker** |
| `F8` | Illustrative figures carry `"illustrative"` label; all signing/approval triggers carry `data-agent-confirm` | Major |

### Category G — Motion & Component States (5 points)

| ID | Gate | Severity |
|---|---|---|
| `G1` | Under `reducedMotion: 'reduce'`: zero transforms, zero pulses; screenshots identical after `1s` | Major |
| `G2` | Storybook covers all 8 states (`default`, `hover`, `focus-visible`, `active`, `disabled`, `loading`, `error`, `empty`) + supported Bencho interaction primitives per component | Major |
| `G3` | Zero count-up animations; shimmer `≤ 2` cycles before stage text; ops `> 2s` display SBB Lyne stage Pearl Chain | Minor |
| `G4` | `aria-live="polite"` regions throttled `≤ 1` per `5s`; critical anomalies use `role="alert"` exactly once | Major |

### Category H — Internationalisation (5 points)

| ID | Gate | Severity |
|---|---|---|
| `H1` | Pseudo-locale (`+40%` string expansion, accented) causes zero truncation or overflow of critical labels (`lintapple` `data-ui-content`) | Major |
| `H2` | RTL (`ar`, `he`): logical CSS properties only (`stylelint-use-logical`); timelines & In -> Out Flow Ledger mirror; numbers, addresses, HCL stay `<bdi dir="ltr">` | **Blocker** (when RTL enabled) |
| `H3` | `de-CH`, `fr-CH`, `it-CH`, `en-US`, `ja`, `zh-Hans` fixtures format via `Intl`; source scan finds zero hard-coded separators | Major |
| `H4` | Zero tofu: `document.fonts.check()` passes for every active locale's Noto fallback script | Major |
| `H5` | Zero literal JSX strings; ICU plural rules verified including Arabic's 6 plural forms | Major |

### Category I — Visual Regression & Aesthetic Heuristics (5 points)

| ID | Gate | Severity |
|---|---|---|
| `I1` | Playwright `toHaveScreenshot({ maxDiffPixelRatio: 0.001 })` against approved baselines across full viewport × theme × density matrix | Major |
| `I2` | Distinct hue clusters (`C > 0.05`) per screenshot `≤ 5`, excluding protocol/token logos | Minor |
| `I3` | Blurred grayscale squint test (`σ = 6px`): Two-Voice verdict header and primary CTA rank among top 3 highest-contrast regions | Minor |
| `I4` | `npx impeccable detect --sarif` + `/impeccable audit` & `critique`: zero P0/P1 findings; craft-floor checklist green | Major |

---

## 4. Concrete Tooling Configs & Agent Protocols

### 4.1 Valid Documented `apps/web/ui-policy.json` (`lintapple`)

Initialized via `npx lintapple init` (generating the exact installed version's font/text-size policy pinned to `SPEC-10` §4.3) and extended strictly with **documented `lintapple` README rules**:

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

### 4.2 Playwright + `lintapple` + `axe-core` + CDP CVD Harness (`apps/web/tests/ux-gates/ux.spec.ts`)

```ts
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { expectUI } from 'lintapple/playwright';

for (const scheme of ['light', 'dark'] as const) {
  for (const vd of ['none', 'protanopia', 'deuteranopia', 'tritanopia', 'achromatopsia'] as const) {
    test(`review-desk ${scheme} ${vd}`, async ({ page }, info) => {
      await page.emulateMedia({ colorScheme: scheme });
      const cdp = await page.context().newCDPSession(page);
      await cdp.send('Emulation.setEmulatedVisionDeficiency', { type: vd });
      await page.goto('/plans/fixture-critical/review');
      await page.locator('[data-app-ready]').waitFor();
      await expectUI(page, info); // lintapple: A4, C1, C8, D1
      const axe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
        .analyze();
      expect(axe.violations).toEqual([]); // B1
      expect(await page.locator('[data-glow]').count()).toBeLessThanOrEqual(1); // B5
      await expect(page.getByRole('heading', { level: 1 })).toContainText(/Do not sign/); // F1
      await expect(page).toHaveScreenshot(`review-${scheme}-${vd}.png`, { maxDiffPixelRatio: 0.001 }); // I1
    });
  }
}
```

### 4.3 `chrome-devtools-mcp` & MIT `cua-driver` (`cua.ai`) Agent Protocols

1. **`chrome-devtools-mcp` (47 CDP Tools — Precision Runtime & Memory Gate)**:
   - `navigate_page` -> wait `[data-app-ready]` -> `resize_page` (`1440`, `1024`, `390`, `320`) + `emulate` (`light`/`dark`, `prefers-reduced-motion`, vision deficiencies).
   - `list_console_messages` -> **0 console errors / hydration warnings**.
   - `list_network_requests` / `get_network_request` -> **0 unexpected 4xx/5xx & 0 unauthorized external non-eRPC calls**.
   - `get_css_styles` -> verify `Geist` / `Geist Mono` only, weights `{400,500,600}`, zero italics, zero raw neon halos.
   - `lighthouse_audit` + `performance_start_trace` / `performance_stop_trace` / `performance_analyze_insight` -> `CLS = 0.000`, `LCP ≤ 1800ms`, `INP < 200ms` (1,000-row table), `p95 < 16.7ms`.
   - `take_heapsnapshot` + `compare_heapsnapshots` across 20 cycles of Rail Map pan/zoom + SSE simulation streams -> **0 retained detached DOM subtrees**, heap growth `< 5 MiB`.
2. **MIT `cua-driver` (`cua.ai` — Real-Browser E2E & Minikube Stack Gate)**:
   - **License Firewall**: Stick strictly to MIT core `cua-driver` + semantic accessibility snapshots; **REJECT `cua-perception` / OmniParser (AGPL-3.0-only)**.
   - Always launch **`profile: { mode: "isolated_new" }`**; use `get_browser_state(..., snapshot_format: "semantic_v2")` + `run_steps({ steps, observe: {} })` + `verify_state`.
   - Apply exact HiDPI coordinate scaling (`css_x = png_x * pixel_to_css_scale_x`); treat `browser_input_trust_unavailable` (`hit_test: "covered" | "outside_viewport"`) as a **real blocking z-index/sticky-header bug**.
   - **3 Mandatory Journeys**: (1) HCL Authoring -> `miette` Quick-Fix -> Rail Map -> Review Desk (verify Hazard Slab blocks Sign & Seal certifies clean plan); (2) Cross-Chain Async Boundary (`parallel_pre_async` vs `sequential_source_first` on ephemeral fork -> bridge `◆` arrival -> fresh local REVM re-sim -> explicit Phase B re-approval); (3) **Historical Analytics Generalization Proof** on `/analytics/history` against live Minikube `erpc` (testing arbitrary wallets and, during the Held-Out Validation Gate, the 3 held-out reference addresses `0x28e05904f9508eada06207dab8841420e6aa6e45`, `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4`, `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9` verifying CSV/JSON parity with `hpm analyze --reconcile-export`).

---

## 5. Claude Opus 5.5 (`xhigh`) Visual Personality Escalation Protocol

### 5.1 Mandatory Escalation Triggers
Escalate with full screenshot bundle (`1440` Light/Dark/CVD+ + `390` Mobile Light) + `scorecard.json` + `tokens.css` diff whenever:
1. Any of the 5 primary views (**The Review Desk**, **The Rail Map**, **Strata**, **The Ledger Wall / Historical Analytics**, **The Score**) is created or structurally redesigned.
2. Any token in `apps/web/src/styles/tokens.css` changes.
3. Automated UX Scorecard lands in `90–94` OR `/impeccable audit` flags any layout/hierarchy advisory.
4. Before `M4` (Web UI Complete) and `M5` (Minikube E2E Release) sign-offs.

### 5.2 Opus 5.5 (`xhigh`) 10-Point Personality & Anti-Slop Checklist (`PASS | REVISE | REJECT`)
- [ ] **P01 — Unmistakable "Glacier Ledger" Originality**: Warm Alabaster + cool mineral wells + single rationed Cherenkov neon live wire — NOT a PaneloUI/SakaniUI clone, NOT monochrome Shadcn, NOT crypto-casino neon.
- [ ] **P02 — Cherenkov Neon Restraint**: Neon marks *live / armed / focus* ONLY (`≤ 1.5%` light / `≤ 2.5%` dark pixels) and vanishes instantly on stale cert or critical alert.
- [ ] **P03 — Concentric Mount & Museum Calm**: Single-level `16 = 10 + 6` Mount bezels, hairline ring shadows, zero nested cards, zero left-stripe alerts, Museum Label captions stating findings.
- [ ] **P04 — Review Desk Gravitas**: Two-Voice Header, Ghost & Solid Mark/Exit bar, Proceeds Waterfall, and Garnet Hazard Slab make a $50k+ safety verdict crystal clear in `< 5s`.
- [ ] **P05 — Rail Map Transit Clarity**: Orthogonal/45° swimlanes, `⟦ ⟧` atomic Lock Brackets, `×N` merged junctions, and SBB Lyne `◆` async checkpoints read effortlessly like a Swiss railway diagram.
- [ ] **P06 — Strata Anti-Double-Count Clarity**: Owned claims vs `"≈ exposure"` (`is_look_through_only`) look-through rows and inline Strata bars make 4-layer nested stacks immediately legible.
- [ ] **P07 — Historical Analytics Institutional Trust**: Dashed Mark vs solid Exit equity curve, period waterfall attribution (zero stacked areas), and reconciliation export stand up side-by-side against top external tools.
- [ ] **P08 — 100s-Position Fleet Calmness**: "Needs you" exception queue + virtualized Strata rows keep 500+ positions composed and free of badge clutter.
- [ ] **P09 — Authored Motion Restraint ("The Seal")**: Clockwise `480ms` certification ring feels earned; zero count-up gimmicks; crisp reduced-motion parity.
- [ ] **P10 — Zero Banned Tropes**: Zero of the 19 banned tropes (`SPEC-10` §2.3) anywhere in screenshots or DOM.

> **Resolution Rule**: Any `REJECT` or `> 2` `REVISE` items block completion; subagent iterates via `/impeccable polish` / `/distill` / `/layout`, re-runs Gates 1–4, and re-submits until approved.

---

## 6. Executable Scripts (`apps/web/package.json`)

```json
{
  "scripts": {
    "ux:gate1:static": "pnpm typecheck && npx oxlint --deny-warnings src && npx lintapple source 'src/**/*.tsx' --json > test-results/ux-gates/lintapple-src.json && npx impeccable detect --sarif src > test-results/ux-gates/impeccable-src.sarif && python3 scripts/palette-validator.py src/styles/tokens.css && pnpm lint:i18n && pnpm lint:guards && pnpm --filter @hpm/api-client codegen --check",
    "ux:gate2:policy": "npx lintapple http://127.0.0.1:3000 --ready '[data-app-ready]' --json > test-results/ux-gates/lintapple-ui.json",
    "ux:gate3:a11y-cvd": "npx playwright test tests/ux-gates/ux.spec.ts --reporter=json",
    "ux:gate4:graph-safety": "npx playwright test tests/ux-gates/graph-safety-i18n.spec.ts --reporter=json",
    "ux:gate5:scorecard": "tsx scripts/ux-scorecard.ts --min-total 92 --min-dim-pct 80 --max-blockers 0",
    "ux:verify:all": "pnpm ux:gate1:static && pnpm ux:gate2:policy && pnpm ux:gate3:a11y-cvd && pnpm ux:gate4:graph-safety && pnpm ux:gate5:scorecard"
  }
}
```
