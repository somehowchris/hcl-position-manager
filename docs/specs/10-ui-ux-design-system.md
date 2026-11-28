# 10 — UI/UX Design System & Next.js Application Architecture

- **Spec ID**: `SPEC-10`
- **Status**: `FINAL-CANDIDATE` (Wave 1 OpenSpec Deliverable — Fused with Claude Opus 5.5 `xhigh` Visual Personality Brief)
- **Owner**: `@ui-ux-architect`
- **Visual Identity Codename**: **Glacier Ledger** (*"Calm by default, luminous by exception"* — Alabaster & Mineral Pastel Atelier with ONE rationed live wire of Cherenkov Neon Light Blue)
- **Aligned With**: `01-hcl-language.md` .. `04-position-accounting.md`, `09-cli-and-api.md`, `11-ux-validation-framework.md`, `docs/reviews/opus55-ux-personality-brief.md`, `docs/reviews/palette-validator.py`

---

## 1. Empirical Reverse-Engineering of `paneloui.com` & `sakaniui.com`

Both sites were inspected empirically — direct HTTP/2 `200 OK` HTML/CSS extraction (no CAPTCHA or anti-bot gate; `home.html` [1.1 MB], `chunk1.css` [8 KB], `chunk2.css` [437 KB, 2,752 CSS custom properties], `/blog/design-tokens-tailwind-v4`, `/components/{dashboard-pages-2,link-graph,balance-chart}`) AND headless Chromium Playwright computed-style + screenshot inspection (`docs/reviews/opus55-ux-personality-brief.md`).

### 1.1 PaneloUI — Measured Mechanics

| Mechanism | Empirically Measured Implementation | Adopt vs. Transcend Decision |
|---|---|---|
| **Concentric Double-Bezel "Mount"** | Hero/specimen frame uses outer `radius: 16px` with `6px` inset around an inner surface of `radius: 10px` (`16 = 10 + 6` concentric!). Uses hairline ring shadow `0 0 0 1px rgb(10 10 10 / 5.5%), 0 1px 2px rgb(0 0 0 / 8%)` rather than thick borders; feature cards place a white card inside a recessed grey tray (`L≈96.5%`), capped by a caption (bold lead phrase + muted sentence). | **ADOPT & GOVERN** — The **Mount** (`16px` outer + `6px` inset -> `10px` inner) becomes our signature single-level container, checked automatically by `lintapple` `data-ui-radius` / `data-ui-radius-inner`. Strictly max ONE level deep (never nested bordered cards inside a Mount; use recessed wells and hairlines instead). |
| **3-Tier Tailwind v4 CSS-First Tokens** | Tier 1 Primitives in `@theme` (`--color-neutral-925`, `--radius-2lg: 10px`, 11-step `--color-accent-*` re-tintable ramp); Tier 2 Semantic tokens in `:root`/`.dark` exposed via `@theme inline`; Tier 3 Component tokens (`--color-chart-1..5`, `--color-border-table`). Hard rule banning raw palette classes (`bg-white`, `text-gray-500`) in component TSX. | **ADOPT & ELEVATE** — Upgrade to native `light-dark()` + OKLCH + Swisscom SDX `ref -> sys -> component` lineage + multi-theme `data-theme` (`light`, `dark`, `cvd-plus`, `high-contrast`, `cvd-*`). |
| **State Encoded by Fill & Stroke, Never Color Alone** | Schedule legend encodes states geometrically: confirmed = hollow square, in progress = solid ink inversion, completed = grey fill, missed = red dashed outline, at risk = peach fill. | **ADOPT AS CORE CVD SEED** — Directly informs our 13-state shape grammar + IBM Carbon 3-of-4 status rule. |
| **4-Token Pastel Tone Ramps** | Six hues (`violet`, `green`, `blue`, `cyan`, `orange`, `yellow`) structured as `--tone-{hue}-{bg,border,fg,solid}` with dark-mode `color-mix(in oklab, ... 14% / 28%)`. | **ADOPT STRUCTURE, RE-ENGINEER HUES** — Evolve into 6 Machado-2009 CVD-validated pastel families (`Lagoon`, `Ember`, `Saffron`, `Garnet`, `Lilac`, `Slate`) structured as `wash / ink / mark`. |
| **Product UI Typography & Two-Tone Headlines** | Product UI uses Geist (`5,454` nodes), Geist Mono (`86` nodes), `90` `tabular-nums` nodes, dense `11/12/13/14px` scale, `11px` uppercase Mono group labels (`+0.12em`), and Two-Tone headlines (lead clause in `ink`, continuation in muted grey). Inter appears only in marketing chrome. | **ADOPT & REFINE** — Drop Inter completely (100% Geist Sans + Geist Mono + script fallbacks), cap display tracking at `-0.03em` (impeccable floor), cap weights at `{400, 500, 600}`, and formalize the **Two-Voice Header** (`verdict in ink` + `context in ink-2`). |
| **Hairline-First Depth & Workflow Canvas** | `card: 0 1px 1px /5%`, `raised: 0 1px 2px /8%, 0 0 0 .5px /6%`; workflow canvas on a `16px` dot grid with ringed connector terminals, pastel kind chips, `28px` zoom toolbar, and `data-slot` / `data-agent-confirm` contracts stating irreversible consequences. | **ADOPT** — `16px` dot grid for The Rail Map, hairline-first elevation `e0..e3`, `data-slot` primitives, and `data-agent-confirm` on every signing surface. |

### 1.2 SakaniUI — Measured Mechanics

- **Adopt**: Strict single-accent discipline (warm stone neutral ramp + exactly ONE accent appearing ONLY on the current/active item — active tab underline, today's ring, active nav marker), specimen framing with **Museum Label** captions (bold finding + muted sentence), and clean mono tool-call step rows (`Thought 6s · call(...) · ✓ · 1.2s`) for simulation/execution trace drawers.
- **Explicitly Reject**: Liquid Glass lenses, radial ring progress gauges, radar charts, choropleths, 3D-tilted mockups, red/green arrow-only KPI deltas, and mixed undeclared currencies (`₦` beside `$` with stray decimal spacing — the exact defect caught by our numeric formatting gates in `SPEC-11`).

---

## 2. Multi-Reference Synthesis, Conflict Reconciliations & Banned Tropes

### 2.1 Reference DNA Matrix (All Cited Systems Synthesized)

| Reference | Specific Mechanic Extracted into **Glacier Ledger** | Explicit Rejection |
|---|---|---|
| **Anthropic** | Warm alabaster paper canvas (zero blinding optical glare), editorial calm, abstract geometric artwork, humane safety prose. | Warm terracotta accent (swapped for Cherenkov Neon Light Blue). |
| **Swisscom SDX + Moving Brands** | Traceable `ref -> sys -> component` token chain + ONE authored signature motion (**"The Seal"**, §4.6). | Heavy corporate marketing gradients. |
| **Apple HIG** | Concentric corner radii, Dynamic Type, Reduce Motion, Increase Contrast, and **"Differentiate Without Color"** -> our `CVD+` mode. | Decorative glassmorphism / Liquid Glass on data surfaces. |
| **PaneloUI** | Double-bezel **Mount** (`16 = 10 + 6`), hairline ring shadows, fill/stroke state encoding, Two-Voice Header, `data-slot` & `data-agent-confirm`. | Stark `#FFFFFF` canvas, generic cobalt `#4062e0`, Inter marketing font. |
| **SakaniUI** | Single-accent rationing discipline, Museum Label finding captions, compact mono tool-call rows. | Liquid Glass, radial/radar charts, mixed currencies, red/green KPI arrows. |
| **SBB Lyne Elements** (`lyne-elements.app.sbb.ch`) | **Pearl Chain** lifecycle & cross-chain timeline (`●` / `○` / `◉` / `◆`), 8+ typed icon statuses, 4px spacing, 40ms motion multiples (`80–480ms`), `2px` focus ring (`3px` offset), native `light-dark()`, material naming, Swiss quadrilingual i18n baseline. | Transit-red primary branding. |
| **IBM Carbon** | **3-of-4 status signal rule** (`≥ 3` of icon, shape, color, label; never mix outlined & filled indicators in one view), 16-col/8px enterprise grid discipline, productive motion feel. | Brutalist 0px sharp corners and heavy dark gray chrome. |
| **Shadcn UI** | In-repo owned Base UI / Radix headless primitives, `data-slot` anatomy, `--background`/`--foreground` variable bridge, `@shadcn/lint` static rules. | Default monochrome zinc personality. |
| **DaisyUI** | Mandatory contrast-paired `--on-*` (`*-content`) tokens + instant `data-theme="..."` switching without JS re-renders. | Opinionated utility overrides fighting Swiss geometry. |
| **Bencho.dev** | Required micro-interaction state inventory per component (`Hover`, `Press`, `Drag`, `Slide`, `Swipe`, `Type`, `Select`, `Loading`) + optional earcons (OFF by default). | Halftone heroes and playful novelty animations (confetti, crumpled paper). |
| **AffectUI** (`affectui.com`) | Agent-proposed plan **Approval Cards**, trace waterfalls, calm exception feeds, branching checkpoints. | Monolithic inline-styled components bypassing Tailwind v4 tokens. |
| **Vercel Geist** | **Geist Sans** (UI, headings, tabular financial amounts) + **Geist Mono** (HCL, calldata, hashes, micro labels); strict `{400, 500, 600}` calm weights; mandatory Noto Sans fallbacks for CJK/Arabic/Hebrew/Thai/Devanagari. | Pure `#000000` void backgrounds; using Mono as a "technical costume" for prose or body figures. |
| **`pbakaus/impeccable` & `elayadesign/ai-design-skills`** | 62 deterministic slop-detector rules (`impeccable detect`), `PRODUCT.md`/`DESIGN.md`, offset+blur shadows only, tracking floor `-0.03em`, themed browser chrome (`::selection`/caret/scrollbar), `text-wrap: balance/pretty`, zero italics, weights `< 700`, `transform`/`opacity`-only animation, `cubic-bezier(0.22, 1, 0.36, 1)`. | Generic AI slop templates (purple-cyan auroras, nested cards, eyebrows over headings, side-stripe alerts). |
| **`gholtzap/lintapple`** | Rendered DOM policy (`data-ui-radius`/`-inner`, `data-ui-number`, `data-ui-stack`, `data-ui-actions`, `data-ui-content`, `stableBounds`) + `lintapple source` (`@shadcn/lint`). | — |

### 2.2 Deliberate Conflict Reconciliations
1. **Cherenkov Neon vs. `impeccable` "halo is decoration"**: Glow is permitted **strictly as a live/armed state signal**, ALWAYS with a y-offset (`0 2px 10px -2px`), ALWAYS anchored around an ink-grade stroke (`1.5px --signal-ink` light / `1px --signal-core` dark), and strictly rationed (§4.1).
2. **Panelo Mono Micro Labels vs. Eyebrow Ban**: `11px` Geist Mono uppercase `+0.06em` is permitted for group labels, table column headers, legend keys, and chart axes — NEVER as a decorative kicker above a page or section heading.
3. **Panelo Mount vs. Nested-Cards Ban**: A **Mount** is one recessed frame around one seated surface (`16 = 10 + 6`), strictly max 1 level deep. Nothing inside a Mount may be another bordered card; use recessed wells and hairlines instead.
4. **Hero-Metric Ban vs. Fleet KPIs**: A KPI figure is legal ONLY when it pairs `onchain_mark_base` & `swap_realizable_base`, a signed 7-day delta (with `U+2212`/`+` + arrow), and a freshness/provenance pin. Bare big numbers are banned.
5. **Display Tracking**: Panelo's `-0.045em` violates `impeccable`'s floor; we cap display tracking at `-0.03em`.

### 2.3 Nineteen Banned Anti-Slop Tropes (Automatic Gate Failures in `SPEC-11`)
1. "Crypto aurora": pure black with purple-to-cyan gradients, gradient text, gradient borders, background blobs.
2. Cyberpunk neon: glowing text, neon borders on static cards, scanlines, glitch effects. *If everything glows, nothing is live.*
3. Green-up / red-down as the sole encoding of PnL; red/green tinted table rows.
4. Rockets, moons, emoji, 3D coins, confetti; Unicode emoji/pictographs as UI icons.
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

---

## 3. Mathematically Verified OKLCH Color System ("Glacier Ledger")

Every token below is **100% sRGB-safe** (`in_gamut == True`, zero unexpected gamut clipping), numerically validated via `docs/reviews/palette-validator.py` against WCAG 2.2 contrast, APCA `Lc`, and **Machado 2009** full-severity protanopia, deuteranopia, and tritanopia simulation.

### 3.1 Light Theme: "Alabaster" (`[data-theme="light"]`) — Warm Paper + Cool Mineral Well

| Token | OKLCH | sRGB Hex | Role & Numerically Verified Contrast |
|---|---|---|---|
| `--canvas` | `oklch(0.975 0.004 85)` | `#f8f7f4` | Warm alabaster paper page |
| `--surface` | `oklch(0.993 0.002 85)` | `#fdfdfb` | Seated content card |
| `--raised` | `oklch(1.000 0.000 0)` | `#ffffff` | Popovers, command palette, menus |
| `--well` | `oklch(0.952 0.006 250)` | `#eceff3` | **Cool mineral** recessed Mount tray & slots (warm/cool interplay) |
| `--ink` | `oklch(0.200 0.012 255)` | `#12161b` | **16.84:1 AAA** (`APCA +99.8`) on canvas · **17.74:1** on surface |
| `--ink-2` | `oklch(0.430 0.012 255)` | `#4b5056` | **7.54:1 AAA** (`APCA +83.1`) on canvas · hue-tinted, never flat gray |
| `--ink-3` | `oklch(0.520 0.010 255)` | `#65696f` | **5.12:1 AA** (`APCA +72.5`) on canvas · metadata only (`≥ 13px/500` or `≥ 12px` captions) |
| `--line-hair` | `oklch(0.885 0.006 255)` | `#d6d9dd` | Decorative structural dividers only (`1.3:1`) |
| `--line-control` | `oklch(0.620 0.010 255)` | `#82878c` | Input/control borders (**3.39:1** canvas / **3.57:1** surface — WCAG 1.4.11 pass) |
| `--ring-hair` | `oklch(0.200 0.012 255 / 0.07)` | — | Hairline ring-shadow outline |
| **`--signal-core`** | `oklch(0.800 0.140 222)` | `#2bd1fe` | **Cherenkov Neon Light Blue** (P3: `oklch(0.80 0.15 222)`). Never raw text on light! |
| **`--signal-ink`** | `oklch(0.500 0.125 245)` | `#0268a5` | **5.54:1 AA+** (`APCA +74.1`) canvas · **5.83:1** surface · signal text, strokes, focus ring |
| **`--signal-wash`** | `oklch(0.955 0.030 222)` | `#dbf5ff` | Selection, live-row wash (`--signal-ink` on wash = **5.26:1 AA**) |
| **`--on-signal`** | `var(--ink)` | `#12161b` | **10.04:1 AAA** "highlighter" ink seated on `--signal-core` fill |

### 3.2 Dark Theme: "Basalt" (`[data-theme="dark"]`, `.dark`) — Blue-Graphite, Never Pure Black

| Token | OKLCH | sRGB Hex | Role & Numerically Verified Contrast |
|---|---|---|---|
| `--canvas` | `oklch(0.165 0.010 255)` | `#0b0f13` | Deep blue-graphite canvas (zero OLED halation) |
| `--surface` | `oklch(0.205 0.012 255)` | `#14171d` | Seated content |
| `--raised` | `oklch(0.245 0.012 255)` | `#1d2126` | Elevated popover (lighter = higher in dark mode) |
| `--well` | `oklch(0.135 0.010 255)` | `#06080c` | Recessed well (darker = recessed) |
| `--ink` | `oklch(0.955 0.004 85)` | `#f1f0ed` | **16.90:1 AAA** (`APCA −97.7`) canvas · **15.71:1** (`−97.0`) surface |
| `--ink-2` | `oklch(0.860 0.010 255)` | `#cdd1d8` | **12.60:1 AAA** (`APCA −78.2`) canvas · **11.71:1** (`−77.5`) surface *(APCA-upgraded from 0.78)* |
| `--ink-3` | `oklch(0.760 0.010 255)` | `#adb1b7` | **8.98:1 AAA** (`APCA −59.7`) canvas · **8.34:1** (`−59.0`) surface *(APCA-upgraded from 0.66)* |
| `--line-hair` | `oklch(0.300 0.012 255)` | `#2a2e34` | Hairline divider |
| `--line-control` | `oklch(0.520 0.012 255)` | `#646970` | Control borders (**3.50:1** canvas / **3.25:1** surface — WCAG 1.4.11 pass) |
| `--ring-hair` | `oklch(1 0 0 / 0.08)` | — | Plus top inner highlight `inset 0 1px 0 oklch(1 0 0 / 0.04)` |
| **`--signal-core` = `--signal-ink`** | `oklch(0.840 0.115 218)` | `#66ddfc` | **12.18:1 AAA** (`APCA −76.5`) canvas · **11.32:1** surface · P3: `oklch(0.84 0.13 218)` |
| **`--signal-wash`** | `oklch(0.270 0.055 235)` | `#022a3d` | Live tint (`--signal-ink` on wash = **9.45:1 AAA**) |
| **`--on-signal`** | `var(--well)` | `#06080c` | **12.65:1 AAA** ink on dark neon fill |

### 3.3 Six Pastel Semantic Families (`wash / ink / mark` — Machado 2009 Verified)

Every family enforces `ink` ≥ `5.2:1` on canvas, surface, AND its own `wash`, and `mark` ≥ `3.0:1` on surface (with mandatory `saffron-ink` outline on Light `saffron-mark`):

| Family | Domain Meaning | Light `wash` / `ink` (CR) / `mark` | Dark `wash` / `ink` (CR) / `mark` |
|---|---|---|---|
| **Lagoon** (`H≈178`) | Gain, organic yield, verified | `0.955 0.030 178` `#dcf7f0` / `0.470 0.085 180` `#016a5d` (**6.07:1**) / `0.620 0.110 178` `#169b86` | `0.270 0.040 185` `#0a2d29` / `0.800 0.100 178` `#6fd3be` (**10.00:1**) / `0.720 0.110 178` `#46bba5` |
| **Ember** (`H≈42`) | Loss, fees, slippage, failed | `0.955 0.022 45` `#feece4` / `0.500 0.140 40` `#a24019` (**5.95:1**) / `0.660 0.150 42` `#dc6e41` | `0.270 0.045 40` `#391e15` / `0.800 0.110 45` `#f9a782` (**9.26:1**) / `0.720 0.140 42` `#ed845b` |
| **Saffron** (`H≈82`) | Caution, gas | `0.965 0.040 88` `#fff3d6` / `0.480 0.100 75` `#7e5403` (**6.19:1**) / `0.800 0.140 82` `#eab444` *(1.8:1 -> MUST carry `saffron-ink` outline)* | `0.270 0.040 80` `#31240e` / `0.860 0.120 85` `#f5cb70` (**11.64:1**) / `0.820 0.140 82` `#f1ba4b` |
| **Garnet** (`H≈8`) | **Critical anomaly, drain, scam ONLY** (state, NEVER value category) | `0.945 0.026 10` `#fee6e9` / `0.450 0.170 8` `#9c1143` (**7.61:1 AAA**) / `0.500 0.190 8` `#b4144e` | `0.270 0.070 10` `#42151e` / `0.760 0.130 10` `#f78c9e` (**7.87:1 AAA**) / `0.620 0.200 8` `#e2406f` |
| **Lilac** (`H≈300`) | Incentives, rewards (`AERO`, `PENDLE`) | `0.955 0.025 300` `#f2edff` / `0.480 0.130 300` `#6a499b` (**6.44:1**) / `0.660 0.120 300` `#9e80d1` | `0.270 0.050 300` `#2a203b` / `0.800 0.100 300` `#c7aff5` (**9.30:1**) / `0.720 0.120 300` `#b093e5` |
| **Slate** (`H≈255`) | Principal, neutral | `mark`: `0.550 0.030 255` `#667383` (**4.5+**) | `mark`: `0.620 0.030 255` `#7a8798` (**5.2+**) |

#### Machado 2009 Full-Severity CVD Separation (Measured OKLab ΔE)
- **Gain (`lagoon`) vs Loss (`ember`)**: Light `0.095` (protan) / `0.126` (deutan) / `0.298` (tritan); Dark `0.116 / 0.108 / 0.298`.
- **Critical (`garnet`) vs Loss (`ember`)**: `0.215 / 0.173 / 0.147`.
- **Signal (`signal-core`) vs Gain (`lagoon`)**: `≥ 0.19` across all three dichromacy models.
- **Colour is ALWAYS the third signal**: Shape + SVG pattern carry meaning first (§4.2).

### 3.4 High-Contrast, `CVD+` ("Differentiate Without Color") & Dichromacy Modes

Activated via `<html data-theme="...">` or automatically via `@media (prefers-contrast: more)`:
1. **`data-cvd="plus"` (`CVD+` — Apple "Differentiate Without Color")**:
   - Enables SVG `<pattern>` fills on **every** categorical chart bar, Strata bar, and Sankey ribbon.
   - Remaps gain vs. loss onto a high-lightness-separation pair: Gain `oklch(0.48 0.09 185)` vs. Loss `oklch(0.76 0.13 55)` with hatching (`ΔL ≥ 0.20`, remaining unmistakably distinct even under 100% **achromatopsia** grayscale!).
   - Enlarges status glyphs from `16px` to `20px`; promotes `--ink-3 -> --ink-2` and `--line-hair -> --line-control`.
2. **Explicit Per-Dichromacy Theme Presets**: `data-theme="cvd-deuteranopia"`, `data-theme="cvd-protanopia"` (Blue/Solar-Gold/Deep-Vermilion + `CVD+` patterns), `data-theme="cvd-tritanopia"` (Ice-Cyan/Deep-Aubergine/Crimson + `CVD+` patterns), and `data-theme="high-contrast-light"` / `high-contrast-dark` (`≥ 10:1` AAA everywhere, `1.5px` crisp borders, zero translucency).

### 3.5 CSS-First Token Bridge (`apps/web/src/styles/tokens.css`)

```css
@import "tailwindcss";

@layer tokens {
  :root { color-scheme: light dark; }
  [data-theme="light"] { color-scheme: light; }
  [data-theme="dark"]  { color-scheme: dark; }

  :root {
    --canvas:       light-dark(oklch(0.975 0.004 85),  oklch(0.165 0.010 255));
    --surface:      light-dark(oklch(0.993 0.002 85),  oklch(0.205 0.012 255));
    --raised:       light-dark(oklch(1.000 0.000 0),   oklch(0.245 0.012 255));
    --well:         light-dark(oklch(0.952 0.006 250), oklch(0.135 0.010 255));
    --ink:          light-dark(oklch(0.200 0.012 255), oklch(0.955 0.004 85));
    --ink-2:        light-dark(oklch(0.430 0.012 255), oklch(0.860 0.010 255));
    --ink-3:        light-dark(oklch(0.520 0.010 255), oklch(0.760 0.010 255));
    --line-hair:    light-dark(oklch(0.885 0.006 255), oklch(0.300 0.012 255));
    --line-control: light-dark(oklch(0.620 0.010 255), oklch(0.520 0.012 255));
    --ring-hair:    light-dark(oklch(0.200 0.012 255 / 0.07), oklch(1 0 0 / 0.08));
    --signal-core:  light-dark(oklch(0.800 0.140 222), oklch(0.840 0.115 218));
    --signal-ink:   light-dark(oklch(0.500 0.125 245), oklch(0.840 0.115 218));
    --signal-wash:  light-dark(oklch(0.955 0.030 222), oklch(0.270 0.055 235));
    --on-signal:    light-dark(var(--ink), var(--well));

    /* shadcn/ui semantic bridge */
    --background: var(--canvas);        --foreground: var(--ink);
    --card: var(--surface);             --card-foreground: var(--ink);
    --popover: var(--raised);           --popover-foreground: var(--ink);
    --muted: var(--well);               --muted-foreground: var(--ink-2);
    --border: var(--line-hair);         --input: var(--line-control);
    --ring: var(--signal-ink);          --destructive: var(--garnet-ink);
    --primary: var(--ink);              --primary-foreground: var(--canvas);
    --accent: var(--signal-wash);       --accent-foreground: var(--ink);
  }

  @media (color-gamut: p3) {
    :root { --signal-core: light-dark(oklch(0.80 0.15 222), oklch(0.84 0.13 218)); }
  }

  /* Crafted browser chrome surfaces */
  ::selection { background: var(--signal-wash); color: var(--ink); }
  :root { caret-color: var(--signal-ink); accent-color: var(--signal-ink); scrollbar-color: var(--line-control) transparent; }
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
  --color-canvas: var(--canvas);           --color-surface: var(--surface);
  --color-raised: var(--raised);           --color-well: var(--well);
  --color-ink: var(--ink);                 --color-ink-2: var(--ink-2);
  --color-ink-3: var(--ink-3);             --color-line-hair: var(--line-hair);
  --color-line-control: var(--line-control);
  --color-signal-core: var(--signal-core); --color-signal-ink: var(--signal-ink);
  --color-signal-wash: var(--signal-wash); --color-on-signal: var(--on-signal);
}
```

---

## 4. The Cherenkov Protocol, Shape Grammar, Typography, Rhythm & Motion

### 4.1 The "Cherenkov Protocol" — Neon Light Blue Discipline
Neon Light Blue (`--signal-core` / `--signal-ink`) signals **value in motion / live / armed / focus** — and NOTHING else:
- **Exactly 5 Permitted Uses**:
  1. The single **live** execution node or marching edge.
  2. Keyboard `:focus-visible` ring (`2px solid var(--signal-ink)`, `3px` offset).
  3. The **armed "Sign & Execute" button** — lit ONLY while the simulation certificate (`SimulationCertificate` / `ExecutionId`) is fresh AND zero critical alerts exist. The moment the certificate expires or a critical anomaly fires, the neon vanishes instantly!
  4. The **"now"** marker on historical and execution timelines.
  5. Active selection (stroke only).
- **Hard Rationing Budget (Verified by Gate `B5` in `SPEC-11`)**:
  - `≤ 1` `[data-glow]` cluster per viewport besides `:focus-visible`.
  - `≤ 1.5%` of viewport pixels in neon hue (`H ∈ [205, 235]`, `C > 0.08`, `L > 0.70`) on Light; `≤ 2.5%` on Dark.
  - `≤ 1` pulsing element on screen (halo opacity `0.55 -> 1` over `2400ms`, pauses when tab is hidden, collapses to a static double ring under `prefers-reduced-motion`).
- **Authorized Glow Recipes (Always Y-Offset + Ink-Grade Stroke — Never Zero-Offset Halos)**:
  - Light: `box-shadow: 0 0 0 1.5px var(--signal-ink), 0 2px 10px -2px oklch(0.80 0.14 222 / 0.55);`
  - Dark: `box-shadow: 0 0 0 1px var(--signal-core), 0 2px 14px -2px oklch(0.84 0.115 218 / 0.45);`
  - "Highlighter" badge (`LIVE` / active step): `--on-signal` on `--signal-core` fill (**10.04:1 AAA** light / **12.65:1 AAA** dark).

### 4.2 Shape Grammar & Mandatory SVG Pattern Fills (Status = Shape First, Color Third)

IBM Carbon's **3-of-4 rule** is enforced universally: every status carries at least 3 of `{icon, shape, color, text label}`, and outlined vs. filled sets are NEVER mixed in one view.

| State | Glyph (`data-shape`) | Color Token | Semantics / Contract |
|---|---|---|---|
| Not started | `○` hollow circle | `--ink-3` | Pending DAG step |
| Queued / pending | `◌` dashed circle | `--ink-2` | Waiting on dependency |
| Live (simulating / executing) | `◉` ring + core | `--signal-*` | **The ONLY glowing state** |
| Awaiting approval / signature | `⏸` circle with bars | `--signal-ink` outline | MUST carry `data-agent-confirm` |
| Succeeded / simulated OK | `●` filled circle + `✓` | `--lagoon-ink` | Verified step |
| Included -> **Final / Sealed** | `●` + outer ring | `--lagoon-ink` | Two-level finality (e.g. L2 included vs finalized) |
| Caution | `▲` triangle + `!` | `--saffron-mark` + `--saffron-ink` outline | Slippage / elevated friction |
| Failed / reverted | `■` square + `×` | `--ember-ink` | Revert / execution error |
| **Critical anomaly / drain** | `⬣` octagon + `!` | `--garnet-*` + 6px hazard hatch | Blocks signing; Hazard Slab |
| Incomplete / unpriced | `◐` half-filled circle | `--ink-3` | `Unpriced` / `Incomplete` |
| Skipped / no-op | `⊘` circle with slash | `--ink-3` | Netted away / no-op |
| Bridge checkpoint | `◆` / `◇` / half-diamond | finalized / pending / attested | SBB Lyne cross-chain boundary |
| Atomic bundle | `⟦ ⟧` lock brackets | `--ink-2` | Encloses atomic Weiroll/Makina/Multicall3 ops |

**Mandatory SVG `<pattern>` Fills (`4–6px` period, always active in `CVD+` and value charts)**:
`Principal` = Slate solid · `NativeYield` = Lagoon solid · `IncentiveEmissions` = Lilac 45° stripes · `Costs (gas/fees/slippage)` = Ember horizontal lines · `Debt / Liability` = Ember-ink crosshatch **below zero axis** · `Inefficiency Gap` = `ink-3` 135° hatch · `Unpriced` = dotted outline, no fill · `Critical` = 6px Garnet 45° band on Hazard Slabs only.

### 4.3 Typography (`Geist Sans` + `Geist Mono` + Global Script Fallbacks)

- **Strict Font & Weight Governance**: ONLY **Geist Sans** and **Geist Mono** (Geist Pixel allowed at most once as brand wordmark; **Inter, Roboto, Arial, Open Sans, Helvetica are banned**). Weights strictly **`{400, 500, 600}`** (zero `700+`, zero `900`, zero italics in UI chrome). Calm `500` is the house display voice. `text-wrap: balance` on headings; `text-wrap: pretty` on prose (`max 68ch`).
- **Amounts vs. Identifiers**: Financial amounts use **Geist Sans** with `font-variant-numeric: tabular-nums lining-nums` + `data-ui-number` (NEVER Geist Mono as a costume!). **Geist Mono** is reserved strictly for HCL source, calldata, hex addresses, tx hashes, block numbers, and `11px` uppercase micro labels.

| Named Style | Size / Line | Weight | Tracking | Role |
|---|---|---|---|---|
| `display` | `40 / 48px` | `500` | `-0.03em` | Max ONE per view (e.g. Review Desk verdict amount) |
| `figure` | `32 / 40px` | `500 tnum` | `-0.02em` | KPI Mark/Exit pairs |
| `heading` | `24 / 32px` | `500` | `-0.015em` | Page **Two-Voice Header** |
| `heading-sm` | `20 / 28px` | `500` | `-0.01em` | Panel titles |
| `title` | `16 / 24px` | `500` | `-0.005em` | Card & Rail Map node titles |
| `title-sm` | `14 / 20px` | `500` | `0` | Sub-section labels inside panels |
| `body-lg` | `16 / 24px` | `400` | `0` | Safety explanations & prose (`max 68ch`) |
| `body` | `14 / 20px` | `400` | `0` | Default UI text |
| `body-sm` | `13 / 20px` | `400` | `0` | Dense data tables |
| `caption` | `12 / 16px` | `400` | `0` | Provenance, timestamps, metadata |
| `micro` | `11 / 16px Mono` | `500` | `+0.06em` UPPER | Group labels, column headers, legends, axes (**never above a heading**) |
| `code` | `13 / 20px Mono` | `400` | `0` | HCL source, calldata |
| `hash` | `12 / 16px Mono` | `400` | `0` | Checksummed addresses, tx hashes, block numbers |

#### Ironclad Financial Number Rules
- Right-aligned numeric columns with aligned decimal points (`±0.5px`); asset unit/ticker in its own left-aligned column in `--ink-3 caption`.
- Signed deltas ALWAYS carry explicit `+` or true Unicode minus **`−` (`U+2212`)** AND an arrow glyph.
- Precision tiers: base currency (`2` decimals when `≥ 1`, `4` sig figs `< 1`); token quantities (`6` sig figs, full precision on focus/copy); tiny values use subscript compression (`0.0₅42` with exact `aria-label`); never round non-zero to `0` (`<0.0001`).
- Unpriced values (`ValuationOutcome::Unpriced`) render **`—` + `unpriced` chip** (NEVER `0`!); totals render **`≥ X (N unpriced)`** with `◐`.
- Compact `K`/`M` notation is permitted ONLY in fleet overview tiles — **forbidden in Review, Plan Inspector, and Approval views**.
- Live numeric ticks maintain `stableBounds` (`≤ 1px` width delta) and trigger a subtle `600ms` `--signal-wash` fade — NEVER green/red flashes, NEVER count-up animations.

### 4.4 Layout Rhythm, App Shell & Hairline Elevation
- **Spacing Scale (`4px` base)**: `0 · 2 · 4 · 8 · 12 · 16 · 20 · 24 · 32 · 40 · 48 · 64 · 96` (intra-component multiples of `4`, inter-component multiples of `8`, sections `32/48/64`, space above heading `≥ 1.5×` space below).
- **Responsive Grid**: `≥ 1280px` 12 cols (`24px` gutter); `768–1279px` 8 cols (`16px` gutter); `< 768px` 4 cols (`16px` gutter); strict WCAG 1.4.10 reflow at `320px` (zero horizontal page scroll; tables scroll internally).
- **App Shell**: `48px` top bar housing the **Snapshot Pin** (`@ block 21,483,201 · Base · 12s ago` with a depleting freshness hairline); `56px` collapsible nav rail (`232px` expanded); resizable `320–560px` (`400px` default) right inspector; conditional `56px` bottom **Execution Dock** visible only while a plan is active.
- **Density Modes**: `Calm` (`44px` row), `Standard` (`36px` row), `Dense` (`28px` row). Interactive hit targets `≥ 24×24px` (WCAG 2.5.8), primary actions `36–40px` desktop / `44px` touch.
- **Concentric Radius Ladder**: `4px` (checkbox/inner chip) · `6px` (badge) · `8px` (buttons/inputs — Swiss precision; pills reserved strictly for status!) · `12px` (cards/DAG nodes) · **Mount: `16px` outer + `6px` inset -> `10px` inner** (`data-ui-radius` / `data-ui-radius-inner`).
- **Hairline Elevation**: `e0` flat · `e1` seated (`0 0 0 1px var(--ring-hair), 0 1px 1px oklch(0.2 0.01 255 / 0.05)`) · `e2` lifted (`+ 0 2px 4px -1px / 0.06, 0 8px 16px -4px / 0.08`) · `e3` floating (`0 0 0 1px var(--ring-hair), 0 12px 32px -8px / 0.16`). Dark mode elevates via lighter surface steps + `inset 0 1px 0 oklch(1 0 0 / 0.04)`. Zero background gradients except tokenized graph canvas edge-fade masks.

### 4.5 Six Abstract "Museum Geometry" Motifs
Every empty state, diagram, and structural cue derives from six Swiss constructive primitives: **Pearl** (state circle), **Rail** (`1.5px` 90°/45° metro flow line), **Lock Bracket** (`⟦ ⟧` atomic bundle), **Diamond** (`◆`/`◇` cross-chain checkpoint), **Strata** (layered horizontal bands for nested positions), and **Seal** (certified outer ring). Empty states compose these primitives quietly on alabaster with ONE neon pearl — zero mascots or 3D illustrations.

### 4.6 Motion Physics & The One Authored Moment ("The Seal")
- **Durations (`40ms` Lyne multiples)**: `instant 80ms` (press) · `quick 120ms` (hover/color) · `base 200ms` (popover/expand) · `deliberate 320ms` (panels/layout) · `narrative 480ms max` (graph relayout & The Seal).
- **Curves**: Enter/settle `--ease-enter: cubic-bezier(0.22, 1, 0.36, 1)`; move `--ease-move: cubic-bezier(0.65, 0, 0.35, 1)`; exit `--ease-exit: cubic-bezier(0.55, 0, 1, 0.45)` at `0.7×` duration; graph drag spring `≤ 2%` overshoot. Animate ONLY `transform`, `opacity`, `clip-path`, `mask` (NEVER `transition: all`).
- **The One Authored Moment — "The Seal"**: When `SimulationCertificate` (`ExecutionId`) is issued by local REVM, the plan's Mount ring draws itself clockwise in `--signal-ink` over `480ms` and settles into a static hairline with a sealed pearl (`●` + outer ring). Nothing else performs.
- **Reduced Motion**: Under `prefers-reduced-motion: reduce`, all transforms and pulses drop to `0ms` (leaving only `≤ 120ms` opacity fades; static double ring replaces pulse).

---

## 5. Next.js Application Architecture & Route Inventory

- **Stack (`apps/web`)**: Next.js 15/16 App Router, React 19, TypeScript 5.8 (`strict`, `noUncheckedIndexedAccess`), Tailwind CSS v4 (`@layer tokens` + `@theme inline`), Shadcn UI + Base UI primitives, generated `@hpm/api-client` (`openapi-fetch` + TanStack Query v5 + SSE/WS), `@xyflow/react` + `elkjs`, `echarts` / custom SVG, `@tanstack/react-table` v8 + `@tanstack/react-virtual` v3, CodeMirror 6, `next-intl`.
- **Minikube Runtime Networking**: Server-side `HPM_API_INTERNAL_URL` proxy (`/api/hpm/[...path]`) + `/api/runtime-config` eliminates build-time URL baking across local dev, `kubectl port-forward`, and Minikube Ingress (`09-cli-and-api.md` §4.1).
- **Global Lifecycle Strip (SBB Lyne Pearl Chain)**: Reused at the top of `/plan`, `/executions/[runId]`, and Review Desk:
  `Compile ● — Resolve @block ● — Lower (Weiroll) ● — Simulate ◉ — Certify ○ — Sign ○ — Submit ○ — Included ○ — Final ○`

| Route | View Blueprint | Core Responsibility |
|---|---|---|
| `/` & `/positions` | **The Ledger Wall** | Management-by-exception fleet view for 100s of positions, "Needs you" queue, Gap Map, virtualized Strata table. |
| `/positions/[id]` | **Strata** | Hybrid nested position tree-table (`WETH -> wstETH -> Aerodrome v2 LP / Beefy ERC-4626 wrapper -> Pendle`), Layer Ledger waterfall. |
| `/analytics/history` | **Historical Analytics Dashboard** | General arbitrary-address RPC-only equity curve (`onchain_mark_base` vs `swap_realizable_base`), period waterfall attribution, TWR/MWR, Strata timeline drilldown, CSV/JSON reconciliation export. |
| `/plan` | **The Score** + **The Rail Map** + **The Review Desk** | Split HCL Editor (`miette` spans) + Execution Flow DAG + Pre-Execution Safety Gate (`ExecutionId` signing). |
| `/executions/[runId]` | **Live Execution & Async Pearl Rail** | SSE real-time atomic bundle progress, cross-chain bridge `◆` arrival checkpoints, post-arrival fresh local REVM re-sim & Phase B re-approval. |
| `/settings` | **Preferences & System Health** | Theme (`light`/`dark`/`high-contrast`/`cvd-*`), `CVD+` toggle, Locale, Density, Base Currency, Async Strategy default, Policy Guard caps, eRPC & Indexer health. |

---

## 6. Five Philosophy-Grounded View Blueprints

Grounded in **Bertin / Cleveland–McGill** (aligned position & length beat area & hue), **Tufte** (data-ink & small multiples), **Shneiderman** (overview -> zoom/filter -> details on demand), **Beck's Tube map** (90°/45° topology), **Sugiyama / Purchase** (minimize edge crossings & bends), **Gestalt** (enclosure for atomic bundles, connectedness for dependencies), and **Munzner** (eyes beat memory). **Global rules**: every number opens a keyboard-accessible provenance popover (source, block, method, freshness); every graph has a synchronized list/table alternative; collapsed parents ALWAYS surface children's `▲` warnings and debt.

### 6.1 Pre-Execution Simulation & Safety Review: "The Review Desk" (`/plan` Safety Gate)
- **Layout**: Two-Voice Header (`"Ready to sign. Net +4,812.20 USDC realizable after 23.40 gas; 2 cautions to review."`) + sticky 4-column **Sign Rail** (`SimulationCertificate` sealed status, Net Exit, Mark, Gap, Gas, `Sign & Execute` armed with Cherenkov neon ring + `data-agent-confirm`).
- **Flow Ledger**: Aligned `SENT | Δ | RECEIVED` table of exact `SimulationReport.token_deltas` (zero K/M compact notation, single `base_currency`).
- **Ghost & Solid Dual Valuation (`DualValuation`)**:
  - `onchain_mark_base`: crisp **ghost outline bar** (`mark_outcome`).
  - `swap_realizable_base` (and `joint_realizable_base` toggle): **solid aligned bar** on the identical scale (`unwind_outcome`).
  - `inefficiency_gap_base` / `inefficiency_gap_bps`: `135°`-hatched gap bracket annotated by `InefficiencyStatus` (`Nominal | ElevatedFriction | HighIlliquidity | CriticalAnomalyOrTrap | Incomplete`).
  - When `unwind_outcome` is `Locked` or `NoExecutableRoute`, the solid bar displays **`"exit unavailable"`** (plus padlock/countdown or liquidity explanation) — **NEVER substituting `onchain_mark_base`!**
- **Proceeds Waterfall + Flow Tab Sankey**:
  - Primary verdict uses an aligned horizontal **Proceeds Waterfall** (`Gross -> −repay -> −protocol fees -> −price impact -> −gas [exec / Base L1 DA / operator / blob] -> Net`), showing predicted vs simulated vs realized ticks on a mini-scale.
  - Secondary **Flow** tab hosts the **Dual-Band In/Out Asset Sankey** (outer ghost ribbon = `onchain_mark_base`, inner solid ribbon = `swap_realizable_base`, downward Ember-patterned `"Leakage"` sink, max `12` nodes/column + `"+N more"`, hover path isolation).
- **Critical Anomaly ("Hazard Slab" — `AnomalyAlert` with `blocks_approval == true`)**:
  - Header flips immediately to: `"Do not sign. This bundle can move all 12.4 WETH (≈41,203 USDC) to 0x9f3c…7c21, which is not on your allowlist."`
  - Full-width `--garnet-wash` slab with a `2px --garnet-ink` border on **all four sides** (NEVER a left side-stripe!), `6px` Garnet 45° hazard band, `⬣` octagon, decoded call + state diff, counterfactual `"If signed, you lose..."`, and actions (`Remove step` / `Block address` / `Export unsigned`).
  - Sign button disables with `aria-describedby` explanation (Cherenkov neon vanishes!). Any explicit policy override requires typing the shown verification phrase with **paste allowed** (WCAG 3.3.8 — never a cognitive memory test!). Never toast-only, never auto-dismissing.
- **Certificate Expiry**: Non-flashing depleting hairline showing absolute time + remaining time (`@21,483,201 · expires 14:32:10 (00:42)`). At `T−20s`, displays calm caution + 1-key `Re-simulate` shortcut (WCAG 2.2.1); on expiry Sign disables and `Re-simulate` becomes primary.

### 6.2 Execution Flow DAG: "The Rail Map"
- **Layout**: Sugiyama / `elkjs` layered layout with **horizontal swimlanes per chain**, 90°/45° rails on a `16px` dot grid (7% ink, edge-faded), node gap `≥ 24px`, rank gap `≥ 32px`.
- **Node Anatomy**: `240px` mini-Mount (`radius 12px`), top-left status pearl, header `Verb · Protocol`, recessed well holding `in -> out` slots with base values, and a shaped stage chip (`CONST`, `SNAP`, `TX`, `RCPT` matching `SPEC-01` closed availability).
- **Edge & Bundle Grammar**: `1.5px` solid for `Transaction<T>` data bindings (with port label), `1px` dotted for ordering-only, junction pearl `×N` for merged/pooled swaps (`OptimizationSummary`), `⟦ ⟧` Lock Bracket enclosure (`ATOMIC · WEIROLL · 7 OPS` / `ATOMIC · MAKINA`), dashed receipt barrier (`receipt barrier: replan`), and cross-chain edges crossing swimlanes via SBB Lyne `◆/◇` checkpoints showing both **`parallel_pre_async`** (DEFAULT: Chain A + independent Chain B atomics active together in Wave 0) and **`sequential_source_first`** (ALTERNATIVE: all Chain B bundles gated behind the `◆` bridge boundary) with scheduled (bold) vs actual (muted) times.
- **3-Tier Semantic Zoom**: `< 0.5` metro pearls on rails (text `< 11px` hidden, NEVER shrunk); `0.5–0.9` verb + amounts; `> 0.9` full slots. Hovering an edge highlights its full value path and dims non-path elements to `30%`.
- **Stability & Keyboard**: Status updates move `0` nodes (`> 1px`); adding one node moves `≤ 10%` of nodes. Exposed as `role="tree"` (`Arrow` keys in topological order, `[`/`]` change chain swimlane, `Enter` open inspector, button/keyboard pan-zoom alternatives per WCAG 2.5.7, synchronized `"Steps"` table tab).

### 6.3 Nested Position Tree: "Strata"
- Hybrid tree-table visualizing arbitrary nested stacks with exact EVM token-standard fidelity (e.g., `WETH (L0) -> wstETH (L1) -> Aerodrome v2 fungible LP or Beefy ERC-4626 wrapper vault over Aerodrome Slipstream NFT (L2) -> Pendle PT/YT/SY (L3)`).
- Left outline uses `1px` depth rails (`16px` indent, max `6` visible levels + breadcrumb drill-in); right numeric columns display `Qty · onchain_mark_base · swap_realizable_base · inefficiency_gap_bps · principal_base · accrued_yield_base · incentives_base · fees_base · Debt · Freshness`.
- **Claim-Graph Anti-Double-Counting (`is_look_through_only`)**: Owned outermost claim rows render in solid `--ink` and are the ONLY rows summed into `∑` (`"owned claims only"` footer). Decomposed look-through exposure layers (`is_look_through_only = true`) render in `--ink-3` with dotted rails and an `"≈ exposure"` tag — never summed twice!
- **Inline 120px Strata Bar**: `Principal`, `NativeYield` + `SwapFees`, and `IncentiveEmissions` stack right of a zero tick; `FeesPaid` (`ProtocolFeesPaid` + `GasFeesPaid` + `BorrowInterestPaid`) and `Debt` crosshatch left of the zero tick. Collapsed parents retain child `▲` and debt badges.
- **Inspector "Layer Ledger"**: Vertical attribution waterfall tracing `PnL = NAV_end − NAV_start − net external contributions` across all `8` `YieldComponentKind` buckets (`SPEC-04` §2.2), plus maturity/lock calendar glyphs with absolute dates.

### 6.4 Fleet Analytics (100s of Positions) & Historical Analytics Dashboard: "The Ledger Wall"
1. **Management by Exception (`/positions`)**:
   - **Two-Voice Header** (`"Portfolio 4.21M USDC realizable. Mark 4.29M; the 1.9% gap is concentrated in 3 Pendle positions."`).
   - **KPI Strip (Max 4 Figures)**: Net Realizable, Mark-to-Exit Gap, Yield Run-Rate (with method + window), Minimum Health Factor / Positions at Risk — every tile carries a Mark/Exit pair, 7d signed delta, and freshness pin.
   - **"Needs you" Exception Queue**: 7 rows surfacing risk-mandate breaches, stale prices, anomalies, maturities `< 7d`, and unclaimed incentives above threshold.
   - **Virtualized Table (`@tanstack/react-virtual`, 1,000-row smooth scroll)**: Group by chain/protocol/strategy/owner with aggregate headers; sticky header + first column; Valuation/Yield/Risk presets; inline **Strata Bars** (zero decorative sparklines!); batched `2s` updates (`≤ 1` wash flash/cell/10s); `/` command filter (`protocol:pendle gap>1% chain:base`); side-by-side compare up to 4 positions.
   - **Analytic Mounts with Museum Label Captions**: **Gap Map** (`x = log size`, `y = inefficiency_gap_bps`, shape = protocol archetype, outliers directly labeled), Look-Through Exposure bar, and chain small multiples.
2. **Historical Analytics Dashboard (`/analytics/history` — Generalized RPC-Only & Held-Out Benchmark Ready)**:
   - **General Address Bar**: Accepts ANY arbitrary EIP-55 EVM address (zero hardcoded presets or special-casing for the 3 held-out validation addresses `0x28e05904f9508eada06207dab8841420e6aa6e45`, `0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4`, `0x583fd6d3006cb29031b728c7737eefd7d1cde2e9`), time/block window, cadence (`1h/6h/1d`), base currency, and SSE archive backfill Pearl Chain progress.
   - **Dual-Valuation Equity Curve**: Single-axis Tufte line chart plotting `onchain_mark_base` as a **dashed ghost line** and `swap_realizable_base` as a **solid line**, with `135°`-hatched gap shading and a **TWR / MWR toggle** explicitly naming the active methodology in the Museum Label caption.
   - **Period Attribution Waterfall (Never Stacked Areas!)**: Clean period-by-period waterfall separating `Principal`, `NativeYield`, `SwapFees`, `IncentiveEmissions`, `BorrowInterestPaid`, `ProtocolFeesPaid`, `GasFeesPaid`, and `PriceMoveAndIl` (`YieldComponentKind`).
   - **Synchronized Strata Timeline Drilldown**: Hovering/pinning any checkpoint updates the adjacent Strata nested tree to that exact historical `block_number` / `block_hash`.
   - **External-Tooling Reconciliation Table & Export**: Displays side-by-side checkpoint table with tolerance-band delta column and 1-click export of deterministic RFC 4180 CSV or JSON (`HistoricalAnalyticsExport`, identical schema to `hpm analyze --reconcile-export`).

### 6.5 HCL Live Plan Inspector: "The Score" (`/plan`)
- Split workspace: left CodeMirror 6 HCL source (`code` style, restrained color + weight syntax: keywords `--ink-2 500`, strings `--lagoon-ink`, numbers `--signal-ink`, comments `--ink-3`); right tabs (**Graph** mini Rail Map, **Stages** 4-column `Const` / `Snapshot` / `InTx` / `AfterReceipt` board with crossing arrows, **Effects** approvals/transfers/debt, **Diagnostics** `miette`-style cards listing all independent `E0xxx..E8xxx` errors + 1-click `Remediation` quick-fixes).
- **Two-Way Linking**: Hovering a Rail Map node highlights its exact HCL `SourceSpan` (`--signal-wash` + `2px --signal-ink` underline) and vice versa. Error spans get a wavy `--ember-ink` underline + `■` gutter mark; warnings get a dotted `--saffron-ink` underline + `▲` gutter mark.
- **Agent-Proposed Edits**: Use AffectUI/Panelo `data-agent-confirm` approval cards stating exact consequence (`"Plan wants to add approve(spender, 2^256-1). This grants unlimited allowance."` with **Review** and **Decline**).

---

## 7. Global Internationalization (i18n), Script Fallbacks & RTL Readiness

- **Swiss Quadrilingual Baseline + Global Locales**: `en-US`, `de-CH`, `fr-CH`, `it-CH`, `ja`, `zh-Hans`, `ar`, `he` via `next-intl` + ICU MessageFormat (including Arabic's 6 plural forms; zero literal JSX strings).
- **Formatting**: 100% `Intl.NumberFormat` / `Intl.DateTimeFormat` (`de-CH` grouping `’` `U+2019`; `fr-CH` narrow NBSP `U+202F`; never hand-concatenated currency symbols).
- **Mandatory Non-Latin Script Fallbacks**: Because Geist covers Latin + Cyrillic only (NO CJK, Arabic, Hebrew, Thai, Devanagari), bundle self-hosted `Noto Sans {JP, SC, TC, KR, Arabic, Hebrew, Thai, Devanagari}` via `:lang()` + `unicode-range` subsets; apply `+0.1` line-height for CJK/Arabic; enforce **`letter-spacing: 0` for Arabic and CJK** (tracking breaks Arabic joining); restrict uppercase micro-label transform strictly to Latin/Greek/Cyrillic.
- **Full RTL (`dir="rtl"`)**: Logical CSS properties ONLY (`ms-*`, `me-*`, `ps-*`, `pe-*`, `start-*`, `end-*`, `border-s`, `text-start`; physical sides banned by stylelint). Horizontal timelines and In -> Out Flow Ledger mirror in RTL, while EVM addresses, signed numbers, tx hashes, and HCL code remain isolated in `<bdi dir="ltr">`.

---

## 8. WCAG 2.2 AA/AAA Accessibility Contract

| Criterion | Target | Concrete Implementation |
|---|---|---|
| **1.4.1 Use of Color** | A (Blocker) | Carbon 3-of-4 rule + 13-state shape grammar + 8 SVG `<pattern>` fills + `CVD+` mode (`ΔL ≥ 0.20` surviving achromatopsia). |
| **1.4.3 / 1.4.6 Contrast & APCA** | **AA+ / AAA** | Body `≥ 4.5:1` (`APCA Lc ≥ 75`); decision-critical amounts/verdict/Sign rail **`≥ 7.0:1` AAA** (`APCA Lc ≥ 90`); metadata `≥ 5.1:1` (`APCA Lc ≥ 60`); non-text controls & marks `≥ 3.0:1`. |
| **1.4.10 / 1.4.12 Reflow & Spacing** | AA | Zero horizontal page scroll at `320px` width; zero overlap/clipping under 200%/400% zoom and WCAG 1.4.12 text-spacing overrides. |
| **2.2.1 Timing Adjustable** | A | Certificate expiry shows absolute + remaining time (never flashing), warns at `T−20s`, and offers 1-key `Re-simulate`. |
| **2.4.11 / 2.4.13 Focus Appearance** | AAA | `2px solid var(--signal-ink)` (`3px` offset, `≥ 3:1` surroundings); sticky bars and Execution Dock NEVER obscure focused elements (`scroll-margin-block: 72px`). |
| **2.5.7 / 2.5.8 Dragging & Targets** | AA | Every DAG pan/zoom/drag has keyboard/button alternatives; all hit targets `≥ 24×24px`, primary actions `≥ 36px` desktop / `44px` touch. |
| **3.3.8 Accessible Authentication** | AA | Hazard Slab typed-phrase override ALWAYS allows clipboard paste (never a cognitive-memory gate). |
| **4.1.2 / 4.1.3 Screen Readers & Forced Colors** | AA | Synchronized `role="tree"` / table alternatives for graphs; polite `aria-live` throttled `≤ 1 / 5s`; `role="alert"` once for critical anomalies; `@media (forced-colors: active)` preserves `currentColor` icons, patterns, and focus. |
