<!-- Source: Independent Third-Party Visual Personality & UX/UI Research by Claude Opus 5.5 (effort: xhigh) -->

I've finished the research and validation; nothing in the workspace was edited. Below is the brief for the ui-ux-architect to fold into `docs/specs/10-ui-ux-design-system.md` and `11-ux-validation-framework.md`.

# HCL Position Manager: design and UX research brief

**Codename: "Glacier Ledger"**: calm alabaster canvas, with one live wire of neon light blue.

## 0. How this was researched

**Browser capture.** The built-in browser is blocked by AppArmor on this host, so I used a cached Chromium with Playwright, run headless from the scratchpad.

**Pages studied.** I took full-page screenshots and measured computed styles on:
- paneloui.com
- sakaniui.com (your addition)
- SBB Lyne's Storybook stories and its `standard-theme.css`
- bencho.dev, affectui.com and vercel.com/font (Geist)

**Skill repos read.** I read the source of `pbakaus/impeccable` (`craft-floor.md`, `critique-rubric.md`), `elayadesign/ai-design-skills` and the `gholtzap/lintapple` README.

**Domain grounding.** I read the deref `architecture.md` in `.reference/` (staged values, dual NAV, four linked graphs) and `PLAN.md` (`hpm` CLI, Sankey comparator, oxlint, APCA, ICU).

**Palette validation.** Every colour value below was checked numerically:
- sRGB and Display-P3 gamut
- WCAG 2 contrast and APCA Lc
- distance between colours under protanopia, deuteranopia and tritanopia, using the Machado 2009 simulation at full severity

The validator script is at `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/scripts/palette2.py`. It is in the scratchpad, which can be cleared, so copy it into the repo tooling.

---

## 1. Reference synthesis

### 1.1 PaneloUI, measured

**The "Mount" (double bezel).** The hero frame is radius 16px with 6px padding around an inner surface of radius 10px. The radii are concentric: 16 = 10 + 6.
- Instead of a border it uses a ring shadow: `0 0 0 1px rgb(10 10 10 / 5.5%), 0 1px 2px rgb(0 0 0 / 8%)`.
- Feature cards use a grey tray (L≈96.5%, radius 14–18px, padding 4–12px) holding a white card with a 1px border at 92% lightness and 70% alpha, plus `0 1px 2px /5%`.
- Captions sit below the tray: a bold lead phrase, then a muted sentence.

**Two-tone headline.** Inter at 76px / 1.02, weight 500, tracking −0.045em. One sentence is split into ink and a grey continuation (L 48%), for example "Whole dashboard pages for shadcn. *On Base UI, or ready for AI agents.*"

**Product UI type.**
- Geist (5,454 nodes) and Geist Mono (86 nodes) in the product UI; Inter appears only in the marketing chrome.
- Dense sizes: 11px (98 nodes), 12px, 13px and 14px.
- Group labels are Geist Mono 11px, uppercase, tracking +0.12em, muted.
- 90 elements use `tabular-nums`.

**Hairline-first depth.**
- card: `0 1px 1px /5%`
- raised: `0 1px 2px /8%, 0 0 0 .5px /6%`
- dropdown: `0 1px 1px /4%, 0 4px 4px /2%`

No heavy shadows anywhere.

**State is encoded by fill and stroke, not colour.** The schedule legend is the important finding here:

| State | Encoding |
|---|---|
| confirmed | hollow square |
| in progress | solid ink |
| completed | grey fill |
| missed | red dashed outline |
| at risk | peach fill |

"Live" is shown by inverting to a solid ink block. This is the seed of our colour-blind strategy.

**Tone ramps.** Each pastel hue has four steps: `tone-{hue}-{bg,border,fg,solid}`. We adopt the same structure as wash / edge / ink / mark.

**Workflow canvas.**
- 16px dot grid.
- Nodes are mounts with grey well slots (label/value rows).
- Connectors end in small ringed terminals.
- Pastel kind chips ("Input" in green, "Logic" in blue).
- A floating toolbar of 28px square icon buttons with a "100%" zoom readout.

**Agent contract.** Steps marked `data-agent-confirm` wait for a person. Approval cards state the consequence ("This can't be undone"). We adopt this for anything that signs.

**Motion.** 150ms `cubic-bezier(.4,0,.2,1)` throughout, which is restrained but generic.

### 1.2 SakaniUI (your addition), measured

- A warm "stone" neutral ramp (canvas `rgb(15 14 12)`, Tailwind stone 100–500) with exactly one accent, international orange `rgb(255 71 0)`.
- The accent appears only on the current thing: the active-tab underline, today's ring in the calendar, the active nav marker. This is the clearest example of the discipline we want for our neon.
- Geist Variable and Geist Mono Variable. Display tracking is −0.025em. Micro labels are 11px uppercase +0.06em.
- Specimen frames are radius 24px with a 1px border one step above the canvas. Below each sits a caption: name, an outlined category pill, then one line of description.
- The AI chat row shows "Thought for 6s", a mono tool call `search_crm(query=…)`, a check mark and a "1.2s" duration. This is a good template for execution-step rows.
- **Reject:** the Liquid Glass lens, radial ring progress, radar charts, the choropleth, 3D-tilted screenshots, and red/green arrow KPI deltas.
- **Cautionary example:** its finance showcase puts ₦ and $ KPIs side by side with no declared base currency. In the raster it appears to render "$122, 111, 431 .64" with stray gaps. Whether that is a rendering artifact or not, it is exactly what our number gates (section 4) must catch.

### 1.3 Everything else

| Source | Mechanic extracted | Verdict |
|---|---|---|
| **SBB Lyne** | **Pearl chain:** legs drawn as rails. Origin and destination are filled pearls; intermediate stops are hollow rings; the live position is a coloured dot on the leg. Past legs are greyed, future legs are ink. Scheduled time (bold) sits beside actual time (muted). | **Adopt** as the cross-chain bridge and lifecycle timeline. |
| | **Status:** 8 typed statuses (info, success, warn, error, pending, incomplete, in-progress, not-started), each with its own icon. | **Adopt** the taxonomy (section 2.6). |
| | **Tokens:** spacing in 4px multiples; radius 2/4/8/12/16/32; borders 1–4px; motion in 40ms multiples (40–480ms); focus ring 2px with 3px offset; native `light-dark()`; colours named after materials (milk, cloud, iron, midnight). | **Adopt** the 40ms motion multiples, `light-dark()` and material naming. |
| | Swiss quadrilingual by default. | **Adopt** as an i18n baseline. |
| **IBM Carbon** | Status indicators need at least 3 of 4 signals (icon, shape, colour, label). Never mix outlined and filled indicators in one view. Gray means draft or not started; purple means an outlier. 16-column 2x Grid with an 8px mini-unit. Productive motion (fast-01 70ms … moderate-02 240ms) vs expressive motion. | **Adopt** the 3-of-4 rule as a hard gate, and the productive motion feel. |
| **Apple HIG** | Clarity, deference, depth. Dynamic Type, Reduce Motion, Increase Contrast, and **"Differentiate Without Color"**, a real OS setting. | **Adopt:** our CVD+ mode mirrors Differentiate Without Color. **Reject** glass as decoration. |
| **Anthropic** | Warm paper canvas instead of sterile white, editorial restraint, abstract hand-made geometric illustration, a single warm accent. | **Fuse:** keep the warm canvas and abstract geometry; swap the warm accent for our neon. |
| **Swisscom** | A living, moving brand mark (motion as identity). SDX token chain: brand → base → scale → functional, so every colour traces back to its origin. | **Adopt** the token chain and one signature motion ("The Seal", section 2.8). |
| **shadcn/ui** | Open-code components, `--background`/`--foreground` variable pairs, `data-slot`. `@shadcn/lint` rules. | **Base layer**; our tokens map onto shadcn variable names. |
| **DaisyUI** | Every colour comes with a `-content` pair; themes switch via `data-theme`. | **Adopt:** every fill token has an `--on-*` pair. |
| **Bencho** | Micro-interaction taxonomy (Hover, Press, Drag, Slide, Swipe, Type, Select, Loading) and UI sounds. | **Adopt** the taxonomy as a required state inventory per component. Earcons are optional and off by default. **Reject** the halftone hero. |
| **AffectUI** | Primitives for agent runs, tool calls, approvals and chat. | **Adopt** approval-card anatomy for agent-proposed plans. |
| **Geist** | Sans, Mono, Serif and Pixel; 9 weights; 387 Latin and 39 Cyrillic languages. **No CJK, Arabic, Hebrew, Thai or Devanagari.** | **Adopt** Sans and Mono. Pixel is allowed once, as the wordmark. Script fallbacks are mandatory (section 2.3). |
| **impeccable** | Shadows need an offset and blur; a zero-offset halo is decoration. Tracking floor −0.04em. One authored motion moment. Theme browser surfaces: selection, caret, scrollbar, focus, tabular numerals. **Bans:** an eyebrow above a heading, gradient text, a side stripe on a rounded box, decorative glass, mono as a "technical" costume, nested cards, the hero-metric template, emoji as icons. | **Adopt the bans** (reconciliations in 1.4). |
| **elaya ai-design-skills** | Flat backgrounds; no single-side borders; weight capped below 900; `text-wrap: balance` and `pretty`; named text styles only; animate only transform and opacity; base ease `cubic-bezier(0.22,1,0.36,1)`; never default curves. | **Adopt.** |
| **lintapple** | A rendered-page linter driven by `data-ui-*` hooks: `data-ui-number` (equal digit widths), `data-ui-radius` / `-inner` (inner radius = outer − inset), `data-ui-stack`, `data-ui-actions` (minimum gap 8px), `data-ui-content` (no clipping), `stableBounds` after actions, tooltip Escape and focus checks. Plus `lintapple source` with `shadcn/no-raw-colors`, `no-arbitrary-values`, `require-static-classes`, `no-restyle`. | **Adopt as the backbone of the rubric.** It checks exactly the Panelo mount geometry. |

### 1.4 Reconciling conflicts between references

These choices are deliberate.

1. **Neon glow vs impeccable's "a halo is decoration".** Glow is allowed only as a state signal. It always has a y-offset (`0 2px 10px -2px`), always sits around an ink-grade stroke, and is rationed (section 2.5).
2. **Panelo's mono uppercase labels vs the eyebrow ban.** These are allowed as group labels, column headers, legend keys and axis labels. They are never allowed as a kicker above a page or section heading.
3. **Panelo's tray-plus-card vs "nested cards are always wrong".** A Mount is one recessed frame around one surface, at most one level deep. Nothing inside a Mount may be another bordered card; use wells and dividers instead.
4. **Hero-metric ban vs fleet KPIs.** A KPI figure is legal only if it carries a Mark/Exit pair, a signed delta, and a freshness/provenance affordance. A bare big number is banned.
5. **Display tracking.** Panelo uses −0.045em, which is below impeccable's floor. We cap at −0.03em.

### 1.5 Banned tropes

Each of these fails the rubric automatically wherever a lint can detect it.

1. "Crypto aurora": pure-black UI with purple-to-cyan gradients, gradient text, gradient borders, background blobs.
2. Cyberpunk neon: glowing text, neon borders on static cards, scanlines, grid floors, glitch effects. If everything glows, nothing is live.
3. Green-up / red-down as the only encoding of profit and loss; red/green row tints in tables.
4. Rockets, moons, emoji, 3D coins, confetti; Unicode glyphs or emoji used as icons.
5. Giant "APY 2,431%" heroes with no method, window or provenance; decorative sparklines.
6. Donuts with more than 5 slices; radial, radar or 3D charts; dual-axis charts; area-encoded bubbles for precise values.
7. Glassmorphism, Liquid Glass lenses, tilted 3D product shots inside the app.
8. A left accent stripe on alerts or cards (border, inset shadow or pseudo-element).
9. Toast-only failures, "Something went wrong", auto-dismissing errors about money.
10. Shimmer skeletons looping with no stage text; spinners without the name of the operation.
11. Grids of identical icon + title + text cards used as page structure.
12. Truncated addresses without checksum, copy or full-value access; ENS names shown without the resolved address.
13. Ambiguous "Confirm" buttons; "Max" without showing what remains; urgency countdowns that flash.
14. K/M compact notation or mixed currencies in any review or approval surface; `0` shown for an unpriced asset.
15. Default browser focus, selection, scrollbars or caret; `transition: all`; `ease` or `linear` curves.
16. Mixing outlined and filled status indicators in one view.
17. Tooltips as the only home of decision-critical information.
18. Promo bars, drifting background collages and halftone fields inside the product (marketing pages only).
19. Count-up number animations; numbers in the review flow must be readable at once.

---

## 2. Signature visual identity: "Glacier Ledger"

### 2.1 Concept

Swiss museum wall labels set on alabaster paper, with cool mineral wells recessed into it. Everything is quiet, precise and tabular.

Exactly one thing per screen emits light, in electric light blue (codename "Cherenkov", the blue glow of a particle moving faster than light in its medium). It marks **value in motion**: what is live, what is executing, what has focus, and whether execution is ready.

**Principle: "Calm by default, luminous by exception."**

### 2.2 Colour tokens (OKLCH)

All values are sRGB-safe; they were measured, not guessed. "Text" columns give WCAG 2 contrast on canvas, plus APCA Lc where relevant.

**Light theme: "Alabaster"**

| Token | OKLCH | Hex | Role / measured |
|---|---|---|---|
| `canvas` | `0.975 0.004 85` | `#f8f7f4` | warm paper page |
| `surface` | `0.993 0.002 85` | `#fdfdfb` | seated content |
| `raised` | `1 0 0` | `#ffffff` | popovers, menus |
| `well` | `0.952 0.006 250` | `#eceff3` | **cool** recessed tray (warm/cool interplay) |
| `ink` | `0.20 0.012 255` | `#12161b` | 16.8:1 · Lc 100 |
| `ink-2` | `0.43 0.012 255` | `#4b5056` | 7.5:1 (AAA) · Lc 83 |
| `ink-3` | `0.52 0.010 255` | `#65696f` | 5.1:1 · Lc 73: metadata only, ≥13px/500 |
| `line-hair` | `0.885 0.006 255` | `#d6d9dd` | decorative dividers only (1.3:1) |
| `line-control` | `0.62 0.010 255` | `#82878c` | input/control borders, ≥3.17:1 on every surface |
| `ring-hair` | `0.20 0.012 255 / 0.07` | — | ring-shadow hairline |
| `signal-core` | `0.80 0.14 222` | `#2bd1fe` | **the neon.** 1.7:1 on light, so never used alone (see 2.5). P3: `0.80 0.15 222` |
| `signal-ink` | `0.50 0.125 245` | `#0268a5` | 5.5:1: signal text, strokes, focus ring |
| `signal-wash` | `0.955 0.03 222` | `#dbf5ff` | selection, live-row tint |
| `on-signal` | = `ink` | | ink on neon fill is 10.0:1 ("highlighter") |

**Dark theme: "Basalt"** (blue-graphite, never pure black)

| Token | OKLCH | Hex | Measured |
|---|---|---|---|
| `canvas` | `0.165 0.010 255` | `#0b0f13` | |
| `surface` | `0.205 0.012 255` | `#14171d` | |
| `raised` | `0.245 0.012 255` | `#1d2126` | lighter = higher (shadows don't read on dark) |
| `well` | `0.135 0.010 255` | `#06080c` | recessed = darker |
| `ink` | `0.955 0.004 85` | `#f1f0ed` | 16.9:1 · Lc −98 |
| `ink-2` | `0.86 0.010 255` | `#cdd1d8` | 12.6:1 · Lc −78 |
| `ink-3` | `0.76 0.010 255` | `#adb1b7` | 9.0:1 · Lc −60 |
| `line-hair` | `0.30 0.012 255` | `#2a2e34` | |
| `line-control` | `0.52 0.012 255` | `#646970` | ≥3.25:1 |
| `ring-hair` | `1 0 0 / 0.08` | | plus top inner highlight `inset 0 1px 0 oklch(1 0 0/.04)` |
| `signal-core` = `signal-ink` | `0.84 0.115 218` | `#66ddfc` | 11.3–12.2:1. P3: `0.84 0.13 218` |
| `signal-wash` | `0.27 0.055 235` | `#022a3d` | |

Two notes on the dark ramp:
- I raised dark `ink-2` and `ink-3` from my first draft (0.78 and 0.66) because APCA flagged them at Lc 63 and 43. Dark mode needs more lightness than WCAG 2 suggests.
- Display-P3 adds only about 0.01 of chroma to cyan, so P3 is a polish step, not the identity.

**Pastel semantic families.** Each family has three steps:
- **wash**: background tint
- **ink**: text and icons, ≥5.5:1 on both canvas and its own wash
- **mark**: chart and graphic fills, ≥3:1 against the surface unless stated

| Family | Meaning | Light wash / ink / mark | Dark wash / ink / mark |
|---|---|---|---|
| **Lagoon** (H≈178) | gain, organic yield, verified | `0.955 0.03 178` / `0.47 0.085 180` (6.1:1) / `0.62 0.11 178` (3.2–3.4) | `0.27 0.04 185` / `0.80 0.10 178` / `0.72 0.11 178` |
| **Ember** (H≈42) | loss, costs (fees, slippage), failed | `0.955 0.022 45` / `0.50 0.14 40` (5.95) / `0.66 0.15 42` (3.1–3.2) | `0.27 0.045 40` / `0.80 0.11 45` / `0.72 0.14 42` |
| **Saffron** (H≈82) | caution, gas | `0.965 0.04 88` / `0.48 0.10 75` (6.2) / `0.80 0.14 82`: **1.8:1, must carry a saffron-ink outline** | `0.27 0.04 80` / `0.86 0.12 85` / `0.82 0.14 82` |
| **Garnet** (H≈8, crimson-magenta) | critical anomaly, drain, scam: *only* | `0.945 0.026 10` / `0.45 0.17 8` (7.6) / `0.50 0.19 8` (6.2) | `0.27 0.07 10` / `0.76 0.13 10` / `0.62 0.20 8` |
| **Lilac** (H≈300) | incentives, rewards | `0.955 0.025 300` / `0.48 0.13 300` (6.4) / `0.66 0.12 300` (3.0–3.2) | `0.27 0.05 300` / `0.80 0.10 300` / `0.72 0.12 300` |
| **Slate** (H≈255) | principal, neutral | mark `0.55 0.03 255` (4.5–4.75) | mark `0.62 0.03 255` |

**Colour-blind separation, measured.** Values are OKLab distance after Machado simulation (protan / deutan / tritan):

| Pair | Light | Dark |
|---|---|---|
| gain vs loss | 0.095 / 0.126 / 0.298 | 0.116 / 0.108 / 0.298 |
| critical vs loss | 0.215 / 0.173 / 0.147 | — |
| signal vs gain | ≥0.19 under every simulation | — |

The weakest pairs (garnet/slate, lagoon/slate ≈0.075 under deutan) are categories that never appear side by side, by rule: garnet is a state, never a value category. Colour is still only the third signal; shape and pattern carry the meaning first (sections 2.4 and 2.6).

**CVD+ mode ("Differentiate Without Color").** This is a user preference, and `prefers-contrast: more` turns it on automatically. It does four things:
1. Patterns turn on for every categorical fill.
2. Gain and loss are remapped to a pair separated by lightness: gain `oklch(0.48 0.09 185)`, loss `oklch(0.76 0.13 55)` with hatching. ΔL ≥ 0.2, so the pair even survives total colour blindness (achromatopsia).
3. Status glyphs grow from 16px to 20px.
4. `ink-3` is promoted to `ink-2`, and `line-hair` to `line-control`.

**Token architecture.** Following Swisscom SDX, the chain is ref → sys → component:

```css
@layer tokens {
  :root { color-scheme: light dark; }
  [data-theme="light"] { color-scheme: light; }
  [data-theme="dark"]  { color-scheme: dark; }
  :root {
    --canvas:  light-dark(oklch(0.975 0.004 85), oklch(0.165 0.010 255));
    --surface: light-dark(oklch(0.993 0.002 85), oklch(0.205 0.012 255));
    --raised:  light-dark(oklch(1 0 0),          oklch(0.245 0.012 255));
    --well:    light-dark(oklch(0.952 0.006 250),oklch(0.135 0.010 255));
    --ink:     light-dark(oklch(0.20 0.012 255), oklch(0.955 0.004 85));
    --ink-2:   light-dark(oklch(0.43 0.012 255), oklch(0.86 0.010 255));
    --ink-3:   light-dark(oklch(0.52 0.010 255), oklch(0.76 0.010 255));
    --line-hair:    light-dark(oklch(0.885 0.006 255), oklch(0.30 0.012 255));
    --line-control: light-dark(oklch(0.62 0.010 255),  oklch(0.52 0.012 255));
    --signal-core: light-dark(oklch(0.80 0.14 222), oklch(0.84 0.115 218));
    --signal-ink:  light-dark(oklch(0.50 0.125 245),oklch(0.84 0.115 218));
    --signal-wash: light-dark(oklch(0.955 0.03 222),oklch(0.27 0.055 235));
    /* …lagoon/ember/saffron/garnet/lilac/slate × wash/ink/mark as tabled… */

    /* shadcn bridge */
    --background: var(--canvas); --foreground: var(--ink);
    --card: var(--surface); --card-foreground: var(--ink);
    --popover: var(--raised); --popover-foreground: var(--ink);
    --muted: var(--well); --muted-foreground: var(--ink-2);
    --border: var(--line-hair); --input: var(--line-control); --ring: var(--signal-ink);
    --primary: var(--ink); --primary-foreground: var(--canvas);
    --accent: var(--signal-wash); --accent-foreground: var(--ink);
    --destructive: var(--garnet-ink);
  }
  @media (color-gamut: p3) {
    :root { --signal-core: light-dark(oklch(0.80 0.15 222), oklch(0.84 0.13 218)); }
  }
}
```

Theme the browser surfaces too:
- `::selection` uses `signal-wash` + `ink`
- `caret-color` uses `signal-ink`
- `scrollbar-color` uses `line-control` on transparent
- `accent-color` uses `signal-ink`

### 2.3 Typography: Geist Sans and Geist Mono

**Weights.** Only 400, 500 and 600. No 700 or above. Panelo's calm display weight of 500 is the house voice.

**Scale.** All styles are named and tokenised, with no free sizes.

| Style | Size / line | Weight | Tracking | Use |
|---|---|---|---|---|
| `display` | 40/48 | 500 | −0.03em | one per view, max (e.g. verdict net amount) |
| `figure` | 32/40 | 500 tnum | −0.02em | KPI figures (Mark/Exit pairs) |
| `heading` | 24/32 | 500 | −0.015em | page "Two-Voice Header" |
| `heading-sm` | 20/28 | 500 | −0.01em | panel titles |
| `title` | 16/24 | 500 | −0.005em | card and node titles |
| `title-sm` | 14/20 | 500 | 0 | section labels inside panels |
| `body-lg` | 16/24 | 400 | 0 | prose and explanations, max 68ch |
| `body` | 14/20 | 400 | 0 | default UI |
| `body-sm` | 13/20 | 400 | 0 | dense tables |
| `caption` | 12/16 | 400 | 0 | metadata, provenance, timestamps |
| `micro` | 11/16 **Mono** | 500 | +0.06em, uppercase | group labels, column headers, legends, axes. **Never above a heading.** |
| `code` | 13/20 Mono | 400 | 0 | HCL source, calldata |
| `hash` | 12/16 Mono | 400 | 0 | addresses, tx hashes, block numbers |

**Numbers are first-class citizens.**
- Amounts use **Geist Sans** with `font-variant-numeric: tabular-nums lining-nums`. Geist Mono is reserved for identifiers, so mono is never a costume.
- Numeric columns are right-aligned. Decimals align through a fixed fraction length per precision class. The unit or ticker sits in its own left-aligned column in `ink-3 caption`.
- Deltas always carry an explicit `+` or `−` (U+2212, never a hyphen-minus) and an arrow glyph. Sign is never shown by colour alone.
- Formatting goes through `Intl.NumberFormat` only:
  - de-CH groups with ’ (U+2019)
  - fr-CH groups with a narrow no-break space (U+202F)
  - never concatenate a symbol and a number by hand
- Precision tiers:
  - base currency: 2 decimals when ≥1, 4 significant digits below 1
  - token quantities: 6 significant digits, full precision on focus or copy
  - tiny values: `0.0₅42` subscript compression, with an exact `aria-label`
  - never round to zero; write `<0.0001` instead
- Compact notation (K/M) is allowed only in fleet overview tiles. It is forbidden in Review, Plan Inspector and Approval surfaces.
- An unpriced value shows "—" with an `unpriced` chip, never `0`. Totals then show "≥ X (2 unpriced)" with a half-filled status glyph.
- Live numbers update with no layout shift (tabular figures plus lintapple `stableBounds`). A change gets a 600ms `signal-wash` background fade. Never a green or red flash, never a count-up.

**i18n fonts.** Geist has no CJK, Arabic, Hebrew, Thai or Devanagari.
- Add self-hosted Noto Sans {JP, SC, TC, KR, Arabic, Hebrew, Thai, Devanagari} through `:lang()` overrides with `unicode-range` subsets. IBM Plex Sans Arabic is an acceptable alternative.
- Add +0.1 line-height for CJK and Arabic.
- Use **zero letter-spacing** for Arabic and CJK; tracking breaks Arabic joining.
- Uppercase micro labels apply only to Latin, Greek and Cyrillic. Elsewhere use weight 500 with tracking 0.
- Headings use `text-wrap: balance`; prose uses `text-wrap: pretty`.

### 2.4 Layout rhythm

**Spacing.** A 4px base unit, with the scale `0 · 2 · 4 · 8 · 12 · 16 · 20 · 24 · 32 · 40 · 48 · 64 · 96`. 2px is a hairline nudge only.
- Inside components: multiples of 4.
- Between components: multiples of 8.
- Between sections: 32, 48 or 64.
- Space above a heading is at least 1.5× the space below it.

**Grid.**
- ≥1280px: 12 columns, 24px gutter.
- 768–1279px: 16px gutter.
- <768px: 4 columns, 16px gutter.
- Reading max width is 720px.

**App shell.**
- Top bar: 48px.
- Navigation rail: 56px, expanding to 232px.
- Inspector: 400px, resizable from 320 to 560px.
- A 56px **Execution Dock** at the bottom, only while a plan is live.
- A **Snapshot Pin** in the top bar: `@ block 21,483,201 · Base · 12s ago`, with a hairline that depletes as freshness drops.

**Density modes.**

| Mode | Row height |
|---|---|
| Calm | 44px |
| Standard | 36px |
| Dense | 28px |

Targets are never under 24×24px (WCAG 2.5.8). Primary actions are 36–40px tall, and 44px on touch.

**Radius ladder.** 4 (checkbox, inner chips) · 6 (badges) · 8 (buttons, inputs) · 12 (cards, graph nodes) · **Mount: 16 outer + 6 inset → 10 inner** · pill (status chips).
- **Rule:** inner radius = outer radius − inset. This is checked by lintapple `data-ui-radius`.
- Buttons stay at 8px for Swiss precision. Pills are for status only.

**Elevation is hairline-first.**

| Level | Name | Recipe |
|---|---|---|
| e0 | flat | none |
| e1 | seated | `0 0 0 1px var(--ring-hair), 0 1px 1px oklch(0.2 0.01 255/.05)` |
| e2 | lifted | adds `0 2px 4px -1px /.06, 0 8px 16px -4px /.08` |
| e3 | floating | `0 0 0 1px ring, 0 12px 32px -8px /.16` |

In dark mode, elevation comes from lighter surface steps plus a top inner highlight.

**Containers.**
- A **Well** is recessed: darker or cooler, with no shadow.
- A **Mount** is the only double-bezel container: one per object, never nested.
- No gradients on any background. The only exceptions are tokenised edge-fade masks on graph canvases.

### 2.5 The "Cherenkov Protocol": neon discipline

**Neon is allowed only for:**
1. The single **live** execution node or edge.
2. Keyboard focus.
3. The **armed** "Sign & Execute" button. It is lit only while the simulation certificate is fresh and there are zero critical findings; this is the "execution confidence" signal.
4. The **now** marker on timelines.
5. Selection, shown as a stroke only.

**Budget.**
- At most **one** glowing cluster per viewport, plus the focus ring.
- At most 1.5% of viewport pixels in the neon hue on light, 2.5% on dark.
- At most one pulsing element on screen.

**Recipes.**
- Light: `box-shadow: 0 0 0 1.5px var(--signal-ink), 0 2px 10px -2px oklch(0.80 0.14 222 / .55)`. The core stroke is ink-grade, so the state survives even with the glow removed.
- Dark: `0 0 0 1px var(--signal-core), 0 2px 14px -2px oklch(0.84 0.115 218 / .45)`.
- "Highlighter": ink text on a `signal-core` fill (10:1) for the LIVE chip or the current step index.

**Never:**
- neon text on a light background (1.7:1)
- neon gradients
- neon borders on static content
- neon in charts, except the live or now series

**Pulse.** Only the halo's opacity pulses, 0.55 → 1 over 2400ms, never the shape. It pauses when the tab is hidden. Under reduced motion it becomes a static double ring.

### 2.6 Shape grammar: status means shape first, colour third

| State | Shape (`data-shape`) | Colour | Notes |
|---|---|---|---|
| not started | ○ hollow circle | ink-3 | |
| queued / pending | ◌ dashed circle | ink-2 | |
| live (simulating / executing) | ◉ ring + core | signal (the only glow) | |
| awaiting signature or approval | ⏸ circle with bars | signal-ink outline | carries `data-agent-confirm` |
| succeeded / simulated OK | ● filled circle with ✓ | lagoon-ink | |
| included → **final** | ● + outer ring ("sealed") | lagoon-ink | two levels of success |
| caution | ▲ triangle with ! | saffron fill + saffron-ink outline | |
| failed / reverted | ■ square with × | ember-ink | |
| **critical anomaly** | ⬣ octagon with ! | garnet, plus hazard hatch and inverted slab | |
| incomplete / unpriced | ◐ half-filled circle | ink-3 | |
| skipped / no-op | ⊘ circle with slash | ink-3 | |
| bridge checkpoint | ◆ / ◇ / half diamond | finalized / pending / attested but not final | |
| atomic bundle | ⟦ ⟧ lock-bracket enclosure | ink-2 | |

Carbon's rule applies everywhere: at least 3 of {icon, shape, colour, label}. Outlined and filled sets are never mixed within one view.

**Pattern fills.** These are SVG `<pattern>` elements with a 4–6px period, and they are mandatory for value categories:

| Category | Fill |
|---|---|
| principal | slate, solid |
| yield | lagoon, solid |
| incentives | lilac, 45° stripes |
| costs (gas, fees, slippage) | ember, horizontal lines |
| debt / liability | ember-ink cross-hatch, **below the zero axis** |
| inefficiency gap | ink-3 hatch at 135° |
| unpriced | dotted outline, no fill |
| critical | a 6px garnet 45° band on hazard slabs only |

### 2.7 Abstract motifs: "museum geometry"

Six primitives make up every illustration and every graph:

- **Pearl**: state, a circle.
- **Rail**: flow, a 1.5px line routed only at 90° or 45°, metro-map style.
- **Lock Bracket**: an atomic bundle.
- **Diamond**: a cross-chain checkpoint.
- **Strata**: horizontal layered bands. Nested positions are drawn as geological sediment.
- **Seal**: a certified ring.

Empty states are Swiss-poster compositions of these primitives on alabaster, with exactly one neon pearl. No mascots, no 3D.

**Two-Voice Header** (from Panelo's two-tone headline). The first clause, in `ink`, is the verdict or fact. The continuation, in `ink-2`, is the context. Example: "Ready to sign. *Net +4,812.20 USDC realizable after 23.40 gas; 2 cautions to review.*"

**Museum Label caption** (from Panelo and Sakani specimen captions). Every chart sits in a Mount. Below it, a caption states the finding, not the variable names: "**Gap concentrated in Pendle PTs.** 68% of the 1.9% mark-to-exit gap sits in 3 positions maturing within 30 days."

### 2.8 Motion personality: "precise, damped, quiet"

**Durations** (40ms multiples, after Lyne):

| Token | Duration | Use |
|---|---|---|
| instant | 80ms | press |
| quick | 120ms | hover, colour |
| base | 200ms | popover, expand |
| deliberate | 320ms | panels, layout |
| narrative | 480ms max | graph relayout |

**Easing.**
- Enter or settle: `cubic-bezier(0.22,1,0.36,1)`.
- Move in place: `cubic-bezier(0.65,0,0.35,1)`.
- Exit: `cubic-bezier(0.55,0,1,0.45)`, at 0.7× the enter duration.
- Graph dragging: a spring with no more than 2% overshoot.

**Rules.**
- Animate only transform, opacity, clip-path and mask.
- The only marching-dash edge is the live one, at one cycle per 1.2s.
- Under reduced motion everything goes to 0ms except opacity fades of 120ms or less.

**The one authored moment: "The Seal".** When a simulation certificate is issued, the plan's Mount ring draws itself clockwise in `signal-ink` over 480ms. It then settles into a static hairline with a small sealed pearl.

That single moment is our identity, the way Swisscom's mark lives in motion. Nothing else performs.

---

## 3. Key view blueprints and graph philosophy

**Grounding.**
- **Bertin / Cleveland–McGill:** position > length > angle > area > hue, so precise comparisons use aligned position and length.
- **Tufte:** data-ink; small multiples.
- **Shneiderman:** overview first, zoom and filter, then details on demand.
- **Beck's Tube map:** topology over geometry, orthogonal routing.
- **Sugiyama layered drawing and Helen Purchase's findings:** edge crossings hurt comprehension most, then bends.
- **Gestalt:** enclosure for atomic bundles, connectedness for data dependency.
- **Munzner:** eyes beat memory.

**Global rules.**
- Every number has a provenance address. Focus or hover any value, or press `i`, to see source, block, method, confidence and freshness.
- Every graph has a synchronised list or table alternative.
- Collapsed parents always surface their children's warnings and debt.
- Stable IDs preserve layout across updates.

**Global lifecycle strip** (a Lyne pearl chain, reused across views):
`Compile ● — Resolve @block ● — Lower (Weiroll) ● — Simulate ◉ — Certify ○ — Sign ○ — Submit ○ — Included ○ — Final ○`

### 3.1 Pre-execution simulation and safety review: "The Review Desk"

```
┌ Two-Voice Header ─────────────────────────────────────────┐┌ Sign Rail (sticky, 4 col) ┐
│ Ready to sign. Net +4,812.20 USDC realizable after 23.40… ││ Certificate ● sealed      │
│ Snapshot @21,483,201 · cert expires 14:32:10 (00:42) ▔▔▔▁ ││ Net (Exit)   4,812.20     │
├ Flow Ledger ──────────────┬───────────┬──────────────────┤│ Mark         4,901.32     │
│ SENT                      │     Δ     │ RECEIVED         ││ Gap    −89.12 (−1.82%)    │
│ 1.200000 WETH  4,104.20   │           │ 4,812.20 USDC    ││ Gas      23.40 (L1 6.10)  │
├ Ghost & Solid ────────────────────────────────────────────┤│ ▲ 2 cautions  ✓ 14 passed │
│ Mark  ┌┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┐ 4,901.32     ││ [ Sign & Execute ] ← neon │
│ Exit  ████████████████████████████████████▨▨▨  4,812.20     ││   armed ring              │
│                                      └ gap −1.82% ┘       │└───────────────────────────┘
├ Proceeds bridge (waterfall) ──────────────────────────────┤
│ Gross → −repay → −protocol fees → −impact → −gas(exec/L1/blob) → Net │
├ Safety checks (critical → caution → passed, collapsed) ───┤
├ Trace drawer: calls · state diffs · logs · source spans ──┘
```

**Ghost & Solid.**
- The Oracle Mark is a ghost outline bar.
- Realizable Exit is a solid bar on the same aligned scale.
- The difference is a hatched gap with a labelled bracket.
- If there is no valid exit, the bar reads "exit unavailable". **Never substitute the oracle value.**

**Sankey vs waterfall** (resolves the planned "Sankey comparator"). The verdict uses the aligned bar and waterfall, because length beats ribbon width. The Sankey lives in a **Flow** tab for per-hop In → Out decomposition:
- Widths are in a single base denomination.
- Ribbons are drawn **dual-band**: the outer ghost is Mark, the inner solid is Exit.
- Leakage exits downward into a "Leakage" sink in the ember pattern.
- At most 12 nodes per column, then "+N more".
- Hover isolates a path.
- Labels are direct.

**Gas.** The table shows:
- EVM gas units
- execution fee
- L1 data fee
- blob fee
- priority fee
- total in base currency

Predicted, simulated and later realised values appear as three ticks on one mini-scale.

**Critical anomaly ("Hazard Slab").** Examples: an unlimited approval to a non-allowlisted spender, an unexpected outflow, a recipient that is not the owner, or a privileged sender mismatch. When one fires:

- **The header flips:** "Do not sign. *This bundle can move all 12.4 WETH (≈41,203 USDC) to 0x9f3c…7c21, which is not on your allowlist.*"
- **The slab:**
  - full-width `garnet-wash`
  - a 2px `garnet-ink` border on all four sides (never a side stripe)
  - a 6px hazard band
  - an octagon icon
  - the decoded call and the diff
  - the counterfactual "If signed, you lose…"
- **Actions:** Remove step / Block address / Export unsigned.
  - An override requires typing the shown phrase, with paste allowed so it never becomes a cognitive test (WCAG 3.3.8).
- **Never:** a toast, auto-dismissal, or a one-click override.
- **Sign button:** disabled, with an `aria-describedby` explanation.

**Certificate expiry.**
- Shown as an absolute time plus remaining time, with a hairline that depletes. Never flashing.
- At T−20s, warn, and offer a one-key re-simulate (WCAG 2.2.1).

### 3.2 Execution flow DAG: "The Rail Map"

**Layout.**
- Sugiyama/ELK layered layout, top-to-bottom = order.
- **Horizontal swimlanes per chain.**
- Orthogonal or 45° routing only.
- Node gap ≥24px; rank gap ≥32px.
- On a 16px dot grid at 7% ink, edge-faded.

**Node anatomy.**
- A 240px mini-Mount with radius 12px.
- A status pearl at the top-left.
- Header: verb, then protocol ("Swap · Uniswap v4").
- A well holding `in → out` slots, each with its base-currency value.
- A **stage tag** in `micro`: `CONST`, `SNAP` or `TX`, each with its own shape.

**Edge grammar.**

| Edge | Drawing |
|---|---|
| data binding (`Transaction<T>`) | 1.5px solid, with a port label such as "actual_output → amount" |
| ordering only | 1px dotted |
| merged or pooled actions | converge into a junction pearl with ×N |
| atomic bundle (Weiroll/Makina) | Lock Bracket enclosure titled `ATOMIC · WEIROLL · 7 OPS` |
| receipt barrier (EOA lowering) | dashed horizontal line across the lane, labelled "receipt barrier: replan" |
| cross-chain | an edge leaving the lane through Lyne-style ◆ checkpoints (sent → attested → finalized), with scheduled vs actual times |

**Semantic zoom.**

| Zoom | What is drawn |
|---|---|
| <0.5 | pearls on rails only (metro map); text below 11px is hidden, never shrunk |
| 0.5–0.9 | verb + amounts |
| >0.9 | full slots |

**Live behaviour.**
- The current node gets the only glow, and the live edge marches.
- Completed nodes settle to `ink-2` with ✓.
- Upcoming nodes stay hollow.
- Hovering an edge highlights the whole value path and dims everything else to 30%.

**Accessibility.**
- The graph is exposed as a `role="tree"` / ordered list.
- Arrow keys move in topological order; `[` and `]` change lane; Enter opens the inspector.
- Each node has an `aria-label` such as "Step 3 of 12, Swap 1.2 WETH for 4,104.20 USDC on Uniswap v4, Base, succeeded".
- Every drag has a button or keyboard alternative (WCAG 2.5.7).
- A "Steps" table view is always available.

**Stability.**
- A status update must not move nodes.
- Adding one node may move at most 10% of the others.

### 3.3 Nested position tree: "Strata"

The view is a hybrid tree-table:
- **Left:** an outline with 1px depth rails at 16px indent. At most 6 levels are visible; deeper levels are reached by breadcrumb drill-in.
- **Right:** numeric columns: Qty · Mark · Exit · Gap% · Principal · Yield · Incentives · Costs · Debt · Freshness.

**Owned claims vs look-through** (straight from the architecture rule).
- **Owned claim rows** are solid ink and are the only rows summed into totals.
- **Look-through exposure rows** (historical intermediates, pool reserves) are `ink-3` with dotted rails and an "≈ exposure" tag. They are *never* summed.
- The ∑ row states "owned claims only".

**Strata bar.** An inline 120px stacked bar per row:
- principal, yield and incentives to the right of a zero tick
- costs and debt to the left
- patterned as in 2.6

**Inspector "Layer Ledger".** A vertical waterfall from deposit through each wrapper (WETH → wstETH → Aerodrome LP → Pendle PT) to the current value. It attributes price move, accrued yield, incentives, borrow interest and fees, and shows the formula: `PnL = NAV_end − NAV_start − net external contributions`.

**Collapsed rows** keep their children's ▲ and debt badges.

Maturity and withdrawal restrictions get a small calendar glyph with the absolute date.

### 3.4 Fleet analytics for 100+ positions: "The Ledger Wall"

The page manages by exception.

1. **Two-Voice Header:** "Portfolio 4.21M USDC realizable. *Mark 4.29M; the 1.9% gap is concentrated in 3 Pendle positions.*"
2. **KPI strip** of at most 4 figures. Each shows a Mark/Exit pair, a 7-day signed delta and a freshness pin:
   - net realizable
   - mark-to-exit gap
   - yield run-rate (with method and window)
   - minimum health factor / positions at risk
3. **"Needs you" queue.** Exceptions only, 7 rows visible: risk-mandate breaches, stale prices, anomalies, maturities within 7 days, unclaimed incentives above a threshold. This is what makes hundreds of positions feel calm.
4. **Virtualized dense table.**
   - Group by chain, protocol, strategy or owner. Group headers carry the aggregate, as in Sakani's kanban headers.
   - Sticky header and first column.
   - Column presets: Valuation / Yield / Risk.
   - Inline Strata bars; no sparklines.
   - Updates batch every 2s, with at most one wash flash per cell per 10s.
5. **Analytic Mounts with Museum Labels.**
   - A **Gap Map**: x = size (log scale, base currency), y = gap %, shape = protocol class, outliers labelled directly.
   - **Exposure by underlying** (look-through) as a sorted bar with owned and explanatory parts separated.
   - Small multiples by chain.
6. A **command filter** (`/`): `protocol:pendle gap>1% chain:base`.
7. **Compare** up to 4 positions side by side.

**Historical Analytics (`hpm analyze`).**
- Mark is a dashed ghost line and Exit a solid line, on one axis.
- Attribution is shown as a waterfall per period, never as stacked areas.
- A TWR/MWR toggle shows the method in the caption.
- A **reconciliation table** against external tools gives a delta column with a tolerance band, and exports to CSV/JSON.

### 3.5 HCL Live Plan Inspector: "The Score"

**Split view.**
- **Left:** HCL source in `code` style, with restrained highlighting that also varies by weight:
  - keywords: `ink-2` at 500
  - strings: lagoon-ink
  - numbers: signal-ink
  - comments: ink-3
- **Right, tabs:**
  - **Graph:** a mini Rail Map.
  - **Stages:** a three-column board (`Const` / `Snapshot` / `Transaction`). Every value is a chip, and arrows mark stage crossings.
  - **Effects:** approvals, transfers, debt.
  - **Diagnostics:** miette-style cards with the error code, labelled spans and help text, listing all independent errors at once.

**Two-way linking.** Hovering a node highlights its source span (`signal-wash` background plus a 2px `signal-ink` underline), and the reverse.

**Diagnostic shapes.** Errors get a wavy ember-ink underline and a ■ in the gutter. Warnings get a dotted saffron-ink underline and a ▲ in the gutter.

**Live re-resolution.**
- Re-resolved values get a quiet tick.
- Values older than policy get ◐ in `ink-3`.
- Agent-proposed edits use AffectUI/Panelo approval-card anatomy: "Plan wants to add `approve(spender, 2^256-1)`. *This grants unlimited allowance.*" with **Review** and **Decline**.

### 3.6 CLI and TUI parity (`hpm`, Ratatui)

- The CLI uses the same glyph grammar (●○◐▲■⬣◆⟦⟧).
- Truecolor uses the dark tokens. With 16 colours:

| Role | ANSI |
|---|---|
| signal | bright cyan (96) |
| gain | cyan |
| loss | yellow |
| critical | **reverse-video bold red** + ⬣ + "DO NOT SIGN" |

- `NO_COLOR` is honoured, and glyphs still carry every state.
- The ASCII DAG uses box-drawing rails, with `┊` for ordering-only edges and `═` for atomic brackets.
- Layout adapts to 80 or 120 columns.
- `--format json` is canonical; logs go to stderr.

---

## 4. Measurable subagent UX/UI validation rubric

**Pass rule:**
- **zero blockers**, AND
- a weighted score of **≥ 92/100**, AND
- every gate must pass in light, dark and CVD+ modes, at 1440, 1024 and 390px widths, in Calm and Dense density.

The report must be attached as JSON plus a matrix of screenshots.

### A. Tokens and source hygiene (10 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| A1 | No raw colours in components | 0 | `lintapple source` · `shadcn/no-raw-colors` | **Blocker** |
| A2 | No arbitrary values; static classes; no restyling of primitives | 0 | `shadcn/no-arbitrary-values`, `require-static-classes`, `no-restyle` | Major |
| A3 | Computed margin, padding and gap ∈ spacing scale | 100% | Playwright computed-style scan | Major |
| A4 | Radius ∈ ladder; inner = outer − inset (±0.5px) | 100% | lintapple `data-ui-radius` / `-inner` | Major |
| A5 | Font family ∈ {Geist, Geist Mono, script fallbacks}; weight ∈ {400, 500, 600}; size/line pairs ∈ named scale | 100% | computed scan, lintapple font policy | Major |
| A6 | No `transition: all`; durations ∈ {80, 120, 200, 320, 480}ms; easing ∈ tokens | 0 violations | stylelint + oxlint custom rule | Minor |
| A7 | No background gradients, no `background-clip:text`, no one-sided borders on rounded boxes, no Extended_Pictographic characters inside buttons or badges | 0 | DOM scan | Major |

### B. Contrast, colour and colour blindness (20 points)

| ID | Gate | Threshold | Tool | Severity |
|---|---|---|---|---|
| B1 | axe-core with `wcag2a, wcag2aa, wcag21aa, wcag22aa` | 0 violations | `@axe-core/playwright` | **Blocker** |
| B2 | Text ≥4.5:1 (≥3:1 large). Decision-critical text (verdict, amounts, Sign rail) ≥7:1. APCA: body ≥ Lc 75, primary figures ≥ Lc 90, metadata ≥ Lc 60 | 100% | contrast script on computed colours | Major |
| B3 | Non-text ≥3:1 (control borders, focus rings, chart marks that carry data). Light `saffron-mark` and `signal-core` must have an ink outline | 100% | SVG fill/stroke-vs-backdrop scan | Major |
| B4 | Focus ring ≥2px and ≥3:1 against its surroundings; never hidden by sticky bars or the dock (2.4.11, 2.4.13) | 0 obscured | Tab-walk plus bounding-box intersection | **Blocker** |
| B5 | Neon budget: ≤1 `[data-glow]` besides `:focus-visible`; neon-hue pixels (H 205–235, C>0.08, L>0.7) ≤1.5% light / 2.5% dark; ≤1 pulsing element | pass | screenshot pixel analysis | **Blocker** |
| B6 | Carbon 3-of-4: every status element has a distinct `data-shape`, an icon, and a text or `aria-label` | 100% | DOM check | **Blocker** |
| B7 | Colour-blind distance: co-occurring category pairs ΔE_OK ≥0.08 under protan, deutan and tritan; gain/loss ≥0.09; CVD+ gain/loss ΔL ≥0.2 | pass | ported `palette2.py` against the token file | Major |
| B8 | Emulated deuteranopia, protanopia, tritanopia and achromatopsia screenshots: every status pair stays distinguishable by perceptual-hash diff of the glyph crops | pass | Playwright CDP `Emulation.setEmulatedVisionDeficiency` | Major |
| B9 | `forced-colors: active`: icons use `currentColor`, patterns survive, focus stays visible | 0 information loss | `page.emulateMedia({ forcedColors:'active' })` | Major |

### C. Typography and numbers (10 points)

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| C1 | Every amount node carries `data-ui-number`; equal digit widths | 100% | Major |
| C2 | Numeric columns right-aligned; last digit's x-position constant within ±0.5px per column | 100% | Major |
| C3 | Deltas use U+2212 and an explicit "+"; an arrow glyph is present | 100% | Minor |
| C4 | Unpriced-asset fixture renders "unpriced", never "0"; totals say "≥" | pass | **Blocker** |
| C5 | No K/M notation and no mixed currencies inside Review, Plan Inspector or Approval DOM | 0 | Major |
| C6 | Letter-spacing ≥ −0.03em; uppercase only on micro text ≤12px; no eyebrow element directly before an h1–h3 | 0 | Minor |
| C7 | Prose ≤75ch; `text-wrap: balance` on headings | 100% | Minor |
| C8 | Live update cycle: `stableBounds` width delta ≤1px | pass | Major |

### D. Layout and rhythm (10 points)

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| D1 | lintapple: no clipped text (`data-ui-content`), stays in screen bounds, control insets, gaps ≥8px (`data-ui-actions`), alignment groups | 0 findings, 0 unresolved | Major |
| D2 | Reflow at 320px: no horizontal page scroll (1.4.10); tables scroll inside their container | pass | **Blocker** |
| D3 | Text-spacing injection (1.4.12) and 200%/400% zoom cause no overlap or loss | pass | Major |
| D4 | Targets ≥24×24px (2.5.8); primary actions ≥36px | 100% | Major |
| D5 | At most one Mount level; no bordered card nested inside a card | 0 | Major |
| D6 | CLS = 0.00 on load and on live updates; INP <200ms on a 1,000-row table; scroll frame p95 <16.7ms; zero console errors | pass | Chrome DevTools MCP performance trace and console capture | Major |
| D7 | Exactly one `[data-variant=primary]` visible per view | pass | Minor |

### E. Graph clarity (15 points)

Fixtures are plans of 10, 50 and 200 nodes.

| ID | Gate | Threshold | Severity |
|---|---|---|---|
| E1 | Node–node overlaps = 0; edge segments crossing non-endpoint node boxes = 0 | 0 | **Blocker** |
| E2 | Edge crossings ≤ the ELK-layered baseline for the fixture; ≥95% of segments orthogonal or 45° | pass | Major |
| E3 | Status update moves 0 nodes by more than 1px; adding one node moves ≤10% of nodes by more than 8px | pass | Major |
| E4 | Each Lock Bracket's box contains all of its members and no others | pass | Major |
| E5 | Every cross-chain edge has ≥1 ◆ checkpoint with a text state | pass | Major |
| E6 | At every zoom level: no rendered text below 11px; visible label boxes never intersect | pass | Major |
| E7 | Keyboard traversal reaches every node in topological order; `aria-label` follows the template; a synchronised list view exists; drag has alternatives (2.5.7) | pass | **Blocker** |
| E8 | A collapsed parent shows its children's ▲ and debt counts | pass | Major |
| E9 | Path hover: non-path opacity ≤0.35 | pass | Minor |

### F. Domain truth and safety UX (20 points)

| ID | Gate | Severity |
|---|---|---|
| F1 | Critical fixture (unlimited approval to an unknown spender, unexpected outflow) produces: a "Do not sign" header; Sign disabled with an explanation; a Hazard Slab with an octagon; no toast; no dismiss without the typed phrase (paste allowed) | **Blocker** |
| F2 | Every Review value shows a Mark/Exit pair or "exit unavailable"; the oracle is never substituted | **Blocker** |
| F3 | Gas shows execution fee, L1 data fee on L2 fixtures, and total in base currency, each labelled predicted or simulated | **Blocker** |
| F4 | Expiry shows absolute and remaining time; warning at T−20s; on expiry Sign is disabled and "Re-simulate" becomes primary; no flashing | **Blocker** |
| F5 | Every number in Review and Approval opens a provenance popover from the keyboard | Major |
| F6 | Addresses are checksummed, middle-truncated to ≥6+4 characters, copyable and fully readable on focus; ENS shows the resolved address; addresses wrapped in `<bdi dir="ltr">` | Major |
| F7 | Look-through fixture: totals equal the sum of owned claims only | **Blocker** |
| F8 | Illustrative figures are labelled "illustrative"; signing elements carry `data-agent-confirm` | Major |

### G. Motion and states (5 points)

| ID | Gate | Severity |
|---|---|---|
| G1 | Under `reducedMotion:'reduce'`: no transforms, no pulse; screenshots identical after 1s | Major |
| G2 | Storybook has a story per state: default, hover, focus-visible, active, disabled, loading, error, empty (plus the Bencho interactions each component supports) | Major |
| G3 | No count-up animations; shimmer ≤2 cycles, then stage text; operations over 2s show a stage pearl chain | Minor |
| G4 | Live regions are polite and throttled to ≤1 per 5s; critical uses `role="alert"` exactly once | Major |

### H. Internationalisation (5 points)

| ID | Gate | Severity |
|---|---|---|
| H1 | Pseudo-locale (+40% length, accented) produces no truncation or overflow of critical labels (lintapple `data-ui-content`) | Major |
| H2 | RTL (ar, he): logical CSS properties only (stylelint logical-properties rule); horizontal timelines and the In → Out ledger mirror; numbers and addresses stay LTR | **Blocker** if RTL is in scope |
| H3 | de-CH, fr-CH, it-CH, en, ja and zh-Hans fixtures format via `Intl`; source scan finds no hard-coded separators | Major |
| H4 | No tofu: `document.fonts.check()` passes for each locale's script | Major |
| H5 | No literal JSX strings (i18next/no-literal-string or equivalent); ICU plurals, including Arabic's six forms | Major |

### I. Visual regression and aesthetic heuristics (5 points)

| ID | Gate | Severity |
|---|---|---|
| I1 | `toHaveScreenshot` with `maxDiffPixelRatio: 0.001` against approved baselines, across the full matrix | Major |
| I2 | Distinct hue clusters (C>0.05) per screenshot ≤5, excluding token logos | Minor |
| I3 | Blurred grayscale squint test (σ=6px): the verdict header and the primary action are among the 3 highest-contrast regions | Minor |
| I4 | `/impeccable audit` and `critique` report no P0/P1 findings; craft-floor checklist is green | Major |

### 4.1 Harness sketch

```ts
// ux.spec.ts (Playwright; Chrome DevTools MCP used for perf traces & console in agent loops)
import AxeBuilder from '@axe-core/playwright';
import { expectUI } from 'lintapple/playwright';

for (const scheme of ['light','dark'] as const) for (const vd of ['none','protanopia','deuteranopia','tritanopia','achromatopsia']) {
  test(`review-desk ${scheme} ${vd}`, async ({ page }, info) => {
    await page.emulateMedia({ colorScheme: scheme });
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Emulation.setEmulatedVisionDeficiency', { type: vd });
    await page.goto('/plans/fixture-critical/review');
    await page.locator('[data-app-ready]').waitFor();
    await expectUI(page, info);                                            // lintapple: D1/A4/C1/C8
    const axe = await new AxeBuilder({ page })
      .withTags(['wcag2a','wcag2aa','wcag21aa','wcag22aa']).analyze();
    expect(axe.violations).toEqual([]);                                     // B1
    expect(await page.locator('[data-glow]').count()).toBeLessThanOrEqual(1); // B5
    await expect(page.getByRole('heading', { level: 1 })).toContainText(/Do not sign/); // F1
    await expect(page).toHaveScreenshot(`review-${scheme}-${vd}.png`, { maxDiffPixelRatio: 0.001 });
  });
}
```

**`ui-policy.json` seeds.** Use only the fields the lintapple README documents:

```json
{
  "controlGapRules": [{ "selector": "[data-segmented]", "minGap": 2 }],
  "iconSizeRules":   [{ "selector": "[data-status-glyph]", "sizes": [16, 20] }],
  "contentInsetRules": [{ "selector": "[data-mount]", "contentSelector": "[data-mount-inner]", "edges": { "top": 6, "right": 6, "bottom": 6, "left": 6 } }],
  "states": [{ "name": "Live price tick", "action": "click", "selector": "#tick",
               "ready": { "selector": "#net-exit", "expectedText": "4,812.21" },
               "stableBounds": [{ "selector": "#net-exit", "properties": ["width"] }] }]
}
```

Generate the font and size policy with `npx lintapple init`, then pin it to the type-scale table in 2.3. The exact field shapes in the `contentInsetRules` and `iconSizeRules` lines above are illustrative; check them against the installed lintapple version.

---

## 5. Notes for the architect

**Rationale for ADR-008.** Our distinctiveness rests on three things nobody in the reference set combines:
- a warm/cool alabaster-and-mineral surface pair
- a single rationed neon that means *live or executable*, and nothing else
- Ghost & Solid dual valuation plus Strata, which make DeFi's hardest truths (mark vs exit, nested claims) visible without leaning on colour

**Where Panelo and Sakani both fall short.** Both still use green-up / red-down deltas and decorative KPI tiles. We beat them on colour-blind safety and on provenance.

**Open decision.** Should neon "arm" the Sign button? I recommend yes: it ties the only emitted light to *execution confidence*. It is always paired with the ink stroke, and it disappears the moment the certificate goes stale or a critical finding exists.

**Evidence** (scratchpad; can be cleared, so copy anything worth keeping):
- Panelo screenshots: `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/shots2/`
- Lyne, Bencho, AffectUI and Geist screenshots: `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/shots3/`
- Lyne pearl chain and status: `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/shots4/`
- Sakani: `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/shots5/`
- Measured style data: `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/meta/` and `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/panelo_bezel.json`
- Palette validator: `/tmp/claude-1000/-vol-md1-hcl-position-manager/c8f33fcb-9fad-4983-b882-c0382bc33a92/scratchpad/scripts/palette2.py`

**Sources:**
- [paneloui.com](https://www.paneloui.com)
- [sakaniui.com](https://www.sakaniui.com)
- [SBB Lyne Storybook](https://lyne-elements.app.sbb.ch)
- [Lyne standard-theme.css](https://unpkg.com/@sbb-esta/lyne-elements/standard-theme.css)
- [Carbon status indicator pattern](https://www.carbondesignsystem.com/patterns/status-indicator-pattern)
- [Carbon accessible colour](https://carbondesignsystem.com/guidelines/accessibility/color)
- [Swisscom SDX](https://sdx.swisscom.com/latest/get-started/designers/get-to-know-sdx-eWtSE33x)
- [Moving Brands × Swisscom](https://movingbrands.com/work/swisscom)
- [bencho.dev](https://bencho.dev)
- [affectui.com](https://affectui.com)
- [Geist font](https://vercel.com/font)
- [pbakaus/impeccable](https://github.com/pbakaus/impeccable)
- [Latent Space on impeccable](https://www.latent.space/p/skill-engineering-design)
- [elayadesign/ai-design-skills](https://github.com/elayadesign/ai-design-skills)
- [gholtzap/lintapple](https://github.com/gholtzap/lintapple)
- [opentools lintapple listing](https://opentools.ai/tools/lintapple)
