# ADR-026 — "Firn & Ice" Brand Identity & Editorial Surface Architecture

- **ADR ID:** `ADR-026`
- **Date:** `2026-11-29`
- **Status:** Accepted (Phase 4 PR #5 UI Overhaul)
- **Authors:** `@coordinator`, `@plan-governor`, Claude Opus 5.5 (`xhigh`) Round-1 Visual & UX Audit
- **Supersedes (Visual Skin Only):** v1 double-bezel `.glacier-mount` frames, grey-well segmented toggles, dialog-style outlined secondary buttons, and mono micro-chrome labels in [SPEC-10](../specs/10-ui-ux-design-system.md) (preserves all safety invariants, Cherenkov neon discipline, custom SVG `<StatusGlyph>`, `CVD+`, WCAG 2.2 AAA amounts, and `ui-sdk.dev` contracts)
- **Related Documents:** [docs/reviews/opus55-phase4-ui-audit.md](../reviews/opus55-phase4-ui-audit.md), [docs/specs/10-ui-ux-design-system.md](../specs/10-ui-ux-design-system.md), [docs/specs/11-ux-validation-framework.md](../specs/11-ux-validation-framework.md), [docs/reviews/palette-validator.py](../reviews/palette-validator.py)

---

## 1. Context & Problem Statement

In Phase 4 Round-1 visual review ([opus55-phase4-ui-audit.md](../reviews/opus55-phase4-ui-audit.md), `55/100`, `VERDICT: CHANGES REQUESTED`), both independent critique and direct user inspection identified why the initial Glacier Ledger v1 implementation read like dated, beveled desktop-chrome software rather than a modern, authoritative institutional DeFi signing workstation:

1. **Bevels instead of material:** `.glacier-mount` double-bezel frames (`16px` outer tray + `6px` grey inset + `10px` inner card + ring shadow), stacked pressed-pill grey-well segmented controls, and `1.5px` outlined dialog-style secondary buttons created visual nesting ("frames inside frames", up to 4 levels deep on Rail Map).
2. **Low-chroma neutrality with weak brand presence:** Four greys differing by `<= 0.05` lightness gave the product almost no committed brand ink; the wordmark sat beside a ring-and-dot icon that visually collided with the `"live"` `<StatusGlyph>`.
3. **Flat type scale & mono chrome noise:** Capping headlines at `40px` while sprinkling `25+` uppercase letter-spaced monospace micro-labels across chrome flattened visual hierarchy and contradicted `SPEC-10` §2.1's own ban on mono-as-chrome.
4. **Weak tactile distinction between Ghost (Mark) and Solid (Realizable Unwind):** When exit friction was small (`< 15%`), thin outline vs solid bars looked visually indistinguishable without density contrast and a zoomed Gap Lens.

---

## 2. Decision: Adopt the **"Firn & Ice"** Visual Language (`Dune × Lonser × elsewhere × Chekkit`)

**Firn** is granular alpine snow compacting into solid **glacier ice**. That physical transition makes the product's core financial truth — *unrealized onchain accounting mark ("Ghost") versus realizable swap unwind ("Solid")* — immediately tangible through **density and material** rather than hue alone.

### 2.1 Editorial Surface Model (Retiring `.glacier-mount` Double Bezels)
- **Retire:** `.glacier-mount` double-bezel frames, grey-well pressed-pill segmented toggles, and `1.5px` dialog-style secondary buttons.
- **Adopt:**
  - Warm sunlit bone canvas (`--canvas` / alias `--paper`: Light `#f8f2ea`, Dark deep blue-black `#070d17`) carrying an ultra-subtle Dune micro-dot field.
  - Crisp alabaster data surface (`--surface` / alias `--sheet`: Light `#fefdfa`, Dark `#101622`) separated by full-width `1px` editorial hairlines (`--line-hair` / alias `--rule`) and calm `40–48px` vertical section rhythm.
  - **One-Card Ceiling per View:** Content sits directly on the sheet/canvas divided by hairlines; at most **ONE** elevated surface card is permitted per view — the sticky **Sign Rail** (Review Desk) or **Inspector** drawer.

### 2.2 Three-Voice Editorial Typography
1. **Editorial Display Serif (`--font-display` — self-hosted `Instrument Serif`, or `Newsreader` if German diacritics `ä ö ü Ä Ö Ü ß ’` require fuller glyph coverage; 100% self-hosted WOFF2, zero external CDN requests):**
   - Used **strictly** for (a) the Brand Wordmark (`Glacier`), (b) the Verdict Hero Lead (`44–60px`, weight `400`, `-0.03em` tracking, `1.04` line-height), and (c) Route View Headlines (`h1`).
2. **UI & Financial Sans (`Geist` Sans, weights `{400, 500}`):**
   - Used for **ALL** financial numbers (`tabular-nums lining-nums`, `<Amount>` always in `--ink` AAA), controls, buttons, tabs, table headers (sentence case `12px/500`), and body prose (`max 68ch`).
3. **Technical Monospace (`Geist Mono`):**
   - Used **strictly** for hashes, EVM addresses, block numbers, HCL source code (including CodeMirror `.cm-scroller`), and chart axis ticks.
   - **Zero uppercase monospace micro-chrome labels** above headings or across section chrome.

### 2.3 Color & Material — 66-Token "Firn & Ice" OKLCH System
- Expands the verified palette from `60` tokens (`30` per scheme) to **`66` tokens (`33` per scheme, 100% sRGB in-gamut, 0 allow-lists)** validated fail-closed by [docs/reviews/palette-validator.py](../reviews/palette-validator.py) and [scripts/verify-palette.sh](../../scripts/verify-palette.sh):
  - **New Committed Brand Ink (Dune / Lonser Cobalt-Glacier):**
    - `--glacier`: Light `oklch(0.435 0.195 264)` (`#1542ba`) / Dark `oklch(0.720 0.135 258)` (`#6da5f8`) — `>= 7.00:1` AAA on `canvas` & `surface`, `ΔE_OK >= 0.10` from `--signal-core`.
    - `--glacier-field`: Light `oklch(0.420 0.190 264)` (`#123eb2`) / Dark `oklch(0.325 0.135 264)` (`#0e2b78`) — full-bleed Clean Verdict Band field.
    - `--on-glacier`: Light `oklch(0.985 0.006 85)` (`#fcfaf6`) / Dark `oklch(0.975 0.008 84)` (`#f9f6f1`) — `>= 7.00:1` AAA text seated on `--glacier-field` (and on Light `--glacier` primary CTA; Dark primary CTA seats `--canvas` on `--glacier` at `>= 7.00:1` AAA).
- **Three-State Verdict Surface Grammar:**
  - **Clean (`Ready to sign.`):** Sculptural full-bleed `--glacier-field` band with bone `--on-glacier` editorial display serif lead and subtle edge risograph/stipple alpine horizon (strictly at outer perimeter, **NEVER behind figures**).
  - **Caution (`Review N cautions before signing.` / `Exit value incomplete.`):** Warm `--paper` / `--canvas` sheet framed by a crisp Saffron editorial rule (`--saffron-ink` / `--saffron-wash`).
  - **Critical (`Do not sign.`):** Unchanged full-width 4-sided Garnet **Hazard Slab** (`--garnet-wash` + `2px --garnet-ink` all four sides + `6px` hazard hatch + true SVG octagon `<StatusGlyph state="critical" />`), replacing the verdict band at page level.
- **Firn vs. Ice Material Encoding (CVD-Proof by Construction):**
  - **Ghost (Unrealized Onchain Mark / Look-Through Exposure):** Stippled **Firn** SVG pattern fill.
  - **Solid (Realizable Swap Unwind):** Crisp solid **Ice** fill.
  - Paired with a **Gap Lens** (zoomed/broken axis when exit gap `< 15%`) so the Ghost–Solid gap remains visually unmistakable (`>= 48px` wide) and survives every color-vision deficiency (including complete achromatopsia) via density contrast.
- **Cherenkov Neon Restraint Preserved:** `--signal-core` / `--glow-shadow` remains strictly rationed (`<= 1` `[data-glow]` via `GlowProvider`, `<= 1.5%` light / `<= 2.5%` dark neon pixels, separated `--signal-ink` for focus rings & selections).

### 2.4 Brand Identity, Illustration & Control Restyle
- **Brand Mark:** Distinct three-strata stacked alpine glacier peak SVG mark — zero visual collision with any of the 13 `<StatusGlyph>` shapes.
- **Bespoke Stippled Alpine Horizon Artwork:** Used strictly in **empty/onboarding, offline-503, sealed-success, and docs** states — NEVER behind financial figures, tables, or signing controls (`SPEC-10` Trope #18 narrowed accordingly to *"halftone/stipple behind data/figures"*).
- **Controls & Diagrams:**
  - **Primary CTA:** Dune solid Cobalt pill (`--glacier` fill, `--on-glacier` Light / `--canvas` Dark text, `>= 7.00:1` AAA).
  - **Tabs:** Clean bottom-underline editorial tabs (retiring grey-well pressed pills).
  - **Secondary Actions:** Borderless text / quiet ghost buttons.
  - **Progress Strip:** `1px` horizontal dot-connector step strip (retiring installer-wizard em-dash check circles).
  - **Rail Map (Lonser-style):** Crisp pill nodes joined by `1px` orthogonal/45° edges with circular port dots, whisper-tinted chain bands, and corner-tick atomic bundle brackets (max 2 nesting levels deep, fit-to-content zoom floor `>= 0.9` for full text tier so rendered text never drops below `11px`).

---

## 3. Non-Negotiable Preservation Invariants

None of the following safety or accessibility guarantees are relaxed by this visual shift:
- **Zero imagery or stipple behind numbers, tables, or signing controls.**
- **`<Amount>` ALWAYS in `--ink` (`>= 14:1` AAA)** with `tabular-nums lining-nums`, `<bdi dir="ltr">`, and explicit `+` / Unicode minus `−` (`U+2212`).
- **Garnet Hazard Slab** remains strictly reserved for `blocks_approval === true` critical anomalies (never `--destructive`).
- **Per-scheme `CVD+` (`data-cvd="plus"`)**, Machado-2009 separation, `forced-colors: active`, `prefers-reduced-motion`, WCAG 2.2 AA/AAA contrast, `data-agent-confirm` sentences, and `0` axe-core violations remain hard PR blockers.

---

## 4. Consequences & Verification

- **Updated Specifications:** [docs/specs/10-ui-ux-design-system.md](../specs/10-ui-ux-design-system.md) (§2, §3, §3.5, §4.3, §4.4, Trope #18) and [docs/specs/11-ux-validation-framework.md](../specs/11-ux-validation-framework.md) (`A4`, `A5`, `B7`, `D5`, `P01`–`P05`).
- **Automated Gate:** `python3 docs/reviews/palette-validator.py --check --from-spec docs/specs/10-ui-ux-design-system.md` and `./scripts/verify-palette.sh` enforce all `66/66` sRGB in-gamut tokens, brand AAA contrasts, ramp ratios, signal exclusivity, `CVD+`, and Machado-2009 bounds on every PR.
- **Visual Target:** Achieve **`>= 92/100` with `0` Blockers** on Claude Opus 5.5 (`xhigh`) Phase 4 Round-2 visual review across all captured Before/After screenshots (`docs/reviews/screenshots/phase4/`).
