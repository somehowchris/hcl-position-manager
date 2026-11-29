<!-- Archived verbatim from Claude Opus 5.5 (xhigh) Phase 4 Round-1 Visual & UX Audit (2026-11-29). -->
<!-- Host workspace prefix normalized to repo-relative paths for public repository hygiene. -->

# Glacier Ledger UI audit: Phase 4, PR #5

**Result: CHANGES REQUESTED, 55/100, with 3 Blockers.** All 10 screenshots were checked in full and cropped at 2× where detail mattered. I cross-read the key source files, made no edits and ran no git commands.

The QA report (`docs/reviews/phase4-ux-qa.md`) says 0 Blockers and 0 Majors. That doesn't hold up: three Blocker-class defects are visible either in the screenshots or in the code behind them. Its accessibility figures (axe, CLS, overflow) are taken as reported; I did not rerun them.

## 1. Scores

The six requested dimensions are weighted so they sum to 100 and map back to the A–J gates in spec 11.

| Dimension | Weight | Score | Spec 11 gates |
|---|---:|---:|---|
| Visual restraint and Glacier Alabaster/Basalt craft | 15 | **8** | A, B5, B7, I2–I3, P02–P03 |
| Typography and tabular financial legibility | 15 | **10** | C, D1 |
| Safety and trust (Ghost vs Solid, HazardSlab) | 22 | **10** | F, J1–J2, D9 |
| Layout and density (Rail Map, Strata, Ledger Wall) | 18 | **10** | E, D5, D8 |
| Accessibility, CVD+, Swiss i18n, mobile reflow | 18 | **12** | B1–B4, B6, B8–B9, D2–D4, H |
| Originality and tactile craft | 12 | **5** | G, I4, P01–P10 |
| **Total** | **100** | **55** | target ≥ 92, 0 Blockers |

What is working: number formatting (tabular figures, a true minus sign, near-black ink, Swiss `’` grouping), a disciplined palette, a calm dark mode, a single glow, a real octagon glyph for critical, a well-built viewport controller (`createViewport`), and the two-voice verdict sentence.

## 2. Brand and design philosophy (your mid-turn question)

### Why it reads like Silverlight-era business software

You're right. The tactile feel comes from bevels rather than material, and the brand is barely present.

1. **Frames inside frames.** The `.glacier-mount` surface is a 6px grey frame around an inner card, plus a shadow and a 1px ring ([tokens.css:312](apps/web/src/styles/tokens.css:312)). That is a bevel. The Rail Map stacks four levels: Mount → bundle box → Plate → inner well.
2. **Pressed-pill toggles.** Segmented controls are a grey well with a raised white pill and a shadow. The Review Desk stacks three of them plus the progress strip.
3. **Dialog-style buttons.** Secondary buttons are outlined rectangles with 1.5px borders and centred two-line labels, e.g. "Copy Unsigned EIP-/1559 JSON".
4. **Four greys and no colour.** Canvas, surface, raised and well differ by ≤ 0.05 lightness with almost no chroma ([tokens.css:13-16](apps/web/src/styles/tokens.css:13)). The only saturated areas are small teal bars and the cyan selected-nav pill.
5. **No display type.** The largest size is 40px, weight 500 is used everywhere, and 25 uppercase, letter-spaced mono labels act as chrome. SPEC-10 §2.1 explicitly rejected that "mono as chrome" look from ui-sdk.
6. **No brand asset.** "Glacier" appears only as a word. The logo (a ring with a dot) is the same drawing as the "live" status glyph ([StatusGlyph.tsx:88](apps/web/src/components/glacier/StatusGlyph.tsx:88)), so the brand mark collides with a status state.
7. **Installer-wizard progress strip.** The Pearl Chain is check-circles joined by em-dashes.

Part of this comes from SPEC-10 itself, which mandates the double-bezel Mount, the 400/500 weight cap and the pastel washes. So the fix is a spec change as well as code changes.

### What the five references have in common

- **One strong ink on one warm paper.** Lonser uses Klein blue on sand; elsewhere uses espresso on bone. Colour fills whole areas; it isn't spent on outlines.
- **Texture instead of shadows.** Lonser's stipple, Dune's grain and elsewhere's film grain carry the tactile feel. Depth comes from layering (Chekkit's mountain overlapping the product UI), not drop shadows.
- **Large contrast in type size.** Headlines run 64–96px with tight tracking (−0.04 to −0.05em) next to 13–15px body text, with few sizes in between.
- **Editorial hairlines.** Full-width 1px rules divide sections, and content sits directly on the paper without boxes (elsewhere).
- **Mono as an occasional voice**, not as general chrome: typewriter captions and roman numerals in elsewhere.
- **The graph as the brand motif.** Lonser connects pills with 1px lines and dot junctions. That is our Rail Map.

### Proposed direction: "Firn & Ice"

Firn is granular snow on its way to becoming glacier ice. It makes the product's central idea visual:

- **Ghost (unrealised value) is drawn as stipple ("firn").**
- **Solid (realisable value) is drawn as a solid fill ("ice").**

The same stipple-versus-solid logic extends to look-through exposure and unpriced gaps. Because it is a density difference rather than a hue difference, it survives every colour-vision deficiency.

**Tokens (sketch):**
```css
--paper:   light-dark(oklch(0.952 0.020 82),  oklch(0.165 0.028 262)); /* warm bone / blue-black night */
--sheet:   light-dark(oklch(0.990 0.006 85),  oklch(0.205 0.030 262)); /* one data surface only */
--glacier: light-dark(oklch(0.420 0.185 264), oklch(0.700 0.130 258)); /* brand ink, Klein-adjacent */
--glacier-field: light-dark(oklch(0.420 0.185 264), oklch(0.300 0.120 264));
--on-glacier: oklch(0.970 0.012 85);
--rule:    light-dark(oklch(0.20 0.02 264 / .14), oklch(0.95 0.012 85 / .14));
/* retire: --well, --raised, --ring-hair, --shadow-e1/e2 (keep e3 for popovers only) */
```
All of these need a run through `palette-validator.py`. My estimate is glacier on paper ≈ 7.5:1, which would pass AAA.

- **Type.** Add a display size: Geist at 56–72px, weight 400, −0.045em tracking, for the verdict lead and view headlines. Keep mono only for hashes, block numbers, HCL code and axis ticks, and drop the uppercase micro labels from chrome.
- **Layout.** Replace the Mount with a plain sheet plus hairline rules and a 48px rhythm. Allow at most one card per view (the Sign Rail).
- **Verdict.** Render the verdict as one glacier-blue band with bone text, Lonser-style. Caution becomes paper with a saffron rule. Critical keeps the garnet Hazard Slab unchanged.
- **Controls.**
  - Tabs: underline style.
  - Primary action: solid pill.
  - Secondary actions: text buttons.
  - Progress strip: a 1px connector line with dots.
  - Rail Map: pills joined by 1px lines with port dots, lanes as tinted bands, atomic bundles as corner-tick brackets.
- **Brand mark and imagery.** A mark of three stacked strata lines forming a peak, distinct from every status glyph. One stippled alpine illustration, used only for sign-in, empty states, the sealed-success state and docs, never behind numbers.
- **Not imported into a signing tool:** imagery behind figures, glass effects, more motion, and any weakening of the near-black ink, the garnet hazard state or the CVD+ rules.

**Spec changes this needs, with owner sign-off:**
- SPEC-10 §4.4: Mount → sheet plus rules.
- SPEC-10 §4.3: add the display tier.
- Trope #18: narrow it to "halftone behind data". It currently bans halftone backgrounds outright, which conflicts with stipple used as a meaning-carrying fill and in brand states.
- SPEC-11: update A4, A5 and D5, and extend the B7 palette check to cover stipple-density contrast.

**Suggested order:**
1. Fix the Blockers.
2. Land the spec changes.
3. Swap tokens and remove the Mount (largest visual gain).
4. Verdict band and display type.
5. Stipple fills.
6. Rail Map node-link restyle.
7. Mark and illustration.

## 3. Screenshot by screenshot

1. **Review Desk, light.**
   - The Seal ring has squashed corners and an uneven inset: it touches the top edge, sits about 3px from the sides, and its radius is larger than the frame's.
   - The Ghost/Solid gap is about 3px wide, so the two bars look identical.
   - The dimension line spans the full width instead of measuring the gap.
   - Proceeds Bridge deductions are identical 14px striped squares, so −118.40 looks the same as −4.82.
   - Certificate shows only "Expires 14:33:00 UTC", with no time remaining.
   - "Copy Unsigned EIP-/1559 JSON" breaks at the hyphen.
   - The approval digest `0xa1b2c3…` and the execution ID share the `b4f2` ending: placeholder data.
2. **Review Desk, dark.** The best of the set: the blue-black canvas and ink hierarchy are good, and the light Sign button is the right focal point. It has the same Seal distortion and the same invisible gap and bridge.
3. **Review Desk, CVD+.**
   - The colour shifts work: the gain mark becomes deep teal and the costs amber.
   - This fixture only shows three benign states (done, current, pending), so the shot doesn't demonstrate CVD+ on caution, critical or incomplete.
   - The 20px glyphs push the layout down about 5px compared with screenshot 1.
4. **Rail Map.**
   - Node text renders at about 7–8px at the default 70% zoom, below the 11px floor, while about 35% of the canvas sits empty.
   - The bridge edge cuts through the bracket label "MAKINA + GUARD".
   - The inspector's ABI call breaks inside identifiers: "destC/hain", "+90/0s".
   - The toolbar shows both `parallel_pre_async` and `PARALLEL_PRE_ASYNC`.
   - Internal jargon appears in the h1 ("HpmPostConditionGuard") and in the sidebar footer ("INV-CLI-06").
5. **Strata.**
   - Middle-truncation followed by wrapping produces garbled labels ("Aerodrome Slipstream…k -120..+120)", "Wra… stETH / WETH)").
   - The "L2 · AERODROME_SLIPSTREAM" chip wraps onto two lines.
   - Tree guides are disconnected hooks, and row heights vary.
   - Only about 6 rows fit in the viewport.
   - All Strata bars look the same.
   - The key invariant (owned total 542,642.50 USDC) is buried in a footnote that also lacks a full stop after "contributions".
   - "Mat. 2025-12-25" alongside "PT maturity in 27 days" contradicts the frozen 2026 clock.
6. **Ledger Wall.**
   - The Gap Map's log x-axis has no tick labels.
   - One outlier label is cut to "PT-aBasWstETH #", and "250 BPS CAP" crowds it.
   - The headline mixes precision ("10.74M" vs "10.8M") and units ("bp" vs "bps").
   - Fixture copy is wrong: a Beefy CLM row says "Pendle PT matures", AERO appears on Optimism, and "OP/USDC" is listed on Ethereum.
   - Only one row of the 520-row grid is above the fold, and the chain/protocol columns truncate despite spare width.
7. **Historical Analytics.**
   - The label "(deterministic RPC snapshot)" means this is synthetic fallback data, not live data.
   - The x-axis has no dates.
   - The UNPRICED marker floats at about 211k, which implies a value, and the dashed rule runs through its label.
   - There is no legend for the solid vs dashed lines.
   - Only one chain is pinned for a "Base + Mainnet" query.
   - The block hash `0xaaaaaaa…` and the ambiguous "11-27" date chip are visible.
   - Attribution Bridge, Period Bars, Lot Ledger and Reconcile are below the fold, so I couldn't verify them visually.
8. **Score Editor.**
   - The editor renders in the system monospace (DejaVu-style glyphs), not Geist Mono.
   - The filter tabs "Archetype" and "Catalog" run together.
   - Only 4 of 35 catalog modules are visible.
   - The editor doesn't fill the viewport height.
   - A warning glyph sits next to "Stage 1 ready".
   - Help text uses ">=" and an ungrouped 19-digit wei value.
   - The headline describes the implementation ("Monochrome-by-weight…") rather than giving a status.
9. **Mobile, 390px.**
   - The Seal distortion is very visible here.
   - The verdict wraps to 5 display-size lines.
   - The scenario switcher wraps and orphans "Incomplete Exit".
   - The top bar is given over to theme and locale toggles.
   - The sticky Sign bar arms Sign without showing certificate expiry or digest context.
10. **de-CH.**
    - Mixed number grouping: "#24’891’104" in the snapshot chip but "#21,402,881" in the verdict.
    - English left over: "Copy", every Proceeds Bridge label, "LOCAL REVM", and "(Ghost)"/"(Solid)".
    - Mistranslations:
      - "Senken (Weiroll)" for "Lower (Weiroll)" (compiler lowering) is a mistranslation.
      - "Hinweis" is too weak for a Tier 2 caution.
      - "Unsignierte" is wrongly capitalised mid-phrase.
      - "laden" is ambiguous: load vs download.
      - The verdict "Unterschriftsreif" and the button verb "Freigeben" don't match.

## 4. Findings

### Blockers

1. **Certificate expiry is decorative (F4).** The bar is a hard-coded `w-3/4`, there is no remaining-time text and no 20-second warning ([ReviewDeskView.tsx:1029-1042](apps/web/src/features/review-desk/ReviewDeskView.tsx:1029)).
   - **Fix:**
     1. Run a client-only 1s ticker.
     2. Render the remaining time inside `<time>`.
     3. Set the bar width from remaining time ÷ time-to-live.
     4. At ≤ 20s, switch to a saffron rule with no flashing.
     5. Pass `now` into `deriveVerdict`; it already handles the expired state ([deriveVerdict.ts:97](apps/web/src/lib/domain/deriveVerdict.ts:97)).

2. **Simulation fails open and fabricated data is served as success.**
   - `passed` defaults to true when the backend omits it ([client.ts:287](apps/web/src/lib/api/client.ts:287)).
   - On any error the client returns `passed: true` with constant execution and digest IDs ([client.ts:304](apps/web/src/lib/api/client.ts:304)).
   - When the backend is offline, the API proxy (`app/api/hpm/[...path]/route.ts:186-197`) returns success with HTTP 200 and invents analytics for any address.
   - **Fix:** a missing field means `false`. Offline means a 503 and a full-width "Backend offline — nothing to sign" state. Demo data goes behind an explicit `HPM_DEMO` flag, with a persistent banner and Sign disabled.

3. **Fixtures in production code, with a public scenario switcher (spec 11 §1.3 rule 4).**
   - The Review Desk renders `REVIEW_SCENARIOS` constants and never calls the API ([ReviewDeskView.tsx:68](apps/web/src/features/review-desk/ReviewDeskView.tsx:68), switcher at 207–245).
   - Strata, Ledger Wall and Rail Map import `golden-fallback.ts` the same way.
   - The switcher label "Hazard Slab (Critical)" is design-system jargon shown to users.
   - **Fix:** move the fixtures to `tests/fixtures` served via `page.route`, delete the switcher, and fetch the plan review from the API.

### Majors

1. **The Seal distorts.** It uses `viewBox="0 0 400 120"` with `preserveAspectRatio="none"` and `rx=15`, so it stretches about 3× horizontally ([Surfaces.tsx:45-64](apps/web/src/components/glacier/Surfaces.tsx:45)).
   - **Fix:** drop the viewBox; set `rx="15.25"` and `pathLength="1"`; size the rect with `calc(100% - 1.5px)`; animate the dash array from `0 1` to `1 0`.

2. **The Ghost/Solid gap is invisible.** The scale starts at zero, so the gap renders at the 4px minimum ([ReviewDeskView.tsx:108](apps/web/src/features/review-desk/ReviewDeskView.tsx:108), 502–513). The dimension line doesn't measure anything ([Surfaces.tsx:204](apps/web/src/components/glacier/Surfaces.tsx:204)).
   - **Fix:** add a "gap lens" (zoomed or broken axis) so the gap is at least 48px, and anchor the dimension-line ticks to the solid end and the ghost end.

3. **Proceeds Bridge loses magnitude.**
   - **Fix:** draw floating waterfall steps on a friction scale, where the total of all costs fills the track.

4. **Rail Map text is below 11px (E6)** because the initial zoom is 0.7 ([RailMapView.tsx:41](apps/web/src/features/rail-map/RailMapView.tsx:41)).
   - **Fix:** fit to content with a floor of about 0.9 for the text tier. Below that, switch nodes to compact pills (glyph plus short name) instead of shrinking text.

5. **Rail Map collisions and nesting.**
   - An edge crosses a bracket label.
   - Four levels of nested boxes violate D5.
   - The ABI call uses `break-all` ([RailMapView.tsx:589](apps/web/src/features/rail-map/RailMapView.tsx:589)); it should scroll horizontally with whitespace preserved.

6. **Strata legibility.** `truncateMiddle(…, 34)` combined with wrapping garbles labels ([StrataView.tsx:337](apps/web/src/features/strata/StrataView.tsx:337)), and the owned total is buried in a footnote ([StrataView.tsx:560](apps/web/src/features/strata/StrataView.tsx:560)).
   - **Fix:**
     - Widen the label column and keep each label to one line, with the full text on focus.
     - Fixed 56px rows with continuous tree guides.
     - Make the bars show composition (principal, yield, incentive, debt).
     - Add a sticky footer row: "Owned total … · look-through not summed".

7. **Charts lack scales.**
   - The Gap Map has no x-axis ticks ([LedgerWallView.tsx:301](apps/web/src/features/ledger-wall/LedgerWallView.tsx:301)), and outlier labels are cut by `pt.label.slice(0, 15)` ([LedgerWallView.tsx:346](apps/web/src/features/ledger-wall/LedgerWallView.tsx:346)).
   - The History chart has no date axis.
   - The UNPRICED marker is hard-coded at `cy="102"` and its rule runs through the label ([HistoricalAnalyticsView.tsx:596](apps/web/src/features/history/HistoricalAnalyticsView.tsx:596)).
   - **Fix:** put the incomplete glyph on the baseline and add a legend.

8. **de-CH (H3/H5).**
   - The block-number string is pre-formatted with commas ([golden-fallback.ts:50](apps/web/src/lib/api/golden-fallback.ts:50)).
   - "Copy" is a literal string ([FinancialPrimitives.tsx:206](apps/web/src/components/glacier/FinancialPrimitives.tsx:206)).
   - Bridge labels are hard-coded in English (golden-fallback.ts:109–114), as is "LOCAL REVM" (ReviewDeskView.tsx:563).
   - The fraction header is hard-coded to `en-US` ([Surfaces.tsx:244](apps/web/src/components/glacier/Surfaces.tsx:244)).

9. **The editor font falls back to system monospace.** The font is set on `.cm-editor` ([tokens.css:383](apps/web/src/styles/tokens.css:383)), but CodeMirror's base theme sets `.cm-scroller { font-family: monospace }`, which overrides it.
   - **Fix:** add `.glacier-cm-host .cm-scroller { font-family: var(--font-mono) }`.

10. **Mobile Sign bar lacks context (D9/F4).**
    - **Fix:** show "expires in m:ss" and the plan ID in the sticky bar, and move the preference toggles into the menu sheet.

11. **Arbitrary Tailwind values (A2).** The QA report claims none, but the code has 19× `[36px]`, 17× `[28px]`, 17× `[120ms]` and 12× `[26px]`.

12. **Brand identity (P01/P10).** See section 2.

### Minors / polish

- The EIP-1559 hyphen break: use a non-breaking hyphen (U+2011).
- Uppercase mono chrome (C6) in "INEFFICIENCY GAP", "SWIMLANE 01 … [CHAIN 1]", "ARCHETYPE", the chain chips, "ALIGNED EXIT GAP (BPS)" and "NOMINAL".
- Signed zero "+0.00".
- Ambiguous "11-27" date chip.
- "PT maturity in 27 days" is hard-coded ([golden-fallback.ts:745](apps/web/src/lib/api/golden-fallback.ts:745)).
- Placeholder data visible on screen: `0xa1b2c3…`, `0xaaaa…`, `0x1111…`.
- The snapshot chip's progress rule nearly touches the chip edge, and the spacing around "Base · Live SSE" is uneven.
- The History address input clips its last character.
- Internal IDs used as UI copy.
- **Screenshot coverage gaps.**
  - CVD+ is captured only on the clean fixture; it needs the caution and critical fixtures.
  - Only the viewport is captured, so gas breakdown, Reconcile, Attribution Bridge and Lot Ledger aren't visually verified.
  - The QA report calls the screenshots "live", but the History shot's own label says it is fallback data (`docs/reviews/phase4-ux-qa.md:101`, `:119`).

If useful, I can mock up the Review Desk in the "Firn & Ice" direction as an HTML preview so it can be compared against screenshot 01.

VERDICT: CHANGES REQUESTED (55/100)
