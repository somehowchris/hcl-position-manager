<!-- Archived verbatim from Claude Opus 5.5 (xhigh) Phase 4 Round-3 Visual & UX Re-Audit (2026-11-29). -->

**VERDICT: CHANGES REQUESTED (91/100)**

There are 0 Blockers and 0 Majors left. Every Round-2 Blocker and Major is fixed, and I confirmed each one in the screenshots and the source. The Impeccable score rises from 25/40 to **34/40**. The overall score lands 1 point under the 92 bar because of a short list of minor issues. Three of them were reported in earlier rounds and are still visible, and one is a regression of a Round-1 Major.

I inspected all 18 After PNGs and cropped 2× details with ffmpeg into the scratchpad. I read the source behind every Round-2 item and re-checked the fixture numbers with a read-only Python script. I took the axe, CLS and Playwright figures from `phase4-ux-qa.md` without rerunning them. I edited no files, ran no git commands and started no servers.

## 1. Scorecard

| Dimension | Wt | R1 | R2 | **R3** | Main reasons for points lost |
|---|--:|--:|--:|--:|---|
| Visual restraint and craft | 15 | 8 | 12 | **14** | The sealed confirmation is a card inside the Sign Rail card; Ledger Wall states the same 4 figures three times (headline, subline, figure strip); Gap Map has two identical labels |
| Typography and tabular legibility | 15 | 10 | 12 | **13** | Text still truncated in Strata and on 6 of 7 Rail Map nodes; `break-all` splits identifiers mid-word in 3 places; "41.0 bps" shows a decimal that isn't real; lot quantities use mixed precision |
| Safety and trust | 22 | 10 | 12 | **20** | Exit gap in bps doesn't match the amounts; the History unpriced marker sits under the wrong date; "31 / 31" can never show missing checkpoints; export cache keyed by plan only; Hazard deep link opens the starter template |
| Layout and density | 18 | 10 | 13 | **16** | Strata label column too narrow (raised in all 3 rounds); Rail Map truncates titles while ~300px below the canvas sits empty; Score catalog shows only ~4.5 modules per screen (unfixed since R2) |
| Accessibility, CVD+, i18n, mobile | 18 | 12 | 14 | **17** | In CVD+ the certificate countdown bar's track and fill look the same; native date inputs show MM/DD/YYYY while the rest of the app uses ISO dates |
| Originality and tactile craft | 12 | 5 | 10 | **11** | The attribution bridge and Gap Lens now work properly, and export ends on a hardware-verification confirmation. Ledger Wall repeats its figures |
| **Total** | **100** | **55** | **73** | **91** | |

## 2. Round-2 and Impeccable items

| ID | R3 | Evidence |
|---|:-:|---|
| **N-B1** (Blocker) | **PASS** | One `exportUnlocked` check gates Sign, Copy, Download and the mobile button ([ReviewDeskView.tsx:248](apps/web/src/features/review-desk/ReviewDeskView.tsx:248)). The server rejects a missing or wrong digest suffix ([strategy.rs:1572](crates/hpm-api/src/handlers/strategy.rs:1572)). The Hazard Slab has no export and no override input, and the stub payload is gone (03c) |
| **M-1** Gap Lens | **PASS** | Gap widths are proportional and the dimension line lines up: about 7.6% wide in 01 and about 26% in 03b, matching 94% × gap ÷ 2,140.20. One residual (§3) |
| **M-2** Hazard evidence | **PASS** | Decoded call shown as key/value rows, with "Unlimited (2²⁵⁶ − 1)" fully visible (03c) |
| **M-3 / M-4** | **PASS** | Ledger Wall shows "4 of 43 · View all" and "13 critical · 0 elevated · 30 caution"; the Gap Map plots all 520 positions; caution has its own triangle |
| **M-5** | **PASS** | Waterfall: 5,550 + 1,860 + 1,350 − 60 − 25.50 − 3,842.50 = 4,832.00 ✓. Strata owned total 73,989.12 ✓, 38 bps ✓. Reconcile deltas +11 / −56 / +97 / +1 / +3 ✓. Unknown values show "—" |
| **M-6** | **PASS** | Rail Map shows the real `AcrossV3SpokePool.depositV3(...)` call and "Not named by backend" |
| **M-7** | **PASS** | Auto-fits to 63% with all 7 nodes visible (titles still clipped; see §3) |
| **M-8** | **PASS** | Each step has its own glyph: critical is an octagon, failed is a crossed square; screen-reader text present |
| **M-9** | **PASS** | No prefilled Anvil address; stale-input notice; skipped Reconcile rows listed |
| Impeccable P0 | **PASS** | Same as N-B1 |
| Impeccable P1: editorial sheets | **PASS (residual)** | Sections are hairline-divided and the KPI tiles became figure strips. The sealed confirmation card contradicts the One Card Rule ([DESIGN.md:347](DESIGN.md:347) vs `:353`) |
| Impeccable P1: data truth, P1: accessibility | **PASS (residuals)** | See §3 |
| Impeccable P2 | **PASS** | Divider between toggles and tabs, caution reasons shown in the hero, mobile button reads "Export unsigned", italic font files removed, copyable `hpm serve` chip, no ✓ next to the brand |
| R2 Minors | **~85%** | Still open: the "full bar beside —" on the hazard certificate (still shows in CVD+, 03c); only 4 modules visible in Score; internal ID `makina:makina_core_v2` |
| DESIGN.md / design.json | **PASS** | Thorough and accurate. Two drifts: the active nav item has no Cobalt underline ([DESIGN.md:378](DESIGN.md:378)), and the nested sealed card |
| phase4-ux-qa.md | **One overclaim** | Row 9 says "clean `Matures in 27 days` ellipsis", but the 05 rows at L2 and L3 read "Matures in 2…" and "Matures in …" |

## 3. Remaining findings (all Minor)

**Data truth (P2)**
1. **Exit gap in bps doesn't match the amounts.** The backend sends a rounded-up whole number (41), and the UI formats it with one decimal ([ReviewDeskView.tsx:450](apps/web/src/features/review-desk/ReviewDeskView.tsx:450)). So "−173.51 USDC (41.0 bps)" appears where 173.51 ÷ 42,804.01 = 40.5 bps. In 03b, "139.0" appears where the amounts give 138.0.
2. **The History unpriced marker is next to the wrong date.** The fixture's unpriced checkpoint is 2026-10-19. The x-axis spaces checkpoints evenly by index, so the marker lands right above the "2026-10-16" tick (07b), while Reconcile on the same page correctly says 10-19.
3. **"31 / 31 archive checkpoints" can't show gaps.** `backfillTotal` is the same array's own length ([adapters.ts:1459](apps/web/src/lib/api/adapters.ts:1459)). Missing summary fields default to 0 instead of "—" (`:1424-1427`, `:1468`).
4. **Gap Lens jumps at 400 bps.** The visible window switches from 500 to 2,000 bps at that point ([ReviewDeskView.tsx:111](apps/web/src/features/review-desk/ReviewDeskView.tsx:111)), so a 401 bps gap draws about 4× narrower than a 399 bps gap.
5. **The export cache can go stale (not reachable today).** The sealed payload is cached by `planId` only and never cleared when the review changes (`:276`, `:289`, `:167`). A re-simulation of the same plan in the same session would hand back the old payload. Nothing triggers that path yet, but it will once the Review Desk listens to SSE.
6. **The Hazard deep link opens the wrong source.** "Open step in Score" resolves the step against the starter template, not the strategy that was reviewed, so it usually says "not found" ([ScoreEditorView.tsx:264](apps/web/src/features/score/ScoreEditorView.tsx:264)). "Edit strategy to remove step" adds `&intent=remove`, which nothing reads, so both buttons do the same thing.

**Legibility (P2)**

7. **`break-all` is back in the Rail Map (regression of Round-1 M5).** The lowered call reads "r|ecipient" and "inp|utToken" ([RailMapView.tsx:783](apps/web/src/features/rail-map/RailMapView.tsx:783)). The same class splits the Hazard state-change key "0x8b4|e…48a2" (`ReviewDeskView.tsx:620`) and the sealed JSON's approval digest (`:1535`). The lowered call also uses ASCII `...` instead of `…`.
8. **Truncation.** Strata cuts maturities to "Matures in 2…" and labels to "Beefy…" ([StrataView.tsx:653](apps/web/src/features/strata/StrataView.tsx:653), `:665`). 6 of 7 Rail Map node titles are cut with no tooltip.
9. **CVD+ countdown bar.** In CVD+ the track uses `--line-control` and the fill uses `--ink-2` ([tokens.css:130](apps/web/src/styles/tokens.css:130), meter at `ReviewDeskView.tsx:1313`), so they look alike. An empty bar reads as full in 03c, and depletion is hard to see in 03.

**Polish (P3)**

10. Two "Curve ng · 310 bps" labels sit on adjacent diamonds; adding the position ID would tell them apart ([LedgerWallView.tsx:349](apps/web/src/features/ledger-wall/LedgerWallView.tsx:349)).
11. Lot quantities show as "11.60" and "7.1200" in the same column.
12. The block number is sans-serif in the hero but mono in History.
13. "Matures in 27 days" is copied up to the WETH and funding-root layers, which don't mature.
14. The offline page states the same thing twice ("Backend detail: …").
15. The Ledger Wall hero repeats its four figures.

## 4. Impeccable Nielsen re-score

| # | Heuristic | R2 | **R3** |
|---|---|--:|--:|
| 1 | Visibility of system status | 3 | **4** |
| 2 | Match between system and real world | 3 | **3** |
| 3 | User control and freedom | 3 | **3** |
| 4 | Consistency and standards | 2 | **3** |
| 5 | Error prevention | 1 | **4** |
| 6 | Recognition rather than recall | 3 | **3** |
| 7 | Flexibility and efficiency | 2 | **3** |
| 8 | Aesthetic and minimalist design | 3 | **4** |
| 9 | Error recovery | 3 | **4** |
| 10 | Help and documentation | 2 | **3** |
| | **Total** | **25/40** | **34/40 (Good)** |

Main reasons for the remaining gaps:
- **#2:** Firn/Ice metaphor terms in data labels, plus internal names (`makina:makina_core_v2`, "RiskMandate").
- **#3:** The Hazard deep link and the duplicate remove button.
- **#4:** MM/DD/YYYY date inputs, mixed precision, mixed fonts for block numbers.
- **#6:** Truncation.
- **#7:** No keyboard shortcuts and no re-simulate in place.

Severity counts: P0 = 0, P1 = 0, P2 = 9 (items 1–9), P3 = 6.

## 5. Fixes to reach ≥ 92 (expected ~94)

1. **bps:** show the backend's whole number as "41 bps", or work out bps from the amounts in one place.
2. **History:** space the x-axis by timestamp, or label the unpriced point "2026-10-19 · unpriced". Take `backfillTotal` from the backend's expected count, and render missing summary fields as "—".
3. **`break-all`:** remove it everywhere. Format the lowered call one argument per line, like the Hazard decoded call. Wrap state-change keys at `][`. Show the approval digest as its own full-width row in 4-character groups.
4. **Strata:** give the label column `minmax(22rem, 2fr)`, move the "≈ exposure" pill into the meta line, make the maturity text `shrink-0`, and add `title` attributes. **Rail Map:** widen the nodes to fill the canvas at auto-fit, or add tooltips.
5. **CVD+ bar:** give the meter track `--well` or `--line-hair` explicitly, and hide the bar when no certificate applies.
6. **Export cache:** key the sealed payload on `executionId + approvalDigest`, and reset `exportState` and `digestInput` when the execution ID changes.
7. **Hazard buttons:** drop "Edit strategy to remove step" until `intent=remove` does something, and load the reviewed strategy into Score so the step link resolves.
8. **Polish:** position IDs in Gap Map labels; consistent quantity precision and block-number font; implement the nav underline or remove it from DESIGN.md; settle the nested-card rule in DESIGN.md; correct row 9 of the QA report.

VERDICT: CHANGES REQUESTED (91/100)
