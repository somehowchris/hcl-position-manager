<!-- Archived verbatim from Claude Opus 5.5 (xhigh) Phase 4 Round-4 Final Visual & UX Sign-Off (2026-11-29). -->

I'm signing off: **95/100**, up from 91, with 0 Blockers and 0 Majors. All 8 Round-3 items are fixed, and I checked each one in the screenshots, the source, `DESIGN.md` and the QA report.

I looked at all 18 After PNGs and made 2× crops of the meter, sealed confirmation, Hazard state change and History axis in the scratchpad. I read the source behind every item and re-checked the numbers by hand. I took the axe, CLS and Playwright results from `phase4-ux-qa.md` without rerunning them. I edited no files, ran no git commands and started no servers.

## 1. Scorecard

| Dimension | Wt | R1 | R2 | R3 | **R4** | Points still lost |
|---|--:|--:|--:|--:|--:|---|
| Visual restraint and craft | 15 | 8 | 12 | 14 | **14** | The sealed JSON box cuts off mid-key ("zero_key_custody_un…") with no sign that it scrolls; 3 of 5 Strata labels still end in "…" |
| Typography and tabular legibility | 15 | 10 | 12 | 13 | **14** | Strata ellipses (they now have `title` attributes) |
| Safety and trust | 22 | 10 | 12 | 20 | **21** | The kernel rounds bps up and nothing tells the user; the Score deep link asks the user to paste the reviewed strategy instead of loading it |
| Layout and density | 18 | 10 | 13 | 16 | **17** | Strata label column is wider but long paths still cut off |
| Accessibility, CVD+, i18n, mobile | 18 | 12 | 14 | 17 | **17** | Native date inputs still show MM/DD/YYYY |
| Originality and tactile craft | 12 | 5 | 10 | 11 | **12** | The export now ends on a strong final moment: the digest in 4-hex groups with the 6-hex tail emphasised to check on the hardware device. Ledger Wall no longer repeats its figures |
| **Total** | **100** | 55 | 73 | 91 | **95** | |

## 2. The 8 Round-3 items

| # | Item | R4 | Evidence |
|---|---|:-:|---|
| 1 | Fake bps decimal | **PASS** | Every bps value uses `decimals: 0` ([ReviewDeskView.tsx:555](apps/web/src/features/review-desk/ReviewDeskView.tsx:555), `:1059`). Screenshots show "41 bps" (01/02/03/09/10), "139 bps" (03b), "312 bps" (03c) and "41 bps Bewertungslücke" in de-CH |
| 2 | History x-axis and `31 / 31` | **PASS** | x is placed by timestamp ([HistoricalAnalyticsView.tsx:278](apps/web/src/features/history/HistoricalAnalyticsView.tsx:278)) and the exit-gap strip uses the same axis. In 07b the "2026-10-19 · unpriced" marker sits at 54.2% of the axis; the date predicts 48/88 = 54.5%. The header reads "30 / 31". Missing summary fields are `null` and show "—" ([adapters.ts:1441](apps/web/src/lib/api/adapters.ts:1441)) |
| 3 | `break-all` | **PASS** | 0 hits in `apps/web/src`. The lowered call is one argument per row (04), the state-change key wraps at `][` (03c), and the digest is in 4-hex groups (01c). The only wrap rule left is `wrap-anywhere` on mono values ([Surfaces.tsx:687](apps/web/src/components/glacier/Surfaces.tsx:687)), which breaks a word only when it would overflow |
| 4 | Strata and Rail Map truncation | **PASS (residual)** | Strata label column is `max(22rem, 42%)` with `title` attributes ([StrataView.tsx:510](apps/web/src/features/strata/StrataView.tsx:510), `:653`, `:672`). "Matures in 27 days" now appears only on L3 Pendle (05). The Rail Map is full width at 85% and all 7 node titles show in full, with `line-clamp` and `title` as a fallback (04) |
| 5 | CVD+ meter and Hazard meter | **PASS** | The track is the recessed well colour with a hairline outline, and the CVD+ fill is ink ([tokens.css:542](apps/web/src/styles/tokens.css:542)); the 2× crop separates them clearly. The meter is removed entirely on Hazard ([ReviewDeskView.tsx:289](apps/web/src/features/review-desk/ReviewDeskView.tsx:289)); 03c shows "Simulation certificate —" |
| 6 | Export cache | **PASS** | The cache is keyed on plan, ExecutionId, digest and expiry. A new ExecutionId or digest clears the payload, the notice and the typed suffix (`:240`), and an answer that arrives after the review changed is thrown away (`:388`) |
| 7 | Hazard buttons | **PASS (residual)** | One action, "Open step in Score" (`:821`, 03c). A step that isn't in the editor now shows an honest notice: "Reviewing step … — paste or load your strategy score to edit" |
| 8 | Polish bundle | **PASS** | Gap Map labels now carry `pos-474` and `pos-517` (06). Lot quantities are consistently 4 decimals (11.6000 / 7.1200). Block numbers use the mono font everywhere. The nav underline is implemented ([tokens.css:535](apps/web/src/styles/tokens.css:535)) and matches [DESIGN.md:378](DESIGN.md:378). The One Card Rule is settled (`DESIGN.md:347`, `:385`) and the sealed section is separated by a hairline (01c). QA report row 9 is now accurate |

Other Round-3 minors also fixed: the Gap Lens no longer jumps at 400 bps (the zoom window is continuous, `:143`), the offline page no longer repeats itself (11), the Ledger Wall hero no longer repeats its figures, and the Score catalog shows 8 modules (08). I found no overclaims in `phase4-ux-qa.md` this round.

## 3. Remaining findings (all P3, none blocking)

1. **The kernel rounds bps up and nothing says so.** `Rounding::Up` ([risk_guards.rs:105](crates/hpm-kernel/src/risk_guards.rs:105)) makes 590.70 ÷ 42,804.01 = 138.0 show as "139 bps". Strata L0 shows 41 where the amounts give 40.09, and Aave shows 36 where they give 35.03. Reconcile deltas round half-up. Rounding up is the safe choice and matches the guard decisions, but it should be stated in a tooltip and in `DESIGN.md:388`.
2. **The sealed JSON box cuts off with no scroll cue** (01c). Add a fade on the right edge or a wrap toggle.
3. **Strata long paths still end in "…" on 3 of 5 rows.** A `title` attribute doesn't help keyboard users. The Layer Attribution panel does show the full path.
4. **The backend doesn't send `expected_checkpoints`.** The adapter is ready for it, but checkpoints the backend never returned still can't show up as missing.
5. **The Score deep link can't load the reviewed strategy yet.** The notice says so honestly.
6. **Carried over:** native date inputs show MM/DD/YYYY, and the internal ID `makina:makina_core_v2` still appears in a Rail Map wave label.

## 4. Impeccable Nielsen re-score

| # | Heuristic | R2 | R3 | **R4** |
|---|---|--:|--:|--:|
| 1 | Visibility of system status | 3 | 4 | **4** |
| 2 | Match between system and real world | 3 | 3 | **3** (internal IDs, "RiskMandate") |
| 3 | User control and freedom | 3 | 3 | **4** (one Hazard action, honest deep link) |
| 4 | Consistency and standards | 2 | 3 | **4** (precision and fonts unified; date inputs remain) |
| 5 | Error prevention | 1 | 4 | **4** |
| 6 | Recognition rather than recall | 3 | 3 | **3** (Strata ellipses) |
| 7 | Flexibility and efficiency | 2 | 3 | **3** (no keyboard shortcuts) |
| 8 | Aesthetic and minimalist design | 3 | 4 | **4** |
| 9 | Error recovery | 3 | 4 | **4** |
| 10 | Help and documentation | 2 | 3 | **3** |
| | **Total** | 25 | 34 | **36/40** |

Severity counts: P0 = 0, P1 = 0, P2 = 0, P3 = 6.

VERDICT: LGTM UI (95/100)
