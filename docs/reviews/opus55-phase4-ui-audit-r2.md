<!-- Archived verbatim from Claude Opus 5.5 (xhigh) Phase 4 Round-2 Firn & Ice Visual & UX Re-Audit (2026-11-29). -->

# Glacier Ledger UI re-audit: Phase 4 Round 2 ("Firn & Ice")

**Result: CHANGES REQUESTED, 73/100, with 1 Blocker.**

The redesign worked visually. The bevels are gone, and the warm paper, the single cobalt verdict band, the Instrument Serif headlines and the stipple-versus-solid motif now read as a deliberate brand rather than Silverlight-era software. All 3 Round-1 Blockers are fixed, and 7 of 12 Majors pass outright.

The re-audit found a new Blocker, though: the export buttons get around the Tier-2 signing gate. It also found several places where a chart or figure shows something different from the underlying data. These are trust defects, and a signing tool can't ship with them.

What I did: I looked at all 17 After screenshots, cropped detail areas at 2×, and compared them with the Before shots. I read the source for every Round-1 item. I checked the History fixture's numbers with a short Python script that only read data. I edited no files, ran no git commands and started no servers. The axe, CLS and Playwright figures are taken from `phase4-ux-qa.md`; I did not rerun them.

## 1. Scorecard

| Dimension | Weight | R1 | **R2** | Main reasons for points lost |
|---|---:|---:|---:|---|
| Visual restraint and craft | 15 | 8 | **12** | Too many cards, including cards inside cards (certificate box, Guard Pin, 6 Attribution cards, Strata inspector boxes); two tab groups share one row with two active underlines; leftover pill-style toggles and nav highlight |
| Typography and tabular legibility | 15 | 10 | **12** | Truncation everywhere (every Rail Map node title; Strata meta text cut mid-word); internal snake_case IDs shown as copy; ASCII `->` and `2^256-1`; literal backticks |
| Safety and trust | 22 | 10 | **12** | New Blocker (gate bypass); the Gap Lens looks the same for every spread; critical evidence clipped off-screen; review queue capped at 4; made-up ABI call and zero-PnL values; wrong PnL and attribution maths |
| Layout and density | 18 | 10 | **13** | Rail Map's default view cuts off the graph; Strata tree guides still broken into per-row hooks; Gap Map plots 48 of 520 positions |
| Accessibility, CVD+, i18n, mobile | 18 | 12 | **14** | Step strip shows state by colour only and screen readers hear nothing; English left in de-CH in the Strata inspector, Hazard Slab, Ledger Wall headline and disabled-reason text |
| Originality and tactile craft | 12 | 5 | **10** | The real step up. Small deductions: the Gap Lens doesn't actually zoom, and the "Attribution Bridge" is a set of cards rather than a bridge |
| **Total** | **100** | **55** | **73** | Target is ≥ 92 with 0 Blockers |

## 2. Round-1 verification

| ID | Round-1 defect | R2 | Evidence |
|---|---|:-:|---|
| **B1** | Certificate expiry was decorative | **PASS** | 1s server-anchored ticker, `<time>`, bar width from remaining ÷ TTL, saffron at ≤ 20s, `deriveVerdict(now)` ([ReviewDeskView.tsx:110-162](apps/web/src/features/review-desk/ReviewDeskView.tsx:110)). Screenshot 01b shows `1:59` |
| **B2** | Fail-open simulation, data invented when offline | **PASS** | `passed = can_approve === true \|\| passed === true` ([client.ts:304](apps/web/src/lib/api/client.ts:304)); proxy returns 503 problem+json including SSE; demo data only behind `HPM_DEMO=1` and marked not signable ([route.ts:233-240](apps/web/src/app/api/hpm/[...path]/route.ts:233)). Screenshot 11 is correct |
| **B3** | Fixtures in production, public scenario switcher | **PASS** (one leftover, see M-9) | `golden-fallback`, `REVIEW_SCENARIOS` and `mock-data` return 0 hits; the switcher is gone; the review comes from `GET /v1/review/latest` |
| M1 | Seal ring distorted | **PASS** | No `viewBox`, `pathLength=1`, `calc(100% - 3px)` ([Surfaces.tsx:88-107](apps/web/src/components/glacier/Surfaces.tsx:88)) |
| M2 | Ghost/Solid gap invisible; dimension line meaningless | **FAIL** | The gap is visible now but always the same width (Blocker/Major list, M-1) |
| M3 | Proceeds Bridge lost magnitude | **PASS** | Floating waterfall proportional to total costs ([ReviewDeskView.tsx:773-829](apps/web/src/features/review-desk/ReviewDeskView.tsx:773)) |
| M4 | Rail Map text < 11px | **PARTIAL** | 11.4px floor met; no fit-to-content, so the graph is clipped at default zoom (M-7) |
| M5 | Rail Map collisions, nesting, `break-all` | **PASS** | Corner brackets, `whitespace-pre` with horizontal scroll. The inspector content is now invented, though (M-6) |
| M6 | Strata legibility | **PARTIAL** | Fixed rows, sticky owned total and composition column all done. Meta text is cut mid-word ("pendle matui", 05); tree guides still per-row hooks; label column still narrow |
| M7 | Charts lack scales | **PASS** (scope) | Gap Map axis ticks, History date axis, unpriced marker on the baseline, legend. Sampling defect is new (M-4) |
| M8 | de-CH (H3/H5) | **PARTIAL** | Every specific Round-1 item is fixed (screenshot 10). New English left over: [StrataView.tsx:614-687](apps/web/src/features/strata/StrataView.tsx:614), Hazard Slab "Decoded Call"/"Simulated State Diff" ([ReviewDeskView.tsx:408](apps/web/src/features/review-desk/ReviewDeskView.tsx:408), `:420`), disabled-reason text (`:1423-1425`), Ledger Wall headline template ([LedgerWallView.tsx:228](apps/web/src/features/ledger-wall/LedgerWallView.tsx:228)), and inline `isDe ? … : …` strings (`:333-353`) |
| M9 | Editor font fell back to system monospace | **PASS** | `.cm-scroller` uses `var(--font-mono)` ([HclCodeMirror.tsx:160](apps/web/src/features/score/HclCodeMirror.tsx:160), [tokens.css:532](apps/web/src/styles/tokens.css:532)) |
| M10 | Mobile Sign bar lacked context | **PASS** | Sticky bar shows `0x60c9…f09e · expires in 2:00 · 42,630.50`; preferences moved into the menu (09) |
| M11 | Arbitrary Tailwind values | **PASS** | 0 arbitrary px/ms classes |
| M12 | Brand identity | **PASS** | Peak mark, Instrument Serif display, cobalt band, stipple, alpine art, dot field. Residual card-heavy layout counted under dimension 1 |

**Round-1 Minors:**
- **PASS:** U+2011 hyphen; uppercase mono chrome; signed zero; ISO dates; History address input clipping; screenshot coverage (CVD caution and hazard, full-page shots, Reconcile).
- **PARTIAL:**
  - Placeholder data: Anvil addresses; every fleet row shows `+17.40%` APY; the scatter has a sawtooth pattern.
  - Internal IDs used as copy: `high_exit_friction`, `pendle_v4 (310 bps)`, `hpm_core`, "Geist Mono · CodeMirror 6", "RFC 4180", "REVM 42".

## 3. Remaining findings

### Blocker

**N-B1. The export buttons get around the Tier-2 digest gate, and the Hazard Slab offers export with a false success message.**
- The Sign button requires `digestMatched` ([ReviewDeskView.tsx:167-173](apps/web/src/features/review-desk/ReviewDeskView.tsx:167)). "Copy unsigned EIP-1559 JSON" and "Download unsigned JSON" are disabled only for `isDemo || isExpired` (`:1433`, `:1441`).
- In a Tier-2 case (03b), a user can skip the `ed167c` confirmation, click Copy, and `POST /v1/execute` returns the payload. The backend only checks `can_approve`, which is true for `tier_2_caution_digest` ([strategy.rs:850-858](crates/hpm-api/src/handlers/strategy.rs:850), `:1442`). The unsigned transaction lands on the clipboard without the confirmation the Sign button enforces.
- Inside the critical "Do not sign." slab (03c), Copy is offered with no gating at all (`:441-447`). A blocked plan has no certificate, so `buildUnsignedPayload` falls through to a stub JSON (`:201-211`). The UI still reports "Copied unsigned EIP-1559 payload to clipboard." (`:221`).
- The override-phrase input (`overrideInput`) is never read anywhere, so it does nothing.
- **Fix:**
  1. Gate every export path on the same predicate as Sign (`signUnlocked`).
  2. Remove export from the Hazard Slab.
  3. Never label the stub as an EIP-1559 payload.
  4. Either wire the override flow through the server or remove the input.
  5. Make `/v1/execute` require the 6-character suffix when the tier is `tier_2_caution_digest`.

### Majors

**M-1. The Gap Lens shows the same picture for every spread, and the dimension line isn't aligned with the bars.**
- `solidEndPct = max(66, min(84, 100 − max(16, ratio·300)))` gives exactly 84% for any gap under 533 bps ([ReviewDeskView.tsx:278-283](apps/web/src/features/review-desk/ReviewDeskView.tsx:278)).
- As a result, 41 bps (01), 139 bps (03b) and 312 bps (03c) render pixel-identical gap bands. The axis break `//` is fixed at x = 334, and the caption `0 … // … 42,804.01` shows no zoomed range.
- The bars are drawn in an SVG with `viewBox="0 0 600 28"` and the default `meet` scaling, so they sit letterboxed inside a wider box (`:618-620`, `:671-673`). `DimensionLine` uses percentages of the full width ([Surfaces.tsx:231-259](apps/web/src/components/glacier/Surfaces.tsx:231)). In 01 the ticks sit at x ≈ 1217–1372 while the gap spans ≈ 1170–1302.
- **Fix:**
  - Derive the lens window from the actual gap (for example `[exit − 2·gap, mark]`) and print that range.
  - Use one coordinate system for the bars and the dimension line: `preserveAspectRatio="none"` on non-text SVGs, or HTML bars.

**M-2. The Hazard Slab clips the critical evidence.** In 03c, `USDC.approve(spender=0x8b4e…c48a2,` cuts off before the amount, and the state diff stops at `115,792,089,237,316,195,423,`. The thing that makes the call dangerous, the unlimited amount, is off-screen behind a scroll ([ReviewDeskView.tsx:409-427](apps/web/src/features/review-desk/ReviewDeskView.tsx:409)).
- **Fix:** show the decoded arguments as a key/value list, wrap at argument boundaries, and render `type(uint256).max` as "Unlimited (2²⁵⁶−1)".

**M-3. The review queue is capped at 4 and the count is reported wrong.** `exceptions = …filter(…).slice(0, 4)` ([LedgerWallView.tsx:108-111](apps/web/src/features/ledger-wall/LedgerWallView.tsx:108)). That capped length feeds "4 items needing review" (`:228`), "4 review queue items" (`:279`) and "4 items" (`:289`), next to "13 elevated" (`:275`; screenshot 06).
- **Fix:** count every exception, sort by severity, show the top N plus a "+9 more" link that applies the `risk:` filter.

**M-4. The Gap Map plots the first 48 of 520 positions.** `allRows.slice(0, 48)` ([LedgerWallView.tsx:184](apps/web/src/features/ledger-wall/LedgerWallView.tsx:184)). Screenshot 06 shows no points above about 15k, while the table's top rows are about 143k. Positions in the `caution` band render as the nominal teal circle (`:411-433`), even though the queue marks them with ⚠.
- **Fix:** plot all positions (or bin them by density) and give caution its own glyph.

**M-5. Wrong financial figures.**
- **History attribution:** the series fields are cumulative, but the view adds them up across all 31 checkpoints ([HistoricalAnalyticsView.tsx:268-285](apps/web/src/features/history/HistoricalAnalyticsView.tsx:268)). Native yield shows +88,985 where the fixture's final value is 5,550. Fees show −1,325.25 where the final values are 60 + 25.50 = 85.50. Neither agrees with the headline "PnL ≥ +4,832" (07b). `adapters.ts:1278-1282` makes the same mistake.
- **Strata PnL:** `selectedPnl = endNav − principal` ([StrataView.tsx:296](apps/web/src/features/strata/StrataView.tsx:296)) shows +42,418.40 "Net Attribution PnL" for a layer with zero principal (05).
- **Invented zeros:** lot realized and unrealized PnL and borrow interest are hard-coded to `0` and shown as `0.00` ([adapters.ts:1245](apps/web/src/lib/api/adapters.ts:1245), `:1265-1266`).
- **Cost-basis labels:** the mapping turns `specific_id` into "LIFO" and `weighted_average` into "HIFO" (`:1288`). The query asked for HIFO, the results are FIFO, and nothing flags the mismatch (07).
- **Fix:**
  - Take the last cumulative value, or the difference between window ends.
  - Add a check that the bridge sum equals PnL, with a badge when it doesn't.
  - Render unknown values as "—".
  - Map cost-basis methods one-to-one.

**M-6. The Rail Map's "Lowered ABI Call" is invented.** The adapter builds `${protocol}.${kind}(node_${idx}) // target=…`, and the protocol defaults to `"hpm_core"` ([adapters.ts:327](apps/web/src/lib/api/adapters.ts:327), `:363`). Screenshot 04 shows `hpm_core.bridge(node_2) //` for an Across `depositV3` step.
- **Fix:** show the real lowered call, or "Not available".

**M-7. The Rail Map's default view cuts off the graph.** The initial zoom is fixed at 0.95 with no fit-to-content ([RailMapView.tsx:45](apps/web/src/features/rail-map/RailMapView.tsx:45)). In 04 the "Pendle…" node is cut at the canvas edge, the guard step is off-screen, about 130px sits empty at the bottom, and every node title is truncated.
- **Fix:** fit to content on mount with a floor of 0.9, below which nodes switch to compact pills; allow node titles to wrap to two lines.

**M-8. The step strip shows state by colour only (an accessibility regression from v1).** The dots are `aria-hidden`, there is no visually hidden state text, and done, pending, critical and failed differ only by colour ([Surfaces.tsx:362-383](apps/web/src/components/glacier/Surfaces.tsx:362)). In 03c, Certify (critical) and Sign (failed) are the same garnet dot. axe won't catch this.
- **Fix:** use `StatusGlyph` at 12–14px for each step, plus `sr-only` state text.

**M-9. Placeholder addresses in production defaults.** Anvil account #1, whose private key is public, is pre-filled as the History query address ([HistoricalAnalyticsView.tsx:45](apps/web/src/features/history/HistoricalAnalyticsView.tsx:45)) and as `owner` in the starter strategy ([ScoreEditorView.tsx:69](apps/web/src/features/score/ScoreEditorView.tsx:69)). Screenshot 07 also shows results for `0x7A93c4…2A38` while the input reads `0x3C44…93BC`, with no warning.
- **Fix:** leave these fields empty and required, and check that the response address matches the query address.

### Minors
- **Review Desk:**
  - Two separate tab groups share one underline row with two active underlines (01). Add a divider or labels.
  - The digest chip shows 4 hex characters (`…167c`) while the gate asks for 6 (`ed167c`); the gate also prints the answer inline (03b).
  - The override placeholder `ACK-UNLIMITED-ALLOWANCE` doesn't match the required `…-8B4E` (`:461`).
  - In the hazard state, the certificate bar renders 100% full beside "—" (03c).
  - The caution tier colours "expires in 2:00" saffron, which clashes with the ≤ 20s saffron meaning (03b).
- **Strata:** `truncate` is applied to a flex container, so the meta text clips without an ellipsis ([StrataView.tsx:454](apps/web/src/features/strata/StrataView.tsx:454)). Raw flags like "clmm narrow tick band" and "Onchain weth" are shown as copy.
- **Ledger Wall:** raw reason codes replaced v1's plain-language sentences; the chain/protocol column still truncates ("Ethereum Mainn… morpho_bl…"); every row shows an identical `+17.40%` APY.
- **History:**
  - The checkpoints start 2026-08-29, before the From date of 09/01.
  - Reconcile silently drops the 2026-11-01 CSV row (07c).
  - Fixture block numbers (Base #24.9M / #25.9M) are about half what Base's 2s cadence would reach by November 2026 (roughly #54M).
- **Copy:**
  - Literal backticks render in "Start \`hpm serve\`" (11; from [route.ts:41](apps/web/src/app/api/hpm/[...path]/route.ts:41)).
  - "REVM 42" reads oddly; plurals are faked as "delta(s)" and "receipt(s)".
  - ASCII `->` in "(Mainnet -> Base)" and `2^256-1`.
  - The "CRITICAL:" prefix repeats "Do not sign.".
- **Score:** the "Catalog" filter tab wraps onto a second line (08); "Geist Mono · CodeMirror 6" is shown as UI copy; only 4 modules are visible.
- **de-CH:** "Finalisiert" is used for a step that hasn't started; the verdict says "Unterschriftsreif" while the button says "Signieren".
- **Brand:** the sidebar footer puts the "succeeded" ✓ status glyph next to the brand name. The cyan selected-nav highlight and pill-style theme toggle are v1 leftovers.
- **QA report:** §3.1 describes Round-1 Blockers 2 and 3 incorrectly (it cites `mock-data.ts` and "placeholder data" instead of fail-open behaviour and the scenario switcher), and it claims 0 Majors.

**Suggested fix order:** N-B1 → M-5 → M-1 → M-3 and M-4 → M-2 → M-8 → M-6 and M-7 → M-9 → Minors. Fixing N-B1 and M-1 through M-8 should reach about 90–93.

VERDICT: CHANGES REQUESTED (73/100)
