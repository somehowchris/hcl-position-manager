# Glacier workbench UX plan

## Vision

The workbench should make the next operator decision obvious and keep the evidence for that decision within reach. Strategy authoring leads into trace and review. Portfolio monitoring leads into the owned claim, its valuation, or the dated checkpoint that explains a change. Each route gets one clear starting point, precise feedback and an accessible path to the underlying records.

IMG_1563 sets the order of the certified Review page. A centered decision sits in a continuous color field. A broad curved landscape leads to a compact central certificate and its connected evidence. IMG_1562 supplies clay, coral and plum, while IMG_1564 informs the depth of the artwork and the response to interaction. Analysis uses quiet surfaces, aligned edges, measured plots and clear selection. Blue identifies actions and focus. Risk states retain their labels, glyphs and patterns. Movement follows evidence selection and respects reduced motion.

The Impeccable review prioritizes orientation, readable evidence and error recovery. Taste informs the shared layout, aligned edges and viewport checks in the running app. The workbench uses its existing six routes, API contracts, fonts and art. [Impeccable](https://github.com/pbakaus/impeccable) · [Taste](https://github.com/Leonxlnx/taste-skill)

The reference audit at `f6246f4` found that the artwork sat inside a status banner and equal-weight graph steps competed with the selection. The [Affect UI inventory](AFFECT_UI.md) maps the catalog to workbench needs and records the acceptance criteria.

## Baseline audit

| Priority | Operator problem | Evidence | Required change |
|---|---|---|---|
| P1 | Export can appear to use the Joint comparison amount | The Review hero and export rail use the selected valuation even though the certified source is Solo. | Keep the certificate and its exact amount visible at every export action. Label Joint comparison in the evidence area. |
| P1 | Returning from review loses an edited strategy | Score holds source in component state and its handoff points to the latest review. | Preserve the draft in its tab. Clearly identify the active simulated result and suppress stale handoffs. |
| P1 | A sticky mobile menu can open outside the visible viewport | At 390px, opening the menu from a scrolled page renders the panel above the viewport. Escape leaves it open. | Attach the panel to the sticky header, focus a route, support Escape and restore trigger focus. Cover tablet widths and localized labels. |
| P1 | The map can focus a clipped step and trap a touch gesture | The canvas clips nodes. Focus does not reveal them. Pointer capture lacks cancellation handling. | Keep the focused step visible, restore page scroll, allow cancellation, and provide the equivalent step list at every width. |
| P1 | History can export evidence for another query | A pending query replaces submitted context while the prior payload stays visible. Address, method, window and chain checks must govern exports. | Bind the completed response to its query, disregard stale responses and gate export until provenance matches. |
| P1 | Grid selection and owned totals can imply the wrong underlying record | Fleet uses a row index across sort and filter changes. Strata totals can replace unavailable amounts with zero. | Track selection by ID and reveal its focused row. Preserve unavailable values and explicitly mark incomplete owned totals. |
| P2 | Compact controls and selected states can lose legibility | Rendered Storybook exposed sub-24px Strata controls, a sticky header collision and an overflowing inspector label. Gate 4 found poor text contrast on the dark selected row. The Review flow scaled labels below reading size at phone width. | Increase touch target height, keep selected-row text legible in each theme, preserve sticky layering, and let the flow scroll inside its frame at a readable scale. |

## Plan check

A separate reviewer checked the plan against the source and existing tests. Review’s handoff compares both expected IDs with every available session result. The export surface uses the reviewed Solo simulation amount. The certificate binds bytes, approvals and expiry. History compares raw address, chain, cost-basis method and inclusive Unix bounds before display normalization. Missing owned valuations make the corresponding total incomplete.

## Implementation and acceptance

### Composition

The desktop header aligns execution and portfolio navigation to the same edges as the working surface. On certified Review, the header carries the verdict field's plum onto the first fold. The certified Solo amount, expiry and action remain together above the curved horizon. The stippled landscape fades into paper, with one narrow certificate connected to valuation, flow, net asset flows and guards. The two tab links open the relevant view and move focus to the evidence. On a phone, the links follow the certificate in reading order and the export dock measures its actual position when revealing a focused control.

Rail Map traces the selected operation's direct prerequisites and dependents in their chain and bundle context. The inspector keeps input, output and base value near the selected operation. Score places source and results beside each other at wide widths and keeps source first on phones. Fleet ties the comparison and selected plot point to an exact row. Strata leads with owned totals and the selected claim path. History leads with the dated query and timeline, then the pinned checkpoint and its attribution.

| Surface | Intent | Acceptance |
|---|---|---|
| Shell | Find a destination and understand current context | Group strategy, review and rails as execution. Group Fleet, Strata and History as portfolio. The menu remains usable after scroll, closes on Escape and exposes a connection state from 320 to 1440px. |
| Review Desk | Decide whether the certified action can be exported | Put the certified amount, expiry and next action together. Solo/Joint can change analysis. Export and its displayed certificate remain tied to the same review. Keep flow labels readable and preserve selected-path emphasis when using the keyboard and pointer together. |
| Rail Map | Inspect a step and its direct dependencies | Selecting or focusing a step reveals it and a readable detail view. Pointer cancellation releases the gesture. Mouse, touch and keyboard can reach the same evidence. |
| Strategy Score | Edit, simulate and return to the same draft | The editor is immediately reachable on a phone. Navigating to review and back preserves the current tab’s draft. Only a current simulation offers a review handoff. |
| History | Pin the exact dated observation and export it with its provenance | Responsive plots keep a common horizontal scale. Preview and pin work by mouse and keyboard. CSV/JSON remain locked while query provenance is ambiguous. |
| Ledger Wall | Locate and inspect a stable fleet record | Selecting a chart or queue item reveals its matching grid row. Sorting preserves ID. Filtering follows documented selection behavior. Virtualization preserves a valid keyboard target. |
| Strata | Distinguish owned capital from explanatory exposure | A missing value remains missing in summaries. Collapsing a branch selects the visible ancestor when it hides the inspected row. |

## Verification

Text and controls must render for light, dark, CVD+, forced colors and reduced motion. Use 320, 390, 768, 1024 and 1440px to cover touch layout, tablet transitions and desktop hierarchy. Exercise localized labels and real application fixtures. Test the operator paths directly, including stale results, missing amounts, clipped graph steps and browser navigation. Run the production build, typecheck, lint, accessibility checks and focused functional tests.

### Critical user journeys

| Journey | Storybook evidence | Route evidence |
|---|---|---|
| Author strategy, simulate, review the exact result and return to the draft | [Score diagnostic and edit](../apps/web/stories/Score.stories.tsx) | [Score continuity](../apps/web/e2e/score-continuity.spec.ts) and [Workbench journey](../apps/web/e2e/workbench-journey.spec.ts) |
| Trace a dependency, switch layout and inspect the same step | [Rail inspection, zoom and the multi-wave plan](../apps/web/stories/Rail.stories.tsx) | [Rail interactions](../apps/web/e2e/rail-interaction.spec.ts) |
| Compare exit bases, inspect a flow and export verified bytes | [Review verdicts, valuation and provenance](../apps/web/stories/Review.stories.tsx) | [Workbench journey](../apps/web/e2e/workbench-journey.spec.ts) and [Gate 5](../apps/web/e2e/gate5-functional-screenshots.spec.ts) |
| Find a position and follow its ownership | [Fleet filter and Strata inspector](../apps/web/stories/Portfolio.stories.tsx), [valuation coverage states](../apps/web/stories/Recovery.stories.tsx) | [Portfolio integrity](../apps/web/e2e/portfolio-integrity.spec.ts) |
| Reconstruct an inclusive UTC window and pin an exportable observation | [History checkpoints and attribution](../apps/web/stories/History.stories.tsx) | [History integrity](../apps/web/e2e/history-integrity.spec.ts) and [Gate 5](../apps/web/e2e/gate5-functional-screenshots.spec.ts) |
| Recover from an empty result, an offline backend or a dismissed menu | [Empty and offline states](../apps/web/stories/Recovery.stories.tsx) | [Workbench journey](../apps/web/e2e/workbench-journey.spec.ts), [Gate 4](../apps/web/e2e/gate4-a11y-i18n.spec.ts) and [Gate 5](../apps/web/e2e/gate5-functional-screenshots.spec.ts) |

From `apps/web`, use `npm run storybook` to inspect the states and theme controls. `npm run test:storybook` builds the static stories and runs Playwright with axe. Stories import canonical Rust fixture data through a Vite alias confined to Storybook.

Run `npm run build` followed by `E2E_START_SERVER=1 npm run test:cuj` to exercise production routes with Playwright fixtures. Set `E2E_BASE_URL` to target an existing Next.js instance. The [rendered matrix](../apps/web/e2e/workbench-visual.spec.ts) captures all six routes at 320, 390, 768, 1024 and 1440px. Additional profiles cover dark mode with CVD+, forced colors and reduced motion. The checks exercise keyboard focus on Review tabs, Rail dependencies and the History checkpoint. Both suites run in [web CI](../.github/workflows/ci.yml).

For the live integration gate, start `hpm serve` with a Base RPC and a shared local session token. Run production Next.js with the same token and `HPM_API_INTERNAL_URL` pointing at that backend. Gate 5 verifies session isolation, compile, plan, simulate and the exact Review handoff, plus fixture-driven export, expiry and recovery. Touch interactions are emulated in Chromium.

### Redesign verification

The Review composition revision compares the previous banner and wide export sheet at `342ae09` with the centered verdict, curved contour field and certificate links. The production visual matrix captures the full desktop composition, the first fold and the scrolled certificate. Its assertions check that the field spans the viewport, the verdict and certificate are centered, the artwork decodes, forced colors hides the decorative field and the mobile action remains reachable. A production journey verifies the certificate link, native fragment focus and the Valuation and Flow states. The forced-colors contrast gate covers the expiry and certificate status.

The new composition uses fixture data. The separate live Base journey verifies the exact handoff and its export lock. Local captures and logs are under `apps/web/test-results/reference-revision/`.

| Check | Result | Evidence source |
|---|---|---|
| Before and after | The six-route comparison pairs 390, 768, 1024 and 1440px. The Review revision adds a continuous desktop composition and paired desktop and phone views showing the certificate. | Production Next.js with canonical Rust fixtures |
| Static Storybook | 15 Chromium cases and 17 captures. Axe and browser request isolation passed. | Canonical Rust fixtures via the Storybook alias |
| Production journeys and visual profiles | 25 interaction cases and eight visual profiles. Checks include touch, keyboard, certificate evidence links, focus above the wrapped Review dock, delayed export, wallet query recovery, locale, dark/CVD+ and forced colors. | Production Next.js with Playwright fixture routes |
| Accessibility and functional gates | All 52 cases passed. Gate 4 logged zero axe violations across 38 audits. Six cold desktop loads measured zero CLS and zero page overflow. Separate 390px probes measured zero CLS in Review and Score. | Live workbench startup and Rust integration, with fixtures for populated financial states and byte-for-byte unsigned export checks |
| Backend and source | The Base-backed Score journey compiled, planned, simulated, connected SSE and returned the exact Review as `preview_offline`, with export locked. The demo export block and upstream source-header probes passed in a separate proxy run. | Local `hpm serve` over eRPC, plus a loopback source-header fixture |
| Build and policy | Production build, app and Storybook typechecks and lint, npm audit, palette, OpenGrep and generated docs passed. | Local release validation |

The captured phone and touch behavior uses Chromium emulation. The shared T3 browser launcher was blocked by AppArmor. Playwright supplied the browser captures and interaction validation.

### Verification results at `f6246f4`

| Check | Result |
|---|---|
| Static Storybook | 11 stories, 12 Chromium tests and 14 captures. Axe checks reported zero violations and browser requests stayed inside the static Storybook. The manager's theme and viewport controls were also exercised manually. |
| Critical journeys | 23 Chromium tests. The same suite ran with Playwright-controlled fixtures and with the live local API connected. The responsive matrix captured 28 populated views. |
| Existing accessibility and functional gates | 37 Gate 4 cases and 15 Gate 5 cases. The live API returned an offline-witness preview for the compiled strategy and Review kept export locked. The six live route layout-shift measurements were zero. |
| Build and policy | Production Next.js build, app and Storybook lint, app, Storybook and E2E typechecks, npm audit and all 66 palette checks passed. |

The requested Opus design review hit its provider usage limit. The coordinator performed the visual critique, and separate engineers audited the rendered UI, tested the interaction paths and checked the implementation plan.

[Project plan](../PLAN.md) · [Execution state](../STATE.md) · [Design system](../DESIGN.md)
