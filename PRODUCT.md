# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **DeFi Treasury Operators & Risk Officers:** Managing institutional or high-value multi-chain DeFi portfolios (hundreds of nested positions across Ethereum Mainnet, Base, Optimism, and Arbitrum). They operate in high-stakes execution windows where a single bad approval, stale quote, or hidden exit spread can cause irreversible financial loss.
- **Quantitative & Protocol Engineers:** Authoring declarative HCL position strategies pinned to SHA-256 `ADR-025` protocol modules, inspecting lowered Weiroll/Multicall3/Makina execution DAGs, and verifying local REVM state diffs and gas/DA breakdowns before signing externally.
- **Portfolio Analysts & Auditors:** Reconstructing historical wallet performance (TWR, MWR/XIRR, PnL attribution, FIFO/LIFO/HIFO tax lots, and RFC 4180 CSV/JSON audit exports) strictly from archive RPC state without trusting third-party centralized indexers.

## Product Purpose

**HCL Position Manager (`hpm`) — Glacier Ledger** is a local-first, zero-custody DeFi position management and pre-execution safety workbench. It lets operators author declarative HCL strategies, compile and optimize multi-wave cross-chain execution plans, verify exact realizable unwind proceeds via local REVM simulation against pinned block state, and export strictly unsigned EIP-1559 payloads for external or hardware signing.

Success means an operator can verify in seconds whether an execution plan is safe to sign, see the exact gap between accounting mark and realizable exit proceeds, trace every nested claim-graph layer without double-counting, and trust that the interface fails closed whenever simulation, RPC quorum, or backend connectivity is compromised.

## Positioning

- **Dual-Valuation Truth (Accounting Mark vs. Realizable Exit):** Unlike portfolio trackers that report paper NAV or spot oracle marks alone, Glacier Ledger proves executable unwind proceeds via local REVM simulation with mandatory onchain post-condition guards (`HpmPostConditionGuard`) and surfaces the exact exit friction breakdown.
- **100% RPC-Only, Zero Third-Party Indexer Trust (`ADR-001`):** Portfolio discovery, recursive claim-graph unwinding, and historical analytics run strictly over JSON-RPC / eRPC with honest unpriced-gap reporting (never interpolating missing archive state or fabricating fallback success).
- **Strict Zero Key Custody (`INV-CLI-06`):** The web workbench and HTTP API never accept, store, or transmit private keys, mnemonics, or keystore passphrases; execution stops at verified, certificate-bound unsigned EIP-1559 payloads.

## Operating Context

- Local workstation Next.js web workbench (`apps/web`) communicating with the local Rust Axum API (`hpm serve` / `crates/hpm-api` on `127.0.0.1:8787`, SSE `/v1/events`) alongside the interactive `hpm` CLI (`bins/hpm-cli`).
- Six core operational surfaces:
  1. **Review Desk (`/`)** — Pre-execution verdict, certificate TTL countdown, dual valuation, proceeds bridge, gas & L1 DA breakdown, net asset flows, and unsigned EIP-1559 export rail.
  2. **Rail Map (`/rails`)** — Multi-wave cross-chain execution DAG with atomic bundles, async bridge boundaries, and lowered ABI call inspector.
  3. **Strata (`/positions`)** — Recursive claim-graph tree from base funding through ERC-4626/CLM/Pendle wrappers, separating owned totals from explanatory look-through exposure.
  4. **Ledger Wall (`/fleet`)** — Fleet-scale (500+ position) virtualized ledger, exception review queue, and log-scale exit friction gap map.
  5. **Historical Analytics (`/analytics/history`)** — Arbitrary EVM address archive-RPC reconstruction, equity & aligned gap charts, attribution bridge, tax-lot ledger, and RFC 4180 CSV/JSON export.
  6. **Strategy Score (`/score`)** — Declarative HCL authoring editor (CodeMirror 6) with SHA-256-pinned `ADR-025` protocol module catalog, live compiler diagnostics, and one-click Compile → Plan → Simulate REVM handoff.

## Capabilities and Constraints

- **Fail-Closed Safety:** Missing or errored simulation responses default to `passed: false, signable: false`. Offline `hpm-api` returns HTTP `503` (`HPM-API-OFFLINE`) and locks signing (`"Backend offline — nothing to sign."`); demo fixtures exist only behind an explicit `HPM_DEMO=1` flag with signing permanently disabled.
- **Live Certificate Expiry (`F4`):** Simulation certificates enforce a real server-clock-anchored countdown; expired certificates lock signing until re-simulated locally.
- **Zero Production Fixtures / Zero Hardcoding (`ADR-010`):** Production source code contains zero hardcoded scenarios, placeholder hashes, or special-cased wallet addresses.
- **Self-Hosted Assets Only:** All fonts and visual assets are self-hosted with zero external CDN requests at runtime.
- **Public Repository Hygiene:** Strictly public open-source repository; no private references, no internal host paths, no fabricated commercial claims or third-party testimonials.

## Brand Commitments

- **Product Name:** Glacier Ledger (`Glacier` wordmark) for HCL Position Manager (`hpm`).
- **Binding Aesthetic & Brand Direction (`ADR-026` — "Firn & Ice"):** Explicitly rejects 1990s Silverlight / WinForms double-bezel grey chrome. Anchored on the user's five visual references — `elsewhere`, `Chekkit`, `BookDem`, `Lonser`, and **especially `Dune`** — pairing warm sunlit bone paper / deep alpine night, editorial restraint, committed Cobalt-Glacier focal authority, tactile stipple-vs-solid ("Firn & Ice") dual-valuation encoding, and crisp alpine identity without ever placing decorative texture behind numbers or weakening financial safety states.

## Evidence on Hand

- Live Rust backend (`crates/hpm-api`) serving OpenAPI 3.1 endpoints, 35 verified SHA-256 `ADR-025` protocol modules (58 protocols, 130 bindings), and real local REVM simulation (`GET /v1/review/latest`, `POST /v1/{compile,plan,simulate,diff,execute,analyze}`, `GET /v1/{positions,protocols,sagas,events}`).
- Deterministic Rust-emitted golden UI fixtures (`fixtures/ui/*.json`) used strictly for test/QA `page.route` verification and `HPM_DEMO=1` non-signable previews.
- Held-out live Mainnet/Base RPC validation evidence (`docs/reviews/heldout-analytics-validation.md`) and automated WCAG/Playwright verification evidence (`docs/reviews/phase4-ux-qa.md`, `docs/reviews/screenshots/phase4/`).
- **Absences not to fabricate:** No marketing customer logos, third-party testimonials, commercial pricing tiers, or live production TVL claims.

## Product Principles

1. **Realizable truth over optimistic marks:** Always show verified exit friction beside accounting value; never hide slippage, gas, L1 DA fees, or unpriced archive gaps.
2. **Fail closed at every boundary:** Offline APIs, expired certificates, missing verification fields, and guard anomalies lock signing immediately and explain the exact recovery step.
3. **Zero double-counting, zero custody ambiguity:** Keep owned claims visually and mathematically separated from look-through exposure, and make unsigned EIP-1559 export unmistakable.
4. **Editorial clarity under pressure:** High-stakes financial screens earn calm focus through generous negative space, crisp typographic hierarchy, and clean hairline structure rather than nested chrome boxes.
5. **Universal legibility without color dependence:** Every semantic state and dual-valuation comparison remains distinguishable through shape, texture density, tabular numerals, and explicit labels across light, dark, and CVD+ modes.

## Accessibility & Inclusion

- **Normative Standard:** WCAG 2.2 AA across all text and interactive controls, WCAG 2.2 AAA (`>= 7.0:1`) on primary ink and brand verdict surfaces, WCAG 1.4.11 (`>= 3.0:1`) on non-text marks, and 100% sRGB in-gamut verified OKLCH tokens.
- **Color Vision Deficiency (`CVD+`):** Built-in CVD+ mode verified under Machado-2009 protanopia, deuteranopia, tritanopia, and achromatopsia luminance separation, reinforced by Firn stipple vs. Ice solid pattern density and distinct status glyphs.
- **Localization:** Full `en-US` and authentic Swiss German (`de-CH`, including `U+2019` apostrophe grouping, localized financial terms, and matching German verdict/CTA verbs), plus `pseudo` expansion testing and `320px`/`390px`/`1440px` responsive reflow with `forced-colors` and `prefers-reduced-motion` support.
