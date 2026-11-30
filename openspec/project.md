# OpenSpec Project Constitution — HCL Position Manager

> **Structured Config:** [openspec/config.yaml](config.yaml) | **Capabilities Index:** [openspec/specs/INDEX.md](specs/INDEX.md) | **Changes Workflow:** [openspec/changes/README.md](changes/README.md)
> **Master Plan:** [PLAN.md](../PLAN.md) | **Live State:** [STATE.md](../STATE.md) | **Docs Index:** [docs/INDEX.md](../docs/INDEX.md)

This document serves as the human-readable project constitution aligned with [openspec/config.yaml](config.yaml) (modern `Fission-AI/OpenSpec` v2 configuration).

---

## 1. System Purpose
HCL Position Manager enables institutional-grade, declarative management of complex and deeply nested DeFi positions (e.g. `WETH -> wstETH -> Aerodrome LP (fungible v2 LP or verified wrapper over Slipstream CL NFT) -> Pendle PT/YT/SY`) across hundreds of positions and multiple EVM chains (starting with **Ethereum Mainnet** and **Base**).

## 2. Core Technology Stack
- **Core Engine & CLI:** Rust (`rustc 1.100`), `alloy`, `revm`, `reth` primitives, `miette`, `thiserror`, `clap`, `tracing`, `opentelemetry`, `criterion`, `cargo-nextest`.
- **High-Performance Data & Routing:** Non-RDBMS structures — Compressed Sparse Row (CSR) hypergraphs, Structure-of-Arrays (SoA) pool state buffers, `rkyv`, `redb`, Roaring bitmaps, fixed-index arenas; Angeris et al. CFMM convex optimization with per-hop gas pruning.
- **RPC Layer:** `erpc` exclusively (initial free public RPCs such as PublicNode; swappable for self-hosted Reth nodes).
- **Backend API:** `axum` + `utoipa` (OpenAPI 3.1) + SSE/WebSocket live streaming + TypeScript codegen.
- **Frontend UI:** Next.js, TypeScript (strict), Tailwind/OKLCH token system (pastel surfaces + neon light blue core), Geist Sans & Mono, ICU i18n, WCAG 2.2 AA/AAA + CVD color-blind modes.
- **Verification & Security:** Foundry (`anvil`/`forge`/`cast`), Creusot (`creusot.rs`), `opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`, `lintapple`, axe-core, Chrome DevTools MCP + Playwright/CUA.

## 3. Non-Negotiable Rules
1. **Beautiful, First-Party Zero-`dyn`, Zero-Panic Rust:** Zero `dyn` across all first-party `hpm-*` crates and public interfaces (`xtask no-dyn`), minimal `Box`, minimal `clone`/`Copy`/`to_owned`, zero panics/`unwrap`/`expect`/unchecked indexing; pure typed HCL evaluator for all executable plans (never Rhai).
2. **Lower-Before-REVM-Before-Approval Execution Invariant (`ADR-016`):** Compile-time static checks -> offchain planning & concrete backend lowering (`hpm-lowering`) -> local REVM simulation -> user approval bound to `ExecutionId` -> byte-identical `hpm-exec` broadcast. On the schema-2.0.0 path ([ADR-029](../docs/adr/029-accounts-enforcement-approval-and-state.md)) the approval commits an intent id and one executable id per transaction, and every executable passes a fresh simulation of the same bytes before it is signed.
3. **RPC-Only Runtime Truth:** Zero DefiLlama/Subgraph/Dune/Etherscan runtime dependencies; optional CLI external swap APIs (e.g. 1inch) are untrusted hints always locally simulated in REVM.
4. **No `vm.prank` Fork Proofs:** Ephemeral Mainnet & Base proofs fund a real local EOA via signed transfers/wraps/swaps/Lido stake and broadcast real signed transactions (`eth_sendRawTransaction`) through `hpm-exec`. Impersonation and balance, storage, code or nonce cheats are forbidden; a proof may advance a local fork's clock forward only, with `evm_increaseTime` + `evm_mine`, tied to a named gate shown before and after the advance ([ADR-003](../docs/adr/003-real-eoa-ephemeral-fork-proofs.md) Amendment 1).
5. **Claim-Deduplicated Dual Valuation Transparency:** Always compute and display both onchain accounting worth and realizable swap worth (`Locked`/`Unpriced`/`NoExecutableRoute` explicit) in the user's base denominator currency without double-counting nested receipts.
6. **Durable Cross-Chain Saga & Async Guardrails:** Support `parallel_pre_async` (default) and `sequential_source_first`; reserve settled proceeds at most once (TLA+/TLC verified); always re-simulate fresh state, re-lower concrete bytes, and require explicit user confirmation at every `AfterReceipt` boundary.
7. **Zero Backwards-Compatibility Shims:** Clean semver evolution without dead compatibility layers.
8. **Verification Before Completion:** No spec, crate, or UI component is complete without passing its independent verification gate (`@spec-verifier`, all 10 mandatory GPT-6.2-sol failure cases `FC-01`..`FC-10`, automated test/scanner suite including `gitleaks`, Creusot isolated `verification/` proofs where applicable, GPT-6.2-sol / Opus 5.5 external reviews, and local Minikube full-stack deployment tests).
9. **Strict Held-Out Benchmark Discipline:** Historical analytics discovery and attribution MUST be 100% general for any EVM address via `erpc` archive RPCs — NEVER hardcode or special-case held-out benchmark addresses (`PLAN.md` Section 8). Sole exception (owner decision D6): the desired-state example 04 names `HO-02` as its holder; fork proofs read it from that file at run time and no crate, binary or public doc names it.
