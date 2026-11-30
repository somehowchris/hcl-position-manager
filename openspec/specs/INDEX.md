# OpenSpec Capability Domains Index

> **Project Constitution:** [openspec/project.md](../project.md) | **Config:** [openspec/config.yaml](../config.yaml) | **Master Plan:** [PLAN.md](../../PLAN.md) | **Docs Index:** [docs/INDEX.md](../../docs/INDEX.md)

This index maps every system capability domain to its Phase 1 authoritative specification in `docs/specs/` and its target OpenSpec delta directory (`openspec/specs/<capability>/spec.md`) as capabilities transition from Phase 1 design lock into Phase 2–5 implementation.

| Capability Domain | Authoritative Phase 1 Spec | Owner | Phase 1 Status | Planned OpenSpec Path |
| :--- | :--- | :--- | :---: | :--- |
| `hcl-language` | [docs/specs/01-hcl-language.md](../../docs/specs/01-hcl-language.md) | `@lang-sim-architect` | **PASS (`#43`)** | `openspec/specs/hcl-language/spec.md` |
| `flow-graph-execution` | [docs/specs/02-flow-graph-and-execution.md](../../docs/specs/02-flow-graph-and-execution.md) | `@lang-sim-architect` | **PASS (`#43`)** | `openspec/specs/flow-graph-execution/spec.md` |
| `revm-fork-verification` | [docs/specs/03-revm-and-fork-verification.md](../../docs/specs/03-revm-and-fork-verification.md) | `@lang-sim-architect` | **PASS (`#43`)** | `openspec/specs/revm-fork-verification/spec.md` |
| `position-accounting` | [docs/specs/04-position-accounting.md](../../docs/specs/04-position-accounting.md) | `@lang-sim-architect` | **PASS (`#43`)** | `openspec/specs/position-accounting/spec.md` |
| `protocols-contracts` | [docs/specs/05-protocols-and-contracts.md](../../docs/specs/05-protocols-and-contracts.md) | `@defi-routing-lead` | **PASS (`#43`)** | `openspec/specs/protocols-contracts/spec.md` |
| `convex-routing-indexing` | [docs/specs/06-convex-routing-and-indexing.md](../../docs/specs/06-convex-routing-and-indexing.md) | `@defi-routing-lead` | **PASS (`#43`)** | `openspec/specs/convex-routing-indexing/spec.md` |
| `cross-chain-bridging` | [docs/specs/07-cross-chain-bridging.md](../../docs/specs/07-cross-chain-bridging.md) | `@defi-routing-lead` | **PASS (`#43`)** | `openspec/specs/cross-chain-bridging/spec.md` |
| `erpc-data-layer` | [docs/specs/08-erpc-and-data-layer.md](../../docs/specs/08-erpc-and-data-layer.md) | `@defi-routing-lead` | **PASS (`#43`)** | `openspec/specs/erpc-data-layer/spec.md` |
| `cli-api` | [docs/specs/09-cli-and-api.md](../../docs/specs/09-cli-and-api.md) | `@ui-ux-architect` | **PASS (`#43`)** | `openspec/specs/cli-api/spec.md` |
| `ui-ux-design-system` | [docs/specs/10-ui-ux-design-system.md](../../docs/specs/10-ui-ux-design-system.md) | `@ui-ux-architect` | **PASS (`#43`)** | `openspec/specs/ui-ux-design-system/spec.md` |
| `ux-validation-framework` | [docs/specs/11-ux-validation-framework.md](../../docs/specs/11-ux-validation-framework.md) | `@ui-ux-architect` | **PASS (`#43`)** | `openspec/specs/ux-validation-framework/spec.md` |
| `versioned-policy` | [docs/specs/12-versioned-policy-and-autocompounding.md](../../docs/specs/12-versioned-policy-and-autocompounding.md) | `@coordinator` / GOV lane | **FINAL (`ADR-027`); amended by `ADR-028`** | `openspec/specs/versioned-policy/spec.md` |
| *(supporting, no own capability)* | [docs/specs/13-desired-state-engine.md](../../docs/specs/13-desired-state-engine.md) | GOV lane (Phase 6) | **DRAFT (DS-0)** | its requirements are carried by the `flow-graph-execution` and `cli-api` deltas |

> *All 11 Phase 1 specification files, SPEC-12 and SPEC-13 are indexed above with verified relative links.*

## Active Changes

| Change | Capabilities with deltas | Status |
| :--- | :--- | :--- |
| [`declarative-desired-state`](../changes/declarative-desired-state/proposal.md) | `hcl-language`, `flow-graph-execution`, `revm-fork-verification`, `position-accounting`, `protocols-contracts`, `convex-routing-indexing`, `erpc-data-layer`, `cli-api` (SPEC-12's grammar, evaluation and ledger fix are carried by `hcl-language`, `flow-graph-execution` and `position-accounting`) | DS-0 (`openspec validate declarative-desired-state --strict` passes). No capability has a seeded `spec.md` yet; MODIFIED and REMOVED deltas archive only after the baselines are seeded from `docs/specs/` as of `6002a32`, the pre-change Phase 1 text, keeping the Phase 1 headings (owner action before DS-6). |
