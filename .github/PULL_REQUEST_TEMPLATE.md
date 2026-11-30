## 1. Summary & Milestone Scope
- **Milestone / Wave:** <!-- e.g. Phase 2 — Wave 2A/2B (`M2`) -->
- **Related Specs / Control Plane:** [PLAN.md](../PLAN.md) | [STATE.md](../STATE.md) | `docs/specs/...`
- **What Changed:**
  - <!-- Concise bullet list of cohesive subsystem changes -->

---

## 2. Real Before & After Pictures (Required for Visual / UI Changes)
> *For UI/visual changes, embed real rendered screenshots captured via Playwright / Chrome DevTools MCP against the live UI (Light, Dark, CVD+, Desktop & Mobile). NEVER paste source code as a substitute, NEVER fake screenshots, and NEVER pollute production source code with screenshot scaffolding. Mark `N/A — Non-visual backend/engine PR` only when zero UI/visual surfaces changed.*

| Surface / Viewport / Theme | Before | After |
| :--- | :---: | :---: |
| <!-- e.g. Review Desk (1440px, Light) --> | <!-- Attach live rendered Before screenshot --> | <!-- Attach live rendered After screenshot --> |

---

## 3. Flow Diagrams & State Machines (Required for Methodological / Architecture Changes)
> *Document control flow, data flow, and edge/error state transitions directly using Mermaid `flowchart` and `stateDiagram-v2`.*

```mermaid
flowchart LR
    Input["Input"] --> Stage1["Stage 1"] --> Output["Verified Output"]
```

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Verified : Check Passes
    Idle --> Failed : Fail-Closed Error
    Verified --> [*]
```

---

## 4. Transparent Pros & Cons + Radical Simplification Audit
> *Explicitly document architectural/methodological tradeoffs and list every unnecessary indirection, trait, allocation, or ceremonial layer eliminated.*

### Tradeoffs Evaluated
| Decision | Chosen Approach | Pros | Cons / Accepted Limitations |
| :--- | :--- | :--- | :--- |
| <!-- e.g. Dispatch --> | <!-- Static enum --> | <!-- Zero vtable overhead, exhaustive match --> | <!-- Closed set per workspace compile --> |

### Radical Simplification Checklist
- [ ] Cut all gratuitous wrapper traits, generic ceremony, and unnecessary indirection.
- [ ] Minimized heap allocations (`Box`, `Vec` thrash, `.clone()`, `.to_owned()`) on hot paths.
- [ ] Zero backwards-compatibility shims or dead code retained.

---

## 5. Maximum Performance & Comparable 2 vCPU Spec Benchmarks
> *Required for all critical business logic changes (kernel math/rewrites, HCL compile, DAG optimization, lowering, pool state/indexing, convex routing, REVM simulation, accounting). Run `./bench/run-2vcpu.sh` (`docker --cpus=2` or `taskset -c 0,1`) and paste the comparable before/after table below.*

- **Benchmark Command:** `./bench/run-2vcpu.sh`
- **Host / Envelope:** `2 vCPU pinned` (`docker --cpus=2` / `taskset -c 0,1`), Rust `1.100`, `--release`

| Benchmark (`criterion`) | Baseline (2 vCPU) | This PR (2 vCPU) | Delta | Allocations / Notes |
| :--- | ---: | ---: | ---: | :--- |
| <!-- e.g. `hpm_kernel/mul_div_floor` --> | <!-- e.g. `12.4 ns` --> | <!-- e.g. `11.8 ns` --> | <!-- `-4.8%` --> | <!-- `0 allocs` --> |

---

## 6. Verification & Non-Negotiable Quality Gates
- [ ] **Rust Core Guards:** `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `cargo run -p xtask -- no-dyn`, `cargo run -p xtask -- check-signer-isolation`, `cargo run -p xtask -- verify-contracts`, `cargo tree -d` (0 duplicate EVM/Alloy crates, 0 `secp256k1`).
- [ ] **Solidity / Fork Proofs (when touched):** `forge test -vvv` green (ZERO `vm.prank` / `anvil_impersonateAccount` and zero balance, storage, code or nonce cheats on production proofs; clock advances only via `evm_increaseTime` + `evm_mine` from the fork-proof clock module, tied to a named gate shown before and after, per `ADR-003` Amendment 1).
- [ ] **DevSecOps & Hygiene:** Zero secrets (`.gitleaks.toml`), no build artifacts or local-only notes tracked, valid YAML/TOML/JSON, `0` broken links across `PLAN.md` / `STATE.md` / `docs/INDEX.md`.
- [ ] **RPC-Only & Anti-Overfitting Guards:** Zero non-eRPC runtime data APIs; zero hardcoded held-out benchmark addresses in production crates/UI (sole exception D6: example 04 under `examples/desired-state/` names `HO-02`; nothing else may copy it).
- [ ] **Swarm Review Gate:** Independent verifier PASS (`docs/reviews/phase*-verification.md`) and unanimous swarm **LGTM** with zero unresolved comments.
