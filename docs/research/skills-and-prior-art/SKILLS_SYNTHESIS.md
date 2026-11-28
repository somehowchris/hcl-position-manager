# Agent Skills & Engineering Methodologies — Actionable Synthesis

> **Owner:** `@skills-researcher`  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [RUST_STANDARDS.md](./RUST_STANDARDS.md) · [PRIOR_ART_REVIEW.md](./PRIOR_ART_REVIEW.md) · [DEVSECOPS_AND_TOOLING.md](./DEVSECOPS_AND_TOOLING.md)  
> **Audit Date:** 2026-11-28 (verified directly against upstream GitHub repos and local host skill packs)

This document synthesizes all **11 referenced skills, tools, and methodologies** into concrete engineering rules for the HCL Position Manager team. For each source we record: what it actually is (verified from primary source files), what we **ADOPT**, what we **ADAPT / TIGHTEN**, and what we **REJECT** for this project.

---

## 1. Idiomatic Rust — `beautifulrust.dev` (`morganlinton/BeautifulRust`)

- **Verified Primary Source:** `morganlinton/BeautifulRust` (2,167★, pushed 2026-11-08). Bundles three standard Agent Skills (`rust-best-practices`, `rust-review`, `rust-port`), a tested drop-in lint configuration (`lints/lints.toml` + `lints/clippy.toml`), and a read-only MCP server (`mcp.beautifulrust.dev/mcp`) for searching guidelines, explaining rustc/clippy lints, and checking crates.io MSRVs.
- **Canonical Foundations Distilled:** Google Rust Style Guide, Official Rust API Guidelines, *Effective Rust* (David Drysdale), Rust Design Patterns, and Microsoft's Pragmatic Rust Guidelines.

### Actionable Rules Adopted
1. **Write Rust-Shaped Code (Never Port Foreign Idioms):** Model errors with `Result`, lifecycle with ownership + `Drop`, closed polymorphism with `enum`, open static polymorphism with bounded generics, and absence with `Option`. Explicitly ban inheritance tricks (`Deref` to simulate base structs), `Manager`/`Factory`/`Service`/`Helper`/`Util` weasel names, and sentinel values (`-1`, `""`, `0` for missing data).
2. **Make Invalid States Unrepresentable:** Push every domain invariant into newtypes (`ChainId`, `Bps`, `NodeId`, `NonZeroU64`, `VerifiedContract`) with fallible constructors (`try_new`, `TryFrom`) and private fields. Never offer infallible `From` from unvalidated raw primitives.
3. **Zero `bool` Parameters (`max-fn-params-bools = 0`):** Enforced mechanically in `clippy.toml`. Replace `plan(true, false)` with explicit two-variant enums (`AsyncMode::ParallelPreAsync | AsyncMode::SequentialSourceFirst`, `ValuationKind::OnchainMark | ValuationKind::RealizableSwap`).
4. **Six-Step Anti-Clone Escalation Ladder** (never clone to silence the borrow checker):
   1. Extend temporaries via named `let` or narrow borrow scopes with blocks.
   2. Split complex expressions into typed intermediates.
   3. Move out of `&mut self` via `std::mem::take`, `std::mem::replace`, or `Option::take`.
   4. Split monolithic structs so disjoint fields can be borrowed independently.
   5. Deliberately clone tiny immutable handles (`Arc::clone(&x)` only, flagged by `clippy::clone_on_ref_ptr`).
   6. Store nodes in contiguous owning `Vec` arenas addressed by typed indices (`NodeId(u32)`) instead of self-referential graphs or `Rc<RefCell<_>>`.
5. **Ownership-Honest Signatures:** Accept `&str` (not `&String`), `&[T]` (not `&Vec<T>`), `&T` (not `&Box<T>`), `Option<&T>` (not `&Option<T>`). Take `T` by value ONLY when the callee consumes or stores it. Keep `Rc`, `Arc`, `Box`, and `RefCell` **out of public API signatures**.
6. **Freeze After Setup:** Build mutable collections with `let mut`, then rebind `let data = data;` before read-only phases.
7. **Self-Expiring Lint Suppressions:** Configure lints once in `[workspace.lints]`. Ban `#![deny(warnings)]` in source (use `cargo clippy -- -D warnings` in CI). Enforce `allow_attributes` + `allow_attributes_without_reason` so every suppression uses `#[expect(clippy::..., reason = "...")]`, which fails compilation automatically once the suppression becomes stale.
8. **Review Priority Order (`rust-review`):** Always audit diffs in strict priority: (1) Correctness & Soundness -> (2) Error handling & Panics -> (3) Ownership & Allocations -> (4) API Design & Types -> (5) Idioms & Style.

### Where Our Constitution Tightens Beyond BeautifulRust
- BeautifulRust sets `expect_used = "allow"` and `unwrap_used = "warn"` (allowing `expect("reason")` in production) and permits `anyhow` in application binaries.
- **Our Override (Non-Negotiable):** Because HCL Position Manager handles real financial funds, we set **`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `indexing_slicing = "deny"`, and `unsafe_code = "forbid"`** across ALL first-party `hpm-*` production crates (including CLI/server binaries; tests get explicit `allow-unwrap-in-tests = true` in `clippy.toml`), and we ban `dyn` trait objects across all first-party crates and public interfaces (transparently documenting internal `dyn` inside ecosystem crates like `miette::Report` / optional isolated `rhai`). Full table in [RUST_STANDARDS.md](./RUST_STANDARDS.md#3-workspace-lint-constitution-cargotoml-clippytoml).

---

## 2. Spec-Driven Development — `Fission-AI/OpenSpec`

- **Verified Primary Source:** `Fission-AI/OpenSpec` (75,940★, pushed 2026-11-28, MIT). Philosophy: *fluid not rigid, iterative not waterfall, easy not complex, brownfield-first*.

### Canonical Repository Layout & Delta Model
```text
openspec/
├── config.yaml                  # Project-level OpenSpec metadata & conventions
├── project.md                   # High-level project context & domain invariants
├── specs/                       # AUTHORITATIVE SOURCE OF TRUTH (current system behavior)
│   ├── hcl-language/spec.md
│   ├── flow-graph/spec.md
│   ├── revm-simulation/spec.md
│   ├── position-accounting/spec.md
│   ├── convex-router/spec.md
│   ├── cross-chain-bridge/spec.md
│   └── ui-cli/spec.md
└── changes/                     # ISOLATED PROPOSED MODIFICATIONS (in-flight or archived)
    └── <change-slug>/
        ├── proposal.md          # Intent, scope, non-goals, risk boundary
        ├── design.md            # Technical architecture, data models, ADRs
        ├── tasks.md             # Verifiable implementation checklist
        └── specs/<domain>/spec.md  # Delta specs: ADDED / MODIFIED / REMOVED only
```

### Actionable Spec-Writing Rules (From `docs/writing-specs.md`)
1. **Specs Describe Behavior, Not Implementation:** Put observable behavior in `spec.md`; keep structs, crate layouts, and algorithms in `design.md` or `docs/specs/`. Never mix "what" and "how" in the same requirement clause.
2. **One Requirement = One Observable RFC 2119 Clause:** Every requirement uses `MUST` / `SHALL` (hard), `SHOULD` (strong default with justified exception), or `MAY` (optional). Split compound "and also" statements. Test: *Could an independent tester who has never seen the code verify pass/fail?*
3. **Mandatory Concrete `GIVEN / WHEN / THEN` Scenarios:** Every requirement MUST have at least one happy-path scenario AND adversarial/failure-mode scenarios (empty input, stale snapshot, bytecode hash mismatch, reverted REVM leg, dropped async bridge). Name scenarios descriptively (`#### Scenario: Rejects bytecode hash drift before simulation`), never `Test 1`.
4. **Fluid 5-Step Lifecycle (`/opsx:*`):**
   - `explore` (read codebase, analyze tradeoffs without mutating files) ->
   - `propose` (author `proposal.md` + delta `specs/` + `design.md` + `tasks.md`) ->
   - `apply` (implement strictly against scenarios) ->
   - `verify` (independent verification of completeness, behavior, and coherence — mapped to `@spec-verifier`) ->
   - `archive` (merge delta specs into `openspec/specs/` and archive change folder for audit trail).

---

## 3. Formal Verification — `creusot.rs` (`creusot-rs/creusot`)

- **Verified Primary Source:** `creusot-rs/creusot` (1,989★, pushed 2026-11-28, LGPL-2.1 tool / MIT-Apache runtime libs). `rust-toolchain` pinned to **`nightly-2026-10-26`** (`components = ["rustfmt", "rustc-dev", "llvm-tools"]`).

### Architecture & How Creusot Works
- **RustHorn Prophecy Insight:** Translates **safe Rust** into pure functional **Coma** (Why3 intermediate verification language) without separation logic by modeling each `&mut T` borrow as a pair `(current_value, final_prophecy_value)`. When a borrow ends, its prophecy resolves.
- **Pearlite Specification Language:** Pure functional subset of Rust embedded via attributes (`#[requires(...)]`, `#[ensures(...)]`, `#[variant(...)]`, `#[invariant(...)]`, `#[logic]`, `pearlite! { ... }`), where `x@` denotes the mathematical model (unbounded `Int`, `Seq`, etc.) of a Rust value.
- **Backend Pipeline:** `cargo creusot` -> Coma IR -> Why3 / `why3find` -> automated SMT solvers (**Z3**, **CVC5**, **Alt-Ergo**).

### The Verification Pyramid: What Goes in Creusot vs TLA+/TLC vs Kani vs Miri vs Proptest vs Foundry

| Layer | Guarantee | Best Target in HCL Position Manager | Avoid Using For |
| :--- | :--- | :--- | :--- |
| **1. Rustc + Clippy (`deny`)** | Memory safety, type safety, zero panics/unwraps/indexing, zero first-party `dyn` | 100% of first-party `hpm-*` workspace crates | Mathematical invariants, overflow semantics across multi-step arithmetic |
| **2. Proptest (`proptest 1.12`)** | Randomized falsification + minimal counterexamples | HCL lexer/parser recovery & roundtrips, ABI encode/decode, claim-graph/ledger invariants, router fuzzing | Unbounded mathematical proof |
| **3. Miri (nightly)** | Concrete UB detection (Stacked/Tree Borrows, alignment, leaks) | Any `rkyv` archived buffer access, `roaring`/slice utilities, FFI boundaries (`highs`) | Whole-system EVM tests (too slow, no network syscalls) |
| **4. Kani (`kani-verifier 0.68`)** | Bounded bit-precise model checking (CBMC) for panic-freedom & bit-twiddling | Weiroll 32-byte command word bit-packing/unpacking, Makina MSB-first bitmap & Merkle proof loops (fixed depth <=32), fixed-size `U256` limb operations | Unbounded graph sizes, deep loops (state explosion) |
| **5. Creusot (`creusot.rs`)** | **Unbounded deductive mathematical proof** over arbitrary input sizes | The **3 pure-Rust production kernels** in **`crates/hpm-kernel`** verified from an excluded `verification/` workspace (exact obligations below) | Async Tokio code, Alloy RPC I/O, REVM interpreter, external proc-macro heavy crates, `unsafe` code |
| **6. TLA+ / TLC Model Checker** | Exhaustive state-space verification of concurrent/distributed interleavings | Cross-chain durable settlement saga (`hpm-bridge` / `hpm-flow`): duplicate events, reorgs, crashes around broadcast, at-most-once settlement reservation, approval-bound broadcast | Pure arithmetic or single-tx EVM bytecode semantics |
| **7. Ephemeral Foundry Fork (No `vm.prank`) + Local Minikube E2E** | Live EVM state-transition proof against real Mainnet & Base contracts + full deployed stack verification | Real signed-EOA E2E execution (Anvil genesis EOA -> signed wrap/swap/stake -> `eth_sendRawTransaction`) + Minikube full-stack smoke test (`erpc` + DB + OTEL + `hpm-api` + Web UI) | Exhaustive mathematical corner cases |

### Exact Production Kernels Assigned to Creusot (`crates/hpm-kernel` + Excluded `verification/` Workspace)
Aligning 1:1 with the independent GPT-6.2-sol (`xhigh`) technical advisory (`docs/reviews/gpt62-technical-advisory.md`), Creusot proves **three concrete, high-impact production kernels** in zero-dependency `crates/hpm-kernel` (gated so stable Rust `1.100.0` compiles the exact same executable bodies while an excluded `verification/` workspace with its own lockfile, target directory, pinned Creusot revision, and `nightly-2026-10-26` discharges every VC):

1. **Kernel 1 — Checked `mul_div` & Slippage/Drain Bounds:** For $d > 0$, prove floor satisfies $q d \le a b < (q+1) d$, prove the matching ceiling inequality, prove overflow rejection and rounding direction using mathematical integers (`Int`) including limb carries (or an explicit tracked trusted wide-arithmetic boundary), and prove zero division-by-zero / zero silent pass-through on slippage and base-currency drain limits.
2. **Kernel 2 — Allocation & Flow Rewrite Validation (Validator Pattern):** Rather than trying to prove global optimality of a complex graph planner inside SMT, verify a **sound rewrite validator** over proposed flow/netting/allocation rewrites: prove signed raw-unit conservation ($\sum \text{in} - \sum \text{out} = \text{net external}$), deterministic integer remainder handling, per-position minimum-output guarantees, bounded spend, and non-double-counted claim-graph aggregation across nested position trees.
3. **Kernel 3 — Schedule & Approval Validators:** Prove producers precede consumers within every atomic batch (`stage_index[u] < stage_index[v]`), receipt-gated (`AfterReceipt`) inventory stays strictly unavailable prior to verified settlement evidence, Weiroll register slot bounds stay within `[0, 127)` without live-slot clobber, and checked candidate digest/limits match the exact signed approval (`ExecutionId`) — keeping canonicality, contract semantics, and cryptographic hash collision resistance as explicit tracked assumptions.

### Toolchain Isolation Rule (Critical)
- **NEVER** pin the main workspace `rust-toolchain.toml` to Creusot's nightly! Main workspace stays on **stable `1.100.0`** (edition 2024, resolver 3) with a locked `Cargo.lock`.
- Verification lives in an **excluded `verification/` workspace** pointing at the exact same `crates/hpm-kernel` source files, with its own `Cargo.lock`, separate `CARGO_TARGET_DIR`, pinned Creusot revision, dated nightly (`nightly-2026-10-26`), and Why3/Z3/CVC5/Alt-Ergo configuration. Every trusted external specification (`#[trusted]`) is explicitly inventoried and audited in CI.

---

## 4. Multi-Perspective Deliberation — Council of High Intelligence

- **Verified Primary Source:** `0xNyk/council-of-high-intelligence` (4,923★, pushed 2026-11-23) AND locally installed skill at `/home/christof/.claude/skills/council/SKILL.md` (834 lines, inspected directly).

### Protocol Mechanics We Adopt for High-Stakes Architecture & Risk Decisions
1. **18 Archetypal Personas + Polarity Pairs + Domain Triads:**
   - Architecture Triad: **Aristotle + Ada Lovelace + Feynman** (classify + formalize + simplicity-test).
   - Risk / Security Triad: **Sun Tzu + Marcus Aurelius + Feynman** (adversarial threats + resilience + empirical proof).
   - Design / UX Triad: **Dieter Rams + Linus Torvalds + Alan Watts** (user clarity + maintainability + frame audit).
   - Tail-Risk / Financial Math Triad: **Nassim Taleb + Sun Tzu + Ilya Sutskever** (catastrophic tails + adversarial terrain + capability limits).
2. **Evidence-Based Anti-Conformity Safeguards:**
   - **Step 1.5 Problem Restate Gate:** Every member restates the core question + an alternative framing in <=50 words *before* analysis to catch wrong-question errors early.
   - **Round 1 Blind-First (Parallel):** Zero visibility into peer outputs.
   - **Round 2 Anonymized Cross-Examination:** Identities masked as `Member A / B / C` (citing Choi et al. ICLR 2026 & Free-MAD) with an explicit **Anti-Conformity Directive**: never concede due to majority consensus; update ONLY by naming a specific logical flaw exposed by a peer.
   - **Step 4 Enforcement Scan:** Mandatory **Dissent Quota** (>=2 non-overlapping objections), **Novelty Gate** (>=1 new claim/test/risk per member), **>70% Agreement Counterfactual Trigger** ("assume consensus is wrong"), **Evidence-Type Tagging** (`empirical | mechanistic | strategic | ethical | heuristic` — flags >80% monoculture), and **Anti-Recursion Cap** (max 2 exchanges per pair).
   - **Step 1.7 / Step 7 Distinct Non-Panel Chairman:** A model from a *different provider family* than panel members synthesizes the verdict (preventing self-affirming echo chambers).
   - **Multi-Provider Separation:** Polarity pairs MUST run on different model providers (e.g., Claude + GPT-6.2-sol + Gemini) whenever multiple providers exist.
3. **Mandatory Verdict Artifacts:** Every Council verdict MUST include:
   - **Acceptable Compromises** (explicit tradeoffs accepted),
   - **Kill Criteria** (observable falsification condition + threshold + date: *"If X observed by date Y, invalidate verdict and do Z"*),
   - **Concrete Next Step** (single artifact-producing verb, never "consider" or "explore"),
   - **Unresolved Questions** (lead with what we do NOT know),
   - **Epistemic Diversity Scorecard**.

### When Our Team Triggers `/council`
- Any irreversible security/custody boundary change (e.g., signing key isolation, Makina merkle policy design, scam-drain threshold semantics).
- Cross-chain async failure recovery & partial-fill rollback semantics.
- Major stack migrations (e.g., upgrading `revm 42 -> 43` or introducing a new convex solver backend).

---

## 5. Disciplined Engineering Workflows — `mattpocock/skills` & `google-deepmind/science-skills`

### A. `mattpocock/skills` ("Skills for Real Engineers")
- **Verified Primary Source:** `mattpocock/skills` (334,607★, pushed 2026-11-27, 39 modular skills across `engineering/`, `productivity/`, `in-progress/`, `misc/`).
- **Core Philosophy Adopted:** Small, composable, editable markdown skills instead of monolithic waterfall process frameworks (rejecting rigid "vibe-coding" wrappers that hide bugs in the process).
- **High-Leverage Skills Adopted for HCL Position Manager:**
  1. **`grill-me` / `grill-with-docs`:** Before implementing any complex milestone (e.g., Phase 2 HCL compiler or Phase 3 convex router), run a structured edge-case interview covering failure states, bounds, and invariants until zero ambiguity remains.
  2. **`tdd` (Pre-Agreed Public Seams):** Red -> Green -> Refactor strictly at **pre-agreed public seams** (e.g., `compile(source) -> Plan`, `simulate(plan, block) -> SimulationReport`, `route(request) -> RoutePlan`), NEVER coupling unit tests to private internal helpers. Always consult `GLOSSARY.md` and `docs/adr/` first.
  3. **`code-review` (Two-Axis Parallel Sub-Agent Review):** Evaluate every PR diff (`git diff <base>...HEAD`) with **two independent fresh-context sub-agents** running in parallel:
     - **Axis 1 — Standards:** Compliance with `RUST_STANDARDS.md`, clippy rules, zero `dyn`, zero panics, error discipline.
     - **Axis 2 — Spec:** Fidelity to the originating OpenSpec requirement & `GIVEN/WHEN/THEN` scenarios.
     - Never blend both axes into one prompt (prevents standards nits from hiding spec omissions and vice versa).
  4. **`handoff` & `implementer-fresh-per-ticket`:** Compress long sessions into structured resumption ledgers (which aligns 1:1 with `STATE.md` checkpoints) and spin fresh contexts per independent ticket.
  5. **`domain-modeling` & `writing-for-agents`:** Keep repo-root `AGENTS.md` / `GLOSSARY.md` / ADRs concise, high-signal, and unambiguous.

### B. `google-deepmind/science-skills`
- **Verified Primary Source:** `google-deepmind/science-skills` (3,550★, pushed 2026-11-10, 40 scientific research skills + `uv`-managed scripts + `workflow_skill_creator`).
- **Transferable Engineering & Scientific Rigor Patterns Adopted:**
  1. **Grounded Computation Over LLM Memorization:** Never let an agent approximate numbers, gas formulas, ABI selectors, or pool curves in prose — bundle deterministic `uv`-managed Python or Rust helper scripts (`scripts/`) and structured references (`references/`) to compute and verify every figure empirically.
  2. **Explicit Negative Results & Model Limitation Artifacts:** Notice how `alphagenome_single_variant_analysis` ships dedicated `negative_result_*` and `model_limitation_*` benchmark reports alongside successes. We adopt this exact scientific standard for our **Convex Router Benchmarks (vs 1inch)** and **REVM Fork Proofs**: every benchmark suite MUST report negative controls (where a pool curve approximation diverges, where gas makes splitting worse than single-hop, or where an LP tick boundary fails) rather than cherry-picking wins.
  3. **`uv` Reproducibility Standard:** All auxiliary Python research, ABI verification, and convex-solver prototype validation scripts use `uv` (`pyproject.toml` + lockfile, Python 3.14) for instant zero-drift execution.

---

## 6. Semantic Code-Graph Indexing — `glean.software`

- **Verified Primary Source:** `glean.software/docs/introduction/` (Meta's open-source code indexing system, RocksDB immutable fact-DAG storage + **Angle** Datalog-like query language + native SCIP/LSIF ingestion).

### Actionable Adoption for HCL Position Manager
- **Rust Indexing Workflow (Official Glean SCIP Path):**
  ```bash
  rustup component add rust-analyzer
  rust-analyzer scip .                  # Emits index.scip across Cargo workspace
  glean index rust-scip .               # Ingests semantic AST/type/call-graph facts into Glean DB
  ```
- **TypeScript / Next.js Indexing:** Pair with `scip-typescript index` -> `glean index scip` so BOTH our Rust backend and Next.js frontend live in one queryable semantic code graph.
- **Concrete High-Value Uses in Our Project:**
  1. **Architectural Boundary Verification (Beyond `grep`):** Query the semantic call graph via Angle to verify that NO crate outside `crates/hpm-exec` transitively references signing primitives, NO production module calls panicking stdlib functions, and ZERO first-party `dyn` trait objects appear in symbol tables.
  2. **Cross-Crate Impact & Dead-Code Audits:** Before deleting legacy code under our **No Backwards-Compatibility Shims** policy, query exact incoming references across all workspace crates to guarantee zero orphaned dead code.
  3. **Agent Grounding:** Large monorepo refactors can query exact callers/implementors instead of burning context tokens on noisy regex searches.
- **Scope Guard:** Glean is an **optional Phase 4/5 developer/CI intelligence tool** (requires Haskell/C++ build or container), NOT a runtime dependency of HCL Position Manager. Use `rust-analyzer scip` artifacts as lightweight intermediate indexes first.

---

## 7. Browser & GUI Automation — `cua.ai` & `ChromeDevTools/chrome-devtools-mcp`

### A. `cua.ai` (`cua-driver` — Verified Locally at `/home/christof/.cua-driver/skills/cua-driver/`)
- **Verified Primary Source:** Local `cua-driver` v0.66.0 skill (`SKILL.md`, `BROWSER.md`, `VISUAL.md`).
- **Actionable Rules Adopted for UI E2E Verification:**
  1. **Exact Capability Binding:** Bind exact native `(pid, window_id)` with `binding_quality: "exact"` and `mutation_allowed: true`. Always launch a clean **`profile: { mode: "isolated_new" }`** (or `isolated_named`) browser for reproducible UI testing — never touch personal profiles.
  2. **Semantic-First, Pixel-Last:** Prefer `get_browser_state(..., snapshot_format: "semantic_v2")` (accessibility tree + pierced DOM + layout) and act via snapshot-bound `refs` (`browser_click`, `browser_type`). Batch known steps in `run_steps({ steps, observe: {} })` and re-read deltas with `since: "latest"`.
  3. **Exact Retina/HiDPI Coordinate Math:** When grounding visual checks from screenshots, ALWAYS convert via `css_x = png_x * pixel_to_css_scale_x` and `css_y = png_y * pixel_to_css_scale_y` — never assume DPR = 1.
  4. **Explicit Refusal & Postcondition Discipline:** Treat `browser_input_trust_unavailable` (`hit_test: "covered" | "outside_viewport"`) as a real UI layout bug (sticky header / z-index overlap!) rather than silently forcing synthetic JS clicks.
  5. **LICENSE WARNING (REJECT `cua-perception`):** Local `VISUAL.md` documents that the optional `cua-perception` extension is frozen AND bundles **OmniParser (AGPL-3.0-only)**. Stick strictly to MIT-licensed core `cua-driver` + semantic DOM/accessibility snapshots.

### B. `ChromeDevTools/chrome-devtools-mcp`
- **Verified Primary Source:** `ChromeDevTools/chrome-devtools-mcp` (59,683★, pushed 2026-11-27, official Chrome team MCP server + CLI over Puppeteer & CDP).
- **47 Built-In Tools Mapped Directly to Our `@ui-ux-architect` Validation Pipeline:**
  - **Accessibility & Performance Gates:** `lighthouse_audit` (automated WCAG/a11y + Performance + Best Practices scores), `performance_start_trace` / `performance_stop_trace` / `performance_analyze_insight` (verifies CLS = 0, LCP, INP, long-frame jank on 100s-of-positions tables and DAG canvases).
  - **Responsive & Theme Matrix:** `resize_page` (desktop 1440px, tablet 768px, mobile 390px) + `emulate` (light/dark `prefers-color-scheme`, `prefers-reduced-motion`, vision-deficiency / CVD emulation!).
  - **Zero-Tolerance Runtime Checks:** `list_console_messages` (assert 0 console errors / hydration warnings), `list_network_requests` / `get_network_request` (verify zero 4xx/5xx API failures and zero unauthorized external network calls!).
  - **Computed-Style & Visual Audits:** `get_css_styles` (verify exact OKLCH tokens, Geist font loading, tabular-nums), `take_screenshot` + `take_snapshot` (feed to visual review / Opus 5.5 xhigh critique).
  - **Memory Leak Regression (14 Heap Tools):** `take_heapsnapshot` + `compare_heapsnapshots` across repeated DAG pan/zoom & SSE live-simulation streams to guarantee zero detached-DOM memory leaks.

---

## 8. UI/UX Design Systems — `pbakaus/impeccable` & `elayadesign/ai-design-skills`

> **Direct Handoff Summary for `@ui-ux-architect`** (for integration into `10-ui-ux-design-system.md` and `11-ux-validation-framework.md`).

### A. `pbakaus/impeccable` (118,368★, v4.11.1, Apache-2.0)
- **What It Solves:** Eliminates generic "AI slop" (Inter everywhere, purple-to-blue gradients, nested cards-in-cards, gray text on tinted pastel surfaces, rounded-square icon tiles above every heading, zero-offset neon glow halos).
- **Key Workflow & Context Files:**
  - Run `/impeccable init` -> writes **`PRODUCT.md`** (audience, jobs-to-be-done, constraints) and `/impeccable document` -> writes **`DESIGN.md`** (locked visual tokens & system rules).
  - **Mode Discipline:** Match visual ambition to surface mode — our HCL Position Manager app is primarily **`Operate`** (precision, scannability, restraint, financial clarity) with selective **`Persuade` / `Experience`** craft on the abstract hero/DAG visuals.
- **Targeted Design Vocabulary Verbs (Use Instead of Vague Prompts):**
  - `critique` (heuristic UX review ranked by fix priority), `audit` (a11y, perf, theming, responsive findings ranked P0 blocking -> P3 polish), `polish` (craft pass), `harden` (edge cases, empty/loading/error/overflow states), `distill` (remove clutter), `bolder` / `quieter` (modulate visual contrast), `colorize`, `animate`, `clarify`.
- **Two-Tier Automated Design Detector Hook (62 Deterministic Rules, Zero LLM/API Key):**
  - **Per-Edit Hook (`PostToolUse` on `.tsx/.jsx/.css/.ts`):** Immediate mechanical checks — contrast failures, overflowing content, broken images, gradient text, **zero-offset glow shadows** (CRITICAL for our neon light blue core: use crisp borders/tinted surfaces/offset soft shadows, NEVER cheap glowing neon box-shadows!), and design-system token drift.
  - **Deep Audit Hook (`Stop`):** Full 62-rule pass across all touched UI files covering layout rhythm, palette/typography taste, and copy cadence, deduplicated against per-edit findings.
- **Craft Floor Checklist (`reference/craft-floor.md`) — Non-Negotiable Visual Checks:**
  1. **Contrast:** Body/placeholder >= 4.5:1, large text >= 3:1. **On pastel/colored surfaces, tint secondary text from that surface's hue or the foreground — NEVER neutral gray.**
  2. **Depth:** Shadows carry directional offset + soft blur; zero-offset colored halo = banned decoration.
  3. **Spacing:** Tight intra-group spacing, generous inter-group separation, more space above a heading than below it.
  4. **Type:** Body measure 65–75ch, display cap 6rem, tracking floor `-0.04em`, balanced headings, tested with real DeFi copy (long `0x...` hashes, 18-decimal balances, nested protocol labels) at every breakpoint.
  5. **Browser Surfaces (High-Craft Differentiator):** Explicitly theme **`::selection`**, **`caret-color`**, **custom scrollbars**, **focus rings**, **`text-underline-offset`**, and **`font-variant-numeric: tabular-nums`** from our OKLCH neon-light-blue/pastel palette.
  6. **All 5 States:** Every interactive component ships with hover, disabled, loading, error, and empty states + keyboard focus + `prefers-reduced-motion`.

### B. `elayadesign/ai-design-skills` (16,872★, MIT)
- **Key Rules from `skills/landing-page-design/SKILL.md` (Part A & Part B):**
  - **Batch Intake Before Styling:** Lock audience, primary action, proof points, and constraints in one batch before coding.
  - **Strict Typography Rules (Part B1) — Directly Compatible With Our Geist Mandate:**
    - **Allowed Fonts:** **Geist** + **Geist Mono** (monospace strictly for code, HCL, addresses, hashes, and financial tabular numerics).
    - **Banned Fonts:** Inter, Roboto, Arial, Open Sans, Helvetica.
    - **Zero Italics** anywhere in the UI; **no ultra-bold `900` weight** (cap at `600` Semibold / `700` Bold).
    - **Zero Arbitrary Font Sizes:** Snap strictly to Tailwind's named type scale (`text-xs` 12/16 through `text-6xl` 60/60) mapped to named text styles (`Heading 1–6`, `Title 1–5`, `Body 1–6`, `Button-lg/md/sm/xsm`, `Caption 1`) — never `text-[19px]` or custom mismatched line-heights.
    - **No Orphaned Words:** Enforce `text-wrap: balance` on headings and `text-wrap: pretty` on body copy.
    - **Copy Cleanliness:** Avoid awkward mid-copy hyphens in UI labels; controls name exact actions ("Simulate & Verify Bundle", never vague "Submit").
  - **Companion Live Audit:** Compatible with **SlopScan** (`slopscan.co`) style deterministic DOM checks integrated into our `11-ux-validation-framework.md` automated scorecard.

---

## Summary Installation Reference (Developer Setup)

```bash
# Optional local skill installation into project/user agent directories:
npx skills add morganlinton/BeautifulRust
npx skills add mattpocock/skills
npx skills add google-deepmind/science-skills
npx skills add elayadesign/ai-design-skills
npx impeccable install

# OpenSpec CLI (Node 24 already installed):
npm install -g @fission-ai/openspec

# Chrome DevTools MCP (configured in agent MCP client JSON):
npx -y chrome-devtools-mcp@latest
```
