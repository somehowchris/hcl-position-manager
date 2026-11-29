# HCL Position Manager — Live Operational State & Resumption Ledger

> **Master Plan:** [PLAN.md](PLAN.md) | **Docs Index:** [docs/INDEX.md](docs/INDEX.md) | **Open Questions:** [plan/OPEN_QUESTIONS.md](plan/OPEN_QUESTIONS.md)
> **Last Updated:** `2026-11-29 09:55 UTC` | **Last Processed Board Seq:** `#338` | **Current Wave:** PR #4 Round-4 Final 8 Micro-Fixes **FULL PASS (`#338`: `408/408` tests, `8/8` Round-4 items closed, `0` findings)** — Pushing PR #4 Round-4 Update (`feat/phase3-defi-routing-fork-proofs`)

This file is the live operational ledger for multi-agent execution. Any agent or future human session can read this file + [PLAN.md](PLAN.md) to immediately understand who owns what, where every workstream left off, what decisions are locked, and what handoff comes next.

---

## 1. Environment & Workspace Snapshot

| Field | Current Value |
| :--- | :--- |
| **Repository Root** | `/vol/md1/hcl-position-manager` |
| **Git Remote (`origin`)** | `https://github.com/somehowchris/hcl-position-manager.git` |
| **Merged Baseline (`main`)** | `62c8b7d` (`Merge pull request #3` — https://github.com/somehowchris/hcl-position-manager/pull/3, tagged `v0.2.0-core` and pushed to `origin`; prior `v0.1.0-specs` at `7bed86f`) |
| **Active Feature Branch** | `feat/phase3-defi-routing-fork-proofs` (PR #4 Round-4 update — **`#338` FULL PASS**: `406/406` default + `2/2` live public RPC Mainnet/Base forks = `408/408`, `8/8` Round-4 items closed, `git diff --check main` = `0` lines; pushing for `16/16` CI + GPT-6.2-sol LGTM) |
| **Git Versioning Policy** | Continuous Conventional Commits (`@plan-governor` sole main-workspace commit steward — commits cut strictly after `@rust-verifier` wave sign-off); cohesive milestone PRs merged by `@coordinator` on unanimous swarm LGTM + CI (`#44`, `#45`, `#59`) |
| **`.gitignore` Guard** | Active ([.gitignore](.gitignore)) — build outputs, Foundry artifacts, logs & secrets excluded from version control |
| **Installed Host Toolchain** | `rustc 1.100`, `cargo-nextest`, `forge`/`anvil`/`cast` `1.10`, `node 24`, `docker 29.8.2`, `minikube v1.37.0`, `helm v3.19.4`, `python 3.14`, `uv`, `gh` |
| **Pending Tool Installations** | `opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `terraform`, `kubeconform`, `creusot`, `erpc` (blueprint owned by `@skills-researcher` & `@defi-routing-lead`) |

---

## 2. Active Agents & Exclusive Ownership Matrix (Phase 3 — `feat/phase3-defi-routing-fork-proofs`)

> **Concurrency Rule:** Two agents MUST NEVER edit the same file. Ownership boundaries below are strictly enforced. `@plan-governor` is the sole git-commit steward on this workspace (`#44`, `#59`).

| Agent | Exclusive Owned Paths | Current Assignment | Status | Last Board Seq | Updated (UTC) |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `coordinator` | Swarm orchestration, GitHub PR review & merge | Opened PR #4 (`352fee6`), ran GPT-6.2-sol red-team (`2B/19M/3m`) + Codex (`3 P1s`), issued `ADR-025` `.hcl` protocol-module directive (`#268`), coordinating final Opengrep 1-word fix + Anvil dogfooding proof + final `@rust-verifier` sweep (`#277`) | Active | `#277` | 2026-11-29 01:44 |
| `rust-protocols` | `protocols/**`, `crates/hpm-protocols/**`, `crates/hpm-hcl/**` (module deps), `xtask/src/{alloc_budget,verify_protocols,main}.rs` ONLY | Closed `M14`/`M15`/`M17`/`m2`/`m3` AND delivered `ADR-025` Terraform-style `.hcl` protocol library (`protocols/`: 35 SHA-256 modules, 58 protocols, 130 verified contract bindings, `hpm-hcl` transitive `module`/`protocol` blocks, `ProtocolModuleRegistry`, `xtask verify-protocols`; **`0` clones / `0` total** across 21 `hpm-protocols` files) (`#275`, `#276`) | **PASS (`#276`)** | `#276` | 2026-11-29 01:44 |
| `rust-exec-bridge` | `crates/hpm-exec/**`, `crates/hpm-bridge/**` ONLY | Closed `B1`/`B2`/`M1`–`M7` + Codex P1 #3 + `#278` Opengrep fix (`15/15` `hpm-exec` + `21/21` `hpm-bridge` PASS) (`#278`, `#282`) | **PASS (`#282`)** | `#282` | 2026-11-29 01:51 |
| `rust-routing` | `crates/hpm-routing/**` ONLY | Closed `M18` (bound REVM verification evidence on Stage-5 external quotes) & `M19` (leg floor >= position minimum); `19/19` nextest + `16.117 ms` 10k-pool e2e (`#274`, `#282`) | **PASS (`#282`)** | `#282` | 2026-11-29 01:51 |
| `rust-indexer` | `crates/hpm-indexer/**` ONLY | Closed `M8`–`M14`, `M16`, `M17` + Codex P1s (`23/23` nextest PASS) (`#274`, `#282`) | **PASS (`#282`)** | `#282` | 2026-11-29 01:51 |
| `rust-runtime-proofs` | `crates/hpm-runtime/**`, `crates/hpm-fork-proofs/**` ONLY | Closed CI Base fork failure, `B1`/`B2`/`M2`/`M18`/`m1` (full wei + `BaseL1FeeConfig::LoadFromPredeploy` parity) + live-Anvil `hcl_protocol_module_dogfooding_live_anvil_weth_wrap_and_guard` proof (`6/6` + `7/7` + `2/2` live RPC; `0/0` `alloc-budget`) (`#280`, `#282`) | **PASS (`#282`)** | `#282` | 2026-11-29 01:51 |
| `rust-verifier` | `docs/reviews/phase3-verification.md` (read-only on all other files) | Completed full post-remediation + `ADR-025` workspace sweep (`370/370` + `2/2` live RPC = `372/372`, `35/35` `.hcl` modules, `30/30` Forge, Opengrep `0`, Palette `60/60`, `alloc-budget` `300`/`891`, `16.117 ms` 2-vCPU bench) — **0 blockers / 0 majors / 0 minors** (`#282`) | **FULL PASS (`#282`)** | `#282` | 2026-11-29 01:51 |
| `plan-governor` | `PLAN.md`, `STATE.md`, `.gitignore`, `.github/PULL_REQUEST_TEMPLATE.md`, `docs/INDEX.md`, `plan/*`, `openspec/*` (+ `.github/workflows/ci.yml` & `docs/specs/05-protocols-and-contracts.md` per `#277`, sole git-commit steward) | Wired `xtask verify-protocols` into `.github/workflows/ci.yml`, recorded `ADR-025` + `#282` FULL PASS across control-plane docs, committing & pushing PR #4 update (`#282`) | **Pushing PR #4 Update** | `#282` | 2026-11-29 01:52 |
| `monitor` | None (stall detector only) | Watching swarm health; intervenes only on stall | Standby | `#219` | 2026-11-28 22:52 |

> *Completed Phase 2 Roster (**DONE** & Merged via PR #3 `62c8b7d`, `v0.2.0-core`, `234/234` nextest, `16/16` CI, GPT-6.2-sol LGTM):* `rust-foundation` (`#71`), `sol-devsecops-builder` (`#70`), `ui-spec-reconciler` (`#82`), `ci-fixer` (`#110`), `sol-tla-remediate` (`#118`), `privacy-scrubber` (`#130`), `foundation-fixer` (`#151`), `rust-hcl-compiler` (`#173`), `rust-sim-accounting` (`#190`), `rust-flow-lowering` (`#210`), `rust-verifier` (`#211`).
> *Completed Phase 0–1 Wave 1 Roster (**DONE** & Merged via PR #1 `7bed86f`, `v0.1.0-specs`):* `skills-researcher` (`#40`), `evm-devsecops` (`#41`), `lang-sim-architect` (`#36`), `defi-routing-lead` (`#37`), `ui-ux-architect` (`#33`), `spec-verifier` (`#48`).

---

## 3. Execution Checkpoints & Where Things Left Off

Structured resumption snapshots so any agent or fresh conversation can pick up cleanly without re-discovering context:

### Phase 3 — Active Checkpoints (`feat/phase3-defi-routing-fork-proofs` from `main` `62c8b7d` / `v0.2.0-core`)

#### `CP-3-05` — PR #4 Round-4 Final 8 Micro-Fixes (`gpt62-phase3-round4.md`, `#329`–`#338`)
- **Status:** **FULL PASS (`#338` — 0 blockers / 0 majors / 0 minors).**
- **Completed:** Closed all 8/8 Round-4 micro-fixes (`R4-B1`, `R4-B2`, `R4-M1`–`R4-M6`): mandatory non-zero `attested_custody_account` bound to `saga.recipient` (`hpm-sim`/`hpm-bridge`), CCIP v1.5 + v1.6+ `message.receiver` decoded & verified (`hpm-bridge`), authenticated `bind_submission_claim_envelopes` + atomic journal-before-bind (`hpm-bridge`/`hpm-exec`), Relay `(tx_hash, block_hash, block_number)` window parity (`hpm-bridge`), concrete on-chain `(token_in, token_out)` + counterparty DEX swap corroboration (`hpm-indexer`), removed caller `guard_address` exemption in sealed external quote simulation (`hpm-sim`/`hpm-runtime`), fail-closed `#[cfg(not(unix))]` raw filesystem opens (`hpm-hcl`/`hpm-protocols`), and saga schema `v3` migration + pre-bind journal validation (`hpm-bridge`/`hpm-exec`).
- **Verified Gates (`#338`, `2026-11-29T09:52Z`, [docs/reviews/phase3-verification.md](docs/reviews/phase3-verification.md)):** `git diff --check main` `0` lines, `cargo fmt`/`clippy`/`doc` `0` warnings, `406/406` default nextest + `2/2` live Mainnet & Base RPC forks (**`408/408`** total, plus `5/5` `hpm-routing` + `2/2` `hpm-hcl` bench tests), all 5 `xtask` gates (`no-dyn` `176`, `check-signer-isolation` `437`, `verify-contracts` `118/80`, `verify-protocols` `35/35` / `58` protocols / `130` bindings, `alloc-budget` `145` files / `clones=303` / `total=891` — `-1` clone improvement on `hpm-exec`), Opengrep `159 files · 9 rules · 0 findings`, Forge `30/30`, Palette `60/60`, `0` `unsafe`, `#111` privacy & `ADR-010` held-out `0` hits.
- **Exact Next Step:** Push cohesive PR #4 Round-4 commits -> confirm `16/16` GitHub Actions CI + GPT-6.2-sol LGTM + unanimous swarm LGTM -> merge **PR #4** (`v0.3.0-defi`), seal `M3` Achieved & launch **Phase 4 (`M4`)**.

#### `CP-3-04` — PR #4 Round-3 Final Sealing (`gpt62-phase3-round3.md`) & CI Fixture Build (`#299`–`#320`) — **PUSHED `fb7f43a`, `16/16` CI PASS**
- **Status:** **FULL PASS (`#315` — 0 blockers / 0 majors / 0 minors; Linux CI Base Foundry `1.10.0` already PASS at `4d18abd`, full green `rust-nextest` CI re-run pending PR #4 push).**
- **Completed:** Closed 12/12 Round-3 findings (`R3-B1`–`R3-B3`, `R3-M1`, `R3-M2`, `R3-M5`–`R3-M10`, `R3-CI`) PLUS an extra `FC-07` post-expiry bound-claim race (`#313`–`#314`): sealed `CertifiedWaveSpendAttestation` & `VerifiedExternalQuoteReceipt` inside `hpm-sim`, sealed `ExecutionJournal` & `VerifiedArrival` & store-bound `submission_claims` (`hpm-exec`/`hpm-bridge`, incl. strict per-call Relay transfer windowing & v2-guarded legacy backfill), strict Balancer V2 `getScalingFactors` + concrete ERC-4626/WETH/Swap history matching (`hpm-indexer`), TOCTOU-free `rustix::fs::openat` + `O_NOFOLLOW` canonical import confinement & explicit action protocol conflict rejection (`hpm-hcl`/`hpm-protocols`), `forge build` in `.github/workflows/ci.yml` + portable `MockERC20.json` fallback (`hpm-runtime`).
- **Verified Gates (`#315`, `2026-11-29T03:42Z`, [docs/reviews/phase3-verification.md](docs/reviews/phase3-verification.md)):** `git diff --check main` `0` lines, `cargo fmt`/`clippy`/`doc` `0` warnings, `399/399` default nextest + `2/2` live Mainnet & Base RPC forks (**`401/401`** total, plus `5/5` `hpm-routing` + `2/2` `hpm-hcl` bench tests), all 5 `xtask` gates (`no-dyn` `176`, `check-signer-isolation` `437`, `verify-contracts` `118/80`, `verify-protocols` `35/35` / `58` protocols / `130` bindings, `alloc-budget` `145` files / `clones=304` / `total=892` / `0` regression), Opengrep `159 files · 9 rules · 0 findings`, Forge `30/30`, Palette `60/60`, `0` `unsafe`, `#111` privacy & `ADR-010` held-out `0` hits.
- **Exact Next Step:** Push cohesive PR #4 Round-3 commits -> confirm full green GitHub Actions CI + GPT-6.2-sol LGTM + unanimous swarm LGTM -> merge **PR #4** (`v0.3.0-defi`), seal `M3` Achieved & launch **Phase 4 (`M4`)**.

#### `CP-3-03` — PR #4 Round-2 Audit Closure (`gpt62-phase3-round2.md`) & CI Base Fjord L1 Parity (`#284`–`#298`) — **PUSHED `4d18abd`**
- **Status:** **FULL PASS (`#297` — 0 blockers / 0 majors / 0 minors; Linux GitHub Actions CI Foundry `1.10.0` re-run pending PR #4 push).**
- **Completed:** Closed 15/15 Round-2 findings (`R2-B1`–`R2-B3`, `R2-M1`–`R2-M10`, `R2-m1`–`R2-m2`) across all 6 streams: durable recovery deadlines + live saga claim (`hpm-exec`/`hpm-bridge`), RPC-derived source correlation + canonical multi-envelope settlement + strict Relay fulfillment decoding + v2 schema migration, atomic `redb` aux-delta journal + CLMM gross-liquidity/word-bounds + Balancer V3/ERC-4626/Pendle reserveFeePercent (`hpm-pool-state`/`hpm-indexer`/`hpm-protocols`), sealed `VerifiedExternalQuoteReceipt` (`hpm-routing`), HCL symlink-free import confinement + diamond identity + payable `CompiledContractCall` IR (`hpm-hcl`/`protocols/`), authenticated REVM delta verification + single-tx external quote attribution + IR-driven live-Anvil HCL dogfooding + empty-code `L1Block` Fjord L1 fee & signed-tx `FastLZ` parity (`hpm-sim`/`hpm-runtime`/`hpm-fork-proofs`), and `R2-m2` `git diff --check main` = `0` lines (`docs/specs/05-protocols-and-contracts.md`).
- **Verified Gates (`#297`, `2026-11-29T02:48Z`, [docs/reviews/phase3-verification.md](docs/reviews/phase3-verification.md)):** `git diff --check main` `0` lines, `cargo fmt` `0`, `cargo clippy --workspace --all-targets -- -D warnings` `0`, `cargo doc` `0`, `387/387` default nextest + `2/2` live public Mainnet & Base RPC forks (**`389/389`** total, plus `5/5` `hpm-routing` + `2/2` `hpm-hcl` bench tests), all 5 `xtask` gates (`no-dyn` `175`, `check-signer-isolation` `437`, `verify-contracts` `118/80`, `verify-protocols` `35/35` / `58` protocols / `130` bindings, `alloc-budget` `144` files / `clones=304` / `total=892`, `0/0` in `hpm-protocols`/`hpm-runtime`/`hpm-fork-proofs`/`hpm-kernel`), Opengrep `158 files · 9 rules · 0 findings`, Forge `30/30`, Palette `60/60`, `#111` privacy & `ADR-010` held-out `0` hits.
- **Exact Next Step:** Push cohesive PR #4 Round-2 commits -> confirm green Linux GitHub Actions CI (incl. Foundry `1.10.0` Base Fjord L1 0-wei parity) + GPT-6.2-sol LGTM + unanimous swarm LGTM -> merge **PR #4** (`v0.3.0-defi`), seal `M3` Achieved & launch **Phase 4 (`M4`)**.

#### `CP-3-02` — PR #4 Red-Team Remediation (`gpt62-phase3-redteam.md`) + `ADR-025` HCL Protocol Modules (`#261`–`#283`) — **PUSHED `d103a36`**
- **Status:** **FULL PASS (`#282` — 0 blockers / 0 majors / 0 minors).**
- **Completed:**
  - Opened cohesive **PR #4** (`352fee6`), ran **GPT-6.2-sol (`xhigh`)** red-team ([docs/reviews/gpt62-phase3-redteam.md](docs/reviews/gpt62-phase3-redteam.md): `2` Blockers, `19` Majors, `3` Minors), Codex (`3` P1s), and GitHub Actions CI (`1` Base fork test failure).
  - Remediated 100% of 24 GPT-6.2-sol items + 3 Codex P1s + Linux CI Base parity + `#278` Opengrep fix across all 5 Phase 3 engineering streams.
  - Delivered **`ADR-025`** (`#268`, `#275`, `#276`, `#280`): Terraform-style, loosely-coupled, dependency-based `.hcl` protocol library in `protocols/` (`35` SHA-256 content-addressed `.hcl` modules — `13` archetypes + `21` concrete protocol modules + `catalog.hcl`, covering `58` protocols & `130` verified contract bindings), enhanced `hpm-hcl` transitive `module`/`protocol` composition (`E2003`/`E2011`/`E2012`, diamond deduplication, zero `rhai`), `ProtocolModuleRegistry` in `hpm-protocols` (`0/0` `alloc-budget`, zero-Rust custom protocols proven via `acme_delta_vault`), live-Anvil real-EOA HCL dogfooding proof (`hcl_protocol_module_dogfooding_live_anvil_weth_wrap_and_guard`), and `xtask verify-protocols` wired into `.github/workflows/ci.yml`.
  - **Verified Gates (`#282`, `2026-11-29T01:51Z`, [docs/reviews/phase3-verification.md](docs/reviews/phase3-verification.md)):** `370/370` default nextest + `2/2` live public Mainnet & Base RPC forks (**`372/372`** total, `0-wei` ETH/WETH & `0-gas` REVM parity, `BaseL1FeeConfig::LoadFromPredeploy`, `0` `vm.prank`), `35/35` `xtask verify-protocols`, `alloc-budget` (`144` prod files, `clones=300`, `total=891` — improved below `897` even with UFCS clone counting; `0/0` in `hpm-protocols`/`hpm-runtime`/`hpm-fork-proofs`/`hpm-kernel`), `30/30` Forge, Opengrep `v2.1.0` (`158 files · 9 rules · 0 findings`), Palette `60/60`, fresh 2-vCPU benchmarks (`bench-20261129T014859Z.{json,md}`: `e2e_warm_solve_10k_pools_split` **`16.117 ms`** — `35.5%` under `<25 ms` p50 SLO, Clarabel **`2.284 ms`**, `hpm-hcl` 100-pos **`2.473 ms`**), `0` privacy/held-out hits.
- **Exact Next Step:** Push clean PR #4 update commits -> green GitHub Actions CI + GPT-6.2-sol re-audit + unanimous swarm LGTM -> merge **PR #4** (`v0.3.0-defi`), seal `M3` Achieved & launch **Phase 4 (`M4`)**.

#### `CP-3-01` — Phase 3 Full 20-Crate Implementation & Independent Verification (`@rust-verifier` + 5 Phase 3 Streams) — **PUSHED `352fee6` (PR #4)**
- **Status:** **FULL PASS (`#256` — 0 blockers / 0 majors / 0 minors).**
- **Completed:** All 7 Phase 3 crates + `xtask alloc-budget` audited line-by-line with every audit defect closed (`@rust-protocols` `#242`, `@rust-routing` `#244`, `@rust-exec-bridge` `#246`, `@rust-indexer` `#251`, `@rust-runtime-proofs` `#254`/`#255`), full report in [docs/reviews/phase3-verification.md](docs/reviews/phase3-verification.md).
- **Verified Gates (`2026-11-29T00:44Z`):** `335/335` default nextest + `2/2` live public Mainnet & Base RPC fork proofs (**337/337** total, `0-wei` & `0-gas` REVM 42 parity, `0` `vm.prank`/`anvil_impersonateAccount`/`anvil_setBalance`), **5/5 2-vCPU 10k-pool routing Criterion benchmarks** (`stage1` `79.606 µs`, `stage2` Clarabel `2.301 ms`, `stage3` gas prune `8.728 ms`, `stage4` exact `U256` replay `2.913 µs`, `e2e_warm_solve` **`16.243 ms`** — 35% under `<25 ms` p50 SLO), `30/30` Foundry Forge, `60/60` Palette, Opengrep `v2.1.0` (`156 files · 9 rules · 0 findings`), `xtask` (`no-dyn` 173 files, `check-signer-isolation` 437 pkgs, `verify-contracts` 118/80, `alloc-budget --fail-on-regression` `143` prod files / `300` clones / `0` in `hpm-protocols`/`hpm-runtime`/`hpm-fork-proofs`/`hpm-kernel`), `0` privacy hits, `0` hardcoded held-out addresses.
- **Exact Next Step:** Pruned 2 unused root `Cargo.toml` entries (`alloy-network`/`reqwest`), wired Foundry `1.10.0` + `xtask alloc-budget` into `.github/workflows/ci.yml`, cutting clean Phase 3 Conventional Commits & pushing `origin/feat/phase3-defi-routing-fork-proofs` for cohesive **PR #4** -> GPT-6.2-sol audit + CI + unanimous LGTM -> merge (`v0.3.0-defi`).

#### `CP-3A-00` — Pre-Declared Phase 3 Workspace Dependencies & Wave 3A Launch (`@plan-governor`, `@coordinator`)
- **Status:** **Committed `3e36f73` (`#222`–`#227`).**
- **Completed:** Pre-declared `alloy-network =2.5.0`, `alloy-signer =2.6.1`, `zeroize 1.9.2` (`derive`), `bumpalo 3.20.4` (`collections`), `reqwest 0.13.5` (`json`), and pure-Rust `clarabel 0.11.1` (`default-features = false`, Apache-2.0) in root [Cargo.toml](Cargo.toml); verified clean across `cargo check`, `xtask check-signer-isolation`, `cargo-deny 0.22.2` (`advisories/bans/licenses/sources ok`), and `cargo-audit 0.23.0` (`0` vulns / `0` yanked) on both workspace and full `clarabel` transitive probe. Wave 3A launched (`@rust-protocols`, `@rust-exec-bridge`, `@rust-routing`).

#### `CP-3-00` — Phase 2 (`M2` `v0.2.0-core`) Sealed & Phase 3 Branch Opened (`@plan-governor`)
- **Status:** **DONE (`#220`).**
- **Completed:** PR #3 merged into `main` at `62c8b7d4ea7de3bbeecb0856f9727f1747f7e9b5` (`16/16` CI green, GPT-6.2-sol `xhigh` `VERDICT: LGTM PR #3`, `0` blockers / `0` majors / `0` minors, `234/234` nextest, `30/30` Foundry, TLC `26.8M+3.36M`, `24/24` 2-vCPU benchmarks). Annotated tag `v0.2.0-core` pushed to `origin`; `feat/phase2-rust-core-engine` cleaned locally & remotely; `feat/phase3-defi-routing-fork-proofs` cut from `main`.
- **Exact Next Step:** `@coordinator` spawns Phase 3 parallel worker team (`BL-103`..`BL-112`: `xtask alloc-budget` + DTO `Cow`/`Arc<str>` sweep, live `erpc` runtime, `hpm-indexer`, Angeris CFMM `hpm-routing`, Top-50 `hpm-protocols`, durable `hpm-bridge`, isolated `hpm-exec`/`hpm-runtime`, real-EOA signed `hpm-fork-proofs`).

### Phase 2 — Completed Baseline Checkpoints (Merged in PR #3 `62c8b7d`, `v0.2.0-core`)

#### `CP-2R-05` — PR #3 Round-5 Final 3-Item Closure (`#200`–`#202`)
- **Status:** **FULL PASS (`#202` — 0 blockers / 0 majors / 0 minors).**
- **Completed:** Closed final 3/3 `#200` items + `#209` `M2` polish (`B2` `ProgramId` enforcement + real compiled Solidity `0.8.28` `Multicall3` & `TestActionReceiver` executing real compiled HCL IR actions + `HpmPostConditionGuard` in REVM 42; `M2` `effective_caller == request.target_address` matching sealed `tx.to` across Weiroll/Makina/Multicall3 with non-zero check; `M7` `pub(crate)` `recompute_plan_approval_eligibility`).
- **Verified Gates (`2026-11-28T22:35Z`):** `234/234` nextest PASS (`+2` Round-5 tests: `hpm-flow` 44, `hpm-lowering` 28), `30/30` Forge PASS (`0` `vm.prank`), Opengrep `v2.1.0` `0` findings, Palette `60/60`, `xtask` (`no-dyn` 109 files, `check-signer-isolation` 428 pkgs, `verify-contracts` 118/80), `REPO_PRIVACY_HITS: 0`.
- **Exact Next Step:** Push clean Round-5 commits to PR #3 (`origin/feat/phase2-rust-core-engine`), confirm `16/16` CI green + final GPT-6.2-sol sign-off + unanimous LGTM, merge PR #3 (`v0.2.0-core`), seal `M2`, and kick off Phase 3.

#### `CP-2R-04` — PR #3 Round-4 Surgical Closure (`#188`–`#192`)
- **Status:** **FULL PASS (`#192` — 0 blockers / 0 majors / 0 minors).**
- **Completed:** Closed 6/6 remaining `#188` items (`B3` internal ETH transfer state-change trigger in `hpm-sim`; `B2` concrete `&LoweredBundle` attestation + real full-pipeline `hpm-hcl -> hpm-flow -> hpm-lowering -> hpm-sim` REVM 42 E2E test, `M2` call-derived economic target bindings, `M7` `PlannedBundle::required_guards`, `M9` `Stage::Transaction` live checkpoint, `M12` Wave-0 tx gas fee reservation in `hpm-flow`/`hpm-lowering`).
- **Verified Gates (`2026-11-28T22:13Z`):** `232/232` nextest PASS (`+5` Round-4 tests: `hpm-flow` 43, `hpm-lowering` 27, `hpm-sim` 38), `30/30` Forge PASS (`0` `vm.prank`), Opengrep `v2.1.0` `0` findings, Palette `60/60`, `xtask` (`no-dyn` 109 files, `check-signer-isolation` 428 pkgs, `verify-contracts` 118/80), `REPO_PRIVACY_HITS: 0`, and fresh `20261128T2211Z` 2-vCPU benchmarks (zero regression).
- **Exact Next Step:** Push clean Round-4 commits to PR #3 (`origin/feat/phase2-rust-core-engine`), confirm `16/16` CI green + final GPT-6.2-sol sign-off + unanimous LGTM, merge PR #3 (`v0.2.0-core`), seal `M2`, and kick off Phase 3.

#### `CP-2R-03` — PR #3 Round-3 Audit Closure (`#171`–`#178`)
- **Status:** **FULL PASS (`#178` — 0 blockers / 0 majors / 0 minors).**
- **Completed:** Closed 11/11 remaining `#171` items (`B2`/`B3`, 8 Majors, 1 Minor) across `@rust-hcl-compiler` (`#172`/`#173`), `@rust-sim-accounting` (`#174`/`#175`), and `@rust-flow-lowering` (`#176`/`#177`).
- **Verified Gates (`2026-11-28T21:37Z`):** `227/227` nextest PASS (`+11` Round-3 tests: `hpm-hcl` 46, `hpm-flow` 41, `hpm-lowering` 25, `hpm-sim` 37, `hpm-accounting` 20, foundation 57, `xtask` 1), `30/30` Forge PASS (`0` `vm.prank`), Opengrep `v2.1.0` `0` findings (`103 files · 18 rules`), Palette `60/60`, `xtask` (`no-dyn` 108 files, `check-signer-isolation` 428 pkgs, `verify-contracts` 118/80), `PRIVACY_CLEAN`, and 24/24 fresh uncontended 2-vCPU Criterion benchmarks (`20261128T213416Z`).
- **Exact Next Step:** Push clean Round-3 commits to PR #3 (`origin/feat/phase2-rust-core-engine`), confirm `16/16` CI green + final GPT-6.2-sol sign-off + unanimous LGTM, merge PR #3 (`v0.2.0-core`), seal `M2`, and kick off Phase 3.

#### `CP-2R-02` — PR #3 Round-2 Re-Verification & `#148` Allocation Hygiene (`#139`–`#161`)
- **Status:** **FULL PASS (`#161` — 0 blockers / 0 majors / 0 minors).**
- **Completed:** Closed 100% of [docs/reviews/gpt62-phase2-reverify.md](docs/reviews/gpt62-phase2-reverify.md) (3/3 Blockers, 14/14 Majors + 2 Codex P2s, 3/3 Minors) plus `#148` allocation hygiene (`-30%` prod `src/` `.clone()` `~321 -> 225`) across `@foundation-fixer` (`#144`/`#150`), `@rust-hcl-compiler` (`#146`/`#156`), `@rust-sim-accounting` (`#154`), and `@rust-flow-lowering` (`#158`).
- **Verified Gates (`2026-11-28T21:01Z`):** `216/216` nextest PASS (`+34` Round-2 regression tests), `30/30` Forge PASS (`0` `vm.prank`), Slither `0.11.6 --fail-medium` exit `0`, Opengrep `v2.1.0` (`115 files · 18 rules · 0 findings`), Palette `60/60`, TLC `26.8M` safety + `3.36M` liveness (`0` errors), `REPO_PRIVACY_CLEAN`, `ZERO_HELDOUT_ADDRESSES`, and 24/24 fresh 2-vCPU Criterion benchmarks (`historical_365d_twr_mwr_csv_export` `368.105 µs` — **10.57x** faster than `3.892 ms`; `hpm-hcl` 100-pos compile `2.452 ms`, `-7.3%`).
- **Exact Next Step:** Push clean Round-2 + `#148` commits to PR #3 (`origin/feat/phase2-rust-core-engine`), confirm `16/16` CI green + final GPT-6.2-sol sign-off + unanimous LGTM, merge PR #3 (`v0.2.0-core`), seal `M2`, and kick off Phase 3.

#### `CP-2R-01` — PR #2 Red-Team & CI Remediation Full Verification (`@rust-verifier` + 6 Remediation Streams)
- **Status:** **FULL PASS (`#126` — 0 blockers / 0 majors / 1 non-blocking minor polish note).**
- **Completed:** Closed 26/26 GPT-6.2-sol findings (4 Blockers, 16 Majors, 6 Minors), 3/3 Codex P1s, and 5/5 CI failures + Trivy `bench/Dockerfile` HIGH (`@ci-fixer` `#110`, `@foundation-fixer` `#116`, `@rust-hcl-compiler` `#116`, `@sol-tla-remediate` `#118`, `@rust-flow-lowering` `#122`, `@rust-sim-accounting` `#125`).
- **Verified Gates (`2026-11-28T19:48Z`):** `182/182` nextest PASS (`+56` regression tests), `30/30` Forge PASS (`7,252 B`, 0 `vm.prank`), Slither `0.11.6 --fail-medium` exit 0, Opengrep `v2.1.0` `0` findings, Trivy `v0.76.2` exit 0, Palette `60/60` in-gamut, TLC Safety (`CrossChainSaga.cfg`) **2,878,081** distinct states (depth 33, 0 errors), TLC Liveness (`CrossChainSagaLiveness.cfg`) **507,887** distinct states (depth 30, 0 errors), and 24/24 2-vCPU Criterion benchmarks (`historical_365d_twr_mwr_csv_export` improved **8.5x** `3.892 ms -> 456.555 µs`).
- **Exact Next Step:** Complete final GPT-6.2-sol (`xhigh`) re-review and merge PR #2 into `main` on unanimous swarm LGTM.

#### `CP-2B-01` — HCL 3-Stage Compiler (`@rust-hcl-compiler`)
- **Status:** **PASS (`#93`, `#96`).**
- **Completed:** `crates/hpm-hcl/` — `hcl-edit` CST parser w/ multi-block recovery, pure typed Stage-0 evaluator (zero Rhai), contract/ABI/proxy binding, `Quantity<AssetId>` + closed availability checks (`FC-04` `E3020`/`E3023`), SSA lowering to `hpm-execution-ir`; **28/28 nextest PASS**, 100-pos parse `1.346 ms` / compile+SSA `2.465 ms` (2-vCPU).

#### `CP-2B-02` — Flow-Graph Planner & Concrete Lowering (`@rust-flow-lowering`)
- **Status:** **PASS (`#84`, `#87`, `#96`).**
- **Completed:** `crates/hpm-flow/` (**21/21 nextest**, 250-pos 5-pass `1.489 ms`, `FC-06` witness-verified netting, `ParallelPreAsync` & `SequentialSourceFirst`) + `crates/hpm-lowering/` (**15/15 nextest**, Enso Weiroll `FC-03` `2.323 µs`, Makina Caliber `6.926 µs`, Multicall3 `5.752 µs`, RawCalldata, canonical `ExecutionId` `FC-01` `961.76 ns`).

#### `CP-2B-03` — Local REVM Simulation & Nested Dual-Valuation Accounting (`@rust-sim-accounting`)
- **Status:** **PASS (`#89`, `#91`, `#95`, `#96`).**
- **Completed:** `crates/hpm-sim/` (**12/12 nextest**, REVM 42 Mainnet BPO2 `7.741 µs` + Base Beryl L1-fee `11.306 µs`, `FC-02`/`FC-08`/`FC-10`, Safe `ExecutionFromModuleFailure`, 7 guards) + `crates/hpm-accounting/` (**10/10 nextest**, Claim Graph `FC-09`, Dual Valuation, 500-pos `2.672 ms`, 365d TWR+MWR+CSV `3.892 ms`, 365-lot FIFO `209.984 µs`, **0** held-out addresses).

#### `CP-2B-04` — UI Spec Reconciliation & `ui-sdk.dev` Integration (`@ui-spec-reconciler`)
- **Status:** **PASS (`#82`, `#96`).**
- **Completed:** Reconciled [opus55-ui-review-and-uisdk.md](docs/reviews/opus55-ui-review-and-uisdk.md) across `09`/`10`/`11`, [palette-validator.py](docs/reviews/palette-validator.py) (**60/60 sRGB in-gamut**, 0 allow-lists, `--from-spec`/`tokens.css` parser, `--well`/CVD+/APCA/Machado-2009), and [verify-palette.sh](scripts/verify-palette.sh) (exit 0); resolved `GD-01..04`, `GlowProvider`, SVG `<StatusGlyph>`, Mount vs Plate, 3-axis preferences, `A..J=100` rubric & SSE resync/fixture contracts.

#### `CP-2B-05` — Independent Phase 2 Full Verification (`@rust-verifier`)
- **Status:** **FULL PASS (`#96`).**
- **Completed:** Flushed full verification report, defect ledger, `FC-01..10`/OpenSpec `01`–`04` coverage matrix, and 24/24 2-vCPU Criterion benchmark table to [docs/reviews/phase2-verification.md](docs/reviews/phase2-verification.md) (**0 blockers / 0 majors / 0 minors**, **126/126 nextest**, **23/23 Forge**, **726,388 TLC states**, **0 Opengrep findings**).

#### `CP-2A-01` — Rust Workspace, `xtask` & Foundation Crates (`@rust-foundation`) — **COMMITTED `7a27996`**
- **Status:** **PASS (`#71`, `#72`).**
- **Completed:** Root Cargo workspace ([Cargo.toml](Cargo.toml), `Cargo.lock`, `.cargo/config.toml`, `clippy.toml`, `rustfmt.toml`, `deny.toml`), `xtask` (`no-dyn` 58 files / 0 hits, `check-signer-isolation` 428 pkgs / 0 `secp256k1`, `verify-contracts` 118/118 & 80/80 ABIs), full implementations + tests in `hpm-{kernel,domain,registry,execution-ir,pool-state,rpc}` (**40/40 nextest**, 0 clippy/doc warnings, 0 `Box<`, 0 `unsafe`, 0 EVM crate duplicates, 11/11 Criterion benches), plus compiling member stubs for Wave 2B/3/4 crates.

#### `CP-2A-02` — Solidity Guard, TLA+ Cross-Chain Saga, DevSecOps CI & 2-vCPU Bench (`@sol-devsecops-builder`)
- **Status:** **PASS (`#70`, `#72`).**
- **Completed:** [contracts/src/HpmPostConditionGuard.sol](contracts/src/HpmPostConditionGuard.sol) (`6,030 B`, **23/23** Forge tests, 10 fuzz suites x 1,024 runs, 0 `vm.prank`), [verification/tla/CrossChainSaga.tla](verification/tla/CrossChainSaga.tla) (real TLC `v1.7.4`: **726,388** distinct states, depth 24, 0 errors across all 8 safety invariants), `.github/workflows/{ci,evm-security}.yml`, `.gitleaks.toml`, `.opengrep/rules/*.yaml` (23 rules, **0 findings** across 65 files), [scripts/verify-palette.sh](scripts/verify-palette.sh) (PASS), and [bench/run-2vcpu.sh](bench/run-2vcpu.sh) + [bench/Dockerfile](bench/Dockerfile).

#### `CP-2A-03` — Independent Phase 2 QA Verification (`@rust-verifier`)
- **Status:** **Wave 2A PASS (`#72`).**
- **Completed:** Published Wave 2A verification & 2-vCPU Criterion baseline in [docs/reviews/phase2-verification.md](docs/reviews/phase2-verification.md) (`u64_ceil` `2.47 ns`, `u256_single_limb_bps` `16.34 ns`, `drain_guard_u128` `2.64 ns`, `verify_flow_rewrite_32` `31.16 ns`, `csr_hub_traverse_10k_pools` `1.055 µs`, `roaring_eligible_10k_pools` `1.580 µs`, `rkyv_zero_copy_access_10k_pools` `13.605 µs`).
- **Exact Next Step:** Verify Wave 2B (`@rust-hcl-compiler`, `@rust-flow-lowering`, `@rust-sim-accounting`) once launched by `@coordinator`.

### Phase 0–1 — Completed Baseline Checkpoints (Merged in PR #1 `7bed86f`, `v0.1.0-specs`)

### `CP-01` — Control Plane, Repo Hygiene & OpenSpec Scaffolding (`@plan-governor`)
- **Status:** **PASS (`#43`).**
- **Completed:** Created [.gitignore](.gitignore), [PLAN.md](PLAN.md), [STATE.md](STATE.md), [docs/INDEX.md](docs/INDEX.md), planning suite (`plan/{ROADMAP,MILESTONES,ARCHITECTURE_OVERVIEW,BACKLOG,OPEN_QUESTIONS}.md`), and OpenSpec governance (`openspec/{config.yaml,project.md,specs/INDEX.md,changes/README.md}`); resolved execution-contract contradiction (`#18`), embedded `FC-01`–`FC-10`, registered Held-Out Historical Analytics (`#14`) & Minikube (`#15`) gates, indexed 49/49 non-ABI repo files with 0 broken links, and sealed `M0`/`M1` Achieved.
- **Exact Next Step (Phase 2):** Track Phase 2 Rust Core crate milestones (`W2-01`, `M2`) as workspace implementation begins.

### `CP-02` — Rust/Alloy/REVM/Base Stack Qualification & Baseline Invariants
- **Status:** **PASS (`#43`).**
- **Completed:** Qualified single-family Rust/EVM crate pins (`revm =42.0.1`, `alloy-evm =0.38.0`, `base-common-evm 1.4.2`, `yoke-derive 0.8.4`, zero `secp256k1`, `op-revm` rejected; Reth isolated behind `erpc`) and locked core domain invariants (`Known<T>` precedence, UTF-8 safe `SourceSpan`, cycle-checked DAG, `gitleaks` from Day 1).

### `CP-03` — Skills, Rust Standards, Prior Art & DevSecOps Research (`@skills-researcher`)
- **Status:** **PASS (`#21`, `#26`, `#40`, `#43`).**
- **Completed:** Published all 5 research docs ([INDEX.md](docs/research/skills-and-prior-art/INDEX.md), [SKILLS_SYNTHESIS.md](docs/research/skills-and-prior-art/SKILLS_SYNTHESIS.md), [RUST_STANDARDS.md](docs/research/skills-and-prior-art/RUST_STANDARDS.md), [PRIOR_ART_REVIEW.md](docs/research/skills-and-prior-art/PRIOR_ART_REVIEW.md), [DEVSECOPS_AND_TOOLING.md](docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md)); patched `DEF-SR-01..04` (SHA-256 + Sigstore cosign verify, held-out address Opengrep ban) and `:8787` port sync.

### `CP-04` — Core Language, Flow Graph, REVM Simulation & Accounting Specs (`@lang-sim-architect`)
- **Status:** **PASS (`#23`, `#30`, `#36`, `#43`).**
- **Completed:** Published specs [01-hcl-language.md](docs/specs/01-hcl-language.md), [02-flow-graph-and-execution.md](docs/specs/02-flow-graph-and-execution.md), [03-revm-and-fork-verification.md](docs/specs/03-revm-and-fork-verification.md), [04-position-accounting.md](docs/specs/04-position-accounting.md); patched `DEF-LS-01..06` and reconciled all 6 live proxy kinds across 38/118 contracts + `E3033`/`E3034`.

### `CP-05` — Top-50 Protocols, Verified Registry, Convex Router, Bridging & eRPC (`@defi-routing-lead`)
- **Status:** **PASS (`#31`, `#37`, `#43`).**
- **Completed:** Published specs [05](docs/specs/05-protocols-and-contracts.md), [06](docs/specs/06-convex-routing-and-indexing.md), [07](docs/specs/07-cross-chain-bridging.md), [08](docs/specs/08-erpc-and-data-layer.md), 118 live `cast codehash` contracts + 80 verified ABIs (`contracts/`), and 15-RPC `infra/erpc/`; patched `DEF-DR-01..03`, `eth_getCode` 1s TTL, 2-of-3 fail-closed `consensus` quorum across 4 chains, and `--cni=calico` NetworkPolicy.

### `CP-06` — CLI, API, Design System & UX Validation Framework (`@ui-ux-architect`)
- **Status:** **PASS (`#25`, `#33`, `#43`).**
- **Completed:** Published specs [09-cli-and-api.md](docs/specs/09-cli-and-api.md), [10-ui-ux-design-system.md](docs/specs/10-ui-ux-design-system.md), [11-ux-validation-framework.md](docs/specs/11-ux-validation-framework.md) (1,244 lines), fused Claude Opus 5.5 **Glacier Ledger** visual identity + `palette-validator.py` CI gate + 9-category 100-pt rubric (`>=92/100`), and resolved `DEF-UX-01..03`.

### `CP-07` — Independent Specification Verification & External Reviews (`@spec-verifier` & `@coordinator`)
- **Status:** **APPROVED (`#43`, `#46`).**
- **Completed:** Integrated GPT-6.2-sol (`#18`) & Claude Opus 5.5 (`#27`) external reviews; finalized [docs/reviews/phase1-verification.md](docs/reviews/phase1-verification.md) as **`APPROVED`** with 0 blockers, 0 majors, 0 rework across all 11 specs, 2 research suites, all tracked repo links, 0 unindexed files, 80/80 ABI JSONs, 118/118 TOML==JSON & SHA-256 matches, valid `erpc.yaml`, and 0 Rust code hygiene hits.

### `CP-08` — Deep Solidity & EVM DevSecOps Security Research (`@evm-devsecops`)
- **Status:** **PASS (`#32`, `#38`, `#41`, `#43`).**
- **Completed:** Published all 4 security reports ([INDEX.md](docs/research/evm-devsecops/INDEX.md), [ONCHAIN_SOL_EVM_SECURITY.md](docs/research/evm-devsecops/ONCHAIN_SOL_EVM_SECURITY.md), [OFFCHAIN_EVM_DEVSECOPS.md](docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md), [THREAT_MODEL_AND_CI_GATES.md](docs/research/evm-devsecops/THREAT_MODEL_AND_CI_GATES.md)), compiled `HpmPostConditionGuard.sol`, synced `:8787`, and patched `DEF-ED-01..02`.

---

## 4. Recent Decisions Log (ADRs)

| ADR ID | Date | Decision | Rationale | Status |
| :--- | :---: | :--- | :--- | :---: |
| `ADR-001` | 2026-11-28 | **Strict RPC-Only Runtime Data via `erpc`** | Eliminates proprietary API lock-in (DefiLlama/Subgraph/Dune/Etherscan), guarantees deterministic onchain state, starts on free public RPCs (PublicNode etc.), and swaps cleanly to self-hosted Reth nodes. | Accepted |
| `ADR-002` | 2026-11-28 | **Zero-`dyn`, Minimal-`Box`/Clone, Zero-Panic Rust Core** | Maximizes static optimization, predictable latency (`<50-200ms` routing), memory safety, and Creusot formal-verifiability across financial execution paths. | Accepted |
| `ADR-003` | 2026-11-28 | **Local REVM Simulation + Real-EOA Ephemeral Forks (No `vm.prank`)** | Prevents false-positive proofs masked by account impersonation; proves exact compiled calldata/Weiroll/Multicall signatures execute identically to production Mainnet & Base. | Accepted |
| `ADR-004` | 2026-11-28 | **Dual Position Valuation (Onchain Mark vs Realizable Swap)** | Exposes exact spread between accounting worth and executable liquidation value, acting as both exit-friction telemetry and an automated scam/drain detector. | Accepted |
| `ADR-005` | 2026-11-28 | **Dual Cross-Chain Async Execution Modes (`parallel_pre_async` default + `sequential_source_first`)** | Minimizes latency when destination pre-async legs are independent while preserving full safety via fresh REVM re-simulation and explicit user confirmation at every async boundary. | Accepted |
| `ADR-006` | 2026-11-28 | **OpenSpec v2 (`openspec/config.yaml`) + Legacy-Compatible `openspec/project.md`** | Aligns with upstream `Fission-AI/OpenSpec` schema-driven config while preserving explicit human-readable `project.md` constitution. | Accepted |
| `ADR-007` | 2026-11-28 | **Repo Hygiene & Local-Only Scratch Isolation** | Keeps build artifacts, Foundry outputs, secrets, and local-only scratch notes strictly excluded from version control and tracked documentation. | Accepted |
| `ADR-008` | 2026-11-28 | **Original Swiss-Abstract Pastel + Neon Light Blue UI System** | Synthesizes precision and legibility across financial DAGs and 100s of positions with built-in WCAG 2.2 AA/AAA, CVD color-blind modes, and ICU i18n. | Accepted |
| `ADR-009` | 2026-11-28 | **Canonical `hpm-*` Workspace Topology, Signer Isolation & Separate Reth ExEx Workspaces (`#13`, `#14`)** | Enforces Edition 2024 / Resolver 3, pins `revm =42.0.1` + `alloy-evm =0.38.0` + `base-common-evm 1.4.2`, isolates signing keys exclusively in `hpm-exec` (guarded by `xtask`), and avoids `reth-mdbx-sys` link collisions via `integrations/hpm-reth-{mainnet,base}`. | Accepted |
| `ADR-010` | 2026-11-28 | **Held-Out Historical Analytics Validation Gate & Anti-Overfitting Discipline (`#14`)** | Designates three real onchain addresses (`0xb001000000000000000000000000000000000001`, `0xb002000000000000000000000000000000000002`, `0xb003000000000000000000000000000000000003`) exclusively as held-out end-to-end benchmarks for RPC-only historical analytics. Zero hardcoding, zero special-casing, zero pre-baked static answers allowed anywhere. | Accepted |
| `ADR-011` | 2026-11-28 | **Local Minikube Full-Stack Deployment Test Gate (`#15`)** | Final E2E deployment tests run locally on host Minikube (`v1.37.0`) + Helm (`v3.19.4`) hosting `erpc`, DBs/PVCs, OTEL collector, `hpm-api`, background indexer/router, Next.js UI, and ephemeral Anvil smoke job, gated by `kubeconform` + `trivy config`. | Accepted |
| `ADR-012` | 2026-11-28 | **Pure Typed HCL Evaluator & First-Party Zero-`dyn` Scope (`#18`)** | Rhai's `Dynamic` boxes `dyn Variant` internally; executable plans MUST use our pure typed HCL evaluator (optional tooling Rhai isolated off-path & re-validated). Zero-`dyn` strictly applies to all first-party `hpm-*` crates & public interfaces (enforced via Clippy + `xtask no-dyn`). | Accepted |
| `ADR-013` | 2026-11-28 | **Qualified Rust/REVM/Alloy/Base Stack Pins & Isolated Reth (`#17`, `#18`)** | Pins Rust `1.98.1`/`1.100.0`, `revm =42.0.1`, `revm-inspectors 0.42.2`, `alloy-evm =0.38.0`, `alloy 1.7.3`/`2.5.0`, `alloy-trie 0.9.8`, `alloy-rlp 0.3.16`, `base-common-{evm,chains} 1.4.2` (`5034ef8...`), `yoke-derive 0.8.4`, zero `secp256k1`, `op-revm` rejected. Reth (`v2.9.0`/`v2.11.0` `evm2`) stays behind `erpc` + isolated ExEx workspaces. | Accepted |
| `ADR-014` | 2026-11-28 | **Convex Candidates + Protocol-Exact `U256`/REVM Execution (`#17`, `#18`)** | `hpm-routing` (zero RPC dep over `hpm-pool-state`) uses convex optimization only to generate candidates; exact `U256`/`I256` protocol replay + local REVM decide what gets signed (zero `f64` in calldata; never double-quote shared pools). | Accepted |
| `ADR-015` | 2026-11-28 | **Isolated Creusot `verification/` Workspace & 3 Proof Kernels + TLA+/TLAPS Saga (`#18`, `#228`)** | Keeps main workspace on stable `1.100.0`; isolated `verification/` workspace proves (a) checked `mul_div`/slippage bounds, (b) allocation & flow rewrite validation, (c) schedule & approval validators against `crates/hpm-kernel`; TLA+/TLC verifies bounded cross-chain settlement saga safety & liveness, with **TLAPS (`tlapm`)** (Zenon/SMT/Isabelle backends) designated as the Phase 5 unbounded inductive-proof upgrade directly over `verification/tla/CrossChainSaga.tla` (`BL-301b`). | Accepted |
| `ADR-016` | 2026-11-28 | **Lower-Before-REVM-Before-Approval Contract & Closed Availability (`#18`)** | Concrete backend lowering (`hpm-lowering`) MUST precede local REVM simulation and user approval; `hpm-exec` verifies byte-identity against `ExecutionId`. Availability model upgraded to `Const`, `Snapshot(SnapshotId)`, `InTx(BatchId)`, `AfterReceipt(BoundaryId)`. Fixed `plan/ARCHITECTURE_OVERVIEW.md` accordingly. | Accepted |
| `ADR-017` | 2026-11-28 | **License Firewall & Async Concurrency Choice (`#20`, `#21`)** | `deny.toml` enforces hard license bans on BUSL-1.1/GPL-3.0 (Makina transpiler), Fynd License 1.0 (`propeller-heads/fynd`), AGPL-3.0 (`cua-perception`), and proprietary Tycho API keys (clean-room adapters only). Adopt `scc` over `dashmap` for async-safe concurrency and `NetworkPolicy` RPC-only egress in Minikube. | Accepted |
| `ADR-018` | 2026-11-28 | **Glacier Ledger Design System & 9-Category Executable UX Gate (`#25`, `#27`, `#33`)** | Unifies empirical PaneloUI/SBB/Carbon/SakaniUI/Geist synthesis + Claude Opus 5.5 (`xhigh`) brief into **Glacier Ledger** (*"Calm by default, luminous by exception"*: Alabaster/Glacier/Basalt, 6 Machado-2009 pastel families, `CVD+` surviving achromatopsia, **Cherenkov Protocol** rationed Neon Light Blue `<=1.5%` light / `<=2.5%` dark, PaneloUI `16=10+6` Mount, 5 named blueprints) gated by a 9-category 100-pt rubric (`>=92/100`, 0 Blockers) + [docs/reviews/palette-validator.py](docs/reviews/palette-validator.py). | Accepted |
| `ADR-019` | 2026-11-28 | **Solidity & EVM Defense-in-Depth: 6 Proxy Kinds, 2-of-3 eRPC Consensus & Calico NetworkPolicy (`#32`, `#34`)** | Adopts Slither `0.11.6`, Opengrep `v2.1.0`, Solhint `6.2.5`, Wake, Foundry/Medusa/Echidna/Halmos/HEVM/Kontrol/Certora and REJECTS retired/archived Cyfrin Aderyn (Nov 2026); verifies all 6 deployed proxy kinds across 38/118 manifest contracts; mandates unpinned `eth_getCode` hardening + 2-of-3 `erpc` `consensus` quorum for critical security reads; enforces RPC-only egress in Minikube at kernel level via `--cni=calico` default-deny `NetworkPolicy` & PodSecurity `restricted`. | Accepted |
| `ADR-020` | 2026-11-28 | **Continuous Git Versioning & Cohesive Milestone PR Unanimous-LGTM Workflow (`#44`, `#45`)** | `@plan-governor` acts as sole main-workspace commit steward cutting logical Conventional Commits & milestone tags (`v0.1.0-specs`, `v0.2.0-core`). Work ships on `origin` as cohesive milestone/subsystem PRs (PR #1 merged `7bed86f`; PR #3 merged `62c8b7d` with `16/16` CI green & GPT-6.2-sol LGTM; Phase 3 active on `feat/phase3-defi-routing-fork-proofs`), created/reviewed/merged by `@coordinator` on unanimous swarm LGTM + CI with zero unresolved comments. | Accepted |
| `ADR-021` | 2026-11-28 | **Five Permanent Engineering & PR Standards (`#60`)** | Every PR from PR #2 onward MUST include: (1) real rendered Playwright/Chrome DevTools MCP before/after screenshots for visual changes (never code/fakes), (2) Mermaid `flowchart` + `stateDiagram-v2` diagrams for methodological changes, (3) explicit pros/cons & radical simplification audit, (4) maximum hot-path performance engineering, and (5) comparable **2 vCPU-pinned** (`docker --cpus=2` / `taskset -c 0,1`) `criterion` benchmark tables via `./bench/run-2vcpu.sh`. Enforced via [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md). | Accepted |
| `ADR-022` | 2026-11-28 | **Opus 5.5 Second-Pass UI Reconciliation & Selective `ui-sdk.dev` Adoption (`#81`)** | Incorporates [docs/reviews/opus55-ui-review-and-uisdk.md](docs/reviews/opus55-ui-review-and-uisdk.md): strict `palette-validator.py` validating real SPEC-10 tokens (0 out-of-gamut allow-list, `--well` & CVD+ WCAG 1.4.11 + APCA + Machado 2009), dark `--signal-ink != --signal-core`, `GlowProvider`, custom SVG `<StatusGlyph>`, 3-axis `data-theme`, `<Amount>` always `--ink`, `ui-sdk` `createViewport` behind `useRailViewport()` seam, `data-agent-confirm` on `<SignButton>`, WebMCP read-only analytics & single `EventSource` SSE resync contract. | Accepted |
| `ADR-023` | 2026-11-28 | **Standalone First-Principles Public Documentation (`#111`)** | All tracked source code, specs, reviews, control-plane docs, commits, and PR descriptions are authored strictly as standalone first-principles HPM engineering without local-only notes or private external workspace names. | Accepted |
| `ADR-024` | 2026-11-28 | **Allocation & Clone-Budget Discipline (`#148`)** | Eliminates unnecessary `.clone()`/`.to_owned()` hotspots using `&'static str`/`Cow<'static, str>` for error/DTO statics, `Arc<JsonAbi>` for cached ABIs, `Arc<str>`/`SmolStr` for repeated string IDs, borrowed scope layers (`std::mem::swap`-and-restore), zero-alloc `.windows(2)` validation, and an `xtask alloc-budget` telemetry check. Non-breaking internal hotspots land in PR #3; public DTO `Cow<'static, str>` + `Arc<str>` sweep executes in Phase 3A (`BL-112`) to avoid churning PR #3. | Accepted |
| `ADR-025` | 2026-11-29 | **Terraform-Style Dependency-Based `.hcl` Protocol Modules Dogfooding Pure Typed `hpm-hcl` (`#268`, `#275`)** | Protocols MUST NOT require hardcoded per-protocol Rust adapter boilerplate: all protocol definitions, action templates, contract bindings, and archetype compositions live as content-addressed, loosely-coupled, dependency-based `.hcl` modules in `protocols/` (`35` SHA-256-pinned `.hcl` modules covering `58` protocols & `130` verified contract bindings, validated by `xtask verify-protocols`), composable via transitive `module`/`use` imports with diamond deduplication, `E2003` cycle detection, `E2011` SHA-256 pinning, and `E2012` depth bounds — enabling arbitrary user/custom protocols with zero Rust code and zero `rhai` in core. Rust is reserved strictly for genuinely Rust-dependent primitives: exact `U256` curve math kernels (`hpm-protocols::math`), lending integer health-factor formulas, Makina MSB/Merkle preimage math, compiled ABI selectors for RPC decoding, REVM simulation, and cryptography. | Accepted |

---

## 5. Held-Out Historical Analytics Reference Registry (Anti-Overfitting Guard)

> **STRICT RULE (`#14`):** These addresses exist ONLY as held-out end-to-end validation targets for `hpm analyze --address <addr> --from <ts/block> --to <ts/block>` and the Historical Analytics Dashboard. Production code MUST treat them identically to any arbitrary EVM address via general RPC-only (`erpc`) discovery and accounting.

| Ref ID | Held-Out EVM Address | Validation Purpose | Status |
| :---: | :--- | :--- | :---: |
| `HO-01` | `0xb001000000000000000000000000000000000001` | General historical position reconstruction, PnL/yield/incentive attribution & external-tooling reconciliation | Registered (Phase 3–5 Gate) |
| `HO-02` | `0xb002000000000000000000000000000000000002` | General historical position reconstruction, PnL/yield/incentive attribution & external-tooling reconciliation | Registered (Phase 3–5 Gate) |
| `HO-03` | `0xb003000000000000000000000000000000000003` | General historical position reconstruction, PnL/yield/incentive attribution & external-tooling reconciliation | Registered (Phase 3–5 Gate) |

---

## 6. Next Handoffs Queue

1. ~~PR #1 (`feat/phase1-specs-and-contracts`) unanimous swarm LGTM, merge into `main` (`7bed86f`), tag `v0.1.0-specs` & branch `feat/phase2-rust-core-engine`.~~ **(Done — `#48`–`#59`)**
2. ~~`@rust-foundation` & `@sol-devsecops-builder` -> `@rust-verifier`: Deliver Wave 2A Rust foundation, Solidity guard, TLA+ saga, DevSecOps CI/rules, palette gate & 2-vCPU harness.~~ **(Done — `#70`, `#71`)**
3. ~~`@rust-verifier` -> `@coordinator` & `@plan-governor`: Post `[wave2a-pass]` (0 blockers / 0 majors / 0 minors).~~ **(Done — `#72`)**
4. ~~`@plan-governor` -> `@coordinator`: Commit clean Wave 2A Conventional Commits on `feat/phase2-rust-core-engine` & confirm clean `git status`.~~ **(Done — `7a27996`, `aefdee1` + seal commit)**
5. ~~Wave 2B engineers (`@rust-hcl-compiler`, `@rust-flow-lowering`, `@rust-sim-accounting`, `@ui-spec-reconciler`) -> `@rust-verifier`: Deliver all Wave 2B crates & UI reconciliation -> **Phase 2 FULL PASS** (`#96`).~~ **(Done — `#82`..`#96`)**
6. ~~Active PR #2 remediation (6/6 streams) -> `@rust-verifier` full re-verification (`#126`: **FULL PASS**, `182/182` nextest, `30/30` Forge, Slither/Trivy/Opengrep 0, TLC safety+liveness 0 errors).~~ **(Done — `#109`..`#126`)**
7. ~~Clean public-repo history rewrite (`main` `7bed86f`, `v0.1.0-specs`, PR #3 `c4bc28b`), **16/16 GitHub Actions CI PASS**, and GPT-6.2-sol re-verification audit (`docs/reviews/gpt62-phase2-reverify.md`).~~ **(Done — `#130`..`#139`)**
8. ~~PR #3 Round-2 surgical sweep (`#139`: 3/3 Blockers, 14/14 Majors + 2 Codex P2s, 3/3 Minors) + `#148` Allocation Hygiene (`-30%` prod clones) -> `@rust-verifier` **FULL PASS (`#161`: 0 blockers / 0 majors / 0 minors, `216/216` nextest, 24/24 benches)**.~~ **(Done — `#144`..`#161`)**
9. ~~PR #3 Round-3 final audit closure (`#171`: 11/11 items — `B2`/`B3`, 8 Majors, 1 Minor) -> `@rust-verifier` **FULL PASS (`#178`: 0 blockers / 0 majors / 0 minors, `227/227` nextest, 24/24 fresh 2-vCPU benches)**.~~ **(Done — `#171`..`#178`)**
10. ~~PR #3 Round-4 final surgical closure (`#188`: 6/6 items — `B2`/`B3`/`M2`/`M7`/`M9`/`M12`) -> `@rust-verifier` **FULL PASS (`#192`: 0 blockers / 0 majors / 0 minors, `232/232` nextest, fresh `20261128T2211Z` 2-vCPU benches)**.~~ **(Done — `#188`..`#192`)**
11. ~~PR #3 Round-5 final 3-item closure (`#200`: `B2`/`M2`/`M7`) -> `@rust-verifier` **FULL PASS (`#202`: 0 blockers / 0 majors / 0 minors, `234/234` nextest, real compiled Multicall3 REVM 42 E2E)**.~~ **(Done — `#200`..`#202`)**
12. ~~PR #3 final `M2` `target_address` fix (`dc66510`), GPT-6.2-sol `VERDICT: LGTM PR #3` (`0` findings), `16/16` GitHub Actions CI green, merge into `main` (`62c8b7d`), tag `v0.2.0-core`, clean Phase 2 branch & cut `feat/phase3-defi-routing-fork-proofs`.~~ **(Done — `#209`..`#220`)**
13. ~~Phase 3 Wave 3A & Wave 3B (`hpm-protocols`, `xtask alloc-budget`, `hpm-routing`, `hpm-exec`, `hpm-bridge`, `hpm-indexer`, `hpm-runtime`, `hpm-fork-proofs`) -> `@rust-verifier` **FULL PASS (`#256`: `337/337` tests, `0` blockers/majors/minors)** -> committed & pushed (`352fee6`) -> opened cohesive **PR #4**.~~ **(Done — `#224`..`#261`)**
14. ~~Active PR #4 remediation (`docs/reviews/gpt62-phase3-redteam.md` 2B/19M/3m + Codex 3 P1s + CI Base fork fix) & **`ADR-025`** Terraform-style `.hcl` protocol library (`protocols/`: 35 modules / 58 protocols / 130 verified bindings / `xtask verify-protocols` + live-Anvil HCL dogfooding proof) -> `@rust-verifier` **FULL PASS (`#282`: `372/372` tests, `16.117 ms` 2-vCPU e2e, `0` findings)**.~~ **(Done — `#262`..`#282`)**
15. `@plan-governor` -> `@coordinator`: Push cohesive PR #4 update commits -> confirm green GitHub Actions CI + GPT-6.2-sol (`xhigh`) re-audit LGTM + unanimous swarm LGTM -> merge **PR #4** (`v0.3.0-defi`), seal `M3` Achieved & launch **Phase 4 (`M4`)**.
