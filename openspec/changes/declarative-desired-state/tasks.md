# Tasks: declarative desired-state engine (DS-0, DS-1, DS-2a, DS-3, DS-4, DS-4b)

> **Change:** `declarative-desired-state` · **Plan:** [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) · **Design:** [design.md](design.md) (normative; every `§` below refers to it) · **Proposal:** [proposal.md](proposal.md)
> **Shape:** one `## N.` group is one reviewable pull request (`PR-NN`, at most about 3,000 changed lines excluding generated files, ABI JSON and move-only diffs). One checkbox is one agent-sized task (one agent, a few hours). Tasks in a group that share no owned file run in parallel worktrees and merge into the PR branch.
> **Out of scope:** DS-2b, DS-5 and DS-6, except the pieces DS-4b needs, which are named where they land. HO-02 is referred to by id only; its address and stake ids live in example 04 and nowhere else.
> **Revision 4 (2026-11-30):** the Wave 0 errata (design §1.4) are folded into the gate sets, the rules and the tasks below. Lines marked *(rev 4)* are new or changed. A Wave 0 PR whose task gained an owned file or a Done clause here (PR-02, PR-03, PR-08, PR-09, PR-12) adds one follow-up commit before it merges; the others take the change in a later task.
> **Revision 5 (2026-11-30):** owner decisions DD-48 (a position attaches its compound policy with a `compound` block; the policy's `scope` is gone) and DD-49 (named pool objects `aero.pool.<name>`, raw addresses for unlisted pools), design §1.5. Lines marked *(rev 5)* are new or changed. PRs in flight take the errata of design §1.5 in one follow-up commit before they merge: PR-10 (task 10.3 reads the eleven pools of design Appendix A.7 instead of parsing example 04), PR-12 (five diagnostic summaries and the warning `W5048`), PR-13 (`CompiledPolicy.sources`; `ReleaseReason::SourceRemoved { source }`), PR-14 (`BlockKind::Compound`; a `compound` block in a schema-1.x `position` is `E1203`; no new `E1212`). PR-05 and the other in-flight PRs take none. The review of revision 5 is folded the same way (design §1.5 R5-07 to R5-20, rejected points R5-R1 to R5-R7).
> **Revision 5.1 (2026-11-30):** the GPT-6.2-sol review of PR #17 (P1-1 to P1-4, P2-1 to P2-4) and the Wave 0 drift of PR-09 and PR-12, design §1.5 R5.1-01 to R5.1-13 (points not taken: R5.1-R1 to R5.1-R4). Lines marked *(rev 5.1)* are new or changed. In flight: PR-12 widens its revision 5 follow-up commit (`category()` arms, `E5050`, the `E5034` summary, `W5048` before its own `E5049`, the two registry tests that hard-code revision 4 text); PR-10 TWAP-checks every Appendix A.7 row; PR-09 and PR-12's account and mandate types need nothing, because design §4.1 and §5.7 now describe them as built. The other changes land in later tasks.

## Conventions

**Task fields.** *Owns*: the only files the task may edit (new files marked new). *In*: design sections and other inputs. *Deps*: tasks or merged PRs it needs. *Tests*: what the task adds. *Verify*: the commands that must pass. *Done*: the acceptance criterion.

**Gate sets** (run from the worktree root):

- `G-RUST`: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo nextest run --workspace --locked && cargo test --doc --workspace --locked && RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links" cargo doc --workspace --exclude xtask --exclude hpm-fork-proofs --exclude hpm-examples --no-deps --locked` (the last step is exactly `ci.yml:35-38`; *(rev 4)* the earlier form without the excludes failed on `xtask/src/docs/crates.rs:776`, which PR-02 quotes)
- `G-POLICY`: `cargo run --locked -p xtask -- no-dyn && cargo run --locked -p xtask -- check-signer-isolation && cargo run --locked -p xtask -- verify-contracts && cargo run --locked -p xtask -- verify-protocols && cargo run --locked -p xtask -- alloc-budget --fail-on-regression && cargo run --locked -p xtask -- docs check`; from PR-02 on also `cargo run --locked -p xtask -- check-heldout && cargo run --locked -p xtask -- protocols pin --check`, and `alloc-budget` reads the per-crate ceilings of `xtask/alloc-budget.toml` (design DD-47); from PR-03 on also `cargo run --locked -p xtask -- check-base-rev`.
- `G-DOCS`: `cargo run --locked -p xtask -- docs generate && cargo run --locked -p xtask -- docs check && npm --prefix apps/docs ci && npm --prefix apps/docs run build && npm --prefix apps/docs run audit-md && cargo run --locked -p xtask -- docs assemble --base-path /hcl-position-manager`
- `G-WEB`: `./scripts/verify-palette.sh && npm --prefix apps/web ci && npm --prefix apps/web run typecheck && npm --prefix apps/web run lint && npm --prefix apps/web run build` (*(rev 4)* `npm ci` first: a fresh worktree has no `node_modules`)
- `G-UI` (when `crates/hpm-api`, `protocols/**` or `protocols/manifest.toml` changes): `cargo run --locked -p xtask -- emit-ui-fixtures && git diff --exit-code -- fixtures/ui/`
- `G-EVM` (when the root `Cargo.toml`, `hpm-kernel`, `verification/` or `contracts/` change): `(cd contracts && forge build --sizes && FOUNDRY_PROFILE=ci forge test -vvv) && ./verification/smt/verify-z3.sh && python3 -B verification/creusot/check-kernel-sync.py && python3 -B verification/creusot/check-kernel-sync.py --self-test && cargo +stable check --manifest-path verification/creusot/Cargo.toml --locked && cargo deny check`, plus the duplicate-EVM-crate step of `.github/workflows/ci.yml`. `cargo-deny` 0.22.2 is not preinstalled; install it with `cargo install --locked cargo-deny@0.22.2 --root <scratch>`.
- `G-SPEC`: `OPENSPEC_TELEMETRY=0 openspec validate declarative-desired-state --strict`, zero warnings; the three INFO lines about missing archive baselines (`cli-api`, `hcl-language`, `revm-fork-verification`) are expected until owner action O4. In CI (*(rev 4)*) the `openspec-validate` job runs `npx --yes @fission-ai/openspec@2.2.0 validate --all --strict --no-interactive` (design §11.9).
- `G-FORK(<bin>)`: `cargo nextest run -p hpm-fork-proofs -p hpm-cli --locked --profile fork --run-ignored only -E 'binary(<bin>)'` with `HPM_BASE_FORK_URL=https://mainnet.base.org` (never publicnode) and base-anvil installed by `scripts/base-anvil/install.sh` from PR-02 on (an older install has no `SHA256SUMS` and the harness refuses it; re-run the script into `BASE_ANVIL_HOME` or point `BASE_ANVIL_HOME` at an attested install). Fact proofs are binaries of `hpm-fork-proofs`; scenario proofs that run the `hpm` binary are `fork_*` binaries of `hpm-cli` (design §11). Before PR-05 lands there is no `fork` profile; drop `--profile fork`. *(rev 4)* The owner declined a CI fork secret (O2), so `G-FORK` runs only on an agent's machine; CI's fork job skips with a notice. The PR description carries the local run (command, pin, pass count; twice in a row for a phase exit).
- `G-ADR025(<files>)`: `rg -n -i 'aave|aero|velodrome|slipstream|makina|uniswap|uni_?v[234]|metarouter|metaquoter|morpho|moonwell|pancake|sushi' <files>` prints nothing (new non-test Rust in core crates names no protocol, not even inside identifiers such as `AeroCl` or `strict_canonical_aave_oracle`; no `-w`, which missed every one of those in the DS-0 probe). Standards (ERC-20/721/4626, EIP-1167/1967/7702, Multicall3, Safe, B20) are allowed (design §2.2). `xtask` is not a core crate (its test fixtures and the example-04 path match the pattern).
- Tools *(rev 4)*: `actionlint` is not preinstalled and no CI job runs it; use `docker run --rm -v "$PWD":/repo -w /repo rhysd/actionlint:1.7.7`. Opengrep runs as `evm-security.yml` does: `opengrep scan --semgrepignore-filename <empty file> --config .opengrep/rules --error .` (its default ignore list skips `tests/`). gitleaks runs as `gitleaks-action` does: `GITLEAKS_CONFIG=.gitleaks.toml gitleaks detect --redact --exit-code=2 --log-opts="--no-merges --first-parent <base>..HEAD"`.

**PR gate** = `G-RUST` + `G-POLICY` + `G-DOCS` + `G-WEB` + `G-SPEC`, plus `G-UI`, `G-EVM` and the PR's `G-FORK` where its header names them. Every PR is green on its gate at merge.

**Merge policy** *(rev 4; owner, 2026-11-30)*: the orchestrator merges each PR in program order once CI is green and the review is clean. No agent pushes, opens or merges a PR on its own. A PR over the 3,000-line budget states the overrun and its reason in its description; the orchestrator has accepted PR-05 (about 4.6k), PR-12 (about 3.4k) and PR-35 (about 4.1k) as they are.

**Rules for every task.**
- `AGENTS.md` §1: no first-party `dyn` or `unsafe`; no `unwrap`, `expect`, `panic!` or `as` outside tests; checked integer math, no floats; typed errors carrying a `diag_code()` (*(rev 4)* except in `xtask`, `hpm-fork-proofs` and `hpm-accounting`, design §3.7 "Error codes"); closed enums with `#[expect(clippy::exhaustive_enums, reason = …)]`; small pure functions.
- Checked math is enforced, not assumed: every new module file in `hpm-execution-ir`, `hpm-flow`, `hpm-hcl`, `hpm-lowering` and `hpm-sim` starts with `#![deny(clippy::arithmetic_side_effects)]` (design §4 "Checked arithmetic"; `U256` operators wrap silently). Types follow design §4 "Lint-shaped types", "Derives and keys" and "Validated types": at most two `bool` fields per struct, no `bool` parameter, at most seven parameters, large enum variants boxed, map keys `Ord`, and private-field types deserialise only through their validating constructor.
- Edit only the owned files. A needed edit elsewhere is a defect of this plan or of design.md: report it instead of making it. **Exception that is a rule:** a task that renames or removes a public item owns every `rg` hit of that item in the workspace, and lists them in its PR description.
- Every task's Verify implicitly starts with `cargo check --workspace --all-targets --locked`, so a break in a crate the task does not own surfaces in the task, not at the PR gate.
- Integration tests are one binary per feature (`desired_v2_<feature>.rs`, `sessions_v2_<feature>.rs`, …); no two tasks of one wave edit the same test file.
- Grammar that a later PR implements is rejected with `E1212` (reserved) until that PR lands (`E1208` for account kinds), so no PR exposes half a feature.
- Generated files (`apps/docs/**` data, schemas and pages, `fixtures/ui/**`, goldens) are regenerated after every rebase, never merged by hand. `Cargo.lock` conflicts: take the base side, then `cargo check --workspace` once (never `cargo update`). `pub mod` and re-export lines in a crate's `lib.rs` are append-only.
- Fork proofs use fresh keys funded by signed transactions; the clock moves only through `ChainClock` (ADR-003 as amended by D7, revision 2); impersonation and balance, storage, code and nonce cheats are forbidden, and so is every other `anvil_*`, `hardhat_*`, `tenderly_*` or `evm_*` method except the clock pair (closed allowlist, ADR-003 C8), and `eth_sendUnsignedTransaction`. No string literal in fork-proof code starts with one of those prefixes, not even a JSON key (*(rev 4)*: name an evidence key `gas_used`, not `evm_gas_used`; a test asserts a positive allowlist instead of spelling a banned method). Anvil dev account #0 only ever funds; every other dev account (including base-anvil's activation admin, dev #5) is refused in every role, and every party a proof creates passes `admit_account`.
- No held-out address or stake id outside `examples/desired-state/04-saero-revenue-split.hcl`; fork proofs read them from that file's `# hpm:import` markers at run time, and CI masks them.
- Crash points are proven with failpoints (`hpm-runtime` feature `failpoints`, enabled only through `hpm-cli`'s dev-dependency) or by killing a process that is blocked on `apply.awaiting_depth`; never by racing a kill against a running process.
- *(rev 4)* **Ticks.** A PR ticks only its own group's checkboxes in tasks.md, in its last commit before merge (one line per task, so rebases stay trivial); no other line of tasks.md changes outside PR-01 and the phase-exit ledger tasks. PR-02, PR-03, PR-05, PR-08, PR-09, PR-12 and PR-35 left their boxes unticked under the old wording and tick them in that commit.

---

## 1. PR-01 · DS-0 · Specification, ADRs and ledger

Branch `feat/ds-0-spec` · lane GOV · requires — · ≈8,900 changed lines of prose (planned ≈6,500; measured against `6002a32` after the review round) plus ≈870 lines of committed spike scripts and example 04, budget-exempt (a document set reviewed as one unit; the 3,000-line budget is a code budget) · no fork proof · parallel: 1.3 → (1.4 ∥ 1.5 ∥ 1.6) → 1.7.

- [x] 1.1 **Normative design.** Owns `design.md`. In: plan, DS-0 subsystem maps and de-risk reports. Done: every seam, grammar construct, bound and deletion has a section; DD-01 to DD-31 recorded.
- [x] 1.2 **Ordered task list.** Owns `tasks.md` (this file). In: design §13, subsystem task breakdowns. Done: every phase split into PRs with owned files, tests and commands.
- [x] 1.8 **Revision 2.** Owns `design.md`, `tasks.md`, `proposal.md`, `specs/**`, the three ADR files. In: the five DS-0 reviews; PROGRAM §8. Done: every accepted point folded (design DD-32 to DD-47, §13.3), rejected points listed at the end of design.md, PROGRAM §8 folded. Revision 3 (the PR-01 review), revision 4 (the Wave 0 errata, design §1.4, and owner decisions O1 and O2, with `.gitleaksignore` for commit `e8e0c1c`) and *(rev 5)* revision 5 (DD-48 and DD-49, design §1.5, with example 04, SPEC-05, SPEC-13 and ADR-028, and its review: R5-07 to R5-20, with ADR-027's code range) were folded under this task in the same files plus `IMPLEMENTATION_PLAN.md`, `docs/specs/{01,02,03,04,06,09,12,13}-*.md`, ADR-027 and the ledger lines that record O1 and O2 (`STATE.md`, `PLAN.md`, `plan/BACKLOG.md`, `plan/OPEN_QUESTIONS.md`).
- [x] 1.3 **Change scaffold, proposal and plan status.** Owns `.openspec.yaml` (new), `proposal.md`, `IMPLEMENTATION_PLAN.md` (header, §4 DS-0 B20 bullet and staked-AERO line, §4 DS-4 accrual line, §8 risk rows, §9 D2/D4/D7, §8 docs-hygiene claim). In: plan §2, §5, §9; design §1. Deps: —.
  Tests: none. Verify: `OPENSPEC_TELEMETRY=0 openspec status --change declarative-desired-state`; `git diff --check`.
  Done: D2, D4 (premise corrected: the simulator lacked the Denim schedule, not the precompiles) and D7 read as decided; the owner-confirmation list (DD-05, DD-07, DD-08, DD-13, DD-14, DD-15, DD-17, DD-23, D3 `pro_rata`) is in the proposal. *(rev 4)* The owner confirmed the whole list on 2026-11-30 (O1).
- [x] 1.4 **Capability deltas.** Owns `specs/{hcl-language,flow-graph-execution,revm-fork-verification,position-accounting,protocols-contracts,convex-routing-indexing,erpc-data-layer,cli-api}/spec.md`. In: proposal capability table; design §3 to §11; INV-DS-01 to INV-DS-11. Deps: 1.3.
  Tests: none. Verify: `G-SPEC` with zero warnings.
  Done: each delta opens with `## Purpose`; every invariant is a requirement with at least one `#### Scenario:`; MODIFIED and REMOVED blocks quote the Phase 1 heading verbatim.
- [x] 1.5 **ADR files.** Owns `docs/adr/003-real-eoa-ephemeral-fork-proofs.md`, `docs/adr/028-declarative-desired-state-model.md`, `docs/adr/029-accounts-enforcement-approval-and-state.md` (all new). In: design §1, §6 to §8, §11.4, §11.5. Deps: 1.3.
  Tests: none. Verify: `cargo run --locked -p xtask -- docs check`; `git diff --check`.
  Done: ADR-003 states the D7 rule (forward only, `evm_increaseTime` then `evm_mine`, tied to a gate with revert-before and pass-after evidence, the full cheat ban list); ADR-028 amends ADR-025 and ADR-027; ADR-029 records that the owner deploys the guard by CREATE2 and `hpm` holds no deploy key.
- [x] 1.6 **Spec amendments.** Owns `docs/specs/{01,02,03,04,05,06,08,09,12}-*.md`, `docs/specs/13-desired-state-engine.md` (new). SPEC-04 §4.1 (`:272`, "no test helper MAY special-case") gains the D6 exception for example 04; SPEC-06 gets the routing amendments of the `convex-routing-indexing` delta. In: governance map §2.2; design §3, §5.9, §5.12, §6 to §8. Deps: 1.3.
  Tests: none. Verify: `cargo run --locked -p xtask -- docs check`; `git diff --check`.
  Done: SPEC-01 grammar v2 and code ranges; SPEC-02 lifecycle and account layers (FC-10 scoped to atomic batches); SPEC-03 revm 43, base-anvil, D7 clock paragraph and the opengrep correction; SPEC-05 provider contract and aero.xyz; SPEC-09 commands; SPEC-12 re-based (DD-08) with the out-of-scope parts marked deferred; SPEC-13 carries the enforcement table, approval protocol and state lifecycle.
- [x] 1.7 **Ledger.** Owns `STATE.md`, `PLAN.md`, `docs/adr/027-versioned-offchain-policy-protocol.md` (status, Related line, Stage-0 bullet and Amendment 1, as ADR-028 requires in DS-0), `docs/INDEX.md`, `openspec/specs/INDEX.md`, `openspec/config.yaml`, `openspec/project.md`, `plan/{BACKLOG,OPEN_QUESTIONS,MILESTONES,ROADMAP}.md`, `examples/README.md`, `README.md`, `AGENTS.md` (§1 item 5 only; item 4 names `clock.rs`, which `xtask docs check` requires to exist, so task 5.3 edits it), `.github/PULL_REQUEST_TEMPLATE.md`. In: governance map §2.2. Deps: 1.4, 1.5, 1.6.
  Tests: none. Verify: `cargo run --locked -p xtask -- docs check`; `git diff --check`; `rg -n -i '0x[0-9a-f]{40}' AGENTS.md README.md` adds no new match.
  Done: ADR rows 003, 009, 010, 013, 017, 025, 027, 028, 029; D6 exception on the HO-02 row by id only; Phase 6 with DS-0 to DS-6; BL-106 reopened ("recipes missing"); OQ-010 to OQ-016 for D1 to D7; examples 01 to 03 stated as plan-only today.

## 2. PR-02 · DS-0 · Guards, tooling and spike evidence

Branch `feat/ds-02-guards` · lane TOOL · requires — (merge after PR-01) · ≈1,600 lines plus the committed scripts · no fork proof · parallel: 2.1 → 2.2; 2.3 ∥ 2.4 ∥ 2.1; 2.5 after 2.1 (both add a subcommand to `xtask/src/main.rs`); 2.6 after 2.5. *(rev 4)* PR-02 also owns `xtask/src/docs/crates.rs:776` (backticks around `<crate>`, its own commit, so `G-RUST` documents `xtask` cleanly) and `xtask/src/scratch.rs` (new, `#[cfg(test)]`: one unpredictable scratch-directory helper for the xtask tests, with `#[cfg(test)] mod scratch;` in `main.rs`; `tempfile` would need a `Cargo.lock` edge while PR-03 holds the lock).

- [ ] 2.1 **`xtask check-heldout`.** Owns `xtask/src/heldout.rs` (new), `xtask/src/main.rs`, `.github/workflows/ci.yml` (one step). In: governance map §2.4 G-C; plan D6. Deps: —.
  Tests: unit tests over injected digest sets: match with and without `0x`, any case; exact-path allowlist; a planted address under `crates/` fails. Verify: `cargo nextest run -p xtask --locked -E 'test(heldout)' && cargo run --locked -p xtask -- check-heldout`.
  Done: scans every tracked text file (*(rev 4)* files with NUL bytes are read with the NULs removed, so UTF-16 text is scanned too; nothing is skipped); matches SHA-256 digests of normalised `0x[0-9a-f]{40}` tokens and of the bare 40-hex form (*(rev 4)* every candidate, bare or prefixed and in any case, normalises to `0x` + lowercase, so one digest per account covers both forms, and every 40-digit window of a longer hex run is checked), so `xtask` holds no literal; reports name the HO id and `path:line`, never the address; HO-02's stake ids are checked by review, not by this scan (design header); the allowlist is per account (example 04 may name `HO-02` only, the thirteen governance files any of the three) and is exactly these 14 paths, checked on `main` at `6002a32` (design header): `examples/desired-state/04-saero-revenue-split.hcl`, `.opengrep/rules/hpm-rust-security.yaml`, `.opengrep/rules/hpm-web-guards.yaml`, `PLAN.md`, `STATE.md`, `openspec/config.yaml`, `plan/MILESTONES.md`, `docs/specs/04-position-accounting.md`, `docs/specs/09-cli-and-api.md`, `docs/specs/11-ux-validation-framework.md`, `docs/reviews/heldout-analytics-validation.md`, `docs/reviews/phase1-verification.md`, `docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md`, `docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md`. The check is green on `main` the day it lands.
- [ ] 2.2 **Public docs hygiene.** Owns `xtask/src/docs/check.rs` (`check_public_docs_hygiene` and the comment at `:60`). In: governance map §2.4 G-B. Deps: 2.1.
  Tests: xtask unit tests (held-out digest in an `.mdx` and in a `.json` fails; a reference to `examples/desired-state/04` fails). Verify: `cargo nextest run -p xtask --locked -E 'test(hygiene)' && cargo run --locked -p xtask -- docs check`.
  Done: `apps/docs/**` including `.json` is scanned with the 2.1 digests. *(rev 4)* Scope: the example-04 path is banned under `apps/docs/**` only; `README.md` and `AGENTS.md` are scanned for the digests but may name `examples/desired-state/` (AGENTS.md §1 item 5 does). Every file under `apps/docs/` except `node_modules`, `.vocs` and `dist` is scanned, and an unreadable file fails the check.
- [ ] 2.3 **Cheat and clock scanners.** Owns `.opengrep/rules/hpm-rust-security.yaml`, `.opengrep/rules/hpm-scripts-security.yaml` (new), `.github/workflows/evm-security.yml` (`:70-72`: the job lists rule configs explicitly, so the new file is added there or it never runs). In: design §11.4; governance map §2.4 G-A. Deps: —.
  Tests: a throwaway probe (not committed) adding `anvil_setBalance` to a fork-proof file and `evm_mine` to `crates/hpm-runtime` must fail. Verify: `opengrep scan --semgrepignore-filename <empty file> --config .opengrep/rules --error .` (*(rev 4)* the empty ignore file matches `evm-security.yml`; the default list skips `tests/`; CI job `sast-opengrep` when not installed locally).
  Done: the impersonation rule is a closed allowlist by prefix (ADR-003 C8): in fork-proof code (`crates/hpm-fork-proofs/**`, `bins/**/tests/fork_*`) every string literal naming a method that matches `(anvil|hardhat|evm)_[A-Za-z]+` is banned except `evm_increaseTime` and `evm_mine`, and so is every `vm\.[A-Za-z]+` cheatcode; Rust identifiers such as `anvil_post` or `evm_signed` do not match; the message names the aliases the pinned base-anvil accepts (`hardhat_setBalance|hardhat_setStorageAt|hardhat_setCode|hardhat_setNonce|hardhat_mine|evm_snapshot|evm_revert|anvil_snapshot|anvil_revert|anvil_reset|anvil_loadState|anvil_setBlockTimestampInterval`); `evm_increaseTime` and `evm_mine` are banned in `crates/**` and `bins/**` except `crates/hpm-fork-proofs/src/clock.rs`; a `generic` rule applies the same allowlist to `scripts/**/*.sh` (`cast rpc <method>` and JSON-RPC `"method"` strings), where the clock pair stays allowed. The throwaway probe also plants `hardhat_setBalance` and `evm_revert` in a fork-proof file and must fail. *(rev 4, as built)* The prefix set includes `tenderly_`; a named-cheat rule over `crates/**`, `bins/**` and `tests/e2e/**` bans every alias the pinned base-anvil accepts and `eth_sendUnsignedTransaction`; the clock rules ban `anvil_setTime` and every clock alias; the script rules also scan `scripts/**/*.py`, and a forward-only script clock rule allows only `evm_increaseTime` and `evm_mine` there; the comment filter skips comment lines only (design §11.4).
- [ ] 2.4 **Commit the spike evidence.** Owns `scripts/base-anvil/**`, `examples/desired-state/04-saero-revenue-split.hcl` (content unchanged). In: `scripts/base-anvil/README.md`; design §12 (stale B20 statement). Deps: —.
  Tests: none new. Verify: `bash -n scripts/base-anvil/*.sh && cargo run --locked -p xtask -- check-heldout`; `gitleaks dir --redact scripts/base-anvil` and the PR-range `gitleaks detect` of the gate sets; manual `scripts/base-anvil/install.sh && scripts/base-anvil/verify.sh` (*(rev 4)* `verify.sh replay` needs a log-capable archive RPC for its 1,500-block `eth_getLogs` scan; `mainnet.base.org` refuses it and the owner declined an archive secret (O2), so replay is not a gate; conformance, reads, e2e and the spike are).
  Done: `install.sh` writes `SHA256SUMS` next to the binaries; README Limits says `hpm-sim` lacked the Denim schedule, not the precompiles; spike notes cite ADR-003 Amendment 1 and state that the spike's holder and trader were EIP-7702-delegated dev accounts (so PR-10 re-proves the checks from fresh keys); `e2e_fork.sh` passes an explicit gas limit and fails a step whose receipt does not succeed; gitleaks clean (*(rev 4)* the `generic-api-key` hit in `e2e_fork.sh` was the variable name `MACHINE_TOKEN` beside a public vault address, renamed here; PR-01's `.gitleaksignore` allows that one finding in commit `e8e0c1c`); the spike logs every clock advance as ADR-003 C5 asks and step 10 shows the term gate closed at the head (27 checks); *(rev 4)* `verify.sh replay` reads its logs RPC from `BASE_LOGS_RPC_URL` and refuses to run without it, instead of defaulting to publicnode.
- [ ] 2.5 **`xtask protocols pin [--check]` and the spec gate in CI.** Owns `xtask/src/pin_protocols.rs` (new), `xtask/src/main.rs` (after 2.1), `.github/workflows/ci.yml` (two steps: `protocols pin --check` and `G-SPEC` with a pinned OpenSpec CLI), *(rev 4)* `README.md` (the xtask command list at `:37`) and `AGENTS.md` (§3: one line each for `check-heldout` and `protocols pin --check`). In: design §5.1 "xtask"; DD-33. Deps: 2.1.
  Tests: temp-dir fixture of three chained modules (re-hash in topological order, idempotent, `--check` exits non-zero on drift); a `provider.hcl` file with `kind = "provider"` is hashed and pinned without touching any v1 importer. Verify: `cargo nextest run -p xtask --locked -E 'test(pin_protocols)' && cargo run --locked -p xtask -- protocols pin --check`.
  Done: rewrites `sha256 = "sha256:…"` in importing modules and `protocols/manifest.toml`; the current tree passes `--check` unchanged; CI runs `openspec validate --strict`. *(rev 4, as built)* Pins are located with `toml::Spanned` and hpm-hcl's parser and fail closed as design §5.1 "xtask" lists; G-SPEC is its own CI job, `openspec-validate`, running `validate --all --strict --no-interactive` (design §11.9).
- [ ] 2.6 **Per-crate allocation budget (DD-47).** Owns `xtask/src/alloc_budget.rs`, `xtask/alloc-budget.toml` (new). In: design §13.2 rule 8. Deps: 2.5.
  Tests: xtask unit tests (a crate over its ceiling fails; a crate missing from the file fails; a new crate needs an entry). Verify: `cargo nextest run -p xtask --locked -E 'test(alloc_budget)' && cargo run --locked -p xtask -- alloc-budget --fail-on-regression`.
  Done: the single workspace cap of 350 (`alloc_budget.rs:28`; 304 used) is replaced by per-crate ceilings equal to today's counts plus a stated headroom for the crates this change grows (`hpm-hcl`, `hpm-runtime`, `hpm-flow`, `hpm-execution-ir`, `hpm-lowering`, `hpm-sim`, `hpm-exec`, `hpm-routing`); raising a ceiling is a line in a PR's description. *(rev 4, as built)* Headroom: `hpm-hcl` +30, `hpm-runtime` +25, `hpm-flow` +25, `hpm-sim` +15, `hpm-lowering` +15, `hpm-execution-ir` +10, `hpm-exec` +10, `hpm-routing` +10 (ceiling total 444). Every other ceiling equals its count, so PR-05, PR-06, PR-08, PR-09, PR-10, PR-12, PR-29 and PR-30 raise `hpm-fork-proofs`, `hpm-kernel`, `hpm-accounting`, `hpm-registry`, `hpm-domain`, `hpm-api` or `hpm-cli` in their own description when they add a clone (PR-09: `hpm-accounting` 46 → 48; PR-35: `hpm-routing` 22 → 25, within headroom).

## 3. PR-03 · DS-0 · revm 43 and Base precompiles (D4)

Branch `feat/ds-03-revm43` · lane SIM · requires PR-02 · ≈500 lines plus `Cargo.lock` (*(rev 4)* about 2,460 changed lines before its review round, mostly tests and lock churn; the description states the final count) · gate adds `G-EVM` · fork proof: `b20_read_parity` (new) · parallel: 3.1 → (3.2 ∥ 3.3 ∥ 3.4). Sole writer of the root `Cargo.toml` and `Cargo.lock` while open (§13.2 rule 2).

- [ ] 3.1 **Bump the EVM stack.** Owns root `Cargo.toml` (workspace dependencies), `Cargo.lock`, *(rev 4)* and the Denim line of the allowlist in `crates/hpm-sim/src/chain_rules.rs` (every Base block after 2026-11-05 resolves to Denim at base `990694f`, so the bump alone fails every wall-clock simulation with `E7001`; the bump and the allowlist share one commit). In: §5.9 SIM-01; §1.1 D4. Deps: —.
  Tests: existing suites unchanged, including every `hpm-fork-proofs` test (the de-risk run covered only `hpm-sim` and `hpm-routing`). Verify: `cargo check --workspace --all-targets --locked && cargo clippy --workspace --all-targets -- -D warnings && cargo nextest run --workspace --locked && cargo run --locked -p xtask -- check-signer-isolation`; `G-EVM` (includes `cargo deny check` on the new graph).
  Done: `revm =43.0.3`, `revm-inspectors =0.43.0` (byte-identical access lists; the scratch copy used 0.44.3), `alloy-evm =0.39.0`, `base-common-{evm,chains}` at `990694fce8f1358b71cf0854e871f74e2a3e2cb9`, `default-features = false`; no `op-revm` or C `secp256k1`; `ambassador` is in the build tree and is accepted by `cargo deny`. If revm 43 shows a defect, fall back to base `a9f6cc9` (revm 42) with the same Denim whitelist and record it.
- [ ] 3.2 **Denim whitelist and in-process B20.** Owns `crates/hpm-sim/src/chain_rules.rs`, `crates/hpm-sim/tests/base_denim_b20.rs` (new). In: §5.9 SIM-01. Deps: 3.1.
  Tests: Denim resolves at `1_793_901_600 + 3600` and certifies; Everest, Zenith and an unscheduled upgrade fail closed; B20 create, transfer and `balanceOf` run in-process on a synthetic database whose activation flags are seeded as base-anvil seeds them. Verify: `cargo nextest run -p hpm-sim --locked -E 'binary(base_denim_b20)'`.
  Done: `const fn is_supported_base_upgrade` is a closed list ending at `Denim`; `BASE_DENIM_TIMESTAMP`; `BaseEvmFactory::new(None)`: no activation admin is wired (mainnet flags and the state-backed admin come from chain state; the static admin lookup returns `None` for Denim). *(rev 4)* As built: `resolve_base_spec` applies the allowlist to any schedule, `MIN_BASE_TIMESTAMP` is gone (the allowlist is the only floor), and `base_evm_factory()` keeps `new(None)` with a corrected rationale: Base's node does wire a static Beryl activation admin, and task 25.1 aligns `hpm-sim` with it (design §5.9).
- [ ] 3.3 **B20 read parity on a fork.** Owns `crates/hpm-fork-proofs/tests/b20_read_parity.rs` (new). In: §5.9; Appendix A.5 (accounting tokens). Deps: 3.1.
  Tests: at Base block 64,184,800, `hpm-sim`'s fork database returns the same reads as `eth_call` for the accounting token of a Makina machine (Appendix A.5): `balanceOf` of the machine and of its redeemer, `totalSupply` and `decimals` (*(rev 4)*: the machine's own balance is zero at the pin, so the redeemer's non-zero balance and the supply make the parity non-trivial). Verify: `G-FORK(b20_read_parity)` (default profile).
  Done: equal outputs; the test is `#[ignore = "live network RPC fork"]`.
- [ ] 3.4 **Version text, the base-rev check and the upgrade watch.** Owns `crates/hpm-sim/src/lib.rs` (*(rev 4)* the crate doc block, and appended `chain_rules` re-exports), `crates/hpm-sim/README.md`, *(rev 4)* `scripts/base-anvil/README.md` (the Limits sentence saying `hpm-sim` lags one upgrade, now past tense), `deny.toml`, `.cargo/audit.toml`, `crates/hpm-routing/benches/router_vs_1inch.rs` (doc strings), `xtask/src/base_rev.rs` (new), `xtask/src/main.rs`, `.github/workflows/ci.yml` (one step), `.github/workflows/base-upgrade-watch.yml` (new). In: §5.9 (SIM-01, "Upgrades the pin does not know"). Deps: 3.1, PR-02.
  Tests: xtask unit test (parses `BASE_NODE_COMMIT` from a fixture `install.sh` and a fixture manifest; a mismatch fails). Verify: `cargo nextest run -p xtask --locked -E 'test(base_rev)' && cargo run --locked -p xtask -- check-base-rev`; `actionlint` on the new workflow; `G-DOCS`.
  Done: every `base/base` rev in `Cargo.toml` equals `BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh` (`install.sh:18`); a weekly job compares the pinned upgrade schedule with the latest `base/base` release and opens an issue on drift. *(rev 4, as built)* `check-base-rev` also covers member manifests, `[patch]` tables in `Cargo.toml` and `.cargo/config{,.toml}`, every URL spelling and the lock; the watch also checks that base-anvil's `Cargo.lock` at `SOURCE_COMMIT` resolves every `base/base` package to `BASE_NODE_COMMIT` (design §5.9). The repository needs Issues enabled for the watch to open one.

## 4. PR-04 · DS-0 · Split the simulator pipeline (move only)

Branch `feat/ds-04-sim-split` · lane SIM · stack base PR-03 · ≈4,500 lines moved, under 150 non-move lines · no fork proof · single task. Independent of PR-06: whichever merges second rebases (if PR-06 is first, the move is redone on top; the guard constant and `resolve_trusted_guard_codehash` lines move with the rest).

- [ ] 4.1 **Split `pipeline.rs`.** Owns `crates/hpm-sim/src/pipeline.rs` → `crates/hpm-sim/src/pipeline/{mod,request,fc10_guard,prestate,observe,execute,report,certificate}.rs`, `crates/hpm-sim/src/lib.rs`. In: §5.9 SIM-02. Deps: PR-03.
  Tests: none new; every existing `hpm-sim` and `hpm-fork-proofs` test unchanged. Verify: `cargo nextest run -p hpm-sim -p hpm-fork-proofs --locked`; `git diff main --color-moved=dimmed-zebra --stat`; `diff <(git show main:crates/hpm-sim/src/pipeline.rs | grep -v '^\s*$' | sort) <(cat crates/hpm-sim/src/pipeline/*.rs | grep -v '^\s*$' | sort)` shows only `mod`, `use` and visibility lines.
  Done: public API unchanged (re-exports), no behaviour change.

## 5. PR-05 · DS-0 · Fork-proof harness: base-anvil node, pins, clock, CI

Branch `feat/ds-05-harness` · lane PROOF · requires PR-01, PR-02 · ≈1,900 lines (*(rev 4)* measured about 4,600 without generated docs, 43 % tests; the overrun is accepted and stated in the description) · fork proof: `harness_node` (smoke) · parallel: 5.1 → 5.2; 5.3 ∥ 5.1 (5.1 owns `harness.rs` `:99-163`, `:228-238`, `:269-359`, `:1520-1532` *(rev 4)* plus the struct fields, `wait_until_ready`, the submit paths, `latest_header`, `raw_rpc` and the module doc, which a spawn rewrite touches; 5.3 owns `:689-718`); 5.4 ∥ all.

- [ ] 5.1 **Node abstraction.** Owns `crates/hpm-fork-proofs/src/node.rs` (new), `src/error.rs`, `src/lib.rs` (including the crate doc comment at `:4-7`, where "cheatcodes" becomes "impersonation or state cheats", ADR-003 "Documents to bring in line"), `src/harness.rs` (config, `spawn`, port reservation). In: §11.1; proofs map G1, G2, G17. Deps: —.
  Tests: exhaustive `anvil_args` unit tests (both `AnvilNode` kinds × both `ForkSource` kinds; Base gives `--base denim --optimism --chain-id 8453 --fork-block-number <n> --cache-path <dir> --retries 10 --fork-retry-backoff 1000 --compute-units-per-second 300`; no impersonation or cheat flag ever); shutdown sends SIGTERM and waits up to 5 s before SIGKILL; dev accounts other than #0 are refused in every role and #0 in every role but funder. Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(anvil_args) | test(shutdown) | test(dev_accounts)'`.
  Done: `AnvilNode`, `BaseUpgradeName`, `ForkSource`, `PinnedForkBlock`, pure `anvil_args`; `BaseAware` is opt-in per proof and `live_fork()` stays `Stock` (the legacy 0-wei proof fails on base-anvil); `AnvilChildGuard::drop` terminates with SIGTERM through `Command::new("kill")` (no `unsafe`) so Foundry writes its RPC cache; spawn retries on `EADDRINUSE`; base-anvil startup timeout 60 s; `ForkProofError::{NodeBinary, ForkPin}`. *(rev 4, as built)* `ForkSource::Unpinned` for the legacy proofs and `Remote.cache_dir`; `--cache-path` is anvil's states directory and warms nothing (design §11.1); the `anvil_args` test asserts a positive allowlist of flags; the harness admits every signer, callee and deployer.
- [ ] 5.2 **Binary qualification and pins.** Owns `src/pins.rs` (new), `src/node.rs` (resolution), `tests/harness_node.rs` (new), *(rev 4)* `scripts/base-anvil/README.md` (the Limits bullet "The fork-proof harness is not wired", `:57` after PR-02: 5.1 adds `--base` and this task the binary override, so the bullet is rewritten here for the wired harness). In: §11.1, §11.2. Deps: 5.1, PR-02 (`SHA256SUMS`).
  Tests: a unit test parses `scripts/base-anvil/install.sh` and asserts the version and commit constants; live smoke spawns base-anvil at block 64,184,800, checks the head hash and parses a header and a receipt (R18). Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(pins)'`; `G-FORK(harness_node)`.
  Done: `bin_dir` from `BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`; version `1.6.0-v1.5.1`, commit `571865d…` and SHA-256 checked before spawn; default `HPM_BASE_FORK_URL` is `https://mainnet.base.org`. *(rev 4, as built)* The digest comes from `sha256sum`/`shasum -a 256` (no SHA-256 crate; `hpm-fork-proofs/Cargo.toml` is not 5.2's), checked before the binary ever runs; `ForkScenario` is the closed pin table PR-10 extends.
- [ ] 5.3 **`ChainClock` (D7).** Owns `src/clock.rs` (new), `src/harness.rs` (`build_runtime`), `tests/fork_proofs.rs` (header comment `:1-5` only) and `README.md` (`:6` only), where "cheatcodes" becomes "impersonation or state cheats; the clock moves only through `ChainClock`", `AGENTS.md` (§1 item 4: the clock rule naming `crates/hpm-fork-proofs/src/clock.rs`, which exists once this task lands). In: §11.4; ADR-003 (revision 2). Deps: —.
  Tests: offline on stock local anvil: `advance(secs)` mines one block whose timestamp is at least the previous plus `secs`; zero or backward advances are refused; `GateDirection::OpensAfter`, `ClosesAfter` (the guard's `DeadlineExpired`) and `ThresholdCrossed` each recorded with before and after evidence; `mine(n)`. Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(chain_clock)'`; `cargo run --locked -p xtask -- docs check`.
  Done: the only module issuing `evm_increaseTime` or `evm_mine`, over the loopback raw RPC client only (never eRPC); *(rev 4)* `build_runtime` gives every broadcaster the node's `ChainTime` (seeded at spawn, following every head the harness reads, moved forward only by mined blocks and `ChainClock`). The `[runtime] mode = "local-fork"` key (DD-35) does not exist before task 19.2, so that clause moved to 19.2 (the key) and 31.1 (the harness writes and uses it). The PR description states the behaviour change: legacy unpinned live forks read chain time instead of the wall clock.
- [ ] 5.4 **Fork-proof CI.** Owns `.github/workflows/fork-proofs.yml` (new), `.config/nextest.toml` (new). In: §11.9. Deps: —.
  Tests: none. Verify: `actionlint .github/workflows/fork-proofs.yml` (when installed); `cargo nextest list -p hpm-fork-proofs --profile fork --run-ignored only`.
  Done: push to `main`, nightly, dispatch and PR label `fork-proofs`; base-anvil installed with attestation; binary and *(rev 4)* Foundry's RPC cache `~/.foundry/cache/rpc` cached by pin (the `--cache-path` directory stays empty); runs `-p hpm-fork-proofs -p hpm-cli`; masks example 04's `# hpm:import` values with `::add-mask::` before any test runs (and, until task 53.2, its hint ids and every address literal in four spellings); skips with a notice without `HPM_BASE_FORK_URL`, which is the normal path because the owner declined the secret (O2); profile `fork` has 2 threads, `slow-timeout = { period = "300s", terminate-after = 3 }`, no retries, one test per scenario.

## 6. PR-06 · DS-0 · Reproducible guard with balance snapshot, one guard artifact, CREATE2 address, manifest schema

Branch `feat/ds-06-guard` · lane PROOF · stack base PR-05 (no longer requires PR-04: whichever of PR-04 and PR-06 merges second rebases) · ≈2,600 lines · gate adds `G-EVM` · no live proof (offline CREATE2 proof) · parallel: 6.1 → (6.2 ∥ 6.5) → 6.3 → 6.4 → 6.6.

- [ ] 6.1 **Guard snapshot and reproducible build.** Owns `contracts/src/HpmPostConditionGuard.sol`, `contracts/test/HpmPostConditionGuard.t.sol`, `contracts/foundry.toml`. In: §11.5; DD-19; proofs map G5. Deps: —.
  Tests: Foundry: `snapshotBalances` then `SnapshotBalanceDelta`/`SnapshotMaxSpend` pass and fail at their edges; an inflow between snapshot and assertion neither loosens nor tightens a bound; a call from another `msg.sender` cannot overwrite the Safe's snapshot; a check with no snapshot reverts; every existing check unchanged. Verify: `G-EVM`.
  Done: `solc_version = "0.8.39"`, `auto_detect_solc = false`, `bytecode_hash = "none"`, `cbor_metadata = false`; transient storage only (no persistent storage, constructor or immutables).
- [ ] 6.2 **One guard artifact.** Owns `crates/hpm-execution-ir/src/guard_artifact.rs` (new), `crates/hpm-execution-ir/src/lib.rs` (one line), and every embedded copy: `crates/hpm-fork-proofs/src/fixtures.rs` (guard constants, *(rev 4)* and its doc line `:4`, where "cheatcodes" becomes "impersonation or state cheats"), `crates/hpm-api/src/handlers/strategy.rs` (`:2648`), `bins/hpm-cli/src/lowering_bridge.rs` (`:65`, `:238`, `:983`), `crates/hpm-sim/tests/common/mod.rs`, `crates/hpm-flow/tests/common/mod.rs`, `crates/hpm-runtime/tests/runtime_lifecycle.rs`, `crates/hpm-api/tests/api_integration.rs`, and the codehash constant at `crates/hpm-sim/src/pipeline.rs:269` (or its post-split location). In: §11.5 "One copy of the guard bytecode". Deps: 6.1.
  Tests: when `contracts/out` exists its creation and runtime code equal the artifact; `keccak(runtime) == CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`; every former user passes on the new bytes. Verify: `cargo nextest run --workspace --locked`; `rg -l 608060405234801561000f575f5ffd5b50600436106100a6 crates bins` lists only `guard_artifact.rs`.
  Done: one creation hex, one runtime hex and one codehash constant in the workspace.
- [ ] 6.3 **CREATE2 deployment.** Owns `crates/hpm-fork-proofs/src/guard.rs` (new), `src/harness.rs` (`deploy_proof_suite`, `run_live_rpc_fork_proof` guard step). In: §11.5; Appendix A.4, A.6. Deps: 6.2.
  Tests: offline: `ensure_guard` twice on local anvil gives one address and one deployment; the predicted address equals `keccak(0xff ‖ 0x4e59…956C ‖ salt ‖ keccak(initcode))[12:]`. Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(ensure_guard)'`.
  Done: salt `keccak256("hpm.HpmPostConditionGuard.v1")`; deployed from a fresh funded key only when no code is present; codehash = artifact = manifest; Appendix A.6 values computed and handed to 6.4.
- [ ] 6.4 **Manifest schema, guard entries and computed counts.** Owns `crates/hpm-registry/src/{manifest,registry,verify}.rs`, `crates/hpm-domain/src/ids.rs` (`ProtocolArchetype::{PostConditionGuard, DeterministicDeployer}`), `contracts/manifest.{toml,json}`, `contracts/abis/hpm/HpmPostConditionGuard.json` (new), `xtask/src/verify_contracts.rs` (counts only), `xtask/src/docs/assemble.rs` (the "118/80" literal, *(rev 4)* and the "56 diagnostics" literals at `:423,435`, computed from `DiagCode::ALL.len()`; PR-12 made the count 143; *(rev 5.1)* 146 as built at `a4d0cca` (145 before its `E5049` commit), 148 once it takes its revision 5 and 5.1 errata, `W5048` and `E5050`). In: §5.11; Appendix A.4, A.6. Deps: 6.3.
  Tests: registry unit tests (a `predicted` entry fails closed without code and passes with the pinned code; `deployment` parses); xtask: computed counts with floors replace the exact 118/3/80 (`verify_contracts.rs:12-14`). Verify: `cargo nextest run -p hpm-registry -p xtask --locked && cargo run --locked -p xtask -- verify-contracts`.
  Done: optional `deployment = { kind = "create2", factory, salt, initcode_keccak }`, `status` and `first_block`; entries `hpm_post_condition_guard_v1_{base,eth}` (`predicted`) and the deterministic deployer on Base and Ethereum.
- [ ] 6.5 **Fixture vault with `mint` and `withdraw`.** Owns `contracts/fixtures/ProofErc4626Vault.sol` (new, MIT, first party), `crates/hpm-fork-proofs/src/fixtures.rs` (vault constants), `contracts/foundry.toml` (fixtures path, after 6.1). In: §9.2; DD-42. Deps: 6.1.
  Tests: Foundry: `deposit`, `mint`, `withdraw`, `redeem`, `previewDeposit`, `previewMint`; a donation raises the share price; the embedded creation hex equals the reproducible build. Verify: `G-EVM`; `cargo nextest run -p hpm-fork-proofs --locked`.
  Done: the offline fixture supports the `mint`-based increase (the old bytecode has no `mint` or `withdraw`).
- [ ] 6.6 **Offline consistency checks.** Owns `xtask/src/verify_contracts.rs` (CREATE2 and codehash checks), `resolve_trusted_guard_codehash` in `crates/hpm-sim/src/pipeline.rs` (or its post-split location). In: §5.9, §5.11, §12. Deps: 6.4.
  Tests: xtask unit tests (CREATE2 address and codehash mismatches fail). Verify: `cargo run --locked -p xtask -- verify-contracts && cargo nextest run -p xtask -p hpm-sim --locked`; `G-DOCS`.
  Done: `keccak(artifact runtime) == CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH == manifest`; the guard is resolved by archetype, the id-substring match is deleted.

## 7. PR-07 · DS-0 · External pins: aero.xyz and Safe v1.4.1

Branch `feat/ds-07-pins` · lane PINS · requires PR-05, PR-06 · ≈2,000 lines plus ABI JSON · fork proof: `manifest_live_pins` · parallel: 7.1 ∥ 7.2 → 7.3.

- [ ] 7.1 **Interface ABIs.** Owns `contracts/abis/aero/*.json`, `contracts/abis/aero-cl/*.json`, `contracts/abis/safe/*.json` (all new). In: §5.11 (sources and commits); Appendix A. Deps: —.
  Tests: covered by `verify-contracts` (parse, `abi_sha256`). Verify: `jq -e .` on each file; `cargo run --locked -p xtask -- verify-contracts` (after 7.2).
  Done: `jq -S .abi` output of `dromos-labs/metadex-public@2ce1816` and `metadex-slipstream-public@f99f209` interfaces and `safe-global/safe-deployments@7dcfd95` v1.4.1; interfaces only (ADR-017).
- [ ] 7.2 **Manifest entries.** Owns `contracts/manifest.{toml,json}`, `crates/hpm-domain/src/ids.rs` (`ProtocolArchetype::{VoteEscrowStake, CommandRouter, SmartAccount, SmartAccountFactory, MultiSendCallOnly, Eip7702Delegate, BasePredeploy}`). In: Appendix A.1 to A.3; §5.9 "Upgrades the pin does not know"; DD-45. Deps: PR-06.
  Tests: registry load test over the new entries. Verify: `cargo run --locked -p xtask -- verify-contracts && cargo nextest run -p hpm-registry -p hpm-api --locked`; `G-UI`; `G-DOCS`.
  Done: every row of A.1 (including the seven Metarouter libraries) and A.3 with full codehashes and `proxy_kind = "None"`; `first_block` on the sAERO escrow and the CL position manager (start of the operator and ownership scans); Base predeploys (`L1Block`, `GasPriceOracle`, the B20 factory, the activation and policy registries) as `BasePredeploy` entries read at the pin; `verified_blocks."8453" = 64184800`; pre-merger entries untouched; no `Eip7702Delegate` entry (DD-37).
- [ ] 7.3 **Live pin proof.** Owns `crates/hpm-fork-proofs/tests/manifest_live_pins.rs` (new). In: §11.8 (DS-1 row); proofs map G7. Deps: 7.2, PR-05.
  Tests: every Base manifest entry passes `verify_live_contract` at the pin on base-anvil; a `predicted` entry passes only without code or with the pinned code. Verify: `G-FORK(manifest_live_pins)`.
  Done: data-driven over the manifest, so later pins are covered without edits.

## 8. PR-08 · DS-0 · Kernel D policy math (the sAERO math) and gate freshness

Branch `feat/ds-08-kernel-d` · lane KERNEL · requires — · ≈2,400 lines · gate adds `G-EVM` · no fork proof · tasks are sequential (shared files: `policy_math.rs`, its mirror, `check-kernel-sync.py`, `verify-z3.sh`).

- [ ] 8.1 **Plumbing and exact allocation.** Owns `crates/hpm-kernel/src/{lib.rs,policy_math.rs (new),README.md}`, `verification/creusot/src/{lib.rs,kernel_d_policy_math.rs (new)}`, `verification/creusot/check-kernel-sync.py`, `verification/smt/verify-z3.sh`. In: §5.6. Deps: —.
  Tests: proptests: `split_exact_u128` sums to the total, each entry is the floor, the remainder goes to the last; `check_exact_allocation` on example 04's vectors (2084×3 + 2083 + 1665, 5×2000, 10000) and Aero's revert cases (one unit short, a zero entry, 21 entries). Verify: `cargo nextest run -p hpm-kernel --locked -E 'test(policy_math)'`; `python3 -B verification/creusot/check-kernel-sync.py`.
  Done: `split_exact_u128`, `check_exact_allocation`, `ExactAllocationCheck`, mirrored with Pearlite contracts.
- [ ] 8.2 **Tolerance math.** Owns the 8.1 files. In: §5.6. Deps: 8.1.
  Tests: proptests against a 512-bit reference of the rational inequalities. Verify: as 8.1.
  Done: `share_within_tolerance` and `deviation_exceeds` (256-bit cross products, `min_change`).
- [ ] 8.3 **Conservation, time gates, gate freshness.** Owns the 8.1 files plus `crates/hpm-kernel/src/schedule_and_approval.rs`, `verification/creusot/src/kernel_c_schedule_approval.rs`. In: §5.6 (Kernel C paragraph). Deps: 8.2.
  Tests: `verify_round_conservation` iff `received = Σ moved + carried`; `evaluate_time_gate` at the 169,200 s cooldown edges; `evaluate_gate_freshness` returns `Fresh`, `BeforePlanBlock` and `Stale` at its edges, *(rev 4)* including a gate timestamp more than the bound ahead of `now` (`Stale`; design §5.6). Verify: *(rev 4)* `cargo nextest run -p hpm-kernel --locked -E 'test(policy_math) | test(gate_freshness)'` (the 8.1 filter misses `schedule_and_approval::tests::gate_freshness_*`); `python3 -B verification/creusot/check-kernel-sync.py`.
  Done: `TimeGate`, `GateFreshness` and the three functions, mirrored; `evaluate_approval_gate` unchanged.
- [ ] 8.4 **Economics.** Owns the 8.1 files. In: §5.6; DD-08. Deps: 8.3.
  Tests: `compound_threshold_met` equals `accrued² ≥ cost·(2·principal + cost)` over U256 limbs (no division) on a 100k-case proptest against a 512-bit reference; at `u128::MAX` inputs the 258-bit right side overflows and the result is `false`, which the reference confirms; `fee_drag_within_bps` and `min_economic_amount` boundaries. Verify: as 8.1.
  Done: the three functions, mirrored.
- [ ] 8.5 **Verification artefacts.** Owns `verification/smt/kernel_d_policy_math.smt2` (new), `verify-z3.sh`, `check-kernel-sync.py` (self-test mutations), `crates/hpm-kernel/benches/kernel_bench.rs`, *(rev 4)* `verification/creusot/README.md` (the function and mutation counts at `:28` and the kernel list at `:43`), the header comment of `verification/smt/kernel_c_schedule_and_approval.smt2` (Kernel C's gate freshness is proven as `VC-D11` in the Kernel D file), and `.github/workflows/evm-security.yml` (the Z3 step's name at `:696`, and one new step running `cargo +stable check --manifest-path verification/creusot/Cargo.toml --locked`, so CI compiles the mirrors). In: §5.6. Deps: 8.4.
  Tests: at least one Z3 VC per function plus one negative VC (about 9); one self-test mutation per function. Verify: `G-EVM`; `cargo bench -p hpm-kernel --no-run`; `actionlint` on `evm-security.yml`.
  Done: `verify-z3.sh` counts updated and green; the parity check and its self-test pass. *(rev 4, as built)* 38 positive and 2 negative VCs (`VC-D01` to `VC-D11` and the in-file `NEG-D01`), each verdict bound to its label; 30 public and 9 internal mirrored functions; 35 self-test mutations over 20 functions; the four files above state those numbers. `docs/INDEX.md`'s verification rows are a ledger line and go to task 10.5.

## 9. PR-09 · DS-0 · Archetype week math and accounting fixes

Branch `feat/ds-09-archetype-acct` · lane KERNEL2 · requires — · ≈1,400 lines · no fork proof · parallel: 9.1 ∥ 9.2 → 9.3.

- [ ] 9.1 **ve week math.** Owns `crates/hpm-kernel/src/archetype.rs` (new), `crates/hpm-kernel/src/lib.rs` (*(rev 4)* `pub mod archetype;`, one export line, and the crate doc block `:3-14`: "every function outside `archetype` mirrors the Pearlite contracts" plus an `archetype` bullet), *(rev 4)* `crates/hpm-kernel/README.md` (one sentence: `archetype` is proptested, not Creusot-mirrored; PR-08 merges first, so PR-09 rebases onto its README). In: §5.6 "Archetype math"; DD-21, DD-29. Deps: —.
  Tests: proptests: `week_floor` idempotent; `ve_end_for_weeks` on week boundaries; `ve_extension_weeks` is valid for every `t` in `[now, deadline]`, including an interval that crosses a boundary (then `⌊max_term / W⌋`). Verify: `cargo nextest run -p hpm-kernel --locked -E 'test(archetype)'`.
  Done: three functions with typed errors; MAXTIME is a parameter, never a constant here. *(rev 4, as built)* `week_floor` is an infallible `const fn`; `WEEK_SECS` is exported; error contracts as design §5.6.
- [ ] 9.2 **Claimed income in PnL (A1).** Owns `crates/hpm-accounting/src/ledger.rs`, `crates/hpm-accounting/tests/accounting_suite.rs`. In: §5.7 A1. Deps: —.
  Tests: a claim followed by a sale conserves PnL with the new term. Verify: `cargo nextest run -p hpm-accounting --locked`.
  Done: `cumulative_ordinary_income_base` incremented on `YieldOrIncentiveClaim` and included by `verify_pnl_conservation`.
- [ ] 9.3 **Distributions and internal transfers (A2).** Owns `crates/hpm-accounting/src/{ledger,lib,error}.rs`, its tests, `bins/hpm-cli/src/commands/analyze.rs`. In: §5.7 A2. Deps: 9.2.
  Tests: claim → split → internal transfer → distribution conserves value and basis; an internal transfer realises no PnL. Verify: `cargo nextest run -p hpm-accounting -p hpm-cli --locked`.
  Done: `CashFlowKind::Distribution`, `record_distribution`, `record_internal_transfer`, typed `counterparty`; `analyze.rs` no longer parses memo prefixes. *(rev 4, as built)* `LedgerOperation`, `entry_id`, per-slice transfer lots and the distribution booking of design §5.7; the PR description carries the position-accounting wording of design §1.4 R4-19. *(rev 5.1, as built)* Every acquisition gets a ledger-assigned `AcquisitionSeq`; lots and moved slices keep sequence, acquisition time and original quantity; a position relieves its lots by (time, sequence) and holds one lot per acquisition, so a slice returning to a position that still holds the rest of its lot rejoins it; the derived name `<transfer_id>/<source lot id>` applies only to a lot that left its position entirely, and `LotLedger::open_lot_of` finds either; `WeightedAverage` spreads the relieved and the remaining basis over the real lots by quantity, with no synthetic pool lot (design §5.7 A2).

## 10. PR-10 · DS-0 exit · Aero fact proofs on base-anvil

Branch `feat/ds-10-aero-facts` · lane PROOF · requires PR-05 only to develop (addresses come from `pins.rs` rows checked live against their codehashes, so no manifest PR is needed); merges last in DS-0 because task 10.5 records the exit; no DS-1 PR waits on it except PR-31 (funding legs) · ≈2,800 lines · fork proofs: `ds4b_aero_stake_facts`, `ds3_aero_cl_facts` · parallel: 10.1 → 10.2 → (10.3 ∥ 10.4) → 10.5. These answer the DS-0 spikes and prove every fact the engine relies on (WETH fees as native ETH, Metarouter command `0x08`, the post-merger CL gauge path and its emissions, TWAP availability, fee yield per volume, Makina deposits after an advance) before any engine PR depends on them.

- [ ] 10.1 **Funding by signed swaps.** Owns `crates/hpm-fork-proofs/src/{funding.rs (new),abi.rs (new)}`, `src/harness.rs` (moves the `sol!` block at `:82-97` to `abi.rs`), `src/pins.rs` (router, token and Makina rows), *(rev 4)* `src/accounts.rs` (new: the dev-account policy `ProofRole`, `AccountRefusal`, `admit_account`, `ANVIL_DEV_ACCOUNTS` moves out of `node.rs`), `src/node.rs` (readiness: drop `--silent`, send stdout to a file and wait for `Listening on 127.0.0.1:<port>`, design §11.1), `tests/fork_proofs.rs` (the Base fork-URL default at `:2660` becomes `hpm_fork_proofs::base_fork_url()`, the mainnet one at `:2640` requires `HPM_MAINNET_FORK_URL` with a clear message, never publicnode; the "REVM 42" messages and the "cheatcodes" comment at `:1373`), `tests/b20_read_parity.rs` (uses `AnvilLaunchConfig::base_denim_fork` and the harness instead of its local launcher). In: §11.3; an attested base-anvil install (`scripts/base-anvil/install.sh` from PR-02 on, into `BASE_ANVIL_HOME`). Deps: PR-05.
  Tests: unit tests: dev accounts other than #0 refused in every role, #0 refused as holder, owner, trader or recipient; leg encoding. Live smoke: USDC (SwapRouter02 `exactInputSingle`, fee 500), AERO and one B20 stock token (Metarouter `CL_SWAP_EXACT_IN`). Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(funding)'`.
  Done: addresses from `pins.rs` rows, each checked live against its codehash before use (PR-31 switches to registry ids); received amount at least the leg's minimum output; every funding transaction sets `gas_limit = 5_000_000`; *(rev 4)* `fund` admits every holder, trader and recipient it creates (`admit_account`); `b20_read_parity` and `harness_node` pass on the new readiness check.
- [ ] 10.2 **Accrual by a trader key.** Owns `src/accrual.rs` (new). In: §11.3; spike step 7. Deps: 10.1.
  Tests: live: fees on a chosen pool grow after N real swaps by a second fresh key; fee yield per unit of volume measured on low-vote stock-pool gauges and recorded in `pins.rs` (sizes the PR-57 fixtures; the spike earned ≈ 0.0002 USDC for ≈ $28k of volume). Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(accrual)'` (live part ignored).
  Done: no clock RPC; only signed swaps and mined blocks.
- [ ] 10.3 **sAERO stake facts.** Owns `tests/ds4b_aero_stake_facts.rs` (new), `src/pins.rs` (rows). In: plan §11.2; design §9.4 facts table; `scripts/base-anvil/aero_stake_spike.sh`. Deps: 10.2, PR-05 (`ChainClock`).
  Tests: the spike's checks from fresh keys (26 in its first run, 27 since PR-02's step 10 shows the term gate closed at the head) (the spike ran from EIP-7702-delegated dev accounts): create, allocate, cooldown revert `0xaa9a98df`, idle increase, re-weight after `advance(cooldown)` with `OpensAfter` evidence, fee accrual, claim events equal the balance change, router batch with balance checks, term extension after `advance(1 week)`; MAXTIME: the largest accepted week count `W*` at the proof's time (the spike accepted 209), `ve_extension_weeks` returns `W*`, `W* + 1` reverts; WETH fees arrive as native ETH (`ClaimFees` token value, and the holder's native delta from `debug_traceTransaction` call traces, because base-anvil receipts carry no `l1Fee`); Metarouter `V2_SWAP_EXACT_IN` (`0x08`) with a minimum output and a balance check; `observe([1800, 0])` succeeds on every example-04 and fixture pool (*(rev 5)* the example-04 pools are the eleven of design Appendix A.7, held as `src/pins.rs` rows and each checked live as an EIP-1167 clone of `cl_pool_impl`; example 04 names its pools, so it is no longer parsed for addresses; *(rev 5.1)* every A.7 row, published by name or marked *raw address* by the fallback, because A.7 lists every pool example 04 allocates to); a Makina deposit with `minShares` succeeds after `advance(47 h)` and after `advance(1 week)` (if not, record the limit for ADR-003 and design §10.3). Verify: `G-FORK(ds4b_aero_stake_facts)`.
  Done: every fact that §9.3 and §9.4 mark *read* or "not yet executed" is executed or corrected in design §14; *(rev 5)* an Appendix A.7 pool that is not a CL clone is recorded there (the A.7 fallback).
- [ ] 10.4 **CL gauge facts.** Owns `tests/ds3_aero_cl_facts.rs` (new), `src/pins.rs` (rows; after 10.3 or rebased). In: §9.5; DD-26. Deps: 10.2.
  Tests: find and pin an active, in-range CL gauge with funded emissions at the pin (a public pool, recorded in `pins.rs`); mint, stake; staked positions earn per-second emissions while the pool's trading fees go to voters (assert both); `claimEmissions(holder, holder)` pays AERO by `Transfer` from the gauge; `gauge.withdraw(id)` pays accrued emissions; unstake → `increaseLiquidity` → restake succeeds; `CL_SWAP_EXACT_IN` multi-hop; the position's share of the gauge's `rewardRate` and the clock advance needed for the DS-4 fixture to cross its threshold, recorded in `pins.rs`. Verify: `G-FORK(ds3_aero_cl_facts)`.
  Done: the pool and gauge used by DS-3 and example 02 are pinned with evidence, and the DS-4 advance is sized; *(rev 4)* the measured duration is recorded in `pins.rs` as the fixture's `ThresholdCrossed { max_secs }` bound (ADR-003 C5 (c), design §11.4).
- [ ] 10.5 **DS-0 exit ledger.** Owns `STATE.md`, `PLAN.md`, `plan/MILESTONES.md` (its `M7` row), `plan/BACKLOG.md` (its `BL-60x` rows), `docs/INDEX.md` (§12 status, *(rev 4)* and the `verification/creusot/**` and `verification/smt/**` rows at `:199-200`: the Kernel D mirror and VC files and the counts of task 8.5), `tasks.md` (ticks), *(rev 4)* `docs/specs/03-revm-and-fork-verification.md` (the "until the bump lands" sentence at `:344`, past tense once PR-03 has merged) and the "REVM 42" mentions in `docs/specs/{03,04,06,07,08}-*.md` (dated history stays). Deps: PR-01 to PR-09, 10.3, 10.4.
  Tests: none. Verify: `cargo run --locked -p xtask -- docs check`; `G-SPEC`.
  Done: DS-0 exit recorded: D2 closed, guard address pinned (predicted), specs merged, spikes answered; the Caliber spike stays with DS-2b.

## 11. PR-11 · DS-0 (pins) · Makina on Base and native-precompile code kind

Branch `feat/ds-11-makina-pins` · lane PINS · requires PR-07 · ≈2,000 lines plus one ABI · fork proof: `manifest_live_pins` (rerun) · parallel: 11.1 ∥ 11.2.

- [ ] 11.1 **Makina Base entries.** Owns `contracts/manifest.{toml,json}`, `contracts/abis/makina/SanctionsList.json` (new). In: Appendix A.5; §5.11. Deps: PR-07.
  Tests: registry load; existing Makina ABIs selector-checked against Base code (87/87, 12/12, 36/36, 52/52). Verify: `cargo run --locked -p xtask -- verify-contracts`; `G-FORK(manifest_live_pins)`; `G-DOCS`.
  Done: seven machines, depositors and redeemers as `Eip1967Beacon` with beacon and implementation codehashes, seven share tokens, the sanctions oracle; tokens are not added (they are pinned by `precompile("b20")`).
- [ ] 11.2 **`ProxyKind::NativePrecompile`.** Owns `crates/hpm-registry/src/verify.rs`. In: §5.11; Appendix A.2 (code `0xef`). Deps: —.
  Tests: code exactly `0xef` with the `0xb2…` prefix passes; any other code or prefix fails. Verify: `cargo nextest run -p hpm-registry --locked`.
  Done: closed match, no new `_ =>` arm.

---

## 12. PR-12 · DS-1 · Model I: domain ids, accounts, mandate, diagnostics

Branch `feat/ds-12-model-domain` · lane MODEL · requires — (startable now) · ≈1,600 lines (*(rev 4)* measured about 3,400, mostly the append-only code registry and tests; the overrun is accepted and stated in the description) · no fork proof · parallel: *(rev 4)* 12.4 → 12.1 → (12.2 ∥ 12.3) → 12.5 (`IdError::diag_code` returns 12.4's `E2103`).

- [ ] 12.1 **Ids and resource addresses.** Owns `crates/hpm-domain/src/desired_ids.rs` (new; `ids.rs` stays with `ProtocolArchetype`, which PR-06 and PR-07 edit in parallel), `crates/hpm-domain/src/lib.rs` (one appended line). In: §4.1. Deps: —.
  Tests: proptest `ResourceAddress` text round trip; invalid names and keys (length 65, an empty key, bad characters, text after the index) rejected, also through `serde_json` (validating `Deserialize`, design §4); *(rev 4)* `Ord` is the display text's byte order: `a`, `a0`, `a["k"]`, `a_` sort in that order, and a proptest holds `cmp` equal to the text comparison (design §4.1; revision 3's `(name, key)` order is withdrawn); `EarmarkKey` ordering by numeric chain id; serde_json round trip of every id. Verify: `cargo nextest run -p hpm-domain --locked -E 'test(resource_address)'` (the test module is named `resource_address_tests`, so the filter selects every test of the file).
  Done: `IntentId`, `ExecutableId`, `RunId`, `PolicyId`, `ResourceTypeRef`, `ResourceAddress` (`new`, `FromStr`, `Display`), `EarmarkKey`, `IdError::{InvalidName, InvalidKey, MalformedAddress}` (`E2002`, `E2103`, `E2002`), `MAX_INSTANCE_KEY_LEN`.
- [ ] 12.2 **Account layers.** Owns `crates/hpm-domain/src/account.rs` (new), `lib.rs` (export). In: §4.1. Deps: 12.1.
  Tests: canonical-write goldens for EOA and Safe stacks, including account code (a changed `AccountCode` changes the bytes); holder, submitter, envelope kind and atomicity per variant. Verify: `cargo nextest run -p hpm-domain --locked -E 'test(account)'`.
  Done: `AccountCode`, `EoaAccount { address, code }`, `SafeVersion`, `SafePin` (the only copy of the Safe nonce), `AccountStack::{Eoa, Safe}`, `EnvelopeKind`, `Atomicity`; no Caliber variant. *(rev 4; conformance on rebase)* `AccountStack::Safe(Box<SafeAccount>)` with `SafeAccount { safe, submitter }` (revision 3, §4 "Lint-shaped types"; replaces the struct variant and its `#[expect(clippy::large_enum_variant)]`); `SafePin.owners: BTreeMap<Address, AccountCode>` (each owner's code, DD-37) and `modules: BTreeSet<Address>`; `write_canonical` in design §4.1's field order with `u32` counts; unknown fields refused. *(rev 5.1, as built)* `EoaAccount { address, code: EoaCode }` with `EoaCode::{Empty, Delegated7702}` and `EoaAccount::observed(address, AccountCode)`, which refuses contract code (`AccountError::ContractCode`, `E1208`); `SafeAccount` with private fields, built only by `SafeAccount::new` (deserialisation included), which refuses a submitter that is the Safe proxy or singleton, or an owner pinned with other code (`E1208`), with `safe()`, `submitter()` and `into_parts()` (design §4.1).
- [ ] 12.3 **Mandate v2.** Owns `crates/hpm-domain/src/policy.rs` (additions). In: §4.1. Deps: 12.1.
  Tests: `canonical_hash` changes with any recipient address, cap or protocol slug, and not with map insertion order. Verify: `cargo nextest run -p hpm-domain --locked -E 'test(mandate_v2)'`.
  Done: `MandateV2`, `RecipientDecl`, `OutflowCap`; v1 `RiskMandate` untouched. *(rev 4, as built)* Strict deserialisation (duplicate recipients, a blank name and an empty slug refused) and the hash order of design §4.1; `lib.rs` gains its own appended `pub use policy::{…}` line. *(rev 5.1, as built)* `MandateV2` has private fields and is built only by `MandateV2::new(MandateV2Parts)` (deserialisation included), with `MandateError`: a blank name or empty slug `E2002`, two recipient names for one (chain, address) `E2001`, an unlisted recipient `E5031`, a cap asset off the recipient's chain `E3020`, a zero-length period `E5049`, a second cap for one recipient and asset `E2001` (DD-27); caps keep input order and `canonical_hash` sorts them, so two mandates whose caps differ only in order are `!=` but hash equal (design §4.1).
- [ ] 12.4 **Diagnostic codes.** Owns `crates/hpm-domain/src/diag.rs` (append only), *(rev 4)* `xtask/src/docs/hcl.rs` (the schema-2.0.0 banner; the diagnostics generator lives there, `diagnostics.rs` does not exist), `crates/hpm-domain/README.md` (the two "56 diagnostics" sentences at `:3,8`, reworded without a count). In: §3.7; §5.12 "Docs". Deps: —.
  Tests: codes unique, summaries non-empty, ranges as SPEC-01 §8.3. Verify: `cargo nextest run -p hpm-domain -p xtask --locked -E 'test(diag)'`; `G-DOCS` (`diagnostics.json`).
  Done: every code of §3.7 (`E1200` to `E8109`, `E2111`, `E3108`, `E6112`, `E6113`, `E7107`, `W6109` to `W6111`, `W6114`, *(rev 4)* `E5023`) exists once; SPEC-12's reserved codes keep their meaning; the generated docs show the schema-2.0.0 ranges under the "rolling out in DS-1 to DS-4b" banner. *(rev 4, as built)* `DiagCode::since_schema() -> DiagSchema` and `sort_canonical` by code number (design §3.7). *(rev 5, follow-up commit; widened in rev 5.1)* the summaries of `E3107`, `E5023`, `E5032`, `E5038`, `W6114` and *(rev 5.1)* `E5034` read as design §3.7; `W5048` (warning) is added in number order between `E5047` and the as-built `E5049`, and *(rev 5.1)* `E5050` (error) after `E5049`, both schema 2.0.0, each with its code-string, summary, exhaustive `category()` ("Risk Mandate & Policy") and `since_schema` arms and `W5048` with its warning-severity arm; `diag_spec12_reserved_codes_keep_their_meaning` asserts the revision 5 `E5023` summary and `diag_warnings_of_schema_v2` lists `W5048` first; `diag_design_codes_deserialise_with_their_summaries` passes against design §3.7 (design §1.5 errata); no other variant is added, removed or reordered; `diagnostics.json` is regenerated. *(rev 5.1, as built)* `E5049` ("An outflow cap's period must be at least one second.") is in design §3.7.
- [ ] 12.5 **Holder capabilities.** Owns `crates/hpm-execution-ir/src/capabilities.rs`, `crates/hpm-lowering/src/spec.rs` (`CallerContextRequirement`), and every user of `PRESERVES_ORIGIN_MSG_SENDER` (*(rev 4)* the rename rule also gave it `docs/specs/02-flow-graph-and-execution.md` §3 and §3.1, which task 1.6 left unchanged): `crates/hpm-lowering/src/{lib.rs (:1156),multicall3.rs (:413),makina.rs (:766)}`, `crates/hpm-lowering/tests/lowering_tests.rs (:1000)`, `crates/hpm-execution-ir/tests/ir_and_identity.rs (:61)`. In: §4.1 (last paragraph). Deps: 12.2.
  Tests: `holder_capabilities` per stack; `RequiresTxOrigin` refused on a Safe; v1 behaviour unchanged. Verify: `cargo check --workspace --all-targets --locked && cargo nextest run -p hpm-execution-ir -p hpm-lowering --locked`.
  Done: `HOLDER_IS_MSG_SENDER` and `HOLDER_IS_TX_ORIGIN` replace `PRESERVES_ORIGIN_MSG_SENDER`. *(rev 4, as built)* `RawCalldata` carries both bits; Weiroll, Makina and Multicall3 never carry `HOLDER_IS_TX_ORIGIN`; one crate-private `require_caller_context` builds `E4005` (design §4.1).

## 13. PR-13 · DS-1 · Model II: `hpm-execution-ir::model`

Branch `feat/ds-13-model-ir` · lane MODEL · stack base PR-12 · ≈2,800 lines · no fork proof · parallel: (13.1 ∥ 13.2) → 13.3 → (13.4 ∥ 13.5); `model/mod.rs` is append-only. After this PR, model changes are additive tasks named in later PRs only (§13.2 rule 1).

- [ ] 13.1 **Desired state and resource specs.** Owns `crates/hpm-execution-ir/src/model/{mod,desired,resource,serde_pairs}.rs` (new), *(rev 4)* `crates/hpm-domain/src/canonical.rs` (one method, `CanonicalWriter::write_len(&mut self, len: usize) -> &mut Self`, writing a `u32` count; `policy.rs` and `account.rs` switch to it and their private `write_len` goes), `crates/hpm-execution-ir/src/lib.rs` (appended lines: `pub mod model;` and `pub use capabilities::holder_capabilities;`), `crates/hpm-execution-ir/Cargo.toml` (`serde_json` and `proptest` dev-dependencies, and the `alloy-json-abi` dependency that `YieldRule.event` needs, design §2.2). In: §4 (including "JSON-safe maps", "Integer widths", "Derives and keys", "Validated types", "Lint-shaped types" and "Checked arithmetic"), §4.2. Deps: PR-12.
  Tests: serde_json round-trip proptests for every type (maps with non-string keys go through `serde_pairs`); `DesiredState::digest` golden; `WeightMap` constructor rejects unsorted, duplicate, zero, short-sum and over-long input, and crafted JSON with the same defects fails to deserialise; `AttrName` likewise. Verify: `cargo nextest run -p hpm-execution-ir --locked -E 'test(model::desired)'`.
  Done: every type of §4.2 "Desired state" and "Resource specs" (`Fungibility`, `AbsorbsDecl`, `Discovery`, `InitialPolicy`, `FundingMode`: no `bool` fields); `model/mod.rs` starts with `#![deny(clippy::arithmetic_side_effects)]`. *(rev 5, follow-up commit)* `CompiledPolicy.sources` replaces `scope` (same type and the same place in `write_canonical`, so the `DesiredState::digest` golden is unchanged); `Destination::Source` documents "the source that earned the proceed".
- [ ] 13.2 **Observation and reads.** Owns `model/{observed,read}.rs` (new). In: §4.2. Deps: PR-12.
  Tests: `ObservedState::digest` golden and insertion-order independence; `ReadCallId` dedup key; `Observed::Unavailable` never compares equal to zero; `From<Observed<T>> for Known<T>`. Verify: `cargo nextest run -p hpm-execution-ir --locked -E 'test(model::observed)'`.
  Done: every type of §4.2 "Observation", including `Observed<T>` (two variants only), `AbsorbTarget`, `origin_assets`, `discovered`, `NftCustody`, `outflows`, `ChainRulesProbe`, `ReadKind::Logs` and `PriceSource::VenueTwap`; serde_json round trips.
- [ ] 13.3 **Transitions, enforcement, intents.** Owns `model/{transition,enforcement,intent}.rs` (new). In: §4.2. Deps: 13.1, 13.2.
  Tests: serde_json round trips; exhaustive matches over `EnforcementMode` (including `Allowance`), `SimOnlyReason`, `BucketInput` and `IntentStatus` in tests; an invalid `ArgPath` in crafted JSON fails to deserialise. Verify: `cargo nextest run -p hpm-execution-ir --locked -E 'test(model::intent)'`.
  Done: every type of §4.2 "Transitions" (`RequestQuantity::{Pair, PairBucket}`, `PairSplit`, `AmountSource`, `RateKind`), "Enforcement" (`NoDeadlineArg`, snapshot sections) and "Intents" (`BucketInput`, `ProjectedKey`, `RoundOpener`, `StateOp::{ResplitEarmarks, ReleaseEarmarks}`). *(rev 5, follow-up commit)* `ReleaseReason::{PolicyRemoved, SourceRemoved { source: ResourceAddress }}` (no longer `Copy`): `SourceRemoved` names the one source whose earmarks it releases, removed or no longer attaching the policy; the serde round trips cover both arms.
- [ ] 13.4 **Inventory, records, receipt rules.** Owns `model/{inventory,state,receipt}.rs` (new). In: §4.2. Deps: 13.3.
  Tests: `InventoryEntry::new` computes `Free` with checked math (`Available` never wraps; claims above the balance give `Overcommitted { deficit }`, an overflowing sum saturates the deficit; an unavailable balance gives `Free::Unavailable`); `Inventory` is `Serialize` only; records round trip with `schema_version`. Verify: `cargo nextest run -p hpm-execution-ir --locked -E 'test(model::state)'`.
  Done: every type of §4.2 "Inventory", "Records" (`RunId` keys, `PendingState::Exported` with `ExportNonce`, `Management`, `EarmarkKind`, `OperatorScan`, `SpendDestination`) and "Receipt rules" (data only; the decoder lands in PR-40).
- [ ] 13.5 **Executables, approval and planning seam types.** Owns `model/{executable,approval,plan,abi}.rs` (new; `abi.rs` holds the data type `AbiShape`, which `ReadTemplate` needs and `hpm-hcl` cannot provide without a dependency cycle). In: §4.2 (including "Planning seam types"); §7.1. Deps: 13.3.
  Tests: `SafeTx` can represent only `Batch` and `Rejection` and carries no nonce; `PlanArtifact` JSON round trip with `schema = "hpm.plan/2"` and a canonical `intent_set`; an invalid `PoolKindSlug` in crafted JSON fails to deserialise. Verify: `cargo nextest run -p hpm-execution-ir --locked -E 'test(model::executable)'`; `G-DOCS`.
  Done: every type of §4.2 "Executables and approval" (`PoolKindSlug`, `LegKind::{Pool, WrapNative}`, `ReadTemplate`, `EligibilityTemplate`, `AbiShape`, `AbiScalar`, `ApprovedExecutable`, `cancel_fee_ceilings`; `Envelope::Safe` boxed) and the planning seam types (`HolderRef`, `Credit`, `RouteQueryId`, `RouteQuery`, `RouteAnswers`, `VenueSeeds`, `YieldClassMap`, `PlanInputs`).

## 14. PR-14 · DS-1 · HCL grammar v2 and schema dispatch

Branch `feat/ds-14-hcl-grammar` · lane HCL · requires PR-12 · ≈1,800 lines · no fork proof · parallel: 14.1 → (14.2 ∥ 14.3). Single owner of `compiler.rs` and `src/v2/mod.rs` (§13.2 rule 3).

- [ ] 14.1 **Block kinds and schemas.** Owns `crates/hpm-hcl/src/{ast,schema}.rs`. In: §3.1 (three file kinds). Deps: PR-12.
  Tests: kind resolution by context (`call` in a provider action versus a v1 strategy; a provider file rejects `template`, `use` and `module` with `E1211`); label counts (`E1209`); unknown nested block inside `position` and `read` is `E1001`; *(rev 5)* `compound` resolves only under `position` (zero labels); in a schema-2.0.0 file it is `E1001` at the top level and inside `policy`, so a revision-4 `scope` block is `E1001`; `trigger` and `distribute` resolve under both `policy` and `compound`. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_core)'`; `G-DOCS` (`hcl.schema.json`).
  Done: every `BlockKind` of §3.1 and its `BLOCK_SCHEMAS` row; *(rev 5)* `BlockKind::Compound`, no `BlockKind::Scope`, and the schema-table edits of design §1.5 (PR-14 erratum: `COMPOUND_ATTRS`, the `compound`, `policy`, `trigger` and `distribute` summaries, `(Compound, Zero)`), with `hcl.schema.json` regenerated.
- [ ] 14.2 **Index traversal and namespace calls.** Owns `crates/hpm-hcl/src/{parser,eval}.rs` (index arm and `:889`). In: §3.1. Deps: 14.1.
  Tests: `x["k"]` and `x[0]` evaluate; splat stays `E3004`; `a::b::f()` is `E1210`. Verify: `cargo nextest run -p hpm-hcl --locked`; *(rev 4)* `cargo run --locked -p xtask -- protocols pin --check`.
  Done: v1 suite unchanged. *(rev 4)* `xtask protocols pin` locates import pins with `hpm_hcl::parse_source` and requires a string literal's span to cover its quotes: every grammar change keeps provider and module files parseable and keeps that span (else every pin fails closed).
- [ ] 14.3 **`compile_any` dispatch.** Owns `crates/hpm-hcl/src/{compiler.rs (one hook),lib.rs,v2/mod.rs (new)}`, `crates/hpm-hcl/tests/desired_v2_core.rs` (new), `xtask/src/docs/check.rs` (fenced-HCL compilation at `:194,213` switches to `compile_any`). In: §2.3; §5.1 "xtask". Deps: 14.1.
  Tests: `"2.0.0"` selects the v2 pass list; v2 blocks in a v1 file and v1-only constructs in a v2 file are `E1203`; *(rev 5)* a `compound` block nested in a `position` of a schema-1.x file is `E1203`, at any depth and in a template body too (example 01 as it is on `main` plus one such block); every v1 example and every docs fence compiles as before. Verify: `cargo nextest run -p hpm-hcl -p hpm-cli -p xtask --locked`; `cargo run --locked -p xtask -- docs check`.
  Done: `CompiledFile::{V1, V2}`, `CompileOutcomeAny`; the v2 pass list is a skeleton returning diagnostics; public docs can carry schema-2.0.0 HCL once it compiles. *(rev 5)* `refuse_in_v1` (or the v1 pass that reaches nested blocks) refuses the schema-1.x `compound` block; the skeleton adds no per-block `E1212` (its single `E1212` refuses every schema-2.0.0 strategy; task 17.2 reserves `policy` and `compound` blocks).

## 15. PR-15 · DS-1 · ABI shapes and the recipe IR

Branch `feat/ds-15-hcl-recipe` · lane HCL2 (develops in parallel with PR-14) · requires PR-13 · ≈2,800 lines · no fork proof · parallel: (15.1 ∥ 15.2) → 15.3 → 15.4.

- [ ] 15.1 **ABI shapes.** Owns `crates/hpm-hcl/src/{abi_shape.rs (new),contracts.rs}`. In: §5.1 "ABI shapes". Deps: PR-13.
  Tests: decode a `getReserveData`-shaped tuple, nested arrays and named components; projections typed at compile time (`E3100`); named-tuple encoding rejects missing or extra fields (`E3101`). Verify: `cargo nextest run -p hpm-hcl --locked -E 'test(abi_shape)'`.
  Done: `ResolvedAbiCall.output_params`, the `AbiShape` builders and `to_dyn_sol_type` (the type itself is `hpm_execution_ir::model::abi`, task 13.5), `decode_outputs`.
- [ ] 15.2 **Recipe types and typing.** Owns `crates/hpm-hcl/src/recipe/mod.rs` (new). In: §3.4, §3.5 (including "Address provenance"). Deps: PR-13.
  Tests: one positive and one negative case per root of §3.4 (`E2110`, `E4100`, `E4101`, `E4102`) and per coercion; `E3107`; address provenance: holder, pinned contract, pinned read and `zero_address()` pass, a literal address argument is `E3108`. Verify: `cargo nextest run -p hpm-hcl --locked -E 'test(recipe::typecheck)'`.
  Done: closed `RecipeExpr`, `RecipeType` (addresses carry their provenance), `typecheck`.
- [ ] 15.3 **Pure evaluator.** Owns `crates/hpm-hcl/src/recipe/eval.rs` (new). In: §3.4. Deps: 15.2.
  Tests: checked U256 arithmetic (overflow and negative intermediates are typed errors); comprehensions capped at 256 (`E2112`); deterministic map order. Verify: `cargo nextest run -p hpm-hcl --locked -E 'test(recipe::eval)'`.
  Done: `eval(&TypedExpr, &Scope) -> Result<RecipeValue, RecipeError>`, no I/O.
- [ ] 15.4 **Core builtins.** Owns `crates/hpm-hcl/src/recipe/builtins.rs` (new). In: §3.4 builtin table. Deps: 15.3.
  Tests: one test per builtin; proptest that `sort_by` is stable and `merge` rejects duplicate keys. Verify: `cargo nextest run -p hpm-hcl --locked -E 'test(recipe::builtins)'`.
  Done: `match` on `BuiltinId` for `min`, `max`, `mul_div`, `mul_div_up`, `apply_bps`, `sum`, `len`, `keys`, `values`, `contains`, `range`, `zero_address`, `bytes32_zero`, `max_uint256`, `bytes`, `merge`, `flatten`, `concat`, `get`, `join_key`, `sort_by`, `same_set`, `uint`, `min_out`, `max_in`, `native_if`, and the reversibility constructors `reversible`, `permanent`, `locked_until`, `queued_exit`; the kernel-backed builtins land in PR-50.

## 16. PR-16 · DS-1 · Provider library

Branch `feat/ds-16-hcl-provider` · lane HCL · stack base PR-14, requires PR-15 · ≈2,600 lines · no fork proof · parallel: (16.1 ∥ 16.2) → 16.3 → 16.4.

- [ ] 16.1 **Namespaces and pins.** Owns `crates/hpm-hcl/src/provider/{mod.rs (new, skeleton),namespaces.rs (new)}`. In: §3.3 "Namespaces", "Pins". Deps: PR-14, PR-15.
  Tests: `E2105`, `E2108`, `E3102`, `E3106`, overload and view checks (`E3006`, `E3104`); every `PinExpr` form typed. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(provider_v2)'`.
  Done: `interface`, `deployment` and `contract` share one namespace; `ns::fn` resolves through `resolve_abi_call`.
- [ ] 16.2 **Resource header and schema.** Owns `crates/hpm-hcl/src/provider/schema.rs` (new). In: §3.3 `Resource`, `Schema`. Deps: PR-14.
  Tests: `AttrSpec` for `asset`, `address`, `quantity` (accrual, tolerance, minimum change), `flag`, `enum`, `initial`; `weights`, `term`, `object`, `tick_range` and `pool_key` are `E1212`; a provider file is recognised by its manifest `kind = "provider"`. Verify: as 16.1.
  Done: `ResourceSpec` built from the header and schema.
- [ ] 16.3 **Observe, import, actions, valuation.** Owns `crates/hpm-hcl/src/provider/mod.rs`, `crates/hpm-hcl/src/template.rs` (alias map export). In: §3.3, §3.5. Deps: 16.1, 16.2.
  Tests: read DAG cycle `E4103`; plan variables per action kind (`E4101`); bound argument paths (`E3105`) and `allowance()`; a missing `reversibility` is `E1213`; `rate = "fixed"` parses; provider block in a strategy `E1211`; `for_each`, `gate`, `yields_discovered`, `binds`, `discover`, `owned_ids`, `settle`, `estimate`, `drift` are `E1212`. Verify: as 16.1.
  Done: `ProviderLibrary` with `specs()`, `module_hashes()`, `digest()` (`H("hpm.dev/v2/providers", …)`).
- [ ] 16.4 **Provider test suite.** Owns `crates/hpm-hcl/tests/provider_v2.rs` (new), `crates/hpm-hcl/tests/fixtures/providers/*.hcl` (new, synthetic). In: §5.1 "Tests". Deps: 16.3.
  Tests: every `E2xxx`, `E3100`–`E3107` and `E4100`–`E4103` code positive and negative; digest stability under reordering. Verify: as 16.1; `G-ADR025(crates/hpm-hcl/src/provider/*.rs)`.
  Done: the synthetic ERC-4626 provider compiles to the expected `ResourceSpecs`.

## 17. PR-17 · DS-1 · Strategy v2 and the Aave v3 and ERC-4626 providers

Branch `feat/ds-17-hcl-strategy-v2` · lane HCL · stack base PR-16 · ≈2,400 lines · no fork proof · parallel: (17.1 ∥ 17.3) → 17.2 → 17.4.

- [ ] 17.1 **Workspace, account, mandate.** Owns `crates/hpm-hcl/src/v2/{account,mandate}.rs` (new). In: §3.2. Deps: PR-16.
  Tests: `kind = "safe"` and `"makina"` are `E1208` (Safe lands in PR-32); positions on two holder accounts are `E1208` (DD-41); `owner`, `default_backend`, `async_strategy`, `allow_raw_calldata` are `E1202`; `recipients` and `outflow_cap` are `E1212` until PR-44. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_account)'`.
  Done: `AccountDecl::Eoa`, `MandateV2` defaults (`max_price_deviation_bps`, `twap_window_secs = 1800`).
- [ ] 17.2 **Positions and the desired state.** Owns `crates/hpm-hcl/src/v2/{desired.rs (new),mod.rs}`. In: §3.2 semantics, §3.6, §5.1 "Hashes". Deps: 17.1, 17.3.
  Tests: every row of §3.6 positive and negative (`E1200`, `E1201`, `E1204`–`E1207`, `E2100`–`E2109`); `for_each` is `E1212` until PR-51; *(rev 5)* top-level `policy` blocks and a position's `compound` block are each `E1212` until PR-44 (design §13.3 rule 2); *(rev 5.1)* a strategy with two `risk_mandate` blocks, or none, is `E5050` with a related span at each block (DD-50). Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_core)'`.
  Done: `CompiledStrategy { desired, providers, program_digest }`; *(rev 5.1)* `CompiledStrategy::mandate()` returns the plan mandate, which every later stage takes (DD-50).
- [ ] 17.3 **Aave v3 and ERC-4626 providers.** Owns `protocols/aave_v3/provider.hcl` (new), `protocols/archetypes/erc4626/provider.hcl` (new), `protocols/manifest.toml` (two `kind = "provider"` entries), `xtask/src/verify_protocols.rs`, *(rev 4)* `crates/hpm-protocols/src/hcl_modules.rs` (`ProtocolModuleKind::Provider`, and the confined reader, path validator and digest helper exported), `xtask/src/pin_protocols.rs` (its copy of the manifest model, `RawModule`, `ModuleKind`, `validate_module_path`, `read_confined` and `sha256_hex`, replaced by the `hpm_protocols` items; the test `pin_protocols_pins_a_provider_without_touching_v1_importers` flips its assertion that the registry rejects `kind = "provider"`), `infra/helm/hpm-stack/templates/anvil-smoke.yaml` (`module_count` assertions at `:133,157` become floors), generated catalogs (`apps/docs/docs/public/schemas/protocols-catalog.json`, `fixtures/ui/**`; regenerated, never hand-edited). In: §9.1, §9.2; DD-33, DD-42. Deps: PR-16, PR-02 (`protocols pin`).
  Tests: `verify-protocols` compiles every provider in check mode (recipes typed against ABIs) and reports v1 modules and providers separately, a resource count and an `executable` column. Verify: `cargo run --locked -p xtask -- protocols pin && cargo run --locked -p xtask -- protocols pin --check && cargo run --locked -p xtask -- verify-protocols && git diff --exit-code -- protocols/aave_v3/protocol.hcl 'protocols/archetypes/*.hcl' examples/ apps/docs/docs/pages`; `G-UI` (after regenerating).
  Done: `aave_v3` 2.0.0 `supply` and `erc4626` 2.0.0 `vault_position` (increase by `mint` under an allowance cap) exactly as §9.1 and §9.2; every v1 module, example and docs fence byte-identical, and every v1 SHA pin inside the regenerated UI fixtures unchanged; `MIN_PROTOCOL_MODULES` stays 21.
- [ ] 17.4 **Strategy test suite.** Owns `crates/hpm-hcl/tests/desired_v2_core.rs`, `crates/hpm-hcl/tests/fixtures/v2/01-aave-supply.hcl` (new, the §3.2 text). In: §5.1 "Tests". Deps: 17.2.
  Tests: the fixture compiles to the expected `DesiredState`; module version mismatch is `E2106`. Verify: as 17.1; `G-DOCS`.
  Done: `examples/01-aave-v3-lending.hcl` itself stays v1 until PR-29.

## 18. PR-18 · DS-1 · Sans-IO sessions: observe, resolve, bind, import

Branch `feat/ds-18-hcl-sessions` · lane HCL · stack base PR-17 · ≈2,600 lines · no fork proof · parallel: 18.1 → (18.2 ∥ 18.4) → 18.3 → 18.5.

- [ ] 18.1 **Observation session.** Owns `crates/hpm-hcl/src/observe.rs` (new), *(rev 5)* `crates/hpm-domain/src/stage.rs` (one appended `UnavailableReason::CodePin` variant) and `crates/hpm-execution-ir/src/model/observed.rs` (the `Unavailable(CodePin)` arm of `Observed::write_canonical`, tag `2`; an additive model task, §13.2 rule 1), design §4.2. In: §5.1 "Observation session". Deps: PR-17.
  Tests: layers follow the read DAG; identical reads deduplicate by `ReadCallId`; a failed pin makes dependants `Unavailable` *(rev 5)* `(CodePin)`, which the diff reports as `E6101`, and an observation that differs only by `CodePin` against another reason has a different `ObservedState::digest` (the existing digest golden is unchanged); the balance and allowance layer covers every asset of §5.1 step 6; `absorbs` and `origin_assets` are evaluated per instance; only `Known(v)` or `Unavailable` is produced; *(rev 5.1)* a `clone_of(c)` pin adds a `ReadKind::Code` of the target and of `c` to the same layer, and a matching clone whose implementation fails its manifest pin makes its dependants `Unavailable(CodePin)` (design §5.1 step 3). Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(sessions_v2_core)'`.
  Done: `ObservationSession::{new, next_batch, ingest, finish}`; no I/O, no `tokio`.
- [ ] 18.2 **Transition resolver.** Owns `crates/hpm-hcl/src/resolve.rs` (new). In: §5.1 "Resolution". Deps: 18.1.
  Tests: Aave `decrease` blocked by `no_debt` with its reason; bucket amounts stay `FlowAmount::Bucket`; every `FlowSpec` carries its `AmountSource`; `reversibility` is evaluated. Verify: as 18.1.
  Done: `TransitionResolver` returns `ResolvedTransition`s (receipt rules empty until PR-37).
- [ ] 18.3 **Call binder.** Owns `crates/hpm-hcl/src/bind.rs` (new). In: §5.1 "Binding". Deps: 18.2.
  Tests: exact calldata for Aave `supply`, `withdraw` and `withdraw(max)`; ERC-4626 `approve(max_in(previewMint(s)))` and `mint(s, holder)` with their quotes; bounds and pins attached to each `BoundCall`; a failed late precondition lands in `blocked`; swap groups are `E1212` until PR-37. Verify: as 18.1.
  Done: `CallBinder` returns `BoundRound`.
- [ ] 18.4 **Import verdicts.** Owns `crates/hpm-hcl/src/import.rs` (new). In: §5.1 seam. Deps: 18.1.
  Tests: `Owned`, `NotOwned`, `Refused { name, reason }`. Verify: as 18.1.
  Done: `evaluate_import`.
- [ ] 18.5 **Session test suite.** Owns `crates/hpm-hcl/tests/sessions_v2_core.rs` (new). In: §5.1 "Tests". Deps: 18.3, 18.4.
  Tests: canned `ReadResult`s over both DS-1 providers give the expected `ObservationParts`; proptest that batch order and duplicate reads do not change the result. Verify: as 18.1; `G-ADR025(crates/hpm-hcl/src/{observe,resolve,bind,import}.rs)`.
  Done: suite green.

## 19. PR-19 · DS-1 · Pinned RPC checks and the observation executor

Branch `feat/ds-19-observe` · lane RT · requires PR-13, PR-18 · ≈2,400 lines · offline anvil proof `observe_offline` · parallel: (19.1 ∥ 19.2) → 19.3 → 19.4. Task 19.1 is startable now.

- [ ] 19.1 **`hpm-rpc` checks.** Owns `crates/hpm-rpc/src/{client,multicall,types,lib}.rs`, `crates/hpm-rpc/tests/rpc_client_tests.rs`, `crates/hpm-bridge/src/verifier.rs` (`:2371-2433` moves out), `crates/hpm-indexer/src/discovery.rs` (`:964` classifier moves out). In: §5.2; DD-31. Deps: —.
  Tests: a block-context mismatch is `BlockContextMismatch` (`E6100`); payload-limit errors split, reorg and missing-block errors do not; hash-pinned reads retry three times with backoff; a non-canonical receipt is rejected; `get_logs_range_checked` pages 10,000-block windows and fails on a reorged end header; `find_tx_by_nonce` finds a transaction by (from, nonce) in a bounded range. Verify: `cargo nextest run -p hpm-rpc -p hpm-bridge -p hpm-indexer --locked`.
  Done: `multicall3_pinned_checked`, `get_receipt_canonical`, `get_logs_range_checked`, `find_tx_by_nonce`, `RpcError::{unavailable_reason, is_payload_limit}`; the bridge uses the shared client.
- [ ] 19.2 **Runtime configuration.** Owns `crates/hpm-runtime/src/config.rs`, `crates/hpm-runtime/Cargo.toml` (alloy ABI and RPC type crates; dependency lines are append-only, so 20.1's `redb` line rebases cleanly). In: §5.3 "Files", §5.3.8; DD-31, DD-35. Deps: PR-13.
  Tests: `[runtime] mode` parsing; defaults per chain (`SettlementPolicy` Base `{2, 10}`, Ethereum `{2, 3}`, local-fork `{1, 1}`; `ObservationTip::LaggedBy(2)` on Base, `Latest` in local-fork; `ClockSource::ChainHead` only in local-fork); local-fork with a non-loopback URL is a configuration error. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(config)'`.
  Done: `RuntimeMode::{Production, LocalFork}` from which `ObservationTip`, `SettlementPolicy` and `ClockSource::{Wall, ChainHead}` derive; none is independently configurable; *(rev 4)* `[runtime] mode = "local-fork"` is the key the harness switches to in task 31.1 (moved here from 5.3).
- [ ] 19.3 **Observation executor.** Owns `crates/hpm-runtime/src/observe/{mod,executor,account,pin}.rs` (new), `crates/hpm-runtime/src/runtime.rs` (thin `observe` method). In: §5.3.1. Deps: 19.1, 19.2, PR-18.
  Tests: scripted mock RPC: a reverted read is `Unavailable`, never zero; a reorg mid-observation re-pins once, then `E6100`; an EIP-7702 delegation of the holder to an unpinned delegate is `E7107`; local-fork mode refuses a node whose `web3_clientVersion` does not start with `anvil/` or whose chain id differs; `ReadKind::Logs` maps to `get_logs_range_checked`; on Base the probe records the active upgrade, the predeploy codehashes and the canary read. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(observe)'`.
  Done: `pin_headers`, `execute_batch`, `HpmRuntime::observe`; manifest pins via `verify_live_contract`; Safe probes land in PR-34.
- [ ] 19.4 **Offline observation proof.** Owns `crates/hpm-runtime/tests/observe.rs` (new), `crates/hpm-fork-proofs/tests/observe_offline.rs` (new). In: §11.7. Deps: 19.3.
  Tests: on stock local anvil: the Multicall3 block-context probe; the ERC-4626 fixture vault observed through the `erc4626` provider equals direct reads. Verify: `cargo nextest run -p hpm-runtime -p hpm-fork-proofs --locked -E 'binary(observe) | binary(observe_offline)'`; `G-ADR025(crates/hpm-runtime/src/observe/*.rs)`.
  Done: both green offline, in every PR.

## 20. PR-20 · DS-1 · State store and inventory

Branch `feat/ds-20-state` · lane RT2 · requires PR-13, PR-08 · ≈2,500 lines · no fork proof · parallel: 20.1 → (20.2 ∥ 20.4) → 20.3 → 20.5.

- [ ] 20.1 **Tables and codec.** Owns `crates/hpm-runtime/src/state/{mod,tables,codec}.rs` (new), `crates/hpm-runtime/Cargo.toml` (`redb`, `serde`, `serde_json`; appended lines only). In: §5.3.4; DD-13, DD-38, DD-40. Deps: PR-13.
  Tests: key encodings sort as specified (`bindings` by chain, holder and address; `runs` by `RunId`); a store with another `schema_version` is `E8105`; a second process gets `StateError::Locked`. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(state_store)'`.
  Done: five tables `meta`, `bindings`, `pending`, `earmarks`, `runs`; `Durability::Immediate`.
- [ ] 20.2 **Store API and the pending machine.** Owns `crates/hpm-runtime/src/state/store.rs` (new). In: §5.3.4, §8.1 to §8.4. Deps: 20.1.
  Tests: every transition of §8.2 accepted, including `Exported` and the expiry cancel, and every other one rejected (a closed transition function); `settle` writes pending, binding, earmarks, spends and basis in one transaction and is idempotent; reservations of one run are released without touching another run's (two runs of one intent id); a second `Active` run for the same holder is refused; `apply_state_ops` re-splits and releases earmarks with conservation. Verify: as 20.1.
  Done: every method of the `StateStore` seam.
- [ ] 20.3 **Recovery and invariants.** Owns `crates/hpm-runtime/src/state/recover.rs` (new). In: §8.4 to §8.6. Deps: 20.2.
  Tests: `drop_reorged` removes the bindings and unspent earmarks a reorged block created; `verify_invariants` runs `verify_round_conservation` on every earmark. Verify: as 20.1.
  Done: `unsettled_sources`, `drop_reorged`, `verify_invariants`.
- [ ] 20.4 **Inventory.** Owns `crates/hpm-runtime/src/inventory.rs` (new), `crates/hpm-runtime/tests/inventory.rs` (new). In: §5.3.3. Deps: 20.1.
  Tests: proptests: `free` never wraps; an `InFlight` hold stops counting once included at or below the observed block; `ActiveRun` holds are keyed by `RunId`; overcommitment blocks only that key (`E6105`); default gas reserves Base 0.002 ETH, Ethereum 0.02 ETH. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(inventory)'`.
  Done: `derive_holds`, `compute_inventory` (infallible; one `Free` per key, design §5.3.3).
- [ ] 20.5 **State test suite.** Owns `crates/hpm-runtime/tests/state_store.rs` (new). Deps: 20.3. Tests: crash-order replays of §8.1 (each prefix of the write order recovers). Verify: as 20.1; `G-ADR025(crates/hpm-runtime/src/{state/*,inventory}.rs)`. Done: green.

## 21. PR-21 · DS-1 · Typed diff

Branch `feat/ds-21-flow-diff` · lane FLOW · requires PR-13, PR-08 · ≈1,600 lines · no fork proof · parallel: (21.1 ∥ 21.2) → 21.3.

- [ ] 21.1 **Lifecycle table.** Owns `crates/hpm-flow/src/diff/lifecycle.rs` (new). In: §5.4.1 table. Deps: PR-13.
  Tests: one test per row of the table, including any non-`Known` presence → `E6001` (*(rev 5)* `Unavailable(CodePin)` → `E6101`, the row before it), pending → `E6106`, the bound rows decided by `discovered` (unbound match → `E6104`, empty with `initial` → `Create`, empty without `initial` → `E6104`), and a bound resource with an approved operator → `E6113` on its harvest and value-moving actions. Verify: `cargo nextest run -p hpm-flow --locked -E 'binary(diff_tests)'`.
  Done: one exhaustive `match` over `(desired, binding, present, pending, discovered)`.
- [ ] 21.2 **Per-attribute rules.** Owns `crates/hpm-flow/src/diff/attr.rs` (new). In: §5.4.1 rules; DD-30. Deps: PR-13, PR-08.
  Tests: accrual-up interest never triggers a decrease; an out-of-band withdrawal lowers the basis; weights drift on a missing key, idle amount or foreign key; term custom drift blocks or is due; *(rev 5)* an attribute observed `Unavailable` blocks its own update (`E6101` for `CodePin`, else `E6001`) *(rev 5.1)* and every action whose `followed_by` names it (a term drift with an unavailable allocation is `Blocked(E6101)`), while the resource's other attributes are diffed as usual (design §5.4.1). Verify: as 21.1.
  Done: identity → replace, quantity, weights, exact and term rules; policy-owned attributes skipped.
- [ ] 21.3 **`diff` entry point.** Owns `crates/hpm-flow/src/{diff/mod.rs (new),lib.rs,error.rs}`, `crates/hpm-flow/tests/diff_tests.rs` (new). In: §5.4.1 seam. Deps: 21.1, 21.2.
  Tests: purity proptest (equal inputs give equal `DiffSet`; permuting map entries changes nothing). Verify: as 21.1; `G-ADR025(crates/hpm-flow/src/diff/*.rs)`.
  Done: `diff(...) -> DiffSet`.

## 22. PR-22 · DS-1 · Intents, arena, rounds and the intent id

Branch `feat/ds-22-flow-intents` · lane FLOW · stack base PR-21 · ≈2,600 lines · no fork proof · parallel: 22.1 → 22.2 → (22.3 ∥ 22.4 ∥ 22.5). Single owner of `planner.rs` and `dag.rs`.

- [ ] 22.1 **Intent building.** Owns `crates/hpm-flow/src/intent/mod.rs` (new). In: §5.4.3 "Status", "Approvals". Deps: PR-21.
  Tests: an allowance below or above the need gives an exact `Approve(need)` before the first consumer (DD-43); zero-reset tokens get `Revoke` first; a leftover allowance gives `Revoke`; ERC-721 approvals by id; failed precondition → `Blocked(E6103)`. Verify: `cargo nextest run -p hpm-flow --locked -E 'binary(intent_tests)'`.
  Done: `build_intents`.
- [ ] 22.2 **Arena.** Owns `crates/hpm-flow/src/intent/arena.rs` (new), `crates/hpm-flow/src/dag.rs` (`TokenObligation.credit`, `VertexExecution::{Legacy, Holder}`, `BoundToken`). In: §5.4.3 "Arena"; DD-14. Deps: 22.1.
  Tests: vertices, edges and resources for create, increase, decrease, destroy and replace; custody is the holder; an amount above `u128::MAX` blocks its intent with `E6112`. Verify: as 22.1; `cargo nextest run -p hpm-flow --locked` (v1 suite unchanged).
  Done: `IntentSet::to_arena`.
- [ ] 22.3 **Intent id.** Owns `crates/hpm-flow/src/intent/id.rs` (new). In: §5.4.4. Deps: 22.2.
  Tests: proptests for INV-DS-10 over `PlanInputs`: permutations do not change the id; a recipient address, enforcement mode, reversibility, account code, account stack, bucket input or amount change does; a block-hash-only change does not; a structural proptest checks that every `FlowSpec` amount has an `AmountSource` reaching a read, an attribute, a settled record or a simulation (INV-DS-02). Verify: as 22.1.
  Done: the exact field order of §5.4.4.
- [ ] 22.4 **Credit-aware passes.** Owns `crates/hpm-flow/src/passes/{mod,netting,serialization,cross_chain}.rs`, `crates/hpm-flow/src/planner.rs`, and every user of `observed_balances`: `crates/hpm-api/src/handlers/strategy.rs` (`:301-624`), `crates/hpm-fork-proofs/tests/fork_proofs.rs` (`:444,704,2323`), `crates/hpm-runtime/tests/runtime_lifecycle.rs` (`:892`), `crates/hpm-flow/benches/flow_plan_bench.rs`. In: §5.4.5 bullets 1 to 3. Deps: 22.2.
  Tests: `Unenforced` suppliers never net; `GuardBatch` nets only on an atomic holder and pins one `batch_id`; the witness digest commits the credit; sequential bundles hold one call each. Verify: as 22.1; `cargo run --locked -p xtask -- alloc-budget --fail-on-regression`.
  Done: `spendable_inventory` replaces `observed_balances`; `PlannedBundle.atomicity`.
- [ ] 22.5 **Rounds.** Owns `crates/hpm-flow/src/intent/rounds.rs` (new). In: DD-07; §5.4.3 "NextRound". Deps: 22.2.
  Tests: an intent that depends on a bound id created in the same plan, an unsettled bucket input, or a discovered yield on a sequential holder is `NextRound` with the right reason. Verify: as 22.1; `G-ADR025(crates/hpm-flow/src/intent/*.rs)`.
  Done: `RoundPlan.order` and `coupled_increase`.

## 23. PR-23 · DS-1 · Lowering for EOA holders

Branch `feat/ds-23-lowering-eoa` · lane LOW · requires PR-13 · ≈1,800 lines · no fork proof · parallel: 23.1 → (23.2 ∥ 23.3) → 23.4.

- [ ] 23.1 **Enforcement assignment.** Owns `crates/hpm-lowering/src/enforcement.rs` (new). In: §6.1 (EOA column), §5.8 first bullet; DD-18. Deps: PR-13.
  Tests: every EOA row of §6.1; vacuous native bounds (min-out 0, deadline `u256::MAX`, a foreign recipient) refused with `E7100`; `NativeCheck` for router balance checks; `ProtocolRateOnEoa` only for `RateKind::Fixed` on a manifest-pinned target (a variable-rate ERC-4626 `deposit` and every ERC-4626 exit are `E7100`); `NoDeadlineArg` for a non-market step without a deadline argument; `Allowance` enforces max-spent for `mint`. Verify: `cargo nextest run -p hpm-lowering --locked -E 'binary(lowering_v2)'`.
  Done: `assign_enforcement` (DD-42); the Safe column lands in PR-32.
- [ ] 23.2 **EOA executables.** Owns `crates/hpm-lowering/src/{eoa.rs (new),v2.rs (new),lib.rs (export, approve standard in derive_call_economic_target)}`. In: §5.8 "EOA", "Approve standard". Deps: 23.1.
  Tests: one executable per call with consecutive nonces; spending an `Unenforced` credit from earlier in the round is `E7101`; an ERC-721 approve is never read as an amount; `build_cancel` is a 0-value self-send at the given nonce; Safe stacks return `Unsupported` until PR-32. Verify: as 23.1.
  Done: `lower_round` for EOA, `build_cancel`; no `RawCalldata` blanket refusal on this path.
- [ ] 23.3 **Executable id and approval digest.** Owns `crates/hpm-lowering/src/seal.rs` (v2 functions). In: §5.8 "Executable id"; §7.1; DD-05. Deps: 23.1.
  Tests: the id is stable under fee and gas changes and changes with bytes, nonce, bounds, pins or plan block; approval digest golden including the cancel fee ceilings; the digest is the `RunId`. Verify: as 23.1.
  Done: `compute_executable_id`, `compute_approval_digest`.
- [ ] 23.4 **Lowering test suite.** Owns `crates/hpm-lowering/tests/lowering_v2.rs` (new). Deps: 23.2, 23.3.
  Tests: §6.2 rows for `aave_v3.supply` and `erc4626.vault_position` from synthetic `BoundCall`s. Verify: as 23.1; `G-ADR025(crates/hpm-lowering/src/{enforcement,eoa,v2}.rs)`.
  Done: green.

## 24. PR-24 · DS-1 · Exec: executable gate, per-executable submit, keystores

Branch `feat/ds-24-exec` · lane EXEC · requires PR-13, PR-08 · ≈1,800 lines · no fork proof · parallel: 24.1 ∥ 24.3 ∥ 24.4 → 24.2 → 24.5.

- [ ] 24.1 **Executable gate.** Owns `crates/hpm-exec/src/gate.rs`. In: §5.10, §7.3. Deps: PR-13, PR-08.
  Tests: one refusal per code `E8100` to `E8104`; a cancel is authorised only after expiry, for a `Broadcast` or `Exported` nonce, within the cancel fee ceiling; the payload matches at `:614-629` and `:640-657` are exhaustive (no `_ =>`). Verify: `cargo nextest run -p hpm-exec --locked -E 'test(executable_gate)'`.
  Done: `verify_executable_gate` builds the sealed `ExecutableAuthorization`.
- [ ] 24.2 **Per-executable submit.** Owns `crates/hpm-exec/src/broadcaster.rs`. In: §5.10. Deps: 24.1, 24.3.
  Tests: one nonce lease and one journal row (with the raw signed bytes) per executable; re-pricing keeps the bytes and id within the ceiling; submit never waits for a receipt. Verify: `cargo nextest run -p hpm-exec --locked`.
  Done: `submit_executable`, `sign_eoa_executable`, cancel submission.
- [ ] 24.3 **Journal v3.** Owns `crates/hpm-exec/src/journal.rs`. In: §5.10. Deps: PR-13.
  Tests: v2 journals migrate; `Confirmed` carries receipt logs. Verify: as 24.2.
  Done: `intent_id`, `step`, logs.
- [ ] 24.4 **Encrypted keystores.** Owns `crates/hpm-exec/src/{signer,lib,error}.rs`. In: §5.10. Deps: —.
  Tests: write then load a fresh key with a passphrase; wrong passphrase fails. Verify: `cargo nextest run -p hpm-exec --locked -E 'test(keystore)' && cargo run --locked -p xtask -- check-signer-isolation`.
  Done: `write_encrypted_keystore`; no CLI key flag anywhere.
- [ ] 24.5 **Exec integration tests.** Owns `crates/hpm-exec/tests/exec_integration.rs`. Deps: 24.2. Tests: crash between reserve and send resumes from the journaled bytes. Verify: `cargo nextest run -p hpm-exec --locked`. Done: green.

## 25. PR-25 · DS-1 · Simulator sequences

Branch `feat/ds-25-sim-sequence` · lane SIM · stack base PR-04, requires PR-13 · ≈2,400 lines · no fork proof · parallel: 25.1 → (25.2 ∥ 25.3) → 25.4. Single owner of `pipeline/mod.rs`.

- [ ] 25.1 **Execution trace.** Owns `crates/hpm-sim/src/{inspector.rs,pipeline/execute.rs,pipeline/report.rs}`, *(rev 4)* `crates/hpm-sim/src/chain_rules.rs` (`base_evm_factory` and its unit test), the view-call helper's `BaseEvmFactory::default()` call site, and the "REVM 42" doc lines of `crates/hpm-sim/src/external_quote.rs` and the pipeline. In: §5.9 "ExecutionTrace", *(rev 4)* "Activation admin". Deps: PR-04, PR-13.
  Tests: each log carries its emitting frame; per-transaction gas and status; *(rev 4)* `base_evm_factory()` wires the pinned chain config's Beryl activation admin. Verify: `cargo nextest run -p hpm-sim --locked`.
  Done: `TxTrace` on the output; *(rev 4)* every Base EVM in `hpm-sim` is built by `hpm_sim::base_evm_factory()`, which wires the node's static activation admin (design §5.9).
- [ ] 25.2 **Sequence and suffix.** Owns `crates/hpm-sim/src/sequence.rs` (new), `pipeline/{mod,certificate}.rs`, `guards.rs` (step context). In: §5.9 "Sequence"; INV-DS-07. Deps: 25.1.
  Tests: a two-step ERC-4626 sequence certifies; a prefix that breaks the mandate stops with `E7102` at that step; the suffix from step k equals the tail of the full run. Verify: `cargo nextest run -p hpm-sim --locked -E 'binary(sequence)'`.
  Done: `simulate_sequence`, `simulate_suffix`, one certificate per executable and a sequence digest.
- [ ] 25.3 **Gas floor.** Owns `crates/hpm-sim/src/gas.rs` (new). In: §5.9 "Gas"; DD-28. Deps: 25.1.
  Tests: `gas_limit_min ≥ gas_used`, minimal, and catches the 63/64 case. Verify: as 25.2.
  Done: binary search capped by the block gas limit.
- [ ] 25.4 **Sequence tests.** Owns `crates/hpm-sim/tests/sequence.rs` (new). Deps: 25.2, 25.3. Verify: as 25.2; `G-ADR025(crates/hpm-sim/src/{sequence,gas}.rs)`. Done: green.

## 26. PR-26 · DS-1 · Simulator gates and B20 parity

Branch `feat/ds-26-sim-gates` · lane SIM · stack base PR-25 (no longer requires PR-10: the B20 parity proof moved to PR-40 as task 40.5) · ≈2,400 lines · no fork proof · parallel: 26.1 ∥ 26.2 ∥ 26.3.

- [ ] 26.1 **Bounds on measured deltas.** Owns `crates/hpm-sim/src/enforcement.rs` (new), `pipeline/fc10_guard.rs`. In: §5.9 "Sequence"; §6.1. Deps: PR-25.
  Tests: each `StepBound` checked against the measured delta (no caller-supplied output); residual allowance after a step; the outflow allowlist (DD-44): an ERC-20 transfer or approval, an ERC-721 transfer or operator approval, or native value from the holder to an address that is not the step's call target, approved spender or a mandate recipient blocks the step with `E7105`. Verify: `cargo nextest run -p hpm-sim --locked -E 'test(enforcement)'`.
  Done: no `actual_output` input remains on the v2 path.
- [ ] 26.2 **Signed-bytes gate, re-execution and chain-rules checks.** Owns `crates/hpm-sim/src/signed.rs` (new), `chain_rules.rs` (L1 fee from real bytes; predeploy pins; canary), *(rev 4)* `crates/hpm-sim/src/error.rs` (the `UnsupportedFork` arm maps to `E7103` instead of `E7001`), `crates/hpm-sim/tests/base_denim_b20.rs` (the `E7001` assertion in `everest_zenith_and_unscheduled_upgrades_fail_closed`). In: §5.9 `simulate_signed`, "Upgrades the pin does not know"; DD-23. Deps: PR-25, *(rev 4)* PR-12 (task 12.4 adds `E7103`).
  Tests: wrong signer, wrong call, wrong nonce are refused; a type other than 2, an authorization list or an unexpected access list is refused; the L1 fee comes from the exact signed bytes; `reexecute_mined` on a recorded receipt reproduces status, `gasUsed` and deltas with the mined header environment; a predeploy codehash mismatch or a canary disagreement is `E7103`; *(rev 4)* an upgrade above the ceiling (Everest, Zenith) and an unsupported chain are `E7103`. Verify: `cargo nextest run -p hpm-sim --locked -E 'test(signed) | test(reexecute) | test(chain_rules)'`.
  Done: `simulate_signed` returns a `GateCertificate`; `reexecute_mined` and `canary` exist.
- [ ] 26.3 **View assertions.** Owns `crates/hpm-sim/src/assertions.rs` (new), `pipeline/observe.rs`. In: §5.9. Deps: PR-25.
  Tests: `Pre`, `AfterStep(k)` and `Final` stages with `Eq`, `Ge`, `Le`. Verify: `cargo nextest run -p hpm-sim --locked -E 'test(assertions)'`.
  Done: `ViewAssertion`; no new use of `ProtocolHealthProbe`.
(Task 26.4 moved to PR-40 as task 40.5.)

## 27. PR-27 · DS-1 · Plan orchestration

Branch `feat/ds-27-plan-v2` · lane RT · requires PR-19, PR-20, PR-22, PR-23, PR-26 · ≈2,200 lines · no fork proof · parallel: 27.1 ∥ 27.2 ∥ 27.3 ∥ 27.4 → 27.5. Single owner of `runtime.rs` and `plan_v2.rs`.

- [ ] 27.1 **`plan_desired`.** Owns `crates/hpm-runtime/src/plan_v2.rs` (new), `runtime.rs` (thin methods, `with_state_store`, *(rev 4)* and its "REVM 42" doc mentions). In: §5.3.7; §2.1 steps 2 to 16 (no policy, no routing); DD-28. Deps: the required PRs.
  Tests: covered by 27.5. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(plan_v2)'`.
  Done: gas ceilings ×1.2, fee ceilings `3·base_fee + priority`, cancel fee ceilings, approval digest (= `RunId`), `PlanArtifact` with the canonical `IntentSet` and the `PlanInputs` digest; `now` is the pinned block's timestamp; loop (a) runs at most once. Fail-closed staging: a strategy whose desired state holds a policy (a `policy` block or *(rev 5)* a position's inline `compound` block) is refused with `E1212` until PR-46, and a create of a bound-identity resource until PR-42 (no NFT can be minted without its binding and discovery rules).
- [ ] 27.2 **Receipt decoding (DS-1 subset).** Owns `crates/hpm-runtime/src/receipts.rs` (new). In: §5.3.5. Deps: PR-19.
  Tests: removed logs, a hash or `from` mismatch, and a reverted receipt are rejected. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(receipts)'`.
  Done: `decode_receipt` for success and derived identities (rules land in PR-42).
- [ ] 27.3 **Import.** Owns `crates/hpm-runtime/src/import.rs` (new). In: §5.3.9. Deps: PR-19, PR-20.
  Tests: a derived resource needs `present = true`; the accrual-up basis is set to the observed quantity. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(import)'`.
  Done: `HpmRuntime::import`; bound identities are refused with `E1212` until PR-42.
- [ ] 27.4 **Events.** Owns `crates/hpm-runtime/src/events.rs` (new). In: §5.12 NDJSON list. Deps: —.
  Tests: every event name of §5.12 (including `apply.exported`, `apply.awaiting_depth`, `apply.cancelled`) serialises with `run_id`, `intent_id`, `step`, `executable_id`. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(events)'`.
  Done: `EventSink::{Null, Ndjson, Stdout}`; names stable (fork proofs key on them).
- [ ] 27.5 **Plan tests.** Owns `crates/hpm-runtime/tests/plan_v2.rs` (new). Deps: 27.1 to 27.4.
  Tests: on local anvil with the ERC-4626 fixture: create, increase, decrease and destroy plans; recomputing the artefact gives the same intent id, executable ids and approval digest. Verify: as 27.1; `G-ADR025(crates/hpm-runtime/src/{plan_v2,receipts,import,events}.rs)`.
  Done: green.

## 28. PR-28 · DS-1 · Apply loop and recovery

Branch `feat/ds-28-apply` · lane RT · stack base PR-27, requires PR-24 · ≈2,000 lines · no fork proof · parallel: 28.1 → 28.2 → 28.3.

- [ ] 28.1 **`apply_run`.** Owns `crates/hpm-runtime/src/apply.rs` (new). In: §5.3.8; §7.3 steps 1 to 7; §8.1. Deps: PR-27, PR-24.
  Tests: covered by 28.3. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(apply_v2)'`.
  Done: the artefact is checked against the strategy (`E8100`) and every id recomputed from it (DD-36); acceptances checked (`E8108`, `E8109`); the file's mandate gates every step; EOA executables gated one at a time in the single order gate → sign → `simulate_signed` → pending → journal → send; `--unsigned-out` writes `Exported` first; an expired `Broadcast` step is cancelled; settlement after `settle_confirmations` (local-fork `{1, 1}` with `apply.awaiting_depth`); read-backs (`E7104`); `--no-wait` returns `Paused`.
- [ ] 28.2 **`recover`.** Owns `crates/hpm-runtime/src/apply.rs` (recovery section). In: §8.5. Deps: 28.1.
  Tests: covered by 28.3. Verify: as 28.1.
  Done: every row of §8.5 handled, including `Exported` envelopes recovered by nonce.
- [ ] 28.3 **Apply tests and failpoints.** Owns `crates/hpm-runtime/tests/apply_v2.rs` (new), `crates/hpm-runtime/src/failpoints.rs` (new), `crates/hpm-runtime/Cargo.toml` (the `failpoints` feature line). Deps: 28.2.
  Tests: local anvil ERC-4626 run from plan to settlement; each §8.5 crash point through a named failpoint (feature `failpoints`; `#[cfg(test)]` code is not compiled for integration tests) converges; `E8100` on a tampered artefact, on a wrong strategy file and on a six-hex `--approve` in non-interactive mode; `E8101` after expiry; the cancel lands at expiry. Verify: as 28.1; `cargo build --release -p hpm-cli && ! strings "${CARGO_TARGET_DIR:-target}/release/hpm" | grep -q HPM_FAILPOINT`; `G-ADR025(crates/hpm-runtime/src/apply.rs)`.
  Done: green.

## 29. PR-29 · DS-1 · CLI v2: plan, apply, import, state

Branch `feat/ds-29-cli-v2` · lane CLI · requires PR-28 · ≈2,600 lines · no fork proof · parallel: (29.1 ∥ 29.2) → (29.3 ∥ 29.4). Single owner of `bins/hpm-cli/src/lib.rs` (29.2). Task 29.1's renderer can start once PR-13 is merged.

- [ ] 29.1 **Plan command and renderer.** Owns `bins/hpm-cli/src/commands/plan.rs` → `commands/plan/{mod,v1,v2}.rs` (v1 move only), `bins/hpm-cli/src/render_plan.rs` (new). In: §5.12. Deps: PR-13 (renderer), PR-28.
  Tests: exhaustive renderer unit tests for every row marker and label. Verify: `cargo nextest run -p hpm-cli --locked -E 'test(render_plan)'`.
  Done: `hpm plan` dispatches on `CompiledFile`; `--out`, `--json`, `--detailed-exitcode` (exit 8), `--validity`, `--max-fee-gwei`, `--events`.
- [ ] 29.2 **Apply, import, state; `execute` scoped to v1.** Owns `bins/hpm-cli/src/commands/{apply,import,state}.rs` (new), `commands/execute.rs` (one schema check), `commands/mod.rs`, `lib.rs` (including the help text at `:150`), `error.rs`, `bins/hpm-cli/Cargo.toml` (dev-dependencies `hpm-fork-proofs` and `hpm-runtime` with `failpoints`). In: §5.12; §7.4 (EOA); DD-34, DD-36. Deps: PR-28.
  Tests: argument parsing; `From<RuntimeError>` for every new variant (no catch-all to usage); `apply` requires `FILE`; non-interactive `apply` requires `--plan` and a full 32-byte `--approve` (six hex characters are a usage error); `--accept-irreversible` and `--accept-recipient`; `execute` refuses a schema-2.0.0 file and `apply` a schema-1.x file, each pointing to the other. Verify: `cargo nextest run -p hpm-cli --locked`.
  Done: `apply` (schema 2.0.0 only), `import` (`ResourceAddress::from_str`), `state list|show|pending|earmarks|runs|forget`, `[runtime] mode` in `--config`; keystores only; `execute` unchanged for v1 until DS-6.
- [ ] 29.3 **Example 01, the examples suite and apply's custody tests.** Owns `examples/01-aave-v3-lending.hcl`, `bins/hpm-cli/tests/cli_integration.rs`. In: §3.2 example 01. Deps: 29.1, 29.2.
  Tests: the examples suite splits by schema (v2 files: `check --strict` offline; plan and apply against local anvil with the ERC-4626 fixture strategy); execute's INV-CLI-06 and INV-CLI-07 tests (`:338-474`: `--mnemonic`, `--passphrase`, non-interactive without approval) are duplicated for `apply`. Verify: `cargo nextest run -p hpm-cli --locked -E 'binary(cli_integration)'`.
  Done: example 01 is the §3.2 text (module source `protocols/aave_v3/provider.hcl`).
- [ ] 29.4 **Command docs.** Owns `xtask/src/docs/cli.rs` (`COMMAND_DOCS`, `ARG_DOCS` with nested keys such as `"state list"`, `EXIT_CODE_DOCS`, golden inputs), `apps/docs/docs/snippets/golden/plan-desired.txt` (generated from a synthetic artefact). In: §5.12 "Docs"; CLI map §6. Deps: 29.2.
  Tests: xtask doc invariants. Verify: `cargo nextest run -p xtask -p hpm-cli --locked`; `G-DOCS`.
  Done: zero drift.

## 30. PR-30 · DS-1 · Removals: diff, execute, `/v1/diff`, fabricated targets

Branch `feat/ds-30-removals` · lane CLI · stack base PR-29 · ≈1,200 lines removed, ≈700 added · gate adds `G-UI` · no fork proof · parallel: (30.1 ∥ 30.2) → 30.3. `execute` stays (DD-34).

- [ ] 30.1 **CLI and docs.** Owns `bins/hpm-cli/src/commands/diff.rs` (deleted), `bins/hpm-cli/src/{lib.rs,commands/mod.rs}`, `bins/hpm-cli/tests/cli_integration.rs` (the `diff` cases around `:345` and `:1343`), `apps/docs/docs/pages/reference/cli/diff.mdx` (`git rm`), `apps/docs/docs/pages/reference/cli/execute.mdx` (marked schema 1.x), `xtask/src/docs/{assemble,check,cli}.rs` (the `diff` entries at `cli.rs:231-252` and the invariants tested at `:1221,1250`), `apps/docs/docs/pages/guides/{cli,getting-started}.mdx`, *(rev 4)* and the user-visible "REVM 42" text left after PR-03 in `bins/hpm-cli/src/{render_safety.rs,lib.rs,error.rs,lowering_bridge.rs,commands/{simulate,execute,plan}.rs}`, `examples/rust/src/ex04_local_revm_sim.rs`, `crates/hpm-routing/src/{gas,ranking,types}.rs` (doc lines only), `xtask/src/docs/assemble.rs`, `README.md` and `examples/README.md`, reworded without a version number (for example `[SIMULATED: OFFLINE WITNESS · REVM]`) so the next bump needs no sweep; regenerate the docs and goldens. In: §12 rows 1 and 4; §5.12 "Docs". Deps: PR-29.
  Tests: `docs check` fails on a stale reference page (new check); `every_subcommand_has_a_command_doc_and_no_doc_is_stale` and `every_arg_doc_targets_a_live_argument_with_its_values` pass. Verify: `cargo nextest run -p xtask -p hpm-cli --locked`; `G-DOCS`.
  Done: `assemble.rs` literals computed ("11 subcommands", "35 modules", "118/80"); guides name `apply` for schema 2.0.0 and `execute` only for schema 1.x.
- [ ] 30.2 **API.** Owns `crates/hpm-api/src/{handlers/strategy.rs,dto.rs,openapi.rs,lib.rs,error.rs}` (*(rev 4)* also their "REVM 42" text, with `metrics.rs` and `state.rs`), *(rev 4)* `crates/hpm-domain/src/dto.rs` (`GasBreakdown::tx_gas_used` doc at `:575`), `crates/hpm-api/tests/api_integration.rs`, `fixtures/ui/**` (regenerated), `infra/helm/hpm-stack/templates/anvil-smoke.yaml` (a v2 `422` probe). In: §5.12 "API"; §12 rows 2 and 5. Deps: —.
  Tests: `/v1/diff` is 404; a schema-2.0.0 source on `/v1/compile`, `/v1/plan` and `/v1/simulate` is `422 schema_v2_unsupported`; v1 unchanged. Verify: `cargo nextest run -p hpm-api --locked`; `G-UI`; `G-DOCS`; `helm template infra/helm/hpm-stack` renders.
  Done: the `u128::MAX/4` balances are reachable for v1 only.
- [ ] 30.3 **Flow reconciliation removal.** Owns `crates/hpm-flow/src/{dag.rs (:41-245),lib.rs (:30-36)}`, `crates/hpm-flow/tests/flow_planner_tests.rs`. In: §12 row 3. Deps: 30.1, 30.2.
  Tests: reconcile tests ported or deleted with the feature. Verify: `cargo nextest run -p hpm-flow --locked`.
  Done: `reconcile_positions` and its types are gone.

## 31. PR-31 · DS-1 exit · Scenario driver and DS-1 fork proofs

Branch `feat/ds-31-ds1-exit` · lane PROOF · requires PR-30, PR-10 · ≈2,800 lines · fork proof: `fork_ds1_aave_supply` (plus offline `ds1_offline` in every run) · parallel: 31.1 → (31.2 ∥ 31.3) → 31.4.

- [ ] 31.1 **Scenario driver.** Owns `crates/hpm-fork-proofs/src/{scenario.rs,cli_process.rs}` (new), `src/lib.rs` (appended lines), `src/funding.rs` (legs switch from `pins.rs` rows to registry ids), *(rev 4)* `src/harness.rs` (`build_runtime` switches from the broadcaster's `ChainTime` to `RuntimeMode::LocalFork`, task 19.2). In: §11.6. Deps: PR-30.
  Tests: unit tests for `KillAt` on blocking events only, the `apply.awaiting_depth` mining loop and the assertion helpers (including `assert_token_conservation`). Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(scenario)'`.
  Done: `ProofWorkspace` takes the `hpm` binary path from its caller (`CARGO_BIN_EXE_hpm` in `hpm-cli` tests), writes `[runtime] mode = "local-fork"`, runs the binary with `--events -` and keystores; the mandate comes from the strategy; the between-gate-and-inclusion seam (export, competing transaction, submit) is a helper; *(rev 4)* every holder, owner, submitter, trader and recipient it creates passes `admit_account` (runtime broadcasts do not pass through the harness), and its `ThresholdCrossed` probe runs `hpm plan`.
- [ ] 31.2 **Offline DS-1 proofs.** Owns `bins/hpm-cli/tests/ds1_offline.rs` (new), `bins/hpm-cli/tests/fixtures/ds1/*.hcl` (new). In: §11.7. Deps: 31.1.
  Tests: on stock local anvil with the ERC-4626 fixture vault (task 6.5): plan, apply (create and increase by `mint`), import, state, forget; `decrease` and `destroy` refused on the EOA (`E7100`); a fixture provider with a variable-rate `deposit` refused on the EOA (`E7100`); every §8.5 crash point by failpoint (deterministic; no kill races on the PR gate); leftover allowance revoked; one executable at a time. Verify: `cargo nextest run -p hpm-cli --locked -E 'binary(ds1_offline)'`.
  Done: runs in `rust-nextest` on every PR.
- [ ] 31.3 **DS-1 exit proof.** Owns `bins/hpm-cli/tests/fork_ds1_aave_supply.rs` (new). In: plan §4 DS-1 exit; §11.8 DS-1 row. Deps: 31.1.
  Tests: on base-anvil at the pin, a fresh key funded with USDC by `UniswapV3ExactIn`: (1) create, aToken balance equals the target, re-plan empty; (2) raised target → increase; (3) an out-of-band withdraw signed by the holder outside `hpm` is detected and repaired; (4) a prior supply is `E6104` until `hpm import`, then empty; (5) a kill while blocked on `apply.awaiting_depth` after the approve receipt and after the withdraw receipt converges with zero allowance; (6) removing the block withdraws the whole balance and forgets the binding; every executed step passes parity by re-execution and the L1-fee check against `GasPriceOracle`. Verify: `G-FORK(fork_ds1_aave_supply)`.
  Done: all six pass twice in a row.
- [ ] 31.4 **DS-1 exit ledger.** Owns `STATE.md`, `PLAN.md`, `plan/BACKLOG.md` (BL-106 and its `BL-60x` rows), `plan/MILESTONES.md` (its `M7` row), `docs/INDEX.md` (§12 status), `plan/ARCHITECTURE_OVERVIEW.md` (the schema-2.0.0 pipeline and the v1-only `ExecutionTarget`, DD-14), `examples/README.md` (example 01 executable), `tasks.md` (ticks), *(rev 4)* `docs/specs/09-cli-and-api.md` (the safety-screen example box becomes the schema-2.0.0 render of task 29.4's synthetic artefact). Deps: 31.2, 31.3. Verify: `cargo run --locked -p xtask -- docs check`; `G-SPEC`. Done: DS-1 recorded as exited.

---

## 32. PR-32 · DS-2a · Safe accounts, Safe lowering, guard builder

Branch `feat/ds-32-safe-lowering` · lane LOW · requires PR-31 · ≈2,400 lines plus a move-only `legacy/` diff · no fork proof · parallel: (32.1 ∥ 32.2 ∥ 32.4) → 32.3 → 32.5.

- [ ] 32.1 **`kind = "safe"`.** Owns `crates/hpm-hcl/src/v2/account.rs`, `crates/hpm-hcl/tests/desired_v2_account.rs`. In: §3.2 `Account`; DD-41. Deps: PR-31.
  Tests: a Safe needs a `submitter` naming an EOA account (`E1208`); the submitter holds no position; a Safe holder's positions on two chains are `E2109`; `makina` stays `E1208`. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_account)'`.
  Done: `AccountDecl::Safe`.
- [ ] 32.2 **Shared guard ABI and builder.** Owns `crates/hpm-execution-ir/src/guard_abi.rs` (new), `crates/hpm-lowering/src/guard.rs`, the guard decoder in `crates/hpm-sim/src/pipeline/fc10_guard.rs`. In: §5.8; §5.9 last bullet. Deps: PR-31.
  Tests: a guard bundle built from `StepBound`s encodes deadline, codehash, beacon, balance floor, snapshot max spend, snapshot balance delta and zero-allowance checks, plus the `snapshotBalances` call; encode and decode round trip. Verify: `cargo nextest run -p hpm-execution-ir -p hpm-lowering -p hpm-sim --locked`.
  Done: one guard ABI in the workspace.
- [ ] 32.3 **Safe lowering.** Owns `crates/hpm-lowering/src/safe.rs` (new), `enforcement.rs` (Safe column), `v2.rs` (Safe dispatch). In: §5.8 "Safe"; §6.1 Safe column; §7.4. Deps: 32.2.
  Tests: MultiSend packing golden (CALL only; `DelegateCall` refused); `snapshotBalances` is the first inner call and the guard the last; `approve(spender, 0)` after a consumer that may use less; EIP-712 `safe_tx_hash` equals safe-deployments test vectors, with the nonce taken from `SafePin`; rejection shape; inner value above free native inventory plus `projected_native` refused, and a `wrap` leg funded by same-batch native proceeds accepted; a batch without a non-deadline guard check refused. Verify: `cargo nextest run -p hpm-lowering --locked -E 'binary(lowering_safe)'`.
  Done: `compute_safe_tx_hash`, `encode_exec_transaction`, `build_rejection`, `lower_round` for Safe.
- [ ] 32.4 **`legacy/` move (DD-14).** Owns `crates/hpm-lowering/src/legacy/**` (moved from `lib.rs`, `multicall3.rs`, `weiroll.rs` call sites), `lib.rs`. In: §5.8 "Files"; DD-14. Deps: PR-31.
  Tests: none new; v1 suites unchanged. Verify: `cargo nextest run --workspace --locked`; `git diff main --color-moved=dimmed-zebra --stat`.
  Done: move only; `ExecutionTarget` is unreachable from the v2 path.
- [ ] 32.5 **Safe lowering tests.** Owns `crates/hpm-lowering/tests/lowering_safe.rs` (new). Deps: 32.3. Verify: as 32.3; `G-ADR025(crates/hpm-lowering/src/safe.rs)`. Done: green.

## 33. PR-33 · DS-2a · Safe signatures, leases and simulation

Branch `feat/ds-33-safe-exec-sim` · lanes EXEC ∥ SIM · requires PR-32, PR-24, PR-26 · ≈2,600 lines · fork proof: `safe_sim_parity` (live sim checks; Safe is not vendored) · parallel: (33.1 → 33.2) ∥ 33.3.

- [ ] 33.1 **Owner signatures.** Owns `crates/hpm-exec/src/safe.rs` (new), `signer.rs` (`SafeProposal`), `error.rs`, `lib.rs`. In: §5.10 "Safe". Deps: PR-32.
  Tests: ascending order, deduplication, threshold, recovery; mixed EIP-712, eth_sign, `approveHash` and submitter-is-owner, with `SubmitterIsOwner` chosen whenever the submitter is an owner; an owner with an EIP-7702 delegation is refused (`E7107`); `owner:0x…<65-byte hex>` import. Verify: `cargo nextest run -p hpm-exec --locked -E 'test(safe)' && cargo run --locked -p xtask -- check-signer-isolation`.
  Done: `OwnerSignature`, `SafeSignatureSet::{assemble, encode}`, `sign_safe_tx_hash`, `SafeSigningRequest`; no Safe Transaction Service.
- [ ] 33.2 **Leases and rejection.** Owns `crates/hpm-exec/src/{journal,broadcaster}.rs` (Safe parts). In: §5.10. Deps: 33.1.
  Tests: planning over a non-terminal lease is `E8107`; rejection moves the lease to `Rejected`; a lease past its guard deadline on chain time becomes `Expired` and no longer blocks; handing out a signature set records `Exported` first. Verify: `cargo nextest run -p hpm-exec --locked`.
  Done: `safe_tx_leases` table with `Exported` and `Expired`.
- [ ] 33.3 **Safe batch simulation.** Owns `crates/hpm-sim/src/safe.rs` (new), `pipeline/{request,fc10_guard}.rs`, `inspector.rs`, `guards.rs`, `crates/hpm-fork-proofs/tests/safe_sim_parity.rs` (new). In: §5.9 "Safe". Deps: PR-32, PR-26.
  Tests: offline: `execTransaction` payload parity; the FC-10 MultiSend arm; zero `safeTxGas` and `gasPrice` enforced; frame-based ERC-20 bool check; submitter gas is not holder drain. Live: a canonical Safe on base-anvil, `ExecutionSuccess` and `ExecutionFailure` detected; `simulateAndRevert` preview never certifies. Verify: `cargo nextest run -p hpm-sim --locked -E 'test(safe)'`; `G-FORK(safe_sim_parity)`.
  Done: `simulate_safe_batch`.

## 34. PR-34 · DS-2a exit · Safe runtime, CLI and fork proof

Branch `feat/ds-34-ds2a-exit` · lanes RT, CLI, PROOF · requires PR-33 · ≈2,900 lines · fork proofs: `fork_ds2a_safe_supply`, `ds4b_aero_stake_facts_safe` · parallel: (34.1 ∥ 34.2 ∥ 34.3) → (34.4 ∥ 34.6) → 34.5.

- [ ] 34.1 **Safe observation and apply.** Owns `crates/hpm-runtime/src/observe/account.rs`, `crates/hpm-runtime/src/apply.rs` (Safe signing flow), `crates/hpm-runtime/src/inventory.rs` (`OutstandingSafeTx`), `crates/hpm-registry/src/verify.rs` (`ProxyKind::SafeProxy`). In: §5.3.1 (Safe probes and slots); §7.4; §4.1 (`E7106`). Deps: PR-33.
  Tests: mock RPC: owners, threshold, nonce, modules, singleton, guard and fallback slots fill `SafePin`; modules or a tx guard → `E7106`; a delegated owner or submitter → `E7107`; an `approveHash` receipt is required before the batch; an `Exported` SafeTx is recovered from `ExecutionSuccess`/`ExecutionFailure` logs; a gate abort over a complete signature set prints the `--reject-safe-nonce` command. Verify: `cargo nextest run -p hpm-runtime -p hpm-registry --locked`.
  Done: `ApplySigner::Safe` runs end to end in tests.
- [ ] 34.2 **CLI Safe flags.** Owns `bins/hpm-cli/src/{lib.rs,commands/apply.rs,render_plan.rs}`, `xtask/src/docs/cli.rs` (arg docs). In: §5.12. Deps: PR-33.
  Tests: `--safe-signatures`, `--sign-safe-as` (repeatable), `--reject-safe-nonce`; the account label in plan output. Verify: `cargo nextest run -p hpm-cli -p xtask --locked`; `G-DOCS`.
  Done: no key flag added.
- [ ] 34.3 **Safe fixture.** Owns `crates/hpm-fork-proofs/src/safe.rs` (new). In: §11.8 DS-2a row. Deps: PR-33.
  Tests: a fresh 2-of-3 Safe via `SafeProxyFactory.createProxyWithNonce` (SafeL2, fallback handler, three fresh owners). Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(safe_fixture)'` (live part ignored).
  Done: owners come from `write_encrypted_keystore`.
- [ ] 34.4 **DS-2a exit proof.** Owns `bins/hpm-cli/tests/fork_ds2a_safe_supply.rs` (new), `bins/hpm-cli/tests/fixtures/ds2a/donation_vault/provider.hcl` (new; a fixture provider whose `deposit` yield is variable-rate and enforced by the guard only). In: plan §4 DS-2a exit; §11.6 (between gate and inclusion); §11.8. Deps: 34.1 to 34.3.
  Tests: DS-1 scenarios 1, 2 and 6 under the Safe with the snapshot opening and the guard closing every batch; inclusion-time failure through the seam: the batch is exported after the owners sign, the trader donates to the fixture vault, the harness submits the exported `execTransaction` from the submitter's keystore, the guard's `SnapshotBalanceDelta` reverts it and the Safe nonce is unchanged; the same strategy on an EOA is `E7100`; `ChainClock::advance` past the deadline (`ClosesAfter(DeadlineExpired)`); an outstanding SafeTx rejected with `--reject-safe-nonce`, lease `Rejected`; parity by re-execution of the mined `execTransaction`. Verify: `G-FORK(fork_ds2a_safe_supply)`.
  Done: all pass twice in a row.
- [ ] 34.5 **DS-2a exit ledger.** Owns `STATE.md`, `PLAN.md`, `plan/MILESTONES.md` (its `M7` row), `plan/BACKLOG.md` (its `BL-60x` rows), `docs/INDEX.md` (§12 status), `tasks.md` (ticks); optionally `contracts/manifest.{toml,json}` guard `status = "deployed"` once the owner has deployed it. Deps: 34.4, 34.6. Verify: `cargo run --locked -p xtask -- docs check && cargo run --locked -p xtask -- verify-contracts`. Done: DS-2a exited.
- [ ] 34.6 **sAERO facts under a Safe.** Owns `crates/hpm-fork-proofs/tests/ds4b_aero_stake_facts_safe.rs` (new). In: §11.8 (DS-2a, PR-34 row); PR-10 evidence. Deps: 34.3, PR-10.
  Tests: a fresh 2-of-3 Safe: `createStake` with the Safe as owner (the ERC-721 arrives through the fallback handler); allocate, claim, increase and extend through `execTransaction`; a cooldown revert inside a batch reverts the whole batch and leaves the nonce unchanged. Verify: `G-FORK(ds4b_aero_stake_facts_safe)`.
  Done: the DS-4b Safe path rests on executed facts before PR-47 lowers it.

---

## 35. PR-35 · DS-3 · Routing core

Branch `feat/ds-35-routing-core` · lane ROUTE · requires — (startable now) · ≈2,200 lines (*(rev 4)* measured about 4,150 without generated files, about 1,700 of them tests; the overrun is accepted and stated in the description) · no fork proof · parallel: *(rev 4)* 35.1 → 35.2 → 35.3 → 35.4 (35.2 needs 35.1's `types.rs` and `router.rs`, and 35.3 needs both; the earlier `35.1 ∥ 35.2` was not possible). *(rev 4)* Every task of the group also owns `crates/hpm-routing/src/lib.rs` (appended `pub mod` and `pub use` lines) and `crates/hpm-routing/benches/*.rs` (callers of the changed signatures); the 35.1 and 35.2 integration tests live in 35.3's `routing_tests.rs`. The removal of `RouteRequest::solve_budget_ms` owned its `rg` hits under the rename rule, including SPEC-06 §6.

- [ ] 35.1 **Deterministic budget.** Owns `crates/hpm-routing/src/{types,router,gas,convex}.rs` (budget parts). In: §5.5. Deps: —.
  Tests: identical `RoutePlan` across runs with a throttled clock. Verify: `cargo nextest run -p hpm-routing --locked -E 'test(budget)'`.
  Done: `SolveBudget::{Iterations, WallClock}`; wall clock only in telemetry.
- [ ] 35.2 **Flow-only netting and eligibility.** Owns `crates/hpm-routing/src/{cow,subgraph}.rs`. In: §5.5. Deps: —.
  Tests: `FlowOnly` skips Stage-0 CoW and keeps residual merge and pro-rata; `allowed_pools` filters; single-family paths never mix pool kinds (compared as `PoolKindTag`, never matched by variant). Verify: `cargo nextest run -p hpm-routing --locked`.
  Done: `NettingMode`, `allowed_pools`, *(rev 4)* `path_families: PathFamilies` (replaces the bool `single_family_paths`; design §4 "Lint-shaped types"), paths enumerated once per pool kind (design §5.5).
- [ ] 35.3 **`route_v2`.** Owns `crates/hpm-routing/src/{router,error}.rs`, `crates/hpm-routing/tests/routing_tests.rs`. In: §5.5. Deps: 35.1, 35.2.
  Tests: per-trade conservation proptests; a trade without a path is `Unroutable` and the rest still routes. Verify: as 35.2.
  Done: `SwapDemandKind`, `TradeOutcome` (*(rev 4)* `Routed(Box<RoutedTrade>)`), `RoutingResultV2`; *(rev 4, as built)* `route_v2` accepts only `FlowOnly` and `Iterations`, allocates per trade, and reports the typed trade-local errors of design §5.5.
- [ ] 35.4 **Exact-out and floors.** Owns `crates/hpm-routing/src/{exact_out.rs (new),replay.rs}`. In: §5.5. Deps: 35.3.
  Tests: bisection converges within 128 iterations and 1 bp surplus; `min_out` below the reference-price floor is `Unroutable(PriceDeviation)`. Verify: as 35.2; `cargo bench -p hpm-routing --no-run`; `cargo run --locked -p xtask -- alloc-budget --fail-on-regression`.
  Done: `solve_exact_in_for_out`; *(rev 4, as built)* the bracket search below a ceiling that does not replay and the per-path fallback (design §5.5); reference floors scaled to the input each contributor spent.

## 36. PR-36 · DS-3 · Fail-closed hydration and post-merger fee caps

Branch `feat/ds-36-hydration` · lane ROUTE · requires PR-10 (for 36.3 only; 36.1 and 36.2 start now) · ≈1,800 lines · fork proof: `hydration_live` · parallel: 36.1 → 36.2 → 36.3.

- [ ] 36.1 **Fail-closed hydration.** Owns `crates/hpm-indexer/src/{hydration,abi_ext}.rs`. In: §5.5; §12 (seed fallbacks). Deps: —.
  Tests: missing fee, curve or tick spacing is an error under `FailClosed`; a pool without a supplied fee cap is not hydrated under `FailClosed`; V2 curve from `POOL_TYPE()`. Verify: `cargo nextest run -p hpm-indexer --locked`.
  Done: `HydrationStrictness::{FailClosed, SeedFallback}`.
- [ ] 36.2 **Fee caps as data, pool-kind slugs.** Owns `crates/hpm-pool-state/src/{soa,ids}.rs`, `crates/hpm-protocols/src/math/{clmm,solidly}.rs`, `crates/hpm-indexer/src/hydration.rs` (fee caps as an input). In: §5.5; §2.2 "Pool kinds are opaque". Deps: 36.1.
  Tests: archive round trip with `fee_cap_ppm`; an old archive is refused with a clear error; capped fee used in replay; `PoolKindTag::{slug, from_slug}` round trip over every variant, unknown slug refused. Verify: `cargo nextest run -p hpm-pool-state -p hpm-protocols -p hpm-indexer --locked`.
  Done: archive format bumped; hydration reads no protocol-specific fee-cap selector (caps come from venue reads, PR-41).
- [ ] 36.3 **Live hydration and the fee-cap read.** Owns `crates/hpm-fork-proofs/tests/hydration_live.rs` (new). Deps: 36.2, PR-10. Tests: the fact-proof pools (PR-10) hydrate at the pin with fee caps read through the selector the `aero` venue's `fee_cap_ppm` template will use (confirms the template in design §9.3 before PR-38 writes it). Verify: `G-FORK(hydration_live)`. Done: green; the confirmed selector is recorded for task 38.1.

## 37. PR-37 · DS-3 · Receipt rules, venues and CL attribute types in HCL

Branch `feat/ds-37-hcl-receipts-venues` · lane HCL · requires PR-18 · ≈2,500 lines · no fork proof · parallel: (37.1 ∥ 37.2 ∥ 37.3) → 37.4.

- [ ] 37.1 **Receipt rules, discovery and NFT custody reads.** Owns `crates/hpm-hcl/src/provider/receipt.rs` (new), `crates/hpm-hcl/src/provider/discover.rs` (new), `crates/hpm-hcl/src/resolve.rs` (receipt rules), `crates/hpm-hcl/src/observe.rs` (`discover`, `owned_ids` and custody layers). In: §3.3 `Binds`, `YieldsDiscovered`, `Discover`, `owned_ids`; §3.4 "Yield asset forms"; §5.1 observation steps 4 and 5; DD-40, DD-45. Deps: PR-18.
  Tests: `erc721_minted` only in `binds`; the four asset forms compile and anything else is `E3107`; unknown event or field `E3103`; `log.*` outside its block `E4102`; a bound resource with `create` and no `discover` is `E2111`; `owned_ids` expands to a `ReadKind::Logs` scan plus `ownerOf` checks; the custody layer emits `getApproved`, the incremental `ApprovalForAll` scan and `isApprovedForAll` per known operator. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(provider_v2)'`.
  Done: `ReceiptRules` produced by the resolver; `binds`, `yields_discovered`, `discover` and `owned_ids` leave `E1212`.
- [ ] 37.2 **Venues.** Owns `crates/hpm-hcl/src/provider/venue.rs` (new). In: §3.3 `Venue`; §9.3. Deps: PR-18.
  Tests: command layouts parse to `DynSolType`; `forbidden_flags` must exclude the allow-revert bit; per-leg venues; `pool_kinds` and command `pool_kind` are kept as opaque slugs; `twap`, `fee_cap_ppm` and `eligibility` templates instantiate per pool and decode into `VenueFacts` (a revert is `Unavailable`; `eligible` applies the `EligibilityPredicate`); *(rev 5.1)* a `twap` template pinned `clone_of(c)` reads the pool's and `c`'s code at the same block (design §5.1 step 3). Verify: as 37.1.
  Done: `ProviderLibrary::{venues, venue_seeds, venue_reads, decode_venue_reads}`.
- [ ] 37.3 **CL attribute types.** Owns `crates/hpm-hcl/src/provider/schema.rs`, `crates/hpm-hcl/src/v2/desired.rs` (attribute values). In: §3.3 `AttrType`, `FundingSplit`; §9.5. Deps: PR-18.
  Tests: `pool_key` and `tick_range`; `funding = clmm_pair` exposes `plan.amount0` and `plan.amount1` from `RequestQuantity::{Pair, PairBucket}`; `absorbs = [token0, token1]` evaluates to `AbsorbTarget::Pair`; bound identity with `id_type`. Verify: `cargo nextest run -p hpm-hcl --locked`.
  Done: these types leave `E1212`.
- [ ] 37.4 **Swap groups in the binder.** Owns `crates/hpm-hcl/src/bind.rs`, `crates/hpm-hcl/tests/sessions_v2_swap.rs` (new). In: §5.1 "Binding". Deps: 37.2, 37.3.
  Tests: a `SwapGroup` becomes a `SwapBatchSpec` (batch venue, commands chosen by the leg's `PoolKindSlug`) or per-leg `BoundCall`s; a `WrapNative` leg becomes the `weth` venue's `deposit()` call. Verify: as 37.1.
  Done: swap groups leave `E1212`.

## 38. PR-38 · DS-3 · Providers: aero module, `aero.cl_position`, Uniswap v3 and WETH venues

Branch `feat/ds-38-provider-aero-cl` · lane HCL · requires PR-37, PR-07, PR-10 · ≈1,800 lines · no fork proof · parallel: (38.1 ∥ 38.3) → 38.2 → 38.4.

- [ ] 38.1 **aero provider and Metarouter venue.** Owns `protocols/aero/provider.hcl` (new; protocol, contracts, interfaces, venue). In: §9.3; Appendix A.1, A.2; DD-33. Deps: PR-37, PR-07, PR-10, PR-36 (fee-cap selector).
  Tests: covered by 38.4. Verify: `cargo run --locked -p xtask -- verify-protocols`.
  Done: full 32-byte hashes; command `0x08` marked proven by PR-10; `twap` and `fee_cap_ppm` templates as proven by PR-10 and PR-36; the Metaquoter is pinned but not referenced.
- [ ] 38.2 **`aero.cl_position`.** Owns `protocols/aero/provider.hcl` (resource). In: §9.5; §6.2 aero CL rows; DD-26, DD-40. Deps: 38.1.
  Tests: covered by 38.4. Verify: as 38.1.
  Done: create, `update "staked"`, increase and decrease by unstake-modify-restake (each declaring the emissions paid by `gauge.withdraw`), harvest, destroy, import with gauge membership, `discover` over owned and staked NFTs matching the pool key and range; every action declares `reversibility`.
- [ ] 38.3 **Uniswap v3 and WETH venues.** Owns `protocols/uniswap_v3/provider.hcl` (new), `protocols/weth/provider.hcl` (new). In: §9.7; DD-33. Deps: PR-37.
  Tests: covered by 38.4. Verify: as 38.1.
  Done: `uniswap_v3` 2.0.0 `swap_router02` with its `twap`, `weth` 2.0.0 `wrap` (`LegKind::WrapNative`); the v1 `protocol.hcl` files, and therefore every importer's pin, unchanged.
- [ ] 38.4 **Pins and tests.** Owns `protocols/manifest.toml`, `crates/hpm-hcl/tests/desired_v2_aero_cl.rs` (new), `crates/hpm-hcl/tests/sessions_v2_aero_cl.rs` (new), `crates/hpm-hcl/tests/fixtures/v2/aero-cl.hcl` (new), generated catalogs (`fixtures/ui/**`, `protocols-catalog.json`; regenerated). Deps: 38.2, 38.3.
  Tests: a CL strategy fixture compiles; canned observation of a staked and an unstaked position; discovery of an unbound matching NFT. Verify: `cargo run --locked -p xtask -- protocols pin --check && cargo run --locked -p xtask -- verify-protocols && cargo nextest run -p hpm-hcl --locked`; `G-UI`; `G-DOCS`.
  Done: pre-merger and other v1 modules byte-identical and still declare no resource; examples 02 and 03 compile unchanged.

## 39. PR-39 · DS-3 · Flow: residual queries, route fill, replace

Branch `feat/ds-39-flow-routefill` · lane FLOW · requires PR-22, PR-35 · ≈2,600 lines · no fork proof · parallel: 39.1 → (39.2 ∥ 39.4) → 39.3 → 39.5.

- [ ] 39.1 **Two-phase planner.** Owns `crates/hpm-flow/src/planner.rs`. In: §5.4.5 (`prepare`, `finish`). Deps: PR-22, PR-35.
  Tests: v1 `plan()` equals `finish(prepare(..), RouteAnswers::none())`. Verify: `cargo nextest run -p hpm-flow --locked`.
  Done: typestate `Prepared`.
- [ ] 39.2 **Residual pass.** Owns `crates/hpm-flow/src/passes/residual.rs` (new), `passes/mod.rs`. In: §5.4.5. Deps: 39.1.
  Tests: `SpendBucket` versus `CoverDeficit`; funding asset rules; target-asset inputs and dust never become queries; a pair target gives one exact `CoverDeficit` per missing side sized by the `PairSplit` amounts (CL position from USDC alone); a drift shortfall is `E6105`. Verify: as 39.1.
  Done: `Prepared::route_queries`.
- [ ] 39.3 **Route fill.** Owns `crates/hpm-flow/src/route_fill.rs` (new), `crates/hpm-flow/src/passes/swap_merge.rs`. In: §5.4.5 `route_fill.rs`. Deps: 39.2.
  Tests: legs become `Swap` intents with exact-sum approvals; one `SwapGroup` per venue and round; balance-check floors with checked math; covered demands rewritten with a witness that `verify_flow_rewrite` accepts; on the v2 path Pass 3 changes nothing (the router already aggregated). Verify: as 39.1.
  Done: Pass 3 is the identity on v2 (`SwapMergePolicy::None`); v1 keeps today's merge.
- [ ] 39.4 **Replace and bound tokens.** Owns `crates/hpm-flow/src/intent/arena.rs`. In: §5.4.1 (replace); §5.4.3. Deps: 39.1.
  Tests: replace is destroy → inventory → create in one round when the destroy's yields are enforced, else across rounds. Verify: as 39.1.
  Done: `BoundToken` resources for NFTs.
- [ ] 39.5 **Flow tests.** Owns `crates/hpm-flow/tests/route_fill_tests.rs` (new). Deps: 39.3, 39.4. Verify: as 39.1; `cargo run --locked -p xtask -- alloc-budget --fail-on-regression`; `G-ADR025(crates/hpm-flow/src/{route_fill,passes/residual}.rs)`. Done: green.

## 40. PR-40 · DS-3 · Swap-batch lowering, shared receipt decoder, simulated proceeds

Branch `feat/ds-40-swapbatch-proceeds` · lanes LOW ∥ SIM ∥ PROOF · requires PR-23, PR-26, PR-37, PR-10 · ≈2,800 lines · fork proof: `b20_sim_parity` · parallel: 40.1 ∥ 40.2 → 40.3 → 40.4; 40.5 after 40.1.

- [ ] 40.1 **Swap-batch encoder.** Owns `crates/hpm-lowering/src/swap_batch.rs` (new), `v2.rs` (dispatch line). In: §5.8 "Swap batches"; §6.2 Metarouter row. Deps: PR-23, PR-37.
  Tests: command bytes for the spike-step-9 layout (golden); the allow-revert flag is unrepresentable; recipient and owner are always the holder; balance checks come last; per-leg venue calls. Verify: `cargo nextest run -p hpm-lowering --locked -E 'test(swap_batch)'`.
  Done: `encode_swap_batch`.
- [ ] 40.2 **Shared log decoder.** Owns `crates/hpm-execution-ir/src/model/receipt_decode.rs` (new), `crates/hpm-execution-ir/Cargo.toml` (`alloy-dyn-abi`; `alloy-json-abi` arrives with task 13.1; design §2.2). In: §5.3.5 rules; §5.9 "Proceeds". Deps: PR-13.
  Tests: exactly one ERC-721 mint for `binds`; filters (another token id or a non-holder recipient → `E7105`); `native_alias`; `program_assets`; surplus above `enforced_min`. Verify: `cargo nextest run -p hpm-execution-ir --locked -E 'test(receipt_decode)'`.
  Done: pure `decode_logs`, used by the runtime (PR-42) and the simulator (40.3), because `hpm-sim` cannot depend on `hpm-runtime`.
- [ ] 40.3 **Projected proceeds and position valuation.** Owns `crates/hpm-sim/src/{proceeds.rs (new),decode.rs,guards.rs,pipeline/report.rs}`. In: §5.9 "Proceeds"; SIM-10, SIM-11. Deps: 40.2, PR-26.
  Tests: proceeds reconcile with the holder's measured delta (plus gas for native); a mismatch or foreign recipient blocks (`E7105`); CL NFT value enters the drain check. Verify: `cargo nextest run -p hpm-sim --locked -E 'test(proceeds)'`.
  Done: `project_proceeds`.
- [ ] 40.4 **Tests.** Owns `crates/hpm-lowering/tests/swap_batch.rs` (new), `crates/hpm-sim/tests/proceeds.rs` (new). Deps: 40.1, 40.3. Verify: `cargo nextest run -p hpm-lowering -p hpm-sim --locked`; `G-ADR025(crates/hpm-lowering/src/swap_batch.rs crates/hpm-sim/src/proceeds.rs)`. Done: green.
- [ ] 40.5 **B20 sim parity and the L1 fee (was 26.4).** Owns `crates/hpm-fork-proofs/tests/b20_sim_parity.rs` (new). In: §11.8 (DS-3, PR-40 row); DD-23; §14 first row. Deps: 40.1, PR-26, PR-10 (funding legs).
  Tests: a B20 transfer, approve and Metarouter USDC → stock swap simulated with `simulate_sequence` and mined on base-anvil: parity by re-execution (`reexecute_mined`: status, `gasUsed`, token deltas); `hpm-sim`'s L1 fee equals `GasPriceOracle.getL1Fee` at the block; the canary read agrees. Verify: `G-FORK(b20_sim_parity)`.
  Done: green; if the L1 fee differs from `GasPriceOracle`, a one-day investigation is recorded in design §14 before DD-23's 1 % fallback is used. The Makina deposit row lands in PR-56.

## 41. PR-41 · DS-3 · Runtime: pool view, routing bridge, reference prices

Branch `feat/ds-41-runtime-routing` · lane RT · requires PR-27, PR-36, PR-38, PR-39 · ≈2,600 lines · no fork proof · parallel: (41.1 ∥ 41.3) → 41.2 → 41.4 → 41.5. Owns `plan_v2.rs` during DS-3 (PR-34 owns `apply.rs`).

- [ ] 41.1 **Pool view.** Owns `crates/hpm-runtime/src/pool_view.rs` (new). In: §5.3.6; INV-DS-03. Deps: PR-36, PR-38.
  Tests: a snapshot whose block hash differs from the observation is `E6100`; the active tick window is hydrated. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(pool_view)'`.
  Done: `snapshot_at` seeded by `ProviderLibrary::venue_seeds`; fee caps from `venue_reads` at the same header passed to hydration as data.
- [ ] 41.2 **Routing bridge.** Owns `crates/hpm-runtime/src/route_bridge.rs` (new). In: §5.3.6; §5.5. Deps: 41.1, PR-39.
  Tests: `FlowOnly`, `Iterations`, `allowed_pools` from eligibility reads, single-pool-kind paths; answers mapped back to queries; venue pool kinds parsed with `PoolKindTag::from_slug` (an unknown slug is a configuration error naming the venue). Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(route_bridge)'`.
  Done: `build_route_request`, `to_route_answers`; `allowed_pools` comes only from `VenueFacts.eligible` (a pool not `Known(true)` is excluded); the expected output shown to the user is the simulated output (no quoter call). *(rev 4)* `build_route_request` sets `NettingMode::FlowOnly`, `SolveBudget::DETERMINISTIC`, `PathFamilies::Single` for command-batch venues, and `TokenDemand::min_amount_out = floor(reference_value(amount_in) · (10000 − max_price_deviation_bps) / 10000)` for both demand kinds (for `CoverDeficit`, `amount_in` is the spend ceiling); it supplies price hints or native pools for every output token, or those buckets carry with `GasUnpriced`; `to_route_answers` maps outcomes to `RouteQuery` ids through contributors and allocations, never by position (absent-token outcomes come last). Tests: a `CoverDeficit` 3 % below its reference is `Unroutable(PriceDeviation)`.
- [ ] 41.3 **Reference prices.** Owns `crates/hpm-runtime/src/pricing.rs` (new). In: §5.3.2; DD-20. Deps: PR-27.
  Tests: base currency `1/1`; venue-declared TWAP over `twap_window_secs` with at most two hops; a reverting TWAP read (too few observations) is `Unavailable`; otherwise `Unavailable` (`E6107`). Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(pricing)'`; `G-ADR025(crates/hpm-runtime/src/pricing.rs)`.
  Done: `reference_prices` (DD-20); no spot prices and no lending-oracle path on v2.
- [ ] 41.4 **Plan integration.** Owns `crates/hpm-runtime/src/plan_v2.rs`. In: §5.3.7; §2.1 steps 10 to 13; DD-21. Deps: 41.2, 41.3.
  Tests: covered by 41.5. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(plan_v2)'`.
  Done: pair splits (step 7b) from `hpm-protocols` CLMM math and reference prices into `RequestQuantity::{Pair, PairBucket}` before resolution; prepare → route → finish → bind swap groups.
- [ ] 41.5 **Tests.** Owns `crates/hpm-runtime/tests/plan_v2.rs` (routing cases). Deps: 41.4. Tests: a create from one asset over a synthetic snapshot yields swap, approvals and mint in order. Verify: as 41.4; `G-ADR025(crates/hpm-runtime/src/{pool_view,route_bridge,pricing}.rs)`. Done: green.

## 42. PR-42 · DS-3 · Receipts, bound import, CLI routing surface

Branch `feat/ds-42-receipts-import-cli` · lanes RT2 ∥ CLI · requires PR-40, PR-41 · ≈2,400 lines · no fork proof · parallel: (42.1 ∥ 42.3) → 42.2 → 42.4.

- [ ] 42.1 **Receipt rules at settlement.** Owns `crates/hpm-runtime/src/receipts.rs`, `crates/hpm-runtime/src/state/store.rs` (bound binding at settle). In: §5.3.5; §8.3. Deps: PR-40.
  Tests: a mint receipt settles into a bound binding with an empty operator scan from the mint block; surplus swap output is recorded as a `Residual` earmark for its bucket; a proceed above `u128` is `E6112`. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(receipts)'`.
  Done: `decode_receipt` delegates to `decode_logs`; lifts the PR-27 refusal of bound-identity creates.
- [ ] 42.2 **Bound import.** Owns `crates/hpm-runtime/src/import.rs`. In: §5.3.9. Deps: 42.1.
  Tests: a bound resource needs an id; owner check and refusals evaluated; an approved address or operator refuses the import (`E6113`) and the operator scan is stored in the binding; `--discover` only lists candidates. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(import)'`.
  Done: gauge-membership import for a staked NFT; lifts the PR-27 refusal of bound imports.
- [ ] 42.3 **CLI routing surface.** Owns `bins/hpm-cli/src/{lib.rs,commands/plan/v1.rs,commands/index.rs,commands/import.rs,render_plan.rs,render_dag.rs}`, `bins/hpm-cli/src/error.rs` (the `E4021` text that names `--compare-1inch`), `xtask/src/docs/cli.rs`, `apps/docs/docs/pages/guides/cli.mdx`. In: §5.12; §12 (swap flags, seeds); DD-15. Deps: PR-41.
  Tests: removed flags are clap errors; `hpm index` seeds from providers; replace and swap rows render. Verify: `cargo nextest run -p hpm-cli -p xtask --locked`; `G-DOCS`.
  Done: `--swap-in`, `--swap-out`, `--swap-amount`, `--compare-1inch`, `--one-inch-url`, `--one-inch-api-key-file`, `build_optional_route_request` and `build_default_chain_seeds` are gone; `benches/router_vs_1inch.rs` and `external_quote.rs` stay.
- [ ] 42.4 **Tests.** Owns `crates/hpm-runtime/tests/{receipts,import}.rs` (new), `bins/hpm-cli/tests/cli_integration.rs` (DS-3 cases). Deps: 42.2, 42.3. Verify: `cargo nextest run -p hpm-runtime -p hpm-cli --locked`. Done: green.

## 43. PR-43 · DS-3 exit · Aero CL fork proofs

Branch `feat/ds-43-ds3-exit` · lane PROOF · requires PR-42 · ≈1,500 lines · fork proof: `fork_ds3_aero_cl` · parallel: 43.1 → 43.2 → 43.3.

- [ ] 43.1 **CL fixtures.** Owns `crates/hpm-fork-proofs/src/aero_fixtures.rs` (new), `bins/hpm-cli/tests/fixtures/ds3/*.hcl` (new). In: §11.8 DS-3 row. Deps: PR-42.
  Tests: out-of-band mint and stake signed by the holder's own key outside `hpm`. Verify: `cargo nextest run -p hpm-fork-proofs --locked -E 'test(aero_fixtures)'`.
  Done: pool and gauge from the PR-10 pin rows.
- [ ] 43.2 **DS-3 exit proof.** Owns `bins/hpm-cli/tests/fork_ds3_aero_cl.rs` (new). In: plan §4 DS-3 exit; DD-07, DD-26. Deps: 43.1.
  Tests: a CL position from USDC alone (pair split, Metarouter swap of part into USDT, mint; stake in the next plan); an out-of-band staked NFT imported with its gauge-membership check; with `state.redb` deleted, a create of the same position is `E6104` (discovery) and `hpm import` restores it; re-plan empty; a range change gives replace; a kill while blocked on `apply.awaiting_depth` between the mint receipt and settlement writes the binding on restart; an increase goes through unstake, modify, restake and its emissions are recorded. Verify: `G-FORK(fork_ds3_aero_cl)`.
  Done: all pass.
- [ ] 43.3 **DS-3 exit ledger.** Owns `STATE.md`, `PLAN.md`, `plan/MILESTONES.md` (its `M7` row), `plan/BACKLOG.md` (its `BL-60x` rows), `docs/INDEX.md` (§12 status), `tasks.md` (ticks). Deps: 43.2. Verify: `cargo run --locked -p xtask -- docs check`; `G-SPEC`. Done: DS-3 exited.

---

## 44. PR-44 · DS-4 · Compound policy grammar, recipients, outflow caps

Branch `feat/ds-44-hcl-policy` · lane HCL · requires PR-38 · ≈2,000 lines · no fork proof · parallel: (44.1 ∥ 44.2 ∥ 44.3) → 44.4.

- [ ] 44.1 **`policy "compound"` and the `compound` block.** Owns `crates/hpm-hcl/src/v2/policy.rs` (new), `v2/mod.rs` (pass list), *(rev 5)* `v2/desired.rs` (hands each position's `compound` block to `policy.rs` and lifts its `E1212`; `v2/mod.rs` lifts the `policy` block's). In: §3.2 `Compound` and `Policy` semantics; DD-48; §5.1 "Hashes". Deps: PR-38.
  Tests: `E5030`, `E5033`–`E5037`, `E5040`, `E5044`, `E1204`; *(rev 5)* `E5023` and `E5032` per source, reported at that source's `compound` block, for both forms; `E5038` for two `compound` blocks on one position, a block with neither or both forms (`policy` beside `version`, `risk_mandate`, `trigger` or `distribute`; an empty block), a `policy` value that is not a `policy.<label>` reference or names another kind, and a bad `version`, each with its message (design §3.6 "Messages"); `E1003` for a missing `version` (named policy), `risk_mandate` or `trigger`; `E2002` for an unknown `policy.<label>` and a label that is not an identifier; `E2001` for one label used by two policies; `E5033` at a source's block for a destination on another chain (a Base source and a mainnet `position.mag7`-like target) and for `unmatched = "source"` on a source without `increase`; `E5036` for `as` off a source's chain; `E5023` with its related span at the mandate; `W5048` for a policy no position attaches, and none once one does; a revision-4 `scope` block is `E1001` with its help text; the reference and the inline form of the same body compile to equal legs, trigger and mandate; one policy referenced by two positions has both as `sources`; an inline policy is named `position.<name>.compound` and defaults `version` to `"1.0.0"`; a policy no position references compiles with empty `sources` and `W5048`; `by_origin` and `unmatched` stay `E1212` until PR-54 (as 51.2 and 54.1 say); `basis = "accrued"` and other trigger modes `E1212`; *(rev 5.1)* a recipient leg whose `as` is native is `E1212` (native payouts reserved, DD-27); a policy naming a `risk_mandate` label the strategy does not declare is `E2002` (the strategy has exactly one, DD-50, checked by 17.2). Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_policy)'`.
  Done: `CompiledPolicy` with `PolicyId` and `sources`, from both forms.
- [ ] 44.2 **Recipients and caps.** Owns `crates/hpm-hcl/src/v2/mandate.rs`, `crates/hpm-hcl/src/v2/recipient.rs` (new). In: §3.2 `Recipient`, `OutflowCap`; DD-27. Deps: PR-38.
  Tests: unlisted recipient `E5031`; no cap `E5035`; unresolved reference `E2102`; a lowercase or wrong-case recipient address is `E3013` (EIP-55 required, DD-44); *(rev 5.1)* a second cap for one recipient and asset, with another period, is `E2001`; two recipient names for one (chain, address) are `E2001`; a zero `period_secs` is `E5049`; a cap asset off the recipient's chain is `E3020`; a cap on a native asset is `E1212` (DD-27). Verify: as 44.1.
  Done: `MandateV2.recipients` and `outflow_caps` filled; *(rev 5.1)* through `MandateV2::new`, whose `MandateError` codes the compiler reports at the offending block; native caps refused before it.
- [ ] 44.3 **Estimate and valuation for CL.** Owns `crates/hpm-hcl/src/provider/estimate.rs` (new; `estimate` leaves `E1212`), `crates/hpm-hcl/src/provider/mod.rs` (one appended `mod` line), `protocols/aero/provider.hcl` (`cl_position` estimate and valuation), `protocols/manifest.toml`. In: §3.3 `Estimate`, `Valuation`; §9.5. Deps: PR-38.
  Tests: canned observation yields estimates and holdings. Verify: `cargo run --locked -p xtask -- protocols pin --check && cargo nextest run -p hpm-hcl --locked`.
  Done: `ResourceObservation.estimates` and `valuation` filled for CL.
- [ ] 44.4 **Tests.** Owns `crates/hpm-hcl/tests/desired_v2_policy.rs` (new). Deps: 44.1 to 44.3. Verify: as 44.1; `G-DOCS`. Done: every policy code positive and negative; *(rev 5)* both `compound` forms, and one policy shared by several positions.

## 45. PR-45 · DS-4 · Flow policy: threshold, distribution, transfers

Branch `feat/ds-45-flow-policy` · lane FLOW · requires PR-39, PR-08 (develops in parallel with PR-44 on model types) · ≈2,600 lines · no fork proof · parallel: (45.1 ∥ 45.2) → 45.3 → 45.4 → 45.5.

- [ ] 45.1 **Threshold.** Owns `crates/hpm-flow/src/policy/{mod,threshold}.rs` (new). In: §5.4.2 "Threshold"; DD-08. Deps: PR-39.
  Tests: boundary proptests against the kernel; two rounds counted on an EOA; `min_interval_secs`; unpriced estimate tokens count zero; *(rev 4)* nothing is due at `accrued = 0`, even at zero cost; *(rev 5)* the sources of one shared policy are decided one by one at a common `n_due`, and the due harvests of every source of every policy on a chain land in the same round; `n_due` is the fixed point of design §5.4.2 (a case where three candidates are due at `n_due = 3` but none would be at `n_due = 1`, and a case where dropping one candidate drops another), per chain, with `⌈swap_batch_gas[c] / n_due⌉`; *(rev 5.1)* a source whose harvest is blocked (an approved operator, `E6113`; a pending record, `E6106`) is not a candidate: with rewards worth 40, an individual cost of 1 and a batch cost of 2, a lone eligible source beside a blocked one is tested at `n_due = 1` (cost 3, above a 5 % fee drag) and is not due. Verify: `cargo nextest run -p hpm-flow --locked -E 'binary(policy_tests)'`.
  Done: `CostModel` (*(rev 5)* `swap_batch_gas` per chain); harvest requests; *(rev 4)* the due rule includes `accrued > 0` (design §5.4.2).
- [ ] 45.2 **Distribution without `by_origin`.** Owns `crates/hpm-flow/src/policy/distribute.rs` (new). In: §5.4.2 steps 2 to 4; DD-10, DD-27. Deps: PR-39.
  Tests: canonical order for `source`, position, recipient, `hold`, `equal` and explicit weights; dust carries (`W6111`); outflow-cap window from `ChainObservation.outflows` (on-chain logs); *(rev 5)* two inline policies paying the same recipient and asset count each other's admitted transfers, so the second bucket carries (`E6103`) once the cap would be passed; *(rev 5.1)* a recipient bucket whose `outflows` entry is absent carries (`E6001`), and a native bucket on a leg without `as` carries (`E6103`, no cap); a due harvest on one chain opens no round on another, so the policy's residuals there carry; `verify_round_conservation` on every bucket round; policy rounds (DD-39): no bucket without an opener, `Residual` earmarks ride only in an opened round, so a re-plan after a successful compounding round is empty; a pair destination gives a `PairBucket` request. Verify: as 45.1.
  Done: buckets, leg requests, `TransferIntent`s; the `LegWeights::ByOrigin` arm returns a typed blocked outcome (`E1212`), unreachable because the compiler still rejects `by_origin` until PR-54.
- [ ] 45.3 **Policy entry and rounds.** Owns `crates/hpm-flow/src/policy/mod.rs` (`evaluate_policies`), `intent/rounds.rs`. In: §5.4.2 seam; DD-07. Deps: 45.1, 45.2.
  Tests: discovered yields on an EOA push consumers to `NextRound(AwaitsUnenforcedProceeds)`; unsettled inputs to `AwaitsSettlement`; with `projected` input on an atomic holder, `BucketInput::Projected` buckets are formed at the haircut amounts; changed legs emit `ResplitEarmarks`, a removed policy or source emits `ReleaseEarmarks` (`W6114`), *(rev 5)* and so does a source that now attaches another policy (a switch between the inline and the reference form included); in a policy with three sources, one detached source releases only its own earmarks (`SourceRemoved { source }`) and the other two stay Spendable; two sources detached in one plan give two ops, ordered by (policy, source), and a different intent id from either alone; a deleted inline block gives `PolicyRemoved`; an earmark both re-split and released is only released; `last_harvest` survives a switch of policy; `now` is the pinned block's timestamp. Verify: as 45.1.
  Done: `evaluate_policies(…, projected)` and `PolicyOutcome` with `state_ops`.
- [ ] 45.4 **Claim scope and id commitments.** Owns `crates/hpm-flow/src/{passes/pooling.rs,dag.rs (GaugeClaim scope),intent/id.rs}`. In: §5.4.5 (claim pooling); §5.4.4. Deps: 45.3.
  Tests: claims for distinct token ids through one contract never merge; a recipient address or cap change changes the intent id; *(rev 5)* so does the source of a `ReleaseEarmarks` op. Verify: as 45.1.
  Done: `ClaimScope::{Account, Token(U256)}`.
- [ ] 45.5 **Tests.** Owns `crates/hpm-flow/tests/policy_tests.rs` (new). Deps: 45.4. Verify: as 45.1; `G-ADR025(crates/hpm-flow/src/policy/*.rs)`. Done: green.

## 46. PR-46 · DS-4 · Runtime: earmarks, cost model, harvest preview, ledger classification

Branch `feat/ds-46-runtime-policy` · lane RT · requires PR-42, PR-44, PR-45 · ≈2,400 lines · no fork proof · parallel: (46.1 ∥ 46.2) → 46.3 → (46.4 ∥ 46.5).

- [ ] 46.1 **Earmarks.** Owns `crates/hpm-runtime/src/state/store.rs` (earmark writes), `crates/hpm-runtime/src/receipts.rs` (proceeds to legs). In: §5.4.2 step 1; §8.4; DD-12, DD-32, DD-39. Deps: PR-42.
  Tests: proceeds split by leg shares with the remainder to the last leg, keyed by policy name with the splitting `PolicyId` and the origin's assets; `Unsettled` → `Spendable` at depth; reserve, spend, release per `RunId`, `Exhausted`; re-split and release keep conservation; on an atomic holder, projected spends are matched to the receipt by (source, origin, asset) and the excess becomes `Residual` earmarks; reorg drops an unsettled earmark; *(rev 5.1)* swap surplus of a bucket fed by two sources' earmarks is split over the swapped inputs (input assets by the swaps' `min_out`, then sources by input amount, remainder to the last source in `ResourceAddress` order), each part a `Residual` earmark of its source locked to the bucket's destination, with distinct `part`s; native inputs wrapped by the `wrap` leg count with the wrapped token's inputs (design §5.3.5). Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(earmark)'`.
  Done: conservation checked on every write.
- [ ] 46.2 **Cost model.** Owns `crates/hpm-runtime/src/cost.rs` (new), *(rev 5.1)* `crates/hpm-runtime/src/observe/outflows.rs` (new; one appended `mod` line in `observe/mod.rs`). In: §5.4.2 `CostModel`; DD-28; *(rev 5.1)* §5.2 (window start), §5.3.1 "Outflow totals", DD-27. Deps: PR-42.
  Tests: base fee, priority fee, Base L1 fee from the `L1Block` predeploy, gas hints, simulated gas; *(rev 5)* the swap-batch gas per chain; *(rev 5.1)* with a scripted RPC: the window starts at the block after `resolve_block_by_timestamp(t − period_secs)`, the total sums the token's `Transfer(holder, recipient)` logs from there to the pinned block (transfers just outside the window excluded), and a failed log read or an overflowing sum leaves the entry absent. Verify: `cargo nextest run -p hpm-runtime --locked -E 'test(cost) | test(outflows)'`.
  Done: `CostModel` built from observation; *(rev 5.1)* `ChainObservation.outflows` filled for every cap of the plan mandate.
- [ ] 46.3 **Policy step and harvest preview.** Owns `crates/hpm-runtime/src/plan_v2.rs`. In: §5.3.7 (loop b; atomic preview). Deps: 46.1, 46.2, PR-44, PR-45.
  Tests: covered by 46.5. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(plan_v2)'`.
  Done: loops (b) and (c) run at most once each, *(rev 5.1)* and loop (d) once per due harvest that resolution, binding or simulation removes (re-run from step 7 without that source, design §5.3.7); on a Safe, the preview's proceeds less the haircut become `BucketInput::Projected` inputs (DD-32); on an EOA, harvests end the round; lifts the PR-27 refusal of `policy` blocks *(rev 5)* and inline `compound` blocks.
- [ ] 46.4 **Ledger classification (A3).** Owns `crates/hpm-runtime/src/runtime.rs` (ledger population, `:1862-2030`). In: §5.7 A3. Deps: 46.1, PR-09.
  Tests: earmark-backed inflows are claims (lot id `txhash:logIndex`, idempotent); recipient transfers are distributions; managed-to-managed transfers are internal; *(rev 4)* a distribution of an earmark on a FIFO ledger with an older lot of the same asset relieves the earmark's lot. Verify: `cargo nextest run -p hpm-runtime -p hpm-accounting --locked`.
  Done: no memo parsing; *(rev 4)* distributions and transfers of earmarked proceeds pass the earmark's lot id as `specific_lot_id` (design §5.7 A3); *(rev 5.1)* after a transfer the lot is found with `LotLedger::open_lot_of(position, asset, acquisition_seq)`, because a slice rejoins its lot where the rest of it still is and is named `<transfer_id>/<txhash:logIndex>` only when its lot left the source entirely.
- [ ] 46.5 **Tests.** Owns `crates/hpm-runtime/tests/{earmarks,plan_v2_policy}.rs` (new). Deps: 46.3. Tests: below threshold → no harvest; above → harvest; Harvest earmarks open a round and form buckets; Residual earmarks alone give an empty plan; a Safe plan spends projected proceeds once (loop (c)); *(rev 5.1)* a due harvest that binding blocks re-runs the policy step without it and the other due harvests are re-tested at the smaller `n_due` (loop (d)); detach after a pooled swap: two stakes share a policy, a position-leg bucket swaps both stakes' USDC earmarks (6 and 4 USDC) and settles 10 units of surplus split 6 / 4 by input, then one stake drops its `compound` line and the next plan releases exactly its 4 units (`SourceRemoved`, `W6114`) while the other stake's 6 stay locked to the destination. Verify: as 46.3; `G-ADR025(crates/hpm-runtime/src/cost.rs)`. Done: green.

## 47. PR-47 · DS-4 · Lowering and simulation for harvest rounds and transfers

Branch `feat/ds-47-harvest-lowering-sim` · lanes LOW ∥ SIM · requires PR-40, PR-32, PR-45 · ≈1,600 lines · no fork proof · parallel: 47.1 ∥ 47.2 → 47.3.

- [ ] 47.1 **Transfers and guard-batch credits.** Owns `crates/hpm-lowering/src/{enforcement,eoa,safe}.rs` (transfer and credit parts). In: §6.1 recipient row; §6.2 "distribute" row; DD-18. Deps: PR-45.
  Tests: transfers are exact (`NativeArg` recipient equals the holder or a mandate-listed recipient; *(rev 5.1)* ERC-20 only, because native payouts are refused at compile time, DD-27); a Safe harvest → swap → add batch opens with the snapshot and ends with floors, snapshot max spends and zero allowances, and its `wrap` leg may spend same-batch native proceeds (`projected_native`); `E7101` on an EOA. Verify: `cargo nextest run -p hpm-lowering --locked`.
  Done: no new guard check (DD-19).
- [ ] 47.2 **Harvest proceeds in simulation (SIM-12).** Owns `crates/hpm-sim/src/{proceeds,guards}.rs`, `pipeline/certificate.rs`. In: §5.9 "Proceeds". Deps: PR-40.
  Tests: native value from rule emitters counted; a non-holder claim recipient blocks (`E7105`); predicted proceeds in the report digest as informational fields. Verify: `cargo nextest run -p hpm-sim --locked`.
  Done: threshold inputs available to the runtime.
- [ ] 47.3 **Tests.** Owns `crates/hpm-lowering/tests/lowering_safe.rs` (harvest batch golden), `crates/hpm-sim/tests/proceeds.rs` (harvest cases). Deps: 47.1, 47.2. Verify: `cargo nextest run -p hpm-lowering -p hpm-sim --locked`. Done: green.

## 48. PR-48 · DS-4 · Remove the compound builtins; examples 02 and 03; policy rendering

Branch `feat/ds-48-builtins-examples-cli` · lanes HCL ∥ CLI · requires PR-46, PR-47 · ≈2,000 lines removed, ≈1,200 added · no fork proof · parallel: (48.1 ∥ 48.3) → 48.2.

- [ ] 48.1 **Delete the compound builtins.** Owns `crates/hpm-hcl/src/{eval.rs,lib.rs}`, `crates/hpm-hcl/tests/compound_builtins.rs` (deleted), `crates/hpm-kernel/tests/` (ported properties), `xtask/src/docs/hcl.rs`, and every user: `apps/docs/docs/pages/guides/hcl.mdx` (`:30-51`, a compiled fence), `apps/docs/docs/pages/guides/protocols.mdx` (`:54-56`). In: §5.1 "DS-4 deletion"; §12. Deps: PR-46.
  Tests: conservation properties ported to kernel proptests. Verify: `cargo nextest run -p hpm-hcl -p hpm-kernel -p xtask --locked`; `G-DOCS`.
  Done: `compound_apy_bps`, `optimal_compound_cadence`, `plan_compound_sweep` and helpers gone (`u256_isqrt` kept).
- [ ] 48.2 **Examples 02 and 03.** Owns `examples/02-aerodrome-cl-autocompound.hcl`, `examples/03-*.hcl`, `apps/docs/docs/snippets/golden/plan-03-dag.txt` (regenerated), `bins/hpm-cli/tests/cli_integration.rs` (the example-02 builtin assertions at `:1704`), `examples/README.md` (`:14`), `README.md` (`:98`), `apps/docs/docs/pages/guides/cli.mdx` (`:180`; the `--var` uses of example 02). In: plan §3.1; DD-24. Deps: 48.1.
  Tests: example 02 v2 compiles (about 35 lines, no actions, post-merger pool and gauge from the PR-10 pin rows; *(rev 5)* its policy is an inline `compound` block, design §3.2); example 03 drops its compound locals and stays v1. Verify: `cargo nextest run -p hpm-cli --locked -E 'binary(cli_integration)'`; `G-DOCS`.
  Done: no held-out address in either file.
- [ ] 48.3 **Policy rendering.** Owns `bins/hpm-cli/src/{render_plan.rs,commands/state.rs,commands/apply.rs}`, `xtask/src/docs/cli.rs` (goldens). In: §5.12 row markers and labels. Deps: PR-46.
  Tests: "no changes", policy-due, earmark, `next` and distribute rows with full recipient addresses; EOA two-round text; *(rev 5)* a `W6114` row for `SourceRemoved` reads "no longer attached to policy <name>" when the source position still exists. Verify: `cargo nextest run -p hpm-cli --locked`; `G-DOCS`.
  Done: goldens from synthetic artefacts only.

## 49. PR-49 · DS-4 exit · Compounding fork proofs (north star)

Branch `feat/ds-49-ds4-exit` · lane PROOF · requires PR-48, PR-34 · ≈1,700 lines · fork proofs: `fork_ds4_compound`, `fork_ds4_recipient` · parallel: 49.1 ∥ 49.2 → 49.3.

- [ ] 49.1 **Example 02 under EOA and Safe.** Owns `bins/hpm-cli/tests/fork_ds4_compound.rs` (new). In: plan §4 DS-4 exit; §11.8 DS-4 row; ADR-003 C5 (policy threshold). Deps: PR-48, PR-34.
  Tests: below the threshold "no changes"; one `ChainClock::advance` sized by PR-10 with `ThresholdCrossed` evidence and *(rev 4)* `max_secs` from task 10.4's measurement, refused above it (ADR-003 C5 (c)) (the staked position's emissions accrue per second; trading fees go to voters, so swaps cannot lift them); EOA: harvest round, then swap-and-add round, a kill while blocked between the rounds loses nothing; Safe: one guarded batch spending projected emissions, excess earmarked `Residual`; final re-plan empty on both; per-token conservation; *(rev 4)* the ledger's end NAV equals an independent valuation of the position at the same block (a fresh ledger's PnL identity cannot catch a wrong mark, design §5.7). Verify: `G-FORK(fork_ds4_compound)`.
  Done: all pass.
- [ ] 49.2 **Recipient leg.** Owns `bins/hpm-cli/tests/fixtures/ds4/recipient-leg.hcl` (new), `bins/hpm-cli/tests/fork_ds4_recipient.rs` (new). In: plan §11.1. Deps: PR-48.
  Tests: a 10 % leg to `recipient.savings` (EIP-55 address) with an `outflow_cap` sends exactly its share; the plan prints the full address; a first transfer needs `--accept-recipient` (`E8108` without it); dropping the recipient from the mandate is `E5031`. Verify: `G-FORK(fork_ds4_recipient)`.
  Done: pass.
- [ ] 49.3 **DS-4 exit ledger.** Owns `STATE.md`, `PLAN.md`, `docs/adr/027-*.md` (status), `plan/MILESTONES.md` (its `M7` row), `plan/BACKLOG.md` (its `BL-60x` rows), `docs/INDEX.md` (§12 status), `tasks.md` (ticks). Deps: 49.1, 49.2. Verify: `cargo run --locked -p xtask -- docs check`; `G-SPEC`. Done: DS-4 exited.

---

## 50. PR-50 · DS-4b · Weights, term, drift, gates and ve builtins

Branch `feat/ds-50-hcl-weights-term` · lane HCL2 · requires PR-18, PR-08, PR-09 (startable once DS-1's HCL lands) · ≈2,200 lines · no fork proof · parallel: (50.1 ∥ 50.2) → 50.3 → 50.4.

- [ ] 50.1 **Weights attribute.** Owns `crates/hpm-hcl/src/provider/schema.rs` (weights), `crates/hpm-hcl/src/v2/desired.rs` (weights values). In: §3.2; §3.6; DD-04. Deps: PR-18.
  Tests: list-of-objects form keyed by the schema key; `E5040`–`E5043`, `E5041`; example 04's share vectors pass; *(rev 5)* a raw-address key, lowercase or EIP-55 (a wrong mixed-case checksum is `E3013`); a key that names an object stays `E1212` until PR-51 resolves object references (the `E1212` comes from `eval.rs::resolve_dotted_reference`, which 51.1 owns, so `desired.rs` never carries it). Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_weights)'`.
  Done: `AttrValue::Weights(WeightMap)`; *(rev 5)* a weights spec accepts `object_kind`, and a key is an address literal or, when the spec declares `object_kind`, an object of that kind standing for its `address` (DD-49): `desired.rs` maps a resolved object key to its address and applies `E3107` (another kind or module) and `E5042`, so PR-51 only has to resolve the reference.
- [ ] 50.2 **Term, drift and gates.** Owns `crates/hpm-hcl/src/provider/drift.rs` (new; `drift`, `gate`), `crates/hpm-hcl/src/provider/mod.rs` (one appended `mod` line), `crates/hpm-hcl/src/resolve.rs` (gates). In: §3.3 `Drift`, `Gate`. Deps: PR-18.
  Tests: `term` values `max`, `permanent`, weeks; `CustomDrift` due and blocked; a gate in the future is `Deferred { earliest }`. Verify: as 50.1.
  Done: these blocks leave `E1212`.
- [ ] 50.3 **Kernel-backed builtins.** Owns `crates/hpm-hcl/src/recipe/builtins.rs`, `crates/hpm-hcl/src/bind.rs` (strict-ascending check). In: §3.4 builtin table; DD-11. Deps: 50.1, PR-08, PR-09.
  Tests: `weights_to_amounts` (zero share after flooring is `E5047`), `weights_observed`, `week_floor`, `ve_extension_weeks`, `ve_end_for_weeks`, `term_weeks`; a non-ascending encoded gauge list is refused. Verify: `cargo nextest run -p hpm-hcl --locked -E 'test(recipe::builtins)'`.
  Done: builtins call `hpm-kernel` only.
- [ ] 50.4 **Tests.** Owns `crates/hpm-hcl/tests/{desired_v2_weights,sessions_v2_weights}.rs` (new). Deps: 50.2, 50.3. Verify: `cargo nextest run -p hpm-hcl --locked`; `G-DOCS`. Done: green.

## 51. PR-51 · DS-4b · Objects, `for_each` and deferred settle

Branch `feat/ds-51-hcl-objects-foreach` · lane HCL2 · stack base PR-50, requires PR-44 · ≈2,400 lines · no fork proof · parallel: 51.1 ∥ 51.2 → 51.3 → 51.4 → 51.5.

- [ ] 51.1 **Exported objects.** Owns `crates/hpm-hcl/src/provider/object.rs` (new), `crates/hpm-hcl/src/eval.rs` (`resolve_dotted_reference`), `template.rs`. In: §3.3 `Object`; §3.2 `ObjectRef`, *(rev 5)* `WeightEntry`; DD-49. Deps: PR-50.
  Tests: `<alias>.<kind>.<name>` resolves; a missing object is `E2101`; *(rev 5)* a weights key that names an object of the schema's `object_kind` compiles to the object's `address`, another kind or module is `E3107` (as is an `object` attribute given another kind, with the expected kind in the message), and a named key plus the same address as a raw key is `E5042`; an unknown `aero.pool.<name>` names the reversed pair's published pool if there is one. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(provider_v2)'`.
  Done: `object` attribute type and *(rev 5)* object weights keys leave `E1212`, lifted in `resolve_dotted_reference` only (51.1 does not edit `v2/desired.rs`, which 51.2 owns).
- [ ] 51.2 **`for_each` on `position`.** Owns `crates/hpm-hcl/src/v2/desired.rs` (instances), `v2/policy.rs` (position sets as `distribute.to`; *(rev 5)* a `compound` block on a `for_each` block; `by_origin` and `unmatched` stay `E1212` until PR-54). In: §3.2 `for_each`, `compound`. Deps: PR-50, PR-44.
  Tests: map and list forms; key rules and the 256 limit (`E2103`); unknown key `E2104`; `position.x` as a set in `distribute.to`; *(rev 5)* `compound { policy = policy.p }` on a `for_each` block makes every instance a source of `p`; an inline `compound` on it compiles to one policy `position.<name>.compound` whose sources are all instances; `each` inside `compound` is `E2002` (not in scope), reported before the form check. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(desired_v2_foreach)'`.
  Done: instances `position.<name>["<key>"]`.
- [ ] 51.3 **Fan-out in reads, preconditions and read-backs.** Owns `crates/hpm-hcl/src/{observe,resolve,bind}.rs` (fan-out). In: §3.5; §9.4 observe block. Deps: 51.1.
  Tests: keyed results; run-time cap 256 (`E2112`); observe-level `vars` with comprehensions; *(rev 5)* every weights key equal to the `address` of an object of the attribute's `object_kind` gets one `ReadKind::Code` read at the pinned block, checked against the manifest pin of the contract the object names (`ProviderLibrary`'s address-to-contract map), and a mismatch makes the attribute `Unavailable(CodePin)`, which blocks the `update` of that attribute (`E6101`) *(rev 5.1)* and, through 54.2, the actions whose `followed_by` names it; *(rev 5.1)* the key's read is paired with a `ReadKind::Code` of the implementation its manifest entry clones, at the same block; a raw key gets no code read (design §5.1 step 3). Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(sessions_v2_foreach)'`.
  Done: `for_each` on reads leaves `E1212`.
- [ ] 51.4 **Deferred `settle`.** Owns `crates/hpm-hcl/src/provider/settle.rs` (new; `settle`, `pending.*`), `crates/hpm-hcl/src/provider/mod.rs` (one appended `mod` line). In: §3.3 `Settle`; §3.4 roots. Deps: 51.3.
  Tests: `pending.id` only in `settle`; a deferred action produces a `DeferredRequest` pending kind. Verify: as 51.3.
  Done: `completion = "deferred"` supported.
- [ ] 51.5 **Tests.** Owns `crates/hpm-hcl/tests/{desired_v2_foreach,sessions_v2_foreach}.rs` (new). Deps: 51.4. Verify: `cargo nextest run -p hpm-hcl --locked`; `G-DOCS`. Done: green.

## 52. PR-52 · DS-4b · Provider `aero.stake`

Branch `feat/ds-52-provider-aero-stake` · lane HCL · requires PR-51, PR-44, PR-38 · ≈1,400 lines · fork proof: `manifest_live_pins` (*(rev 5)* rerun for the pool pins, locally per O2) · parallel: 52.1 → 52.2.

- [ ] 52.1 **`stake` resource and named pools.** Owns `protocols/aero/provider.hcl` (stake; *(rev 5)* the `contract "pool_<name>"` and `object "pool"` blocks), `protocols/manifest.toml`, *(rev 5)* `contracts/manifest.{toml,json}` (the pools of Appendix A.7 as `aero_pool_<name>_base`, `proxy_kind = "Eip1167Clone"` of `cl_pool_impl`, read at block 64 184 800; this PR is the contracts manifest's owner in DS-4b, design §13.2 rule 3), generated catalogs (regenerated). In: §9.3 "Named pools", §9.4 (and its facts table, "Pool keys"); Appendix A.7; plan §11.2; PR-10 evidence; DD-40, DD-45, DD-46, DD-49. Deps: PR-51.
  Tests: covered by 52.2. Verify: `cargo run --locked -p xtask -- protocols pin --check && cargo run --locked -p xtask -- verify-protocols && cargo run --locked -p xtask -- verify-contracts`; *(rev 5)* `G-FORK(manifest_live_pins)` (data-driven, so the new pins are covered); `G-UI`.
  Done: exactly §9.4, including `discover` and expression reversibility on every action, and *(rev 5)* `allocation` with `object_kind = "pool"`; no provider precondition for approvals (the engine custody check covers them); MAXTIME constant cites the escrow codehash and PR-10's `W*`; *(rev 5)* eleven named pools exactly as Appendix A.7 (*(rev 5.1)* less any row the fallback marks *raw address*), each name checked against the pool's `token0()`, `token1()`, their `symbol()` and `tickSpacing()` at the pin block (design §9.3 naming rule); a row whose code is not the CL clone follows the A.7 fallback (published only with a pin for the implementation it clones, else reported for PR-53 to give by address; *(rev 5.1)* the row stays in A.7, marked *raw address*).
- [ ] 52.2 **Stake session tests.** Owns `crates/hpm-hcl/tests/sessions_v2_stake.rs` (new). Deps: 52.1.
  Tests: canned reads (from PR-10 evidence, synthetic holder): `present`; weights state from booked, idle and foreign amounts; term drift due and blocked; cooldown gate deferred with `lastAllocated + cooldown`; every allocation precondition; `allocate` calldata with exact amounts in ascending gauge order; claim parameters with the holder as recipient; `yields_discovered` (`native_if`, program lookup); `discover` returns non-empty unallocated or same-gauge stakes only; `update "term"` evaluates to `LockedUntil(new end)`; import refusals (empty, other chains, relay-owned); *(rev 5)* a named pool and the same pool given by raw address produce the same reads, preconditions and calldata; a named pool whose code differs from its pin blocks the allocation (`E6101`); *(rev 5.1)* so does a named pool whose code is the expected clone while `cl_pool_impl` fails its pin; a raw address with no gauge blocks it (`E6103`, the reason names the pool). Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(sessions_v2_stake)'`.
  Done: green.

## 53. PR-53 · DS-4b · Provider `makina` on Base and example 04

Branch `feat/ds-53-provider-makina-ex04` · lane HCL · requires PR-51, PR-52, PR-11, *(rev 5)* PR-54 (example 04 uses `by_origin` and `unmatched`, `E1212` until PR-54) · ≈1,600 lines · no fork proof · parallel: 53.1 → (53.2 ∥ 53.3).

- [ ] 53.1 **`machine_position` and seven objects.** Owns `protocols/makina/provider.hcl` (new, 3.0.0; the v1 `protocol.hcl` and `archetypes/makina_machine.hcl` stay byte-identical, DD-33), `protocols/manifest.toml`. In: §9.6; Appendix A.5. Deps: PR-51, PR-11.
  Tests: covered by 53.3. Verify: `cargo run --locked -p xtask -- protocols pin --check && cargo run --locked -p xtask -- verify-protocols`.
  Done: exactly §9.6; legal-eligibility note in the `protocol` block.
- [ ] 53.2 **Promote example 04.** Owns `examples/desired-state/04-saero-revenue-split.hcl` (header, module sources and hashes, `# hpm:import <address> <stake id>` marker lines, last paragraph), `examples/README.md` (entry without address), `crates/hpm-hcl/tests/desired_v2_example04.rs` (new). In: §10.1; §12 (stale B20 paragraph). Deps: 53.1, PR-52.
  Tests: the test reads example 04 from disk and compiles it to 10 resources and one policy, *(rev 5)* whose `sources` are the three stakes, each allocation key a named `aero.pool.*` object (or a raw address for a pool the A.7 fallback marks *raw address*); no address or stake id is embedded in the test. Verify: `cargo run --locked -p hpm-cli -- check --strict examples/desired-state/04-saero-revenue-split.hcl && cargo run --locked -p xtask -- check-heldout && cargo nextest run -p hpm-hcl --locked`.
  Done: header no longer says "does NOT compile"; module sources point at the `provider.hcl` files; `sha256` values pinned by `protocols pin`; the import hints are strict marker lines that the PR-56 parser reads.
- [ ] 53.3 **Machine session tests.** Owns `crates/hpm-hcl/tests/machine_v2.rs` (new). Deps: 53.1.
  Tests: whitelist, sanctions, recovery and cap preconditions with reasons; `min_shares` from the quote; deferred decrease declared with its `settle`; B20 accounting token pinned by `precompile("b20")`. Verify: `cargo nextest run -p hpm-hcl --locked -E 'binary(machine_v2)'`.
  Done: green.

## 54. PR-54 · DS-4b · Flow: by-origin distribution, deferral groups, unmanage

Branch `feat/ds-54-flow-by-origin` · lane FLOW · requires PR-45, PR-51 · ≈1,800 lines · no fork proof · parallel: 54.1 ∥ 54.2 → 54.3.

- [ ] 54.1 **By origin and unmatched.** Owns `crates/hpm-flow/src/policy/distribute.rs` (by-origin arm), `crates/hpm-hcl/src/v2/policy.rs` (lifts the `by_origin` and `unmatched` `E1212`), `crates/hpm-hcl/tests/desired_v2_by_origin.rs` (new). In: §5.4.2 step 2; D3; DD-09. Deps: PR-45, PR-51.
  Tests: `M(o)` from the earmark's `origin_assets` and each member's observed `absorbs`; *(rev 5.1)* `by_origin` over a set with a member whose resource absorbs a pair (`funding = clmm_pair`) is `E5034`, naming the member; *(rev 5)* in a policy shared by three stakes each earmark is matched by its own source's origin; for a single source the inline and the reference form of the same body give the same buckets; in a shared policy a source whose revenue matches no member has it spread by the other sources' matched value, while as inline copies the same revenue carries (`W6111`); `unmatched = "source"` without a `"source"` leg forms a per-source bucket; matched amounts split equally in ascending order; `pro_rata` by base-currency value; any unavailable price carries all unmatched revenue (`E6107`, `W6111`); `source` and `hold`; unfed members `W6110`. Verify: `cargo nextest run -p hpm-flow --locked -E 'binary(policy_tests)'`.
  Done: example 04's shape (synthetic addresses) feeds exactly the three matching vaults.
- [ ] 54.2 **Deferral groups and unmanage.** Owns `crates/hpm-flow/src/intent/{mod,rounds}.rs`. In: §5.4.3 "Status"; §3.3 `followed_by`. Deps: PR-45.
  Tests: increase, term and allocation of one stake plus the bucket feeding the increase defer together; *(rev 5.1)* when the stake's allocation is `Unavailable(CodePin)`, its policy increase and its term extension are `Blocked(E6101)` and the bucket feeding the increase carries with `E6101`, while a blocked increase (inventory) leaves a plain allocation re-weight planned; a blocked vault never blocks a sibling; removing a stake gives `Unmanage { ends_at }` (lifecycle row from PR-21) with its end date; reversibility labels in `IntentView`. Verify: `cargo nextest run -p hpm-flow --locked`.
  Done: green.
- [ ] 54.3 **Tests.** Owns `crates/hpm-flow/tests/policy_tests.rs` (by-origin cases). Deps: 54.1, 54.2. Verify: as 54.1; `G-ADR025(crates/hpm-flow/src/policy/distribute.rs)`. Done: conservation proptests green.

## 55. PR-55 · DS-4b · Runtime fan-out, read-backs, B20 identity and previews

Branch `feat/ds-55-runtime-sim-ds4b` · lanes RT ∥ SIM · requires PR-46, PR-51, PR-11, PR-26 · ≈2,700 lines · no fork proof · parallel: (55.1 ∥ 55.2) → (55.3 ∥ 55.5) → 55.4.

- [ ] 55.1 **Runtime for example 04.** Owns `crates/hpm-runtime/src/{observe/executor.rs,receipts.rs,apply.rs (read-back reporting; *(rev 5.1)* the gate of a `followed_by` group),import.rs (refusal surfacing)}`, `crates/hpm-accounting/src/ledger.rs` (A4). In: §5.3.1, §5.3.5, §5.3.8; §5.7 A4; §9.3 (native proceeds through the `wrap` venue); DD-45 (operator scans over the escrow from its `first_block`). Deps: PR-46, PR-51.
  Tests: run-time fan-out bound; `precompile("b20")` pins commit the active Base upgrade; `ClaimFees` origin is the manager's pool; native proceeds wrapped before routing; a read-back mismatch is reported as drift (`E7104`); `E6108` refusals surfaced; vault-leg and stake-increase basis moves; *(rev 4)* a vault deposit moves basis across assets (reward tokens in, shares out) through a destination leg `{ to_asset, to_quantity }` on the transfer, or an equivalent convert-basis operation (design §5.7 A4); *(rev 5.1)* that conversion opens one lot named `<transfer_id>` with a fresh `AcquisitionSeq`, the transfer's timestamp and `to_quantity`, and realises no PnL; on an EOA, a named pool whose pin fails between plan and gate stops the stake's `increase` at its gate, before the `allocate` (design §7.3 step 4). Verify: `cargo nextest run -p hpm-runtime -p hpm-accounting --locked`.
  Done: green.
- [ ] 55.2 **B20 identity and previews (SIM-14, SIM-15).** Owns `crates/hpm-sim/src/{guards.rs,pipeline/prestate.rs,chain_rules.rs,sequence.rs,pipeline/request.rs}`, `crates/hpm-lowering/src/{eoa,safe}.rs` (native value from inventory). In: §5.9 "Code identity"; §6.1 B20 note. Deps: PR-26, PR-11.
  Tests: `NativePrecompile` identity for a `0xef` B20 token; Base precompile addresses are not `E3031`; a window crossing the next scheduled upgrade is `E7103`; `Preview { at_timestamp }` evaluates a cooldown after its end. Verify: `cargo nextest run -p hpm-sim -p hpm-lowering --locked`.
  Done: B20 steps are certified in-process (D4).
- [ ] 55.3 **Closed vault gate.** Owns `crates/hpm-runtime/tests/closed_vault_gate.rs` (new). In: §11.8 "Closed vault gate". Deps: 55.1.
  Tests: on the full plan pipeline with canned reads: whitelist on and holder unlisted, sanctioned, cap full, recovery mode → only that vault's deposit is `blocked` with its reason (`E6103`) and its bucket carries; the other vaults proceed. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(closed_vault_gate)'`.
  Done: proves the plan's "a closed gate blocks only that vault" without impersonation.
- [ ] 55.4 **Tests.** Owns `crates/hpm-runtime/tests/plan_v2.rs` (fan-out cases), `crates/hpm-sim/tests/b20_identity.rs` (new). Deps: 55.2, 55.3, 55.5. Verify: `cargo nextest run -p hpm-runtime -p hpm-sim --locked`. Done: green.
- [ ] 55.5 **Deferred completion.** Owns `crates/hpm-runtime/src/plan_v2.rs` (deferred steps), `crates/hpm-runtime/tests/deferred.rs` (new). In: §3.3 `Settle`; §4.2 `PendingKind::DeferredRequest`; §6.2 Makina decrease row. Deps: 55.1, PR-51.
  Tests: with canned reads, a `completion = "deferred"` decrease plans only its request step; settlement writes a `DeferredRequest` record with the bound request id; the `settle` step shows `defer` until `not_before` and is planned by a later plan. Verify: `cargo nextest run -p hpm-runtime --locked -E 'binary(deferred)'`.
  Done: no fork proof (Makina redemption on a fork is a non-goal); the queued exit is never half-executed.

## 56. PR-56 · DS-4b · CLI rendering and the read-only example 04 proof

Branch `feat/ds-56-cli-readonly-ex04` · lanes CLI ∥ PROOF · requires PR-53, PR-54, PR-55 · ≈2,000 lines · fork proofs: `fork_ds4b_example04_readonly`, `b20_sim_parity` (Makina row) · parallel: 56.1 ∥ 56.2 ∥ 56.3.

- [ ] 56.1 **Rendering for DS-4b.** Owns `bins/hpm-cli/src/{render_plan.rs,commands/import.rs,commands/state.rs}`, `xtask/src/docs/cli.rs` (goldens). In: §5.12; §10.2. Deps: PR-54, PR-55.
  Tests: `position.mag7["nvda"]`-style addresses; *(rev 5)* a named weights key as `aero.pool.<name>` with its address; `defer` with the earliest time; per-vault blocked reasons; "irreversible until <date>" and "permanent"; unfed destinations; read-back drift. Verify: `cargo nextest run -p hpm-cli --locked`; `G-DOCS`.
  Done: goldens use synthetic addresses only; nothing about example 04 enters `apps/docs`.
- [ ] 56.2 **Makina deposit parity.** Owns `crates/hpm-fork-proofs/tests/b20_sim_parity.rs` (Makina row). In: §11.8 B20 row; DD-23. Deps: PR-55.
  Tests: a Makina deposit with a minimum-shares bound: parity by re-execution (status, `gasUsed`, deltas) and projected proceeds. Verify: `G-FORK(b20_sim_parity)`.
  Done: pass.
- [ ] 56.3 **Read-only example 04 proof.** Owns `bins/hpm-cli/tests/fork_ds4b_example04_readonly.rs` (new), `crates/hpm-fork-proofs/src/example04.rs` (new; parses the strict `# hpm:import <address> <id>` markers, with unit tests on synthetic text). In: §10.2; §11.8 DS-4b (PR-56) row; D6. Deps: PR-53, PR-55.
  Tests: at block 64,184,800: before import the stakes are `E6104`; the three stakes import; for each stake the expected rows are computed from independent `eth_call`s (`staked`, `tokenStates`, `allocationCooldown`, `allocations`, `earnedFees`) and the plan's rows are asserted by position name (allocation `=`, `~` or `defer` with its earliest time; term `~` or `defer`; a claim exactly when the threshold computed from the same reads and prices says so); unfed vaults listed; failure messages never print the parsed values. Verify: `G-FORK(fork_ds4b_example04_readonly)`; `cargo run --locked -p xtask -- check-heldout`.
  Done: no address or stake id literal in `crates/` or `bins/`; CI masks them (task 5.4). *(rev 4)* The proof runs locally (O2 declined); if a CI fork secret is ever added, `fork-proofs.yml` must not save the RPC cache of this proof's pin, which would hold HO-02's state (design §11.9).

## 57. PR-57 · DS-4b exit · Executed example 04 proofs (second north star)

Branch `feat/ds-57-ds4b-exit` · lane PROOF · requires PR-56, PR-49 · ≈2,000 lines · fork proofs: `fork_ds4b_example04_eoa`, `fork_ds4b_example04_safe`, `fork_ds4b_example04_recipient` · parallel: 57.1 → (57.2 ∥ 57.3 ∥ 57.4) → 57.5.

- [ ] 57.1 **Fixture strategies.** Owns `bins/hpm-cli/tests/fixtures/ds4b/*.hcl` (new). In: §10.3; §11.8; PR-10 measurements. Deps: PR-56.
  Tests: shape-equal strategies with a holder generated at run time and three engine-created stakes from `initial`, sized and allocated to low-vote stock-pool gauges so a bounded number of trader swaps crosses the threshold (from task 10.2); *(rev 5)* the stakes share one policy by reference, and a pool the provider does not publish is given by raw address, so the fallback of design §9.4 "Pool keys" runs live. Verify: `cargo run --locked -p hpm-cli -- check --strict <each fixture>`.
  Done: no held-out data.
- [ ] 57.2 **Executed on a fresh EOA.** Owns `bins/hpm-cli/tests/fork_ds4b_example04_eoa.rs` (new). In: §10.3 "EOA"; plan §4 DS-4b exit; §11.6 seam. Deps: 57.1.
  Tests: round 1 claims; settlement splits 80/20 from receipts, each amount keeping its pool; a kill while blocked between the claim and spend rounds keeps every earmark `(stake, pool, token, leg)`; round 2: one Metarouter `execute`, increases, allocations read back exactly, deposits into the NVDAc, GOOGLc and METAc vaults with unmatched revenue spread by value (vault legs before any clock advance if PR-10 found Makina accounting stale after one); a failing balance check (a trader moves a stock pool between gate and inclusion, through the seam) reverts the router step, the run ends `Aborted(E8102)`, nothing later is sent, the next plan revokes the exact approvals left behind and the reservations are released; a plan inside the cooldown shows `defer` and no reverting executable; `ChainClock::advance(cooldown)` with `OpensAfter` evidence, then it executes; per-token conservation; *(rev 4)* the ledger's end NAV checked against an independent valuation; final re-plan empty. Verify: `G-FORK(fork_ds4b_example04_eoa)`.
  Done: pass.
- [ ] 57.3 **Executed on a Safe.** Owns `bins/hpm-cli/tests/fork_ds4b_example04_safe.rs` (new). In: §10.3 "Safe"; DD-32. Deps: 57.1.
  Tests: `ChainClock::advance` past the stakes' initial allocation cooldown with `OpensAfter` evidence; then one batch, opened by the snapshot, with simulated claims as `BucketInput::Projected` credits, closed by the guard; settlement splits the receipt 80/20 and earmarks the excess as `Residual`; per-token conservation; final re-plan empty. Verify: `G-FORK(fork_ds4b_example04_safe)`.
  Done: pass.
- [ ] 57.4 **Recipient leg on stake revenue.** Owns `bins/hpm-cli/tests/fixtures/ds4b/recipient-leg.hcl` (new), `bins/hpm-cli/tests/fork_ds4b_example04_recipient.rs` (new). In: §10.3 "Recipient leg". Deps: 57.1.
  Tests: a 10 % leg sends exactly its share as USDC; removing the recipient from the mandate is `E5031`. Verify: as 57.2.
  Done: pass.
- [ ] 57.5 **DS-4b exit ledger.** Owns `STATE.md`, `PLAN.md`, `plan/MILESTONES.md` (its `M7` row), `plan/BACKLOG.md` (its `BL-60x` rows), `docs/INDEX.md` (§12 status), `examples/README.md`, `tasks.md` (ticks). Deps: 57.2 to 57.4. Verify: `cargo run --locked -p xtask -- docs check`; `G-SPEC`. Done: DS-4b exited; the change waits for DS-6 to archive.

---

## Integration order

Merge order (each PR green on its gate at its turn; arrows inside a wave are requirements, otherwise PRs of a wave develop in parallel):

1. **Wave 0, start now:** PR-01, PR-02, PR-08, PR-09, PR-12, PR-35, then PR-03, PR-05 (task 19.1 also starts now).
2. **Wave 1:** PR-04, PR-13, PR-14, PR-06 (needs only PR-05), PR-15, PR-07, PR-20, PR-21, PR-23, PR-24, PR-11, PR-36, PR-10 (develops from PR-05; merges last as the DS-0 exit).
3. **Wave 2:** PR-16, PR-25, PR-22, PR-17, PR-26, PR-18, PR-37, PR-50, PR-39.
4. **Wave 3 (DS-1 exit):** PR-19, PR-27, PR-28, PR-29, PR-30, PR-31.
5. **Wave 4 (DS-2a ∥ DS-3):** PR-32, PR-38, PR-33, PR-40, PR-44, PR-51, PR-45, PR-34 (DS-2a exit), PR-41, PR-42, PR-43 (DS-3 exit).
6. **Wave 5 (DS-4):** PR-46, PR-47, PR-52, PR-54, PR-48, PR-49 (DS-4 exit).
7. **Wave 6 (DS-4b):** PR-53, PR-55, PR-56, PR-57 (DS-4b exit).

## Workflow follow-up

- Archive this change only after DS-6, once the baselines that the MODIFIED and REMOVED blocks name are seeded from `docs/specs/` (`openspec archive` refuses them against a missing baseline).
- Owner actions: *(rev 4)* O1, confirming the design decisions listed in the proposal, is done (all confirmed on 2026-11-30); O2, the `HPM_BASE_FORK_URL` secret for `fork-proofs.yml`, was declined (fork proofs run locally; the CI job skips with a notice); still open: O3, deploy the guard on Base and Ethereum by sending the CREATE2 payload (PR-06 output) to the deterministic deployment proxy from any wallet, after which task 34.5 flips the manifest status to `deployed`, and O4, the baseline seeding before DS-6.
- Re-pin `base-common-*` and `scripts/base-anvil/install.sh` together on every scheduled Base upgrade (`check-base-rev` enforces it).
