# GPT-6.2-sol (`xhigh`) Phase 5 Security, Formal, Bench, K8s/eRPC, CI & Web-Crypto Audit (`VERDICT: LGTM PR #6`)

- **Reviewer:** GPT-6.2-sol (`xhigh`) — Independent External Technical & Security Auditor
- **Scope:** Phase 5 Full Release Surface on `feat/phase5-creusot-minikube-release`:
  - **Track A (Core Phase 5, Rounds 1–6):** `verification/creusot/`, `verification/smt/`, `verification/tla/CrossChainSagaProofs.tla`, `crates/hpm-routing/benches/router_vs_1inch.rs`, `bench/`, `infra/docker/`, `infra/helm/hpm-stack/`, `infra/k8s/base/`, `infra/terraform/`, `infra/erpc/erpc.yaml`, `scripts/minikube-e2e-smoke.sh`, `.github/workflows/evm-security.yml`, `docs/reviews/{formal-proofs-report,router-vs-1inch-benchmarks,minikube-deployment-report,phase5-verification}.md`
  - **Track B (v1.0.0 Web Crypto, Round 1):** `apps/web/src/lib/evm/eip1559Hash.ts`, `apps/web/src/lib/api/client.ts`, `apps/web/src/features/review-desk/ReviewDeskView.tsx`, `apps/web/e2e/gate5-functional-screenshots.spec.ts`
- **Date:** `2026-11-29`
- **Track A Final Verdict (Round 6, thread `40715aa2`):** **`VERDICT: LGTM PR #6`** (**`10/10` Groups PASS**, **`0` Blockers**, **`0` Majors**, **`0` Minors**)
- **Track B Status:** Round-1 bit-for-bit Foundry `cast` cryptographic verification PASS (`11` Keccak digests, `12` EIP-1559 encodings/hashes, `13` EIP-55 addresses, `18/18` M6 faults) + all 4 crypto/display hardening items subsequently implemented (`22/22` M6 faults) and independently verified PASS by **Claude Fable 5.2 Round 3** (`96/100` Web Crypto; see §3 transparent Codex usage-cap note)
- **Related Artifacts:** [phase5-verification.md](phase5-verification.md) · [formal-proofs-report.md](formal-proofs-report.md) · [router-vs-1inch-benchmarks.md](router-vs-1inch-benchmarks.md) · [minikube-deployment-report.md](minikube-deployment-report.md) · [fable52-visual-ux-critique.md](fable52-visual-ux-critique.md) · [astra62-visual-ux-critique.md](astra62-visual-ux-critique.md)

---

## 1. Executive Sign-Off Summary

| Audit Track / Gate | Rounds | Final Verified Result |
| :--- | :---: | :--- |
| **Track A — Core Phase 5 Security, Formal, Bench, K8s/eRPC & CI** | Rounds 1–6 | **`VERDICT: LGTM PR #6`** (`10/10` PASS, `0` Blockers, `0` Majors, `0` Minors) |
| **Track B — v1.0.0 Pure-TS EIP-1559 Web Crypto Baseline** | Round 1 | **100% bit-for-bit match vs. Foundry `cast`** (`11` Keccak-256, `12` EIP-1559 RLP/hashes, `13` EIP-55) + `18/18` → **`22/22` M6 faults PASS** (4 follow-up hardening items verified by Fable 5.2 R3) |
| **Formal Verification (`M5`)** | R1–R6 | Z3 `5.4.1` **`27/27` positive `unsat`** (non-vacuous) + **`1/1` `ACCT-004` negative `sat`**; Creusot **`0.8.0`** locked, `0` drift across `26` fns, **`12/12` `--self-test` mutations rejected**; SANY `0` errors + TLC `IndInv` **`26.8M` states (`0` errors)** (`cargo creusot` & `tlapm` honestly marked `UNEXECUTED`) |
| **2-vCPU Router Benchmarks (`M5`)** | R1–R2 | **`42/42` Criterion benchmarks** in isolated `CRITERION_HOME`; non-tautological raw `revm 42.0.1` cross-check (`0-gas`, `0-wei` parity); `bench/Dockerfile` `@sha256:` pinned (`0` Trivy findings) |
| **Minikube / Helm / K8s / Terraform / eRPC (`M5-K8S`)** | R1–R5 | Dual independent Anvil Deployments/Services (`anvil-smoke-a` + `anvil-smoke-b`) w/ live 2-of-2 quorum, `ErrConsensusDispute` & `ErrConsensusLowParticipants` proof; `helm lint --strict` `0` failed; `kubeconform` (`22/22` static, `20/20` default Helm, `27/27` Minikube Helm); `trivy config` **`0` Critical/High**; tri-state fail-closed `query_profile_state()` (`6/6` mocked failure tests) |
| **CI eRPC & Formal Enforcement (`.github/workflows/evm-security.yml`)** | R1–R4 | `4/4` live eRPC configs PASS (`infra/erpc`, K8s base, Helm default & Minikube); literal `^[A-Za-z0-9_]+$` `allowMethods`, recursive `providers[].overrides` walk, exact `WildcardMatch` recursive-descent parser & first-match `7 × 4` quorum + K8s Service anti-aliasing (**`21/21` negative mutations rejected**) |

---

## 2. Track A Finding Closure Ledger (Rounds 1–6 → `10/10` PASS)

| Round | Finding / Group | Root Defect Raised | Verified Closure & Regression Proof | Verdict |
| :---: | :--- | :--- | :--- | :---: |
| **R1** | **Blocker #1 — Creusot Manifest & `"CI-ready"` Claim** | Unresolvable `creusot-contracts = "0.9"` and overstated `"CI-ready"` wording | Pinned crates.io `creusot-contracts = "0.8.0"` in isolated `verification/creusot/Cargo.lock`; `cargo +stable check --locked` exits `0`; `cargo creusot` & `tlapm` explicitly documented as `UNEXECUTED` offline harnesses | **PASS** |
| **R1** | **Major #1 — Direct Knuth Algorithm D & Unbounded `N`-Child SMT** | Assumed division postcondition and bounded child arrays in SMT | Added direct 5-VC Knuth Algorithm D proof (`VC-A06a..d`) and unbounded `(Array Int Int)` `VC-B06` (`27/27` positive `unsat` + `27/27` `sat` hypotheses + `1/1` negative mutation, hardcoded manifest counts) | **PASS** |
| **R1–R6** | **Item 2 — Creusot Parity Script (`check-kernel-sync.py`)** | R2: substring checks on 6 slice loops; R3: blanket `#[...]` strip allowed `#[cfg(feature="never")]`; R4: spaced `#[allow :: ...]` & `# [...]`; R5: comment-gap `#/* gap */[` | Replaced with exact mechanical `for`↔`while` loop-header canonicalization + 100% token-stream equality across all 26 fns, strict bare-name outer-adjacent `#[` allowlist (rejecting `cfg`/`cfg_attr`/path `::`/spaced `# [`), and space-emitting `strip_comments()` matching Rust's lexer (**`12/12` `--self-test` mutations rejected**) | **PASS (R6)** |
| **R1** | **Major #2 & Minor #2 — Benchmark Honesty & Raw REVM Parity** | Stale `CRITERION_HOME`, unpinned `bench/Dockerfile`, single-path `hpm-sim` check | Isolated per-run `CRITERION_HOME`, `@sha256:`-pinned `bench/Dockerfile` (`0` Trivy), explicit synthetic 10k-pool / mock-router labeling, and independent standalone raw `revm 42.0.1` cross-check (`0-gas`, `0-wei`) | **PASS** |
| **R1–R3** | **Majors #3/#4 & Item 6 — eRPC Default-Deny, Secret/Egress & Dual-Anvil 2-of-2 Quorum** | R1: missing `ignoreMethods: ["*"]`, `unknown` finality, default Secret, `0.0.0.0/0` egress; R2: single `anvil` aliased via 2 hostnames; R3: smoke probed non-quorum `eth_chainId` & single-Anvil log conflation | True default-deny (`ignoreMethods: ["*", ...]`), 21 literal `allowMethods`, `unknown`-finality quorum across all configs; `auth.createSecret: false` + `egressAllowedCidrs: []`; split into independent `anvil-smoke-a` & `anvil-smoke-b` Deployments/Services; smoke Job probes `eth_getCode`, `eth_getTransactionCount`, `eth_call` + `TM-15`; live `ghcr.io/erpc/erpc` proof of 2-of-2 agreement, `ErrConsensusDispute`, and `ErrConsensusLowParticipants`; `@sha256:` Dockerfiles & `Chart.yaml` `1.0.0` | **PASS (R4)** |
| **R1–R5** | **Major #5 & Item 8 — Operator Safety (`minikube-e2e-smoke.sh` & Terraform)** | R1: auto-delete risk & optional `kube_context`; R2: post-build race & premature `CREATED_PROFILE=1`; R3–R4: 2-state lookup fell through on error or malformed `.valid`/`.invalid` entries | Required `kube_context` + CSPRNG `random_password` + `plan -out=tfplan`; `CREATED_PROFILE=1` strictly post-`minikube start`; strict tri-state fail-closed `query_profile_state()` validating every `.valid`/`.invalid` item (`isinstance(dict)` + non-empty string `Name`), verified across **`6/6` mocked failure/race tests** (`exit=1, 0 start, 0 delete`) | **PASS (R5)** |
| **R1–R4** | **Major #6 & Item 10 — CI eRPC Validator & Fail-Closed SANY (`.github/workflows/evm-security.yml`)** | R1: single config & SANY exit-0 swallow; R2: missing `eth_getTransactionCount`, per-upstream overrides, first-match order & aliasing; R3: negated `!` `allowMethods`, `providers[].overrides`, boolean `WildcardMatch` (`!`, `&`, `()`) & `networkDefaults.failsafe` | Fail-closed SANY log check (positive PASS + `BadSemantic.tla` FAIL); 4-config eRPC validator enforcing literal `^[A-Za-z0-9_]+$` `allowMethods`, recursive `walk_method_overrides`, full recursive-descent `WildcardMatch` parser, first-match `7 × 4` quorum on `networkDefaults` + all networks, and K8s Service anti-aliasing (**`4/4` live PASS, `21/21` negative mutations rejected**) | **PASS (R4)** |

---

## 3. Track B — v1.0.0 Web Crypto Audit & Transparent Usage-Cap Disclosure

- **Round-1 Independent Verification (`GPT-6.2-sol xhigh`):** Cross-checked [`apps/web/src/lib/evm/eip1559Hash.ts`](../../apps/web/src/lib/evm/eip1559Hash.ts) bit-for-bit against Foundry `cast`:
  - **`11/11`** Keccak-256 (`0x01` Ethereum domain padding) digests matched `cast keccak`.
  - **`12/12`** canonical EIP-1559 `0x02 || rlp([...])` unsigned payloads and signing hashes matched `cast`.
  - **`13/13`** EIP-55 mixed-case checksummed addresses matched `cast to-check-sum-address`.
  - **`18/18`** fail-closed M6 Playwright execute-binding faults verified PASS.
- **4 Follow-Up Hardening Items Raised in Round 1 & Closed Before PR #6:**
  1. Fail-closed `access_list` and `accessList` validation (rejects non-empty arrays, `null`, or non-arrays in both `client.ts` and `encodeUnsignedEip1559Payload`).
  2. Exact EVM integer bounds (`chain_id >= 1`, `nonce` in `[0, 2^64-1]`, `gas_limit` in `[1, 2^64-1]`, `value_wei` / `max_fee_per_gas_wei` / `max_priority_fee_per_gas_wei` in `[0, 2^256-1]`, `max_priority <= max_fee`) and strict canonical decimal validation (`/^(0|[1-9][0-9]*)$/`), expanding automated Playwright M6 fault coverage from `18/18` to **`22/22` PASS**.
  3. Exact 18-decimal `formatWeiToEth` (never truncates non-zero wei to `0.000000 ETH`; e.g. `1n -> "0.000000000000000001 ETH (1 wei)"`).
  4. Hardware-wallet verification card deriving `Chain` strictly from hashed `tx.chain_id` (`Base (8453)`), displaying `From`/`To` (EIP-55), exact `Max Total Fee` + `Priority Fee`, `Calldata` selector + byte length, real `EIP-1559 Signing Hash`, and a single non-duplicated BLAKE3 certificate binding digest.
- **Transparent Usage-Cap Note:** OpenAI Codex reached its 5-hour usage cap before a dedicated GPT-6.2-sol Round-2 Web Crypto re-run could execute. All 4 items were implemented with live automated Playwright regressions (`22/22` M6 faults PASS, `52/52` E2E PASS) and independently verified PASS in **Claude Fable 5.2 Round 3** ([fable52-visual-ux-critique.md](fable52-visual-ux-critique.md), `96/100` Web Crypto · `91/100 · SHIP v1.0.0`).
