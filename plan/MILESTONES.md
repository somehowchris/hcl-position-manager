# HCL Position Manager — Milestones & Exit Gates

> **Master Plan:** [PLAN.md](../PLAN.md) | **Roadmap:** [ROADMAP.md](ROADMAP.md) | **Live State:** [STATE.md](../STATE.md)

Every milestone below is binary: it is only marked **Achieved** when every exit gate passes with verifiable proof recorded in [STATE.md](../STATE.md) or `docs/reviews/`.

---

| Milestone | Target Phase | Objective | Status |
| :---: | :---: | :--- | :---: |
| **`M0`** | Phase 0 | Repo hygiene, Rust/EVM stack qualification, Rust/OpenSpec/DevSecOps & EVM security constitution | **Achieved (`#43`)** |
| **`M1`** | Phase 1 | All 11 formal specs, verified 118-contract manifest (80 ABIs), valid `erpc.yaml`, external reviews & `@spec-verifier` sign-off | **Achieved (`#43`)** |
| **`M2`** | Phase 2 | Panic-free zero-`dyn` Rust core: HCL compiler + Flow DAG + concrete lowering + local REVM + nested dual accounting + Solidity guard + TLA+ (safety+liveness) + DevSecOps CI | **Achieved (`v0.2.0-core`, PR #3 `62c8b7d`)** |
| **`M3`** | Phase 3 | RPC-only `erpc` indexer + convex router (`<200ms`) + `ADR-025` `.hcl` protocol modules + bridges + Mainnet/Base real-EOA fork proofs | **Achieved (`v0.3.0-defi`, PR #4 `d45be02`)** |
| **`M4`** | Phase 4 | Interactive CLI + Axum/`utoipa` API + `ADR-027` HCL builtins/`examples/` + Next.js **Glacier Ledger ("Firn & Ice")** workspace (`494/494` Rust/RPC, `52/52` Playwright, Opus 5.5 `95/100 LGTM UI`, GPT-6.2-sol R9 `LGTM PR #5`) | **Dual External LGTM — Opening PR #5 (`v0.4.0-ui`)** |
| **`M4-HO`** | Phase 4 | Held-Out Historical Analytics Validation Gate on 3 real EVM addresses (strict zero-hardcoding / canonical-block RPC-only, `6/6` PASS) | **Dual External LGTM — Opening PR #5 (`6/6` PASS)** |
| **`M5`** | Phase 5 | Creusot formal proofs + full DevSecOps scanner suite green + router benchmark report vs 1inch | Queued |
| **`M5-K8S`** | Phase 5 | Local Minikube Full-Stack Deployment Test Gate (`kubeconform` + `trivy config` + E2E live Minikube stack) | Queued |
| **`M6`** | Phase 5 | Release candidate tagged (`v0.1.0`), end-to-end audit signed off, operational runbooks complete | Queued |

---

## Detailed Exit Gates

### `M0` — Audit & Standards Foundation (**Achieved — `#43`**)
- [x] `.gitignore` excludes build outputs, Foundry artifacts, logs, and secrets (`git status` verified clean — `#43`).
- [x] Indexed `PLAN.md`, `STATE.md`, `docs/INDEX.md`, `plan/*`, and `openspec/*` live with 0 broken links & 0 unindexed files (`#43`).
- [x] Rust/Alloy/REVM/Base stack qualification completed with pinned single-family EVM crate matrix and isolated Reth ExEx boundary (`ADR-013`, PASS `#43`).
- [x] All 5 research docs published in `docs/research/skills-and-prior-art/` (exact Cargo Clippy lint table, license firewall, reproducible DevSecOps/Minikube CI) & 4 Solidity/EVM DevSecOps reports in `docs/research/evm-devsecops/` (`#21`/`#26`/`#32`/`#40`/`#41`, PASS `#43`).

### `M1` — Verified Architecture & Specification Lock (**Achieved — `#43`**)
- [x] All 11 formal specs (`docs/specs/01`–`11`) complete and cross-consistent on crate boundaries, Rust types, JSON schemas, error models, and invariants (0 blockers / 0 majors — `#43`).
- [x] Tier-1 mandatory protocols (WETH, Aerodrome, Velodrome, Aave v2/v3/v4, Moonwell, Beefy, Pendle, Spectra, Makina, Uniswap v2/v3/v4) have 80/80 valid JSON ABIs in `contracts/abis/` and 118/118 matching SHA-256 + live RPC-verified `cast codehash` entries in `contracts/manifest.{toml,json}` (`#31`, `#35`, `#43`).
- [x] Top-50 DeFi protocol catalog documented with adapter archetypes (`05-protocols-and-contracts.md`, PASS `#43`).
- [x] `infra/erpc/erpc.yaml` syntactically valid YAML, configured for ETH (`1`), Base (`8453`), OP (`10`), Arb (`42161`) with 15 live RPCs + 2-of-3 quorum, strictly adhering to RPC-only policy (`#37`, PASS `#43`).
- [x] GPT-6.2-sol (xhigh) technical validation (`#18`) and Claude Opus 5.5 (xhigh) UX/UI visual review (`#27`) findings incorporated with zero unresolved critical defects (`#30`, `#33`, `#36`, `#37`, PASS `#43`).
- [x] `@spec-verifier` verifies 0 blockers / 0 majors (`#43`) in [docs/reviews/phase1-verification.md](../docs/reviews/phase1-verification.md) and all tracked repo links resolve to disk files.

### `M2` — Core Rust Compiler, Flow DAG & Local Simulation Engine (**Achieved — PR #3 `62c8b7d`, Tag `v0.2.0-core`**)
- [x] `cargo clippy --workspace --all-targets -- -D warnings` green (0 warnings) with first-party zero `dyn` (`xtask no-dyn` 109 files / 0 hits), `xtask check-signer-isolation` (428 pkgs / 0 `secp256k1`), denied `unwrap_used`/`expect_used`/`panic`/`indexing_slicing`/`as_conversions`, `-29%` prod `.clone()` (`~321 -> 228`), and strict `Known<T>`/UTF-8 span/acyclic DAG invariants verified (`#202`).
- [x] `cargo nextest run --workspace --locked` green (**234/234 PASS** + doc-tests PASS, `+108` total remediation regression tests) across all 11 core crates + `xtask` (`#202`).
- [x] Static HCL type & economic-unit (`Quantity<AssetId>`) errors emit annotated `miette` source-span diagnostics before any offchain/onchain execution; executable plans use pure typed HCL evaluator (zero Rhai) with Mode A/C manifest proxy preservation, `produced_boundary` + `abi_type` wiring, and `EvalEnv` pub fields + `Arc<JsonAbi>` (`#173`, `#202`).
- [x] Lower-Before-REVM-Before-Approval invariant (`ADR-016`) enforced: immutable `SealedTxEnvelope`s, `sealed_code_pins`, `required_boundaries`, 8-entrypoint `PostConditionCommitment::compute_checks_digest`, and `effective_caller == target_address` (`tx.to`) `MutableSlotGuardBinding` are sealed into `ExecutionId`, executed verbatim via real compiled Solidity `0.8.28` `Multicall3` + canonical `HpmPostConditionGuard` in local REVM, and bound cryptographically via `SimulationCertificate::new_authenticated` + `ProgramId`-verified `&LoweredBundle` attestation (`FC-01`, `FC-03`, `FC-10` — `#211`).
- [x] Flow DAG demonstrates pooling, rewrite-witness opposing-flow netting (`FC-06`), `PinnedVaultRate` + unbypassable `PlannedBundle::required_guards`, `M12` dual-chain reciprocal proofs & Wave-0 gas/fixed-point locks, exact `U256` swap merging, closed availability (`Const`/`Snapshot`/`InTx`/`AfterReceipt` + full `hpm-hcl -> hpm-flow -> hpm-lowering -> hpm-sim` REVM 42 E2E), and both async cross-chain modes (`parallel_pre_async` default & `sequential_source_first`) (`#201`, `#202`).
- [x] Nested position example (`WETH -> wstETH -> Aerodrome LP (fungible v2 LP or verified wrapper over Slipstream CL NFT) -> Pendle PT/YT/SY`) reports claim-deduplicated (`FC-09` capacity-bounded) per-layer principal, yield, incentives, fees, onchain mark worth, realizable swap worth (explicit portfolio joint unwind), and inefficiency spread in base currency, plus 27-digit `SignedU256` MWR (with tangent-root detection) & general historical TWR/MWR/lots/CSV with 0 held-out addresses (`#175`, `#202`).
- [x] Mandatory GPT-6.2-sol acceptance failure cases `FC-01`, `FC-02` (all 6 proxy kinds incl. 23B EIP-7702 + request-level Beacon pin + dry-run `cert=None`), `FC-03`, `FC-04`, `FC-06`, `FC-07` (TLC `26.8M` safety / `3.36M` liveness states, 0 errors), `FC-08` (Base Beryl L1-fee + EIP-1898 nonces/BLOCKHASH/`prevrandao`/`base_fee`/`excess_blob_gas` + live canonicality revalidation), `FC-09`, `FC-10` (30/30 Forge fuzz tests + Slither exit 0 + committed internal ETH transfer & pre-balance-aware canonical guard verify) automated and green, plus 24/24 2-vCPU Criterion benchmarks verified (`#202`).
- [x] Confirmed `16/16` GitHub Actions CI + final **GPT-6.2-sol (`xhigh`)** `VERDICT: LGTM PR #3` (`0` blockers / `0` majors / `0` minors) and merged cohesive **PR #3** into `main` (`62c8b7d`, tagged `v0.2.0-core` — `#218`, `#220`).

### `M3` — Live RPC Data, Convex Routing, Declarative `.hcl` Protocols & Real-EOA Fork Proofs (**Achieved — PR #4 `d45be02`, Tag `v0.3.0-defi`**)
- [x] `erpc` RPC-only config + live public Mainnet & Base RPC fork proofs (`https://ethereum-rpc.publicnode.com`, `https://base-rpc.publicnode.com`) verified with zero non-RPC runtime calls (`#379`).
- [x] Pool indexer (`hpm-indexer`, `28/28` nextest) loads CSR/SoA snapshots (`rkyv` v2 / atomic `redb` aux-delta rollback journal, CLMM gross liquidity & word coverage bounds) and delta-syncs via batched `Multicall3`/`eth_getLogs` with pinned Balancer V2/V3 rates, vault-wide ERC-4626 liquidity, and generalized arbitrary-wallet history reconstruction (`0` hardcoded addresses — `#379`).
- [x] Pure `hpm-routing` (`19/19` nextest + `5/5` 2-vCPU 10k-pool Criterion benches: Clarabel `2.284 ms`, **`e2e_warm_solve` `16.117 ms`** — `35.5%` under `<25 ms` p50 SLO, zero RPC dep) replays exact `U256` protocol math via `hpm-protocols` (`45/45` nextest, **`0` clones / `0` total**) + **`ADR-025`** Terraform-style `.hcl` protocol library (`protocols/`: `35/35` SHA-256 modules, `58` protocols, `130` verified contract bindings, `xtask verify-protocols` PASS, TOCTOU-free `rustix::fs::openat` confinement, zero `rhai`, zero-Rust custom protocols — `#379`).
- [x] Ephemeral Foundry forks of **Ethereum Mainnet** and **Base** (`hpm-fork-proofs`: `7/7` local Anvil incl. live-Anvil `ADR-025` HCL `weth.wrap_mainnet` IR-driven dogfooding proof + `2/2` live public RPC forks) prove real end-to-end ECDSA-signed EIP-1559 settlement through `hpm-exec` (zero `vm.prank`, zero impersonation) with **exact `0-wei` ETH/WETH and `0-gas` REVM 42 parity** (`FC-08` incl. Base Fjord L1 fee & `BaseL1FeeConfig::LoadFromPredeploy`) and competing-EOA onchain `HpmPostConditionGuard` revert (`FC-10`) (`#379`).
- [x] Durable cross-chain bridge saga (`hpm-bridge`, `34/34` nextest + `hpm-exec`, `28/28` nextest + `hpm-runtime`, `7/7` nextest) proves sealed `CertifiedWaveSpendAttestation` & `VerifiedExternalQuoteReceipt` (`hpm-sim`), atomic single-txn multi-boundary claim binding, crash-resumable `raw_eip2718` recovery, RPC-only `ArrivalVerifier`, schema `v3` migration, and fresh post-arrival REVM re-sim + `PostAsyncReapproval` (`FC-01`/`FC-07` — `#379`).
- [x] Confirmed `16/16` GitHub Actions CI + **GPT-6.2-sol (`xhigh`)** LGTM across 6 audit rounds (`413/413` default + `2/2` live RPC = `415/415` tests, `30/30` Forge, Opengrep `0`, Palette `60/60`, `alloc-budget` `303`/`891`, `git diff --check main` `0` lines) and merged cohesive **PR #4** into `main` (`d45be02`, tagged **`v0.3.0-defi`** — `#388`).

### `M4` — Interactive CLI, API, Examples Suite & Next.js "Firn & Ice" Visual Workspace (**Dual External LGTM — Opening PR #5 / `v0.4.0-ui`**)
- [x] Interactive CLI (`bins/hpm-cli`, `26/26` nextest, `1` clone) executes full `init -> check -> protocols -> index -> plan -> simulate -> diff -> execute -> status -> serve -> analyze` workflow (including `hpm analyze --address <addr> --from <ts/block> --to <ts/block>` with RFC 4180 CSV/JSON reconciliation export, evaluated HCL `output` rendering, zero-custody `rustix::termios` keystore & fail-closed `LiveFork`+`VerifiedOnchain` broadcast gate, canonical 4-chain WETH, and SHA-256 Base `examples/01..03-*.hcl` dogfooding `ADR-027` pure zero-float `U256` auto-compounding/sweep builtins w/ Knaster–Tarski solver — `#459`, `#495`).
- [x] Axum `0.8` + `utoipa 5` (`crates/hpm-api`, `28/28` nextest, `0` clones) serves OpenAPI 3.1 schema (`fixtures/ui/openapi.json`, `18` paths), per-caller `X-HPM-Session`-isolated SSE/WS streams & `GET /v1/review/latest`, fail-closed live-fork/guard signing with Tier-2 `digest_confirmation_suffix`, O(1) bounded canonical-block `POST /v1/analyze` + `LotLedger::open_lots()`, `9/9` RFC 3986 redaction tests, and `11/11` deterministic SHA-256 UI fixtures (`xtask emit-ui-fixtures` — `#495`).
- [x] Next.js 15.5 + React 19 **Glacier Ledger ("Firn & Ice", `ADR-026`)** workspace (`apps/web/`) implements the verified `66/66` OKLCH token set (Sunlit Bone Light, Alpine Basalt Dark, `data-contrast="more"`, `CVD+`), self-hosted `Instrument Serif` + `Geist` typography, `en-US`/`de-CH`/`pseudo` ICU i18n, fail-closed `503`/`403`/`413` proxy + per-browser `HttpOnly; SameSite=Strict` `hpm_sid` cookie auth + verbatim `X-Hpm-Source` forwarding + `165/165` forbidden-key & `47/47` explicit-null checks, and all 6 routes (Review Desk with Firn stipple vs Ice solid Dual Valuation + Gap Lens & Proceeds Bridge, Lonser Rail Map, Strata nested claim tree, 520-pos virtualized Ledger Wall, Historical Analytics Dashboard + client Reconcile, CodeMirror 6 Score editor).
- [x] Automated `SPEC-11` UX validation & BOTH independent external reviews PASSED: `oxlint --deny-warnings` (`0`), `tsc --noEmit` (`0`), `next build` clean, `./scripts/verify-palette.sh` (**`66/66` sRGB in-gamut**, Firn & Ice brand AAA, WCAG 2.2 + APCA + Machado 2009), **`52/52` Playwright E2E specs PASS** (`17/17` M6 faults + `10/10` live proxy probe, `38` `axe-core` WCAG 2.2 runs `0` violations, `CLS == 0.000000` on all 6 live authenticated routes, 10 Before / 18 After 2× Retina PNGs in [docs/reviews/phase4-ux-qa.md](../docs/reviews/phase4-ux-qa.md) — `#493`), **Claude Opus 5.5 (`xhigh`) Round-4 `VERDICT: LGTM UI (95/100)` (`36/40 Excellent`)** ([docs/reviews/opus55-phase4-ui-audit-r4.md](../docs/reviews/opus55-phase4-ui-audit-r4.md)), and **GPT-6.2-sol (`xhigh`) Round-9 `VERDICT: LGTM PR #5`** ([docs/reviews/gpt62-phase4-security-audit-r9.md](../docs/reviews/gpt62-phase4-security-audit-r9.md) — `#497`; `494/494` combined Rust/RPC tests, `30/30` Forge, `194` files Opengrep `0`, `304/350` clones).
- [ ] Green GitHub Actions CI (incl. `web-ci`) + unanimous swarm LGTM on **PR #5** and merge into `main` (tagged **`v0.4.0-ui`**).

### `M4-HO` — Held-Out Historical Analytics Validation Gate (Strict Anti-Overfitting — **6/6 PASS, Dual External LGTM**)
- [x] Zero hardcoding, zero address special-casing, and zero pre-baked static answers verified across `crates/`, `bins/`, `xtask/`, `fixtures/`, and `apps/web/src/` (`ADR-010` static audit `0` hits — `#495`).
- [x] 100% general canonical-block RPC-only (`strict_canonical_aave_oracle`, zero head-price backfill, zero nominal `$1.00` denominator fallback) historical reconstruction PASSED (`6/6`) across live public Ethereum Mainnet & Base archive JSON-RPCs on all three held-out real onchain benchmark addresses ([docs/reviews/heldout-analytics-validation.md](../docs/reviews/heldout-analytics-validation.md) — `#445`, `#495`):
  - `0xb001000000000000000000000000000000000001`
  - `0xb002000000000000000000000000000000000002`
  - `0xb003000000000000000000000000000000000003`
- [x] Real canonical Mainnet & Base price deltas, exact integer micro-USDC conservation (`w2_mainnet`: exact 4-day micro-USDC conservation, `accounting_complete = true`; balances redacted for wallet privacy), honest partial/unpriced attribution on composite contracts, and `18/18` bit-for-bit reproducible RFC 4180 CSV + JSON + summary SHA-256 exports verified (`#445`, `#495`, `#497`).
- [ ] Seal `M4-HO` Achieved upon PR #5 (`v0.4.0-ui`) merge into `main`.

### `M5` — Formal Proofs, DevSecOps Hardening & Benchmarks
- [ ] Isolated `verification/` Creusot workspace (`creusot.rs`) proves all 3 production proof kernels against the exact `crates/hpm-kernel` sources: (1) checked `mul_div` & slippage bounds, (2) allocation & flow rewrite validation, (3) schedule & approval validators; plus TLA+/TLC safety & liveness checks extended via **TLAPS (`tlapm`)** (Zenon/SMT/Isabelle backends) to unbounded inductive proofs directly over `verification/tla/CrossChainSaga.tla` for arbitrary sagas/workers/reorgs/crashes (`FC-07`, `BL-301b`, `#228`).
- [ ] All 10 mandatory GPT-6.2-sol failure cases (`FC-01`..`FC-10`, see [PLAN.md](../PLAN.md)) automated and green across unit, simulation, TLA+, and real-EOA fork suites.
- [ ] All DevSecOps scanners pass cleanly in CI (`opengrep`, `gitleaks`, `semgrep`, `trivy`, `oxlint`, `cargo-deny`, `cargo-audit`, `terraform`, `kubeconform`, `codecov`).
- [ ] Reproducible Criterion benchmark suite (**2 vCPU-pinned** `./bench/run-2vcpu.sh` via `docker --cpus=2` / `taskset -c 0,1`) comparing kernel/engine hot paths & convex router vs 1inch published with latency, gas, and net-output metrics.

### `M5-K8S` — Local Minikube Full-Stack Deployment Test Gate
- [ ] All Kubernetes, Helm, and Terraform manifests (`infra/k8s/`, `infra/helm/`, `infra/terraform/`) pass `kubeconform` schema validation and `trivy config` security scanning cleanly.
- [ ] Full stack deploys locally to host Minikube (`v1.37.0`) via Helm (`v3.19.4`): `erpc` (ConfigMap-swappable RPCs), DBs & persistent PVCs (`redb`/`rkyv` snapshots + shared cache/DB), OpenTelemetry collector, `hpm-api` (`/healthz`, `/readyz`, `/metrics`), background indexer/router workers, Next.js Web UI (runtime API URL / Ingress), and ephemeral Anvil fork sidecar/smoke job.
- [ ] End-to-end automated smoke suite verifies health/readiness probes, live `erpc` -> indexer -> router -> `hpm-api` -> Next.js UI flows, OTEL trace/metric ingestion, and real-EOA fork smoke checks cleanly on Minikube.

### `M6` — Release Readiness (`v0.1.0`)
- [ ] End-to-end release checklist verified across a fresh clean clone.
- [ ] Final Opus 5.5 UX/UI sign-off and security review completed.
- [ ] All documentation, `PLAN.md`, `STATE.md`, and OpenSpec capability specs synchronized.
