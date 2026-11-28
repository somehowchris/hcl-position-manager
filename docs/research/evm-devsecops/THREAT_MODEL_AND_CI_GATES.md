# STRIDE + DeFi Kill-Chain Threat Model & Automated CI/CD Security Gates

> **Owner:** `@evm-devsecops`  
> **Scope:** Complete end-to-end threat matrix mapping every on-chain, off-chain, RPC, signer, cross-chain, supply-chain, and Kubernetes/Minikube threat to (a) Prevention Control, (b) Automated CI/CD Gate (exact tool + command), (c) Runtime / REVM / On-Chain Assertion, and (d) Acceptance Test Case — cross-linked 1:1 with all 10 mandatory failure cases from [GPT-6.2-sol Technical Advisory §6](../../reviews/gpt62-technical-advisory.md).  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [ONCHAIN_SOL_EVM_SECURITY.md](./ONCHAIN_SOL_EVM_SECURITY.md) · [OFFCHAIN_EVM_DEVSECOPS.md](./OFFCHAIN_EVM_DEVSECOPS.md)

---

## 1. DeFi Kill-Chain & STRIDE Threat Matrix

**STRIDE Legend:** `S` Spoofing · `T` Tampering · `R` Repudiation · `I` Information Disclosure · `D` Denial of Service · `E` Elevation of Privilege.  
**Kill-Chain Stages:** `K1` Author/Compile · `K2` Index/Route · `K3` Lower/Encode · `K4` Local REVM Sim · `K5` Approve/Sign · `K6` Inclusion/On-Chain · `K7` Cross-Chain/Runtime · `K8` Build/Infra/Cluster.

| Threat ID | STRIDE / Stage | Concrete Threat & Attack Scenario | (a) Prevention Control | (b) Automated CI/CD Gate (Exact Tool & Command) | (c) Runtime / REVM / On-Chain Assertion | (d) Acceptance Test Case |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **`TM-01`** | `T, E` / `K3→K5` | **Post-Approval Byte Drift:** Late backend rewrite mutates spender, recipient, native `value`, or calldata after REVM simulation & user approval | Lowering executes **before** REVM sim & approval (`ADR-016`); `ProgramId` $\ne$ `ExecutionId`; `hpm-exec` recomputes BLAKE3 `ExecutionId` over exact RLP-signed bytes | `cd verification && cargo creusot` (`verify_approval_gate`); `cargo nextest run -p hpm-exec --locked` | `hpm-exec` aborts broadcast with `E7003`/`E8010` on any 1-bit `ExecutionId` mismatch | **`GPT FC-01`**: *Different bytes after approval* (`hpm-exec` unit + Anvil fork test) |
| **`TM-02`** | `S, T` / `K2→K6` | **Proxy / Beacon / Diamond / Metamorphic Upgrade Drift:** Proxy address unchanged, but ERC-1967, Beacon (`Caliber`), Diamond facet (`PendleRouterV4`), or Compound impl upgrades between sim and mining | Separate `abi_sha256`, `codehash`, `impl_codehash`, and Diamond `facet_codehashes` in `contracts/manifest.toml`; ban `SELFDESTRUCT` in Mode-B bytecode | `cargo xtask verify-contracts-manifest`; `slither-check-upgradeability` on custom wrappers | Stage 2 eRPC quorum check fails closed (`E3032`); `HpmPostConditionGuard.assertPostConditions` checks `impl.codehash == expected` at inclusion | **`GPT FC-02`**: *Proxy upgrade between quote and inclusion* (Anvil fork impl-swap test) |
| **`TM-03`** | `T, E` / `K3` | **Enso Weiroll Raw-Data Selector Bypass & `DELEGATECALL` Slot Hijack:** Raw-data flag reads calldata from unchecked state slot, ignoring command-word selector; malicious `DELEGATECALL` overwrites Safe/Caliber storage | `hpm-lowering` forbids Enso raw-data mode (`E5005`), pins selectors/recipients/spenders, restricts `DELEGATECALL` to immutable `SSTORE`-free allowlisted libraries | `opengrep scan --config .opengrep/hpm-solidity-rules.yaml --error`; `cargo kani --harness verify_weiroll_pack` | `hpm-sim` `HpmInspector` flags `UntrustedCodeExecution` & unexpected self-storage writes; `hpm-lowering` rejects reserved flags | **`GPT FC-03`**: *Permissive raw calldata rejected before signing* |
| **`TM-04`** | `T` / `K1` | **Semantic Unit / Receipt-Standard Confusion:** Valid `uint256` ABI value passed across wrong chain/asset (Mainnet WETH into Base slot) or raw Aerodrome Slipstream ERC-721 NFT passed directly to Pendle SY ERC-20 input | Typed `Quantity<AssetId>`, `Shares<Vault>`, `Debt<AssetId>`, `receipt_standard` checked at Stage 1 (`hpm-hcl`); explicit verified Beefy CLM/v2 wrapper required before Pendle SY | `cargo nextest run -p hpm-hcl --locked` | Stage 1 fails deterministically with `E3020` (`AssetMismatch`) or `E3023` (`IncompatibleReceiptStandard`) before any RPC call | **`GPT FC-04`**: *Valid ABI value with wrong economic unit* |
| **`TM-05`** | `T` / `K2` | **Double-Quoted Shared Pool Liquidity & Integer Rounding Drift:** Two split routes independently quote the same pool from initial reserves, or `f64` router allocation leaks into calldata | `hpm-routing` solves shared venues jointly, converts to deterministic integer allocation, replays exact `U256`/`I256` tick-walk/Curve/Pendle math in execution order; zero `f64` in calldata | `opengrep scan --config .opengrep/hpm-offchain-security.yaml --error` (`hpm-rust-no-float-in-calldata-or-accounting`); `cargo nextest run -p hpm-routing`; `cd verification && cargo creusot` (`mul_div`) | Local REVM replays combined lowered bundle and verifies actual recipient deltas against `min_amount_out` | **`GPT FC-05`**: *Split route quoting its own liquidity twice* (shared CLMM pool + tick crossing + remainder) |
| **`TM-06`** | `T, R` / `K2` | **Lossy Netting Breaking Child Claims or Reward Checkpoints:** Opposing token flows netted silently across positions with distinct share minima or vault reward checkpoints | `hpm-flow` Pass 2 requires Creusot-validated `RewriteWitness` proving conservation, deterministic remainder, child minimums, and checkpoint equivalence; otherwise keeps flows separate | `cd verification && cargo creusot` (`allocation_and_rewrites`, `net_opposing_flows`); `cargo nextest run -p hpm-flow` | Rewrite validator rejects uncertified netting; `hpm-accounting` preserves per-position provenance edges | **`GPT FC-06`**: *Balanced net flow changing user claims / reward checkpoints* |
| **`TM-07`** | `T, R, D` / `K7` | **Bridge Duplicate Event, Reorg Disappearance or Double-Spend of Settled Proceeds:** Crash around broadcast or destination reorg causes duplicate credit reservation or unreserved spend | Durable `redb` saga (journal-before-broadcast), independent source/fill/refund ledgers, at-most-once credit reservation keyed by `(bridge, intent_id, tx_hash, log_index)`, fresh REVM + approval post-arrival | `java -cp tla2tools.jar tlc2.TLC verification/tla/CrossChainSaga.tla`; `cd verification && cargo creusot` (`ReceiptGate`); `cargo nextest run -p hpm-bridge` | `hpm-bridge::ArrivalVerifier` checks finalized receipt + `balanceOf` delta + `ReorgInvalidated` halt; `hpm-exec` blocks `ReceiptGate::Pending` | **`GPT FC-07`**: *Bridge event observed twice or disappears in reorg* (crash + replay test) |
| **`TM-08`** | `T` / `K4` | **Wrong Chain / Hardfork Rules on Base L2:** Simulating Base with Ethereum-only EVM misprices Fjord L1 DA fee / Jovian operator fee or misses Azul/Beryl/Cobalt precompiles | Pin `base-common-evm 1.4.2` (`5034ef80`) + `BaseSpecId::from_timestamp`; permanently ban `op-revm`; explicit `SimError::UnsupportedFork` fail-closed | `cargo deny check` (bans `op-revm`); `cargo test --manifest-path compat/stack-qualification/Cargo.toml --locked` | `hpm-sim` asserts chain-specific fee vaults (`0x4200...0019/1a/1b`) and halts with `UnsupportedFork` on unknown upgrade timestamps | **`GPT FC-08`**: *Base simulation executes wrong rules* (REVM vs signed Base Anvil parity + unsupported-fork test) |
| **`TM-09`** | `T, I` / `K4` | **Nested Claim Double-Counting & Hidden Exit Illiquidity:** One pledged receipt counted in two valuation branches, masking exit capacity trap or honeypot spread | Unique custody-root Claim Graph in `hpm-accounting`; Creusot `aggregate_tree_nav` proves look-through layers never add to held NAV; Dual Valuation (`onchain_mark` vs `swap_realizable`) + `Locked`/`Unpriced`/`NoExecutableRoute` | `cd verification && cargo creusot` (`aggregate_tree_nav`, `exceeds_drain_guard`); `cargo nextest run -p hpm-accounting` | `hpm-sim` emits blocking `AnomalyKind::ValuationSpreadAnomaly` or `NetBaseValueDrain` (`can_approve = false`) | **`GPT FC-09`**: *Nested claim counted twice with smaller realizable exit bound* |
| **`TM-10`** | `T` / `K6` | **State Drift / MEV Sandwich Between Approval and Inclusion:** Simulator succeeds at block $B$, but pool/lending state shifts adversely before mining at $B+k$ | Tight REVM-derived `min_amount_out`, `deadline`, health-factor floor, and `HpmPostConditionGuard.assertPostConditions`; MEV-protected private RPC broadcast on Mainnet | `forge test --match-path contracts/test/guard/*`; `halmos --function check_post_condition_`; `medusa fuzz` (nightly) | On-chain guard reverts atomically (`MinBalanceNotMet` / `DeadlineExpired` / `CodehashMismatch`) with bounded revert gas | **`GPT FC-10`**: *Simulator succeeds while tx fails policy on drifted inclusion state* (Anvil negative fork test) |
| **`TM-11`** | `T, E` / `K3→K6` | **Makina Caliber Bitmap / Leaf Forgery & Governance Root Hijack:** Value-matched bitmap locks wrong slot (legacy bug), unchecked recipient slot redirects funds, or rogue `scheduleAllowedInstrRootUpdate`/`setAuthority`/Beacon upgrade hijacks vault | Slot-index-tracked MSB-first `uint128` bitmap (`state.len() <= 127`); double-hashed Caliber leaf golden vectors; only bounded numerics unchecked; watchtower alerts on `NewAllowedInstrRootScheduled` / `AuthorityUpdated` | `cargo kani --harness verify_makina_bitmap_and_leaf`; `forge test --match-contract MakinaGoldenVectorTest`; `certoraRun` (release) | Stage 2 verifies `allowedInstrRoot()`, `pendingAllowedInstrRoot()`, `authority()`, and Beacon impl via eRPC quorum (`E5015`/`E3032`) | **`AT-11`**: Golden vector parity vs live `makina_deth_caliber_eth` + bit-flip negative test (`InvalidInstructionProof`) |
| **`TM-12`** | `T` / `K6` | **ERC-4626 First-Depositor Share Inflation / Donation Attack:** Attacker inflates share price in empty/thin vault so victim mints `0` shares | Custom wrappers inherit OZ `ERC4626` with `_decimalsOffset() >= 3`; all ERC-4626 deposits wrapped with non-zero `min_shares` in `HpmPostConditionGuard` | `slither . --config-file contracts/slither.config.json`; `slither-check-erc --erc erc4626`; `opengrep` (`hpm-sol-erc4626-*`); `medusa` / `echidna` | `hpm-sim` checks `shares_received >= min_shares > 0`; on-chain guard reverts on `MinBalanceNotMet` | **`AT-12`**: Foundry fuzz + Anvil front-run donation attack test reverting atomically |
| **`TM-13`** | `T` / `K4→K6` | **Fee-on-Transfer, Rebasing (`stETH`/`aTokens`) & Read-Only Reentrancy:** Silent tax drains output, `Transfer` log mismatches balance, or callback reads manipulated Curve/Balancer virtual price | Prefer `wstETH`; reconcile `Transfer` logs vs `balanceOf` post-pre; `HpmInspector` flags call-stack re-entry; Dual Valuation never trusts AMM spot price alone | `slither` (`reentrancy-*`); `opengrep` (`decurity/semgrep-smart-contracts`); `forge test` with adversarial FoT/reentrant mocks | `hpm-sim` emits `AnomalyKind::HiddenTransferTax` and reentrancy `Critical` alert (`blocks_approval = true`) | **`AT-13`**: Adversarial 5%-tax ERC-20 & read-only reentrancy mock blocked in `hpm-sim` |
| **`TM-14`** | `T, E` / `K3→K6` | **Multicall3 `msg.value` Stranding / `msg.sender` Context Trap & Non-Reverting ERC-20 `false`:** Excess ETH left in Multicall3, `allowFailure = true` partial execution, or USDT silent `false`/non-zero approval revert | Verify `tx.value == sum(call.value)`; block `msg.sender`-dependent actions on Multicall3 (`E4005`); default `allowFailure = false`; zero-first USDT approval + `SafeERC20` | `opengrep` (`hpm-sol-no-multicall-msg-value-loop`, `hpm-sol-no-erc20-unchecked-return`); `solhint`; `cargo nextest run -p hpm-lowering` | `hpm-sim` asserts zero ETH stranded in `0xcA11...`, zero failed inner frames, and exact allowance deltas | **`AT-14`**: Mainnet USDT non-zero approve + Multicall3 `msg.value` mismatch rejection test |
| **`TM-15`** | `S, T, E` / `K5→K6` | **Permit2 / EIP-2612 Replay, Phishing Blind-Sign & Unbounded Approvals:** Cross-chain permit replay, `U256::MAX` persistent approval, or blind `eth_sign` | Ban `U256::MAX` approvals (`AnomalyKind::UnexpectedApproval`), prefer single-use Permit2 `SignatureTransfer` with tight deadline + trailing `approve(0)`, block `eth_sign` in `erpc.yaml`, EIP-712 clear signing | `cargo nextest run -p hpm-sim -p hpm-exec`; YAML audit asserting `eth_sign*` in `erpc.yaml` `ignoreMethods` | `hpm-sim` blocks `UnexpectedApproval`; `HpmPostConditionGuard` asserts `ResidualAllowanceNonZero` reverts | **`AT-15`**: Unlimited approval & residual allowance blocked in REVM + on-chain guard |
| **`TM-16`** | `T, R` / `K4→K6` | **Silent Gnosis Safe `ExecutionFromModuleFailure`:** Outer tx returns `status == 1` while inner Safe module execution reverted silently | `HpmInspector` & receipt verifier scan all logs for `ExecutionFromModuleFailure(address)` (`0xacd2c870...`) and `UserOperationRevertReason` | `cargo nextest run -p hpm-sim` (`test_safe_module_failure_log_marks_failed`) | `SimulationReport.success` forced to `false`, `certificate = None`, watchtower raises P0 alert | **`AT-16`**: Anvil Safe module reverting internally caught as `success == false` |
| **`TM-17`** | `D, T` / `K2→K6` | **Base L2 Sequencer Downtime & Chainlink Stale/Negative Oracle (`PricingLib.sol` Legacy Defect):** Stale oracle prices post-outage or negative Chainlink answer cast to `uint256` | Check Chainlink L2 Sequencer Uptime Feed (`answer == 0` + 3600s grace) and full `latestRoundData` checks (`answer > 0`, `updatedAt`, `answeredInRound >= roundId`) | `opengrep` (`hpm-sol-no-unchecked-chainlink-oracle`); `cargo nextest run -p hpm-protocols` | Stage 2 marks stale/down feed `Known::Stale` / `Known::Unavailable` (`E6001`) and halts execution | **`AT-17`**: Simulated Base sequencer outage & stale Chainlink round block plan approval |
| **`TM-18`** | `I, E` / `K5` | **Private Key / Credential Exfiltration or Secret Commit (Legacy `t.yaml` / `argv` Defects):** Raw keys in CLI flags, logs, memory dumps, or git commits | Key-custody isolated strictly in `hpm-exec` (out-of-process HSM/KMS/HW wallet in prod); `SensitiveValue` with `ZeroizeOnDrop` (no `Clone`/`Serialize`); tracing redaction layer; ban `--private-key` CLI arg | `gitleaks protect --staged --redact`; `gitleaks detect --config .gitleaks.toml`; `cargo xtask check-signer-isolation`; `opengrep` (`hpm-rust-no-private-key-cli-flag`) | Zero secrets in `Debug`/`Display`/OTEL/logs; non-`hpm-exec` crates fail compilation if importing signer crates | **`AT-18`**: Seeded synthetic secret & `--private-key` PR rejected by Gitleaks + Opengrep + `xtask` |
| **`TM-19`** | `R, D` / `K5` | **Nonce Collision, Ambiguous Broadcast Double-Execution, or Crash Mid-Send:** Concurrent txs or RPC timeout causes duplicate economic trade on fresh nonce | Durable `redb` `NonceLease` per `(chain_id, sender)` + Journal-Before-Broadcast (`fsync` before `eth_sendRawTransaction`); reconcile timeout strictly by `(sender, nonce)` | `cargo nextest run -p hpm-exec`; `java -cp tla2tools.jar tlc2.TLC verification/tla/CrossChainSaga.tla` | `hpm-exec` rejects overlapping leases (`E8020`) and never allocates a second nonce while lease is `Dispatched` | **`AT-19`**: Simulated crash immediately post-send reconciles via nonce/receipt with zero double-spend |
| **`TM-20`** | `S, T` / `K2→K4` | **Hostile, Stale, Reorged or Divergent Public RPC Provider:** Single malicious RPC returns forged `eth_getCode`, stale reserves, torn multi-block slots, or fake bridge receipt | Network-scope eRPC `consensus` (2-of-3 quorum, `disputeBehavior: returnError`, `lowParticipantsBehavior: returnError`) on identity/storage/receipts; EIP-1898 block-hash pinning; 64-block parent-hash reorg ring | `erpc validate` (strict YAML); `cargo nextest run -p hpm-rpc -p hpm-indexer` (mock Byzantine RPC upstream tests) | `ErpcClient` fails closed on quorum dispute (`E6002`), parent-hash break (`ReorgDetected`), or `MissingWitness` (`E7002`) | **`AT-20`**: Mock Byzantine upstream returning altered bytecode/receipt rejected by eRPC quorum + client checks |
| **`TM-21`** | `T, E` / `K8` | **Rust/JS/Solidity Supply-Chain Poisoning, Malicious `build.rs`, License Taint or Retired Tool Failure:** Compromised crate exfiltrates keys; BUSL-1.1/GPL-3.0/Fynd-1.0 code enters workspace; unverified `curl` CI binary; retired Aderyn breaks CI | `cargo-deny` + `cargo-audit` + **`cargo-vet`** (Mozilla/Google feeds); OSV + Sonatype SBOM; SHA-256/Cosign check on every downloaded binary; reject retired Aderyn; SLSA Level 3 + Cosign release signing | `cargo deny check`; `cargo audit --deny warnings`; `cargo vet --locked`; `osv-scanner --recursive .`; `trivy fs --severity HIGH,CRITICAL --exit-code 1 .`; `oxlint --deny-warnings` | Reproducible `--locked` builds; container images digest-pinned & Cosign-verified before deploy | **`AT-21`**: Unvetted crate / BUSL-1.1 dep / SHA-256 mismatch fails CI security workflow deterministically |
| **`TM-22`** | `D, T` / `K1→K5` | **Rust Panic/Crash, Dynamic Type Erasure (`dyn`/`rhai`), or Impersonated Fork Proofs:** `unwrap()`/`panic = 'abort'` crashes runtime; `rhai::Dynamic` erases `U256` types; `vm.prank` masks broken signature/approval logic | Workspace `[workspace.lints]` denying `unwrap_used`/`expect_used`/`panic`/`indexing_slicing`/`unsafe_code`; pure typed HCL evaluator (ban `rhai`); first-party zero-`dyn`; real signed-EOA Anvil fork proofs | `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `cargo xtask no-dyn`; `opengrep` (`hpm-rust-no-vm-prank-or-impersonate`, `hpm-rust-no-global-revm-check-disabling`) | Every error path yields typed `Result<_, DomainError>` / RFC 9457 `ProblemDetails`; zero process panics | **`AT-22`**: `cargo fuzz` / `proptest` malformed HCL & RPC corpus completes with zero panics; signed Mainnet+Base Anvil proofs pass bit-for-bit |
| **`TM-23`** | `I, E` / `K8` | **Kubernetes Pod Compromise, Unauthorized External API Egress, or IMDS SSRF:** Compromised `hpm-api` pod attempts to exfiltrate data or call DefiLlama/Tenderly/cloud metadata `169.254.169.254` or escalate to root | PodSecurity `restricted`, UID `65532` non-root, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`, default-deny Calico/Cilium `NetworkPolicy` allowing ONLY `erpc` to reach HTTPS:443 (excluding RFC1918/IMDS), separate `hpm-signer` namespace | `helm lint infra/helm/hpm-stack --strict`; `helm template ... \| kubeconform -strict -kubernetes-version 1.32.0`; `trivy config --severity HIGH,CRITICAL --exit-code 1`; `tofu validate`; Minikube Calico `helm test` | Linux kernel netfilter/eBPF drops non-`erpc` internet egress & IMDS packets; K8s admission controller blocks privileged pods | **`AT-23`**: Minikube `--cni=calico` `helm test` proves `hpm-api` cannot reach `api.llama.fi` or `169.254.169.254` while `erpc:4000` succeeds |

---

## 2. Explicit Cross-Link to GPT-6.2-sol's 10 Mandatory Acceptance Failure Cases

Every one of the 10 failure cases from [GPT-6.2-sol Technical Advisory §6](../../reviews/gpt62-technical-advisory.md#L106-L117) maps to specific threats, formal/static checks, and automated acceptance tests:

| GPT Failure Case | Threat ID(s) | Primary Preventive Layer | Formal / Static Gate | Executable Acceptance Test Suite |
| :---: | :---: | :--- | :--- | :--- |
| **`FC-01`** Different bytes after approval | `TM-01` | Lower-before-REVM-before-approval (`ADR-016`) + `hpm-exec` `ExecutionId` check | Creusot `verify_approval_gate` | `crates/hpm-exec/tests/fc01_byte_drift_after_approval.rs` |
| **`FC-02`** Proxy upgrade between quote & inclusion | `TM-02` | `contracts/manifest.toml` impl/facet codehash + `HpmPostConditionGuard` | `xtask verify-contracts-manifest` + `halmos` | `crates/hpm-fork-proofs/tests/fc02_proxy_upgrade_drift.rs` |
| **`FC-03`** Permissive raw calldata (Weiroll raw-data) | `TM-03` | Hard ban on Enso raw-data mode + selector/recipient/spender pinning | Opengrep + Kani `verify_weiroll_pack` | `crates/hpm-lowering/tests/fc03_permissive_raw_calldata.rs` |
| **`FC-04`** Valid ABI value with wrong economic unit | `TM-04` | `Quantity<AssetId>` + `receipt_standard` (`E3020`/`E3023`) | `hpm-hcl` static typechecker | `crates/hpm-hcl/tests/fc04_wrong_economic_unit_and_nft_sy.rs` |
| **`FC-05`** Split route quotes its own liquidity twice | `TM-05` | Joint shared-pool convex solver + exact `U256` ordered replay | Creusot `mul_div` + `opengrep` no-float | `crates/hpm-routing/tests/fc05_shared_pool_double_quote.rs` |
| **`FC-06`** Balanced net flow changes user claims | `TM-06` | Creusot-validated `RewriteWitness` + checkpoint/min-share preservation | Creusot `allocation_and_rewrites` | `crates/hpm-flow/tests/fc06_netting_claim_checkpoint_guard.rs` |
| **`FC-07`** Bridge event observed twice or reorgs away | `TM-07` | Durable `redb` saga + at-most-once credit reservation + fresh re-sim | TLA+/TLC `CrossChainSaga.tla` | `crates/hpm-bridge/tests/fc07_bridge_dup_reorg_crash.rs` |
| **`FC-08`** Base simulation executes wrong rules | `TM-08` | `base-common-evm 1.4.2` (`5034ef80`) + `UnsupportedFork` fail-closed | `compat/stack-qualification` + `cargo-deny` | `crates/hpm-fork-proofs/tests/fc08_base_rules_and_fees.rs` |
| **`FC-09`** Nested claim counted twice | `TM-09` | Unique custody-root Claim Graph + ordered REVM unwind Dual Valuation | Creusot `aggregate_tree_nav` | `crates/hpm-accounting/tests/fc09_nested_claim_dedup_exit_bound.rs` |
| **`FC-10`** Simulator succeeds while tx fails policy | `TM-10` | Atomic `HpmPostConditionGuard` (`minOut`, `deadline`, `healthFactor`, `codehash`) | Halmos + Medusa + signed Anvil drift revert | `crates/hpm-fork-proofs/tests/fc10_inclusion_drift_onchain_revert.rs` |

---

## 3. Dedicated EVM & Smart-Contract Security CI Workflow Blueprint (`.github/workflows/evm-security.yml`)

Complements the general workflows in [`DEVSECOPS_AND_TOOLING.md §6`](../skills-and-prior-art/DEVSECOPS_AND_TOOLING.md#L431-L563) with specialized Solidity/EVM SAST, fuzzing, symbolic verification, `cargo-vet`, and Minikube Calico `NetworkPolicy` verification:

```yaml
name: EVM & Smart-Contract DevSecOps Gates

on:
  pull_request:
    paths:
      - "contracts/**"
      - "crates/hpm-lowering/**"
      - "crates/hpm-sim/**"
      - "crates/hpm-exec/**"
      - "crates/hpm-fork-proofs/**"
      - "infra/**"
      - ".opengrep/**"
  schedule:
    - cron: "0 3 * * *"   # Nightly deep Medusa/Echidna/Halmos & RPC manifest drift audit

permissions:
  contents: read
  security-events: write

jobs:
  solidity-sast-and-lint:
    if: hashFiles('contracts/src/**/*.sol') != ''
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: foundry-rs/foundry-toolchain@v1
        with:
          version: "1.10.0"
      - name: Compile Contracts
        working-directory: contracts
        run: forge build --sizes
      - name: Solhint Security Lint (v6.2.x)
        working-directory: contracts
        run: npx --yes solhint@6.2.5 'src/**/*.sol' --max-warnings 0
      - name: Slither Static Analysis (v0.11.6, Fail on Medium+)
        run: |
          uvx --from slither-analyzer==0.11.6 slither contracts \
            --config-file contracts/slither.config.json \
            --sarif reports/slither.sarif
      - name: Opengrep Solidity + Off-Chain EVM Security Rules (Verified Binary)
        env:
          OPENGREP_VERSION: "v2.1.0"
          OPENGREP_SHA256: "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"
        run: |
          curl -fsSLO "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_linux_x86"
          echo "${OPENGREP_SHA256}  opengrep_linux_x86" | sha256sum --check --strict
          install -m 0755 opengrep_linux_x86 /usr/local/bin/opengrep
          opengrep scan \
            --config .opengrep/hpm-solidity-rules.yaml \
            --config .opengrep/hpm-offchain-security.yaml \
            --sarif --output reports/opengrep-evm.sarif --error .
      - name: Upload SARIF Reports
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/

  solidity-fuzz-and-symbolic:
    if: hashFiles('contracts/src/**/*.sol') != ''
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: foundry-rs/foundry-toolchain@v1
        with:
          version: "1.10.0"
      - name: Foundry Stateless Fuzz & Stateful Invariants (PR Gate)
        working-directory: contracts
        run: forge test --fuzz-runs 1024 -vvv
      - name: Halmos Symbolic Execution (Fast Guard & Math Proofs)
        working-directory: contracts
        run: uvx halmos --function check_ --solver-timeout-assertion 60000
      - name: Nightly Deep Stateful Fuzzing (Medusa + Echidna)
        if: github.event_name == 'schedule'
        working-directory: contracts
        run: |
          medusa fuzz --config medusa.json --timeout 1800
          echidna . --contract HpmInvariantSuite --config echidna.yaml

  rust-vet-and-custody-gates:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@1.100.0
      - uses: taiki-e/install-action@v2
        with:
          tool: cargo-vet
      - name: Mozilla cargo-vet Supply-Chain Audit
        run: cargo vet --locked
      - name: Signer Isolation, Zero-dyn & Contract Manifest Integrity
        run: |
          cargo xtask check-signer-isolation
          cargo xtask no-dyn
          cargo xtask verify-contracts-manifest

  minikube-calico-rpc-only-proof:
    if: github.event_name == 'schedule' || contains(github.event.pull_request.labels.*.name, 'infra')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Boot Hardened Minikube with Calico CNI (Enforces NetworkPolicy!)
        run: |
          minikube start -p hpm-sec --driver=docker --cni=calico --cpus=4 --memory=7168
          helm lint infra/helm/hpm-stack --strict
          helm template hpm infra/helm/hpm-stack -f infra/helm/hpm-stack/values-minikube.yaml \
            | kubeconform -strict -summary -kubernetes-version 1.32.0 -ignore-missing-schemas
          helm template hpm infra/helm/hpm-stack -f infra/helm/hpm-stack/values-minikube.yaml > /tmp/rendered.yaml
          trivy config --severity HIGH,CRITICAL --exit-code 1 /tmp/rendered.yaml infra/terraform infra/k8s
          helm upgrade --install hpm infra/helm/hpm-stack --namespace hpm --create-namespace \
            -f infra/helm/hpm-stack/values-minikube.yaml --wait --timeout 5m
          helm test hpm --namespace hpm --logs
```
