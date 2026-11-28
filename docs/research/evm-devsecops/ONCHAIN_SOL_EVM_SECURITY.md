# On-Chain Solidity & EVM Security Engineering Blueprint

> **Owner:** `@evm-devsecops`  
> **Scope:** Smart-contract SAST, fuzzing, symbolic & formal verification, EVM/DeFi protocol threat modeling, atomic on-chain post-condition guards, and RPC-only runtime anomaly watchtower design for the HCL Position Manager (`HPM`).  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [OFFCHAIN_EVM_DEVSECOPS.md](./OFFCHAIN_EVM_DEVSECOPS.md) · [THREAT_MODEL_AND_CI_GATES.md](./THREAT_MODEL_AND_CI_GATES.md)  
> **Cross-References:** [SPEC-01 HCL Language](../../specs/01-hcl-language.md) · [SPEC-02 Flow Graph & Execution](../../specs/02-flow-graph-and-execution.md) · [SPEC-03 REVM & Fork Verification](../../specs/03-revm-and-fork-verification.md) · [SPEC-05 Protocols & Contracts](../../specs/05-protocols-and-contracts.md) · [SPEC-07 Cross-Chain Bridging](../../specs/07-cross-chain-bridging.md) · [SPEC-08 eRPC & Data Layer](../../specs/08-erpc-and-data-layer.md) · [GPT-6.2-sol Technical Advisory](../../reviews/gpt62-technical-advisory.md) · [Legacy Audit Index](../legacy-audit/INDEX.md) · [General DevSecOps Blueprint](../skills-and-prior-art/DEVSECOPS_AND_TOOLING.md)  
> **Research Verification Date:** `2026-11-28`

Even though HPM's primary control plane is written in zero-`dyn`, zero-panic Rust, every value-bearing state transition settles inside the **EVM** — either directly against third-party DeFi protocols (Weiroll VM, Makina Caliber, Multicall3, Permit2, Aerodrome Slipstream, Pendle v2/v4, Aave v2/v3/v4, Moonwell, Beefy, Uniswap v2/v3/v4, Curve, Morpho, Bridges) or through **first-party HPM Solidity contracts** (stateless Weiroll arithmetic/guard libraries, atomic post-condition/slippage guard wrappers, Makina-compatible helper modules, and verified Aerodrome Slipstream ERC-721 $\to$ fungible ERC-20 adapter wrappers). This document defines the binding on-chain DevSecOps toolchain, protocol threat model, and runtime invariant layer.

---

## 1. Solidity & EVM Static Analysis (SAST) Toolchain — Adopt / Reject Matrix

All tool statuses and versions below were verified against upstream repositories and releases on `2026-11-28`.

### 1.1 Comparative Evaluation

| Tool | Engine / Language | Latest Verified Status (Nov 2026) | License | Strengths for HPM | Weaknesses / Limitations | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| **Slither** (`crytic/slither`) | Python (`SlithIR` SSA + CFG + taint + callgraph) | **`0.11.6`** (mid-2026; adds `CLZ` opcode, custom Solidity storage layout, new detectors) | **AGPL-3.0** *(CI CLI execution only — never vendor/link into MIT repo!)* | Gold-standard 90+ detectors, `slither-check-upgradeability` for proxy storage-slot collision checks, `slither-check-erc` for ERC-20/4626/721 conformance, native SARIF output, Foundry artifact integration (`forge build`) | High false-positive rate on low/informational rules unless triaged via `slither.config.json`; Python/solc env setup required in CI | **ADOPT (Primary Solidity SAST — Blocking on High/Medium)** |
| **Opengrep** (`opengrep/opengrep`) + **Trail of Bits** & **Decurity** Rulesets | OCaml/Rust AST pattern & taint engine (LGPL-2.1 Semgrep fork) | **`v2.1.0`** (zero phone-home telemetry; 100% compatible with Semgrep YAML rules) | **LGPL-2.1** | Unified polyglot engine across Solidity + Rust + TS; runs `trailofbits/semgrep-rules` (`solidity/`) and `decurity/semgrep-smart-contracts` offline plus **custom HPM domain rules** (Weiroll raw-data ban, `delegatecall` allowlist, ERC-4626 rounding, Multicall3 `msg.value`, zero `vm.prank` in fork proofs); native SARIF | No inter-contract CFG/inheritance taint like Slither; AST rules miss multi-file storage-layout collisions | **ADOPT (Primary Custom Policy & Multi-Lang SAST — Blocking)** |
| **Semgrep CE** (`semgrep/semgrep`) | Semgrep OSS engine | **`1.187.0`** | **LGPL-2.1** (OSS engine; Pro features proprietary) | Cross-check parity with Opengrep; `--metrics=off` offline mode | Licensing divergence drove ecosystem to Opengrep; cloud auth prompts break air-gapped CI if misconfigured | **ADAPT (Optional Nightly Cross-Check Only; Never PR-Blocking)** |
| **Solhint** (`protofire/solhint`) | Node.js Solidity AST linter | **`6.2.x`** (`v6.2.5`, active; companion `solhint-mcp`) | **MIT** | Fast (<1s) style + security hygiene lints (`avoid-tx-origin`, `avoid-low-level-calls`, `avoid-call-value`, `check-send-result`, `reentrancy`, `func-visibility`, `compiler-version`, `no-inline-assembly` allowlisted only in Weiroll helpers) | Shallow syntactic analysis; no cross-function dataflow or storage-layout reasoning | **ADOPT (PR Lint & Pre-Commit Fast Gate)** |
| **Aderyn** (`Cyfrin/aderyn`) | Rust-native Solidity AST analyzer | **RETIRED / ARCHIVED (Nov 2026)** — GitHub repos `aderyn` & `aderyn-ci` archived read-only; Homebrew tap, `@cyfrin/aderyn`, shell installers, and VS Code ext **withdrawn** | **GPL-3.0** *(historical archive)* | Historically fast Rust-native AST traversal with Foundry integration | **Unmaintained dead end**: CI pipelines invoking `Cyfrin/aderyn-ci` or upstream installers fail immediately; no future EVM fork/Solidity version support | **REJECT (Retired Nov 2026 — Do Not Adopt)** |
| **Wake** (`Ackee-Blockchain/wake`, `eth-wake`) | Python LSP + AST detectors + `pytest` Manually-Guided Fuzzer | Active (`pip install eth-wake`, GitHub Actions `wake-detect-action`) | **ISC** (MIT-compatible) | Solid vulnerability detectors, call/inheritance printers, VS Code LSP, and Python-driven Manually-Guided Fuzzing (MGF) for complex cross-contract sequences | Overlaps Slither (SAST) and Foundry/Medusa (fuzzing); introduces a second Python test harness beside Foundry/Rust | **DEFER / OPTIONAL (Audit Sprint Companion Only; Not Mandatory PR Gate)** |

> **Critical Supply-Chain Catch (`Aderyn`):** Verified on `2026-11-28`, Cyfrin officially retired and archived `Cyfrin/aderyn` and `Cyfrin/aderyn-ci` in November 2026 and withdrew its binary releases, Homebrew tap, and npm package. HPM **rejects Aderyn** and relies on the actively maintained **Slither `0.11.6` + Opengrep `v2.1.0` + Solhint `6.2.x` + Foundry `1.10.0`** stack instead.

### 1.2 Hardened SAST Configurations (Drop-In Ready for `contracts/`)

#### A. Slither Configuration (`contracts/slither.config.json`)
```json
{
  "foundry_out_directory": "out",
  "filter_paths": "(lib/|node_modules/|test/|script/fixtures/)",
  "exclude_informational": false,
  "exclude_low": false,
  "exclude_optimization": true,
  "detectors_to_exclude": "naming-convention,solc-version",
  "fail_on": "medium",
  "sarif": "reports/slither.sarif"
}
```
Mandatory auxiliary Slither checks for any upgradeable or ERC-standard HPM helper contract:
- `slither . --config-file contracts/slither.config.json --sarif reports/slither.sarif`
- `slither-check-upgradeability <Proxy.sol> <ProxyName> --new-contract-filename <ImplV2.sol> --new-contract-name <ImplV2Name>` (blocks storage layout collisions, missing `__gap` slots, and constructor/initializer bugs on any upgradeable wrapper).
- `slither-check-erc <Adapter.sol> <AdapterName> --erc erc4626` (verifies ERC-4626/ERC-20 event & view conformance on any Beefy/Aerodrome-CL fungible wrapper).

#### B. Solhint Configuration (`contracts/.solhint.json`)
```json
{
  "extends": "solhint:recommended",
  "rules": {
    "compiler-version": ["error", "^0.8.24"],
    "func-visibility": ["error", { "ignoreConstructors": true }],
    "avoid-tx-origin": "error",
    "avoid-suicide": "error",
    "avoid-sha3": "error",
    "avoid-low-level-calls": "warn",
    "check-send-result": "error",
    "multiple-sends": "error",
    "reentrancy": "error",
    "state-visibility": "error",
    "no-inline-assembly": "warn",
    "no-global-import": "error",
    "immutable-vars-naming": "warn"
  }
}
```

#### C. Custom Opengrep Solidity Ruleset (`.opengrep/hpm-solidity-rules.yaml`)
Run offline alongside pinned snapshots of **`trailofbits/semgrep-rules`** (`solidity/`) and **`decurity/semgrep-smart-contracts`** (`solidity/security/`):

```yaml
rules:
  - id: hpm-sol-no-unchecked-delegatecall
    languages: [solidity]
    severity: ERROR
    message: "Unconstrained delegatecall detected: target MUST be immutable or validated against an allowlisted codehash/address."
    patterns:
      - pattern: $TARGET.delegatecall($DATA)
      - pattern-not-inside: |
          require($ALLOWLIST[$TARGET], ...);
          ...
      - pattern-not-inside: |
          if (!$ALLOWLIST[$TARGET]) revert ...;
          ...
    paths:
      include: ["contracts/src/**/*.sol"]

  - id: hpm-sol-no-multicall-msg-value-loop
    languages: [solidity]
    severity: ERROR
    message: "msg.value referenced inside a loop or payable multicall delegatecall — high risk of msg.value double-counting exploit."
    patterns:
      - pattern-either:
          - pattern: |
              for (...; ...; ...) {
                ...
                msg.value
                ...
              }
          - pattern: |
              function multicall(...) external payable ... {
                ...
                address(this).delegatecall(...)
                ...
              }
    paths:
      include: ["contracts/src/**/*.sol"]

  - id: hpm-sol-no-weiroll-raw-data-flag
    languages: [solidity]
    severity: ERROR
    message: "Enso Weiroll raw-data flag (0x40/dat-mode bypass) is strictly prohibited: effective selector MUST be pinned in the command word."
    pattern-regex: '(FLAG_RAW_DATA|RAW_DATA_FLAG|CALLTYPE_RAW)'
    paths:
      include: ["contracts/src/**/*.sol"]

  - id: hpm-sol-erc4626-require-virtual-offset-or-dead-shares
    languages: [solidity]
    severity: WARNING
    message: "ERC-4626 share calculation without OpenZeppelin _decimalsOffset() or explicit rounding direction — audit for first-depositor inflation attack."
    patterns:
      - pattern: |
          function convertToShares(uint256 $ASSETS) ... {
            ...
            $ASSETS * totalSupply() / totalAssets()
            ...
          }
    paths:
      include: ["contracts/src/**/*.sol"]

  - id: hpm-sol-no-unchecked-chainlink-oracle
    languages: [solidity]
    severity: ERROR
    message: "Chainlink latestRoundData() ignores updatedAt/answeredInRound or fails to assert answer > 0 (legacy PricingLib.sol defect)."
    patterns:
      - pattern: (, int256 $PRICE, , , ) = $FEED.latestRoundData();
    paths:
      include: ["contracts/src/**/*.sol"]

  - id: hpm-sol-no-erc20-unchecked-return
    languages: [solidity]
    severity: ERROR
    message: "Raw ERC20 transfer/transferFrom/approve without SafeERC20 — silently fails on USDT/non-standard tokens."
    patterns:
      - pattern-either:
          - pattern: $TOKEN.transfer($TO, $AMT);
          - pattern: $TOKEN.transferFrom($FROM, $TO, $AMT);
          - pattern: $TOKEN.approve($SPENDER, $AMT);
      - pattern-not: SafeERC20.safeTransfer(...)
      - pattern-not: SafeERC20.safeTransferFrom(...)
      - pattern-not: SafeERC20.forceApprove(...)
    paths:
      include: ["contracts/src/**/*.sol"]

  - id: hpm-sol-no-vm-prank-in-fork-proofs
    languages: [solidity]
    severity: ERROR
    message: "ADR-003 / SPEC-03 violation: production fork proofs MUST NOT use vm.prank/vm.startPrank; broadcast real signed EOA transactions."
    pattern-regex: '\bvm\.(start)?[Pp]rank\b'
    paths:
      include: ["contracts/test/e2e/**/*.sol", "crates/hpm-fork-proofs/**"]
```

---

## 2. Fuzzing, Stateful Invariant & Formal/Symbolic Verification Matrix

HPM's custom Solidity footprint is intentionally minimal and high-leverage:
1. **Weiroll Stateless Helper Libraries** (e.g., `HpmUnsignedMath.sol`, `HpmBalanceReader.sol` for dynamic in-tx balance-delta arithmetic).
2. **Atomic On-Chain Post-Condition & Slippage Guard Wrappers** (`HpmPostConditionGuard.sol` enforcing min-out, max-in, deadline, allowance reset, health-factor floor, and expected implementation codehash atomically at inclusion time).
3. **Makina-Compatible Verifier / Module Adapters** (clean-room MIT test harness and custom Safe/Caliber module wrappers).
4. **Protocol Receipt Wrapper Adapters** (e.g., verified ERC-721 Aerodrome Slipstream $\to$ fungible ERC-20 vault wrapper adapters for Pendle SY integration, per `GPT-03`).

### 2.1 Toolchain Evaluation & Adopt/Reject Matrix

| Tool | Methodology | Language / Backend | License | Strengths | Limitations | HPM Role |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Foundry Fuzz & Invariant** (`forge test`, `v1.10.0` installed locally) | Stateless fuzzing + handler-based stateful invariant testing + corpus persistence + shrinking | Rust (`revm`) | MIT / Apache-2.0 | Zero-friction native stack; fast PR feedback (`256`–`1,024` runs); fork differential testing against Rust `hpm-routing`/`hpm-kernel`; corpus replay in git | Single-node stateful throughput lower than Medusa; empirical (cannot prove absence of bugs) | **ADOPT — Every PR (Blocking)** |
| **Medusa** (`crytic/medusa`) | Parallel coverage-guided stateful property fuzzer | Go (`go-ethereum` EVM) | AGPL-3.0 *(CI CLI only)* | Multi-core parallel corpus mutation (~8,000+ tx/s), automatic ABI fuzzing + assertion/property tests, call-sequence shrinking, JSON/HTML coverage reports | Empirical only; requires dedicated fuzz harness compilation via `crytic-compile` | **ADOPT — Nightly & Pre-Release (100k–1M seqs)** |
| **Echidna** (`crytic/echidna`, **`2.4.0`**) | Coverage-guided stateful fuzzer + symbolic fallback (`hevm`) | Haskell + `hevm` | AGPL-3.0 *(CI CLI only)* | Updated Dec 2025 `2.4.0` integrates newer `hevm` symbolic engine for arithmetic/packed-storage/hash properties + experimental MCP guidance; complements Medusa with distinct mutation heuristics | Slower raw throughput than Medusa on multi-core; Haskell binary packaging | **ADOPT — Nightly / Release Cross-Fuzzer** *(same Crytic property suite as Medusa!)* |
| **Halmos** (`a16z/halmos`) | Symbolic testing / bounded model checking over Foundry tests | Python + Z3 / Bitwuzla | AGPL-3.0 *(CI CLI only)* | Writes `check_*` symbolic proofs using **standard Foundry Solidity syntax**; exhaustively verifies all 256-bit input paths up to loop bound (catches corner cases random fuzzers miss!) | Path explosion on unbounded loops or heavy external calls; bounded loop unrolling | **ADOPT — PR (fast math/guard proofs) & Nightly (deeper bounds)** |
| **HEVM** (`argotorg/hevm`, **`0.55.x`**) | Symbolic execution + bytecode equivalence checker | Haskell + Z3/Bitwuzla | AGPL-3.0 *(CI CLI only)* | Fast symbolic unit execution and `hevm equivalence` proving optimized Yul/assembly helper bytecode matches reference Solidity semantics | Narrower high-level protocol invariant ergonomics than Halmos/Certora | **ADOPT (Targeted — Bytecode Equivalence on Assembly Helpers Only)** |
| **Kontrol** (`runtimeverification/kontrol`) | Full unbounded formal verification (KEVM / K Framework) | K Framework / Haskell | BSD-3-Clause | Sound EVM bytecode-level proofs including unbounded loop invariants, exact gas/memory semantics, and Foundry test compatibility | High specification effort and compute cost; steep K-lemma learning curve | **ADAPT — Release Gate for Core On-Chain Custody / Guard Contracts Only** |
| **Certora Prover** (`Certora/CertoraProver`) | Automated SMT formal verification via **CVL** + **Gambit** mutation testing | Open-sourced **GPL-3.0** (JVM/SMT) | **GPL-3.0** *(External CI tool only — never vendor/link!)* | Industry-leading DeFi invariant verification (solvency, share inflation, access-control monotonicity, ghost-state tracking) + `certoraMutate` (Gambit) to measure spec strength | Separate CVL specification language; SMT timeouts on complex nonlinear curves require careful summarization | **ADAPT — Pre-Audit & Mainnet Release Gate for Stateful Vault/Adapter Contracts** |

### 2.2 Exact CI Cadence Matrix by Contract Category

| Contract Target | PR CI Gate (Target `< 3 min`) | Nightly Scheduled Gate (`04:00 UTC`, `30–60 min`) | Mainnet Release / Audit Gate |
| :--- | :--- | :--- | :--- |
| **Weiroll Stateless Helpers** (`HpmUnsignedMath`, `HpmBalanceReader`) | `solhint` + `slither` + `opengrep` + `forge test --fuzz-runs 1024` + `halmos --function check_` (exact overflow/rounding proofs) | `hevm equivalence` (Solidity vs Yul) + `forge test --fuzz-runs 50000` | 100% Halmos symbolic pass + `gambit` mutation score $\ge 95\%$ |
| **Atomic Post-Condition & Slippage Guard** (`HpmPostConditionGuard`) | `solhint` + `slither` + `opengrep` + `forge test --fuzz-runs 1024` + `halmos` (proving guard ALWAYS reverts when `delta < minOut` or `codehash != expected` or `deadline < block.timestamp`) | `medusa fuzz --timeout 1800` + `echidna` (`100k` seqs) with adversarial reentrant/FoT/revert-on-zero mock tokens | `kontrol prove` OR `certoraRun` proving zero bypass of post-condition & allowance-reset invariants + Mainnet/Base signed-EOA Anvil fork proof (`SPEC-03`) |
| **Makina Modules / Verifier Adapters** | `solhint` + `slither` + `opengrep` + golden-vector differential tests (`forge` vs Rust `hpm-lowering` + Kani bit-packing proof) | `medusa` + `echidna` (stateful bitmap/leaf/reentrancy/role campaigns) + `halmos` (proving bit-flip in checked slot ALWAYS fails Merkle verification) | `certoraRun` CVL spec proving non-bypassability of `allowedInstrRoot` & `timelockDuration` + `slither-check-upgradeability` |
| **Aerodrome-CL / Pendle Fungible Wrapper Adapters** | `solhint` + `slither` + `slither-check-erc` + `opengrep` + `forge test --fuzz-runs 1024` (incl. first-depositor inflation & rounding direction tests) | `medusa` (`1M` tx seqs) + `echidna` stateful invariant campaign (solvency, `totalAssets >= sum(claims)`, no free-share minting, no stuck ERC-721 NFTs) | `certoraRun` CVL solvency/share-conservation proofs + `gambit` mutation testing + live Base Anvil signed-EOA fork settlement proof |

---

## 3. Deep EVM & DeFi Protocol Threat Model and Countermeasures

Every threat below is grounded in HPM's exact protocol manifest ([`contracts/manifest.toml`](../../../contracts/manifest.toml)), verified ABIs (`contracts/abis/`), and specifications ([`SPEC-01`](../../specs/01-hcl-language.md)–[`SPEC-03`](../../specs/03-revm-and-fork-verification.md)).

### 3.1 Enso Weiroll VM — Delegatecall, Raw-Data Selector Bypass & Storage-Slot Hijacking

- **Attack Surface:** Standard and Enso Weiroll pack commands into 32-byte words `[selector (4B) | flags (1B) | inputs (6B) | output (1B) | target (20B)]`.
  1. **Raw-Data Mode Selector Bypass (`GPT-6.2-sol FC-03`):** In `EnsoBuild/enso-weiroll` (`VM.sol` / `CommandBuilder.sol`), setting the raw-data (`dat`) flag pulls full `msg.data` directly from a Weiroll state slot, completely ignoring the 4-byte `selector` encoded in the command word! If an off-chain validator or Merkle policy only inspects `command[0..4]` while leaving the state slot unchecked, an attacker can substitute `transfer(attacker, balance)` or `approve(attacker, MAX)` inside the state slot while passing command-word checks.
  2. **Arbitrary `DELEGATECALL` (`flags & 0x03 == 0x00`) & Storage-Slot Hijacking:** A `DELEGATECALL` executes target bytecode inside the **caller's** (Safe / Caliber / Wallet) storage context. A malicious or upgraded library can overwrite slot `0` (Safe `singleton` / `owner`!), ERC-1967 implementation slot `0x360894a1...`, Makina `allowedInstrRoot`, or execute `SELFDESTRUCT` (pre-Cancun / same-tx EIP-6780) or delegate to a metamorphic proxy.
  3. **Extended-Command & State-Slot Indexing Corruption:** Legacy `.reference/scripts-registry/registry-merkletree/src/generator/transpiler.rs:429-442` spliced base-10 integers into hex command strings (corrupting slot index `10` into `0x10` = slot `16`), and state arrays $> 127$ slots overflow the 7-bit index field (`0x00..0x7E`; bit 7 marks dynamic `bytes`).
  4. **Dynamic `bytes` Zero-Padding / ABI Truncation:** Legacy `odos.rs`/`zerox_v2.rs` blindly appended trailing `0u8` bytes to calldata; mismatched ABI length prefixes in Weiroll dynamic slots cause shifted parameter decoding.
- **HPM Countermeasures:**
  - **Hard Raw-Data Prohibition:** `hpm-lowering` **forbids** Enso raw-data mode (`E5005`), pins effective selectors, spenders, and recipients directly in command words and immutable checked slots, and fails closed if any `flags` byte sets reserved/raw-data bits.
  - **Strict `DELEGATECALL` Allowlist & Codehash Pinning:** `DELEGATECALL` (`0x00`) is permitted ONLY to explicitly allowlisted, immutable, stateless library addresses whose `keccak256(runtime_bytecode)` is pinned in `contracts/manifest.toml` AND confirmed free of `SSTORE`/`SELFDESTRUCT`/`CALLCODE`/`DELEGATECALL` opcodes during manifest qualification.
  - **Kani Bit-Precise Lowering Proofs:** `cargo kani` formally verifies the 32-byte Weiroll command word packer/unpacker and slot-index bounds (`slot_idx <= 126`, no bit-7 collision, exact `0xFF` sentinel handling).
  - **REVM Storage-Write Diff Assertion:** `HpmInspector` (`hpm-sim`) flags any unexpected storage write to the executing smart account's own address (`AnomalyKind::UntrustedCodeExecution` / critical state-slot mutation guard).

### 3.2 Makina Caliber — Merkle-Policy Bitmap/Leaf Bypass & Governance Hijack

Anchored directly to the live verified ABI in [`contracts/abis/makina/Caliber.json`](../../../contracts/abis/makina/Caliber.json) and deployment `makina_deth_caliber_eth` (`0xD1A2d9DF5db842DA2Ee81075Fa441602B2352915`, `proxy_kind = "Eip1967Beacon"`, `implementation = 0xe5504cf018E67be842B0E6f738D9A32230C05EC3`):

- **Attack Surface:**
  1. **Value-Matched Bitmap Confusion (Legacy Bug):** `.reference/scripts-registry/src/lib.rs:165-178` matched `checked` state slots by byte-value equality (`checked.contains(s)`) rather than slot index. Deduplicated literals or zero placeholders caused silent bitmap miscomputation, and `state.len() > 128` panicked on `127 - i`.
  2. **Second-Preimage / Leaf-Boundary Forgery:** Single-hashed Merkle leaves of 64 bytes can collide with internal tree nodes (64-byte concatenation of two 32-byte child hashes). `MakinaCoreV2` (`Caliber.sol`) uses a **double-hashed leaf** committing commands, masked state, position & token metadata, and instruction type (`managePosition`, `accountForPosition`, `manageFlashLoan`, `harvest`, `swap`). Using the wrong dialect formula (`MediciV1` vs `MakinaCoreV2` vs `MakinaX`) either fails on-chain with `InvalidInstructionProof()` or creates dangerous unchecked mutable slots.
  3. **Mutable Slot Substitution Attack:** Leaving a `recipient`, `spender`, `token`, or `calldata` slot unchecked (`bitmap` bit = `0`) lets a compromised operator redirect funds to an attacker while still satisfying `allowedInstrRoot()`.
  4. **Role / Policy-Root / Beacon Governance Hijack:** Inspecting `Caliber.json` reveals critical privileged control-plane mutations:
     - `scheduleAllowedInstrRootUpdate(bytes32)` $\to$ `NewAllowedInstrRootScheduled(bytes32, uint256 effectiveTime)` $\to$ `AllowedInstrRootSet(bytes32)`
     - `setAuthority(address)` $\to$ `AuthorityUpdated(address)` (OpenZeppelin `AccessManaged` authority swap!)
     - `addInstrRootGuardian(address)` / `removeInstrRootGuardian(address)`
     - `setTimelockDuration(uint256)` / `setCooldownDuration(uint256)`
     - `setMaxPositionIncreaseLossBps` / `setMaxPositionDecreaseLossBps` / `setMaxSwapLossBps` (weakening on-chain `MaxValueLossExceeded()` bounds!)
     - **EIP-1967 Beacon Upgrade:** Because `Machine`, `Caliber`, `Depositor`, `Redeemer`, and `SecurityModule` are all **`Eip1967Beacon`** proxies in `contracts/manifest.toml`, upgrading the Beacon implementation swaps logic across all vaults simultaneously!
  5. **Stale Accounting / Flashloan Reentrancy:** Calling `managePosition` without paired `acctInstruction` or hitting `PositionAccountingStale(posId)` / `RecoveryMode()` / `ManageFlashLoanReentrantCall()` can freeze exits or misprice AUM (`getNetAum()`).
- **HPM Countermeasures:**
  - **Slot-Index-Tracked Bitmap + Golden Vectors:** `hpm-lowering` tracks `SlotCommitment { slot_index: u8, checked: bool }` from typed IR nodes (never byte-equality matching), enforces `state.len() <= 127`, and validates every dialect (`MediciV1`, `MakinaCoreV2`, `MakinaX`) against deployed on-chain golden vectors + Kani proofs.
  - **Strict Checked-Slot Policy:** `hpm-lowering` refuses to mark any `Address` (recipient, spender, target, token), `Bytes4` selector, or `Bytes` calldata slot as unchecked (`checked = false`); ONLY bounded numeric parameters (amounts, min-out, ticks, deadlines) with enforceable policy limits may be mutable.
  - **Pre-Sim Root & Beacon Pinning:** Stage 2 fetches `Caliber.allowedInstrRoot()`, `Caliber.pendingAllowedInstrRoot()`, `Caliber.authority()`, and the EIP-1967 Beacon implementation codehash via eRPC quorum reads. Any mismatch against the pinned manifest or any unexpected pending root update emits `E5015` / `E3032` and blocks execution.
  - **Watchtower Event Subscriptions:** The RPC-only watchtower (Section 4.3) subscribes to `NewAllowedInstrRootScheduled`, `AllowedInstrRootSet`, `AuthorityUpdated`, `TimelockDurationChanged`, `Max*LossBpsChanged`, and Beacon `Upgraded(address)` events to trigger immediate circuit-breaker halts before timelock expiry.

### 3.3 Proxy, Upgrade, Diamond & Metamorphic Drift Between Quote/Sim and Inclusion (`GPT-6.2-sol FC-02`)

**Cross-Spec Proxy Coverage (Reconciled with `SPEC-01` & `SPEC-03`):** Inspection of [`contracts/manifest.toml`](../../../contracts/manifest.toml) proves HPM interacts with **6 concrete proxy architectures** across 38 proxied contracts (of 118 total verified contracts). Following this audit, [`SPEC-01 §3.4`](../../specs/01-hcl-language.md#L215-L249) and [`SPEC-03 §3.1`](../../specs/03-revm-and-fork-verification.md) were expanded to enforce all 6 deployed types **plus** `CREATE2` metamorphic (`E3033`) and EIP-7702 EOA delegation (`E3034`):

| Proxy / Mutation Mechanism | Live Examples in `contracts/manifest.toml` | Storage Slot / Bytecode Pattern to Resolve | Threat Between Sim & Inclusion | HPM Defense (Off-Chain + On-Chain) |
| :--- | :--- | :--- | :--- | :--- |
| **ERC-1967 Direct / Transparent / UUPS** | 22 contracts (Aave v3 Pool, USDC, Bridges, Beefy, etc.) | Slot `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` (impl) & `0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103` (admin) | Admin/UUPS upgrades impl between simulation and block inclusion; new impl drains approved tokens | Separate `proxy_codehash`, `impl_address`, and `impl_codehash` fields; fail-closed `E3032` at Stage 2; for high-value mutable proxies, enforce `extcodehash(impl) == expected` inside `HpmPostConditionGuard` at inclusion time! |
| **ERC-1967 Beacon Proxy** | 7 contracts (Makina `Machine`, `Caliber`, `Depositor`, `Redeemer`, `SecurityModule`, etc.) | Slot `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50` $\to$ `beacon.implementation()` | Single beacon upgrade mutates every Caliber/Machine simultaneously | Two-hop resolution (`proxy -> beacon -> impl`), pinning BOTH `beacon_codehash` and `impl_codehash` + on-chain guard check `IBeacon(beacon).implementation().codehash == expected` |
| **EIP-1167 Minimal Clone** | 4 contracts (Aerodrome v2 & Slipstream CL pools) | Runtime bytecode `363d3d373d3d3d363d73<20-byte-impl>5af43d82803e903d91602b57fd5bf3` | Clone bytecode immutable, *unless* target impl itself is a proxy or metamorphic contract | Parse embedded 20-byte target, recursively verify target is non-proxy (or pin its impl) and hash target runtime bytecode |
| **EIP-2535 Diamond Proxy** | 2 contracts (`PendleRouterV4` Mainnet & Base `0x888888888889758F76e7103c6CbF23ABbF58F946`) | Loupe calls `facetAddress(bytes4 selector)` & `facets()` | `diamondCut()` swaps a single function selector's facet while Diamond proxy `codehash` stays **unchanged**! | Pin per-invoked-selector `(selector -> facet_address, facet_codehash)` in `VerifiedContract` (`ProxyVerificationMode::Eip2535Diamond`); verify `facetAddress(sel).codehash` at Stage 2 (`E3032`) AND in on-chain guard for high-value calls |
| **Compound Unitroller / mToken Delegator** | 3 contracts (Moonwell `Comptroller` `0xfBb2...`, `MErc20Delegator` mUSDC/mWETH) | `comptrollerImplementation()` / `implementation()` (slot `2` / custom storage) | Legacy non-ERC-1967 storage layout invisible to ERC-1967 slot checks | Covered by `ProxyVerificationMode::{CompoundUnitroller, CompoundMTokenDelegator}`; verify via pinned storage slot + view call cross-check (`E3032`) |
| **CREATE2 Metamorphic Contracts** | Untrusted / user-supplied Mode-B `RawBytecode` contracts | Creation bytecode containing `SELFDESTRUCT` (same-tx EIP-6780) or `DELEGATECALL` to mutable code | Contract destroyed and redeployed with malicious bytecode at the exact same address | Disassemble & reject any Mode-B/manifest bytecode containing `SELFDESTRUCT` (`0xFF`) fail-closed (`E3033`) unless explicitly waived in `RiskMandate`; always assert `extcodehash` in atomic guard |
| **EIP-7702 Delegated EOA** (Pectra/Osaka & Base Azul+) | Any EOA target / recipient / sender (`0xef0100 || 20-byte delegate`) | `eth_getCode(eoa)` starts with `0xef0100` (23 bytes) | Recipient EOA unexpectedly runs malicious receive/callback code or sweeps funds on transfer; sender EOA delegation changes nonce/auth semantics | `hpm-sim` & `hpm-registry` explicitly detect `0xef0100` prefix on all senders, recipients, and targets: reject unexpected EIP-7702 code fail-closed (`E3034` / `AnomalyKind::UntrustedCodeExecution`) unless declared via `ProxyVerificationMode::Eip7702DelegatedEoa` with pinned delegate codehash |

### 3.4 Token, Vault, Approval & Execution-Batch Hazards

| Vulnerability Class | Concrete Mechanism & DeFi Protocols Affected | HPM Countermeasures (Static + REVM + On-Chain) |
| :--- | :--- | :--- |
| **ERC-4626 Share Inflation / First-Depositor Donation Attack** | Attacker front-runs first deposit into an empty/low-TVL vault (Beefy/MetaMorpho/Spectra/custom wrapper), donates underlying via direct `ERC20.transfer`, inflating share price so victim's deposit rounds down to `0` shares | 1. **Off-chain/REVM:** Assert `shares_received >= min_shares > 0` and verify vault `totalSupply() >= MIN_TVL_THRESHOLD` (or OpenZeppelin `_decimalsOffset()` virtual shares).<br>2. **On-chain:** Always pass non-zero `min_shares` through `HpmPostConditionGuard` (ERC-4626 `deposit()` lacks native `minShares` parameter!).<br>3. **Custom wrappers:** Inherit OZ `ERC4626` with `_decimalsOffset() >= 3` or mint dead shares on initialization. |
| **Fee-on-Transfer (FoT) & Tax Tokens** | Token deducts transfer tax silently; protocol credits nominal input instead of actual received delta, or `Transfer` event amount mismatches `balanceOf` delta | `hpm-sim` Step 4 reconciles `Transfer` log deltas against actual post-minus-pre `balanceOf` calls and triggers **`AnomalyKind::HiddenTransferTax`** (`SPEC-03 §3.2`). `hpm-routing` marks FoT tokens as adapter-bounded/simulation-backed (`GPT-06`), never reserve-formula-only. |
| **Rebasing Tokens (`stETH`, Aave `aTokens`)** | `balanceOf` changes across blocks or experiences 1–2 wei corner-case share-rounding loss (`stETH` known 1-2 wei issue); `aToken` balances grow per second | Prefer wrapped non-rebasing canonical equivalents (`wstETH` over `stETH`) in HCL strategies; `hpm-accounting` models `stETH`/`aTokens` via underlying index/shares (`Lido` `sharesOf` / Aave `scaledBalanceOf`); allow explicit 2-wei dust tolerance ONLY on flagged rebasing tokens (never silent blanket tolerance). |
| **Read-Only Reentrancy** | Calling a view oracle/vault (e.g., Curve `get_virtual_price()`, Balancer Vault `getPoolTokens`, LP price oracle) mid-execution while a pool is inside an ETH callback and storage balances are transiently inconsistent | 1. **Custom Solidity contracts:** Never read external AMM spot/virtual prices inside callbacks without checking the pool's reentrancy lock (or calling a lock-checking entrypoint).<br>2. **HPM Off-chain/REVM:** `HpmInspector` monitors call-stack re-entry to any already-active contract address (`CALL -> target -> ... -> STATICCALL/CALL target`) and flags `Critical` reentrancy anomalies during simulation; `hpm-accounting` computes Dual Valuation cleanly at top-level state boundaries. |
| **Permit2 / EIP-2612 / EIP-712 Replay & Unbounded Approvals** | 1. Cross-chain replay if `domainSeparator` omits `chainId` or fails to recompute after hardfork.<br>2. Phishing/blind-signing `PermitBatch` or `U256::MAX` approvals with `type(uint48).max` expiry.<br>3. Non-standard ERC-20 (`USDT` `0xdAC17F95...`) reverting when changing non-zero approval to non-zero. | 1. **Zero Unlimited Approvals:** `hpm-flow` Pass 1 emits exact-sum approvals (`U256::MAX` triggers `AnomalyKind::UnexpectedApproval`, `blocks_approval = true`).<br>2. **Zero-First Reset & Post-Tx Revocation:** Prepend `approve(spender, 0)` for flagged tokens (USDT) and append trailing `approve(spender, 0)` inside atomic Weiroll/Guard bundles so residual allowance returns to `0`.<br>3. **Permit2 Hardening:** Enforce single-use `SignatureTransfer` (`permitTransferFrom` with unique nonce + short `deadline <= now + 300s`) over persistent `AllowanceTransfer` whenever possible; EIP-712 clear signing in `hpm-exec` displays domain (`name`, `chainId`, `verifyingContract`), spender, exact token/amount, and expiry. |
| **Multicall3 `msg.value` Reuse & `msg.sender` Context Traps** | 1. Calling `aggregate3Value` with mismatched sum of subcall `value`s strands excess ETH inside Multicall3 (`0xcA11...`, immediately sweepable by MEV bots!).<br>2. Protocol sees `msg.sender == Multicall3` instead of EOA, breaking `transferFrom(msg.sender, ...)`, Aave `borrow` credit delegation, and NFT ownership (`ownerOf`).<br>3. `allowFailure = true` breaks atomicity: a failing swap leaves an earlier approval or unwrap committed. | 1. `hpm-lowering` statically verifies `tx.value == sum(call.value)` (exact equality, zero stranded ETH).<br>2. `hpm-hcl`/`hpm-lowering` checks `!caps.flags.contains(BackendCapFlags::PRESERVES_ORIGIN_MSG_SENDER)` (`BackendCapabilities` bitset in `SPEC-02 §3`) and rejects any action assuming `msg.sender == owner_eoa` on `Multicall3` (`E4005`).<br>3. `allowFailure` defaults strictly to `false`; any optional `allowFailure = true` claim leg requires explicit declaration and fails closed if any economic transfer depends on it. |

### 3.5 MEV, Oracle Manipulation, Base L2 Sequencer/Fee Hazards & Cross-Chain Bridge Threats

#### A. MEV, Sandwich, JIT Liquidity & Oracle Manipulation
- **Threat:** Public mempool broadcasts of swaps, LP mints/burns, or Pendle trades expose transactions to front-running/sandwiching (draining output down to `minAmountOut`), Uniswap v3 / Aerodrome CL JIT liquidity sniping, and in-block spot-price oracle manipulation (as seen in legacy `.reference/curve-watcher/amm-watcher/contracts/src/PricingLib.sol`, which lacked Chainlink staleness/positivity checks and priced Curve LPs from spot `balances(i)`).
- **Countermeasures:**
  1. **Tight On-Chain Bounds Derived from REVM Replay:** Never use loose default slippages or `minAmountOut = 0` or `deadline = type(uint256).max`. `hpm-lowering` computes exact `U256` `min_amount_out` from REVM-verified output minus `RiskMandate.max_slippage_bps` (using Creusot-verified `hpm-kernel::fixed_point`), paired with a tight `deadline = block_timestamp + max_ttl_secs` (default `120s`–`300s`).
  2. **Private Orderflow / MEV-Protected RPC Broadcast:** On Ethereum Mainnet (`chain_id = 1`), `hpm-exec` routes signed `eth_sendRawTransaction` broadcasts through MEV-protected submission endpoints (`rpc.mevblocker.io`, Flashbots Protect, or user-configured private builders — strictly **separate** from read-only state upstreams in `erpc`!) when `RiskMandate.mev_protection == PrivateSubmission`.
  3. **Oracle Safety Rules:** Any Chainlink feed consumed by HPM off-chain or in Solidity MUST assert: `answer > 0`, `updatedAt != 0`, `block.timestamp - updatedAt <= heartbeat`, `answeredInRound >= roundId`, and L2 Sequencer Uptime Feed check on Base/Optimism/Arbitrum! Never derive valuation solely from AMM spot reserves; Dual Valuation (`SPEC-04`) cross-checks on-chain mark against REVM unwind realizable output.

#### B. Base L2 Sequencer Downtime, L1 Data-Fee Spikes & Hardfork Divergence (`GPT-6.2-sol FC-08`)
- **Threats Specific to Base (`chain_id = 8453`):**
  1. **Sequencer Downtime & Grace Period:** If Base's sequencer pauses and restarts, stale Chainlink/Pyth prices and queued liquidations execute immediately upon resumption.
  2. **L1 Blob / Data-Availability Fee Spikes & Jovian Operator Fee:** Under Fjord/Ecotone/Jovian/Azul/Beryl/Cobalt, a sudden Ethereum L1 blob-fee spike can inflate Base's `L1BlockInfo` L1 data fee (`L1FeeVault` `0x4200...001a`) by 10–100×, turning a small rebalance net-negative even when L2 execution gas is cheap!
  3. **Wrong EVM Rules / Precompile Drift:** Simulating Base with an Ethereum-only EVM misprices L1/operator fees and misses Base-specific precompiles/hardforks (Azul, Beryl, Cobalt).
- **Countermeasures:**
  - **L2 Sequencer Uptime Check:** Before signing any Base/OP/Arbitrum bundle involving lending or oracle-sensitive protocols, Stage 2 reads the canonical Chainlink L2 Sequencer Uptime Feed (`Base: 0xBCF85224fc0756B9Fa45aA7892530B47e10b6433`), verifying `answer == 0` (sequencer UP) AND `block.timestamp - startedAt >= 3600` (1-hour post-recovery grace period).
  - **Explicit `base-common-evm 1.4.2` + Max Total Fee Cap:** `hpm-sim` computes L2 execution fee, Fjord L1 DA fee, and Jovian operator fee as separate line items (`GasBreakdown` in `SPEC-03`), fails closed with `SimError::UnsupportedFork` on unrecognized Base upgrade timestamps (`FC-08`), and enforces `RiskMandate.max_total_fee_base` across all three fee components before signing.

#### C. Cross-Chain Bridge Finality, Reorg, Double-Claim & Refund Hazards (`GPT-6.2-sol FC-07`)
- **Threats:**
  1. **Premature Destination Execution Before Finality:** Acting on `unsafe`/`latest` L2 blocks or unfinalized L1 blocks that later reorg strands or double-spends destination liquidity.
  2. **Duplicate Event / Out-of-Order Observation:** Observing an Across v3 `FilledV3Relay` or CCTP `MessageReceived` log twice across RPC failovers or restarts could trigger duplicate destination execution.
  3. **Stranded Funds / Unclaimed Refunds:** Across v3 unfilled intents expire at `fillDeadline` and refund on the *source* chain; CCTP v2 requires an external signed attestation (either external relayer or explicit opt-in self-relay); Stargate/CCIP can pause or revert destination execution requiring manual retry.
  4. **`parallel_pre_async` Side-Effect Contamination:** If Wave 0 destination actions consume shared allowances, nonce lanes, cooldowns, or portfolio risk headroom and the source bridge reverts/refunds, the portfolio is left in an unbalanced or over-exposed state.
- **Countermeasures:**
  - **Adapter-Specific Finality Thresholds:** `hpm-bridge::ArrivalVerifier` waits for canonical finalized/safe confirmations (Ethereum `finalized` / `safe` beacon checkpoints or adapter-specific proof finality; OP Stack/Base L1-derived `safe` vs `unsafe` tracked explicitly) and verifies **both** canonical receipt log AND actual destination `balanceOf` delta.
  - **Durable Saga + TLA+/TLC At-Most-Once Credit Reservation:** Persisted in `redb` before broadcast; every settled bridge credit is keyed by `(bridge_protocol, intent_id, dest_tx_hash, log_index)` and atomically reserved at most once (`SPEC-02 §4.3`).
  - **Mandatory Fresh Re-Sim + Re-Approval:** Wave 1+ destination bundles are NEVER pre-signed; post-arrival execution always runs fresh Stage 2 observation $\to$ lowering $\to$ REVM simulation $\to$ new `ExecutionId` approval.

---

## 4. On-Chain Runtime Invariants, Atomic Post-Condition Guards & Watchtower Architecture

Off-chain REVM simulation proves a transaction is safe **at snapshot block $B$**, NOT at inclusion block $B + k$ (`GPT-6.2-sol FC-10`: state drifts between approval and mining!). Defense-in-depth therefore requires **on-chain atomic post-condition enforcement** AND **continuous RPC-only runtime monitoring**.

### 4.1 Atomic On-Chain Post-Condition & Slippage Guard Pattern (`HpmPostConditionGuard.sol`)

For multi-step strategies, raw call sequences, or protocols lacking native slippage/deadline/health checks (such as raw ERC-4626 `deposit`/`redeem`, multi-hop Weiroll batches, or external 1inch calldata), HPM wraps execution inside a **stateless, non-custodial, immutable** on-chain guard (invoked as the final command in Weiroll or wrapping the atomic batch):

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Balance {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @title HpmPostConditionGuard (Normative Reference Blueprint)
/// @notice Stateless atomic inclusion-time invariant verifier closing GPT-6.2-sol FC-02 & FC-10.
///         Holds zero funds, zero privileged admin keys, and zero upgradeability.
library HpmPostConditionGuard {
    error DeadlineExpired(uint256 nowTs, uint256 deadline);
    error CodehashMismatch(address target, bytes32 expected, bytes32 actual);
    error MinBalanceNotMet(address token, address account, uint256 minExpected, uint256 actual);
    error MaxSpendExceeded(address token, address account, uint256 maxSpend, uint256 actualSpend);
    error ResidualAllowanceNonZero(address token, address owner, address spender, uint256 remaining);

    struct CodehashCheck {
        address target;       // Contract or resolved implementation address
        bytes32 expectedHash; // Pinned extcodehash from contracts/manifest.toml
    }

    struct BalanceFloorCheck {
        address token;        // address(0) for native ETH
        address account;      // Beneficial owner / vault
        uint256 minPostBal;   // Exact U256 minimum post-execution balance
    }

    struct ZeroAllowanceCheck {
        address token;
        address owner;
        address spender;
    }

    /// @dev Enforces deadline, pinned runtime codehashes, balance floors, and zero residual allowances.
    function assertPostConditions(
        uint256 deadline,
        CodehashCheck[] calldata codeChecks,
        BalanceFloorCheck[] calldata balanceFloors,
        ZeroAllowanceCheck[] calldata zeroAllowances
    ) external view {
        if (block.timestamp > deadline) {
            revert DeadlineExpired(block.timestamp, deadline);
        }
        uint256 len = codeChecks.length;
        for (uint256 i = 0; i < len; ) {
            bytes32 actual = codeChecks[i].target.codehash;
            if (actual != codeChecks[i].expectedHash) {
                revert CodehashMismatch(codeChecks[i].target, codeChecks[i].expectedHash, actual);
            }
            unchecked { ++i; }
        }
        len = balanceFloors.length;
        for (uint256 i = 0; i < len; ) {
            BalanceFloorCheck calldata chk = balanceFloors[i];
            uint256 bal = chk.token == address(0)
                ? chk.account.balance
                : IERC20Balance(chk.token).balanceOf(chk.account);
            if (bal < chk.minPostBal) {
                revert MinBalanceNotMet(chk.token, chk.account, chk.minPostBal, bal);
            }
            unchecked { ++i; }
        }
        len = zeroAllowances.length;
        for (uint256 i = 0; i < len; ) {
            ZeroAllowanceCheck calldata alw = zeroAllowances[i];
            uint256 rem = IERC20Balance(alw.token).allowance(alw.owner, alw.spender);
            if (rem != 0) {
                revert ResidualAllowanceNonZero(alw.token, alw.owner, alw.spender, rem);
            }
            unchecked { ++i; }
        }
    }
}
```
> **Why this closes `FC-02` and `FC-10` on-chain:** Even if a pool reserve shifts, an MEV searcher sandwiches an intermediate swap, or an ERC-1967/Beacon proxy upgrades in the very same block before our tx executes, `assertPostConditions` reverts the **entire** atomic transaction on-chain (leaving only bounded revert gas paid and zero principal lost!). For lending protocols (Aave v3, Morpho, Moonwell), an additional `HealthFactorCheck` invokes the pinned pool's `getUserAccountData` / market health view and reverts if post-tx `healthFactor < minHealthFactor`.

### 4.2 Silent Failure Detection — Gnosis Safe `ExecutionFromModuleFailure` & Inner-Frame Auditing

Adopted from our legacy audit of `.reference/curve-watcher` ([`curve-watcher-audit.md`](../legacy-audit/curve-watcher-audit.md)) and hardened in `SPEC-03`:
- Gnosis Safe's `execTransactionFromModule` catches inner reverts and emits **`ExecutionFromModuleFailure(address indexed module)`** (`topic0 = keccak256("ExecutionFromModuleFailure(address)") = 0xacd2c8702804128fdb0db2bb49f6d127dd0181c13fd45dbfe16de0930e2bd375`) while the outer EVM transaction returns **`status == 1`**!
- Similarly, ERC-4337 `EntryPoint` emits `UserOperationRevertReason` while the outer `handleOps` bundle succeeds, and `Multicall3` with `allowFailure = true` swallows inner reverts.
- **Binding Rule:** Both `hpm-sim` (pre-broadcast) AND `hpm-exec` / watchtower receipt verifiers (post-broadcast) MUST inspect the full log set and `CallFrame` tree for:
  1. `ExecutionFromModuleFailure(address)`
  2. `UserOperationRevertReason(...)`
  3. Any `Multicall3` `Result.success == false` return element
  4. Any inner `CallFrame` revert on a non-optional step
  Any occurrence marks the bundle **FAILED** (`can_approve = false` / incident alert).

### 4.3 RPC-Only On-Chain Anomaly Watchtower (Improving Strictly Upon `.reference/curve-watcher`)

`.reference/curve-watcher` proved the operational need for continuous on-chain position monitoring, but failed critically due to: lossy `tokio::sync::broadcast(512)`, `panic = 'abort'` + 367 `.unwrap()`/`.expect()` sites (a Slack timeout killed the recovery bot!), inline private keys in strategies, `f64` monetary math, unchecked Chainlink oracles in `PricingLib.sol`, static 6-router mempool filters, and leaked secrets.

HPM's **RPC-Only Watchtower Architecture** (Phase 4–5 optional daemon service, strictly **read-only / alert-and-circuit-break**, zero auto-signing keys!) replaces every legacy flaw:

| Dimension | Legacy `.reference/curve-watcher` (REJECTED) | HPM RPC-Only Watchtower (ADOPTED DESIGN) |
| :--- | :--- | :--- |
| **Data Plane** | Direct `ethers 2.0` WebSocket + Tenderly + Hypernative HTTP webhook | **100% RPC-only via local `erpc`** (quorum reads for critical governance/proxy slots + chunked `eth_getLogs` + canonical block-hash parent chaining) |
| **Event Bus & Reliability** | Lossy `tokio::sync::broadcast(512)` + `panic = 'abort'` + `.unwrap()` on I/O | Durable **`redb` write-ahead event queue** + priority lanes (`P0 Governance/Proxy/Depeg > P1 HealthFactor/Liquidity > P2 Telemetry`) + zero-panic `Result` handling + keyed `governor` alert hysteresis/rate-limiting |
| **Custody & Circuit Breaker** | Held live `Signer` inside strategies; auto-signed Flashbots bundles without policy checks | **Zero signing keys (`hpm-exec` isolated)!** Watchtower only (a) sets a persistent **Circuit-Breaker Halt Flag** in `redb`/API preventing new approvals, (b) emits signed-free pre-simulated **Emergency Exit Plan Drafts** (`PlanResponse`), and (c) pages operators via redacted webhooks/OTEL alerts |
| **Monitored Invariants** | Static 6 routers + spot-balance `PricingLib.sol` (`f64`) | Exact `U256` monitors across:<br>1. **Proxy/Beacon/Diamond Watch:** `Upgraded(address)`, `BeaconUpgraded(address)`, `DiamondCut(...)`, and periodic `eth_getCode`/`eth_getStorageAt` diff vs `contracts/manifest.toml`.<br>2. **Makina Governance Watch:** `NewAllowedInstrRootScheduled`, `AllowedInstrRootSet`, `AuthorityUpdated`, `TimelockDurationChanged`, `Max*LossBpsChanged`, `Slash` (`SecurityModule.json`).<br>3. **Lending & Liquidity Health:** Aave/Moonwell/Morpho `healthFactor < warning_band`, available withdrawal liquidity ratio (exact `U256`, never `f64`), Base L2 sequencer uptime & L1 DA fee spikes.<br>4. **Valuation Spread & Depeg Watch:** Continuous Dual Valuation (`onchain_mark_base` vs local REVM unwind `swap_realizable_base`) detecting emerging exit traps or LST/stablecoin depegs. |
| **REVM Execution** | Blocking `EthersDB::block_on` on Tokio async worker threads with disabled EVM checks | Dedicated bounded blocking pool (`revm =42.0.1` + `base-common-evm 1.4.2`) with ALL EVM checks enabled and EIP-1898 block-hash pinning |
