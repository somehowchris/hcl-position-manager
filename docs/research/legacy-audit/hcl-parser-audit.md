# Audit: `hcl-parser-inline` (2026-09-30) vs `hcl-parser-inline-2025-03`

**Audited Paths:**
- Newer workspace: `.reference/hcl-parser-inline/` (105 tracked-equivalent files, 2026-09-30 G0 baseline, repo `definfer/deref`)
- Earlier prototype: `.reference/hcl-parser-inline-2025-03/` (13 files, 2025-03-14..20 flight prototype)

**Diff Check:** `diff -rq .reference/hcl-parser-inline/experiments/hcl-parser .reference/hcl-parser-inline-2025-03` confirms the two trees are **byte-for-byte identical** across all 13 files; the only difference is `PROVENANCE.md` added when the 2026 workspace froze the 2025 prototype under `experiments/hcl-parser/`.

---

## 1. Executive Comparison

| Dimension | `hcl-parser-inline-2025-03` (Prototype) | `hcl-parser-inline` (2026-09-30 Workspace) |
|---|---|---|
| **Maturity** | Uncompilable 3-binary scratch prototype (`1,404` LOC) | Gate G0 baseline (`11,621` LOC across `domain`, `xtask`, `compat`); `language`, `engine`, `interfaces`, `testkit`, `bins/deref` are **1–2 line stubs** |
| **Build Status** | **FAILS** (`E0308` at `src/main.rs:304:24` — `Vec<U256>` stored in `Vec<Dynamic>`) | Passes `cargo build/test/clippy/doc --locked` (144 unit/integration tests) + `compat/stack-qualification` (2 smoke tests) + `cargo deny check` + `cargo xtask no-dyn` |
| **HCL Stack** | `hcl-rs 0.18.4` (drops source spans) + `rhai 1.21.0` | `hcl-edit 0.9.7` / `hcl-primitives 0.1.12` (span-preserving); `rhai` banned in `deny.toml` |
| **Ethereum Stack** | Deprecated `ethers 2.0.14` (`LocalWallet`, `SignerMiddleware`, `k256`, `eth-keystore`, `coins-bip32/39`) | Qualified single-family Alloy `1.7.3`/`2.5.0` + `revm =42.0.1` + `alloy-evm =0.38.0` + `base-common-evm 1.4.2`; `ethers` & `secp256k1` permanently banned |
| **Type Erasure (`dyn`)** | 12 `Box<dyn Error>`, `rhai::Dynamic`, `Arc` | **0 `dyn`** in workspace code; enforced by token-level Rust lexer gate `cargo xtask no-dyn` + `clippy.toml` |
| **Determinism** | `std::collections::HashMap` iteration, `Address::random()` in "compile-time" `account()` | `HashMap`/`HashSet` forbidden via `clippy.toml`; `BTreeMap`/`BTreeSet` + hand-written BLAKE3 `CanonicalWriter` |
| **Signing Boundary** | `--private-key` CLI flag in `argv`; `Args` derives `Debug`; dry-run loads signer | Strict isolation: 15 key-custody crates banned at G0 (`deny.toml`), staged G3/G12 wrapper boundary; zero signer types in `domain` |

---

## 2. Exact Rust / Alloy / REVM / Reth / Base Compatibility Findings

Every version below is extracted verbatim from `.reference/hcl-parser-inline/compat/stack-qualification/REPORT.md`, `Cargo.toml`, `Cargo.lock`, `compat/reth-family/*`, `docs/adr/0001-ethereum-stack-pins.md`, and `docs/gates/G0.md` (qualified 2026-09-30).

### 2.1 Toolchain & Workspace Settings

- **Rust toolchain:** `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1`, `clippy 0.1.98`
- **Cargo settings:** `edition = "2024"`, `resolver = "3"`, `CARGO_INCREMENTAL=0`, `[profile.dev] debug = "line-tables-only"`, `[profile.dev.package."*"] debug = false`
- **Tooling:** `cargo-deny 0.20.2`, `gungraun 0.19.4` (with matching `gungraun-runner 0.19.4` in `bench/Dockerfile`), `criterion 0.8.2`, `proptest 1.11.0`, `miette 7.6.0`, `hcl-edit 0.9.7`, `blake3 1.8.7`, `tokio 1.53.1`

### 2.2 Qualified Execution Stack (`compat/stack-qualification`)

All dependencies declare `default-features = false` unless noted. Lockfile: 430 packages (419 crates.io, 10 git from `base/base`, 1 path).

| Crate | Declared Requirement | Qualified Locked Version | Declared Features | Resolved Features / Notes |
|---|---|---|---|---|
| `revm` | `=42.0.1` | `42.0.1` | `std`, `c-kzg`, `blst`, `portable`, `memory_limit` | Drops default `secp256k1` and `tracer`; `serde` enabled transitively. Explore-mode `optional_balance_check` / `optional_no_base_fee` exist in 42.0.1 but are **not** enabled in default builds. |
| `revm-{handler,inspector,precompile}` | via `revm` | `42.0.1` | via `revm` | Normal publish split with 42.0.0 sub-crates |
| `revm-{bytecode,context,context-interface,database,database-interface,interpreter,primitives,state}` | via `revm` | `42.0.0` | via `revm` | Not a mismatch; how `revm 42.0.1` is published |
| `revm-inspectors` | `0.42` | `0.42.2` | `std` | `anstyle`, `serde`, `std` |
| `alloy-evm` | `=0.38.0` | `0.38.0` | `std` | Enables `k256` on `alloy-consensus` (cannot be switched off with 0.38.0) |
| `base-common-evm` | git `https://github.com/base/base`, rev `5034ef80bc90261ff6c4841fdf4baed34283abad` | `1.4.2` | **none** | Default features would pull in `secp256k1`! `std` only adds unscheduled EIP-8130 (Zenith). Pulls 10 `base-*` crates (~160 MiB checkout). |
| `base-common-chains` | same git rev | `1.4.2` | **none** | Provides `ChainUpgrades::mainnet()` |
| `alloy-primitives` | `1.7.3` | `1.7.3` | `std`, `serde` | Pulls `ruint 1.20.1` (root lock has `1.20.0`), `paste 1.0.15` (`RUSTSEC-2024-0436`, compile-time proc-macro only) |
| `alloy-json-abi` | `1.7.3` | `1.7.3` | `std`, `serde_json` | ABI JSON import & selectors |
| `alloy-dyn-abi` | `1.7.3` | `1.7.3` | `std` | Plain enums (`DynSolType`/`DynSolValue`), no `dyn` in API |
| `alloy-sol-types` (dev) | `1.7.3` | `1.7.3` | `std` | Static `sol!` bindings for tests/known adapters |
| `alloy-{consensus,eips,rpc-client,transport-http,rpc-types-eth,json-rpc}` | `2.3` | **`2.5.0`** | Minimal (`reqwest` only on `rpc-client`; **none** on `transport-http`) | Dropping `transport-http` defaults avoids `reqwest-default-tls` & OpenTelemetry `traceparent`. Note: TLS (`rustls`) is **not yet qualified** in `compat/stack-qualification`. |
| `alloy-rlp` | `0.3.16` | `0.3.16` | `std` | — |
| `alloy-trie` | `0.9.4` | **`0.9.8`** | `std` | — |
| `alloy-hardforks` (dev) | `0.4.9` | `0.4.9` | none | Already transitive via `alloy-evm` |
| `yoke-derive` (transitive) | via `yoke 0.8.3` | **`0.8.4`** | — | **Critical lockfile note:** `0.8.3` was yanked on crates.io on 2026-09-30 (`G0.md` E19/E27/E31); `0.8.4` avoids adding a duplicate `synstructure 0.13` (which `0.8.2` would cause). `REPORT.md §8` line 325 is stale and still prints `0.8.3`. |

### 2.3 Hard-Won EVM / Fork / Dependency Compatibility Findings (Adopt These Exact Rules!)

1. **`op-revm` MUST BE REJECTED for Base:** crates.io `op-revm` requires `revm ^38`, which cannot coexist with `revm 42.0.1` / `alloy-evm 0.38.0` / `reth v2.5.2`. Moreover, the Optimism monorepo is ~1.1 GiB and implements OP Stack semantics rather than Base's own hardfork ladder (**Azul**, **Beryl**, **Cobalt**). Base runs through `base_common_evm::BaseEvmFactory` using the exact same `alloy_evm::{EvmFactory, Evm}` traits as mainnet.
2. **No `SpecId` for BPO1/BPO2 in REVM 42:** Execution stays on `SpecId::OSAKA`. BPO forks are purely configuration via `alloy_eips::eip7840::BlobParams` passed to `EvmEnv::for_eth_block(header, chain_spec, chain_id, Some(blob_params))` (`BlobParams::bpo2()` = target 14, max 21, update fraction `11_684_671`, `max_blobs_per_tx = 6`, EIP-7825 `tx_gas_limit_cap = 2^24`). **Subtle trap:** `CfgEnv::blob_base_fee_update_fraction` exists in REVM 42, but the handler **never reads it** and `for_eth_block` does not set it; the caller **must** supply the timestamp-appropriate `BlobParams` or blob gas is silently mispriced (72 wei under BPO2 vs 21,689 wei under Prague at `excess_blob_gas = 50_000_000`).
3. **Verified Fork Timestamps (`tests/smoke.rs`):**
   - **Ethereum Mainnet** (`EthSpec::mainnet()`): Osaka `1_764_798_551` (2025-12-03T21:49:11Z), BPO1 `1_765_290_071` (2025-12-09T14:21:11Z), BPO2 `1_767_747_671` (2026-01-07T01:01:11Z), Amsterdam `ForkCondition::Never`.
   - **Base Mainnet** (`ChainUpgrades::mainnet()` at `5034ef8`): Jovian `1_764_691_201` (2025-12-02T16:00:01Z), Azul `1_779_991_200` (2026-05-28T18:00Z), Beryl `1_782_410_400` (2026-06-25T18:00Z), Cobalt `1_790_791_200` (2026-09-30T18:00Z), Denim unscheduled.
4. **REVM 42 & Base API Quirks (`REPORT.md §3.3`):**
   - `EthEvmFactory` is `#[non_exhaustive]`; construct via `default()`.
   - `ExecutionResult::gas_used()` is deprecated in REVM 42 (EIP-8037); use **`tx_gas_used()`**.
   - `Context::base()...build_base()` with `()` inspector does **not** implement `alloy_evm::Evm`; `BaseEvmFactory::create_evm` (with `NoOpInspector`) does.
   - `BaseEvmEnvBuilder` (`base-execution-evm`) pulls in `reth` — mirror its env setup manually (chain ID 8453, EIP-7825 cap from Azul on, fixed blob price `{excess: 0, price: 1}`) to keep `reth` out of the core simulator.
   - Base's handler reloads `L1BlockInfo` from the `L1Block` predeploy storage unless `l2_block == block_number`. On Base, base fee is credited to `BaseFeeVault` (`0x4200…0019`, not burned), Fjord L1 data fee to `L1FeeVault` (`0x4200…001a`), and Jovian operator fee to `OperatorFeeVault` (`0x4200…001b`).
5. **Zero `secp256k1` & Zero Core-Crate Duplicates (`REPORT.md §4–§5`):**
   - `alloy-primitives`, `ruint`, `revm*`, and `alloy-evm` each have **exactly one version** in the lockfile (host proc-macro `base-precompile-macros` causes same-version dual entries in `cargo tree -d`, so CI must use the version-aware `awk`/`uniq -d` check from `REPORT.md §4`).
   - `secp256k1` is **absent** from compiled graphs on all targets (present in `Cargo.lock` only as unactivated optional deps of `alloy-consensus`, `alloy-primitives`, `revm-precompile`; `cargo tree -i secp256k1` returns "ambiguous", so CI must grep `cargo tree -e all --target all` per `REPORT.md §5`).
   - Unavoidable transitive version duplicates (warnings only): `base64` (0.22/0.23), `block-buffer`/`crypto-common`/`digest`/`sha2` (RustCrypto 0.10 vs 0.11), `cpufeatures` (0.2/0.3), `darling*` (0.23/0.24), `syn` (2.0/3.0).
6. **Reth Family Isolation (`compat/reth-family/`, CI-ONLY — CURRENTLY UNVERIFIED!):**
   - Mainnet pin: `reth-ethereum` from `paradigmxyz/reth` tag `v2.5.2` (`5a6940e351fed80458fe6c9da8581cbe4b8bd036`), features `cli`, `node`, `exex`.
   - Base pin: `base-node-runner` from `base/base` rev `5034ef80bc90261ff6c4841fdf4baed34283abad` + `reth-exex` from `base/reth` tag `base-v2.5.2.6` (`5877708bbf9219c44758cd2ce28a365f738661f7`).
   - **Critical linker trap:** `reth-mdbx-sys` declares **no `links` key**, so putting `paradigmxyz/reth` and `base/reth` in the same Cargo workspace causes duplicate bundled `libmdbx` link collisions! They **must** stay in separate standalone workspaces outside the root workspace.
   - **Status warning:** `gh workflow run extended.yml -f job=reth-family` was **never dispatched** in the archived snapshot — actual resolution, `cargo check` under Rust 1.98.1, and transitive git sources of `base-node-runner` (`alloy-rs/evm2`, `sigp/discv5`, `succinctlabs/sp1-cluster`) remain **UNVERIFIED**.

---

## 3. Deep Code Audit of `hcl-parser-inline` (`crates/domain`, `xtask`, `bench`)

### 3.1 Genuinely Strong Patterns to Adopt

1. **`crates/domain/src/policy.rs` (983 lines) & `ids.rs` (463 lines):**
   - Textbook defensive serde: `BorrowAuthorityWire::Forbidden {}` works around serde's quirk of ignoring extra keys beside internally tagged unit variants even under `deny_unknown_fields` (`policy.rs:160-171`).
   - `unique_set` and `LimitsVisitor` reject duplicate JSON array entries and duplicate map keys instead of silently overwriting (`policy.rs:631-700`).
   - `AssetId` strictly enforces `<decimal_chain_id>:native` or `<decimal_chain_id>:<EIP-55 checksummed address>` — rejects chain names, leading zeroes, missing `0x`, all-lowercase/all-uppercase addresses, and invalid checksums (`ids.rs:194-221`).
   - `HealthBand` & `Health::check_band` compare via 512-bit cross-multiplication (`Ratio::cmp_bps`) with explicit `Health::NoDebt` (never division-by-zero or fake infinity) and explicit `BorrowAuthority::{Forbidden, Permitted { cap }}`.
   - `RiskMandate::canonical_hash` writes sorted sets keyed by stable IDs (`chain.id()`, `protocol.tag()`) into a BLAKE3 `new_derive_key` `CanonicalWriter` — immune to JSON formatting, key order, and enum declaration order.
2. **`crates/domain/src/amount.rs` (528 lines):**
   - `Quantity`, `Shares`, `Debt`, `BaseValue` distinguish economic kinds at the Rust type level, carry `AssetId`, forbid operator overloading, and require explicit `Rounding::{Down, Up}` on `mul_div_u256` (exact `U512` intermediate).
3. **`crates/domain/src/stage.rs` (359 lines), `effect.rs` (143 lines), `ir.rs` (644 lines), `diag.rs` (456 lines):**
   - `Transaction<T>` contains **no `T` field** (`PhantomData<fn() -> T>` + `RuntimeBinding`) — structurally impossible to turn a transaction output into a compile-time literal!
   - Closed `EffectSet` bitset (`Pure`, `ChainRead`, `ExternalQuote`, `OnchainWrite`, `Assert`, `EmitSignal`) — no file/shell/network effect exists.
   - Stable append-only `DiagCode` registry (`E0xxx`..`E7xxx`, `W2xxx`, `W3xxx`) with canonical sorting and machine-applicable `TextEdit` remediations.
4. **`xtask/src/{no_dyn,lexer,fsutil,workspace_policy}.rs`:**
   - Real token-level Rust lexer (handles nested block comments, raw/byte/C strings, lifetimes vs chars, `rustc_lexer::strip_shebang` rules, Unicode `Pattern_White_Space`) that catches `dyn`, `downcast*`, `as_any`, `any::Any`, `#[path]`, `include!`, and pre-2021 editions.
   - `fsutil.rs` refuses symlinks and case-insensitive `.gitignore` collisions (macOS vs Linux determinism).
5. **`bench/{Dockerfile,run.sh,README.md,result-schema.json}`:**
   - Honest 1-vCPU measurement discipline: prebuilt image, `--cpus=1 --cpuset-cpus=0 --memory=2g --network=none`, records cgroup v2 `cpu.max` and `cpu.stat` throttling delta, separates timing (Criterion), allocation lifecycle (counting allocator), and instruction counts (Gungraun/callgrind), and enforces `bench = false` on all lib/bin targets via `workspace_policy.rs`.
6. **`docs/licences.md`:**
   - Clear third-party IP hygiene: never commit BUSL-1.1 source/artifacts/state dumps (`makina-core`, `makina-x`, `aave-v3-origin`); reject `weiroll-rs` (all rights reserved, no license!) and `uniswap_v3_math` (GPL port); write protocol math clean-room.

### 3.2 Newly Discovered Defects & Limitations in `hcl-parser-inline` (Must Fix Before Adopting!)

Even this high-standard G0 codebase has **3 subtle production bugs** we caught during line-by-line inspection, plus **3 deferred G0 defects** and **major scope gaps**:

1. **[NEW — HIGH] `Known::and_then` silently promotes `Stale` to `Known` (`crates/domain/src/stage.rs:273-281`):**
   ```rust
   pub fn and_then<U>(self, f: impl FnOnce(T) -> Known<U>) -> Known<U> {
       match self {
           Known::Known(v) => f(v),
           Known::Stale { value, .. } => f(value), // <-- BUG: drops `at` & `older_than`!
   ```
   Line 284 claims `accept_stale` *"is the only way to promote `Stale` to `Known`"*, yet `and_then` passes the stale value to `f` and returns `f(value)` directly—if `f` returns `Known::Known(u)`, staleness is **silently erased**! Fix: either propagate `Stale` (wrapping `Known(u)` back into `Stale { value: u, at, older_than }`) or refuse to invoke `f` on `Stale` and return `Stale` / error.
2. **[NEW — MEDIUM] `SourceFile::line_col` panics on mid-UTF-8 byte offsets (`crates/domain/src/evidence.rs:344`):**
   `&self.text[line_start as usize..offset as usize]` panics if `offset` lands inside a multibyte UTF-8 character, violating our zero-panic standard (note `SourceFile::slice` on line 358 uses `.get(...)`, proving the author forgot non-char-boundary safety in `line_col`). Fix: walk back to `self.text.floor_char_boundary(offset)` (stable in Rust 1.91+) or use `.get()`.
3. **[NEW — MEDIUM] `DepGraph` panic surfaces & unnecessary clone (`crates/domain/src/graph.rs:96, 117, 143-166, 317, 331`):**
   - `add` and `add_dep` call `assert!()` (panics) and `node`/`deps`/`state`/`mark_*` do unchecked slice indexing `&self.nodes[idx.i()]` (panics on invalid `GraphIdx`). For zero-panic production code, return `Result`/`Option` or use bounded typed indices.
   - `block_dependents` (`graph.rs:331`) executes `for &r in &self.rdeps[cur.i()].clone()` — cloning a `Vec<GraphIdx>` per BFS step purely to appease the borrow checker (trivial to fix by indexing `self.rdeps` by index or splitting struct borrows `&self.rdeps` vs `&mut self.state`).
   - Silent `u32::MAX` saturation in `u32::try_from(len).unwrap_or(u32::MAX)` across `ir.rs`, `evidence.rs`, `diag.rs`, `graph.rs`, `policy.rs` would alias distinct IDs if ever hit; return checked `Err` instead.
4. **[DEFERRED IN G0.md — MUST FIX] `Ratio` violates Rust's `Eq`/`Hash`/`Ord` contract (`G0.md` F18, `amount.rs:163-218`):**
   `Ratio` derives `PartialEq`, `Eq`, and `Hash` structurally on `(num, den)`, while manual `Ord` compares by cross-multiplication (`num * other.den <=> other.num * den`). Thus `Ratio(1, 2).cmp(&Ratio(2, 4)) == Equal` while `Ratio(1, 2) != Ratio(2, 4)` — **undefined logical behavior in `BTreeMap`/`BTreeSet`!** Fix: either normalize by `gcd(num, den)` in `Ratio::new` or implement `PartialEq`/`Eq`/`Hash` consistently with canonical reduced form.
5. **[DEFERRED IN G0.md — MUST FIX] `Health` & `Ratio` serde bypass invariants (`G0.md` F6):**
   Deriving `Deserialize` on `Ratio` allows deserializing `den == 0` (violating the `den != 0` invariant!) and accepts unknown fields. Wrap through strict wire structs just like `BorrowAuthorityWire`.
6. **[SCOPE GAP] 5 of 6 crates are empty stubs & `Chain`/`Protocol` are too narrow:**
   `crates/{language,engine,interfaces,testkit}` and `bins/deref` contain literally 1–2 lines (`fn main() {}`). `Chain` only has `{Mainnet, Base}` and `Protocol` only has 12 variants; our HCL Position Manager targets Top-50 protocols and cross-chain bridging (needs extensible closed registry). Also `REPORT.md §8` line 325 still lists yanked `yoke-derive@0.8.3`, and neither `bench` baselines nor `reth-family` CI checks have ever executed.

---

## 4. Ruthless Autopsy of `hcl-parser-inline-2025-03` (Reject Code; Keep Corpus)

We verified all 26 findings recorded in `hcl-parser-inline/docs/experiment-audit.md` directly against `.reference/hcl-parser-inline-2025-03/src/{main.rs,eth_script.rs,inspect.rs}` and all 6 `.hcl` files. Key reasons the 2025 prototype MUST be completely rejected as code:

1. **Does not compile (`src/main.rs:304`):** `u256` closure constructs `RuntimeFunction { args: vec![value] }` (`Vec<U256>`) for a field typed `Vec<Dynamic>` (`E0308`).
2. **Broken parsing & silently dropped actions:** `deposit_script.hcl:48` writes `call = "morpho_vault.depositInVault"` (string), but `eth_script.rs:583` only matches `Expression::FuncCall` and has no `else`, silently dropping the action; worse, `eth_script.rs:592` splits an HCL identifier on `.` which HCL's lexer forbids—so **zero actions can ever survive parsing**! Accepted arguments are discarded via `let args = vec![]` (`eth_script.rs:437, 598`).
3. **Debug-string AST matching:** Compares `format!("{:?}", block.identifier)` and `attr_key.contains("type")` (`eth_script.rs:249, 333-338`); silently ignores unknown blocks/attributes.
4. **Fabricated economic facts & silent zeroing:**
   - `--dry-run` invents fake balances keyed by contract label (`dai` → `100e18`, `usdc` → `200e6`, other → `1e9`, `eth_script.rs:698-718`).
   - Failed `balanceOf` RPC calls or bad addresses store `U256::zero()` (`eth_script.rs:740-749`).
   - Any non-`balanceOf` method returns hardcoded `1_000_000_000` (`eth_script.rs:753-756`); literal `uint256` values become hardcoded `1000` (`eth_script.rs:556-561`); `address` values become `Address::zero()` (`eth_script.rs:415-419`); unbound inputs become zero (`eth_script.rs:356-375`); non-variable call args become `"unprocessed_arg"` (`eth_script.rs:527-530`).
   - `main.rs:96-148` fabricates `getValue`, `getNFTID`, `timestamp` and freezes runtime results as HCL literals (`main.rs:222-250`); `account()` generates `Address::random()` (`main.rs:273`).
5. **Arithmetic truncation & panics:** `uint256` inputs parse via `u64` (`eth_script.rs:365`, capping at ~18.45 ETH); `u512` turns hex parse errors into `0`, strips non-digits (`"1e18"` → `118`!), casts negative `i64 as u64`, and uses panicking `+ - * /` (`main.rs:315-384`).
6. **Security & operational hazards:** Accepts raw `--private-key` on argv (`eth_script.rs:34-35`), derives `Debug` on `Args`, prints script content to stdout (`:155`), prints raw `reqwest` URLs (leaking RPC API keys) on stderr (`:741`), allows arbitrary path traversal via `abi_dir.push(s)` (`:270-271`), constructs `SignerMiddleware` even in `--dry-run` (`:627-636`), and returns `Ok(())` exit code 0 after execution errors (`:184-211`).
7. **Invalid ABI fixture:** `abis/MorphoVault.json` defines fictional `depositInVault`/`withdrawFromVault` methods instead of ERC-4626 `deposit`/`withdraw`/`redeem`.

**What to keep from `2025-03`:** ONLY the authoring vocabulary (`contract`, `input`, `value`, `action` — upgraded to `contract::function(args)` and quoted >u64 integers) and the 6 `.hcl` files as negative/migration regression fixtures for our compiler!
