# Audit: `scripts-registry` (Pre-Makina Medici v3 Registry & Merkle Guard)

**Audited Path:** `.reference/scripts-registry/`  
**Size & Scope:** 7 workspace crates (`registry-core`, `registry-api`, `registry-apeline`, `registry-merkletree`, `registry-db`, `registry-migrations`, `registry-healthcheck`), 218 `.rs` files (`37,067` LOC), 44 protocol wrappers, 44 position migration TOMLs, 13 fund/chain rootfiles.  
**Era & Stack:** May 2025, `ethers 2.0.14`, `revm 19.6.0`, `weiroll` (git `Meph1587/weiroll-rs`), `simple-merkle-tree` (git `dialecticch/simple-merkle-tree`), `warp 0.3.7` + `rweb 0.15`, `sea-orm 1.1.10` (SQLite), `eyre`, `async-trait`, `enum_dispatch`.

**Rust Code-Smell Telemetry (218 `.rs` files):**
- **`.unwrap()`**: `629` | **`.expect()`**: `249` | **`panic!`**: `74` (952 total panic sites!)
- **`dyn`**: `148` | **`Box<`**: `33` | **`.clone()`**: `203` | **`Arc<`**: `94` | **`ethers::`**: `417`

---

## 1. Pre-Makina Merkle-Tree Guard & Weiroll Transpiler Audit

### 1.1 The Core Security Model (VALUABLE — Preserve Concept & Compatibility Spec)

`registry-merkletree` is the direct predecessor to Makina's permissioned Weiroll execution model. Its onchain contract (`Executor`, `registry-merkletree/src/types.rs:10-21`) verifies every management call against a governance-approved Merkle root (`merkleRootScripts4255417()`) via:
- `execute9813825(bytes32[] commands, bytes[] state, uint128 bitmap, bytes32[] proof) returns (bool)`
- `executeAndReturnData11818653(bytes32[] commands, bytes[] state, uint128 bitmap, bytes32[] proof) returns (bool, bytes memory)` *(note gas-optimized leading-zero selectors like `0x0000005d`)*.

**Exact Leaf Commitment Formula (`registry-merkletree/src/lib.rs:92-145`):**
1. `commands_hash = keccak256(concat(commands[0..n]))` (each `bytes32` Weiroll command word: 4-byte selector + 1-byte flags + 6×1-byte input slots + 1-byte output slot + 20-byte target address).
2. `state_hash`:
   - If `bitmap == 0`: `bytes32(0)` (`[0u8; 32]`).
   - Otherwise: concatenate `state[i]` for every `i` where MSB-indexed bit `i` of `bitmap` is set: `bitmap & ((1u128 << 127) >> i) != 0`, then take `keccak256`.
3. `leaf = keccak256(commands_hash || state_hash || abi.encode(uint128(bitmap)))` *(32 + 32 + 32 = 96 bytes preimage; `abi.encode(uint128)` left-pads `bitmap` to 32 bytes)*.
4. Odd leaf lists are padded with sentinel `0xffff...ffff` (`lib.rs:138-143`).

**What is genuinely good about this design:**
- **Selective state commitment:** Immutable protocol invariants (target contracts, router addresses, Safe recipient, Aave pool, Pendle market) are locked (`checked = true`), while runtime amounts/slippage (`checked = false`) remain substitutable without governance root rotation.
- **Separation of authoring lifecycle:** Human-readable `descriptions/<fund>/<chain>/<action_type>/<protocol>.toml` → compiled `scripts/` → explicit `active/<fund>.yaml` allowlist → immutable `rootfiles/<fund>/<chain>.toml` containing the root, scripts, and sorted command hashes.
- **Runtime arithmetic helper pattern:** Because Weiroll VM has no native arithmetic opcodes, real leveraged loops (e.g. `descriptions/chronograph/mainnet/deposit/pt_eusde_usdt_aave_loop.toml`) invoke a deployed stateless `UnsignedMath` contract (`sub(uint256,uint256):(uint256)`) mid-script to compute exact flashloan repayment amounts dynamically from onchain balances (`-> 0`, `-> 3`, `-> 4`, `-> 7`).

### 1.2 Seven Critical Bugs in the `registry-merkletree` Implementation (MUST REJECT!)

1. **[CRITICAL — SECURITY] Value-based bitmap matching instead of slot-index matching (`registry-merkletree/src/lib.rs:165-178`):**
   ```rust
   for (i, s) in state.iter().enumerate() {
       if checked.contains(s) {
           bitmap |= 1u128 << (127 - i);
       }
   }
   ```
   Instead of tracking which Weiroll state slots correspond to `checked = true` parameters, it checks whether the encoded bytes `s` appear *anywhere* in the `checked` vector! If an unchecked slot happens to hold the same initial placeholder bytes as a checked slot (e.g. `0`, a token address, or a shared literal deduplicated by Weiroll's planner), the bitmap silently flips it to checked (breaking execution) or worse, leaves a checked slot exposed if Weiroll transforms encoding. Moreover, if `state.len() > 128`, `127 - i` **panics with integer underflow**.
2. **[CRITICAL — DATA CORRUPTION] Decimal spliced into hexadecimal Weiroll command (`registry-merkletree/src/generator/transpiler.rs:429-442`):**
   ```rust
   if last_has_return {
       let last_command = commands.last().unwrap();
       commands[commands_len - 1] = last_command.chars().take(24).collect::<String>()
           + &{ if state.len() - 1 < 10 { "0".to_string() + &(state.len() - 1).to_string() }
                else { (state.len() - 1).to_string() } }
           + &last_command.chars().skip(26).collect::<String>();
   }
   ```
   `last_command` is a `"0x..."` **hex** string, and characters `24..26` are the 1-byte return slot index! Formatting `state.len() - 1` in **base 10** means 11 state slots (`index = 10`) writes `"10"` (`0x10` = **slot 16**) instead of `"0a"`! Any script with `>= 11` state slots and a return value on the last command silently corrupts its Weiroll return pointer!
3. **[HIGH — PANICS & TRUNCATION] Self-described "monstrosity" token parser (`registry-merkletree/src/generator/parser.rs:47-203`):**
   - `Uint(...)` and `Int(...)` parse with `inner.parse::<u128>().unwrap()` (`:111, :130`), with a single hardcoded `if inner == "115792089237316195423570985008687907853269984665640564039457584007913129639935"` check for `U256::MAX`! Any integer between `2^128` and `2^256 - 2` or any negative `Int` **panics**.
   - `param_type_from_str` (`:10-17`) strips all `(` and `)` globally before splitting on `,`, breaking nested tuples.
   - Zero type enforcement inside `Array`/`FixedArray` (documented in comment `:49-50`).
4. **[HIGH — FRAGILE CRYPTOGRAPHY] `DescribedAction::get_hash_id` hashes Rust `Debug` output (`types.rs:91-95`):**
   `keccak_hash::keccak(format!("{:?}", &self))` — unstable across Rust compiler / `Debug` impl changes.
5. **[HIGH — UNSAFE OVERWRITES] Hardcoded positional state indices with zero bitmap check (`script_executor.rs:85-87`, `aave_v3/executor.rs:205`, `pendle_lp/executor.rs:148`):**
   Every protocol wrapper manually hardcodes raw slot integers like `(1, ...)`, `(3, ...)`, `(6, ...)` with pasted hex comments from generated scripts, and `state[*i] = o.clone()` neither checks bounds nor verifies that slot `*i` is actually unchecked in `bitmap`! Any regeneration of a script that shifts a slot index silently overwrites the wrong argument or breaks the Merkle proof.
6. **[MEDIUM — LOGIC BUG] `anyoneof` expands pre-flavour map (`transpiler.rs:140-173`):**
   `multiply_anyoneof` iterates over the original `scripts_map` instead of `expanded_scripts_map`, silently losing flavour expansion whenever a description combines `[flavours]` and `anyoneof(...)`. Also `keccak([i as u8, ii as u8])` (`:381`) collides on unchecked placeholders if `i > 255`.
7. **[HIGH — LICENSING] Unlicensed `weiroll-rs` dependency (`Cargo.toml:107`):**
   Pulls `https://github.com/Meph1587/weiroll-rs.git` (unpinned branch, no license / all rights reserved — explicitly rejected in `hcl-parser-inline/docs/licences.md`).

---

## 2. Protocol Wrappers, Dispatch, REVM Simulator & Swap API Audit

### 2.1 Valuable Domain Assets (Extract Knowledge Only)

- **Real-world 44-protocol DeFi coverage (`registry-core/src/wrappers/mod.rs` + `registry-migrations/migrations/positions/`):**
  Covers `aave_v3`, `abracadabra`, `across`, `aerodrome`, `aerodrome_cl`, `arrakis`, `aura_balancer`, `compound_v2`, `curve_recovery`, `dgn_eth`, `dinero`, `equilibria`, `euler_v2`, `fraxlend`, `fx`, `gearbox`, `gyroscope`, `llamalend`, `meta_morpho`, `morpho`, `notional`, `pendle_lp`, `pendle_pt`, `reserve`, `sdai`, `silo`, `sommelier`, `spectra_lp`, `spectra_pt`, `sturdy_v2`, `super_oeth`, `tokemak`, `usds`, `velodrome`, `velodrome_cl`, `wsteth`, `yearn_v2`, plus **6 production flashloan-looping strategies** (`pt_eusde_usdt_aave_loop`, `pt_lbtc_lbtc_morpho_loop`, `pt_wstusr_usdc_morpho_loop`, `rseth_wsteth_aave_loop`, `syrupusdc_usdc_morpho_loop`, `wsteth_weth_morpho_loop`).
- **10-verb action taxonomy (`registry-merkletree/src/lib.rs:22-33`):**
  `deposit`, `withdraw`, `harvest`, `swap`, `add_collateral`, `borrow_asset`, `repay_asset`, `withdraw_collateral`, `transfer`, `custom` — clean operational decomposition covering LP, staking, vaults, lending, and harvesting.
- **Pre-call REVM balance-diff slippage estimation (`pendle_lp/executor.rs:321-337`):**
  Simulating the zero-slippage exit/entry on a forked state to observe actual token inflows before encoding `min_amount_out` is a sound operational pattern — *provided* it runs against a hash-pinned fork with checked arithmetic, not the buggy implementation below.

### 2.2 Severe Architectural & Code Defects (MUST REJECT!)

1. **Worst-in-class `dyn` + `Any` + macro + N+1 DB anti-pattern (`wrappers/{wrapper.rs,wrapper_macros.rs,mod.rs}`):**
   - Combines `#[enum_dispatch]`, `trait Wrapper: Any { fn as_any(&self) -> &dyn Any; }`, AND a 12-method `WrapperSelector` trait returning `Option<Box<dyn Trait>>` where `trait_activation!` calls `Some(Box::new(self.clone()))`!
   - Every single call to `get_depositable_executors` / `get_withdrawable_executors` / etc. calls `create_executors`, which **sequentially queries SQLite 44 times** to construct all 44 wrappers, boxes every one as `Box<dyn WrapperSelector>`, filters to those implementing the trait, and clones each matching wrapper (including its full `Vec<Position>` and `Vec<PoolParameters>`) into a second `Box<dyn ...>`!
   - The author even admitted at `wrapper.rs:185-189`: *"this is gonna open a big can of worms as we need to refactor the whole script-registry probably so I will leave this to the future me."*
2. **Hardcoded `chain_id(1u64)` & panicking balance subtraction (`wrapper.rs:69-92, 110-140`):**
   - `get_safe_token_inflows` and `get_safe_token_inflows_vec` hardcode `.chain_id(1u64)` and `.gas(2_000_000)` even when simulating Base, Arbitrum, Optimism, or Ink!
   - Computes `balance_after - balance_before` with unchecked `U256` subtraction (panics on underflow if tokens leave the Safe), clones the entire `ThestralEvm` (`CacheDB`) on every call, and calls `.unwrap()` on `get_tx_output`.
3. **Copy-pasted obsolete REVM 19.6.0 simulator (`registry-core/src/simulators/revm/revm_simulator.rs`):**
   - Uses `ethers 2.0.14` + `revm 19.6.0` `EthersDB::new(provider, None).unwrap()` (NOT block-pinned — fetches `latest` across RPC calls, causing torn state across block boundaries!).
   - Globally disables EIP-3607, base fee, balance check, and block gas limit (`:69-72`), forces `SpecId::LATEST`, sets `gas_limit = 1_000_000_000` and `gas_price = 0` (`:143-144, :201-202`).
   - **Silent empty-output zero fabrication (`:171-174, :236-239`):** If EVM return data is empty (e.g. a call to an EOA with no code!), pads it with 32 zero bytes so `R::decode` decodes `0` or `false` instead of failing!
   - Round-trips raw bytes through hex strings (`eBytes::from_str(&output.to_string()).unwrap()`, `:177, :242`) just to convert between `revm::Bytes` and `ethers::Bytes`!
4. **Swap API hacks & float slippage bugs (`registry-core/src/swap_apis/{odos.rs,zerox_v2.rs}`):**
   - Both `odos.rs:237-246` and `zerox_v2.rs:192-201` have `// TODO: understand what s going on in here` followed by blindly appending trailing `0u8` bytes to external router calldata until `data.len() % 32 == 0` (working around Weiroll dynamic-bytes state layout without understanding ABI encoding!).
   - `odos.rs:376-381`: `amount_out.checked_mul(U256::from(10000u64 - (slippage * 100.0) as u64)).expect("overflow")` — float arithmetic, underflow panic if `slippage > 100.0`, and `.expect("overflow")` if `amount_out > U256::MAX / 10000`.
   - Zero validation of router allowlist, spender, recipient, deadline, or native `value` on untrusted aggregator responses.
5. **Unchecked HTTP handler panics (`registry-api/src/handlers/simulate.rs:49, 53, 54`):**
   Calls `.unwrap()` directly on user-supplied JSON (`chain_id`, `Address::from_str(&req.target).unwrap()`, `Bytes::from_str(&req.calldata).unwrap()`). Any invalid address or unknown chain ID panics the handler. Also hardcodes external Tenderly SaaS (`dialectic-medici/medici-v3`) for `/simulate_calldata` instead of local REVM.

---

## 3. Security & Repository Hygiene Findings (Hard Reject)

1. **Hardcoded live API keys & private endpoints committed in source/configs (ALL REDACTED below):**
   - `registry-core/src/swap_apis/zerox_v2.rs:117, 175`: Live `0x-api-key` UUID (`12b945f1-...8637`) hardcoded in HTTP headers.
   - `registry-core/src/coingecko/mod.rs:39`: Live `x-cg-demo-api-key` (`CG-nQdd...AcVh`) hardcoded in source.
   - `config_{chronograph,calatrava,atelier,moonphase-everclear}.toml`: Live Etherscan & Arbiscan `explorer_api_key` values committed in plaintext.
   - `distribution/helm/scripts-registry/values.yaml:11`: Live Tenderly Ink gateway URL with secret path token (`https://ink.gateway.tenderly.co/<REDACTED>`).
   - `registry-core/src/simulators/tenderly/mod.rs:550, 558`: Hardcoded Tenderly fork UUID in tests.
2. **Committed binaries & SQLite artifacts:**
   - `registry-migrations/registry.db` (140 KiB binary SQLite DB committed to git).
   - `.bin/rust-1.79.0/sqlx-cli/0.7.4` shims/binaries committed to git.
3. **Unpinned git dependencies & global `mimalloc` + `rweb`/`warp`:**
   `simple-merkle-tree` and `weiroll-rs` have no `rev`/`tag` pins in `Cargo.toml`. `warp 0.3` / `rweb 0.15` are unmaintained relative to `axum`/`tower`.

---

## 4. Summary Verdict for `scripts-registry`

| Component | Verdict | Action for HCL Position Manager |
|---|---|---|
| Merkle leaf & `uint128` MSB bitmap specification | **ADAPT (Spec Only)** | Reproduce exact verifier leaf/bitmap formula cleanly for Makina/Medici golden interop; never copy `bitmap_from_checked_parameters` or `transpiler.rs`. |
| 44-protocol call graphs & 6 flashloan-loop recipes | **ADAPT (Domain Reference)** | Reference for `@defi-routing-lead` protocol adapters & `UnsignedMath` runtime-math helper pattern; re-verify every ABI, address, and codehash onchain. |
| 10-verb action taxonomy (`deposit`, `withdraw`, `add_collateral`, etc.) | **ADAPT** | Inform HCL block/template families (`deposit`, `update`, `withdraw`, collateral/borrow/harvest). |
| Rust codebase (`wrappers/`, `revm_simulator.rs`, `swap_apis/`, `registry-merkletree/src/`, `registry-api/`) | **REJECT** | 952 panic sites, 148 `dyn`, `ethers 2.0` + `revm 19.6`, N+1 SQLite + clone-boxing, decimal-in-hex Weiroll bug, hardcoded secrets. Zero lines copied. |
