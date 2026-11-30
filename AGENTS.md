# AGENTS.md — HCL Position Manager (`hpm`) Repository Guide for Coding Agents

> Repo-local counterpart to the hosted agent entrypoint at `https://somehowchris.github.io/hcl-position-manager/llms.txt`. All paths below are validated by `cargo run --locked -p xtask -- docs check`.

## 1. Non-Negotiable Engineering & Security Invariants

1. **Zero first-party `dyn` & zero `unsafe`:** Enforced across `crates/`, `bins/hpm-cli/`, and `examples/rust/` by `cargo run --locked -p xtask -- no-dyn` and workspace lints (`unsafe_code = "forbid"`, zero non-test `unwrap`/`expect`/`panic!`/`as` casts, zero floats in monetary/HCL math).
2. **Strict signer custody isolation (`INV-CLI-06`):** `alloy-signer-local` is permitted ONLY in `crates/hpm-exec/` (and dev-deps of `crates/hpm-fork-proofs/`). Never add private-key flags to `bins/hpm-cli/` or custody inputs to `crates/hpm-api/` or `apps/web/`. Enforced by `cargo run --locked -p xtask -- check-signer-isolation`.
3. **Strictly RPC-only data plane (`ADR-001` / `INV-CLI-04`):** Zero third-party indexer, analytics, or external simulation HTTP APIs. All state reads go through `crates/hpm-rpc/` and `infra/erpc/erpc.yaml`.
4. **Zero account impersonation and zero state cheats (`ADR-003`):** Never use `vm.prank`, `anvil_impersonateAccount`, `--auto-impersonate`, `anvil_setBalance`, `anvil_setStorageAt`, `anvil_setCode`, `anvil_setNonce`, or any other balance, storage, code or nonce cheat; fresh keys are funded by signed transactions from anvil dev account #0 only. Fork-proof code and scripts name no `anvil_*`, `hardhat_*` or `evm_*` RPC method and no `vm.*` cheatcode except `evm_increaseTime` and `evm_mine` (closed allowlist, ADR-003 C8). The fork clock moves only forward and only through `ChainClock` in `crates/hpm-fork-proofs/src/clock.rs` (`evm_increaseTime` then `evm_mine`, or `evm_mine` alone, on the loopback node the harness spawned), and every advance is tied to a named gate shown from both sides (ADR-003 amendment 1).
5. **General arbitrary-wallet analytics (`ADR-010`):** Zero hardcoded held-out benchmark addresses anywhere in source, tests, or public docs. Sole exception (owner decision D6): the desired-state example 04 in `examples/desired-state/` names held-out account `HO-02` as its holder; fork proofs read it from that file at run time, and it is never copied into crates, binaries, fixtures, public docs or ADRs.
6. **Public docs isolation:** Public GitHub Pages docs live strictly in `apps/docs/`. Never point Vocs at internal repo `docs/` or leak private research/review paths into `apps/docs/`.

## 2. Canonical Source-of-Truth Map

| Domain | Canonical Code / Manifest | Generated Artifact(s) |
| :--- | :--- | :--- |
| CLI commands, flags, envs, exits | `bins/hpm-cli/src/lib.rs`, `bins/hpm-cli/src/error.rs` | `apps/docs/docs/public/data/commands.json`, `apps/docs/docs/pages/reference/cli/` |
| HCL blocks, builtins, diagnostics | `crates/hpm-hcl/src/schema.rs`, `crates/hpm-hcl/src/eval.rs`, `crates/hpm-domain/src/diag.rs` | `apps/docs/docs/public/schemas/hcl.schema.json`, `apps/docs/docs/public/schemas/diagnostics.json` |
| ADR-025 protocols & contracts | `protocols/manifest.toml`, `contracts/manifest.toml`, `contracts/manifest.json` | `apps/docs/docs/public/schemas/protocols-catalog.json`, `apps/docs/docs/public/schemas/contracts-manifest.json` |
| HTTP OpenAPI 3.1 spec | `crates/hpm-api/src/openapi.rs`, `fixtures/ui/openapi.json` | `apps/docs/docs/public/data/openapi.json`, `apps/docs/openapi/openapi.vocs.json` |
| Glacier Ledger Web UI (6 routes) | `apps/web/src/app/` | `apps/docs/docs/pages/guides/web-ui.mdx` |
| Compiled Rust SDK examples | `examples/rust/src/lib.rs` | Embedded in `apps/docs/docs/pages/guides/rust-sdk.mdx` |
| Formal proofs (Z3 / Creusot / TLA+) | `verification/smt/verify-z3.sh`, `verification/creusot/check-kernel-sync.py`, `verification/tla/CrossChainSagaProofs.tla` | CI gates in `.github/workflows/evm-security.yml` |

## 3. Standard Verification Commands

```bash
# Rust formatting, clippy, doctests, unit tests & SDK examples
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --locked
cargo test --doc --workspace --locked

# Workspace policy & zero-drift docs gates
cargo run --locked -p xtask -- no-dyn
cargo run --locked -p xtask -- check-signer-isolation
cargo run --locked -p xtask -- verify-contracts
cargo run --locked -p xtask -- verify-protocols
cargo run --locked -p xtask -- alloc-budget --fail-on-regression
cargo run --locked -p xtask -- docs check
cargo run --locked -p xtask -- check-heldout
cargo run --locked -p xtask -- protocols pin --check

# Docs full 3-stage local build & audit
cargo run --locked -p xtask -- docs generate
npm --prefix apps/docs ci
npm --prefix apps/docs run build
npm --prefix apps/docs run audit-md
cargo run --locked -p xtask -- docs assemble --base-path /hcl-position-manager

# Glacier Ledger UI palette & build checks
./scripts/verify-palette.sh
npm --prefix apps/web run typecheck && npm --prefix apps/web run lint && npm --prefix apps/web run build
```
