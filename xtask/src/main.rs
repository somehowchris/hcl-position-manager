//! Workspace policy automation (`cargo xtask <cmd>`):
//! - `no-dyn`: AST (`syn`) + macro token-stream scan ensuring zero `dyn Trait`, `Any`,
//!   downcasting, `#[path]`, or `include!` across first-party `crates/hpm-*` and `bins/hpm-cli`.
//! - `check-signer-isolation`: inspects `cargo metadata` ensuring signing primitives appear ONLY
//!   in `crates/hpm-exec` (and test-only `hpm-fork-proofs`), zero `secp256k1` / hardware-wallet
//!   SDKs anywhere, and canonical crate DAG invariants (`hpm-kernel -> ∅`, `hpm-routing` RPC-free).
//! - `verify-contracts`: verifies TOML/JSON manifest parity, EIP-55 addresses, and
//!   ABI SHA-256 hashes + `JsonAbi` parsing on disk.
//! - `verify-models`: verifies `models/manifest.toml` schema invariants, SHA-256 digests of every
//!   pinned ONNX model/golden-vector/calibration fixture, and 100% disk parity under `models/`.
//! - `verify-protocols`: verifies 100% disk/manifest parity, SHA-256 pins, acyclic dependency DAG,
//!   and zero-error `hpm-hcl` compilation of every declarative `.hcl` module under `protocols/`.
//! - `alloc-budget`: AST (`syn`) telemetry gate (`BL-112` / `ADR-024`) counting non-test
//!   `.clone()`, `.cloned()`, `.clone_from(`, `.to_owned()`, and `.to_string()` across
//!   `crates/*/src/**/*.rs` & `bins/*/src/**/*.rs`; `--fail-on-regression` enforces the per-crate
//!   ceilings of `xtask/alloc-budget.toml` (DD-47), `--max-clones <N>` a workspace-wide cap.
//! - `emit-ui-fixtures`: emits `fixtures/ui/openapi.json` and 10 deterministic golden JSON UI
//!   scenario fixtures produced directly from real Rust DTOs (`SPEC-09 §4.6.1`, `SPEC-11 §1.3`).
//! - `check-heldout`: scans every tracked text file for held-out benchmark addresses (by SHA-256
//!   digest; `xtask` holds no address) and fails outside the 14 allowlisted paths (`ADR-010`, D6).
//! - `protocols pin [--check]`: re-hashes every `protocols/` module in dependency order and
//!   rewrites the `sha256` pins of importing modules and `protocols/manifest.toml`; `--check` fails
//!   on drift without writing (design §5.1).
//! - `check-base-rev`: every `base/base` git dependency in the workspace manifests and `Cargo.lock`
//!   pins the commit base-anvil is built from (`BASE_NODE_COMMIT` in
//!   `scripts/base-anvil/install.sh`), and every package, lock entry and member dependency named
//!   after a package of Cargo's (clean) checkout of that commit comes from exactly that source and
//!   checkout, so `hpm-sim` and the fork-proof node run one set of Base rules (design §5.9, D4).
//! - `base-watch <pins|schedule|anvil-lock>`: the parsing behind the daily
//!   `base-upgrade-watch.yml` (the pins of `install.sh`; Base mainnet's `MAINNET` config and the
//!   functions that map it onto the upgrade ladder, from `config.rs` and `upgrade.rs` at two
//!   commits; and base-anvil's `Cargo.lock`, `Cargo.toml` and Cargo config provenance), so the
//!   workflow runs tested Rust instead of `sed` and `awk` (design §5.9).

mod alloc_budget;
#[cfg(any(feature = "full", feature = "base-watch"))]
mod base_rev;
#[cfg(any(feature = "full", feature = "base-watch"))]
mod base_watch;
#[cfg(feature = "full")]
mod docs;
#[cfg(feature = "full")]
mod emit_ui_fixtures;
mod heldout;
#[cfg(any(feature = "full", test))]
mod html_text;
mod no_dyn;
#[cfg(feature = "full")]
mod pin_protocols;
#[cfg(test)]
mod scratch;
mod signer_isolation;
#[cfg(feature = "full")]
mod verify_contracts;
mod verify_models;
#[cfg(feature = "full")]
mod verify_protocols;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map_or_else(|| manifest_dir.clone(), PathBuf::from)
}

fn reject_extra_args(cmd: &str, rest: &[String]) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(format!(
            "`xtask {cmd}` takes no arguments, got unexpected argument(s): {}",
            rest.join(" ")
        ));
    }
    Ok(())
}

#[expect(clippy::print_stderr, reason = "xtask CLI usage reporting")]
fn print_usage() {
    #[cfg(all(not(feature = "full"), not(feature = "base-watch")))]
    eprintln!(
        "usage: cargo policy <no-dyn|check-signer-isolation|check-heldout|verify-models|alloc-budget>"
    );
    #[cfg(all(not(feature = "full"), feature = "base-watch"))]
    eprintln!(
        "usage: cargo run --locked -p xtask --no-default-features --features base-watch -- <no-dyn|check-signer-isolation|check-heldout|check-base-rev|base-watch|verify-models|alloc-budget>"
    );
    #[cfg(feature = "full")]
    eprintln!(
        "usage: cargo run -p xtask -- <no-dyn|check-signer-isolation|check-heldout|check-base-rev|base-watch|verify-contracts|verify-models|verify-protocols|protocols|alloc-budget|emit-ui-fixtures|docs>"
    );
}

#[expect(clippy::print_stdout, reason = "xtask CLI reporting output")]
#[expect(clippy::print_stderr, reason = "xtask CLI error reporting output")]
fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_usage();
        return ExitCode::FAILURE;
    };
    let rest: Vec<String> = args.collect();

    let root = workspace_root();
    let result = match cmd.as_str() {
        "no-dyn" => reject_extra_args("no-dyn", &rest)
            .and_then(|()| no_dyn::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        "check-signer-isolation" => reject_extra_args("check-signer-isolation", &rest)
            .and_then(|()| signer_isolation::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        "check-heldout" => reject_extra_args("check-heldout", &rest)
            .and_then(|()| heldout::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        #[cfg(any(feature = "full", feature = "base-watch"))]
        "check-base-rev" => reject_extra_args("check-base-rev", &rest)
            .and_then(|()| base_rev::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        #[cfg(any(feature = "full", feature = "base-watch"))]
        "base-watch" => base_watch::run(&root, &rest).map(|summary| {
            println!("{summary}");
        }),
        #[cfg(feature = "full")]
        "verify-contracts" => reject_extra_args("verify-contracts", &rest)
            .and_then(|()| verify_contracts::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        "verify-models" => reject_extra_args("verify-models", &rest)
            .and_then(|()| verify_models::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        #[cfg(feature = "full")]
        "verify-protocols" => reject_extra_args("verify-protocols", &rest)
            .and_then(|()| verify_protocols::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        #[cfg(feature = "full")]
        "protocols" => pin_protocols::run(&root, &rest).map(|summary| {
            println!("{summary}");
        }),
        "alloc-budget" => alloc_budget::run(&root, &rest).map(|summary| {
            println!("{summary}");
        }),
        #[cfg(feature = "full")]
        "emit-ui-fixtures" => reject_extra_args("emit-ui-fixtures", &rest)
            .and_then(|()| emit_ui_fixtures::run(&root))
            .map(|summary| {
                println!("{summary}");
            }),
        #[cfg(feature = "full")]
        "docs" => docs::run(&root, &rest).map(|summary| {
            println!("{summary}");
        }),
        other => {
            #[cfg(all(not(feature = "full"), not(feature = "base-watch")))]
            eprintln!(
                "unsupported policy command '{other}'. Run `cargo xtask {other}` for the full command set."
            );
            #[cfg(all(not(feature = "full"), feature = "base-watch"))]
            eprintln!(
                "unsupported base-watch xtask command '{other}'. Run `cargo xtask {other}` for the full command set."
            );
            #[cfg(feature = "full")]
            eprintln!(
                "unknown xtask command '{other}'; expected one of: no-dyn, check-signer-isolation, check-heldout, check-base-rev, base-watch, verify-contracts, verify-models, verify-protocols, protocols, alloc-budget, emit-ui-fixtures, docs"
            );
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask {cmd} FAILED:\n{err}");
            ExitCode::FAILURE
        }
    }
}
