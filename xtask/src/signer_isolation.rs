//! Verifies strict key-custody isolation (`hpm-exec` only), permanent dependency bans (zero
//! `secp256k1`, zero hardware-wallet SDKs, zero `op-revm`/`ethers`/`rhai`), and canonical crate
//! DAG boundaries (`hpm-kernel -> ∅`, `hpm-routing` & `hpm-pool-state` RPC-free).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// Crates permanently forbidden anywhere in the resolved workspace graph.
const PERMANENTLY_BANNED: [&str; 12] = [
    "secp256k1",
    "alloy-signer-ledger",
    "alloy-signer-trezor",
    "alloy-signer-aws",
    "alloy-signer-gcp",
    "coins-bip32",
    "coins-bip39",
    "yubihsm",
    "ethers",
    "op-revm",
    "rhai",
    "alloy",
];

/// Private-key custody crates allowed ONLY in `hpm-exec` (normal) and `hpm-fork-proofs` (dev).
const SIGNER_CUSTODY_CRATES: [&str; 2] = ["alloy-signer-local", "eth-keystore"];

/// Closed allowlist of workspace members allowed to reach `hpm-exec` / `SIGNER_CUSTODY_CRATES`
/// in the unified workspace dependency graph. Every other workspace member (including any newly
/// added crate) MUST have ZERO reachability across normal, build, and dev dependencies!
///
/// `hpm-api` is verified separately via single-package `cargo tree -p hpm-api --all-features`
/// because workspace-wide `cargo metadata` unifies `hpm-runtime/execution` from `hpm-cli`.
const WORKSPACE_SIGNER_REACHABLE_ALLOWLIST: [&str; 7] = [
    "hpm-exec",
    "hpm-runtime",
    "hpm-cli",
    "hpm-fork-proofs",
    "hpm-examples",
    "xtask",
    "hpm-api",
];

/// Anchor crates that MUST exist in `workspace_members` (fail closed if missing or renamed).
const REQUIRED_ANCHOR_CRATES: [&str; 6] = [
    "hpm-kernel",
    "hpm-exec",
    "hpm-runtime",
    "hpm-api",
    "hpm-pool-state",
    "hpm-routing",
];

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let meta = load_cargo_metadata(workspace_root)?;
    let packages = meta
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo metadata missing `packages` array".to_owned())?;
    let workspace_member_ids: BTreeSet<String> = meta
        .get("workspace_members")
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo metadata missing `workspace_members` array".to_owned())?
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    if workspace_member_ids.is_empty() {
        return Err("cargo metadata reported zero workspace_members".to_owned());
    }

    let (id_to_name, member_name_to_id, mut violations) =
        inspect_packages(packages, &workspace_member_ids);

    for anchor in REQUIRED_ANCHOR_CRATES {
        if !member_name_to_id.contains_key(anchor) {
            violations.push(format!(
                "required anchor workspace member `{anchor}` is missing from cargo metadata"
            ));
        }
    }

    let nodes = meta
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo metadata missing `resolve.nodes`".to_owned())?;

    let (normal_adj, all_adj) = build_resolve_graphs(nodes);
    let active_resolved_names = load_active_tree_packages(workspace_root, None)?;

    // 1. Verify zero permanently banned crates anywhere in the activated dependency graph
    //    (using `cargo tree --workspace --all-features --target all -e all --locked` so
    //    non-default workspace features cannot hide banned crates!).
    for banned in PERMANENTLY_BANNED {
        if active_resolved_names.contains(banned) {
            violations.push(format!(
                "permanently banned crate `{banned}` is active in the workspace dependency graph"
            ));
        }
    }

    // 2. Closed-allowlist custody isolation across ALL workspace members (normal + build + dev).
    for (member_name, root_id) in &member_name_to_id {
        if WORKSPACE_SIGNER_REACHABLE_ALLOWLIST.contains(&member_name.as_str()) {
            continue;
        }
        let reachable = reachable_package_names(root_id, &all_adj, &id_to_name);
        for forbidden in ["hpm-exec", "alloy-signer-local", "eth-keystore"] {
            if reachable.contains(forbidden) {
                violations.push(format!(
                    "passive workspace member `{member_name}` transitively reaches custody crate `{forbidden}`"
                ));
            }
        }
    }

    // 3. Dedicated single-package zero-custody check on `hpm-api` (INV-CLI-06):
    //    must NEVER transitively link `hpm-exec`, `alloy-signer-local`, or `eth-keystore`
    //    across all targets and all dependency kinds!
    let api_tree_names = load_active_tree_packages(workspace_root, Some("hpm-api"))?;
    for forbidden in ["hpm-exec", "alloy-signer-local", "eth-keystore"] {
        if api_tree_names.contains(forbidden) {
            violations.push(format!(
                "INV-CLI-06: zero-custody crate `hpm-api` transitively links `{forbidden}` under `cargo tree -p hpm-api --all-features --target all -e all --locked`"
            ));
        }
    }

    // 4. Verify RPC-free DAG invariant on `hpm-pool-state` and `hpm-routing` (normal + build).
    for rpc_free in ["hpm-pool-state", "hpm-routing"] {
        if let Some(root_id) = member_name_to_id.get(rpc_free) {
            let reachable = reachable_package_names(root_id, &normal_adj, &id_to_name);
            if reachable.contains("hpm-rpc") {
                violations.push(format!(
                    "pure crate `{rpc_free}` MUST NOT depend on `hpm-rpc` directly or transitively"
                ));
            }
        }
    }

    if !violations.is_empty() {
        return Err(format!(
            "found {} signer-isolation / DAG violation(s):\n  {}",
            violations.len(),
            violations.join("\n  ")
        ));
    }

    Ok(format!(
        "check-signer-isolation PASS: verified {} active workspace packages + {} isolated hpm-api packages (all features/targets/dep kinds, --locked) — signer deps isolated strictly to hpm-exec, hpm-api 0 custody deps, 0 secp256k1, 0 hardware-wallet SDKs, hpm-kernel zero-dep, hpm-routing/hpm-pool-state RPC-free",
        active_resolved_names.len(),
        api_tree_names.len()
    ))
}

fn load_active_tree_packages(
    workspace_root: &Path,
    package_filter: Option<&str>,
) -> Result<BTreeSet<String>, String> {
    let mut args = vec!["tree"];
    if let Some(pkg) = package_filter {
        args.push("-p");
        args.push(pkg);
    } else {
        args.push("--workspace");
    }
    args.extend([
        "--all-features",
        "--target",
        "all",
        "-e",
        "all",
        "--locked",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ]);
    let output = Command::new("cargo")
        .args(&args)
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing `cargo tree`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo {}` failed:\n{stderr}", args.join(" ")));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut names = BTreeSet::new();
    for line in stdout.lines() {
        if let Some(pkg_name) = line.split_whitespace().next()
            && !pkg_name.is_empty()
        {
            names.insert(pkg_name.to_owned());
        }
    }
    Ok(names)
}

fn load_cargo_metadata(workspace_root: &Path) -> Result<Value, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing `cargo metadata`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata --locked` failed:\n{stderr}"));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("failed parsing `cargo metadata` JSON: {e}"))
}

fn inspect_packages(
    packages: &[Value],
    workspace_member_ids: &BTreeSet<String>,
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    Vec<String>,
) {
    let mut id_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut member_name_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut violations = Vec::new();

    for pkg in packages {
        let Some(id) = pkg.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        id_to_name.insert(id.to_owned(), name.to_owned());

        if !workspace_member_ids.contains(id) {
            continue;
        }
        member_name_to_id.insert(name.to_owned(), id.to_owned());

        if let Some(deps) = pkg.get("dependencies").and_then(Value::as_array) {
            for dep in deps {
                let dep_name = dep.get("name").and_then(Value::as_str).unwrap_or("");
                let dep_kind = dep.get("kind").and_then(Value::as_str);
                if name == "hpm-kernel" && (dep_kind.is_none() || dep_kind == Some("build")) {
                    violations.push(format!(
                        "hpm-kernel MUST have zero normal or build dependencies, found `{dep_name}` (kind={dep_kind:?})"
                    ));
                }
                if SIGNER_CUSTODY_CRATES.contains(&dep_name) {
                    let permitted = (name == "hpm-exec" && dep_kind.is_none())
                        || (name == "hpm-fork-proofs" && dep_kind == Some("dev"));
                    if !permitted {
                        violations.push(format!(
                            "workspace member `{name}` directly depends on signer crate `{dep_name}` (kind={dep_kind:?}); ONLY `hpm-exec` (normal) and `hpm-fork-proofs` (dev) permitted"
                        ));
                    }
                }
                if name == "hpm-api" && dep_name == "hpm-exec" {
                    violations.push(String::from(
                        "INV-CLI-06: `hpm-api` MUST NOT directly depend on `hpm-exec`",
                    ));
                }
                if name == "hpm-api" && dep_name == "hpm-runtime" {
                    let uses_default = dep
                        .get("uses_default_features")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let enables_exec = dep
                        .get("features")
                        .and_then(Value::as_array)
                        .is_some_and(|fs| fs.iter().any(|f| f.as_str() == Some("execution")));
                    if uses_default || enables_exec {
                        violations.push(String::from(
                            "INV-CLI-06: `hpm-api` must depend on `hpm-runtime` with `default-features = false` and without the `execution` feature",
                        ));
                    }
                }
            }
        }
    }

    (id_to_name, member_name_to_id, violations)
}

fn build_resolve_graphs(
    nodes: &[Value],
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut normal_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut all_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for node in nodes {
        let Some(id) = node.get("id").and_then(Value::as_str) else {
            continue;
        };

        let mut normal_deps = Vec::new();
        let mut all_deps = Vec::new();
        if let Some(deps) = node.get("deps").and_then(Value::as_array) {
            for dep in deps {
                let Some(pkg_id) = dep.get("pkg").and_then(Value::as_str) else {
                    continue;
                };
                all_deps.push(pkg_id.to_owned());
                let is_dev_only =
                    dep.get("dep_kinds")
                        .and_then(Value::as_array)
                        .is_some_and(|kinds| {
                            !kinds.is_empty()
                                && kinds
                                    .iter()
                                    .all(|k| k.get("kind").and_then(Value::as_str) == Some("dev"))
                        });
                if !is_dev_only {
                    normal_deps.push(pkg_id.to_owned());
                }
            }
        }
        normal_adj.insert(id.to_owned(), normal_deps);
        all_adj.insert(id.to_owned(), all_deps);
    }

    (normal_adj, all_adj)
}

fn reachable_package_names(
    start_id: &str,
    adj: &BTreeMap<String, Vec<String>>,
    id_to_name: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(start_id.to_owned());
    visited.insert(start_id.to_owned());

    while let Some(cur) = queue.pop_front() {
        if let Some(neighbors) = adj.get(&cur) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    if let Some(name) = id_to_name.get(next) {
                        names.insert(name.clone());
                    }
                    queue.push_back(next.clone());
                }
            }
        }
    }
    names
}
