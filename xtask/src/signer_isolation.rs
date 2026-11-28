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

/// Passive crates that MUST NEVER reach any signer custody crate even transitively.
const PASSIVE_CRATES: [&str; 15] = [
    "hpm-kernel",
    "hpm-domain",
    "hpm-registry",
    "hpm-execution-ir",
    "hpm-pool-state",
    "hpm-rpc",
    "hpm-hcl",
    "hpm-flow",
    "hpm-protocols",
    "hpm-indexer",
    "hpm-routing",
    "hpm-lowering",
    "hpm-sim",
    "hpm-accounting",
    "hpm-bridge",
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

    let (id_to_name, name_to_id, mut violations) = inspect_packages(packages);

    let nodes = meta
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo metadata missing `resolve.nodes`".to_owned())?;

    let (normal_adj, _metadata_names) = build_resolve_graph(nodes, &id_to_name);
    let active_resolved_names = load_active_tree_packages(workspace_root)?;

    // 1. Verify zero permanently banned crates anywhere in the activated dependency graph
    //    (using `cargo tree --target all -e all` so unactivated weak `dep?/feat` entries in
    //    `Cargo.lock` — e.g. `revm-precompile`'s unused `secp256k1?/std` — do not false-positive,
    //    while ANY activated dependency on ANY target fails immediately).
    for banned in PERMANENTLY_BANNED {
        if active_resolved_names.contains(banned) {
            violations.push(format!(
                "permanently banned crate `{banned}` is active in the workspace dependency graph"
            ));
        }
    }

    // 2. Verify passive crates CANNOT reach any signer custody crate transitively.
    for passive in PASSIVE_CRATES {
        if let Some(root_id) = name_to_id.get(passive) {
            let reachable = reachable_package_names(root_id, &normal_adj, &id_to_name);
            for signer in SIGNER_CUSTODY_CRATES {
                if reachable.contains(signer) {
                    violations.push(format!(
                        "passive crate `{passive}` transitively reaches signer crate `{signer}`"
                    ));
                }
            }
        }
    }

    // 3. Verify RPC-free DAG invariant on `hpm-pool-state` and `hpm-routing`.
    for rpc_free in ["hpm-pool-state", "hpm-routing"] {
        if let Some(root_id) = name_to_id.get(rpc_free) {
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
        "check-signer-isolation PASS: verified {} active packages (all targets, all dep kinds) — signer deps isolated strictly to hpm-exec, 0 secp256k1, 0 hardware-wallet SDKs, hpm-kernel zero-dep, hpm-routing/hpm-pool-state RPC-free",
        active_resolved_names.len()
    ))
}

fn load_active_tree_packages(workspace_root: &Path) -> Result<BTreeSet<String>, String> {
    let output = Command::new("cargo")
        .args([
            "tree",
            "--workspace",
            "--target",
            "all",
            "-e",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing `cargo tree`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo tree` failed:\n{stderr}"));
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
        .args(["metadata", "--format-version", "1"])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing `cargo metadata`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata` failed:\n{stderr}"));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("failed parsing `cargo metadata` JSON: {e}"))
}

fn inspect_packages(
    packages: &[Value],
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    Vec<String>,
) {
    let mut id_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut name_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut violations = Vec::new();

    for pkg in packages {
        let Some(id) = pkg.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        id_to_name.insert(id.to_owned(), name.to_owned());
        if name.starts_with("hpm-") || name == "xtask" {
            name_to_id.insert(name.to_owned(), id.to_owned());
        }

        if name.starts_with("hpm-")
            && let Some(deps) = pkg.get("dependencies").and_then(Value::as_array)
        {
            for dep in deps {
                let dep_name = dep.get("name").and_then(Value::as_str).unwrap_or("");
                let dep_kind = dep.get("kind").and_then(Value::as_str);
                if name == "hpm-kernel" && dep_kind.is_none() {
                    violations.push(format!(
                        "hpm-kernel MUST have zero normal dependencies, found `{dep_name}`"
                    ));
                }
                if SIGNER_CUSTODY_CRATES.contains(&dep_name) {
                    let permitted = (name == "hpm-exec" && dep_kind.is_none())
                        || (name == "hpm-fork-proofs" && dep_kind == Some("dev"));
                    if !permitted {
                        violations.push(format!(
                            "crate `{name}` directly depends on signer crate `{dep_name}` (kind={dep_kind:?}); ONLY `hpm-exec` (normal) and `hpm-fork-proofs` (dev) permitted"
                        ));
                    }
                }
            }
        }
    }

    (id_to_name, name_to_id, violations)
}

fn build_resolve_graph(
    nodes: &[Value],
    id_to_name: &BTreeMap<String, String>,
) -> (BTreeMap<String, Vec<String>>, BTreeSet<String>) {
    let mut normal_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut all_resolved_names: BTreeSet<String> = BTreeSet::new();

    for node in nodes {
        let Some(id) = node.get("id").and_then(Value::as_str) else {
            continue;
        };
        if let Some(name) = id_to_name.get(id) {
            all_resolved_names.insert(name.clone());
        }

        let mut normal_deps = Vec::new();
        if let Some(deps) = node.get("deps").and_then(Value::as_array) {
            for dep in deps {
                let Some(pkg_id) = dep.get("pkg").and_then(Value::as_str) else {
                    continue;
                };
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
    }

    (normal_adj, all_resolved_names)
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
