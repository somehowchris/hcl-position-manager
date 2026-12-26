//! Verifies strict key-custody isolation (`hpm-exec` only), permanent dependency bans (zero
//! `secp256k1`, zero hardware-wallet SDKs, zero `op-revm`/`ethers`/`rhai`), and canonical crate
//! DAG boundaries (`hpm-kernel -> ∅`, `hpm-routing` & `hpm-pool-state` RPC-free).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;
use serde::de::{Deserializer, SeqAccess, Visitor};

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

const FLAG_HPM_EXEC: u8 = 1 << 0;
const FLAG_ALLOY_SIGNER_LOCAL: u8 = 1 << 1;
const FLAG_ETH_KEYSTORE: u8 = 1 << 2;
const FLAG_HPM_RPC: u8 = 1 << 3;
const CUSTODY_FLAG_MASK: u8 = FLAG_HPM_EXEC | FLAG_ALLOY_SIGNER_LOCAL | FLAG_ETH_KEYSTORE;

#[derive(Deserialize)]
struct CargoMetadata<'a> {
    #[serde(borrow, default)]
    packages: Option<Vec<MetaPackage<'a>>>,
    #[serde(borrow, default)]
    workspace_members: Option<Vec<Cow<'a, str>>>,
    #[serde(borrow, default)]
    resolve: Option<MetaResolve<'a>>,
}

#[derive(Deserialize)]
struct MetaPackage<'a> {
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    dependencies: Option<Vec<MetaDependency<'a>>>,
}

#[derive(Deserialize)]
struct MetaDependency<'a> {
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    kind: Option<Cow<'a, str>>,
    #[serde(default)]
    uses_default_features: Option<bool>,
    #[serde(borrow, default)]
    features: Option<Vec<Cow<'a, str>>>,
}

#[derive(Deserialize)]
struct MetaResolve<'a> {
    #[serde(borrow, default)]
    nodes: Option<Vec<MetaNode<'a>>>,
}

#[derive(Deserialize)]
struct MetaNode<'a> {
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    deps: Option<Vec<MetaNodeDep<'a>>>,
}

#[derive(Deserialize)]
struct MetaNodeDep<'a> {
    #[serde(borrow, default)]
    pkg: Option<Cow<'a, str>>,
    #[serde(
        default,
        rename = "dep_kinds",
        deserialize_with = "deserialize_is_dev_only"
    )]
    is_dev_only: bool,
}

#[derive(Deserialize)]
struct MetaDepKind<'a> {
    #[serde(borrow, default)]
    kind: Option<Cow<'a, str>>,
}

fn deserialize_is_dev_only<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    struct DepKindsVisitor;

    impl<'de> Visitor<'de> for DepKindsVisitor {
        type Value = bool;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an optional array of cargo metadata dep_kinds objects")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(false)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(false)
        }

        fn visit_some<D2: Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut saw_any = false;
            let mut all_dev = true;
            while let Some(item) = seq.next_element::<MetaDepKind<'de>>()? {
                saw_any = true;
                if item.kind.as_deref() != Some("dev") {
                    all_dev = false;
                }
            }
            Ok(saw_any && all_dev)
        }
    }

    deserializer.deserialize_option(DepKindsVisitor)
}

struct WorkspaceInputs {
    meta_bytes: Vec<u8>,
    active_resolved_names: HashSet<String>,
    api_tree_names: HashSet<String>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let inputs = load_workspace_inputs(workspace_root)?;
    verify_metadata_and_trees(
        &inputs.meta_bytes,
        &inputs.active_resolved_names,
        &inputs.api_tree_names,
    )
}

fn load_workspace_inputs(workspace_root: &Path) -> Result<WorkspaceInputs, String> {
    std::thread::scope(|scope| {
        let meta_handle = scope.spawn(|| load_cargo_metadata_bytes(workspace_root));
        let workspace_tree_handle = scope.spawn(|| load_active_tree_packages(workspace_root, None));
        let api_tree_handle =
            scope.spawn(|| load_active_tree_packages(workspace_root, Some("hpm-api")));

        let meta_bytes = meta_handle
            .join()
            .map_err(|_| String::from("`cargo metadata` worker thread panicked"))??;
        let active_resolved_names = workspace_tree_handle
            .join()
            .map_err(|_| String::from("`cargo tree --workspace` worker thread panicked"))??;
        let api_tree_names = api_tree_handle
            .join()
            .map_err(|_| String::from("`cargo tree -p hpm-api` worker thread panicked"))??;
        Ok(WorkspaceInputs {
            meta_bytes,
            active_resolved_names,
            api_tree_names,
        })
    })
}

fn verify_metadata_and_trees(
    meta_bytes: &[u8],
    active_resolved_names: &HashSet<String>,
    api_tree_names: &HashSet<String>,
) -> Result<String, String> {
    let meta: CargoMetadata<'_> = serde_json::from_slice(meta_bytes)
        .map_err(|e| format!("failed parsing `cargo metadata` JSON: {e}"))?;
    let packages = meta
        .packages
        .as_deref()
        .ok_or_else(|| String::from("cargo metadata missing `packages` array"))?;
    let workspace_member_list = meta
        .workspace_members
        .as_deref()
        .ok_or_else(|| String::from("cargo metadata missing `workspace_members` array"))?;
    let workspace_member_ids: HashSet<&str> =
        workspace_member_list.iter().map(Cow::as_ref).collect();
    if workspace_member_ids.is_empty() {
        return Err(String::from(
            "cargo metadata reported zero workspace_members",
        ));
    }

    let (id_to_idx, pkg_flags, member_name_to_idx, mut violations) =
        inspect_packages(packages, &workspace_member_ids);

    for anchor in REQUIRED_ANCHOR_CRATES {
        if !member_name_to_idx.contains_key(anchor) {
            violations.push(format!(
                "required anchor workspace member `{anchor}` is missing from cargo metadata"
            ));
        }
    }

    let nodes = meta
        .resolve
        .as_ref()
        .and_then(|r| r.nodes.as_deref())
        .ok_or_else(|| String::from("cargo metadata missing `resolve.nodes`"))?;

    let (normal_adj, all_adj) = build_resolve_graphs(nodes, &id_to_idx, pkg_flags.len());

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
    let mut bfs = BfsScratch::new(pkg_flags.len());
    for (&member_name, &root_idx) in &member_name_to_idx {
        if WORKSPACE_SIGNER_REACHABLE_ALLOWLIST.contains(&member_name) {
            continue;
        }
        let found = bfs.reachable_flags(root_idx, &all_adj, &pkg_flags, CUSTODY_FLAG_MASK);
        for (flag, forbidden) in [
            (FLAG_HPM_EXEC, "hpm-exec"),
            (FLAG_ALLOY_SIGNER_LOCAL, "alloy-signer-local"),
            (FLAG_ETH_KEYSTORE, "eth-keystore"),
        ] {
            if (found & flag) != 0 {
                violations.push(format!(
                    "passive workspace member `{member_name}` transitively reaches custody crate `{forbidden}`"
                ));
            }
        }
    }

    // 3. Dedicated single-package zero-custody check on `hpm-api` (INV-CLI-06):
    //    must NEVER transitively link `hpm-exec`, `alloy-signer-local`, or `eth-keystore`
    //    across all targets and all dependency kinds!
    for forbidden in ["hpm-exec", "alloy-signer-local", "eth-keystore"] {
        if api_tree_names.contains(forbidden) {
            violations.push(format!(
                "INV-CLI-06: zero-custody crate `hpm-api` transitively links `{forbidden}` under `cargo tree -p hpm-api --all-features --target all -e all --locked`"
            ));
        }
    }

    // 4. Verify RPC-free DAG invariant on `hpm-pool-state` and `hpm-routing` (normal + build).
    for rpc_free in ["hpm-pool-state", "hpm-routing"] {
        if let Some(&root_idx) = member_name_to_idx.get(rpc_free) {
            let found = bfs.reachable_flags(root_idx, &normal_adj, &pkg_flags, FLAG_HPM_RPC);
            if (found & FLAG_HPM_RPC) != 0 {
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
) -> Result<HashSet<String>, String> {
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
    let mut names = HashSet::with_capacity(512);
    for line in stdout.lines() {
        if let Some(pkg_name) = line.split_whitespace().next()
            && !pkg_name.is_empty()
            && !names.contains(pkg_name)
        {
            names.insert(String::from(pkg_name));
        }
    }
    Ok(names)
}

fn load_cargo_metadata_bytes(workspace_root: &Path) -> Result<Vec<u8>, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing `cargo metadata`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata --locked` failed:\n{stderr}"));
    }

    Ok(output.stdout)
}

fn package_flag(name: &str) -> u8 {
    match name {
        "hpm-exec" => FLAG_HPM_EXEC,
        "alloy-signer-local" => FLAG_ALLOY_SIGNER_LOCAL,
        "eth-keystore" => FLAG_ETH_KEYSTORE,
        "hpm-rpc" => FLAG_HPM_RPC,
        _ => 0,
    }
}

type InspectedPackages<'a> = (
    HashMap<&'a str, usize>,
    Vec<u8>,
    BTreeMap<&'a str, usize>,
    Vec<String>,
);

fn inspect_packages<'a>(
    packages: &'a [MetaPackage<'a>],
    workspace_member_ids: &HashSet<&str>,
) -> InspectedPackages<'a> {
    let mut id_to_idx: HashMap<&'a str, usize> = HashMap::with_capacity(packages.len());
    let mut pkg_flags: Vec<u8> = Vec::with_capacity(packages.len());
    let mut member_name_to_idx: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut violations = Vec::new();

    for pkg in packages {
        let Some(id) = pkg.id.as_deref() else {
            continue;
        };
        let Some(name) = pkg.name.as_deref() else {
            continue;
        };
        let idx = pkg_flags.len();
        pkg_flags.push(package_flag(name));
        id_to_idx.insert(id, idx);

        if !workspace_member_ids.contains(id) {
            continue;
        }
        member_name_to_idx.insert(name, idx);

        if let Some(deps) = pkg.dependencies.as_deref() {
            for dep in deps {
                let dep_name = dep.name.as_deref().unwrap_or("");
                let dep_kind = dep.kind.as_deref();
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
                    let uses_default = dep.uses_default_features.unwrap_or(true);
                    let enables_exec = dep
                        .features
                        .as_deref()
                        .is_some_and(|fs| fs.iter().any(|f| f.as_ref() == "execution"));
                    if uses_default || enables_exec {
                        violations.push(String::from(
                            "INV-CLI-06: `hpm-api` must depend on `hpm-runtime` with `default-features = false` and without the `execution` feature",
                        ));
                    }
                }
            }
        }
    }

    (id_to_idx, pkg_flags, member_name_to_idx, violations)
}

struct GraphCsr {
    offsets: Vec<usize>,
    edges: Vec<usize>,
}

impl GraphCsr {
    fn neighbors(&self, node_idx: usize) -> &[usize] {
        let Some(&start) = self.offsets.get(node_idx) else {
            return &[];
        };
        let Some(&end) = self.offsets.get(node_idx.saturating_add(1)) else {
            return &[];
        };
        self.edges.get(start..end).unwrap_or(&[])
    }
}

fn build_resolve_graphs(
    nodes: &[MetaNode<'_>],
    id_to_idx: &HashMap<&str, usize>,
    pkg_count: usize,
) -> (GraphCsr, GraphCsr) {
    let mut node_by_idx: Vec<Option<&MetaNode<'_>>> = vec![None; pkg_count];
    let mut total_edges = 0usize;
    for node in nodes {
        if let Some(node_idx) = node.id.as_deref().and_then(|id| id_to_idx.get(id)).copied()
            && let Some(slot) = node_by_idx.get_mut(node_idx)
        {
            *slot = Some(node);
            if let Some(deps) = node.deps.as_deref() {
                total_edges = total_edges.saturating_add(deps.len());
            }
        }
    }

    let mut normal_offsets = Vec::with_capacity(pkg_count.saturating_add(1));
    let mut all_offsets = Vec::with_capacity(pkg_count.saturating_add(1));
    let mut normal_edges = Vec::with_capacity(total_edges);
    let mut all_edges = Vec::with_capacity(total_edges);
    normal_offsets.push(0);
    all_offsets.push(0);

    for slot in node_by_idx {
        if let Some(deps) = slot.and_then(|node| node.deps.as_deref()) {
            for dep in deps {
                let Some(pkg_idx) = dep
                    .pkg
                    .as_deref()
                    .and_then(|pkg_id| id_to_idx.get(pkg_id))
                    .copied()
                else {
                    continue;
                };
                all_edges.push(pkg_idx);
                if !dep.is_dev_only {
                    normal_edges.push(pkg_idx);
                }
            }
        }
        normal_offsets.push(normal_edges.len());
        all_offsets.push(all_edges.len());
    }

    (
        GraphCsr {
            offsets: normal_offsets,
            edges: normal_edges,
        },
        GraphCsr {
            offsets: all_offsets,
            edges: all_edges,
        },
    )
}

struct BfsScratch {
    visited_epoch: Vec<u32>,
    current_epoch: u32,
    queue: VecDeque<usize>,
}

impl BfsScratch {
    fn new(node_count: usize) -> Self {
        Self {
            visited_epoch: vec![0; node_count],
            current_epoch: 0,
            queue: VecDeque::with_capacity(node_count.min(256)),
        }
    }

    fn reachable_flags(
        &mut self,
        start_idx: usize,
        adj: &GraphCsr,
        pkg_flags: &[u8],
        stop_mask: u8,
    ) -> u8 {
        self.current_epoch = self.current_epoch.wrapping_add(1);
        if self.current_epoch == 0 {
            self.visited_epoch.fill(0);
            self.current_epoch = 1;
        }
        let epoch = self.current_epoch;
        self.queue.clear();

        let Some(start_slot) = self.visited_epoch.get_mut(start_idx) else {
            return 0;
        };
        *start_slot = epoch;
        self.queue.push_back(start_idx);

        let mut found = 0u8;
        while let Some(cur) = self.queue.pop_front() {
            for &next in adj.neighbors(cur) {
                let Some(slot) = self.visited_epoch.get_mut(next) else {
                    continue;
                };
                if *slot == epoch {
                    continue;
                }
                *slot = epoch;
                if let Some(&flag) = pkg_flags.get(next) {
                    found |= flag;
                    if stop_mask != 0 && (found & stop_mask) == stop_mask {
                        return found;
                    }
                }
                self.queue.push_back(next);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::{run, verify_metadata_and_trees};

    fn minimal_clean_metadata() -> Value {
        json!({
            "packages": [
                { "id": "id-kernel", "name": "hpm-kernel", "dependencies": [] },
                { "id": "id-rpc", "name": "hpm-rpc", "dependencies": [] },
                { "id": "id-pool", "name": "hpm-pool-state", "dependencies": [] },
                { "id": "id-routing", "name": "hpm-routing", "dependencies": [] },
                { "id": "id-signer", "name": "alloy-signer-local", "dependencies": [] },
                { "id": "id-exec", "name": "hpm-exec", "dependencies": [
                    { "name": "alloy-signer-local", "kind": null, "uses_default_features": false, "features": [] }
                ]},
                { "id": "id-runtime", "name": "hpm-runtime", "dependencies": [] },
                { "id": "id-api", "name": "hpm-api", "dependencies": [
                    { "name": "hpm-runtime", "kind": null, "uses_default_features": false, "features": [] }
                ]},
                { "id": "id-passive", "name": "hpm-passive", "dependencies": [] }
            ],
            "workspace_members": [
                "id-kernel", "id-rpc", "id-pool", "id-routing", "id-exec", "id-runtime", "id-api", "id-passive"
            ],
            "resolve": {
                "nodes": [
                    { "id": "id-kernel", "deps": [] },
                    { "id": "id-rpc", "deps": [] },
                    { "id": "id-pool", "deps": [
                        { "pkg": "id-rpc", "dep_kinds": [{ "kind": "dev" }] }
                    ]},
                    { "id": "id-routing", "deps": [] },
                    { "id": "id-signer", "deps": [] },
                    { "id": "id-exec", "deps": [
                        { "pkg": "id-signer", "dep_kinds": [{ "kind": null }] }
                    ]},
                    { "id": "id-runtime", "deps": [] },
                    { "id": "id-api", "deps": [
                        { "pkg": "id-runtime", "dep_kinds": [{ "kind": null }] }
                    ]},
                    { "id": "id-passive", "deps": [] }
                ]
            }
        })
    }

    #[test]
    fn signer_isolation_passes_clean_graph_and_allows_dev_only_rpc_on_pool_state() {
        let bytes = serde_json::to_vec(&minimal_clean_metadata()).unwrap();
        let active: HashSet<String> = ["hpm-kernel", "hpm-exec", "hpm-api"]
            .into_iter()
            .map(String::from)
            .collect();
        let api: HashSet<String> = ["hpm-api", "hpm-runtime"]
            .into_iter()
            .map(String::from)
            .collect();
        let summary = verify_metadata_and_trees(&bytes, &active, &api).unwrap();
        assert!(
            summary.contains("verified 3 active workspace packages + 2 isolated hpm-api packages")
        );
    }

    #[test]
    fn signer_isolation_rejects_transitive_custody_banned_crate_and_rpc_leak() {
        let mut meta = minimal_clean_metadata();
        if let Some(slot) = meta.pointer_mut("/resolve/nodes/8/deps") {
            *slot = json!([
                { "pkg": "id-exec", "dep_kinds": [{ "kind": "dev" }] }
            ]);
        }
        if let Some(slot) = meta.pointer_mut("/resolve/nodes/3/deps") {
            *slot = json!([
                { "pkg": "id-rpc", "dep_kinds": [{ "kind": null }] }
            ]);
        }
        let bytes = serde_json::to_vec(&meta).unwrap();
        let active: HashSet<String> = HashSet::from([String::from("secp256k1")]);
        let api: HashSet<String> = HashSet::from([String::from("eth-keystore")]);

        let err = verify_metadata_and_trees(&bytes, &active, &api).unwrap_err();
        assert!(
            err.contains("permanently banned crate `secp256k1`"),
            "{err}"
        );
        assert!(
            err.contains("passive workspace member `hpm-passive` transitively reaches custody crate `hpm-exec`"),
            "{err}"
        );
        assert!(
            err.contains("passive workspace member `hpm-passive` transitively reaches custody crate `alloy-signer-local`"),
            "{err}"
        );
        assert!(
            err.contains(
                "INV-CLI-06: zero-custody crate `hpm-api` transitively links `eth-keystore`"
            ),
            "{err}"
        );
        assert!(
            err.contains("pure crate `hpm-routing` MUST NOT depend on `hpm-rpc`"),
            "{err}"
        );
    }

    #[test]
    fn signer_isolation_rejects_missing_metadata_sections() {
        let empty: HashSet<String> = HashSet::new();
        assert_eq!(
            verify_metadata_and_trees(b"{}", &empty, &empty),
            Err(String::from("cargo metadata missing `packages` array"))
        );
        assert_eq!(
            verify_metadata_and_trees(br#"{"packages":[]}"#, &empty, &empty),
            Err(String::from(
                "cargo metadata missing `workspace_members` array"
            ))
        );
        assert_eq!(
            verify_metadata_and_trees(br#"{"packages":[],"workspace_members":[]}"#, &empty, &empty),
            Err(String::from(
                "cargo metadata reported zero workspace_members"
            ))
        );
        assert_eq!(
            verify_metadata_and_trees(
                br#"{"packages":[],"workspace_members":["a"]}"#,
                &empty,
                &empty
            ),
            Err(String::from("cargo metadata missing `resolve.nodes`"))
        );
    }

    #[test]
    fn signer_isolation_passes_on_workspace() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let summary = run(&root).unwrap();
        assert!(
            summary.starts_with("check-signer-isolation PASS:"),
            "{summary}"
        );
    }
}
