//! Verifies strict key-custody isolation (`hpm-exec` only), permanent dependency bans (zero
//! `secp256k1`, zero hardware-wallet SDKs, zero `op-revm`/`ethers`/`rhai`), and canonical crate
//! DAG boundaries (`hpm-kernel -> ∅`, `hpm-routing` & `hpm-pool-state` RPC-free).

use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use serde::Deserialize;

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

#[derive(Default, Deserialize)]
#[serde(default)]
struct CargoMetadata {
    packages: Option<Vec<MetaPackage>>,
    workspace_members: Option<Vec<String>>,
    resolve: Option<MetaResolve>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MetaPackage {
    id: Option<String>,
    name: Option<String>,
    dependencies: Option<Vec<MetaDependency>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MetaDependency {
    name: Option<String>,
    kind: Option<String>,
    uses_default_features: Option<bool>,
    features: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MetaResolve {
    nodes: Option<Vec<MetaNode>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MetaNode {
    id: Option<String>,
    deps: Option<Vec<MetaNodeDep>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MetaNodeDep {
    pkg: Option<String>,
    dep_kinds: Option<Vec<MetaDepKind>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MetaDepKind {
    kind: Option<String>,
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
    verify_metadata_and_trees_fast(meta_bytes, active_resolved_names, api_tree_names)
        .unwrap_or_else(|| {
            verify_metadata_and_trees_serde(meta_bytes, active_resolved_names, api_tree_names)
        })
}

fn verify_metadata_and_trees_serde(
    meta_bytes: &[u8],
    active_resolved_names: &HashSet<String>,
    api_tree_names: &HashSet<String>,
) -> Result<String, String> {
    let meta: CargoMetadata = serde_json::from_slice(meta_bytes)
        .map_err(|e| format!("failed parsing `cargo metadata` JSON: {e}"))?;
    let packages = meta
        .packages
        .as_deref()
        .ok_or_else(|| String::from("cargo metadata missing `packages` array"))?;
    let ws_list = meta
        .workspace_members
        .as_deref()
        .ok_or_else(|| String::from("cargo metadata missing `workspace_members` array"))?;
    let ws_ids: HashSet<&str> = ws_list.iter().map(String::as_str).collect();
    if ws_ids.is_empty() {
        return Err(String::from(
            "cargo metadata reported zero workspace_members",
        ));
    }
    let mut ids: Vec<&[u8]> = Vec::with_capacity(packages.len());
    let mut pkg_flags = Vec::with_capacity(packages.len());
    let mut member_map = BTreeMap::new();
    let mut violations = Vec::new();
    for pkg in packages {
        let (Some(id), Some(name)) = (pkg.id.as_deref(), pkg.name.as_deref()) else {
            continue;
        };
        let idx = pkg_flags.len();
        ids.push(id.as_bytes());
        pkg_flags.push(package_flag(name.as_bytes()));
        if ws_ids.contains(id) {
            member_map.insert(name, idx);
            for dep in pkg.dependencies.as_deref().unwrap_or(&[]) {
                let exec = dep
                    .features
                    .as_deref()
                    .is_some_and(|fs| fs.iter().any(|f| f == "execution"));
                check_member_dependency(
                    name,
                    dep.name.as_deref().unwrap_or(""),
                    dep.kind.as_deref(),
                    (dep.uses_default_features.unwrap_or(true) || exec).then_some(()),
                    &mut violations,
                );
            }
        }
    }
    let nodes = meta
        .resolve
        .as_ref()
        .and_then(|r| r.nodes.as_deref())
        .ok_or_else(|| String::from("cargo metadata missing `resolve.nodes`"))?;
    let slots = id_table_build(&ids, Some(())).unwrap_or_default();
    let lookup = |s: &str| id_table_get(&slots, &ids, s.as_bytes());
    let mut ranges = vec![(0u32, 0u32); pkg_flags.len()];
    let mut edges = Vec::with_capacity(pkg_flags.len().saturating_mul(4));
    for node in nodes {
        let Some(ni) = node.id.as_deref().and_then(lookup) else {
            continue;
        };
        let start = u32::try_from(edges.len()).unwrap_or(u32::MAX);
        for dep in node.deps.as_deref().unwrap_or(&[]) {
            if let Some(i) = dep.pkg.as_deref().and_then(lookup)
                && let Ok(u) = u32::try_from(i)
            {
                let dev = dep.dep_kinds.as_deref().is_some_and(|ks| {
                    !ks.is_empty() && ks.iter().all(|k| k.kind.as_deref() == Some("dev"))
                });
                edges.push((u << 1) | u32::from(dev));
            }
        }
        if let Some(slot) = ranges.get_mut(ni) {
            *slot = (start, u32::try_from(edges.len()).unwrap_or(u32::MAX));
        }
    }
    let member_pairs: Vec<(&str, usize)> = member_map.into_iter().collect();
    evaluate_graph_policies(
        &pkg_flags,
        &member_pairs,
        &PackedGraph { ranges, edges },
        violations,
        active_resolved_names,
        api_tree_names,
    )
}

fn evaluate_graph_policies(
    pkg_flags: &[u8],
    member_pairs: &[(&str, usize)],
    graph: &PackedGraph,
    mut violations: Vec<String>,
    active_resolved_names: &HashSet<String>,
    api_tree_names: &HashSet<String>,
) -> Result<String, String> {
    for anchor in REQUIRED_ANCHOR_CRATES {
        if member_pairs
            .binary_search_by_key(&anchor, |&(name, _)| name)
            .is_err()
        {
            violations.push(format!(
                "required anchor workspace member `{anchor}` is missing from cargo metadata"
            ));
        }
    }
    for banned in PERMANENTLY_BANNED {
        if active_resolved_names.contains(banned) {
            violations.push(format!(
                "permanently banned crate `{banned}` is active in the workspace dependency graph"
            ));
        }
    }
    let mut bfs = BfsScratch::new(pkg_flags.len());
    for &(member_name, root_idx) in member_pairs {
        if WORKSPACE_SIGNER_REACHABLE_ALLOWLIST.contains(&member_name) {
            continue;
        }
        let found = bfs.reachable_flags(root_idx, graph, pkg_flags, CUSTODY_FLAG_MASK, 0);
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
    for forbidden in ["hpm-exec", "alloy-signer-local", "eth-keystore"] {
        if api_tree_names.contains(forbidden) {
            violations.push(format!(
                "INV-CLI-06: zero-custody crate `hpm-api` transitively links `{forbidden}` under `cargo tree -p hpm-api --all-features --target all -e all --locked`"
            ));
        }
    }
    for rpc_free in ["hpm-pool-state", "hpm-routing"] {
        if let Ok(pos) = member_pairs.binary_search_by_key(&rpc_free, |&(name, _)| name)
            && let Some(&(_, root_idx)) = member_pairs.get(pos)
            && (bfs.reachable_flags(root_idx, graph, pkg_flags, FLAG_HPM_RPC, 1) & FLAG_HPM_RPC)
                != 0
        {
            violations.push(format!(
                "pure crate `{rpc_free}` MUST NOT depend on `hpm-rpc` directly or transitively"
            ));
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

#[inline]
const fn package_flag(name: &[u8]) -> u8 {
    match name {
        b"hpm-exec" => FLAG_HPM_EXEC,
        b"alloy-signer-local" => FLAG_ALLOY_SIGNER_LOCAL,
        b"eth-keystore" => FLAG_ETH_KEYSTORE,
        b"hpm-rpc" => FLAG_HPM_RPC,
        _ => 0,
    }
}

/// Packed adjacency table where each `u32` edge encodes `(target_idx << 1) | is_dev_only`.
struct PackedGraph {
    ranges: Vec<(u32, u32)>,
    edges: Vec<u32>,
}

struct BfsScratch {
    visited_epoch: Vec<u32>,
    current_epoch: u32,
    queue: Vec<usize>,
}

impl BfsScratch {
    fn new(node_count: usize) -> Self {
        Self {
            visited_epoch: vec![0; node_count],
            current_epoch: 0,
            queue: Vec::with_capacity(node_count.min(256)),
        }
    }

    fn reachable_flags(
        &mut self,
        start_idx: usize,
        graph: &PackedGraph,
        pkg_flags: &[u8],
        stop_mask: u8,
        skip_edge_mask: u32,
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
        self.queue.push(start_idx);
        let (mut found, mut head) = (0u8, 0usize);
        while let Some(&cur) = self.queue.get(head) {
            head = head.saturating_add(1);
            let Some(&(start, end)) = graph.ranges.get(cur) else {
                continue;
            };
            let lo = usize::try_from(start).unwrap_or(0);
            let hi = usize::try_from(end).unwrap_or(0);
            for &packed in graph.edges.get(lo..hi).unwrap_or(&[]) {
                if (packed & skip_edge_mask) != 0 {
                    continue;
                }
                let next = usize::try_from(packed >> 1).unwrap_or(usize::MAX);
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
                self.queue.push(next);
            }
        }
        found
    }
}

fn check_member_dependency(
    member_name: &str,
    dep_name: &str,
    dep_kind: Option<&str>,
    runtime_enables_exec: Option<()>,
    violations: &mut Vec<String>,
) {
    if member_name == "hpm-kernel" && (dep_kind.is_none() || dep_kind == Some("build")) {
        violations.push(format!(
            "hpm-kernel MUST have zero normal or build dependencies, found `{dep_name}` (kind={dep_kind:?})"
        ));
    }
    if SIGNER_CUSTODY_CRATES.contains(&dep_name) {
        let permitted = (member_name == "hpm-exec" && dep_kind.is_none())
            || (member_name == "hpm-fork-proofs" && dep_kind == Some("dev"));
        if !permitted {
            violations.push(format!(
                "workspace member `{member_name}` directly depends on signer crate `{dep_name}` (kind={dep_kind:?}); ONLY `hpm-exec` (normal) and `hpm-fork-proofs` (dev) permitted"
            ));
        }
    }
    if member_name == "hpm-api" && dep_name == "hpm-exec" {
        violations.push(String::from(
            "INV-CLI-06: `hpm-api` MUST NOT directly depend on `hpm-exec`",
        ));
    }
    if member_name == "hpm-api" && dep_name == "hpm-runtime" && runtime_enables_exec.is_some() {
        violations.push(String::from(
            "INV-CLI-06: `hpm-api` must depend on `hpm-runtime` with `default-features = false` and without the `execution` feature",
        ));
    }
}

const SWAR_LO_01: u64 = 0x0101_0101_0101_0101;
const SWAR_HI_80: u64 = 0x8080_8080_8080_8080;
const PARALLEL_THRESHOLD_BYTES: usize = 256 * 1024;
const MAX_PARSE_WORKERS: usize = 6;

#[inline]
const fn swar_str_word(w: u64) -> u64 {
    let (q, s) = (w ^ 0x2222_2222_2222_2222, w ^ 0x5C5C_5C5C_5C5C_5C5C);
    ((w.wrapping_sub(0x2020_2020_2020_2020) | w) & SWAR_HI_80)
        | (q.wrapping_sub(SWAR_LO_01) & !q & SWAR_HI_80)
        | (s.wrapping_sub(SWAR_LO_01) & !s & SWAR_HI_80)
}

#[inline]
fn find_swar_16(bytes: &[u8], wf: impl Fn(u64) -> u64, bf: impl Fn(u8) -> bool) -> Option<usize> {
    let lane = |m: u64| usize::try_from(m.trailing_zeros() >> 3).unwrap_or(0);
    if let Some(&first) = bytes.first_chunk::<8>() {
        let m = wf(u64::from_le_bytes(first));
        if m != 0 {
            return Some(lane(m));
        }
        let (c16, rem) = bytes.get(8..)?.as_chunks::<16>();
        for (i, ch) in c16.iter().enumerate() {
            let &[a, b] = ch.as_chunks::<8>().0 else {
                break;
            };
            let (m0, m1) = (wf(u64::from_le_bytes(a)), wf(u64::from_le_bytes(b)));
            if (m0 | m1) != 0 {
                let off = if m0 != 0 {
                    lane(m0)
                } else {
                    lane(m1).saturating_add(8)
                };
                return Some(i.saturating_mul(16).saturating_add(8).saturating_add(off));
            }
        }
        let base = c16.len().saturating_mul(16).saturating_add(8);
        return rem
            .iter()
            .position(|&b| bf(b))
            .map(|r| base.saturating_add(r));
    }
    bytes.iter().position(|&b| bf(b))
}

#[inline]
fn find_str_special(bytes: &[u8]) -> Option<usize> {
    find_swar_16(bytes, swar_str_word, |b| {
        !(0x20..0x80).contains(&b) || b == b'"' || b == b'\\'
    })
}

fn find_pattern_swar(haystack: &[u8], mut pos: usize, needle: &[u8]) -> Option<usize> {
    let (&fb, tail) = needle.split_first()?;
    let splat = u64::from_le_bytes([fb; 8]);
    let eq = |w: u64| {
        let x = w ^ splat;
        x.wrapping_sub(SWAR_LO_01) & !x & SWAR_HI_80
    };
    while let Some(rem) = haystack.get(pos..) {
        let hit = pos.saturating_add(find_swar_16(rem, eq, |b| b == fb)?);
        if haystack
            .get(hit.saturating_add(1)..)
            .is_some_and(|a| a.starts_with(tail))
        {
            return Some(hit);
        }
        pos = hit.saturating_add(1);
    }
    None
}

#[inline]
fn fx_hash(bytes: &[u8]) -> u32 {
    let mix = |acc: u64, val: u64| (acc.rotate_left(5) ^ val).wrapping_mul(0x517c_c1b7_2722_0a95);
    let mut hash = mix(0, u64::try_from(bytes.len()).unwrap_or(0));
    if let Some(&tail) = bytes.last_chunk::<16>()
        && let &[t0, t1] = tail.as_chunks::<8>().0
    {
        hash = mix(mix(hash, u64::from_le_bytes(t0)), u64::from_le_bytes(t1));
    } else {
        for &byte in bytes {
            hash = mix(hash, u64::from(byte));
        }
    }
    if let Some(&head) = bytes.first_chunk::<8>() {
        hash = mix(hash, u64::from_le_bytes(head));
    }
    let [b0, b1, b2, b3, ..] = (hash ^ (hash >> 32)).to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

fn id_table_build(keys: &[&[u8]], allow_overwrite: Option<()>) -> Option<Vec<(u32, u32)>> {
    let cap = keys.len().saturating_mul(2).max(16).next_power_of_two();
    let mask = cap.saturating_sub(1);
    let mut slots = vec![(0u32, u32::MAX); cap];
    for (idx, &key) in keys.iter().enumerate() {
        let (idx_u32, h) = (u32::try_from(idx).ok()?, fx_hash(key));
        let mut pos = usize::try_from(h).unwrap_or(0) & mask;
        loop {
            let slot = slots.get_mut(pos)?;
            if slot.1 == u32::MAX {
                *slot = (h, idx_u32);
                break;
            }
            if slot.0 == h && keys.get(usize::try_from(slot.1).ok()?) == Some(&key) {
                allow_overwrite?;
                slot.1 = idx_u32;
                break;
            }
            pos = pos.wrapping_add(1) & mask;
        }
    }
    Some(slots)
}

#[inline]
fn id_table_get(slots: &[(u32, u32)], keys: &[&[u8]], key: &[u8]) -> Option<usize> {
    let (h, mask) = (fx_hash(key), slots.len().saturating_sub(1));
    let mut pos = usize::try_from(h).unwrap_or(0) & mask;
    while let Some(&(sh, si)) = slots.get(pos) {
        if si == u32::MAX {
            return None;
        }
        if sh == h && keys.get(usize::try_from(si).ok()?) == Some(&key) {
            return usize::try_from(si).ok();
        }
        pos = pos.wrapping_add(1) & mask;
    }
    None
}

#[inline]
fn claim(seen: &mut u8, bit: u8) -> Option<()> {
    ((*seen & bit) == 0).then(|| *seen |= bit)
}

struct JsonSlice<'a>(&'a [u8]);

impl<'a> JsonSlice<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        if self
            .0
            .first()
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.skip_ws_slow();
        }
    }

    #[cold]
    const fn skip_ws_slow(&mut self) {
        while let Some((&b, r)) = self.0.split_first() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.0 = r;
            } else {
                break;
            }
        }
    }

    #[inline]
    fn eat(&mut self, lit: &[u8]) -> bool {
        self.0.strip_prefix(lit).is_some_and(|r| {
            self.0 = r;
            true
        })
    }

    #[inline]
    fn eat_ws(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        self.eat(lit)
    }

    #[inline]
    fn read_plain_ascii_str(&mut self) -> Option<&'a [u8]> {
        self.skip_ws();
        let after_q = self.0.strip_prefix(b"\"")?;
        let (body, tail) = after_q.split_at_checked(find_str_special(after_q)?)?;
        self.0 = tail.strip_prefix(b"\"")?;
        Some(body)
    }

    #[inline]
    fn read_opt_str(&mut self) -> Result<Option<&'a [u8]>, ()> {
        if self.eat_ws(b"null") {
            return Ok(None);
        }
        self.read_plain_ascii_str().map(Some).ok_or(())
    }

    #[inline]
    fn skip_str_after_quote(&mut self) -> Option<()> {
        let rem = self.0.get(find_str_special(self.0)?..)?;
        let (&b, after) = rem.split_first()?;
        if b == b'"' {
            self.0 = after;
            return Some(());
        }
        self.skip_str_slow(rem)
    }

    #[cold]
    fn skip_str_slow(&mut self, mut rem: &'a [u8]) -> Option<()> {
        loop {
            let (&b, after) = rem.split_first()?;
            match b {
                b'"' => {
                    self.0 = after;
                    return Some(());
                }
                b'\\' => match after.split_first()? {
                    (b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't', a2) => self.0 = a2,
                    _ => return None,
                },
                0xC2..=0xF4 => {
                    let n = match b {
                        0xC2..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    core::str::from_utf8(rem.get(..n)?).ok()?;
                    self.0 = rem.get(n..)?;
                }
                _ => return None,
            }
            rem = self.0.get(find_str_special(self.0)?..)?;
        }
    }

    #[inline]
    fn skip_val(&mut self, depth: u8) -> Option<()> {
        self.skip_ws();
        let (&b, rest) = self.0.split_first()?;
        match b {
            b'"' => {
                self.0 = rest;
                self.skip_str_after_quote()
            }
            b'n' => rest.strip_prefix(b"ull").map(|r| self.0 = r),
            b't' => rest.strip_prefix(b"rue").map(|r| self.0 = r),
            b'f' => rest.strip_prefix(b"alse").map(|r| self.0 = r),
            b'0'..=b'9' => {
                let k = if b == b'0' {
                    0
                } else {
                    rest.iter()
                        .position(|d| !d.is_ascii_digit())
                        .unwrap_or(rest.len())
                };
                self.0 = rest.get(k..)?;
                Some(())
            }
            b'{' | b'[' => {
                self.0 = rest;
                self.skip_compound(if b == b'{' { b'}' } else { b']' }, depth.saturating_add(1))
            }
            _ => None,
        }
    }

    fn skip_compound(&mut self, close: u8, depth: u8) -> Option<()> {
        if depth >= 64 {
            return None;
        }
        let is_obj = close == b'}';
        if self.eat_ws(if is_obj { b"}" } else { b"]" }) {
            return Some(());
        }
        loop {
            if is_obj {
                self.eat_ws(b"\"").then_some(())?;
                self.skip_str_after_quote()?;
                self.eat_ws(b":").then_some(())?;
            }
            self.skip_val(depth)?;
            if !self.next_sep(close)? {
                return Some(());
            }
        }
    }

    #[inline]
    fn next_sep(&mut self, close: u8) -> Option<bool> {
        self.skip_ws();
        let (&c, r) = self.0.split_first()?;
        self.0 = r;
        (c == b',')
            .then_some(true)
            .or_else(|| (c == close).then_some(false))
    }

    #[inline]
    fn scan_object(
        &mut self,
        mut on_field: impl FnMut(&mut Self, &'a [u8]) -> Option<()>,
    ) -> Option<()> {
        self.eat_ws(b"{").then_some(())?;
        if self.eat_ws(b"}") {
            return Some(());
        }
        loop {
            let key = self.read_plain_ascii_str()?;
            self.eat_ws(b":").then_some(())?;
            on_field(self, key)?;
            if !self.next_sep(b'}')? {
                return Some(());
            }
        }
    }

    #[inline]
    fn scan_array(&mut self, mut on_elem: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.eat_ws(b"[").then_some(())?;
        if self.eat_ws(b"]") {
            return Some(());
        }
        loop {
            on_elem(self)?;
            if !self.next_sep(b']')? {
                return Some(());
            }
        }
    }
}

fn scan_dependencies_array(
    cur: &mut JsonSlice<'_>,
    mut ws_check: Option<(&str, &mut Vec<String>)>,
) -> Option<()> {
    cur.scan_array(|c| {
        let (mut seen, mut name, mut kind, mut def, mut exec) = (0u8, None, None, None, false);
        c.scan_object(|c, key| {
            match key {
                b"name" => {
                    claim(&mut seen, 1)?;
                    name = c.read_opt_str().ok()?;
                }
                b"kind" => {
                    claim(&mut seen, 2)?;
                    kind = c.read_opt_str().ok()?;
                }
                b"uses_default_features" => {
                    claim(&mut seen, 4)?;
                    def = if c.eat_ws(b"null") {
                        None
                    } else {
                        Some(if c.eat(b"true") {
                            true
                        } else if c.eat(b"false") {
                            false
                        } else {
                            return None;
                        })
                    };
                }
                b"features" => {
                    claim(&mut seen, 8)?;
                    if !c.eat_ws(b"null") {
                        c.scan_array(|c| {
                            exec |= c.read_plain_ascii_str()? == b"execution";
                            Some(())
                        })?;
                    }
                }
                _ => c.skip_val(0)?,
            }
            Some(())
        })?;
        if let Some(&mut (m, ref mut v)) = ws_check.as_mut() {
            let n = name
                .and_then(|b| core::str::from_utf8(b).ok())
                .unwrap_or("");
            let k = kind.and_then(|b| core::str::from_utf8(b).ok());
            check_member_dependency(m, n, k, (def.unwrap_or(true) || exec).then_some(()), v);
        }
        Some(())
    })
}

type RawPkg<'a> = (&'a [u8], &'a [u8], Option<&'a [u8]>);

fn parse_one_package<'a>(cur: &mut JsonSlice<'a>, out: &mut Vec<RawPkg<'a>>) -> Option<()> {
    let (mut seen, mut id, mut name, mut deps_slice) = (0u8, None, None, None);
    cur.scan_object(|c, key| {
        match key {
            b"id" => {
                claim(&mut seen, 1)?;
                id = c.read_opt_str().ok()?;
            }
            b"name" => {
                claim(&mut seen, 2)?;
                name = c.read_opt_str().ok()?;
            }
            b"dependencies" => {
                claim(&mut seen, 4)?;
                if !c.eat_ws(b"null") {
                    let before = c.0;
                    scan_dependencies_array(c, None)?;
                    deps_slice = before.get(..before.len().saturating_sub(c.0.len()));
                }
            }
            _ => c.skip_val(0)?,
        }
        Some(())
    })?;
    if let Some((pkg_id, pkg_name)) = id.zip(name) {
        out.push((pkg_id, pkg_name, deps_slice));
    }
    Some(())
}

fn parse_dep_kinds_is_dev_only(cur: &mut JsonSlice<'_>) -> Option<bool> {
    cur.skip_ws();
    if cur.eat(br#"[{"kind":null,"target":null}]"#) || cur.eat(b"null") {
        return Some(false);
    }
    if cur.eat(br#"[{"kind":"dev","target":null}]"#) {
        return Some(true);
    }
    let (mut saw_any, mut all_dev) = (false, true);
    cur.scan_array(|c| {
        saw_any = true;
        let (mut seen, mut k) = (0u8, None);
        c.scan_object(|c, key| {
            if key == b"kind" {
                claim(&mut seen, 1)?;
                k = c.read_opt_str().ok()?;
            } else {
                c.skip_val(0)?;
            }
            Some(())
        })?;
        all_dev &= k == Some(b"dev");
        Some(())
    })?;
    Some(saw_any && all_dev)
}

type RawNodes<'a> = (Vec<(&'a [u8], u32, u32)>, Vec<(&'a [u8], bool)>);
type ParsedMeta<'a> = (
    Option<Vec<RawPkg<'a>>>,
    Option<Vec<&'a [u8]>>,
    Option<RawNodes<'a>>,
);

fn parse_resolve_nodes_raw<'a>(cur: &mut JsonSlice<'a>, cap: usize) -> Option<RawNodes<'a>> {
    let (mut nodes, mut deps) = (
        Vec::with_capacity(cap),
        Vec::with_capacity(cap.saturating_mul(4)),
    );
    cur.scan_array(|c| {
        let (mut seen, mut node_id, mut range) = (0u8, None, (0u32, 0u32));
        c.scan_object(|c, key| {
            match key {
                b"id" => {
                    claim(&mut seen, 1)?;
                    node_id = c.read_opt_str().ok()?;
                }
                b"deps" => {
                    claim(&mut seen, 2)?;
                    let start = u32::try_from(deps.len()).ok()?;
                    if !c.eat_ws(b"null") {
                        c.scan_array(|c| {
                            let (mut ds, mut pkg, mut dev) = (0u8, None, false);
                            c.scan_object(|c, dk| {
                                match dk {
                                    b"pkg" => {
                                        claim(&mut ds, 1)?;
                                        pkg = c.read_opt_str().ok()?;
                                    }
                                    b"dep_kinds" => {
                                        claim(&mut ds, 2)?;
                                        dev = parse_dep_kinds_is_dev_only(c)?;
                                    }
                                    _ => c.skip_val(0)?,
                                }
                                Some(())
                            })?;
                            if let Some(p) = pkg {
                                deps.push((p, dev));
                            }
                            Some(())
                        })?;
                    }
                    range = (start, u32::try_from(deps.len()).ok()?);
                }
                _ => c.skip_val(0)?,
            }
            Some(())
        })?;
        if let Some(id) = node_id {
            nodes.push((id, range.0, range.1));
        }
        Some(())
    })?;
    Some((nodes, deps))
}

fn parse_top_field<'a>(
    c: &mut JsonSlice<'a>,
    key: &[u8],
    seen: &mut u8,
    out: &mut ParsedMeta<'a>,
    cap: usize,
) -> Option<()> {
    match key {
        b"packages" => {
            claim(seen, 1)?;
            if !c.eat_ws(b"null") {
                let mut list = Vec::with_capacity(cap);
                c.scan_array(|c| parse_one_package(c, &mut list))?;
                out.0 = Some(list);
            }
        }
        b"workspace_members" => {
            claim(seen, 2)?;
            if !c.eat_ws(b"null") {
                let mut members = Vec::with_capacity(64);
                c.scan_array(|c| {
                    members.push(c.read_plain_ascii_str()?);
                    Some(())
                })?;
                out.1 = Some(members);
            }
        }
        b"resolve" => {
            claim(seen, 4)?;
            if !c.eat_ws(b"null") {
                let mut rseen = 0u8;
                c.scan_object(|c, rk| {
                    if rk == b"nodes" {
                        claim(&mut rseen, 1)?;
                        if !c.eat_ws(b"null") {
                            out.2 = Some(parse_resolve_nodes_raw(c, cap)?);
                        }
                    } else {
                        c.skip_val(0)?;
                    }
                    Some(())
                })?;
            }
        }
        _ => c.skip_val(0)?,
    }
    Some(())
}

/// Strictly validates and parses large `cargo metadata` payloads in parallel using inductive
/// boundary proofs from byte 0 through EOF.
fn parse_metadata_parallel<'a>(data: &'a [u8], threads: usize) -> Option<ParsedMeta<'a>> {
    if !data.starts_with(br#"{"packages":[{"#) {
        return None;
    }
    let tail_hint = data.len().saturating_sub(data.len() / 4);
    let pe = find_pattern_swar(data, tail_hint, br#"],"workspace_members":["#)
        .or_else(|| find_pattern_swar(data, 13, br#"],"workspace_members":["#))?;
    let chunks = threads.saturating_sub(1).clamp(2, MAX_PARSE_WORKERS);
    let mut cuts = [13usize; MAX_PARSE_WORKERS + 1];
    let (mut n, span) = (1usize, pe.saturating_sub(13));
    for i in 1..chunks {
        let mut pos = 13usize.saturating_add(span.saturating_mul(i) / chunks);
        while let Some(hit) = find_pattern_swar(data, pos, br#"},{"name":""#).filter(|&h| h < pe) {
            let after = hit.saturating_add(11);
            let Some(rel) = find_str_special(data.get(after..).unwrap_or(&[])) else {
                break;
            };
            pos = hit.saturating_add(2);
            if data
                .get(after.saturating_add(rel)..)
                .is_some_and(|t| t.starts_with(br#"","version":""#))
            {
                if cuts.get(n.saturating_sub(1)).is_some_and(|&p| pos > p)
                    && let Some(slot) = cuts.get_mut(n)
                {
                    *slot = pos;
                    n = n.saturating_add(1);
                }
                break;
            }
        }
    }
    if n < 2 {
        return None;
    }
    *cuts.get_mut(n)? = pe.saturating_add(1);
    let parse_chunk = |start: usize, end: usize, is_last: bool| -> Option<Vec<RawPkg<'a>>> {
        let (mut cur, mut out) = (JsonSlice(data.get(start..)?), Vec::with_capacity(200));
        loop {
            parse_one_package(&mut cur, &mut out)?;
            let pos = data.len().saturating_sub(cur.0.len());
            if (is_last && cur.0.first() == Some(&b']') && pos == pe)
                || (!is_last && pos.saturating_add(1) == end && cur.0.first() == Some(&b','))
            {
                return Some(out);
            }
            if pos >= end {
                return None;
            }
            cur.0 = cur.0.strip_prefix(b",")?;
        }
    };
    std::thread::scope(|scope| {
        let hs: Option<Vec<_>> = (1..n)
            .map(|w| {
                let (s, e, last) = (
                    *cuts.get(w)?,
                    *cuts.get(w.saturating_add(1))?,
                    w.saturating_add(1) == n,
                );
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || parse_chunk(s, e, last))
                    .ok()
            })
            .collect();
        let tail_h = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                let (mut cur, mut seen, mut out) = (
                    JsonSlice(data.get(pe.saturating_add(1)..)?),
                    1u8,
                    ParsedMeta::default(),
                );
                while cur.next_sep(b'}')? {
                    let key = cur.read_plain_ascii_str()?;
                    cur.eat_ws(b":").then_some(())?;
                    parse_top_field(&mut cur, key, &mut seen, &mut out, 1024)?;
                }
                cur.skip_ws();
                cur.0.is_empty().then_some(out)
            })
            .ok()?;
        let mut all = parse_chunk(*cuts.first()?, *cuts.get(1)?, false)?;
        for h in hs? {
            all.extend(h.join().ok()??);
        }
        let mut tail = tail_h.join().ok()??;
        tail.0 = Some(all);
        Some(tail)
    })
}

fn verify_metadata_and_trees_fast(
    meta_bytes: &[u8],
    active_resolved_names: &HashSet<String>,
    api_tree_names: &HashSet<String>,
) -> Option<Result<String, String>> {
    static THREADS: OnceLock<usize> = OnceLock::new();
    let threads = *THREADS.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_PARSE_WORKERS)
    });
    let parsed = (meta_bytes.len() >= PARALLEL_THRESHOLD_BYTES && threads >= 2)
        .then(|| parse_metadata_parallel(meta_bytes, threads))
        .flatten()
        .or_else(|| {
            let (mut cur, mut seen, mut out) = (JsonSlice(meta_bytes), 0u8, ParsedMeta::default());
            let cap = (meta_bytes.len() / 256).clamp(16, 1024);
            cur.scan_object(|c, k| parse_top_field(c, k, &mut seen, &mut out, cap))?;
            cur.skip_ws();
            cur.0.is_empty().then_some(out)
        })?;
    let (raw_pkgs, ws_list, (raw_nodes, raw_deps)) = (parsed.0?, parsed.1?, parsed.2?);
    let n = raw_pkgs.len();
    if ws_list.is_empty() || n >= (1usize << 31) {
        return None;
    }
    let (mut ids, mut flags) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for &(id, name, _) in &raw_pkgs {
        ids.push(id);
        flags.push(package_flag(name));
    }
    let slots = id_table_build(&ids, None)?;
    let lookup = |k: &[u8]| id_table_get(&slots, &ids, k);
    let mut is_ws = vec![false; n];
    for ws_id in &ws_list {
        if let Some(slot) = lookup(ws_id).and_then(|i| is_ws.get_mut(i)) {
            *slot = true;
        }
    }
    let (mut members, mut violations) = (Vec::with_capacity(ws_list.len()), Vec::new());
    for (idx, &(_, raw_name, ds)) in raw_pkgs.iter().enumerate() {
        if !is_ws.get(idx).copied().unwrap_or(false) {
            continue;
        }
        let name = core::str::from_utf8(raw_name).ok()?;
        members.push((name, idx));
        if let Some(slice) = ds {
            scan_dependencies_array(&mut JsonSlice(slice), Some((name, &mut violations)))?;
        }
    }
    members.sort_unstable_by_key(|&(name, _)| name);
    if members
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.0 == b.0))
    {
        return None;
    }
    let (mut ranges, mut edges) = (vec![(0u32, 0u32); n], Vec::with_capacity(raw_deps.len()));
    for &(nid, s, e) in &raw_nodes {
        let Some(ni) = lookup(nid) else { continue };
        let (lo, hi, es) = (
            usize::try_from(s).ok()?,
            usize::try_from(e).ok()?,
            u32::try_from(edges.len()).ok()?,
        );
        for &(dp, dev) in raw_deps.get(lo..hi)? {
            if let Some(t) = lookup(dp) {
                edges.push((u32::try_from(t).ok()? << 1) | u32::from(dev));
            }
        }
        if let Some(slot) = ranges.get_mut(ni) {
            *slot = (es, u32::try_from(edges.len()).ok()?);
        }
    }
    Some(evaluate_graph_policies(
        &flags,
        &members,
        &PackedGraph { ranges, edges },
        violations,
        active_resolved_names,
        api_tree_names,
    ))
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

    #[test]
    fn fast_swar_and_parallel_paths_match_serde_across_adversarial_inputs() {
        use super::{
            parse_metadata_parallel, verify_metadata_and_trees_fast,
            verify_metadata_and_trees_serde,
        };

        let active: HashSet<String> = ["hpm-kernel", "hpm-exec", "hpm-api"]
            .into_iter()
            .map(String::from)
            .collect();
        let api: HashSet<String> = ["hpm-api", "hpm-runtime"]
            .into_iter()
            .map(String::from)
            .collect();

        // 1. Reversed top-level key order, whitespace, UTF-8, escapes, mixed/empty dep_kinds.
        let reversed = r#" {
            "resolve": { "nodes": [
                { "deps": [{"dep_kinds": [], "pkg": "id-rpc"}], "id": "id-pool" },
                { "deps": [{"dep_kinds": [{"kind": "dev"}, {"kind": null}], "pkg": "id-rpc"}], "id": "id-routing" },
                { "deps": [{"dep_kinds": [{"kind": "dev"}], "pkg": "id-signer"}], "id": "id-exec" }
            ], "extra": [0, 42, true, false, null, "café \"quoted\" \\ ok"] },
            "workspace_members": ["id-kernel", "id-rpc", "id-pool", "id-routing", "id-exec", "id-runtime", "id-api"],
            "packages": [
                { "description": "Björn café", "dependencies": [], "name": "hpm-kernel", "id": "id-kernel" },
                { "dependencies": [], "name": "hpm-rpc", "id": "id-rpc" },
                { "dependencies": [], "name": "hpm-pool-state", "id": "id-pool" },
                { "dependencies": [], "name": "hpm-routing", "id": "id-routing" },
                { "dependencies": [], "name": "alloy-signer-local", "id": "id-signer" },
                { "dependencies": [{"name": "alloy-signer-local", "kind": null, "uses_default_features": false, "features": []}], "name": "hpm-exec", "id": "id-exec" },
                { "dependencies": [], "name": "hpm-runtime", "id": "id-runtime" },
                { "dependencies": [{"name": "hpm-runtime", "kind": null, "uses_default_features": false, "features": []}], "name": "hpm-api", "id": "id-api" }
            ]
        }"#
        .as_bytes();
        assert_eq!(
            verify_metadata_and_trees_fast(reversed, &active, &api),
            Some(verify_metadata_and_trees_serde(reversed, &active, &api))
        );

        // 2. Large (>256 KiB) payload exercising parallel inductive boundary proof + adversarial
        //    embedded fake boundary string inside `description`.
        let mut pkgs = Vec::new();
        let pad = "a".repeat(2048);
        for (i, (id, name)) in [
            ("id-kernel", "hpm-kernel"),
            ("id-rpc", "hpm-rpc"),
            ("id-pool", "hpm-pool-state"),
            ("id-routing", "hpm-routing"),
            ("id-signer", "alloy-signer-local"),
            ("id-exec", "hpm-exec"),
            ("id-runtime", "hpm-runtime"),
            ("id-api", "hpm-api"),
        ]
        .into_iter()
        .enumerate()
        {
            pkgs.push(format!(
                r#"{{"name":"{name}","version":"0.1.{i}","id":"{id}","description":"fake boundary \"}},{{\"name\":\"evil\",\"version\":\"9.9\" {pad}","dependencies":[]}}"#
            ));
        }
        for i in 0..150 {
            pkgs.push(format!(
                r#"{{"name":"dep-{i}","version":"1.0.0","id":"id-dep-{i}","description":"decoy ],\"workspace_members\":[\"evil\"] {pad}","dependencies":[{{"name":"hpm-kernel","kind":null,"uses_default_features":true,"features":[]}}]}}"#
            ));
        }
        let big = format!(
            r#"{{"packages":[{}],"workspace_members":["id-kernel","id-rpc","id-pool","id-routing","id-exec","id-runtime","id-api"],"resolve":{{"nodes":[{{"id":"id-pool","deps":[{{"pkg":"id-rpc","dep_kinds":[{{"kind":"dev","target":null}}]}}]}},{{"id":"id-routing","deps":[]}}]}}}}"#,
            pkgs.join(",")
        );
        assert!(big.len() > 256 * 1024);
        assert!(parse_metadata_parallel(big.as_bytes(), 4).is_some());
        assert_eq!(
            verify_metadata_and_trees_fast(big.as_bytes(), &active, &api),
            Some(verify_metadata_and_trees_serde(
                big.as_bytes(),
                &active,
                &api
            ))
        );

        // 3. Malformed JSON inside an ignored field MUST NOT be accepted by fast path.
        let malformed_ignored = br#"{"packages":[{"name":"hpm-kernel","version":"0.1.0","id":"id-k","targets":[1,,2],"dependencies":[]}],"workspace_members":["id-k"],"resolve":{"nodes":[]}}"#;
        assert!(verify_metadata_and_trees_fast(malformed_ignored, &active, &api).is_none());
        assert!(verify_metadata_and_trees(malformed_ignored, &active, &api).is_err());

        // 4. Duplicate key, escaped key, invalid UTF-8, and surrogate escape fall back cleanly.
        for case in [
            br#"{"packages":[],"packages":[],"workspace_members":["a"],"resolve":{"nodes":[]}}"#.as_slice(),
            br#"{"packages":[{"id":"a","name":"b","dependencies":[{"name":"hpm-runtime","features":["exec\u0075tion"]}]}],"workspace_members":["a"],"resolve":{"nodes":[]}}"#.as_slice(),
            br#"{"packages":[{"id":"a","name":"b","description":"\uD83D\uDE00","dependencies":[]}],"workspace_members":["a"],"resolve":{"nodes":[]}}"#.as_slice(),
            b"{\"packages\":[{\"id\":\"a\",\"name\":\"b\",\"description\":\"\xFF\",\"dependencies\":[]}],\"workspace_members\":[\"a\"],\"resolve\":{\"nodes\":[]}}".as_slice(),
        ] {
            assert_eq!(
                verify_metadata_and_trees(case, &active, &api),
                verify_metadata_and_trees_serde(case, &active, &api)
            );
        }
    }
}
