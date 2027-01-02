"""Select Linux alone only for a verified merge diff with no native inputs."""

import json
import os
from pathlib import Path
import subprocess
import tomllib


NATIVE_WORKSPACES = ("apps/desktop", "integrations/hpm-app-ffi", "tools/native-harness")

_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
_GLOB_CHARS = frozenset("*?[]{}")
_ORIG_TOMLLIB_LOADS = tomllib.loads


def _is_plain_member_rel(rel: str) -> bool:
    if not rel or any(ch in _GLOB_CHARS for ch in rel) or "\\" in rel:
        return False
    p = Path(rel)
    if p.is_absolute():
        return False
    return all(part != ".." for part in p.parts)


def _matches_exclude(rel_posix: str, excludes: tuple[str, ...]) -> bool:
    for pat in excludes:
        prefix = pat[:-2] if pat.endswith("/*") else pat
        if any(ch in _GLOB_CHARS for ch in prefix):
            return True
        if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
            return True
    return False


def _collect_dep_paths(
    pkg_data: dict,
    member_dir_str: str,
    ws_deps: dict[str, str | None],
    dep_cache: dict[str, str | None],
) -> list[dict[str, str]] | None:
    dep_tables: list[dict] = []
    for section in _DEP_SECTIONS:
        tbl = pkg_data.get(section)
        if tbl is not None:
            if not isinstance(tbl, dict):
                return None
            dep_tables.append(tbl)
    targets = pkg_data.get("target")
    if targets is not None:
        if not isinstance(targets, dict):
            return None
        for tgt_cfg in targets.values():
            if not isinstance(tgt_cfg, dict):
                return None
            for section in _DEP_SECTIONS:
                tbl = tgt_cfg.get(section)
                if tbl is not None:
                    if not isinstance(tbl, dict):
                        return None
                    dep_tables.append(tbl)

    deps: list[dict[str, str]] = []
    for tbl in dep_tables:
        for dep_key, spec in tbl.items():
            if isinstance(spec, str):
                continue
            if not isinstance(spec, dict):
                return None
            raw_path = spec.get("path")
            ws_flag = spec.get("workspace")
            if raw_path is not None and ws_flag is not None:
                return None
            if raw_path is not None:
                if not isinstance(raw_path, str) or not raw_path:
                    return None
                joined = os.path.normpath(os.path.join(member_dir_str, raw_path))
                if joined not in dep_cache:
                    real = os.path.realpath(joined)
                    dep_cache[joined] = real if os.path.isfile(os.path.join(real, "Cargo.toml")) else None
                resolved = dep_cache[joined]
                if resolved is None:
                    return None
                deps.append({"path": resolved})
            elif ws_flag is not None:
                if ws_flag is not True or "package" in spec or dep_key not in ws_deps:
                    return None
                resolved = ws_deps[dep_key]
                if resolved is not None:
                    deps.append({"path": resolved})
    return deps


def _members_fast(workspace: str) -> dict[Path, dict] | None:
    """Resolve workspace members and local path dependencies directly from Cargo.toml.

    Returns `None` on any glob member, `[patch]`/`[replace]`, implicit member, symlinked
    manifest, or non-trivial inheritance so `members()` falls back fail-closed to
    `cargo metadata --frozen --no-deps`.
    """
    root_manifest = os.path.join(workspace, "Cargo.toml")
    if os.path.islink(root_manifest) or not os.path.isfile(root_manifest):
        return None
    ws_dir_str = os.path.realpath(workspace)
    ws_dir = Path(ws_dir_str)
    ws_prefix = ws_dir_str + os.sep
    try:
        with open(os.path.join(ws_dir_str, "Cargo.toml"), "rb") as fh:
            root_data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return None

    if "patch" in root_data or "replace" in root_data:
        return None
    ws_table = root_data.get("workspace")
    if not isinstance(ws_table, dict):
        return None

    raw_excludes = ws_table.get("exclude", [])
    if not isinstance(raw_excludes, list) or not all(isinstance(e, str) for e in raw_excludes):
        return None
    excludes = tuple(e.rstrip("/") for e in raw_excludes)

    raw_members = ws_table.get("members", [])
    if not isinstance(raw_members, list) or not all(isinstance(m, str) for m in raw_members):
        return None

    member_dirs: list[tuple[Path, str]] = []
    seen_strs: set[str] = set()
    if "package" in root_data:
        member_dirs.append((ws_dir, ws_dir_str))
        seen_strs.add(ws_dir_str)
    for rel in raw_members:
        if not _is_plain_member_rel(rel):
            return None
        norm_rel = Path(rel).as_posix()
        if norm_rel != "." and _matches_exclude(norm_rel, excludes):
            return None
        cand_str = os.path.normpath(os.path.join(ws_dir_str, rel))
        if os.path.islink(cand_str) or not os.path.isdir(cand_str):
            return None
        resolved_str = os.path.realpath(cand_str)
        if resolved_str != ws_dir_str and not resolved_str.startswith(ws_prefix):
            return None
        if resolved_str not in seen_strs:
            seen_strs.add(resolved_str)
            member_dirs.append((Path(resolved_str), resolved_str))
    if not member_dirs:
        return None

    ws_deps: dict[str, str | None] = {}
    raw_ws_deps = ws_table.get("dependencies", {})
    if not isinstance(raw_ws_deps, dict):
        return None
    for dep_key, spec in raw_ws_deps.items():
        if isinstance(spec, str):
            ws_deps[dep_key] = None
        elif isinstance(spec, dict):
            raw_path = spec.get("path")
            if raw_path is None:
                ws_deps[dep_key] = None
            elif isinstance(raw_path, str) and raw_path:
                dep_real = os.path.realpath(os.path.join(ws_dir_str, raw_path))
                if not os.path.isfile(os.path.join(dep_real, "Cargo.toml")):
                    return None
                ws_deps[dep_key] = dep_real
            else:
                return None
        else:
            return None

    dep_cache: dict[str, str | None] = {}
    packages: dict[Path, dict] = {}
    for member_dir, member_dir_str in member_dirs:
        if member_dir_str == ws_dir_str:
            pkg_data = root_data
            manifest_str = os.path.join(ws_dir_str, "Cargo.toml")
        else:
            manifest_str = os.path.join(member_dir_str, "Cargo.toml")
            if os.path.islink(manifest_str) or not os.path.isfile(manifest_str):
                return None
            try:
                with open(manifest_str, "rb") as fh:
                    pkg_data = tomllib.load(fh)
            except (OSError, tomllib.TOMLDecodeError):
                return None
            if "workspace" in pkg_data or "patch" in pkg_data or "replace" in pkg_data:
                return None
        pkg_sec = pkg_data.get("package")
        if not isinstance(pkg_sec, dict) or "workspace" in pkg_sec:
            return None
        pkg_name = pkg_sec.get("name")
        if not isinstance(pkg_name, str) or not pkg_name:
            return None
        deps = _collect_dep_paths(pkg_data, member_dir_str, ws_deps, dep_cache)
        if deps is None:
            return None
        for dep in deps:
            dep_str = dep["path"]
            if dep_str != ws_dir_str and dep_str.startswith(ws_prefix) and dep_str not in seen_strs:
                rel_posix = dep_str[len(ws_prefix):].replace(os.sep, "/")
                if not _matches_exclude(rel_posix, excludes):
                    return None
        packages[member_dir] = {
            "name": pkg_name,
            "manifest_path": manifest_str,
            "dependencies": deps,
        }
    return packages


def _members_via_cargo(workspace: str) -> dict[Path, dict]:
    # No registry access or downloads on the PR critical path. Cargo expands
    # workspace inheritance, renamed dependencies and platform-specific edges.
    metadata = subprocess.check_output([
        "cargo", "metadata", "--frozen", "--no-deps", "--format-version", "1",
        "--manifest-path", f"{workspace}/Cargo.toml",
    ], timeout=30)
    return {Path(p["manifest_path"]).parent: p for p in json.loads(metadata)["packages"]}


def members(workspace: str) -> dict[Path, dict]:
    fast = _members_fast(workspace)
    if fast is not None:
        return fast
    return _members_via_cargo(workspace)


def _locked_local_packages_fast(raw: str) -> set[str] | None:
    """Extract local (non-`source`) package names from a canonical Cargo.lock without
    building a full TOML AST for hundreds of registry packages; returns `None` on any
    non-canonical syntax so the caller falls back to `tomllib.loads`."""
    if "\r" in raw or '"""' in raw or "'''" in raw:
        return None
    if raw.startswith("[[package]]\n"):
        header = ""
        blocks = raw[len("[[package]]\n"):].split("\n[[package]]\n")
    else:
        parts = raw.split("\n[[package]]\n")
        if len(parts) < 2:
            return None
        header = parts[0]
        blocks = parts[1:]
    for line in header.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("version = ") and stripped[10:].isdigit():
            continue
        return None

    local: set[str] = set()
    for block in blocks:
        if "\n[" in block or not block.startswith('name = "'):
            return None
        deps_idx = block.find("\ndependencies =")
        if deps_idx == -1:
            head = block
        else:
            head = block[:deps_idx]
            if "\nsource" in block[deps_idx:]:
                return None
        if '\nsource = "' in head:
            continue
        if "\nsource" in head or '\n"source"' in head or "\n'source'" in head:
            return None
        end_q = block.find('"', 8)
        if end_q == -1:
            return None
        pkg_name = block[8:end_q]
        if "\\" in pkg_name or not pkg_name:
            return None
        nl = block.find("\n", end_q + 1)
        tail = block[end_q + 1:] if nl == -1 else block[end_q + 1:nl]
        if tail.strip() and not tail.lstrip().startswith("#"):
            return None
        local.add(pkg_name)
    return local


def _locked_local_packages(workspace: str) -> set[str]:
    raw = Path(workspace, "Cargo.lock").read_text(encoding="utf-8")
    if tomllib.loads is _ORIG_TOMLLIB_LOADS:
        fast = _locked_local_packages_fast(raw)
        if fast is not None:
            return fast
    lock = tomllib.loads(raw)
    return {p["name"] for p in lock["package"] if "source" not in p}


def unrelated_crates() -> set[str]:
    root = members(".")
    native = set()
    for workspace in NATIVE_WORKSPACES:
        local = members(workspace)
        locked = _locked_local_packages(workspace)
        # Follow all local edges, even optional and target-specific ones. A
        # missing path or a stale lock must not make a crate look unrelated.
        packages = root | local
        pending = list(local)
        seen = set()
        while pending:
            directory = pending.pop()
            if directory not in seen:
                seen.add(directory)
                pending.extend(Path(d["path"]) for d in packages[directory]["dependencies"]
                               if "path" in d)
        if not seen or {packages[d]["name"] for d in seen} != locked:
            raise ValueError(f"Unresolved native dependency graph in {workspace}")
        native.update(seen)
    return {d.relative_to(Path.cwd()).as_posix() for d in root.keys() - native}


CRATES_INDEX_PATH = "apps/docs/docs/public/data/crates-index.json"


def _candidate_crate(path: str) -> str | None:
    """Return the crate dir (`crates/<pkg>` or `bins/<pkg>`) when `path` has an
    eligible Rust source/test shape, `""` for the generated public crate index,
    or `None` when `path` always requires full multi-platform native checks."""
    if path == CRATES_INDEX_PATH:
        return ""
    parts = path.split("/")
    if (len(parts) >= 4 and parts[0] in ("crates", "bins")
            and parts[2] in ("src", "tests") and path.endswith(".rs")):
        return f"{parts[0]}/{parts[1]}"
    return None


def unrelated(path: str, eligible: set[str]) -> bool:
    # The generated public crate index often changes alongside Rust sources.
    # Any other non-Rust input (including web assets and fixtures) runs in full.
    crate = _candidate_crate(path)
    return crate == "" or crate in eligible


def linux_only(base: str, head: str) -> bool:
    # Compare the actual merge tree without an API file limit. Report renames
    # as a deletion and an addition so moving native inputs out is still seen.
    parents = subprocess.check_output(["git", "show", "-s", "--format=%P", "HEAD"], text=True)
    if parents.split() != [base, head]:
        return False
    diff = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z",
                                    "HEAD^1", "HEAD", "--"])
    if not diff.endswith(b"\0"):
        return False
    # Fast-reject any diff containing a path that cannot possibly be an unrelated
    # Rust source/test or crates-index.json BEFORE spawning 4 `cargo metadata` calls.
    crates_touched: set[str] = set()
    for raw in diff[:-1].split(b"\0"):
        crate = _candidate_crate(os.fsdecode(raw))
        if crate is None:
            return False
        if crate:
            crates_touched.add(crate)
    eligible = unrelated_crates()
    return crates_touched <= eligible


def selection(env) -> str:
    if env["GITHUB_EVENT_NAME"] == "pull_request":
        try:
            if linux_only(env["BASE_SHA"], env["HEAD_SHA"]):
                return "linux-only"
        except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
            print(f"::warning::Native input check failed ({type(error).__name__}). Running all platforms.")
    # Preserve the existing manual desktop trio and individual mobile slices.
    # A release request always overrides a narrower manual filter.
    elif (env["GITHUB_EVENT_NAME"] == "workflow_dispatch"
          and not env["GITHUB_REF"].lower().startswith("refs/tags/native-v")
          and env.get("RELEASE_DRY_RUN") == "false"):
        platform = env.get("PLATFORM_FILTER")
        if platform in ("linux", "macos", "windows"):
            return "desktop"
        if platform in ("ios-watchos", "android"):
            return platform
    return "all"


if __name__ == "__main__":
    mode = selection(os.environ)
    print(f"Native coverage = {mode}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"mode={mode}", file=output)
