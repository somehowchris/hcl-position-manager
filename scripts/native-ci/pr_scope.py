"""Select Linux alone only for a verified merge diff with no native inputs."""

import json
import os
from pathlib import Path
import subprocess
import tomllib


NATIVE_WORKSPACES = ("apps/desktop", "integrations/hpm-app-ffi", "tools/native-harness")


def members(workspace: str) -> dict[Path, dict]:
    # No registry access or downloads on the PR critical path. Cargo expands
    # workspace inheritance, renamed dependencies and platform-specific edges.
    metadata = subprocess.check_output([
        "cargo", "metadata", "--frozen", "--no-deps", "--format-version", "1",
        "--manifest-path", f"{workspace}/Cargo.toml",
    ], timeout=30)
    return {Path(p["manifest_path"]).parent: p for p in json.loads(metadata)["packages"]}


def unrelated_crates() -> set[str]:
    root = members(".")
    native = set()
    for workspace in NATIVE_WORKSPACES:
        local = members(workspace)
        lock = tomllib.loads(Path(workspace, "Cargo.lock").read_text())
        locked = {p["name"] for p in lock["package"] if "source" not in p}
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
