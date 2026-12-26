"""Select the Linux smoke run only when every PR path is unrelated to native apps."""

import os
from pathlib import Path
import subprocess
import tomllib


def unrelated(path: str, native_packages: set[str]) -> bool:
    # Keep shared assets, fixtures, design tokens, workflows, manifests, build
    # scripts and any unrecognized paths on the full platform matrix.
    if path.startswith(("apps/web/src/styles/", "apps/web/src/lib/api/")):
        return False
    if path.startswith(("apps/docs/", "apps/web/src/", "apps/web/stories/",
                        "bins/hpm-cli/src/", "infra/", "xtask/src/", "docs/")):
        return True

    parts = path.split("/")
    if (len(parts) < 4 or parts[0] != "crates" or parts[2] not in ("src", "tests")
            or not path.endswith(".rs")):
        return False
    manifest = Path("crates", parts[1], "Cargo.toml")
    package = tomllib.loads(manifest.read_text())["package"]["name"]
    return package not in native_packages


def native_packages() -> set[str]:
    packages = set()
    for workspace in ("apps/desktop", "integrations/hpm-app-ffi", "tools/native-harness"):
        lock = tomllib.loads(Path(workspace, "Cargo.lock").read_text())
        packages.update(p["name"] for p in lock["package"] if "source" not in p)
    return packages


def linux_only(base: str, head: str) -> bool:
    # Use the actual merge tree, with no API pagination or path-filter limits.
    # A renamed native file must still be seen as a deletion at its old path.
    parents = subprocess.check_output(["git", "show", "-s", "--format=%P", "HEAD"], text=True)
    if parents.split() != [base, head]:
        return False
    diff = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z",
                                    "HEAD^1", "HEAD", "--"])
    if not diff:
        return False
    packages = native_packages()
    paths = diff.removesuffix(b"\0").split(b"\0")
    return all(unrelated(os.fsdecode(p), packages) for p in paths)


if __name__ == "__main__":
    try:
        smoke = linux_only(os.environ["BASE_SHA"], os.environ["HEAD_SHA"])
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError):
        print("::warning::Unable to resolve native inputs. Running every platform.")
        smoke = False
    print("Linux desktop and harness only" if smoke else "Full native matrix")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"linux_only={str(smoke).lower()}", file=output)
