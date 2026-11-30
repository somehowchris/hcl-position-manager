#!/usr/bin/env python3
"""The repository's opengrep scan, defined once: CI runs it, and so does `check-fixtures.py`.

`evm-security.yml` runs this script over the checkout; `check-fixtures.py` imports it and runs
the same scan, with the same [`FLAGS`] and the same rule files ([`rule_files`]: every `*.yaml` in
`.opengrep/rules/`), over `.opengrep/fixtures/`, so the two cannot drift.

The gate counts every finding, those an inline `nosemgrep`, `nosem` or `noopengrep` comment marks
ignored included (`--disable-nosem` reports them, and `--error` would not count them), and every
scan error.

    python3 .opengrep/scan.py [--opengrep PATH] [--sarif FILE] [--json FILE] [--scratch DIR] [ROOT]
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
RULES = HERE / "rules"

# Folders the scan skips, anchored at the scanned root (`/target`), so a folder of that name
# deeper in the tree (crates/x/src/target/) is still scanned. The rule fixtures are scanned by
# `check-fixtures.py`, under their real paths.
EXCLUDES = [
    "/target",
    "/node_modules",
    "/apps/web/node_modules",
    "/apps/docs/node_modules",
    "/contracts/out",
    "/contracts/cache",
    "/contracts/lib",
    "/.opengrep/fixtures",
]

# The flags of every scan, besides the rule files, the ignore file and the outputs.
FLAGS = [
    # An inline nosemgrep, nosem or noopengrep comment hides nothing: the finding is still
    # reported (marked ignored) and the gate counts it.
    "--disable-nosem",
    # No file is skipped for its size.
    "--max-target-bytes",
    "0",
    *(arg for exclude in EXCLUDES for arg in ("--exclude", exclude)),
]

RULE_ID = re.compile(r"^\s*-\s+id:\s*([A-Za-z0-9_.-]+)\s*$", re.MULTILINE)


def rule_files(rules: Path = RULES) -> list[Path]:
    """Every rule file the scan runs, in a fixed order; fails if there is none."""
    files = sorted(rules.glob("*.yaml"))
    if not files:
        raise SystemExit(f"no rule files in {rules}")
    return files


def rule_ids(rules: Path = RULES) -> dict[str, Path]:
    """Every rule id of every rule file, with its file; fails on a file without one or a repeat."""
    ids: dict[str, Path] = {}
    for path in rule_files(rules):
        found = RULE_ID.findall(path.read_text(encoding="utf-8"))
        if not found:
            raise SystemExit(f"{path}: no `- id:` rule found")
        for rule in found:
            if rule in ids:
                raise SystemExit(f"rule id {rule} is defined twice ({ids[rule]}, {path})")
            ids[rule] = path
    return ids


# ---------------------------------------------------------------------------------------------
# Running opengrep.


def opengrep_scan(
    opengrep: str, root: Path, ignore: Path, json_out: Path, sarif_out: Path | None, isolated: bool
) -> dict:
    """One `opengrep scan` of `root` with [`FLAGS`] and every rule file; returns its JSON report.
    An isolated scan gets its own project root, so no enclosing git checkout's ignore files
    apply."""
    command = [
        opengrep,
        "scan",
        "--semgrepignore-filename",
        str(ignore),
        *FLAGS,
        *(arg for rule in rule_files() for arg in ("--config", str(rule))),
        *(["--project-root=."] if isolated else []),
        "--quiet",
    ]
    if sarif_out is not None:
        command += ["--sarif", "--output", str(sarif_out), "--json-output", str(json_out)]
    else:
        command += ["--json", "--output", str(json_out)]
    command.append(".")
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    if not json_out.is_file():
        raise SystemExit(
            f"opengrep exited with {result.returncode} and no report:\n{result.stderr}"
        )
    return json.loads(json_out.read_text(encoding="utf-8"))


def run(
    opengrep: str,
    root: Path,
    scratch: Path,
    *,
    isolated: bool,
    sarif: Path | None = None,
) -> dict:
    """The scan of `root`; returns its JSON report (and writes its SARIF log to `sarif`)."""
    root = root.resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    ignore = scratch / "empty.semgrepignore"
    ignore.write_text("", encoding="utf-8")
    return opengrep_scan(opengrep, root, ignore, scratch / "main.json", sarif, isolated)


def default_scratch(root: Path) -> Path:
    """A fresh directory under `root`'s `target/`, which the scan excludes and git ignores."""
    parent = root / "target"
    parent.mkdir(exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="opengrep-scan-", dir=parent))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--opengrep", default="opengrep", help="opengrep binary (default: PATH)")
    parser.add_argument("--sarif", type=Path, help="write the SARIF log here")
    parser.add_argument("--json", type=Path, help="write the JSON report here")
    parser.add_argument("--scratch", type=Path, help="scratch directory (default: under target/)")
    parser.add_argument("root", nargs="?", type=Path, default=REPO, help="tree to scan")
    args = parser.parse_args()
    root = args.root.resolve()
    scratch = args.scratch.resolve() if args.scratch else default_scratch(root)
    try:
        report = run(args.opengrep, root, scratch, isolated=False, sarif=args.sarif)
    finally:
        if not args.scratch:
            shutil.rmtree(scratch, ignore_errors=True)
    if args.json is not None:
        args.json.write_text(json.dumps(report), encoding="utf-8")
    results, errors = report.get("results", []), report.get("errors", [])
    for finding in results:
        tags = []
        if finding["extra"].get("is_ignored"):
            tags.append("marked ignored by an inline comment")
        tag = f" ({'; '.join(tags)})" if tags else ""
        print(f'{finding["path"]}:{finding["start"]["line"]}: {finding["check_id"]}{tag}')
    for error in errors:
        print(f"opengrep error: {error}")
    scanned = len(report.get("paths", {}).get("scanned", []))
    if results or errors:
        print(f"opengrep: {len(results)} finding(s), {len(errors)} error(s)")
        return 1
    print(f"opengrep: 0 findings, 0 errors ({scanned} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
