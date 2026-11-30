#!/usr/bin/env python3
"""Run the opengrep rules over `.opengrep/fixtures/` and require exactly the annotated findings.

Fixture files mirror the repository layout (`crates/`, `bins/`, `tests/`, `scripts/`), so each
rule's `paths` scoping applies to them as it does to the real tree. The repository scan in
`evm-security.yml` skips them with `--exclude /.opengrep/fixtures` (the `generic` rules read every
file, and rule paths match at any depth, so nothing else would), and every one carries a
`.fixture` suffix, so no compiler, linter or shell picks them up. This check copies them into a
scratch tree without
the suffix, scans that tree with the flags `evm-security.yml` uses ([`SCAN_FLAGS`], which this
check requires to appear in that workflow, so the two cannot drift; every rule file; an empty
`--semgrepignore-filename`), and compares the findings with the annotations. A finding an inline
`nosemgrep` comment marks ignored is still a finding, as the workflow counts it:

    // ruleid: rule-a, rule-b      (Rust)
    # ruleid: rule-a               (shell, Python)

It also checks the repository itself for one blind spot of rule paths: opengrep matches a rule's
`paths` patterns at any depth (`crates/hpm-fork-proofs/src/clock.rs` also matches
`tests/crates/hpm-fork-proofs/src/clock.rs`), so a path a rule excludes must exist only at the
root ([`ROOT_ONLY_EXCLUDES`]); a copy deeper in the tree would be exempt as well.

An annotation line expects exactly the listed rules to report the next line that is not itself an
annotation. `ok: rule-a` documents a line that must not be reported; it adds no expectation, since
any finding without an annotation fails the check anyway. Run it after changing a rule:

    python3 .opengrep/check-fixtures.py [--opengrep PATH] [--rules DIR]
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
WORKFLOW = HERE.parent / ".github" / "workflows" / "evm-security.yml"
SUFFIX = ".fixture"
# The flags of the `opengrep scan` in `evm-security.yml` that decide which findings exist.
SCAN_FLAGS = [
    "--disable-nosem",
    "--max-target-bytes 0",
    "--exclude /target",
    "--exclude /node_modules",
    "--exclude /apps/web/node_modules",
    "--exclude /apps/docs/node_modules",
    "--exclude /contracts/out",
    "--exclude /contracts/cache",
    "--exclude /contracts/lib",
    "--exclude /.opengrep/fixtures",
]
ANNOTATION = re.compile(r"^\s*(?://|#)\s*(ruleid|ok):\s*(\S.*?)\s*$")

# Rule-level `paths.exclude` entries that are meant for one root path only. Opengrep matches them
# at any depth, so no tracked path may hold them anywhere but at the root.
ROOT_ONLY_EXCLUDES = ["crates/hpm-fork-proofs/src/clock.rs", "bench/results/"]

Finding = tuple[str, int, str]


def nested_excluded_paths(repo: Path, rules: Path) -> list[str]:
    """Tracked paths that hold a [`ROOT_ONLY_EXCLUDES`] entry below the root."""
    text = "".join(rule.read_text(encoding="utf-8") for rule in sorted(rules.glob("*.yaml")))
    for entry in ROOT_ONLY_EXCLUDES:
        if entry not in text:
            raise SystemExit(f"ROOT_ONLY_EXCLUDES names {entry!r}, which no rule excludes")
    listing = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", "surrogateescape")
    nested = []
    for path in filter(None, listing.split("\0")):
        # The fixtures mirror the repository layout on purpose; the scan skips them at the root.
        if path.startswith(".opengrep/fixtures/"):
            continue
        for entry in ROOT_ONLY_EXCLUDES:
            found = ("/" + path).find("/" + entry, 1)
            if entry.endswith("/") and found > 0 or path.endswith("/" + entry):
                nested.append(f"{path} (holds {entry!r} below the root)")
    return nested


def expectations(root: Path) -> set[Finding]:
    """Every (path, line, rule) the annotations under `root` expect."""
    expected: set[Finding] = set()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        pending: list[str] = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            match = ANNOTATION.match(line)
            if match:
                if match.group(1) == "ruleid":
                    pending.extend(rule.strip() for rule in match.group(2).split(","))
                continue
            expected.update((rel, number, rule) for rule in pending)
            pending = []
        if pending:
            raise SystemExit(f"{rel}: annotation for {pending} has no line after it")
    return expected


def materialise(fixtures: Path, tree: Path) -> int:
    """Copies every fixture into `tree` without its suffix; returns the number of files."""
    count = 0
    for source in sorted(p for p in fixtures.rglob("*") if p.is_file() or p.is_symlink()):
        rel = source.relative_to(fixtures)
        if source.is_symlink() or source.suffix != SUFFIX:
            raise SystemExit(
                f"{fixtures.name}/{rel.as_posix()}: every fixture is a regular `*{SUFFIX}` file, "
                "so no compiler, linter or shell picks it up"
            )
        target = tree / rel.with_suffix("")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        count += 1
    return count


def workflow_flags_match() -> None:
    """Fails unless the workflow's `opengrep scan` passes every flag in [`SCAN_FLAGS`]."""
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.find("opengrep scan")
    end = text.find("--error .", start)
    if start < 0 or end < 0:
        raise SystemExit(f"{WORKFLOW}: no `opengrep scan ... --error .` command found")
    command = " ".join(text[start:end].replace("\\\n", " ").split())
    missing = [flag for flag in SCAN_FLAGS if f" {flag} " not in f" {command} "]
    if missing:
        raise SystemExit(f"{WORKFLOW.name}: the opengrep scan lacks {missing}; keep both in step")


def scan(opengrep: str, rules: Path, tree: Path, ignore: Path) -> set[Finding]:
    """The findings of every rule file in `rules` over `tree`, as `evm-security.yml` scans."""
    configs = [arg for rule in sorted(rules.glob("*.yaml")) for arg in ("--config", str(rule))]
    if not configs:
        raise SystemExit(f"no rule files in {rules}")
    command = [
        opengrep,
        "scan",
        "--semgrepignore-filename",
        str(ignore),
        *(word for flag in SCAN_FLAGS for word in flag.split()),
        *configs,
        "--json",
        "--quiet",
        ".",
    ]
    result = subprocess.run(command, cwd=tree, capture_output=True, text=True, check=False)
    if result.returncode not in (0, 1):
        raise SystemExit(f"opengrep exited with {result.returncode}:\n{result.stderr}")
    report = json.loads(result.stdout)
    if report.get("errors"):
        raise SystemExit(f"opengrep reported errors:\n{json.dumps(report['errors'], indent=2)}")
    return {
        (finding["path"], finding["start"]["line"], finding["check_id"].rsplit(".", 1)[-1])
        for finding in report["results"]
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--opengrep", default="opengrep", help="opengrep binary (default: PATH)")
    parser.add_argument("--rules", type=Path, default=HERE / "rules", help="rule directory")
    parser.add_argument("--fixtures", type=Path, default=HERE / "fixtures", help="fixture tree")
    parser.add_argument("--repo", type=Path, default=HERE.parent, help="repository to check")
    args = parser.parse_args()
    workflow_flags_match()
    nested = nested_excluded_paths(args.repo.resolve(), args.rules.resolve())
    if nested:
        for path in nested:
            print(f"NESTED      {path}")
        print(
            "opengrep fixtures FAIL: a rule excludes these paths at any depth; keep the excluded "
            "file or folder at the root only"
        )
        return 1

    with tempfile.TemporaryDirectory(prefix="opengrep-fixtures-") as scratch:
        tree = Path(scratch) / "tree"
        tree.mkdir()
        ignore = Path(scratch) / "empty.semgrepignore"
        ignore.touch()
        files = materialise(args.fixtures.resolve(), tree)
        expected = expectations(tree)
        actual = scan(args.opengrep, args.rules.resolve(), tree, ignore)

    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    for path, line, rule in missing:
        print(f"MISSING     {path}:{line}: {rule}")
    for path, line, rule in unexpected:
        print(f"UNEXPECTED  {path}:{line}: {rule}")
    rules = sorted({rule for _, _, rule in expected})
    if missing or unexpected:
        print(
            f"opengrep fixtures FAIL: {len(missing)} expected finding(s) missing, "
            f"{len(unexpected)} unexpected, over {files} fixture files"
        )
        return 1
    print(
        f"opengrep fixtures PASS: {len(expected)} findings exactly as annotated over {files} "
        f"fixture files ({len(rules)} rules: {', '.join(rules)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
