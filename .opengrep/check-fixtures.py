#!/usr/bin/env python3
"""Run the opengrep rules over `.opengrep/fixtures/` and require exactly the annotated findings.

Fixture files mirror the repository layout (`crates/`, `bins/`, `tests/`, `scripts/`), so each
rule's `paths` scoping applies to them as it does to the real tree, and every one carries a
`.fixture` suffix, so the repository scan in `evm-security.yml` never reads them (no rule's
language or path glob matches `*.fixture`). This check copies them into a scratch tree without
the suffix, scans that tree with the flags `evm-security.yml` uses (every rule file, an empty
`--semgrepignore-filename`), and compares the findings with the annotations:

    // ruleid: rule-a, rule-b      (Rust)
    # ruleid: rule-a               (shell, Python)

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
SUFFIX = ".fixture"
ANNOTATION = re.compile(r"^\s*(?://|#)\s*(ruleid|ok):\s*(\S.*?)\s*$")

Finding = tuple[str, int, str]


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
                "so the repository scan never reads it"
            )
        target = tree / rel.with_suffix("")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        count += 1
    return count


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
    args = parser.parse_args()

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
