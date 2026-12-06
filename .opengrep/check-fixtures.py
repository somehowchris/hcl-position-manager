#!/usr/bin/env python3
"""Run the repository's opengrep scan over `.opengrep/fixtures/` and require exactly the annotated
findings, and a finding for every rule and every fixture file.

Fixture files mirror the repository layout (`crates/`, `bins/`, `tests/`, `scripts/`,
`contracts/`, `apps/web/`), so each rule's `paths` scoping applies to them as it does to the real
tree. The repository scan skips them (`/.opengrep/fixtures` is one of `scan.py`'s anchored
excludes), and every one carries a `.fixture` suffix, so no compiler, linter or shell picks them
up. This check copies them, without the suffix, into a fresh directory under the repository's
`target/` and runs `scan.py`'s own scan over that copy: the same flags, the same rule files and
the same doctest pass CI runs, imported, not restated. The copy is scanned as its own project
(`--project-root`), so no ignore file of the checkout around it applies (its `.gitignore` names
`target/`, which would hide every fixture under a `target` folder). A finding an inline
`nosemgrep` comment marks ignored is still a finding, as the CI gate counts it:

    // ruleid: rule-a, rule-b      (Rust, Solidity, TypeScript, a Rust block in Markdown)
    # ruleid: rule-a               (shell, Python, YAML)
    <!-- ok: rule-a -->            (Markdown prose)

An annotation line expects exactly the listed rules to report the next line that is not itself an
annotation. `ok: rule-a` documents a line that must not be reported; it adds no expectation, since
any finding without an annotation fails the check anyway. Every annotation must name a rule that
exists.

Coverage is required, so the check cannot pass over nothing: the fixture tree must hold files,
every rule of every rule file must have at least one `ruleid` annotation (but the rules in
[`NO_FIXTURE`], each with the reason a tracked fixture is impossible), and every fixture file must
have at least one (but the files in [`NEGATIVE_ONLY`], which prove an exclusion). Both lists fail
the check when an entry goes stale.

It also checks the repository itself for one blind spot of rule paths: opengrep matches a rule's
`paths` patterns at any depth (`crates/hpm-fork-proofs/src/clock.rs` also matches
`tests/crates/hpm-fork-proofs/src/clock.rs`), so a path a rule excludes must exist only at the
root ([`ROOT_ONLY_EXCLUDES`]); a copy deeper in the tree would be exempt as well. Run it after
changing a rule:

    python3 .opengrep/check-fixtures.py [--opengrep PATH]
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
sys.dont_write_bytecode = True  # no __pycache__ in the checkout
sys.path.insert(0, str(HERE))
import scan  # noqa: E402  (the scan CI runs, imported so the two cannot drift)

WORKFLOW = HERE.parent / ".github" / "workflows" / "evm-security.yml"
SUFFIX = ".fixture"
# A comment marker, after any block-quote `>`, doc-comment or `*` decoration before it:
# `// ruleid:`, `# ruleid:`, `<!-- ok: ... -->`, `/// // ruleid:`, ` * // ruleid:`, `> // ruleid:`.
ANNOTATION = re.compile(
    r"^\s*(?:(?://[/!]?|#|<!--|>|\*)\s*)+(ruleid|ok):\s*(\S.*?)\s*(?:-->)?\s*$"
)

# Rules no tracked fixture can exercise, with the reason.
NO_FIXTURE = {
    "hpm-rust-no-heldout-benchmark-addresses": (
        "its fixture would hold a held-out benchmark address, which ADR-010 and "
        "`xtask check-heldout` forbid in every tracked file but the allowlisted rule files"
    ),
    "hpm-web-no-heldout-benchmark-addresses": (
        "its fixture would hold a held-out benchmark address, which ADR-010 and "
        "`xtask check-heldout` forbid in every tracked file but the allowlisted rule files"
    ),
}

# Fixture files that must report nothing, with the exclusion each one proves.
NEGATIVE_ONLY = {
    "bench/results/latest.json": (
        "generated benchmark results are excluded from every script rule, so a metric may "
        "start with a banned prefix"
    ),
}

# Rule-level `paths.exclude` entries that are meant for one root path only. Opengrep matches them
# at any depth, so no tracked path may hold them anywhere but at the root.
ROOT_ONLY_EXCLUDES = [
    "crates/hpm-fork-proofs/src/clock.rs",
    "bench/results/",
    "integrations/hpm-op-reth/Cargo.lock",
    "integrations/hpm-reth-base/Cargo.lock",
    "integrations/hpm-reth-mainnet/Cargo.lock",
]

Finding = tuple[str, int, str]


def nested_excluded_paths(repo: Path) -> list[str]:
    """Tracked paths that hold a [`ROOT_ONLY_EXCLUDES`] entry below the root."""
    text = "".join(rule.read_text(encoding="utf-8") for rule in scan.rule_files())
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


def workflow_runs_scan() -> None:
    """Fails unless CI's opengrep job runs `scan.py` and calls opengrep no other way."""
    text = WORKFLOW.read_text(encoding="utf-8")
    if "python3 .opengrep/scan.py" not in text:
        raise SystemExit(f"{WORKFLOW.name}: CI no longer runs .opengrep/scan.py")
    if re.search(r"^\s*opengrep\s+scan\b", text, re.MULTILINE):
        raise SystemExit(
            f"{WORKFLOW.name}: CI calls `opengrep scan` itself; run .opengrep/scan.py, which "
            "holds the one definition of the scan"
        )


def annotations(root: Path, known: set[str]) -> tuple[set[Finding], dict[str, set[str]]]:
    """Every (path, line, rule) the `ruleid` annotations under `root` expect, and the rules each
    file expects; fails on an annotation that names an unknown rule or ends a file."""
    expected: set[Finding] = set()
    per_file: dict[str, set[str]] = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        per_file[rel] = set()
        pending: list[str] = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            match = ANNOTATION.match(line)
            if match:
                rules = [rule.strip() for rule in match.group(2).split(",")]
                unknown = [rule for rule in rules if rule not in known]
                if unknown:
                    raise SystemExit(f"{rel}:{number}: annotation names unknown rule(s) {unknown}")
                if match.group(1) == "ruleid":
                    pending.extend(rules)
                continue
            expected.update((rel, number, rule) for rule in pending)
            per_file[rel].update(pending)
            pending = []
        if pending:
            raise SystemExit(f"{rel}: annotation for {pending} has no line after it")
    return expected, per_file


def materialise(fixtures: Path, tree: Path) -> int:
    """Copies every fixture into `tree` without its suffix; returns the number of files."""
    if not fixtures.is_dir():
        raise SystemExit(f"{fixtures}: no fixture directory")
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
    if count == 0:
        raise SystemExit(f"{fixtures}: no fixture files")
    return count


def coverage(expected: set[Finding], per_file: dict[str, set[str]], known: set[str]) -> list[str]:
    """Every rule without a `ruleid` annotation and every fixture file without one, but the
    declared exceptions; and every declared exception that no longer holds."""
    problems = []
    covered = {rule for _, _, rule in expected}
    for rule in sorted(known - covered - NO_FIXTURE.keys()):
        problems.append(f"UNCOVERED   rule {rule}: no fixture line expects it")
    for rule in sorted(NO_FIXTURE):
        if rule not in known:
            problems.append(f"STALE       NO_FIXTURE names {rule}, which no rule file defines")
        elif rule in covered:
            problems.append(f"STALE       NO_FIXTURE names {rule}, which a fixture now covers")
    for rel, rules in sorted(per_file.items()):
        if not rules and rel not in NEGATIVE_ONLY:
            problems.append(f"UNCOVERED   fixture {rel}: no `ruleid` annotation")
    for rel in sorted(NEGATIVE_ONLY):
        if rel not in per_file:
            problems.append(f"STALE       NEGATIVE_ONLY names {rel}, which is not a fixture")
        elif per_file[rel]:
            problems.append(f"STALE       NEGATIVE_ONLY names {rel}, which expects findings")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--opengrep", default="opengrep", help="opengrep binary (default: PATH)")
    parser.add_argument("--fixtures", type=Path, default=HERE / "fixtures", help="fixture tree")
    parser.add_argument("--repo", type=Path, default=HERE.parent, help="repository to check")
    args = parser.parse_args()
    repo = args.repo.resolve()
    workflow_runs_scan()
    nested = nested_excluded_paths(repo)
    if nested:
        for path in nested:
            print(f"NESTED      {path}")
        print(
            "opengrep fixtures FAIL: a rule excludes these paths at any depth; keep the excluded "
            "file or folder at the root only"
        )
        return 1

    known = set(scan.rule_ids())
    parent = repo / "target"
    parent.mkdir(exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="opengrep-fixtures-", dir=parent))
    try:
        tree = scratch / "tree"
        tree.mkdir()
        files = materialise(args.fixtures.resolve(), tree)
        expected, per_file = annotations(tree, known)
        # As CI runs it: with a SARIF log requested too, which must report what the JSON does.
        sarif = scratch / "fixtures.sarif"
        report = scan.run(args.opengrep, tree, scratch / "scan", isolated=True, sarif=sarif)
        logged = scan.sarif_findings(json.loads(sarif.read_text(encoding="utf-8")))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if report.get("errors"):
        for error in report["errors"]:
            print(f"ERROR       {error}")
        print(f"opengrep fixtures FAIL: {len(report['errors'])} scan error(s)")
        return 1
    actual = {
        (finding["path"], finding["start"]["line"], finding["check_id"])
        for finding in report["results"]
    }
    if logged != actual:
        for path, line, rule in sorted(actual - logged):
            print(f"NOT IN SARIF {path}:{line}: {rule}")
        for path, line, rule in sorted(logged - actual):
            print(f"NOT IN JSON  {path}:{line}: {rule}")
        print("opengrep fixtures FAIL: the SARIF log and the JSON report disagree")
        return 1

    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    for path, line, rule in missing:
        print(f"MISSING     {path}:{line}: {rule}")
    for path, line, rule in unexpected:
        print(f"UNEXPECTED  {path}:{line}: {rule}")
    problems = coverage(expected, per_file, known)
    for problem in problems:
        print(problem)
    if missing or unexpected or problems:
        print(
            f"opengrep fixtures FAIL: {len(missing)} expected finding(s) missing, "
            f"{len(unexpected)} unexpected, {len(problems)} coverage problem(s), over {files} "
            "fixture files"
        )
        return 1
    covered = len({rule for _, _, rule in expected})
    print(
        f"opengrep fixtures PASS: {len(expected)} findings exactly as annotated over {files} "
        f"fixture files, every one with a finding but {len(NEGATIVE_ONLY)} exclusion fixture(s); "
        f"{covered} of {len(known)} rules covered, {len(NO_FIXTURE)} without a possible fixture "
        f"({', '.join(sorted(NO_FIXTURE))}); doctests read from "
        f"{len(report.get('doctests', []))} file(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
