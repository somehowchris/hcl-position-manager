#!/usr/bin/env python3
"""The repository's opengrep scan, defined once: CI runs it, and so does `check-fixtures.py`.

`evm-security.yml` runs this script over the checkout; `check-fixtures.py` imports it and runs
the same scan, with the same [`FLAGS`] and the same rule files ([`rule_files`]: every `*.yaml` in
`.opengrep/rules/`), over `.opengrep/fixtures/`, so the two cannot drift.

A scan has two passes, and every finding of either counts:

1. Every rule file over the tree, as checked out.
2. The same rule files over the Rust code that rustdoc compiles from documentation ([`doctests`]):
   the executable Rust blocks of every Markdown file (a crate README that `#![doc =
   include_str!("../README.md")]` pulls into rustdoc, whose doctests CI runs) and of every Rust
   doc comment (`///`, `//!`, `/** */`, `/*! */`). The Rust rules skip Markdown, which is mostly
   prose that names banned methods to ban them, and comment lines, so without this pass a doctest
   could call what the rules refuse. Each block is copied, at its own line numbers with every
   other line blank, to `<path>.doctest` in a scratch tree, which the rules' `paths` select as
   they select `<path>` (no `.md` or `.rs` extension: a `languages: [rust]` rule such as the no-dyn
   guard does not read examples). Its findings are reported at `<path>`.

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
DOCTEST_SUFFIX = ".doctest"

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
    # Rule ids as the rule files spell them, not prefixed with the rule file's path, so a finding
    # has one id wherever the rules and the tree sit (and in both passes).
    "--no-rewrite-rule-ids",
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
# Pass 2: the Rust code rustdoc compiles from documentation.

FENCE_OPEN = re.compile(
    r"^(?P<lead>[ \t>]*(?:(?:[-+*]|\d{1,9}[.)])[ \t]+)?)(?P<fence>`{3,}|~{3,})(?P<info>.*)$"
)
LIST_ITEM = re.compile(r"^(?P<lead>[ \t]*(?:[-+*]|\d{1,9}[.)]))(?P<gap>[ \t]+)\S")
BLOCKQUOTE = re.compile(r"^(?:[ ]{0,3}>[ ]?)+")
# rustdoc's code-block attributes (`LangString::parse`): any other word names another language.
RUST_ATTR = re.compile(r"should_panic|no_run|ignore|ignore-.+")
# Attributes that mark a block as Rust even after another word (`text,compile_fail` is Rust).
# An error code (`E0599`) is not one on a stable toolchain: alone it names another language.
RUST_MARK = re.compile(r"rust|test_harness|compile_fail|standalone_crate|rust\d{4}")


def columns(text: str) -> int:
    """The width of leading whitespace, a tab advancing to the next multiple of four."""
    width = 0
    for char in text:
        if char == " ":
            width += 1
        elif char == "\t":
            width += 4 - width % 4
        else:
            break
    return width


def executable_rust(info: str, fence: str) -> bool:
    """Whether rustdoc compiles a fenced block with this info string, as `LangString::parse`
    decides: a block is Rust unless a word names another language before any Rust attribute (the
    order counts, as in rustdoc), and executable unless it is `ignore`d on every target."""
    if fence.startswith("`") and "`" in info:
        return False  # not a fence at all in CommonMark
    words = [word for word in re.split(r"[\s,]+", re.sub(r"\{[^}]*\}", " ", info)) if word]
    rust_seen = other_seen = custom_seen = ignored = False
    for word in words:
        if word == "rust":
            rust_seen = True
        elif word == "custom":
            custom_seen = True
        elif word.startswith("edition"):
            continue
        elif RUST_MARK.fullmatch(word):
            rust_seen = rust_seen or not other_seen
        elif RUST_ATTR.fullmatch(word):
            ignored = ignored or word == "ignore"
            rust_seen = not other_seen
        else:
            other_seen = True
    rust = not custom_seen and (not other_seen or rust_seen)
    return rust and not ignored


def hidden_line(code: str) -> str:
    """A doctest line as rustdoc compiles it: `# ` (or a lone `#`) hides a line it still compiles,
    and `##` escapes a leading `#`."""
    stripped = code.lstrip(" \t")
    indent = code[: len(code) - len(stripped)]
    if stripped == "#" or stripped.startswith("# ") or stripped.startswith("#\t"):
        return indent + stripped[2:]
    if stripped.startswith("##"):
        return indent + stripped[1:]
    return code


def markdown_code(lines: list[tuple[int, str]]) -> dict[int, str]:
    """The executable Rust lines of Markdown text, by line number: fenced blocks rustdoc compiles
    and indented code blocks (which rustdoc also tests). Containers are read leniently (a fence
    after `>` or a list marker counts, an unclosed fence runs to the end), so in doubt a line is
    read as code."""
    code: dict[int, str] = {}
    fence: tuple[str, int, bool] | None = None  # (char, length, executable)
    list_indent = 0
    previous_blank = True
    previous_code = False
    for number, raw in lines:
        line = raw.rstrip("\r\n")
        if fence is not None:
            char, length, executable = fence
            body = BLOCKQUOTE.sub("", line) if ">" in line[:4] else line
            stripped = body.strip()
            if len(stripped) >= length and stripped[0] == char and stripped.strip(char) == "":
                fence = None
            elif executable:
                code[number] = hidden_line(body)
            previous_blank = False
            previous_code = False
            continue
        body = BLOCKQUOTE.sub("", line) if ">" in line[:4] else line
        blank = not body.strip()
        if "```" in body or "~~~" in body:
            opener = FENCE_OPEN.match(body)
            if opener:
                marker = opener.group("fence")
                fence = (
                    marker[0],
                    len(marker),
                    executable_rust(opener.group("info").strip(), marker),
                )
                previous_blank = previous_code = False
                continue
        item = None
        if not blank:
            body_stripped = body.lstrip(" \t")
            if body_stripped[0] in "-+*0123456789":
                item = LIST_ITEM.match(body)
        body_col = columns(body) if (body and (body[0] == " " or body[0] == "\t")) else 0
        if item:
            gap = len(item.group("gap"))
            list_indent = columns(item.group("lead")) + (gap if gap <= 4 else 1)
        elif not blank and previous_blank and body_col < list_indent:
            list_indent = 0
        indented = not blank and body_col >= list_indent + 4
        if indented and (previous_blank or previous_code) and not item:
            code[number] = hidden_line(body.lstrip(" \t"))
            previous_code = True
        elif blank and previous_code:
            previous_code = True
        else:
            previous_code = False
        previous_blank = blank
    return code


LINE_DOC = re.compile(r"^[ \t]*//(?P<kind>/(?!/)|!)(?P<text>.*)$")
BLOCK_DOC_OPEN = re.compile(r"/\*(?P<kind>\*(?![*/])|!)")
PLAIN_COMMENT = re.compile(r"^[ \t]*//(?![/!])|^[ \t]*////")
ATTRIBUTE = re.compile(r"^[ \t]*#!?\[.*\][ \t]*$")

_BINARY_PROBE_BYTES = 8192
# Sound byte-level prefilter for non-Markdown files: a file cannot yield any executable Rust
# doctest unless it contains a fence (` ``` ` / `~~~`), a line-doc line with >=4 leading columns
# or a blockquote (`>`), or a real block-doc opener (`/**` not followed by `*`/`/`, or `/*!`).
_DOC_PREFILTER = re.compile(
    rb"```|~~~|///(?:    | {0,3}\t|[ \t]*>)|//!(?:    | {0,3}\t|[ \t]*>)|/\*(?:\*(?![*/])|!)"
)
_BLOCK_DOC_OPEN_BYTES = re.compile(rb"/\*(?P<kind>\*(?![*/])|!)")
_BLOCK_STAR_BYTES = re.compile(rb"^[ \t]*\*(?!/)")
_ATTRIBUTE_BYTES = re.compile(rb"^[ \t]*#!?\[.*\][ \t]*$")


def unindented(block: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Doc text with the indentation every non-blank line shares removed, as rustdoc does."""
    widths = [columns(text) for _, text in block if text.strip()]
    cut = min(widths, default=0)
    out = []
    for number, text in block:
        expanded = text.expandtabs(4)
        out.append((number, expanded[cut:] if expanded[:cut].strip() == "" else expanded.lstrip()))
    return out


def _flush_doc_block(block: list[tuple[int, bytes]], code: dict[int, str]) -> None:
    """Decode and parse a raw doc-comment block only when it can emit executable Rust."""
    needs_parse = False
    min_w = -1
    max_w = 0
    for _, btext in block:
        if b"```" in btext or b"~~~" in btext:
            needs_parse = True
            break
        if b"\t" not in btext:
            rest = btext.lstrip(b" ")
            w = len(btext) - len(rest)
        else:
            w = 0
            idx = 0
            n = len(btext)
            while idx < n:
                ch = btext[idx]
                if ch == 32:
                    w += 1
                    idx += 1
                elif ch == 9:
                    w += 4 - w % 4
                    idx += 1
                else:
                    break
            rest = btext[idx:]
        if rest:
            first = rest[0]
            if first == 62:  # '>' blockquote
                needs_parse = True
                break
            if first < 33 or first >= 128:
                if not rest.strip() or (
                    not rest.isascii() and not rest.decode("utf-8", errors="replace").strip()
                ):
                    continue
            if min_w < 0 or w < min_w:
                min_w = w
            if w > max_w:
                max_w = w
    if needs_parse or (min_w >= 0 and max_w - min_w >= 4):
        decoded = [(num, raw_line.decode("utf-8", errors="replace")) for num, raw_line in block]
        code.update(markdown_code(unindented(decoded)))


def doc_comment_code_bytes(raw: bytes) -> dict[int, str]:
    """The executable Rust lines of a file's doc comments, scanned directly on UTF-8 bytes."""
    code: dict[int, str] = {}
    lines = raw.split(b"\n")
    block: list[tuple[int, bytes]] = []
    kind = 0  # 0 = none, 47 = b'/', 33 = b'!'
    has_block_doc = b"/**" in raw or b"/*!" in raw
    n_lines = len(lines)
    index = 0
    while index < n_lines:
        line = lines[index]
        s = line.lstrip(b" \t")
        if not s:
            index += 1
            continue
        first = s[0]
        if first == 47 and len(s) >= 2 and s[1] == 47:  # '//'
            if len(s) >= 3 and s[2] == 47 and not (len(s) >= 4 and s[3] == 47):
                if kind and kind != 47:
                    _flush_doc_block(block, code)
                    block = []
                kind = 47
                block.append((index + 1, s[3:]))
                index += 1
                continue
            if len(s) >= 3 and s[2] == 33:
                if kind and kind != 33:
                    _flush_doc_block(block, code)
                    block = []
                kind = 33
                block.append((index + 1, s[3:]))
                index += 1
                continue
            # Plain comment (`//` or `////`): rustdoc joins doc comments across these.
            index += 1
            continue
        if first < 33 or first >= 128:
            if not s.strip() or (
                not s.isascii() and not s.decode("utf-8", errors="replace").strip()
            ):
                index += 1
                continue
        if first == 35 and _ATTRIBUTE_BYTES.match(line):  # '#'
            index += 1
            continue
        if block:
            _flush_doc_block(block, code)
            block = []
        kind = 0
        if has_block_doc and b"/*" in line:
            opened = _BLOCK_DOC_OPEN_BYTES.search(line)
            if opened:
                before = line[: opened.start()]
                if b"//" not in before and b'"' not in before:
                    rest = line[opened.end() :]
                    inner: list[tuple[int, bytes]] = []
                    while True:
                        end = rest.find(b"*/")
                        piece = rest if end < 0 else rest[:end]
                        if inner:
                            piece = _BLOCK_STAR_BYTES.sub(b"", piece)
                        inner.append((index + 1, piece))
                        if end >= 0 or index + 1 >= n_lines:
                            break
                        index += 1
                        rest = lines[index]
                    _flush_doc_block(inner, code)
        index += 1
    if block:
        _flush_doc_block(block, code)
    return code


def doc_comment_code(text: str) -> dict[int, str]:
    """The executable Rust lines of a Rust file's doc comments, by line number."""
    return doc_comment_code_bytes(text.encode("utf-8"))


def doctests(root: Path, files: list[str], overlay: Path) -> dict[str, str]:
    """Writes the executable Rust of every Markdown file and Rust doc comment among `files` to
    `overlay/<path>.doctest`, at its own line numbers with every other line blank; returns the
    written paths, each mapped to the path it came from."""
    written: dict[str, str] = {}
    for rel in files:
        path = root / rel
        is_md = rel.endswith(".md")
        try:
            if is_md:
                raw = path.read_bytes()
            else:
                with path.open("rb") as fh:
                    head = fh.read(_BINARY_PROBE_BYTES)
                    if b"\x00" in head:
                        continue
                    raw = head if len(head) < _BINARY_PROBE_BYTES else head + fh.read()
        except OSError as err:
            raise SystemExit(f"{rel}: cannot read: {err}") from err
        if is_md:
            if (
                b"```" not in raw
                and b"~~~" not in raw
                and b"    " not in raw
                and b"\t" not in raw
            ):
                continue
            text = raw.decode("utf-8", errors="replace")
            code = markdown_code(list(enumerate(text.split("\n"), start=1)))
        else:
            if (
                b"///" not in raw
                and b"//!" not in raw
                and b"/**" not in raw
                and b"/*!" not in raw
            ):
                continue
            if _DOC_PREFILTER.search(raw) is None:
                continue
            code = doc_comment_code_bytes(raw)
        if not code:
            continue
        count = raw.count(b"\n") + 1
        target = overlay / (rel + DOCTEST_SUFFIX)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "\n".join(code.get(number, "") for number in range(1, count + 1)), encoding="utf-8"
        )
        written[rel + DOCTEST_SUFFIX] = rel
    return written


def excluded(rel: str) -> bool:
    return any(rel == ex[1:] or rel.startswith(ex[1:] + "/") for ex in EXCLUDES)


def targets(root: Path, isolated: bool) -> list[str]:
    """The regular files opengrep scans under `root`: in a git checkout the tracked and untracked
    files git does not ignore (opengrep's own selection), otherwise (and for an isolated tree)
    every file; never a symlink, and never under [`EXCLUDES`]."""
    listing: list[str] | None = None
    if not isolated:
        command = ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others"]
        result = subprocess.run(
            [*command, "--exclude-standard"], capture_output=True, check=False
        )
        if result.returncode == 0:
            names = result.stdout.decode("utf-8", "surrogateescape").split("\0")
            listing = [name for name in names if name]
    if listing is None:
        listing = [
            p.relative_to(root).as_posix()
            for p in root.rglob("*")
            if ".git" not in p.relative_to(root).parts
        ]
    return sorted(
        rel
        for rel in set(listing)
        if not excluded(rel) and (root / rel).is_file() and not (root / rel).is_symlink()
    )


# ---------------------------------------------------------------------------------------------
# Running opengrep.


def opengrep_scan(
    opengrep: str, root: Path, ignore: Path, json_out: Path, sarif_out: Path | None, isolated: bool
) -> dict:
    """One scan of `root` with [`FLAGS`] and every rule file; returns its JSON report, and writes
    its SARIF log to `sarif_out`. An isolated scan gets its own project root, so no enclosing git
    checkout's ignore files apply.

    The SARIF log comes from a second run: opengrep 2.1.0 leaves out of its JSON report every
    finding an inline nosemgrep comment marks ignored whenever it writes SARIF in the same run
    (`--sarif --json-output`, `--json --sarif-output`), and the gate reads the JSON."""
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
    outputs = [("--json", json_out)] + ([("--sarif", sarif_out)] if sarif_out else [])
    procs: list[tuple[Path, subprocess.Popen[str]]] = []
    try:
        for fmt, out in outputs:
            procs.append(
                (
                    out,
                    subprocess.Popen(
                        [*command, fmt, "--output", str(out), "."],
                        cwd=root,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    ),
                )
            )
        results: list[tuple[Path, int, str]] = []
        for out, proc in procs:
            _, stderr = proc.communicate()
            results.append((out, proc.returncode, stderr))
    finally:
        for _, proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    for out, returncode, stderr in results:
        if not out.is_file():
            raise SystemExit(f"opengrep exited with {returncode} and no report:\n{stderr}")
    return json.loads(json_out.read_text(encoding="utf-8"))


def remap(report: dict, written: dict[str, str]) -> dict:
    """The doctest pass's report with every `<path>.doctest` named as the file it came from."""
    for finding in report.get("results", []):
        finding["path"] = written.get(finding["path"], finding["path"])
        finding.setdefault("extra", {})["doctest"] = True
    for error in report.get("errors", []):
        if isinstance(error.get("path"), str):
            error["path"] = written.get(error["path"], error["path"])
    return report


def merge_sarif(main: dict, doctest: dict, written: dict[str, str]) -> dict:
    """The doctest pass's SARIF results appended to the first pass's run, each location renamed
    to the file it came from; a result the first pass holds already is left out."""
    results = main["runs"][0].setdefault("results", [])

    def key(result: dict) -> tuple:
        location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
        line = location.get("region", {}).get("startLine")
        return (location.get("artifactLocation", {}).get("uri"), line, result.get("ruleId"))

    seen = {key(result) for result in results}
    for extra in doctest.get("runs", []):
        for result in extra.get("results", []):
            for location in result.get("locations", []):
                artifact = location.get("physicalLocation", {}).get("artifactLocation", {})
                if artifact.get("uri") in written:
                    artifact["uri"] = written[artifact["uri"]]
            if key(result) not in seen:
                seen.add(key(result))
                results.append(result)
    return main


def sarif_findings(log: dict) -> set[tuple[str, int, str]]:
    """Every (path, line, rule) a SARIF log reports, suppressed results included."""
    found = set()
    for run_ in log.get("runs", []):
        for result in run_.get("results", []):
            for location in result.get("locations", [])[:1]:
                physical = location.get("physicalLocation", {})
                found.add(
                    (
                        physical.get("artifactLocation", {}).get("uri"),
                        physical.get("region", {}).get("startLine"),
                        result.get("ruleId"),
                    )
                )
    return found


def run(
    opengrep: str,
    root: Path,
    scratch: Path,
    *,
    isolated: bool,
    sarif: Path | None = None,
) -> dict:
    """Both passes over `root`; returns one JSON report (and writes one SARIF log to `sarif`)."""
    root = root.resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    ignore = scratch / "empty.semgrepignore"
    ignore.write_text("", encoding="utf-8")
    main_json = scratch / "main.json"
    main_sarif = (scratch / "main.sarif") if sarif else None
    report = opengrep_scan(opengrep, root, ignore, main_json, main_sarif, isolated)

    overlay = scratch / "doctests"
    if overlay.exists():
        shutil.rmtree(overlay)
    overlay.mkdir()
    written = doctests(root, targets(root, isolated), overlay)
    doctest_sarif = scratch / "doctests.sarif" if sarif else None
    extra = remap(
        opengrep_scan(opengrep, overlay, ignore, scratch / "doctests.json", doctest_sarif, True),
        written,
    )
    # A doc line that the first pass reads as well (one holding a quote) is reported once.
    seen = {(f["path"], f["start"]["line"], f["check_id"]) for f in report["results"]}
    for finding in extra.get("results", []):
        key = (finding["path"], finding["start"]["line"], finding["check_id"])
        if key not in seen:
            seen.add(key)
            report["results"].append(finding)
    report.setdefault("errors", []).extend(extra.get("errors", []))
    report["doctests"] = sorted(written.values())
    if sarif is not None and main_sarif is not None and doctest_sarif is not None:
        merged = merge_sarif(
            json.loads(main_sarif.read_text(encoding="utf-8")),
            json.loads(doctest_sarif.read_text(encoding="utf-8")),
            written,
        )
        sarif.write_text(json.dumps(merged), encoding="utf-8")
    return report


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
        if finding["extra"].get("doctest"):
            tags.append("in a doctest")
        tag = f" ({'; '.join(tags)})" if tags else ""
        print(f'{finding["path"]}:{finding["start"]["line"]}: {finding["check_id"]}{tag}')
    for error in errors:
        print(f"opengrep error: {error}")
    scanned = len(report.get("paths", {}).get("scanned", []))
    doc = len(report.get("doctests", []))
    if results or errors:
        print(f"opengrep: {len(results)} finding(s), {len(errors)} error(s)")
        return 1
    print(f"opengrep: 0 findings, 0 errors ({scanned} files, doctests of {doc} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
