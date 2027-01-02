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
import functools
import json
import os
import re
import shutil
import stat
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
_INFO_BRACES_RE = re.compile(r"\{[^}]*\}")
_INFO_SPLIT_RE = re.compile(r"[\s,]+")

_EXCLUDE_EXACT = frozenset(ex[1:] for ex in EXCLUDES)
_EXCLUDE_PREFIXES = tuple(ex[1:] + "/" for ex in EXCLUDES)


def columns(text: str) -> int:
    """The width of leading whitespace, a tab advancing to the next multiple of four."""
    if "\t" not in text:
        return len(text) - len(text.lstrip(" "))
    width = 0
    for char in text:
        if char == " ":
            width += 1
        elif char == "\t":
            width += 4 - width % 4
        else:
            break
    return width


@functools.lru_cache(maxsize=256)
def _executable_rust_cached(info: str, backtick_fence: bool) -> bool:
    if backtick_fence and "`" in info:
        return False  # not a fence at all in CommonMark
    if "{" in info:
        info = _INFO_BRACES_RE.sub(" ", info)
    rust_seen = other_seen = custom_seen = ignored = False
    for word in _INFO_SPLIT_RE.split(info):
        if not word:
            continue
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


def executable_rust(info: str, fence: str) -> bool:
    """Whether rustdoc compiles a fenced block with this info string, as `LangString::parse`
    decides: a block is Rust unless a word names another language before any Rust attribute (the
    order counts, as in rustdoc), and executable unless it is `ignore`d on every target."""
    return _executable_rust_cached(info, fence.startswith("`"))


def hidden_line(code: str) -> str:
    """A doctest line as rustdoc compiles it: `# ` (or a lone `#`) hides a line it still compiles,
    and `##` escapes a leading `#`."""
    stripped = code.lstrip(" \t")
    if not stripped or stripped[0] != "#":
        return code
    indent = code[: len(code) - len(stripped)]
    if stripped == "#" or stripped.startswith("# ") or stripped.startswith("#\t"):
        return indent + stripped[2:]
    if stripped.startswith("##"):
        return indent + stripped[1:]
    return code


_MD_SPECIAL_CHARS = frozenset(" \t>-+*0123456789`~\r\n\v\f")
_MD_LIST_START_CHARS = frozenset("-+*0123456789")


def markdown_code(lines: list[tuple[int, str]]) -> dict[int, str]:
    """The executable Rust lines of Markdown text, by line number: fenced blocks rustdoc compiles
    and indented code blocks (which rustdoc also tests). Containers are read leniently (a fence
    after `>` or a list marker counts, an unclosed fence runs to the end), so in doubt a line is
    read as code."""
    code: dict[int, str] = {}
    fence_char = ""
    fence_len = 0
    fence_exec = False
    in_fence = False
    list_indent = 0
    previous_blank = True
    previous_code = False
    bq_sub = BLOCKQUOTE.sub
    fence_match = FENCE_OPEN.match
    list_match = LIST_ITEM.match
    special = _MD_SPECIAL_CHARS
    list_starts = _MD_LIST_START_CHARS
    for number, raw in lines:
        if in_fence:
            if not fence_exec and fence_char not in raw:
                previous_blank = False
                previous_code = False
                continue
            line = raw.rstrip("\r\n")
            body = bq_sub("", line) if ">" in line[:4] else line
            stripped = body.strip()
            if len(stripped) >= fence_len and stripped[0] == fence_char and stripped.strip(fence_char) == "":
                in_fence = False
            elif fence_exec:
                code[number] = hidden_line(body)
            previous_blank = False
            previous_code = False
            continue
        if not raw or raw == "\n" or raw == "\r\n":
            previous_blank = True
            continue
        c0 = raw[0]
        if c0 not in special and ord(c0) < 128:
            if previous_blank and list_indent:
                list_indent = 0
            previous_code = False
            previous_blank = False
            continue
        line = raw.rstrip("\r\n")
        body = bq_sub("", line) if ">" in line[:4] else line
        body_stripped = body.lstrip(" \t")
        blank = not body_stripped or (
            (body_stripped[0] <= " " or ord(body_stripped[0]) >= 128) and not body_stripped.strip()
        )
        if not blank and ("```" in body or "~~~" in body):
            opener = fence_match(body)
            if opener:
                marker = opener.group("fence")
                fence_char = marker[0]
                fence_len = len(marker)
                fence_exec = _executable_rust_cached(opener.group("info").strip(), fence_char == "`")
                in_fence = True
                previous_blank = previous_code = False
                continue
        item = None
        if not blank and body_stripped[0] in list_starts:
            item = list_match(body)
        body_col = columns(body) if (body and (body[0] == " " or body[0] == "\t")) else 0
        if item:
            gap = len(item.group("gap"))
            list_indent = columns(item.group("lead")) + (gap if gap <= 4 else 1)
        elif not blank and previous_blank and body_col < list_indent:
            list_indent = 0
        indented = not blank and body_col >= list_indent + 4
        if indented and (previous_blank or previous_code) and not item:
            code[number] = hidden_line(body_stripped)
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
# Sound single-byte-prefixed ('/') trigger scanner for non-Markdown files: CPython's SRE engine
# dispatches the literal '/' prefix to glibc AVX2 `memchr`, matching every line-doc trigger
# (`///` or `//!` followed by >=4 columns, a blockquote `>`, or an optional list marker + fence)
# and every real block-doc opener (`/**` not followed by `*`/`/`, or `/*!`) in one pass.
_DOC_PREFILTER = re.compile(
    rb"/(?:/(?:/(?:    | {0,3}\t|[ \t]*(?:>|(?:(?:[-+*]|\d{1,9}[.)])[ \t]+)?(?:```|~~~)))"
    rb"|!(?:    | {0,3}\t|[ \t]*(?:>|(?:(?:[-+*]|\d{1,9}[.)])[ \t]+)?(?:```|~~~))))"
    rb"|\*(?:\*(?![*/])|!))"
)
_BLOCK_DOC_OPEN_BYTES = re.compile(rb"/\*(?P<kind>\*(?![*/])|!)")
_BLOCK_STAR_BYTES = re.compile(rb"^[ \t]*\*(?!/)")
_ATTRIBUTE_BYTES = re.compile(rb"^[ \t]*#!?\[.*\][ \t]*$")

# Byte-level memchr-prefixed Markdown scanners (`\n`, `` ` ``, `~`).
_MD_IND4_FIRST = re.compile(rb"^(?:[ ]{0,3}>[ ]?)*(?:    | {0,3}\t)")
_MD_IND4_AFTER_NL = re.compile(rb"\n(?:[ ]{0,3}>[ ]?)*(?:    | {0,3}\t)")
_MD_BT3 = re.compile(rb"```")
_MD_TD3 = re.compile(rb"~~~")
_MD_FENCE_BYTES = re.compile(
    rb"^(?P<lead>[ \t>]*(?:(?:[-+*]|\d{1,9}[.)])[ \t]+)?)(?P<fence>`{3,}|~{3,})(?P<info>.*)$"
)
_MD_BQ_BYTES = re.compile(rb"^(?:[ ]{0,3}>[ ]?)+")
_MD_LIST_BYTES = re.compile(rb"^(?P<lead>[ \t]*(?:[-+*]|\d{1,9}[.)]))(?P<gap>[ \t]+)\S")
_MD_SPECIAL_BYTES = frozenset(b" \t>-+*0123456789\r\n\x0b\x0c")
_MD_LIST_START_BYTES = frozenset(b"-+*0123456789")


def _columns_bytes(text: bytes) -> int:
    if 9 not in text:
        return len(text) - len(text.lstrip(b" "))
    width = 0
    for ch in text:
        if ch == 32:
            width += 1
        elif ch == 9:
            width += 4 - width % 4
        else:
            break
    return width


@functools.lru_cache(maxsize=256)
def _exec_rust_bytes(info_b: bytes, fch: int) -> bool:
    return _executable_rust_cached(info_b.decode("utf-8", errors="replace"), fch == 96)


def _find_fence_close_bytes(raw: bytes, start: int, fch: int, flen: int) -> tuple[int, int]:
    """Return `(close_line_start, close_line_end)` or `(-1, len(raw))` if unclosed."""
    n = len(raw)
    fsearch = _MD_BT3.search if fch == 96 else _MD_TD3.search
    bq_sub = _MD_BQ_BYTES.sub
    fch_b = b"`" if fch == 96 else b"~"
    fch_s = "`" if fch == 96 else "~"
    pos = start
    while pos < n:
        m = fsearch(raw, pos)
        if m is None:
            return (-1, n)
        ls = raw.rfind(b"\n", 0, m.start()) + 1
        le = raw.find(b"\n", m.end())
        if le < 0:
            le = n
        if ls >= start:
            line = raw[ls:le]
            if line and line[-1] == 13:
                line = line.rstrip(b"\r")
            body = bq_sub(b"", line) if 62 in line[:4] else line
            if body.isascii():
                stripped = body.strip()
                if len(stripped) >= flen and stripped[0] == fch and stripped.strip(fch_b) == b"":
                    return (ls, le)
            else:
                stripped_s = body.decode("utf-8", errors="replace").strip()
                if len(stripped_s) >= flen and stripped_s[0] == fch_s and stripped_s.strip(fch_s) == "":
                    return (ls, le)
        pos = le + 1
    return (-1, n)


def _scan_prose_segment_for_indented(
    raw: bytes,
    seg_start: int,
    seg_end: int,
    start_lno: int,
    prev_blank: bool,
    prev_code: bool,
    list_indent: int,
    code: dict[int, str],
) -> tuple[bool, bool, int]:
    if seg_start > seg_end:
        return (prev_blank, prev_code, list_indent)
    bq_sub = _MD_BQ_BYTES.sub
    l_match = _MD_LIST_BYTES.match
    special = _MD_SPECIAL_BYTES
    list_starts = _MD_LIST_START_BYTES
    lno = start_lno
    for line in raw[seg_start:seg_end].split(b"\n"):
        if not line or line == b"\r":
            prev_blank = True
            lno += 1
            continue
        c0 = line[0]
        if c0 not in special and c0 < 128:
            if prev_blank and list_indent:
                list_indent = 0
            prev_code = False
            prev_blank = False
            lno += 1
            continue
        if line[-1] == 13:
            line = line.rstrip(b"\r")
        body = bq_sub(b"", line) if 62 in line[:4] else line
        body_stripped = body.lstrip(b" \t")
        if not body_stripped or (
            (body_stripped[0] <= 32 or body_stripped[0] >= 128)
            and not (
                body_stripped.strip()
                and (
                    body_stripped.isascii()
                    or body_stripped.decode("utf-8", errors="replace").strip()
                )
            )
        ):
            prev_blank = True
            lno += 1
            continue
        body_col = _columns_bytes(body) if (body[0] == 32 or body[0] == 9) else 0
        bc0 = body_stripped[0]
        item = l_match(body) if bc0 in list_starts else None
        if item:
            gap = len(item.group("gap"))
            lead = item.group("lead")
            list_indent = (
                _columns_bytes(lead) if (lead and (lead[0] == 32 or lead[0] == 9)) else 0
            ) + (gap if gap <= 4 else 1)
        elif prev_blank and body_col < list_indent:
            list_indent = 0
        if body_col >= list_indent + 4 and (prev_blank or prev_code) and not item:
            code[lno] = hidden_line(body_stripped.decode("utf-8", errors="replace"))
            prev_code = True
        else:
            prev_code = False
        prev_blank = False
        lno += 1
    return (prev_blank, prev_code, list_indent)


def _emit_fence_body_bytes(
    raw: bytes,
    body_start: int,
    close_ls: int,
    start_lno: int,
    code: dict[int, str],
) -> None:
    n = len(raw)
    if body_start > n:
        return
    body_end = close_ls - 1 if close_ls > 0 else n
    if body_start > body_end:
        return
    bq_sub = _MD_BQ_BYTES.sub
    lno = start_lno
    for fline in raw[body_start:body_end].split(b"\n"):
        if fline and fline[-1] == 13:
            fline = fline.rstrip(b"\r")
        fbody = bq_sub(b"", fline) if 62 in fline[:4] else fline
        code[lno] = hidden_line(fbody.decode("utf-8", errors="replace"))
        lno += 1


def _markdown_code_bytes(raw: bytes) -> dict[int, str]:
    """Byte-level Markdown doctest extractor: jumps fence-to-fence via memchr, skips splitting
    non-executable fences, and only scans fence-free prose segments when >=4-col indentation
    actually appears outside fences."""
    has_bt = 96 in raw and _MD_BT3.search(raw) is not None
    has_td = 126 in raw and _MD_TD3.search(raw) is not None
    ind4_first = _MD_IND4_FIRST.match
    ind4_nl = _MD_IND4_AFTER_NL.search
    has_ind4 = (ind4_first(raw) is not None) or (ind4_nl(raw) is not None)
    if not has_bt and not has_td and not has_ind4:
        return {}

    code: dict[int, str] = {}
    n = len(raw)
    bq_sub = _MD_BQ_BYTES.sub
    f_match = _MD_FENCE_BYTES.match
    bt_s = _MD_BT3.search
    td_s = _MD_TD3.search

    fences: list[tuple[int, int, int, int, bool]] = []
    if has_bt or has_td:
        pos = 0
        while pos < n:
            mb = bt_s(raw, pos) if has_bt else None
            mt = td_s(raw, pos) if has_td else None
            if mb is None:
                m = mt
            elif mt is None:
                m = mb
            else:
                m = mb if mb.start() <= mt.start() else mt
            if m is None:
                break
            ls = raw.rfind(b"\n", 0, m.start()) + 1
            le = raw.find(b"\n", m.end())
            if le < 0:
                le = n
            line = raw[ls:le]
            if line and line[-1] == 13:
                line = line.rstrip(b"\r")
            body = bq_sub(b"", line) if 62 in line[:4] else line
            if body.isascii():
                opener = f_match(body)
                if not opener:
                    pos = le + 1
                    continue
                marker = opener.group("fence")
                fch = marker[0]
                flen = len(marker)
                fexec = _exec_rust_bytes(opener.group("info").strip(), fch)
            else:
                opener_s = FENCE_OPEN.match(body.decode("utf-8", errors="replace"))
                if not opener_s:
                    pos = le + 1
                    continue
                marker_s = opener_s.group("fence")
                fch = 96 if marker_s[0] == "`" else 126
                flen = len(marker_s)
                fexec = _executable_rust_cached(opener_s.group("info").strip(), fch == 96)
            body_start = le + 1
            close_ls, close_le = _find_fence_close_bytes(raw, body_start, fch, flen)
            fences.append((ls, le, close_ls, close_le, fexec))
            if close_ls < 0:
                break
            pos = close_le + 1

    # Locate the last prose segment outside fences that contains any >=4-col indented line.
    # Segments after `last_ind4_seg` cannot emit indented code and need not be scanned.
    last_ind4_seg = -1
    if has_ind4:
        seg_start = 0
        for seg_idx, (open_ls, _open_le, close_ls, close_le, _fexec) in enumerate(fences):
            if open_ls > seg_start:
                seg_end = open_ls - 1
                if (
                    ind4_first(raw, seg_start, seg_end) is not None
                    or ind4_nl(raw, seg_start, seg_end) is not None
                ):
                    last_ind4_seg = seg_idx
            if close_ls < 0:
                seg_start = n + 1
                break
            seg_start = close_le + 1
        if seg_start <= n and (
            ind4_first(raw, seg_start, n) is not None or ind4_nl(raw, seg_start, n) is not None
        ):
            last_ind4_seg = len(fences)

    cur_pos = 0
    cur_lno = 1
    if last_ind4_seg < 0:
        for _open_ls, open_le, close_ls, _close_le, fexec in fences:
            if not fexec:
                continue
            body_start = open_le + 1
            if body_start <= n:
                cur_lno += raw.count(b"\n", cur_pos, body_start)
                cur_pos = body_start
                _emit_fence_body_bytes(raw, body_start, close_ls, cur_lno, code)
        return code

    seg_start = 0
    prev_blank = True
    prev_code = False
    list_indent = 0
    for seg_idx, (open_ls, open_le, close_ls, close_le, fexec) in enumerate(fences):
        if seg_idx <= last_ind4_seg and open_ls > seg_start:
            seg_end = open_ls - 1
            cur_lno += raw.count(b"\n", cur_pos, seg_start)
            cur_pos = seg_start
            prev_blank, prev_code, list_indent = _scan_prose_segment_for_indented(
                raw, seg_start, seg_end, cur_lno, prev_blank, prev_code, list_indent, code
            )
        if fexec:
            body_start = open_le + 1
            if body_start <= n:
                cur_lno += raw.count(b"\n", cur_pos, body_start)
                cur_pos = body_start
                _emit_fence_body_bytes(raw, body_start, close_ls, cur_lno, code)
        prev_blank = False
        prev_code = False
        if close_ls < 0:
            return code
        seg_start = close_le + 1

    if len(fences) <= last_ind4_seg and seg_start <= n:
        cur_lno += raw.count(b"\n", cur_pos, seg_start)
        _scan_prose_segment_for_indented(
            raw, seg_start, n, cur_lno, prev_blank, prev_code, list_indent, code
        )
    return code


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
        if (96 in btext and b"```" in btext) or (126 in btext and b"~~~" in btext):
            needs_parse = True
            break
        if 9 not in btext:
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


def _doc_line_kind(line: bytes) -> int:
    """Classify a raw line for Rust doc-comment clustering: `47` (`///`), `33` (`//!`),
    `1` (blank, plain `//`/`////` comment, or attribute across which rustdoc joins doc blocks),
    or `0` (code/boundary)."""
    s = line.lstrip(b" \t")
    if not s:
        return 1
    first = s[0]
    if first == 47 and len(s) >= 2 and s[1] == 47:
        if len(s) >= 3:
            c2 = s[2]
            if c2 == 47 and not (len(s) >= 4 and s[3] == 47):
                return 47
            if c2 == 33:
                return 33
        return 1
    if first < 33 or first >= 128:
        if not s.strip() or (
            not s.isascii() and not s.decode("utf-8", errors="replace").strip()
        ):
            return 1
    if first == 35 and _ATTRIBUTE_BYTES.match(line):
        return 1
    return 0


def doc_comment_code_bytes(raw: bytes) -> dict[int, str]:
    """The executable Rust lines of a file's doc comments, scanned directly on UTF-8 bytes."""
    if 47 not in raw:
        return {}
    trig_search = _DOC_PREFILTER.search
    m = trig_search(raw)
    if m is None:
        return {}

    n = len(raw)
    code: dict[int, str] = {}
    cur_ls = 0
    cur_lno = 1

    def line_no_at(ls: int) -> int:
        nonlocal cur_ls, cur_lno
        if ls > cur_ls:
            cur_lno += raw.count(b"\n", cur_ls, ls)
            cur_ls = ls
        elif ls < cur_ls:
            cur_lno -= raw.count(b"\n", ls, cur_ls)
            cur_ls = ls
        return cur_lno

    block_doc_ranges: list[tuple[int, int]] = []
    line_trigs: list[int] = []
    bstar_sub = _BLOCK_STAR_BYTES.sub
    attr_match = _ATTRIBUTE_BYTES.match

    # Single trigger-anchored scan: process `/**`/`/*!` block-docs first and record their exact
    # consumed byte ranges so any `///` or `//!` inside a block-doc is never double-parsed.
    while m is not None:
        mstart = m.start()
        mend = m.end()
        if raw[mstart + 1] == 42:  # '/*' -> block doc /** or /*!
            ls = raw.rfind(b"\n", 0, mstart) + 1
            le = raw.find(b"\n", mend)
            if le < 0:
                le = n
            before = raw[ls:mstart]
            if b"//" in before or b'"' in before:
                m = trig_search(raw, mend)
                continue
            s_line = raw[ls:le].lstrip(b" \t")
            if s_line and s_line[0] == 35 and attr_match(raw[ls:le]):
                m = trig_search(raw, le + 1)
                continue
            close = raw.find(b"*/", mend)
            body_end = n if close < 0 else close
            if close < 0:
                end_pos = n
            else:
                nl = raw.find(b"\n", close + 2)
                end_pos = n if nl < 0 else nl + 1
            block_doc_ranges.append((ls, end_pos))

            span = raw[mend:body_end]
            if (
                (96 in span and b"```" in span)
                or (126 in span and b"~~~" in span)
                or 9 in span
                or 62 in span
                or (b"\n" in span and b"    " in span)
            ):
                lno = line_no_at(ls)
                inner: list[tuple[int, bytes]] = []
                for idx_i, piece in enumerate(span.split(b"\n")):
                    if idx_i > 0:
                        piece = bstar_sub(b"", piece)
                    inner.append((lno + idx_i, piece))
                _flush_doc_block(inner, code)
            m = trig_search(raw, end_pos)
        else:
            line_trigs.append(mstart)
            m = trig_search(raw, mend)

    if not line_trigs:
        return code

    # Expand only the triggered `///` / `//!` doc-comment clusters, strictly bounded by previously
    # processed clusters and consumed block-doc ranges.
    processed_end = -1
    b_idx = 0
    n_bdr = len(block_doc_ranges)
    for off in line_trigs:
        if off < processed_end:
            continue
        while b_idx < n_bdr and block_doc_ranges[b_idx][1] <= off:
            b_idx += 1
        if b_idx < n_bdr and block_doc_ranges[b_idx][0] <= off < block_doc_ranges[b_idx][1]:
            continue
        ls = raw.rfind(b"\n", 0, off) + 1
        if ls < processed_end:
            continue
        le = raw.find(b"\n", off)
        if le < 0:
            le = n
        k = _doc_line_kind(raw[ls:le])
        if k not in (47, 33):
            continue

        lo_bound = processed_end
        if b_idx > 0 and block_doc_ranges[b_idx - 1][1] > lo_bound:
            lo_bound = block_doc_ranges[b_idx - 1][1]
        hi_bound = block_doc_ranges[b_idx][0] if b_idx < n_bdr else n

        start_ls = ls
        p_ls = ls
        while p_ls > 0:
            prev_le = p_ls - 1
            prev_ls = raw.rfind(b"\n", 0, prev_le) + 1
            if prev_ls < lo_bound:
                break
            pk = _doc_line_kind(raw[prev_ls:prev_le])
            if pk == k:
                start_ls = prev_ls
                p_ls = prev_ls
            elif pk == 1:
                p_ls = prev_ls
            else:
                break

        lno = line_no_at(start_ls)
        block: list[tuple[int, bytes]] = []
        p = start_ls
        while p < hi_bound:
            nle = raw.find(b"\n", p)
            if nle < 0:
                nle = n
            line = raw[p:nle]
            lk = _doc_line_kind(line)
            if lk == k:
                block.append((lno, line.lstrip(b" \t")[3:]))
            elif lk != 1:
                break
            p = nle + 1
            lno += 1
        cur_ls = p if p <= n else n
        cur_lno = lno
        processed_end = p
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
    root_s = str(root)
    prefix = root_s if root_s.endswith(os.sep) else root_s + os.sep
    overlay_s = str(overlay)
    ov_prefix = overlay_s if overlay_s.endswith(os.sep) else overlay_s + os.sep
    suffix = DOCTEST_SUFFIX
    probe = _BINARY_PROBE_BYTES
    made_dirs: set[str] = set()
    os_open = os.open
    os_read = os.read
    os_close = os.close
    os_fstat = os.fstat
    o_rdonly = os.O_RDONLY

    for rel in files:
        full = prefix + rel
        is_md = rel.endswith(".md")
        try:
            fd = os_open(full, o_rdonly)
            try:
                size = os_fstat(fd).st_size
                if is_md or size <= 65536:
                    raw = os_read(fd, size) if size > 0 else b""
                    if not is_md and 0 in raw[:probe]:
                        continue
                else:
                    head = os_read(fd, probe)
                    if 0 in head:
                        continue
                    rem = size - len(head)
                    rest = os_read(fd, rem) if rem > 0 else b""
                    raw = head + rest
                    while rest and len(raw) < size:
                        rest = os_read(fd, size - len(raw))
                        if rest:
                            raw += rest
            finally:
                os_close(fd)
        except OSError as err:
            raise SystemExit(f"{rel}: cannot read: {err}") from err
        code = _markdown_code_bytes(raw) if is_md else doc_comment_code_bytes(raw)
        if not code:
            continue
        count = raw.count(b"\n") + 1
        rel_out = rel + suffix
        out_path = ov_prefix + rel_out
        parent = os.path.dirname(out_path)
        if parent not in made_dirs:
            os.makedirs(parent, exist_ok=True)
            made_dirs.add(parent)
        out_lines = [""] * count
        for number, text in code.items():
            if 1 <= number <= count:
                out_lines[number - 1] = text
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out_lines))
        written[rel_out] = rel
    return written


def excluded(rel: str) -> bool:
    return rel in _EXCLUDE_EXACT or rel.startswith(_EXCLUDE_PREFIXES)


def targets(root: Path, isolated: bool) -> list[str]:
    """The regular files opengrep scans under `root`: in a git checkout the tracked and untracked
    files git does not ignore (opengrep's own selection), otherwise (and for an isolated tree)
    every file; never a symlink, and never under [`EXCLUDES`]."""
    root_s = str(root)
    prefix = root_s if root_s.endswith(os.sep) else root_s + os.sep
    lstat = os.lstat
    isreg = stat.S_ISREG
    excl_exact = _EXCLUDE_EXACT
    excl_prefixes = _EXCLUDE_PREFIXES

    if not isolated:
        command = ["git", "-C", root_s, "ls-files", "-z", "--cached", "--others"]
        result = subprocess.run(
            [*command, "--exclude-standard"], capture_output=True, check=False
        )
        if result.returncode == 0:
            out: list[str] = []
            for rel in set(result.stdout.decode("utf-8", "surrogateescape").split("\0")):
                if not rel or rel in excl_exact or rel.startswith(excl_prefixes):
                    continue
                try:
                    if isreg(lstat(prefix + rel).st_mode):
                        out.append(rel)
                except OSError:
                    continue
            out.sort()
            return out

    out = []
    root_len = len(prefix)
    for dirpath, dirnames, filenames in os.walk(root_s, followlinks=False):
        rel_dir = "" if dirpath == root_s else dirpath[root_len:].replace(os.sep, "/")
        dir_prefix = rel_dir + "/" if rel_dir else ""
        # Prune `.git` and anchored `EXCLUDES` directories before descending.
        kept_dirs: list[str] = []
        for d in dirnames:
            if d == ".git":
                continue
            d_rel = dir_prefix + d
            if d_rel in excl_exact or d_rel.startswith(excl_prefixes):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in filenames:
            if fn == ".git":
                continue
            rel = dir_prefix + fn
            if rel in excl_exact or rel.startswith(excl_prefixes):
                continue
            try:
                if isreg(lstat(os.path.join(dirpath, fn)).st_mode):
                    out.append(rel)
            except OSError:
                continue
    out.sort()
    return out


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
