//! Monochrome-by-weight Glacier Ink HCL syntax tokenizer ("The Score", `SPEC-16 §4.4`).
//!
//! Mirrors `apps/web/src/features/score/HclCodeMirror.tsx` 1:1 with zero rainbow clutter:
//! - Block & control keywords -> `glacier` (Medium 500)
//! - Strings & SHA-256 pin literals -> `lagoon-ink` (Regular 400)
//! - Numeric literals & basis points -> `ink` (Regular 400, tabular)
//! - Comments (`# ...`, `// ...`) -> `ink-3` (upright, ZERO italics; promotes to `ink-2` in HC/CVD+)
//! - Identifiers & punctuation -> `ink` / `ink-2`.

/// Semantic token role mapped to exact `SPEC-16 §4.4` Glacier palette tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HclTokenKind {
    /// Block & control keywords (`workspace`, `strategy`, `guard`, `protect`, `true`, ...).
    Keyword,
    /// Quoted strings and SHA-256 pin literals (`"sha256:..."`, `"0x..."`).
    StringLiteral,
    /// Numeric literals, hex literals, and basis points (`10_000`, `50`, `0.25`).
    Number,
    /// Line comments (`# ...`, `// ...`) — upright only, zero italics!
    Comment,
    /// Structural braces, brackets, operators, and commas.
    Punctuation,
    /// Identifiers, attribute keys, and whitespace.
    Plain,
}

/// Highlighted byte slice within a single line of HCL source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HclTokenSpan {
    /// Inclusive UTF-8 start byte offset in the line.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset in the line.
    pub end: usize,
    /// Semantic token role.
    pub kind: HclTokenKind,
}

/// Canonical HPM HCL block & control keywords (`SPEC-16 §4.4`).
pub const HCL_KEYWORDS: [&str; 22] = [
    "workspace",
    "module",
    "provider",
    "strategy",
    "recipe",
    "intent",
    "guard",
    "protect",
    "return_allocation",
    "for_each",
    "invariants",
    "locals",
    "policy",
    "position",
    "action",
    "read",
    "use",
    "discovery",
    "true",
    "false",
    "null",
    "account",
];

/// Returns `true` iff `word` is one of [`HCL_KEYWORDS`].
#[inline]
fn is_hcl_keyword(word: &str) -> bool {
    let len = word.len();
    if !(3..=17).contains(&len) {
        return false;
    }
    matches!(
        word,
        "workspace"
            | "module"
            | "provider"
            | "strategy"
            | "recipe"
            | "intent"
            | "guard"
            | "protect"
            | "return_allocation"
            | "for_each"
            | "invariants"
            | "locals"
            | "policy"
            | "position"
            | "action"
            | "read"
            | "use"
            | "discovery"
            | "true"
            | "false"
            | "null"
            | "account"
    )
}

#[inline]
const fn is_structural_punct(b: u8) -> bool {
    matches!(
        b,
        b'{' | b'}' | b'[' | b']' | b'(' | b')' | b'=' | b',' | b':' | b'.' | b'+' | b'-'
    )
}

#[inline]
fn is_plain_run_byte(bytes: &[u8], idx: usize, b: u8) -> bool {
    if b == b' ' || b == b'\t' || b >= 0x80 {
        return true;
    }
    if b == b'/' {
        return bytes.get(idx.saturating_add(1)).copied() != Some(b'/');
    }
    !(b == b'#'
        || b == b'"'
        || b.is_ascii_digit()
        || b.is_ascii_alphabetic()
        || b == b'_'
        || is_structural_punct(b))
}

/// Tokenize a single line of HCL into `out` (clearing any previous spans) as contiguous
/// non-overlapping [`HclTokenSpan`]s.
///
/// Reusing `out` across lines eliminates per-line heap allocations during syntax rendering.
/// Zero panics, zero unchecked indexing, linear time in `line.len()`.
pub fn tokenize_hcl_line_into(line: &str, out: &mut Vec<HclTokenSpan>) {
    out.clear();
    let bytes = line.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return;
    }
    if out.capacity() == 0 {
        out.reserve((len / 6).clamp(4, 32));
    }

    let mut i = 0;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };

        // `#` or `//` single-line comments
        if b == b'#' || (b == b'/' && bytes.get(i.saturating_add(1)).copied() == Some(b'/')) {
            out.push(HclTokenSpan {
                start: i,
                end: len,
                kind: HclTokenKind::Comment,
            });
            break;
        }

        // Double-quoted string literal (handles `\"` escapes)
        if b == b'"' {
            let start = i;
            i = i.saturating_add(1);
            let mut escaped = false;
            while let Some(&c) = bytes.get(i) {
                i = i.saturating_add(1);
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    break;
                }
            }
            out.push(HclTokenSpan {
                start,
                end: i,
                kind: HclTokenKind::StringLiteral,
            });
            continue;
        }

        // Numeric literal (integer, `10_000`, decimal, `0x...`)
        if b.is_ascii_digit() {
            let start = i;
            i = i.saturating_add(1);
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_hexdigit() || c == b'_' || c == b'.' || c == b'x' || c == b'X' {
                    i = i.saturating_add(1);
                } else {
                    break;
                }
            }
            out.push(HclTokenSpan {
                start,
                end: i,
                kind: HclTokenKind::Number,
            });
            continue;
        }

        // Identifier / keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i = i.saturating_add(1);
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
                    i = i.saturating_add(1);
                } else {
                    break;
                }
            }
            let word = line.get(start..i).unwrap_or("");
            let kind = if is_hcl_keyword(word) {
                HclTokenKind::Keyword
            } else {
                HclTokenKind::Plain
            };
            out.push(HclTokenSpan {
                start,
                end: i,
                kind,
            });
            continue;
        }

        // Structural punctuation
        if is_structural_punct(b) {
            let end = i.saturating_add(1);
            out.push(HclTokenSpan {
                start: i,
                end,
                kind: HclTokenKind::Punctuation,
            });
            i = end;
            continue;
        }

        // Bulk scan contiguous plain-run bytes (ASCII whitespace/non-token symbols and UTF-8
        // multi-byte sequences `>= 0x80`, which always terminate on a valid UTF-8 boundary).
        let start = i;
        i = i.saturating_add(1);
        while let Some(&c) = bytes.get(i) {
            if is_plain_run_byte(bytes, i, c) {
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        if let Some(last) = out.last_mut()
            && last.kind == HclTokenKind::Plain
            && last.end == start
        {
            last.end = i;
        } else {
            out.push(HclTokenSpan {
                start,
                end: i,
                kind: HclTokenKind::Plain,
            });
        }
    }
}

/// Tokenize a single line of HCL into contiguous non-overlapping [`HclTokenSpan`]s.
/// Zero panics, zero unchecked indexing, linear time in `line.len()`.
#[must_use]
pub fn tokenize_hcl_line(line: &str) -> Vec<HclTokenSpan> {
    if line.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((line.len() / 6).clamp(4, 32));
    tokenize_hcl_line_into(line, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        HCL_KEYWORDS, HclTokenKind, HclTokenSpan, is_hcl_keyword, tokenize_hcl_line,
        tokenize_hcl_line_into,
    };

    #[test]
    fn keyword_matcher_matches_canonical_table_exactly() {
        for &kw in &HCL_KEYWORDS {
            assert!(is_hcl_keyword(kw), "missing keyword {kw}");
        }
        for non_kw in [
            "",
            "a",
            "us",
            "Strategy",
            "strategy_2",
            "return_allocation_extra",
            "foo",
            "bar",
        ] {
            assert!(!is_hcl_keyword(non_kw), "unexpected keyword {non_kw}");
        }
    }

    #[test]
    fn tokenize_into_matches_allocating_across_edge_cases() {
        let lines = [
            "",
            "    ",
            "  strategy \"rebalance\" { max_slippage_bps = 10_000 } # comment",
            "  foo / bar  éü  \"escaped \\\"quote\\\" \\\\\" // slash comment",
            "  amount = 0x1a2B_3c4d + 0.25 - 10",
            "  unterminated \"string with \\",
            "  return_allocation = true / false / null",
            "  · € £ @ $ ! ? ~ ` ;",
        ];
        let mut reused: Vec<HclTokenSpan> = Vec::new();
        for line in lines {
            let owned = tokenize_hcl_line(line);
            tokenize_hcl_line_into(line, &mut reused);
            assert_eq!(owned, reused, "line={line:?}");

            // Contiguous full-line UTF-8 coverage without gaps or overlaps.
            let mut cursor = 0_usize;
            for sp in &owned {
                assert_eq!(sp.start, cursor);
                assert!(sp.end > sp.start);
                assert!(line.is_char_boundary(sp.start));
                assert!(line.is_char_boundary(sp.end));
                cursor = sp.end;
            }
            assert_eq!(cursor, line.len());
        }

        // Verify exact span coalescing rules on whitespace & single slash.
        let spans = tokenize_hcl_line("  foo / bar  ");
        assert_eq!(
            spans,
            vec![
                HclTokenSpan {
                    start: 0,
                    end: 2,
                    kind: HclTokenKind::Plain
                },
                HclTokenSpan {
                    start: 2,
                    end: 8,
                    kind: HclTokenKind::Plain
                },
                HclTokenSpan {
                    start: 8,
                    end: 13,
                    kind: HclTokenKind::Plain
                },
            ]
        );
    }
}
