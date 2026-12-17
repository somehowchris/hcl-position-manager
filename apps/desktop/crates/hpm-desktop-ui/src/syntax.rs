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

/// Tokenize a single line of HCL into contiguous non-overlapping [`HclTokenSpan`]s.
/// Zero panics, zero unchecked indexing, linear time in `line.len()`.
#[must_use]
pub fn tokenize_hcl_line(line: &str) -> Vec<HclTokenSpan> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };

        // `#` or `//` single-line comments
        if b == b'#' || (b == b'/' && bytes.get(i + 1).copied() == Some(b'/')) {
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
            i += 1;
            let mut escaped = false;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                i += 1;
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
            i += 1;
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_hexdigit() || c == b'_' || c == b'.' || c == b'x' || c == b'X' {
                    i += 1;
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
            i += 1;
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
                    i += 1;
                } else {
                    break;
                }
            }
            let word = line.get(start..i).unwrap_or("");
            let kind = if HCL_KEYWORDS.contains(&word) {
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
        if matches!(
            b,
            b'{' | b'}' | b'[' | b']' | b'(' | b')' | b'=' | b',' | b':' | b'.' | b'+' | b'-'
        ) {
            out.push(HclTokenSpan {
                start: i,
                end: i + 1,
                kind: HclTokenKind::Punctuation,
            });
            i += 1;
            continue;
        }

        // Whitespace or multi-byte UTF-8 character
        let start = i;
        if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
            i += ch.len_utf8();
        } else {
            break;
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

    out
}
