//! What a browser shows of an HTML page, for the scans that must read a built page as its reader
//! does (`docs assemble`'s held-out address check, ADR-010).
//!
//! [`page_text`] tokenizes a page the way the HTML standard's tokenizer decides which text is
//! shown, without a tree or CSS:
//!
//! - Tags of any length are removed, not replaced, and so are comments, doctypes and processing
//!   instructions, so text on both sides of them joins as it does on screen. A quoted attribute
//!   value may hold `>` and line breaks and still belongs to its tag.
//! - The content of `script`, `style`, `iframe`, `noembed` and `noframes`, which a browser does
//!   not render, is removed from the page text; the scan of the page's bytes reads it. The
//!   content of `noscript` (shown when scripting is off) and of the inert `template`, and every
//!   attribute value (titles, alt text, labels) are removed from it too and kept apart, each to
//!   be scanned on its own. `xmp` content is shown as written. As in HTML, a self-closing `/>`
//!   ends only a void or foreign element: `<script/>` still opens a script.
//! - Inside `svg` and `math` (and so in an SVG file), a CDATA section is text; in HTML it is a
//!   bogus comment that ends at the first `>`, and what follows is shown.
//! - `title` and `textarea` text is read with its character references, `plaintext` to the end.
//! - Character references are decoded in full: every named reference of the HTML standard
//!   ([`entities`]), the 106 legacy names also without their `;` (in an attribute value not
//!   before `=` or a letter or digit, as HTML has it), and every numeric reference, with or
//!   without its `;`, mapped as HTML maps it (NUL, surrogates and values past U+10FFFF to
//!   U+FFFD, 0x80 to 0x9F through windows-1252).
//! - Characters that render as nothing, Unicode's default-ignorable code points (zero-width
//!   spaces and joiners, the soft hyphen, invisible operators, bidirectional controls, variation
//!   selectors, tags), are dropped, and every other white space is a plain space. Each line break
//!   of the page is kept and none is added, so a line of the text is the line of the page.
//!
//! Text a style sheet hides (`display: none`, the `hidden` attribute) is read as shown; a scan of
//! rendered text is out of this module's reach.
#![expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module shared with `heldout`; plain `pub` trips unreachable_pub"
)]

mod entities;

/// What a browser shows of a page.
#[derive(Debug, Default)]
pub(crate) struct PageText {
    /// The page's rendered text, in order, one line per line of the page.
    pub(crate) visible: Vec<u8>,
    /// Text read on its own, each with the line of the page it starts on: attribute values and the
    /// content of `noscript` and `template`.
    pub(crate) apart: Vec<(usize, Vec<u8>)>,
}

/// Elements whose content is raw text (no tags, no references) that a browser does not render.
const UNRENDERED_RAW_TEXT: [&[u8]; 5] = [b"script", b"style", b"iframe", b"noembed", b"noframes"];

/// Elements whose content is text with character references but no tags.
const ESCAPABLE_RAW_TEXT: [&[u8]; 2] = [b"title", b"textarea"];

/// HTML's white space between a tag name and its attributes.
const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

/// Whether a tag opens or closes an element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagKind {
    Start,
    End,
}

/// Where a character reference stands, which decides how a name without `;` is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Context {
    Text,
    Attribute,
}

/// Reads `html` as a browser shows it; see the module documentation.
pub(crate) fn page_text(html: &[u8]) -> PageText {
    let mut tokenizer = Tokenizer {
        html,
        pos: 0,
        line: 1,
        out: PageText::default(),
        template_depth: 0,
        inert: None,
        foreign_depth: 0,
    };
    tokenizer.run();
    let mut page = tokenizer.out;
    page.visible = rendered(&page.visible);
    for (_, text) in &mut page.apart {
        *text = rendered(text);
    }
    page.apart.retain(|(_, text)| !text.is_empty());
    page
}

struct Tokenizer<'a> {
    html: &'a [u8],
    pos: usize,
    /// The line of the page at `pos`.
    line: usize,
    out: PageText,
    /// Open `template` elements, whose content is inert.
    template_depth: usize,
    /// Open `svg` and `math` elements, whose content is foreign (XML-like) content.
    foreign_depth: usize,
    /// The text of the outermost open `template`, with the line it starts on.
    inert: Option<(usize, Vec<u8>)>,
}

impl<'a> Tokenizer<'a> {
    fn rest(&self) -> &'a [u8] {
        self.html.get(self.pos..).unwrap_or_default()
    }

    /// Moves past `len` bytes that are not text, keeping their line breaks.
    fn skip(&mut self, len: usize) {
        let rest = self.rest();
        let skipped = rest.get(..len).unwrap_or(rest);
        let breaks = newlines(skipped);
        self.pos = self.pos.saturating_add(skipped.len());
        for _ in 0..breaks {
            self.line = self.line.saturating_add(1);
            self.out.visible.push(b'\n');
            if let Some((_, text)) = self.inert.as_mut() {
                text.push(b'\n');
            }
        }
    }

    /// Text of the page, rendered unless it sits in a `template`. A line break always reaches the
    /// visible text, so its lines stay the page's lines.
    fn emit(&mut self, text: &[u8]) {
        if let Some((_, inert)) = self.inert.as_mut() {
            inert.extend_from_slice(text);
            let breaks = newlines(text);
            self.out.visible.extend(std::iter::repeat_n(b'\n', breaks));
        } else {
            self.out.visible.extend_from_slice(text);
        }
    }

    /// Emits the next `len` bytes as text and moves past them.
    fn take_text(&mut self, len: usize) {
        let rest = self.rest();
        let text = rest.get(..len).unwrap_or(rest);
        self.emit(text);
        let breaks = newlines(text);
        self.line = self.line.saturating_add(breaks);
        self.pos = self.pos.saturating_add(text.len());
    }

    fn run(&mut self) {
        while let Some(&byte) = self.html.get(self.pos) {
            match byte {
                b'<' => self.markup(),
                b'&' => {
                    let rest = self.rest();
                    if let Some((decoded, len)) = reference(rest, Context::Text) {
                        self.emit(&decoded);
                        self.pos = self.pos.saturating_add(len);
                    } else {
                        self.take_text(1);
                    }
                }
                _ => {
                    let rest = self.rest();
                    let len = rest
                        .iter()
                        .position(|&byte| matches!(byte, b'<' | b'&'))
                        .unwrap_or(rest.len());
                    self.take_text(len);
                }
            }
        }
        if let Some(inert) = self.inert.take() {
            self.out.apart.push(inert);
        }
    }

    /// Markup at a `<`: a comment, a CDATA section, a bogus comment, a tag, or a plain `<`.
    fn markup(&mut self) {
        let rest = self.rest();
        let second = rest.get(1).copied();
        if rest.starts_with(b"<!--") {
            let body = rest.get(4..).unwrap_or_default();
            let len = if body.starts_with(b">") {
                5
            } else if body.starts_with(b"->") {
                6
            } else {
                [&b"-->"[..], b"--!>"]
                    .iter()
                    .filter_map(|end| find(body, end).map(|at| at.saturating_add(end.len())))
                    .min()
                    .map_or(rest.len(), |end| end.saturating_add(4))
            };
            self.skip(len);
        } else if rest.starts_with(b"<![CDATA[") && self.foreign_depth > 0 {
            let body = rest.get(9..).unwrap_or_default();
            let content = find(body, b"]]>").unwrap_or(body.len());
            self.skip(9);
            self.take_text(content);
            self.skip(3);
        } else if rest.starts_with(b"</") {
            match rest.get(2) {
                Some(byte) if byte.is_ascii_alphabetic() => self.tag(TagKind::End),
                Some(b'>') => self.skip(3),
                _ => self.bogus_comment(),
            }
        } else if matches!(second, Some(b'!' | b'?')) {
            self.bogus_comment();
        } else if second.is_some_and(|byte| byte.is_ascii_alphabetic()) {
            self.tag(TagKind::Start);
        } else {
            self.take_text(1);
        }
    }

    fn bogus_comment(&mut self) {
        let rest = self.rest();
        let len = rest
            .iter()
            .position(|&byte| byte == b'>')
            .map_or(rest.len(), |at| at.saturating_add(1));
        self.skip(len);
    }

    /// A start or end tag at `pos`: its name, its attributes (their values are kept apart) and,
    /// for an element whose content is not markup, that content.
    fn tag(&mut self, kind: TagKind) {
        let rest = self.rest();
        let parsed = parse_tag(rest, kind);
        for (start, stop) in &parsed.values {
            let value = rest.get(*start..*stop).unwrap_or_default();
            let line = self
                .line
                .saturating_add(newlines(rest.get(..*start).unwrap_or_default()));
            self.out
                .apart
                .push((line, decode(value, Context::Attribute)));
        }
        self.skip(parsed.len);
        let name = parsed.name.as_slice();
        let foreign_root = name == b"svg" || name == b"math";
        if kind == TagKind::End {
            if foreign_root {
                self.foreign_depth = self.foreign_depth.saturating_sub(1);
            }
            if name == b"template" && self.template_depth > 0 {
                self.template_depth = self.template_depth.saturating_sub(1);
                if self.template_depth == 0
                    && let Some(inert) = self.inert.take()
                {
                    self.out.apart.push(inert);
                }
            }
            return;
        }
        let foreign = self.foreign_depth > 0;
        // A self-closing flag ends a foreign element (and `<svg/>` itself); HTML ignores it on
        // every other element with content.
        if parsed.self_closing && (foreign || foreign_root) {
            return;
        }
        if foreign_root {
            self.foreign_depth = self.foreign_depth.saturating_add(1);
            return;
        }
        if UNRENDERED_RAW_TEXT.contains(&name) {
            let content = self.content_until_end_tag(name);
            self.skip(content);
        } else if foreign {
            // Foreign elements have no special content.
        } else if name == b"noscript" {
            let content = self.content_until_end_tag(name);
            let raw = self.rest().get(..content).unwrap_or_default();
            // When scripting is disabled a browser parses `<noscript>` content as HTML, so
            // tokenize and decode it recursively rather than pushing raw un-decoded bytes.
            let nested = page_text(raw);
            let base_line = self.line;
            if !nested.visible.is_empty() {
                self.out.apart.push((base_line, nested.visible));
            }
            for (nested_line, nested_text) in nested.apart {
                let shifted = base_line.saturating_add(nested_line.saturating_sub(1));
                self.out.apart.push((shifted, nested_text));
            }
            self.skip(content);
        } else if name == b"xmp" {
            let content = self.content_until_end_tag(name);
            self.take_text(content);
        } else if ESCAPABLE_RAW_TEXT.contains(&name) {
            let content = self.content_until_end_tag(name);
            let text = self.rest().get(..content).unwrap_or_default();
            let decoded = decode(text, Context::Text);
            self.emit(&decoded);
            let breaks = newlines(text);
            self.line = self.line.saturating_add(breaks);
            self.pos = self.pos.saturating_add(text.len());
        } else if name == b"plaintext" {
            let len = self.rest().len();
            self.take_text(len);
        } else if name == b"template" {
            self.template_depth = self.template_depth.saturating_add(1);
            if self.inert.is_none() {
                self.inert = Some((self.line, Vec::new()));
            }
        }
    }

    /// The length of the content of a raw-text element called `name` that starts at `pos`: up to
    /// its end tag (`</name` in any case, then white space, `/` or `>`), or to the end.
    fn content_until_end_tag(&self, name: &[u8]) -> usize {
        let rest = self.rest();
        let mut from = 0usize;
        while let Some(at) = rest.get(from..).and_then(|tail| find(tail, b"</")) {
            let start = from.saturating_add(at);
            let after = start.saturating_add(2);
            let candidate = rest.get(after..after.saturating_add(name.len()));
            let next = rest.get(after.saturating_add(name.len())).copied();
            let ends = next.is_none_or(|byte| is_space(byte) || matches!(byte, b'/' | b'>'));
            if candidate.is_some_and(|candidate| candidate.eq_ignore_ascii_case(name)) && ends {
                return start;
            }
            from = after;
        }
        rest.len()
    }
}

/// A tag as the tokenizer reads it.
#[derive(Debug)]
struct ParsedTag {
    /// The tag name in lower case.
    name: Vec<u8>,
    /// Byte ranges of the attribute values, relative to the tag's `<`.
    values: Vec<(usize, usize)>,
    self_closing: bool,
    /// Bytes from `<` through `>` (or to the end of the page).
    len: usize,
}

/// Parses the tag at the start of `rest` (which starts with `<` or `</` and a letter) through its
/// `>`, as HTML's tag, attribute name and attribute value states do.
fn parse_tag(rest: &[u8], kind: TagKind) -> ParsedTag {
    let at = |index: usize| rest.get(index).copied();
    let mut index: usize = if kind == TagKind::End { 2 } else { 1 };
    let name_start = index;
    while at(index).is_some_and(|byte| !is_space(byte) && !matches!(byte, b'/' | b'>')) {
        index = index.saturating_add(1);
    }
    let name = rest
        .get(name_start..index)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut values = Vec::new();
    let mut self_closing = false;
    loop {
        // Before an attribute name.
        while let Some(byte) = at(index).filter(|&byte| is_space(byte) || byte == b'/') {
            self_closing = byte == b'/' && at(index.saturating_add(1)) == Some(b'>');
            index = index.saturating_add(1);
        }
        match at(index) {
            None => break,
            Some(b'>') => {
                index = index.saturating_add(1);
                break;
            }
            Some(_) => {}
        }
        self_closing = false;
        // An attribute name; its first character may be `=`.
        index = index.saturating_add(1);
        while at(index).is_some_and(|byte| !is_space(byte) && !matches!(byte, b'/' | b'>' | b'=')) {
            index = index.saturating_add(1);
        }
        while at(index).is_some_and(is_space) {
            index = index.saturating_add(1);
        }
        if at(index) != Some(b'=') {
            continue;
        }
        index = index.saturating_add(1);
        while at(index).is_some_and(is_space) {
            index = index.saturating_add(1);
        }
        match at(index) {
            Some(quote @ (b'"' | b'\'')) => {
                let start = index.saturating_add(1);
                let stop = rest
                    .get(start..)
                    .and_then(|tail| tail.iter().position(|&byte| byte == quote))
                    .map_or(rest.len(), |len| start.saturating_add(len));
                values.push((start, stop));
                index = stop.saturating_add(1).min(rest.len());
            }
            Some(b'>') => {
                index = index.saturating_add(1);
                break;
            }
            None => break,
            Some(_) => {
                let start = index;
                while at(index).is_some_and(|byte| !is_space(byte) && byte != b'>') {
                    index = index.saturating_add(1);
                }
                values.push((start, index));
            }
        }
    }
    ParsedTag {
        name,
        values,
        self_closing,
        len: index.min(rest.len()),
    }
}

/// `text` with every character reference decoded, as HTML decodes it in `context`.
fn decode(text: &[u8], context: Context) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut index = 0usize;
    while let Some(rest) = text.get(index..).filter(|rest| !rest.is_empty()) {
        if rest.first() == Some(&b'&')
            && let Some((decoded, len)) = reference(rest, context)
        {
            out.extend_from_slice(&decoded);
            index = index.saturating_add(len);
        } else {
            out.extend(rest.first());
            index = index.saturating_add(1);
        }
    }
    out
}

/// The text the character reference at the start of `rest` (which starts with `&`) stands for,
/// in UTF-8, and its length; `None` when the `&` starts no reference. A reference never yields a
/// line break (a decoded one becomes a space), so the lines of the page hold.
fn reference(rest: &[u8], context: Context) -> Option<(Vec<u8>, usize)> {
    let body = rest.strip_prefix(b"&")?;
    let (decoded, len) = if let Some(number) = body.strip_prefix(b"#") {
        numeric(number).map(|(character, len)| (String::from(character), len.saturating_add(2)))?
    } else {
        named(body, context).map(|(text, len)| (String::from(text), len.saturating_add(1)))?
    };
    let decoded = decoded.replace(['\n', '\r'], " ");
    Some((decoded.into_bytes(), len))
}

/// A numeric reference after `&#`: `x` or `X` and hex digits, or decimal digits, and an optional
/// `;`; the character and the length after `&#`.
fn numeric(body: &[u8]) -> Option<(char, usize)> {
    let (radix, digits_at) = match body.first() {
        Some(b'x' | b'X') => (16, 1usize),
        _ => (10, 0usize),
    };
    let digits = body
        .get(digits_at..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| char::from(byte).is_digit(radix))
        .count();
    if digits == 0 {
        return None;
    }
    let value = body
        .get(digits_at..digits_at.saturating_add(digits))
        .unwrap_or_default()
        .iter()
        .filter_map(|&byte| char::from(byte).to_digit(radix))
        .fold(0u32, |value, digit| {
            value.saturating_mul(radix).saturating_add(digit)
        });
    let mut len = digits_at.saturating_add(digits);
    if body.get(len) == Some(&b';') {
        len = len.saturating_add(1);
    }
    Some((numeric_character(value), len))
}

/// The character HTML gives the numeric reference `value`.
fn numeric_character(value: u32) -> char {
    /// windows-1252 for 0x80 to 0x9F; the five it leaves undefined stay as they are.
    const C1: [u32; 32] = [
        0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0x8D, 0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013,
        0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
    ];
    let mapped = value
        .checked_sub(0x80)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| C1.get(offset))
        .copied()
        .unwrap_or(value);
    if mapped == 0 {
        return char::REPLACEMENT_CHARACTER;
    }
    char::from_u32(mapped).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The longest named reference at the start of `body` (after `&`): its text and length.
fn named(body: &[u8], context: Context) -> Option<(&'static str, usize)> {
    let word = body
        .iter()
        .take(entities::LONGEST)
        .take_while(|byte| byte.is_ascii_alphanumeric())
        .count();
    let with_semicolon = usize::from(body.get(word) == Some(&b';'));
    let longest = word.saturating_add(with_semicolon).min(entities::LONGEST);
    let (text, len) = (1..=longest)
        .rev()
        .find_map(|len| entities::lookup(body.get(..len)?).map(|text| (text, len)))?;
    let terminated = body.get(len.saturating_sub(1)) == Some(&b';');
    let next = body.get(len).copied();
    // In an attribute value, a legacy name before `=` or a letter or digit is plain text.
    let literal = context == Context::Attribute
        && !terminated
        && next.is_some_and(|byte| byte == b'=' || byte.is_ascii_alphanumeric());
    (!literal).then_some((text, len))
}

/// Whether a browser draws nothing for `character`: Unicode's default-ignorable code points.
const fn invisible(character: char) -> bool {
    matches!(
        character,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Text as it is drawn: invisible characters dropped, every white space but a line break a plain
/// space, line breaks kept.
fn rendered(text: &[u8]) -> Vec<u8> {
    let mut out = String::with_capacity(text.len());
    for character in String::from_utf8_lossy(text).chars() {
        if invisible(character) {
            continue;
        }
        out.push(if character != '\n' && character.is_whitespace() {
            ' '
        } else {
            character
        });
    }
    out.into_bytes()
}

/// The line breaks in `text`.
fn newlines(text: &[u8]) -> usize {
    text.iter().fold(0usize, |count, &byte| {
        count.saturating_add(usize::from(byte == b'\n'))
    })
}

/// The offset of the first `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{Context, PageText, decode, entities, numeric_character, page_text};

    fn text(page: &PageText) -> String {
        String::from_utf8_lossy(&page.visible).into_owned()
    }

    fn apart(page: &PageText) -> Vec<(usize, String)> {
        page.apart
            .iter()
            .map(|(line, text)| (*line, String::from_utf8_lossy(text).into_owned()))
            .collect()
    }

    #[test]
    fn html_text_table_is_the_whole_html5_list() {
        assert_eq!(entities::NAMED.len(), 2231, "every WHATWG name");
        let legacy = entities::NAMED
            .iter()
            .filter(|(name, _)| !name.ends_with(';'))
            .count();
        assert_eq!(legacy, 106, "the names HTML also reads without `;`");
        assert!(
            entities::NAMED.windows(2).all(|pair| match pair {
                [(a, _), (b, _)] => a < b,
                _ => false,
            }),
            "sorted and unique, so lookup can search it"
        );
        let longest = entities::NAMED
            .iter()
            .map(|(name, _)| name.len())
            .max()
            .unwrap_or_default();
        assert_eq!(longest, entities::LONGEST, "the longest name");
        for (name, expected) in [
            ("amp;", "&"),
            ("amp", "&"),
            ("lowbar;", "_"),
            ("NegativeVeryThinSpace;", "\u{200b}"),
            ("InvisibleTimes;", "\u{2062}"),
            ("fjlig;", "fj"),
            ("NotNestedLessLess;", "\u{2aa1}\u{338}"),
            ("CounterClockwiseContourIntegral;", "\u{2233}"),
        ] {
            assert_eq!(entities::lookup(name.as_bytes()), Some(expected), "{name}");
        }
        assert_eq!(entities::lookup(b"lowbar"), None, "no legacy form");
    }

    #[test]
    fn html_text_decodes_references_as_html_does() {
        let decoded = |input: &str, context| String::from_utf8(decode(input.as_bytes(), context));
        for (input, expected) in [
            ("&#50;&#x41;&#X61;", "2Aa"),
            // A numeric reference needs no `;`, and stops at the first non-digit.
            ("&#50a&#x32g&#0050", "2a2g2"),
            ("&lowbar;&UnderBar;&comma;&quot;&apos;&plus;", "__,\"'+"),
            // Longest match; a legacy name needs no `;` in text.
            ("&notit; &amp &ampx", "\u{ac}it; & &x"),
            (
                "&#0;&#xD800;&#x110000;&#99999999999;",
                "\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
            ),
            ("&#x80;&#x9F;&#x81;", "\u{20ac}\u{178}\u{81}"),
            // A decoded line break is a space, so the page's lines hold.
            ("a&#10;b&NewLine;c", "a b c"),
            ("&unknown; &# &#x; & ;", "&unknown; &# &#x; & ;"),
        ] {
            assert_eq!(
                decoded(input, Context::Text).as_deref(),
                Ok(expected),
                "{input}"
            );
        }
        // In an attribute value a legacy name before `=` or a letter or digit stays text.
        assert_eq!(
            decoded("?a=1&amp=2&ampx&amp;y&amp-", Context::Attribute).as_deref(),
            Ok("?a=1&amp=2&ampx&y&-")
        );
        assert_eq!(numeric_character(0x41), 'A');
    }

    #[test]
    fn html_text_removes_markup_of_any_length() {
        let class = "x".repeat(200);
        let page = page_text(
            format!(
                "<p>abcd<span class=\"{class}\" title='a > b\nc'>ef01</span>\
                 <!-- a < b -->77<!---->88<!-->99<?pi?>aa<!doctype html>bb</>cc</ 3>dd<3 ee</p>"
            )
            .as_bytes(),
        );
        assert_eq!(text(&page), "abcd\nef01778899aabbccdd<3 ee");
        assert_eq!(
            apart(&page),
            [(1, class), (1, String::from("a > b\nc"))],
            "attribute values are read apart, at their line"
        );
    }

    #[test]
    fn html_text_reads_unrendered_content_apart() {
        let page = page_text(
            b"<p>abcd<script>let a = '</p>';\n</SCRIPT >ef01<style>p{}</style>77\
              <template><b>in</b>\nert</template>88<noscript>no</noscript>99\
              <![CDATA[cd]]><title>t&amp;t</title><textarea><b>x</b></textarea>\
              <xmp><i>&amp;</i></xmp></p>",
        );
        // Script and style are not shown (the byte scan reads them); title and textarea are,
        // references decoded and tags as text; xmp is shown as written.
        assert_eq!(text(&page), "abcd\nef0177\n8899t&t<b>x</b><i>&amp;</i>");
        assert_eq!(
            apart(&page),
            [(2, String::from("in\nert")), (3, String::from("no"))]
        );
    }

    #[test]
    fn html_text_reads_cdata_and_self_closing_tags_as_html_does() {
        // In HTML a CDATA section is a bogus comment up to the first `>`, and the rest is shown.
        assert_eq!(text(&page_text(b"head<![CDATA[>tail]]>")), "headtail]]>");
        assert_eq!(text(&page_text(b"a<![CDATA[x]]>b")), "ab");
        // In SVG or MathML it is text.
        assert_eq!(
            text(&page_text(
                b"<svg><text>abcd<![CDATA[ef01]]></text></svg>77<![CDATA[x]]>88"
            )),
            "abcdef017788"
        );
        // HTML ignores `/>` on an element with content: the script still runs to its end tag.
        assert_eq!(text(&page_text(b"head<script/>x</script>tail")), "headtail");
        assert_eq!(text(&page_text(b"a<title/>t&amp;</title>b")), "at&b");
        // A foreign element honours it, and `<svg/>` opens nothing.
        assert_eq!(text(&page_text(b"<svg><script/>x</svg>y<svg/>z")), "xyz");
        assert_eq!(text(&page_text(b"<svg/><script>s</script>t")), "t");
    }

    #[test]
    fn html_text_drops_invisible_characters_and_keeps_lines() {
        let page = page_text(
            "a\u{200b}b&ZeroWidthSpace;c&shy;d&InvisibleTimes;e&#x2063;f\u{feff}g\u{e0041}h\n\
             i&nbsp;j\u{3000}k\r\nl"
                .as_bytes(),
        );
        assert_eq!(text(&page), "abcdefgh\ni j k \nl");
    }
}
