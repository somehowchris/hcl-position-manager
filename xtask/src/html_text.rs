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

/// Special HTML/foreign elements whose content or nesting changes tokenizer state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpecialTag {
    Svg,
    Math,
    Template,
    Script,
    Style,
    Iframe,
    Noembed,
    Noframes,
    Noscript,
    Xmp,
    Title,
    Textarea,
    Plaintext,
    Other,
}

impl SpecialTag {
    const fn from_bytes(name: &[u8]) -> Self {
        match name.len() {
            3 => {
                if name.eq_ignore_ascii_case(b"svg") {
                    Self::Svg
                } else if name.eq_ignore_ascii_case(b"xmp") {
                    Self::Xmp
                } else {
                    Self::Other
                }
            }
            4 => {
                if name.eq_ignore_ascii_case(b"math") {
                    Self::Math
                } else {
                    Self::Other
                }
            }
            5 => {
                if name.eq_ignore_ascii_case(b"style") {
                    Self::Style
                } else if name.eq_ignore_ascii_case(b"title") {
                    Self::Title
                } else {
                    Self::Other
                }
            }
            6 => {
                if name.eq_ignore_ascii_case(b"script") {
                    Self::Script
                } else if name.eq_ignore_ascii_case(b"iframe") {
                    Self::Iframe
                } else {
                    Self::Other
                }
            }
            7 => {
                if name.eq_ignore_ascii_case(b"noembed") {
                    Self::Noembed
                } else {
                    Self::Other
                }
            }
            8 => {
                if name.eq_ignore_ascii_case(b"template") {
                    Self::Template
                } else if name.eq_ignore_ascii_case(b"noscript") {
                    Self::Noscript
                } else if name.eq_ignore_ascii_case(b"textarea") {
                    Self::Textarea
                } else if name.eq_ignore_ascii_case(b"noframes") {
                    Self::Noframes
                } else {
                    Self::Other
                }
            }
            9 => {
                if name.eq_ignore_ascii_case(b"plaintext") {
                    Self::Plaintext
                } else {
                    Self::Other
                }
            }
            _ => Self::Other,
        }
    }

    const fn is_foreign_root(self) -> bool {
        matches!(self, Self::Svg | Self::Math)
    }

    const fn unrendered_raw_name(self) -> Option<&'static [u8]> {
        match self {
            Self::Script => Some(b"script"),
            Self::Style => Some(b"style"),
            Self::Iframe => Some(b"iframe"),
            Self::Noembed => Some(b"noembed"),
            Self::Noframes => Some(b"noframes"),
            _ => None,
        }
    }

    const fn escapable_raw_name(self) -> Option<&'static [u8]> {
        match self {
            Self::Title => Some(b"title"),
            Self::Textarea => Some(b"textarea"),
            _ => None,
        }
    }
}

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

/// Stack-allocated UTF-8 payload for a decoded HTML character reference (1 or 2 scalars <= 8 bytes).
#[derive(Clone, Copy)]
struct DecodedRef {
    buf: [u8; 8],
    len: u8,
}

impl DecodedRef {
    fn from_char(ch: char) -> Self {
        if matches!(ch, '\n' | '\r') {
            return Self {
                buf: [b' ', 0, 0, 0, 0, 0, 0, 0],
                len: 1,
            };
        }
        let mut buf = [0u8; 8];
        let len = ch.encode_utf8(&mut buf).len();
        Self {
            buf,
            len: u8::try_from(len).unwrap_or(0),
        }
    }

    fn from_str(text: &str) -> Self {
        let mut buf = [0u8; 8];
        let mut len = 0usize;
        for &byte in text.as_bytes() {
            if let Some(slot) = buf.get_mut(len) {
                *slot = if matches!(byte, b'\n' | b'\r') {
                    b' '
                } else {
                    byte
                };
                len = len.saturating_add(1);
            }
        }
        Self {
            buf,
            len: u8::try_from(len).unwrap_or(0),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// Reads `html` as a browser shows it; see the module documentation.
pub(crate) fn page_text(html: &[u8]) -> PageText {
    let mut tokenizer = Tokenizer {
        html,
        pos: 0,
        line: 1,
        out: PageText {
            visible: Vec::with_capacity((html.len() / 16).min(65_536)),
            apart: Vec::new(),
        },
        template_depth: 0,
        inert: None,
        foreign_depth: 0,
        tag_values: Vec::with_capacity(8),
    };
    tokenizer.run();
    let mut page = tokenizer.out;
    render_in_place(&mut page.visible);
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
    /// Reusable per-tag attribute value range buffer.
    tag_values: Vec<(usize, usize)>,
}

impl<'a> Tokenizer<'a> {
    fn rest(&self) -> &'a [u8] {
        self.html.get(self.pos..).unwrap_or_default()
    }

    /// Advances `pos` by `len` bytes that are not text, pushing `breaks` pre-counted line breaks.
    fn advance_skipped(&mut self, len: usize, breaks: usize) {
        self.pos = self.pos.saturating_add(len);
        if breaks > 0 {
            self.line = self.line.saturating_add(breaks);
            self.out
                .visible
                .resize(self.out.visible.len().saturating_add(breaks), b'\n');
            if let Some((_, text)) = self.inert.as_mut() {
                text.resize(text.len().saturating_add(breaks), b'\n');
            }
        }
    }

    /// Moves past `len` bytes that are not text, keeping their line breaks.
    fn skip(&mut self, len: usize) {
        let rest = self.rest();
        let skipped = rest.get(..len).unwrap_or(rest);
        let breaks = newlines(skipped);
        self.advance_skipped(skipped.len(), breaks);
    }

    /// Text of the page, rendered unless it sits in a `template`. A line break always reaches the
    /// visible text, so its lines stay the page's lines.
    fn emit(&mut self, text: &[u8]) {
        if let Some((_, inert)) = self.inert.as_mut() {
            inert.extend_from_slice(text);
            let breaks = newlines(text);
            if breaks > 0 {
                self.out
                    .visible
                    .resize(self.out.visible.len().saturating_add(breaks), b'\n');
            }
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

    fn push_rendered_apart(&mut self, line: usize, mut text: Vec<u8>) {
        render_in_place(&mut text);
        if !text.is_empty() {
            self.out.apart.push((line, text));
        }
    }

    fn run(&mut self) {
        while let Some(&byte) = self.html.get(self.pos) {
            match byte {
                b'<' => self.markup(),
                b'&' => {
                    let rest = self.rest();
                    if let Some((decoded, len)) = reference(rest, Context::Text) {
                        self.emit(decoded.as_bytes());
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
        if let Some((line, inert)) = self.inert.take() {
            self.push_rendered_apart(line, inert);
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
                find_comment_end(body).map_or(rest.len(), |end| end.saturating_add(4))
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
        self.tag_values.clear();
        let parsed = parse_tag(rest, kind, &mut self.tag_values);
        let tag_bytes = rest.get(..parsed.len).unwrap_or(rest);
        let tag_breaks = newlines(tag_bytes);
        if !self.tag_values.is_empty() {
            let mut attr_line = self.line;
            let mut prev_off = 0usize;
            for idx in 0..self.tag_values.len() {
                let Some(&(start, stop)) = self.tag_values.get(idx) else {
                    break;
                };
                if tag_breaks > 0 {
                    attr_line = attr_line
                        .saturating_add(newlines(rest.get(prev_off..start).unwrap_or_default()));
                    prev_off = start;
                }
                if start >= stop {
                    continue;
                }
                let value = rest.get(start..stop).unwrap_or_default();
                let rendered = decode_and_render_attr(value);
                if !rendered.is_empty() {
                    self.out.apart.push((attr_line, rendered));
                }
            }
        }
        self.advance_skipped(tag_bytes.len(), tag_breaks);
        let tag = parsed.tag;
        let foreign_root = tag.is_foreign_root();
        if kind == TagKind::End {
            if foreign_root {
                self.foreign_depth = self.foreign_depth.saturating_sub(1);
            }
            if tag == SpecialTag::Template && self.template_depth > 0 {
                self.template_depth = self.template_depth.saturating_sub(1);
                if self.template_depth == 0
                    && let Some((line, inert)) = self.inert.take()
                {
                    self.push_rendered_apart(line, inert);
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
        if let Some(raw_name) = tag.unrendered_raw_name() {
            let content = self.content_until_end_tag(raw_name);
            self.skip(content);
        } else if foreign {
            // Foreign elements have no special content.
        } else if tag == SpecialTag::Noscript {
            let content = self.content_until_end_tag(b"noscript");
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
        } else if tag == SpecialTag::Xmp {
            let content = self.content_until_end_tag(b"xmp");
            self.take_text(content);
        } else if let Some(raw_name) = tag.escapable_raw_name() {
            let content = self.content_until_end_tag(raw_name);
            let text = self.rest().get(..content).unwrap_or_default();
            let decoded = decode(text, Context::Text);
            self.emit(&decoded);
            let breaks = newlines(text);
            self.line = self.line.saturating_add(breaks);
            self.pos = self.pos.saturating_add(text.len());
        } else if tag == SpecialTag::Plaintext {
            let len = self.rest().len();
            self.take_text(len);
        } else if tag == SpecialTag::Template {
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

/// A tag as the tokenizer reads it (stack-only; attribute value ranges live in the caller's
/// reusable buffer).
#[derive(Clone, Copy, Debug)]
struct ParsedTag {
    tag: SpecialTag,
    self_closing: bool,
    /// Bytes from `<` through `>` (or to the end of the page).
    len: usize,
}

/// Parses the tag at the start of `rest` (which starts with `<` or `</` and a letter) through its
/// `>`, appending attribute value byte ranges to `values`.
fn parse_tag(rest: &[u8], kind: TagKind, values: &mut Vec<(usize, usize)>) -> ParsedTag {
    let mut index: usize = if kind == TagKind::End { 2 } else { 1 };
    let name_start = index;
    if let Some(tail) = rest.get(name_start..) {
        let rel = tail
            .iter()
            .position(|&byte| is_space(byte) || matches!(byte, b'/' | b'>'))
            .unwrap_or(tail.len());
        index = name_start.saturating_add(rel);
    }
    let tag = SpecialTag::from_bytes(rest.get(name_start..index).unwrap_or_default());
    let mut self_closing = false;
    loop {
        // Before an attribute name.
        while let Some(&byte) = rest.get(index) {
            if !is_space(byte) && byte != b'/' {
                break;
            }
            self_closing = byte == b'/' && rest.get(index.saturating_add(1)) == Some(&b'>');
            index = index.saturating_add(1);
        }
        match rest.get(index) {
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
        if let Some(tail) = rest.get(index..) {
            let rel = tail
                .iter()
                .position(|&byte| is_space(byte) || matches!(byte, b'/' | b'>' | b'='))
                .unwrap_or(tail.len());
            index = index.saturating_add(rel);
        }
        while rest.get(index).is_some_and(|&byte| is_space(byte)) {
            index = index.saturating_add(1);
        }
        if rest.get(index) != Some(&b'=') {
            continue;
        }
        index = index.saturating_add(1);
        while rest.get(index).is_some_and(|&byte| is_space(byte)) {
            index = index.saturating_add(1);
        }
        match rest.get(index).copied() {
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
                if let Some(tail) = rest.get(start..) {
                    let rel = tail
                        .iter()
                        .position(|&byte| is_space(byte) || byte == b'>')
                        .unwrap_or(tail.len());
                    index = start.saturating_add(rel);
                }
                values.push((start, index));
            }
        }
    }
    ParsedTag {
        tag,
        self_closing,
        len: index.min(rest.len()),
    }
}

/// Decodes and normalises an attribute value in a single fast pass for common plain-ASCII values.
fn decode_and_render_attr(value: &[u8]) -> Vec<u8> {
    let has_special = value
        .iter()
        .any(|&b| b == b'&' || b >= 0x80 || matches!(b, b'\t' | 0x0b | 0x0c | b'\r'));
    if !has_special {
        return value.to_vec();
    }
    let mut out = if value.contains(&b'&') {
        decode(value, Context::Attribute)
    } else {
        value.to_vec()
    };
    render_in_place(&mut out);
    out
}

/// `text` with every character reference decoded, as HTML decodes it in `context`.
fn decode(text: &[u8], context: Context) -> Vec<u8> {
    if !text.contains(&b'&') {
        return text.to_vec();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut index = 0usize;
    while let Some(rest) = text.get(index..).filter(|rest| !rest.is_empty()) {
        if let Some(amp_rel) = rest.iter().position(|&b| b == b'&') {
            if amp_rel > 0 {
                out.extend_from_slice(rest.get(..amp_rel).unwrap_or_default());
                index = index.saturating_add(amp_rel);
                continue;
            }
            if let Some((decoded, len)) = reference(rest, context) {
                out.extend_from_slice(decoded.as_bytes());
                index = index.saturating_add(len);
            } else {
                out.push(b'&');
                index = index.saturating_add(1);
            }
        } else {
            out.extend_from_slice(rest);
            break;
        }
    }
    out
}

/// The text the character reference at the start of `rest` (which starts with `&`) stands for,
/// in UTF-8, and its length; `None` when the `&` starts no reference. A reference never yields a
/// line break (a decoded one becomes a space), so the lines of the page hold.
fn reference(rest: &[u8], context: Context) -> Option<(DecodedRef, usize)> {
    let body = rest.strip_prefix(b"&")?;
    if let Some(number) = body.strip_prefix(b"#") {
        let (character, len) = numeric(number)?;
        Some((DecodedRef::from_char(character), len.saturating_add(2)))
    } else {
        let (text, len) = named(body, context)?;
        Some((DecodedRef::from_str(text), len.saturating_add(1)))
    }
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
    if !body.first().is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    // Fast path for the most frequent semicolon-terminated HTML5 named references.
    if body.starts_with(b"amp;") {
        return Some(("&", 4));
    }
    if body.starts_with(b"lt;") {
        return Some(("<", 3));
    }
    if body.starts_with(b"gt;") {
        return Some((">", 3));
    }
    if body.starts_with(b"quot;") {
        return Some(("\"", 5));
    }
    if body.starts_with(b"apos;") {
        return Some(("'", 5));
    }
    if body.starts_with(b"nbsp;") {
        return Some(("\u{a0}", 5));
    }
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

/// Normalises `buf` in place as a browser draws it: invisible characters dropped, every white
/// space but a line break a plain space, line breaks kept. Pure-ASCII buffers perform zero
/// allocations.
fn render_in_place(buf: &mut Vec<u8>) {
    let mut non_ascii = false;
    for byte in buf.iter_mut() {
        if *byte >= 0x80 {
            non_ascii = true;
            break;
        }
        if matches!(*byte, b'\t' | 0x0b | 0x0c | b'\r') {
            *byte = b' ';
        }
    }
    if !non_ascii {
        return;
    }
    let mut out = String::with_capacity(buf.len());
    for character in String::from_utf8_lossy(buf).chars() {
        if invisible(character) {
            continue;
        }
        out.push(if character != '\n' && character.is_whitespace() {
            ' '
        } else {
            character
        });
    }
    *buf = out.into_bytes();
}

/// The line breaks in `text`, counted 8 bytes at a time via borrow-free SWAR.
fn newlines(text: &[u8]) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const NL: u64 = 0x0a0a_0a0a_0a0a_0a0a;
    const MASK7: u64 = 0x7f7f_7f7f_7f7f_7f7f;

    let mut count = 0usize;
    let (chunks, rem) = text.as_chunks::<8>();
    for &arr in chunks {
        let x = u64::from_ne_bytes(arr) ^ NL;
        let eq = ((!x & MASK7).wrapping_add(LO) & !x) & HI;
        count = count.saturating_add(usize::try_from(eq.count_ones()).unwrap_or(0));
    }
    for &byte in rem {
        if byte == b'\n' {
            count = count.saturating_add(1);
        }
    }
    count
}

/// The offset immediately past the earliest HTML5 comment closing delimiter (`-->` or `--!>`) in
/// `body`, scanned in a single linear pass so standard `-->` comments do not scan to EOF for
/// `--!>` (and vice versa).
fn find_comment_end(body: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = body.get(offset..).and_then(|tail| find(tail, b"--")) {
        let mut dash_end = offset.saturating_add(rel).saturating_add(2);
        while body.get(dash_end) == Some(&b'-') {
            dash_end = dash_end.saturating_add(1);
        }
        match body.get(dash_end) {
            Some(b'>') => return Some(dash_end.saturating_add(1)),
            Some(b'!') if body.get(dash_end.saturating_add(1)) == Some(&b'>') => {
                return Some(dash_end.saturating_add(2));
            }
            Some(_) => offset = dash_end,
            None => return None,
        }
    }
    None
}

/// The offset of the first `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest_needle) = needle.split_first()?;
    if haystack.len() < needle.len() {
        return None;
    }
    let last_start = haystack.len().saturating_sub(needle.len());
    let mut offset = 0usize;
    while offset <= last_start {
        let tail = haystack.get(offset..=last_start)?;
        let rel = tail.iter().position(|&b| b == first)?;
        let candidate = offset.saturating_add(rel);
        let after_first = candidate.saturating_add(1);
        if haystack
            .get(after_first..after_first.saturating_add(rest_needle.len()))
            .is_some_and(|slice| slice == rest_needle)
        {
            return Some(candidate);
        }
        offset = after_first;
    }
    None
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

    #[test]
    fn html_text_swar_newlines_and_stack_entities_have_exact_parity() {
        // Every WHATWG named entity must fit in DecodedRef's 8-byte stack buffer.
        for &(name, value) in &entities::NAMED {
            assert!(
                value.len() <= 8,
                "entity {name} UTF-8 len {} exceeds 8-byte DecodedRef",
                value.len()
            );
        }
        // Exhaustive SWAR borrow-free newline parity across tricky byte adjacency patterns.
        let patterns: &[&[u8]] = &[
            b"",
            b"\n",
            b"\n\x0b\n\x0b\n\x0b\n\x0b",
            b"\x0b\n\x09\n\x00\n\x8a\n",
            b"\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n",
            b"\x01\x0a\x0b\x0c\x7f\x80\x8a\xff\x0a\x0b\x0a",
        ];
        for pat in patterns {
            let expected = pat
                .iter()
                .fold(0usize, |acc, &b| acc + usize::from(b == b'\n'));
            assert_eq!(super::newlines(pat), expected, "pattern {pat:?}");
        }
        // Multi-line tags, empty/invisible-only attributes, and ASCII vertical tab normalization.
        let page = page_text(
            b"<div data-v=\"\" title=\"&ZeroWidthSpace;\" alt=\"a\tb\x0bc\x0cd\re\"\n\
              data-line=\"two\">x&amp;y&lt;z&gt;&quot;&apos;&nbsp;</div>",
        );
        assert_eq!(text(&page), "\nx&y<z>\"' ");
        assert_eq!(
            apart(&page),
            [(1, String::from("a b c d e")), (2, String::from("two")),],
            "empty and invisible-only attributes dropped; multi-line attribute line tracked"
        );
    }

    #[test]
    fn html_text_comment_end_matches_reference_exhaustively_and_handles_edge_cases() {
        const ALPHABET: [u8; 4] = *b"-!>a";

        let reference = |body: &[u8]| -> Option<usize> {
            [&b"-->"[..], b"--!>"]
                .iter()
                .filter_map(|end| super::find(body, end).map(|at| at.saturating_add(end.len())))
                .min()
        };

        // Exhaustive parity over all strings of length 0..=7 drawn from {b'-', b'!', b'>', b'a'}.
        let mut buf = Vec::with_capacity(7);
        for len in 0usize..=7 {
            let total = 4usize.pow(u32::try_from(len).unwrap_or(0));
            for mask in 0..total {
                buf.clear();
                let mut cur = mask;
                for _ in 0..len {
                    if let Some(&byte) = ALPHABET.get(cur & 3) {
                        buf.push(byte);
                    }
                    cur >>= 2;
                }
                assert_eq!(
                    super::find_comment_end(&buf),
                    reference(&buf),
                    "comment end mismatch for {:?}",
                    String::from_utf8_lossy(&buf)
                );
            }
        }

        // Direct HTML comment edge cases including `<!-->`, `<!--->`, `<!---!>`, `--!>`,
        // dash floods, multiline comments, UTF-8 inside comments, and unclosed comments.
        let page = page_text(
            concat!(
                "a<!-->b<!--->c<!---->d<!-- --!>e<!-- --!-->f<!-- --!--!>g",
                "<!-- line1\nline2 -->h<!---!>i<!-- \u{2014}\u{1f600} -->j<!-- unclosed"
            )
            .as_bytes(),
        );
        // `<!---!>` has body `-!>` (no `--`), so it consumes through the next `-->` after UTF-8!
        assert_eq!(text(&page), "abcdefg\nhj");

        // Adversarial dash-flood and React 19 hydration markers preserve exact line count & text.
        let mut html = Vec::new();
        html.extend_from_slice(b"start<!--");
        html.extend(std::iter::repeat_n(b'-', 4_096));
        html.extend_from_slice(b"!>mid<!-- -->end<!--$-->ok<!--/$-->");
        assert_eq!(text(&page_text(&html)), "startmidendok");
    }
}
