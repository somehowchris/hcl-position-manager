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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "owned PageText API retained for docs/tests alongside streaming scan_page_text"
    )
)]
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
    #[inline]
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

const fn noop_apart(_line: usize, _bytes: &[u8], _hint: ApartEscapeHint) {}

/// Reads `html` as a browser shows it; see the module documentation.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "owned PageText API retained for docs/tests alongside streaming scan_page_text"
    )
)]
pub(crate) fn page_text(html: &[u8]) -> PageText {
    let mut apart = Vec::new();
    let mut noop = noop_apart;
    let visible = run_tokenizer(
        html,
        1,
        ApartSink::Collect(&mut apart),
        &mut noop,
        &mut Vec::new(),
    );
    PageText { visible, apart }
}

/// Hint indicating whether an `apart` slice emitted by [`scan_page_text`] may contain an escape
/// starter (`&`, `\`, or `%`) that requires escape-cluster decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApartEscapeHint {
    /// Guaranteed free of `&`, `\`, and `%` bytes (escape-cluster scan can be skipped soundly).
    NoEscapeStarter,
    /// May contain `&`, `\`, or `%` bytes (caller must run escape-cluster scanning).
    MayContainEscape,
}

/// Streams `html` as a browser shows it without per-attribute heap allocations.
///
/// Attributes shorter than `min_apart_len` raw bytes are skipped before decoding (sound for
/// held-out scanning because every HTML character reference decodes to at most as many ASCII
/// bytes as its raw spelling). Every remaining attribute, `<template>`, and `<noscript>` block
/// is passed as a borrowed slice `(start_line, bytes, escape_hint)` to `on_apart`, and the
/// normalized rendered visible text is returned.
pub(crate) fn scan_page_text<F>(html: &[u8], min_apart_len: usize, on_apart: &mut F) -> Vec<u8>
where
    F: FnMut(usize, &[u8], ApartEscapeHint),
{
    let mut attr_scratch = Vec::new();
    run_tokenizer(
        html,
        1,
        ApartSink::Stream { min_apart_len },
        on_apart,
        &mut attr_scratch,
    )
}

enum ApartSink<'b> {
    Collect(&'b mut Vec<(usize, Vec<u8>)>),
    Stream { min_apart_len: usize },
}

impl ApartSink<'_> {
    const fn min_attr_len(&self) -> usize {
        match self {
            Self::Collect(_) => 0,
            Self::Stream { min_apart_len } => *min_apart_len,
        }
    }
}

fn run_tokenizer<F>(
    html: &[u8],
    base_line: usize,
    sink: ApartSink<'_>,
    on_apart: &mut F,
    attr_scratch: &mut Vec<u8>,
) -> Vec<u8>
where
    F: FnMut(usize, &[u8], ApartEscapeHint),
{
    let mut tokenizer = Tokenizer {
        html,
        pos: 0,
        line: base_line,
        visible: Vec::with_capacity((html.len() / 4).min(2 * 1024 * 1024)),
        sink,
        on_apart,
        attr_scratch,
        template_depth: 0,
        inert: None,
        foreign_depth: 0,
        tag_values: Vec::with_capacity(8),
    };
    tokenizer.run();
    let mut visible = tokenizer.visible;
    render_in_place(&mut visible);
    visible
}

struct Tokenizer<'a, 'b, F> {
    html: &'a [u8],
    pos: usize,
    /// The line of the page at `pos`.
    line: usize,
    visible: Vec<u8>,
    sink: ApartSink<'b>,
    on_apart: &'b mut F,
    attr_scratch: &'b mut Vec<u8>,
    /// Open `template` elements, whose content is inert.
    template_depth: usize,
    /// Open `svg` and `math` elements, whose content is foreign (XML-like) content.
    foreign_depth: usize,
    /// The text of the outermost open `template`, with the line it starts on.
    inert: Option<(usize, Vec<u8>)>,
    /// Reusable per-tag attribute value range buffer.
    tag_values: Vec<(usize, usize)>,
}

impl<'a, F> Tokenizer<'a, '_, F>
where
    F: FnMut(usize, &[u8], ApartEscapeHint),
{
    fn rest(&self) -> &'a [u8] {
        self.html.get(self.pos..).unwrap_or_default()
    }

    /// Advances `pos` by `len` bytes that are not text, pushing `breaks` pre-counted line breaks.
    fn advance_skipped(&mut self, len: usize, breaks: usize) {
        self.pos = self.pos.saturating_add(len);
        if breaks > 0 {
            self.line = self.line.saturating_add(breaks);
            self.visible
                .resize(self.visible.len().saturating_add(breaks), b'\n');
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
    #[inline]
    fn emit_with_breaks(&mut self, text: &[u8], breaks: usize) {
        if let Some((_, inert)) = self.inert.as_mut() {
            inert.extend_from_slice(text);
            if breaks > 0 {
                self.visible
                    .resize(self.visible.len().saturating_add(breaks), b'\n');
            }
        } else {
            self.visible.extend_from_slice(text);
        }
    }

    fn emit(&mut self, text: &[u8]) {
        if let Some((_, inert)) = self.inert.as_mut() {
            inert.extend_from_slice(text);
            let breaks = newlines(text);
            if breaks > 0 {
                self.visible
                    .resize(self.visible.len().saturating_add(breaks), b'\n');
            }
        } else {
            self.visible.extend_from_slice(text);
        }
    }

    /// Emits the next `len` bytes as text with pre-counted `breaks` and moves past them.
    #[inline]
    fn take_text_with_breaks(&mut self, len: usize, breaks: usize) {
        let rest = self.rest();
        let text = rest.get(..len).unwrap_or(rest);
        self.emit_with_breaks(text, breaks);
        self.line = self.line.saturating_add(breaks);
        self.pos = self.pos.saturating_add(text.len());
    }

    /// Emits the next `len` bytes as text and moves past them.
    fn take_text(&mut self, len: usize) {
        let rest = self.rest();
        let text = rest.get(..len).unwrap_or(rest);
        let breaks = newlines(text);
        self.take_text_with_breaks(text.len(), breaks);
    }

    fn emit_rendered_apart_owned(&mut self, line: usize, mut text: Vec<u8>) {
        render_in_place(&mut text);
        if text.is_empty() {
            return;
        }
        match &mut self.sink {
            ApartSink::Collect(apart) => apart.push((line, text)),
            ApartSink::Stream { min_apart_len } => {
                if text.len() >= *min_apart_len {
                    (self.on_apart)(line, &text, ApartEscapeHint::MayContainEscape);
                }
            }
        }
    }

    fn emit_attr_value(&mut self, attr_line: usize, value: &[u8]) {
        let flags = scan_attr_flags(value);
        if !flags.needs_decode() && !flags.needs_render() {
            match &mut self.sink {
                ApartSink::Collect(apart) => apart.push((attr_line, value.to_vec())),
                ApartSink::Stream { min_apart_len } => {
                    if value.len() >= *min_apart_len {
                        let hint = if flags.has_escape_starter() {
                            ApartEscapeHint::MayContainEscape
                        } else {
                            ApartEscapeHint::NoEscapeStarter
                        };
                        (self.on_apart)(attr_line, value, hint);
                    }
                }
            }
            return;
        }
        self.attr_scratch.clear();
        if flags.needs_decode() {
            decode_into(value, Context::Attribute, self.attr_scratch);
        } else {
            self.attr_scratch.extend_from_slice(value);
        }
        render_in_place(self.attr_scratch);
        if self.attr_scratch.is_empty() {
            return;
        }
        match &mut self.sink {
            ApartSink::Collect(apart) => apart.push((attr_line, self.attr_scratch.clone())),
            ApartSink::Stream { min_apart_len } => {
                if self.attr_scratch.len() >= *min_apart_len {
                    (self.on_apart)(
                        attr_line,
                        self.attr_scratch.as_slice(),
                        ApartEscapeHint::MayContainEscape,
                    );
                }
            }
        }
    }

    fn run(&mut self) {
        while let Some(&byte) = self.html.get(self.pos) {
            match byte {
                b'<' => self.markup(),
                b'&' => {
                    let rest = self.rest();
                    if let Some((decoded, len)) = reference(rest, Context::Text) {
                        self.emit_with_breaks(decoded.as_bytes(), 0);
                        self.pos = self.pos.saturating_add(len);
                    } else {
                        self.take_text_with_breaks(1, 0);
                    }
                }
                _ => {
                    let rest = self.rest();
                    let (len, breaks) = find_lt_or_amp_counting_newlines(rest);
                    self.take_text_with_breaks(len, breaks);
                }
            }
        }
        if let Some((line, inert)) = self.inert.take() {
            self.emit_rendered_apart_owned(line, inert);
        }
    }

    /// Markup at a `<`: a tag, comment, CDATA section, bogus comment, or plain `<`.
    /// Dispatches on the second byte with single-pass SWAR fast paths for plain non-special start
    /// tags and plain closing tags (`</a>`, `</span>`, `</div>`, ...).
    fn markup(&mut self) {
        let rest = self.rest();
        match rest.get(1).copied() {
            Some(byte) if byte.is_ascii_alphabetic() => {
                // Fast path for non-special start tags (`<span>`, `<a>`, `<div>`, ...): scan tag
                // name, handle bare `<tag>` immediately, and when streaming (`min_attr_len > 0`)
                // parse single-line quoted attributes in one SWAR pass without allocating.
                let mut i = 2usize;
                while let Some(&b) = rest.get(i) {
                    if matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c) {
                        break;
                    }
                    i = i.saturating_add(1);
                }
                if SpecialTag::from_bytes(rest.get(1..i).unwrap_or_default()) == SpecialTag::Other {
                    match rest.get(i) {
                        Some(&b'>') => {
                            self.pos = self.pos.saturating_add(i).saturating_add(1);
                            return;
                        }
                        Some(&b) if b != b'\n' => {
                            let min_attr_len = self.sink.min_attr_len();
                            if min_attr_len > 0
                                && let Some(fast) = try_fast_other_start_tag(rest, i, min_attr_len)
                            {
                                let line = self.line;
                                for &(start, stop) in
                                    fast.long_attrs.get(..fast.long_count).unwrap_or_default()
                                {
                                    let value = rest.get(start..stop).unwrap_or_default();
                                    self.emit_attr_value(line, value);
                                }
                                self.pos = self.pos.saturating_add(fast.len);
                                return;
                            }
                        }
                        _ => {}
                    }
                }
                self.tag(TagKind::Start);
            }
            Some(b'/') => match rest.get(2) {
                Some(byte) if byte.is_ascii_alphabetic() => {
                    // Ultra-fast path for simple closing tags (`</a>`, `</span>`, `</div>`, ...):
                    // scan tag name up to `>`, bypassing `tag()`/`parse_tag()` when `SpecialTag::Other`
                    // (or when `foreign_depth == 0 && template_depth == 0`, since no foreign/template
                    // element is open to close!).
                    let mut i = 3usize;
                    while let Some(&b) = rest.get(i) {
                        if b == b'>' {
                            if self.foreign_depth == 0 && self.template_depth == 0 {
                                self.pos = self.pos.saturating_add(i).saturating_add(1);
                                return;
                            }
                            let tag = SpecialTag::from_bytes(rest.get(2..i).unwrap_or_default());
                            if tag == SpecialTag::Other {
                                self.pos = self.pos.saturating_add(i).saturating_add(1);
                                return;
                            }
                            break;
                        }
                        if is_space(b) || b == b'/' {
                            break;
                        }
                        i = i.saturating_add(1);
                    }
                    self.tag(TagKind::End);
                }
                Some(b'>') => self.advance_skipped(3, 0),
                _ => self.bogus_comment(),
            },
            Some(b'!') => {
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
                } else if self.foreign_depth > 0 && rest.starts_with(b"<![CDATA[") {
                    let body = rest.get(9..).unwrap_or_default();
                    let content = find(body, b"]]>").unwrap_or(body.len());
                    self.advance_skipped(9, 0);
                    self.take_text(content);
                    self.skip(3);
                } else {
                    self.bogus_comment();
                }
            }
            Some(b'?') => self.bogus_comment(),
            _ => self.take_text_with_breaks(1, 0),
        }
    }

    fn bogus_comment(&mut self) {
        let rest = self.rest();
        let len = find_byte_swar(rest, b'>').map_or(rest.len(), |at| at.saturating_add(1));
        self.skip(len);
    }

    /// A start or end tag at `pos`: its name, its attributes (their values are kept apart) and,
    /// for an element whose content is not markup, that content.
    fn tag(&mut self, kind: TagKind) {
        let rest = self.rest();
        let min_attr_len = self.sink.min_attr_len();
        self.tag_values.clear();
        let parsed = parse_tag(rest, kind, min_attr_len, &mut self.tag_values);
        let tag_bytes = rest.get(..parsed.len).unwrap_or(rest);
        let tag_breaks = if parsed.has_newline {
            newlines(tag_bytes)
        } else {
            0
        };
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
                self.emit_attr_value(attr_line, value);
            }
        }
        self.advance_skipped(tag_bytes.len(), tag_breaks);
        let tag = parsed.tag;
        if tag == SpecialTag::Other {
            return;
        }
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
                    self.emit_rendered_apart_owned(line, inert);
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
            self.handle_noscript();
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

    /// Tokenizes `<noscript>` content recursively as HTML (matching browsers with scripting off).
    fn handle_noscript(&mut self) {
        let content = self.content_until_end_tag(b"noscript");
        let raw = self.rest().get(..content).unwrap_or_default();
        let base_line = self.line;
        match &mut self.sink {
            ApartSink::Collect(apart) => {
                let mut nested_apart = Vec::new();
                let nested_visible = run_tokenizer(
                    raw,
                    1,
                    ApartSink::Collect(&mut nested_apart),
                    self.on_apart,
                    self.attr_scratch,
                );
                if !nested_visible.is_empty() {
                    apart.push((base_line, nested_visible));
                }
                for (nested_line, nested_text) in nested_apart {
                    let shifted = base_line.saturating_add(nested_line.saturating_sub(1));
                    apart.push((shifted, nested_text));
                }
            }
            ApartSink::Stream { min_apart_len } => {
                let min_len = *min_apart_len;
                let nested_visible = run_tokenizer(
                    raw,
                    base_line,
                    ApartSink::Stream {
                        min_apart_len: min_len,
                    },
                    self.on_apart,
                    self.attr_scratch,
                );
                if nested_visible.len() >= min_len {
                    (self.on_apart)(
                        base_line,
                        &nested_visible,
                        ApartEscapeHint::MayContainEscape,
                    );
                }
            }
        }
        self.skip(content);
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
    has_newline: bool,
    /// Bytes from `<` through `>` (or to the end of the page).
    len: usize,
}

#[inline]
fn skip_tag_spaces(rest: &[u8], mut index: usize, has_newline: &mut bool) -> usize {
    while let Some(&byte) = rest.get(index) {
        if !is_space(byte) {
            break;
        }
        if byte == b'\n' {
            *has_newline = true;
        }
        index = index.saturating_add(1);
    }
    index
}

/// Parses the tag at the start of `rest` (which starts with `<` or `</` and a letter) through its
/// `>`, appending attribute value byte ranges of length `>= min_attr_len` to `values`.
fn parse_tag(
    rest: &[u8],
    kind: TagKind,
    min_attr_len: usize,
    values: &mut Vec<(usize, usize)>,
) -> ParsedTag {
    let mut index: usize = if kind == TagKind::End { 2 } else { 1 };
    let name_start = index;
    let mut has_newline = false;
    while let Some(&byte) = rest.get(index) {
        if matches!(byte, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c) {
            break;
        }
        index = index.saturating_add(1);
    }
    let tag = SpecialTag::from_bytes(rest.get(name_start..index).unwrap_or_default());
    // Instant fast-path for standard closing tags (`</span>`, `</a>`, `</div>`) and bare start
    // tags (`<p>`, `<div>`, `<code>`) without attributes.
    if rest.get(index) == Some(&b'>') {
        return ParsedTag {
            tag,
            self_closing: false,
            has_newline: false,
            len: index.saturating_add(1),
        };
    }

    let mut self_closing = false;
    loop {
        // Before an attribute name.
        while let Some(&byte) = rest.get(index) {
            if !is_space(byte) && byte != b'/' {
                break;
            }
            if byte == b'\n' {
                has_newline = true;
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
        while let Some(&byte) = rest.get(index) {
            if matches!(
                byte,
                b'=' | b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c
            ) {
                break;
            }
            index = index.saturating_add(1);
        }
        index = skip_tag_spaces(rest, index, &mut has_newline);
        if rest.get(index) != Some(&b'=') {
            continue;
        }
        index = skip_tag_spaces(rest, index.saturating_add(1), &mut has_newline);
        match rest.get(index).copied() {
            Some(quote @ (b'"' | b'\'')) => {
                let start = index.saturating_add(1);
                let tail = rest.get(start..).unwrap_or_default();
                let (rel_stop, val_nl) = find_byte_or_nl_swar(tail, quote);
                if val_nl {
                    has_newline = true;
                }
                let stop = start.saturating_add(rel_stop);
                if stop.saturating_sub(start) >= min_attr_len {
                    values.push((start, stop));
                }
                index = stop.saturating_add(1).min(rest.len());
            }
            Some(b'>') => {
                index = index.saturating_add(1);
                break;
            }
            None => break,
            Some(_) => {
                let start = index;
                while let Some(&byte) = rest.get(index) {
                    if is_space(byte) || byte == b'>' {
                        break;
                    }
                    index = index.saturating_add(1);
                }
                if index.saturating_sub(start) >= min_attr_len {
                    values.push((start, index));
                }
            }
        }
    }
    ParsedTag {
        tag,
        self_closing,
        has_newline,
        len: index.min(rest.len()),
    }
}

#[derive(Clone, Copy)]
struct AttrFlags(u8);

impl AttrFlags {
    const NEEDS_DECODE: u8 = 1 << 0;
    const NEEDS_RENDER: u8 = 1 << 1;
    const HAS_ESCAPE_STARTER: u8 = 1 << 2;

    const fn needs_decode(self) -> bool {
        (self.0 & Self::NEEDS_DECODE) != 0
    }

    const fn needs_render(self) -> bool {
        (self.0 & Self::NEEDS_RENDER) != 0
    }

    const fn has_escape_starter(self) -> bool {
        (self.0 & Self::HAS_ESCAPE_STARTER) != 0
    }
}

/// Single-pass safe 8-byte SWAR scan classifying an attribute value for entity decoding,
/// whitespace/UTF-8 rendering, and held-out escape-starter presence (`&`, `\`, `%`).
fn scan_attr_flags(value: &[u8]) -> AttrFlags {
    let mut bits = 0u8;

    let (chunks, rem) = value.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let amp = swar_has_zero_byte(word ^ SWAR_AMP);
        let bslash = swar_has_zero_byte(word ^ SWAR_BSLASH);
        let pct = swar_has_zero_byte(word ^ SWAR_PCT);
        let ws = swar_ascii_norm_ws_mask(word);
        let non_ascii = word & SWAR_HI;
        if amp != 0 {
            bits |= AttrFlags::NEEDS_DECODE | AttrFlags::HAS_ESCAPE_STARTER;
        }
        if (bslash | pct) != 0 {
            bits |= AttrFlags::HAS_ESCAPE_STARTER;
        }
        if (ws | non_ascii) != 0 {
            bits |= AttrFlags::NEEDS_RENDER;
        }
    }
    for &b in rem {
        if b == b'&' {
            bits |= AttrFlags::NEEDS_DECODE | AttrFlags::HAS_ESCAPE_STARTER;
        } else if matches!(b, b'\\' | b'%') {
            bits |= AttrFlags::HAS_ESCAPE_STARTER;
        }
        if b >= 0x80 || matches!(b, b'\t' | 0x0b | 0x0c | b'\r') {
            bits |= AttrFlags::NEEDS_RENDER;
        }
    }

    AttrFlags(bits)
}

/// Decodes every character reference in `text` into `out` (appending to `out`).
fn decode_into(text: &[u8], context: Context, out: &mut Vec<u8>) {
    out.reserve(text.len());
    let mut index = 0usize;
    while let Some(rest) = text.get(index..).filter(|rest| !rest.is_empty()) {
        if let Some(amp_rel) = find_byte_swar(rest, b'&') {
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
}

/// `text` with every character reference decoded, as HTML decodes it in `context`.
fn decode(text: &[u8], context: Context) -> Vec<u8> {
    if find_byte_swar(text, b'&').is_none() {
        return text.to_vec();
    }
    let mut out = Vec::with_capacity(text.len());
    decode_into(text, context, &mut out);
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

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_MASK7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
const SWAR_LT: u64 = 0x3c3c_3c3c_3c3c_3c3c;
const SWAR_GT: u64 = 0x3e3e_3e3e_3e3e_3e3e;
const SWAR_EQ: u64 = 0x3d3d_3d3d_3d3d_3d3d;
const SWAR_AMP: u64 = 0x2626_2626_2626_2626;
const SWAR_BSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;
const SWAR_PCT: u64 = 0x2525_2525_2525_2525;
const SWAR_NL: u64 = 0x0a0a_0a0a_0a0a_0a0a;
const SWAR_TAB: u64 = 0x0909_0909_0909_0909;
const SWAR_VTAB: u64 = 0x0b0b_0b0b_0b0b_0b0b;
const SWAR_FF: u64 = 0x0c0c_0c0c_0c0c_0c0c;
const SWAR_CR: u64 = 0x0d0d_0d0d_0d0d_0d0d;

#[inline]
const fn swar_has_zero_byte(v: u64) -> u64 {
    v.wrapping_sub(SWAR_LO) & !v & SWAR_HI
}

#[inline]
const fn swar_ascii_norm_ws_mask(word: u64) -> u64 {
    swar_has_zero_byte(word ^ SWAR_TAB)
        | swar_has_zero_byte(word ^ SWAR_VTAB)
        | swar_has_zero_byte(word ^ SWAR_FF)
        | swar_has_zero_byte(word ^ SWAR_CR)
}

#[inline]
fn first_swar_lane_offset(mask: u64) -> usize {
    usize::from(u8::try_from(mask.trailing_zeros() >> 3).unwrap_or(0))
}

/// Safe 8-byte SWAR scan for the earliest `>`, `=`, or `\n` in `slice`.
#[inline]
fn find_gt_eq_nl_swar(slice: &[u8]) -> Option<(usize, u8)> {
    let (chunks, rem) = slice.as_chunks::<8>();
    let mut offset = 0usize;
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let hit = swar_has_zero_byte(word ^ SWAR_GT)
            | swar_has_zero_byte(word ^ SWAR_EQ)
            | swar_has_zero_byte(word ^ SWAR_NL);
        if hit != 0 {
            let lane = first_swar_lane_offset(hit);
            let byte = chunk.get(lane).copied()?;
            return Some((offset.saturating_add(lane), byte));
        }
        offset = offset.saturating_add(8);
    }
    for &b in rem {
        if matches!(b, b'>' | b'=' | b'\n') {
            return Some((offset, b));
        }
        offset = offset.saturating_add(1);
    }
    None
}

/// Single-pass HTML5-exact SWAR fast path for single-line `SpecialTag::Other` start tags with
/// quoted attributes when `min_attr_len > 0`.
///
/// Soundness invariant: at each loop iteration `cur` is strictly in "before attribute name" state
/// and zero `\n` bytes have been seen. Scanning forward for the earliest `{ '>', '=', '\n' }`:
/// - `'>'` ends the tag immediately (zero `'='` in `cur..pos` implies zero attribute values).
/// - `'='` preceded by a non-space, non-`'/'` byte guarantees `parse_tag` is inside an attribute
///   name and enters "after `=`"; if immediately followed by `"` or `'` whose matching closing
///   quote arrives on the same line, the attribute value is exact and `cur` returns to "before
///   attribute name" state.
/// - Any multiline tag, unquoted attribute, space around `'='`, `'='` starting an attribute name,
///   more than 8 long attributes, or EOF before `'>'` returns `None` so the caller falls back
///   cleanly to [`parse_tag`] with zero side effects.
struct FastOtherTag {
    len: usize,
    long_attrs: [(usize, usize); 8],
    long_count: usize,
}

#[inline]
fn try_fast_other_start_tag(
    rest: &[u8],
    after_name: usize,
    min_attr_len: usize,
) -> Option<FastOtherTag> {
    let mut cur = after_name;
    let mut long_attrs = [(0usize, 0usize); 8];
    let mut long_count = 0usize;

    loop {
        let tail = rest.get(cur..)?;
        let (rel, delim) = find_gt_eq_nl_swar(tail)?;
        let pos = cur.saturating_add(rel);
        match delim {
            b'>' => {
                return Some(FastOtherTag {
                    len: pos.saturating_add(1),
                    long_attrs,
                    long_count,
                });
            }
            b'=' => {
                if rel == 0 {
                    return None;
                }
                let prev = rest.get(pos.saturating_sub(1)).copied()?;
                if is_space(prev) || prev == b'/' {
                    return None;
                }
                let quote = rest.get(pos.saturating_add(1)).copied()?;
                if !matches!(quote, b'"' | b'\'') {
                    return None;
                }
                let val_start = pos.saturating_add(2);
                let val_tail = rest.get(val_start..)?;
                let (val_len, val_nl) = find_byte_or_nl_swar(val_tail, quote);
                if val_nl || val_len >= val_tail.len() {
                    return None;
                }
                let val_end = val_start.saturating_add(val_len);
                if val_len >= min_attr_len {
                    let slot = long_attrs.get_mut(long_count)?;
                    *slot = (val_start, val_end);
                    long_count = long_count.saturating_add(1);
                }
                cur = val_end.saturating_add(1);
            }
            _ => return None,
        }
    }
}

#[inline]
fn find_byte_swar(slice: &[u8], needle: u8) -> Option<usize> {
    let splat = u64::from_ne_bytes([needle; 8]);
    let (chunks, rem) = slice.as_chunks::<8>();
    let mut offset = 0usize;
    for chunk in chunks {
        let hit = swar_has_zero_byte(u64::from_le_bytes(*chunk) ^ splat);
        if hit != 0 {
            return Some(offset.saturating_add(first_swar_lane_offset(hit)));
        }
        offset = offset.saturating_add(8);
    }
    for &b in rem {
        if b == needle {
            return Some(offset);
        }
        offset = offset.saturating_add(1);
    }
    None
}

/// Scans `slice` in 8-byte SWAR chunks until the first `needle` byte (or EOF), returning
/// `(stop_offset, saw_newline_before_stop)`.
#[inline]
fn find_byte_or_nl_swar(slice: &[u8], needle: u8) -> (usize, bool) {
    let splat = u64::from_ne_bytes([needle; 8]);
    let (chunks, rem) = slice.as_chunks::<8>();
    let mut offset = 0usize;
    let mut saw_nl = false;
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let hit = swar_has_zero_byte(word ^ splat);
        if hit != 0 {
            let lane = first_swar_lane_offset(hit);
            if !saw_nl
                && swar_has_zero_byte(word ^ SWAR_NL) != 0
                && chunk.get(..lane).is_some_and(|pre| pre.contains(&b'\n'))
            {
                saw_nl = true;
            }
            return (offset.saturating_add(lane), saw_nl);
        }
        if !saw_nl && swar_has_zero_byte(word ^ SWAR_NL) != 0 {
            saw_nl = true;
        }
        offset = offset.saturating_add(8);
    }
    for &b in rem {
        if b == needle {
            return (offset, saw_nl);
        }
        if b == b'\n' {
            saw_nl = true;
        }
        offset = offset.saturating_add(1);
    }
    (slice.len(), saw_nl)
}

/// Single-pass 8-byte SWAR scan finding the offset of the earliest `<` or `&` in `slice` while
/// counting `\n` bytes strictly before that offset.
#[inline]
fn find_lt_or_amp_counting_newlines(slice: &[u8]) -> (usize, usize) {
    let (chunks, rem) = slice.as_chunks::<8>();
    let mut offset = 0usize;
    let mut nl_count = 0usize;
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let hit = swar_has_zero_byte(word ^ SWAR_LT) | swar_has_zero_byte(word ^ SWAR_AMP);
        if hit != 0 {
            let lane = first_swar_lane_offset(hit);
            if swar_has_zero_byte(word ^ SWAR_NL) != 0
                && let Some(pre) = chunk.get(..lane)
            {
                for &b in pre {
                    if b == b'\n' {
                        nl_count = nl_count.saturating_add(1);
                    }
                }
            }
            return (offset.saturating_add(lane), nl_count);
        }
        let x = word ^ SWAR_NL;
        let eq = ((!x & SWAR_MASK7).wrapping_add(SWAR_LO) & !x) & SWAR_HI;
        nl_count = nl_count.saturating_add(usize::try_from(eq.count_ones()).unwrap_or(0));
        offset = offset.saturating_add(8);
    }
    for &b in rem {
        if matches!(b, b'<' | b'&') {
            return (offset, nl_count);
        }
        if b == b'\n' {
            nl_count = nl_count.saturating_add(1);
        }
        offset = offset.saturating_add(1);
    }
    (slice.len(), nl_count)
}

/// Normalises ASCII whitespace (`\t`, `\x0b`, `\x0c`, `\r` -> `' '`) in place over `slice` using
/// 8-byte SWAR, returning `Some(offset)` of the first non-ASCII byte (`>= 0x80`) if any exists.
#[inline]
fn normalize_ascii_prefix_swar(slice: &mut [u8]) -> Option<usize> {
    let (chunks, rem) = slice.as_chunks_mut::<8>();
    let mut offset = 0usize;
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let non_ascii = word & SWAR_HI;
        if non_ascii != 0 {
            let lane = first_swar_lane_offset(non_ascii);
            if let Some(pre) = chunk.get_mut(..lane) {
                for b in pre {
                    if matches!(*b, b'\t' | 0x0b | 0x0c | b'\r') {
                        *b = b' ';
                    }
                }
            }
            return Some(offset.saturating_add(lane));
        }
        if swar_ascii_norm_ws_mask(word) != 0 {
            for b in chunk.iter_mut() {
                if matches!(*b, b'\t' | 0x0b | 0x0c | b'\r') {
                    *b = b' ';
                }
            }
        }
        offset = offset.saturating_add(8);
    }
    for b in rem {
        if *b >= 0x80 {
            return Some(offset);
        }
        if matches!(*b, b'\t' | 0x0b | 0x0c | b'\r') {
            *b = b' ';
        }
        offset = offset.saturating_add(1);
    }
    None
}

/// UTF-8 byte length for a valid leading non-ASCII byte (`>= 0x80`).
#[inline]
const fn utf8_non_ascii_len(lead: u8) -> usize {
    if lead < 0xE0 {
        2
    } else if lead < 0xF0 {
        3
    } else {
        4
    }
}

/// Normalises `buf` in place as a browser draws it: invisible characters dropped, every white
/// space but a line break a plain space, line breaks kept.
///
/// Both pure-ASCII buffers AND valid UTF-8 buffers containing sparse non-ASCII punctuation
/// (such as rustdoc's `—`, `§`, `→`, `▾`) run strictly in-place with zero heap allocations and
/// 8-byte SWAR over all ASCII spans. Malformed UTF-8 falls back cleanly to `from_utf8_lossy`
/// starting from the first non-ASCII byte.
fn render_in_place(buf: &mut Vec<u8>) {
    let Some(first_non_ascii) = normalize_ascii_prefix_swar(buf.as_mut_slice()) else {
        return;
    };

    // Single-pass in-place compaction for valid UTF-8 (every rendered character has output length
    // <= input length: 1 -> 1 for ASCII, 2..4 -> 0 for invisible, 2..4 -> 1 for Unicode
    // whitespace, 2..4 -> 2..4 otherwise). Avoids a separate full-buffer `from_utf8` pass; on the
    // rare malformed UTF-8 byte sequence we seamlessly switch to lossy decoding starting at `r`.
    let len = buf.len();
    let mut r = first_non_ascii;
    let mut w = first_non_ascii;
    while r < len {
        let Some(&lead) = buf.get(r) else {
            break;
        };
        if lead < 0x80 {
            let ascii_start = r;
            let ascii_len = buf.get_mut(ascii_start..len).map_or(0, |tail| {
                normalize_ascii_prefix_swar(tail).unwrap_or(tail.len())
            });
            let ascii_end = ascii_start.saturating_add(ascii_len);
            if w != ascii_start {
                buf.copy_within(ascii_start..ascii_end, w);
            }
            w = w.saturating_add(ascii_len);
            r = ascii_end;
            continue;
        }
        let ch_opt = if matches!(lead, 0xC2..=0xF4) {
            let ch_len = utf8_non_ascii_len(lead);
            r.checked_add(ch_len)
                .and_then(|end| buf.get(r..end))
                .and_then(|s| std::str::from_utf8(s).ok())
                .and_then(|s| s.chars().next())
                .map(|ch| (ch, r.saturating_add(ch_len)))
        } else {
            None
        };
        let Some((ch, ch_end)) = ch_opt else {
            // Rare malformed UTF-8 fallback: keep already-normalized `buf[..w]` verbatim and
            // lossy-decode only the remaining suffix `buf[r..]`.
            let mut out = Vec::with_capacity(w.saturating_add(len.saturating_sub(r)));
            out.extend_from_slice(buf.get(..w).unwrap_or_default());
            let suffix = buf.get(r..).unwrap_or_default();
            let mut utf8_tmp = [0u8; 4];
            for character in String::from_utf8_lossy(suffix).chars() {
                if invisible(character) {
                    continue;
                }
                if character != '\n' && character.is_whitespace() {
                    out.push(b' ');
                } else {
                    out.extend_from_slice(character.encode_utf8(&mut utf8_tmp).as_bytes());
                }
            }
            *buf = out;
            return;
        };
        if invisible(ch) {
            // Drop invisible scalar completely.
        } else if ch.is_whitespace() {
            if let Some(slot) = buf.get_mut(w) {
                *slot = b' ';
            }
            w = w.saturating_add(1);
        } else {
            if w != r {
                buf.copy_within(r..ch_end, w);
            }
            w = w.saturating_add(ch_end.saturating_sub(r));
        }
        r = ch_end;
    }
    buf.truncate(w);
}

/// The line breaks in `text`, counted 8 bytes at a time via borrow-free SWAR.
fn newlines(text: &[u8]) -> usize {
    let mut count = 0usize;
    let (chunks, rem) = text.as_chunks::<8>();
    for &arr in chunks {
        let x = u64::from_ne_bytes(arr) ^ SWAR_NL;
        let eq = ((!x & SWAR_MASK7).wrapping_add(SWAR_LO) & !x) & SWAR_HI;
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
        let rel = find_byte_swar(tail, first)?;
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

    #[test]
    fn html_text_swar_render_in_place_matches_reference_on_utf8_invisibles_and_malformed_bytes() {
        let reference = |raw: &[u8]| -> Vec<u8> {
            let mut out = String::with_capacity(raw.len());
            for character in String::from_utf8_lossy(raw).chars() {
                if super::invisible(character) {
                    continue;
                }
                out.push(if character != '\n' && character.is_whitespace() {
                    ' '
                } else {
                    character
                });
            }
            out.into_bytes()
        };

        let mut rustdoc_like = Vec::with_capacity(2048);
        rustdoc_like.extend_from_slice(b"fn foo(a: u64,\tb: u64) -> Result<(), E>\r\n");
        rustdoc_like.extend_from_slice("  // section § 4.2 — arrow → icon ▾\n".as_bytes());
        rustdoc_like.extend_from_slice(b"0123456789abcdef\x0b\x0c\t\r");
        rustdoc_like.extend_from_slice(
            b"a\xe2\x80\x8bb\xc2\xadc\xef\xbb\xbfd\xe3\x80\x80e\xc2\xa0f\xf3\xa0\x81\x81g\xf0\x9f\x9a\x80h",
        );
        rustdoc_like.extend_from_slice(b"trailing ascii chunk longer than 16 bytes\t\r\n");

        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"pure ascii\twith\r\ncontrol\x0b\x0cspaces".to_vec(),
            rustdoc_like,
            // Non-ASCII at every 0..=8 alignment offset relative to 8-byte SWAR chunks.
            b"\xc2\xa0abc\tdef".to_vec(),
            b"1\xc2\xa0abc\tdef".to_vec(),
            b"12\xe2\x80\x8babc\r\ndef".to_vec(),
            b"123\xe2\x80\x94abc\x0bdef".to_vec(),
            b"1234567\xef\xbb\xbf12345678\xe3\x80\x80end".to_vec(),
            // Malformed UTF-8 bytes before, after, and mixed with ASCII tabs/CR and valid UTF-8.
            b"prefix\t\xffmiddle\r\n\xe2\x80\x8b\xc3\x28suffix\t!".to_vec(),
            b"a\tb\xc2\xad\xc2\xa0\xff\t\x80c\xe2\x80\x8bd".to_vec(),
            b"valid\xc2\xa0prefix\xe2\x80".to_vec(),
            b"valid\xc2\xadprefix\xe2\x80A\ttail".to_vec(),
            vec![0x80, 0xFF, b'\t', b'\n', b'\r', 0xFE, b'x'],
        ];

        for raw in cases {
            let expected = reference(&raw);
            let mut actual = raw.clone();
            super::render_in_place(&mut actual);
            assert_eq!(actual, expected, "render_in_place mismatch on {raw:?}");
        }
    }

    #[test]
    fn html_text_streaming_scan_page_text_matches_page_text_and_entity_length_bound() {
        // Soundness proof for `min_apart_len`: every WHATWG named entity decodes to strictly
        // fewer or equal ASCII bytes than its raw `&name` spelling (e.g., `&nGt;` is 6 UTF-8
        // bytes of non-ASCII symbols = 0 ASCII bytes), so any raw attribute < 40 bytes can never
        // contain 40 ASCII hex digits or escape-decoded hex digits.
        for &(name, value) in &entities::NAMED {
            let raw_len = name.len().saturating_add(1); // leading '&'
            let ascii_len = value.bytes().filter(u8::is_ascii).count();
            assert!(
                ascii_len <= raw_len,
                "entity `&{name}` decoded ASCII len {ascii_len} exceeds raw len {raw_len}"
            );
        }

        // Verify `scan_page_text` produces identical visible text and identical `>= 40B` apart
        // records (including line numbers across multiline tags, `<template>`, and `<noscript>`).
        let long_plain = "a".repeat(48);
        let long_ent = format!("{}&amp;#50;{}", "b".repeat(20), "c".repeat(24));
        let html = format!(
            "<div class=\"short\" data-long=\"{long_plain}\"\n\
             data-ent=\"{long_ent}\">vis\u{200b}ible\u{a0}text</div>\n\
             <template><span title=\"x\">{}</span></template>\n\
             <noscript><p data-ns=\"{}\">\n{}</p></noscript>",
            "t".repeat(44),
            "n".repeat(42),
            "v".repeat(46),
        );
        let owned = page_text(html.as_bytes());
        let mut owned_filtered: Vec<(usize, Vec<u8>)> = owned
            .apart
            .into_iter()
            .filter(|(_, bytes)| bytes.len() >= 40)
            .collect();
        owned_filtered.sort();

        let mut streamed: Vec<(usize, Vec<u8>)> = Vec::new();
        let streamed_visible = super::scan_page_text(html.as_bytes(), 40, &mut |line, slice, _| {
            streamed.push((line, slice.to_vec()));
        });
        streamed.sort();

        assert_eq!(streamed_visible, owned.visible);
        assert_eq!(streamed, owned_filtered);
    }

    #[test]
    fn html_text_swar_start_and_end_tag_fast_paths_match_page_text_on_adversarial_tags() {
        let long_a = "a".repeat(44);
        let long_b = "b".repeat(45);
        let mut nine_long_attrs = String::new();
        for idx in 0..9 {
            let _ = std::fmt::Write::write_fmt(
                &mut nine_long_attrs,
                format_args!(" data-a{idx}=\"{}{idx}\"", "d".repeat(42)),
            );
        }

        let cases = [
            // Unquoted `"` and `b="` before a quoted `>` (must bail to exact `parse_tag`).
            format!(r#"<a x=a" b="c>d" data-long="{long_a}">tail</a>"#),
            format!(r#"<a x=a=b" c="d>e" data-long="{long_a}">tail</a>"#),
            // Attribute names starting with `=` or preceded by `/`, and `=` right after quote.
            format!(r#"<a ="val" data-long="{long_a}">v1</a>"#),
            format!(r#"<a/="val" data-long="{long_a}">v2</a>"#),
            format!(r#"<a foo="bar"= data-long="{long_a}">v3</a>"#),
            // No whitespace between closing quote and next attribute, boolean attrs, spaces around `=`.
            format!(r#"<a foo="bar"x="{long_a}" disabled data-b="{long_b}">v4</a>"#),
            format!(r#"<a foo = "bar" data-long = "{long_a}">v5</a>"#),
            // Quoted `>` inside double and single quotes.
            format!(r#"<a title="x>y" data-long="{long_a}" alt='p>q'>v6</a>"#),
            // Long attribute followed by unquoted bailout (must not emit duplicate).
            format!(r#"<a data-long="{long_a}" x=unquoted data-b="{long_b}">v7</a>"#),
            // >8 long attributes in one tag (overflows stack array -> fallback to `parse_tag`).
            format!("<div{nine_long_attrs}>v8</div>"),
            // Multiline start tags & closing tags with foreign/template elements open.
            format!("<div\nclass=\"x\" data-long=\"{long_a}\">v9</div>\n<a\r\n>v10</a>"),
            format!("<svg><a class=\"x\"/><g/></svg><template><span>{long_a}</span></template>"),
            // Truncated tag / unterminated quote at EOF.
            format!("<a data-long=\"{long_a}\" href=\"unterminated"),
        ];

        for html in &cases {
            let owned = page_text(html.as_bytes());
            let mut owned_filtered: Vec<(usize, Vec<u8>)> = owned
                .apart
                .into_iter()
                .filter(|(_, bytes)| bytes.len() >= 40)
                .collect();
            owned_filtered.sort();

            let mut streamed: Vec<(usize, Vec<u8>)> = Vec::new();
            let streamed_visible =
                super::scan_page_text(html.as_bytes(), 40, &mut |line, slice, _| {
                    streamed.push((line, slice.to_vec()));
                });
            streamed.sort();

            assert_eq!(
                streamed_visible, owned.visible,
                "visible mismatch on {html}"
            );
            assert_eq!(streamed, owned_filtered, "apart mismatch on {html}");
        }
    }
}
