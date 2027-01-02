//! Asserts, over the Vocs build output, the guarantees that make the docs theme native. Vocs fails
//! silently on each of them: a missing `_root.css` yields no stylesheet and no error (`userStyles`
//! exports `undefined`); a renamed `showAskAi`, slot, token or `data-v-*` hook simply stops
//! matching; and a moved attribute or a renamed element un-styles a page without any warning.
//!
//! The theme is plain, unlayered CSS that wins because every rule of Vocs' main stylesheet sits in a
//! cascade layer. The contract checks that premise too: the stylesheets the pages link stay
//! layered (Vocs' generated code-group icons aside, which may only style code titles), their
//! important declarations, which beat any plain rule, match the audited list, and the installed
//! Vocs is the audited version.
//!
//! The checks read the Vocs output (`.html` pages, `assets/*.css`, `assets/*.js` and the search
//! index, never rustdoc) and a few files of the installed Vocs package: its `package.json`, and the
//! files that wire the `OutlineFooter` slot, which no built file proves. Neither is changed by
//! `docs assemble`, so it runs them before it changes anything.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// Cap worker threads to bound scheduler overhead on high-core hosts.
const MAX_WORKERS: usize = 16;

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline]
const fn swar_eq_mask(word: u64, byte: u8) -> u64 {
    let x = word ^ u64::from_le_bytes([byte; 8]);
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
fn first_lane(mask: u64) -> usize {
    usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0)
}

#[inline]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let (chunks, tail) = haystack.as_chunks::<16>();
    for (
        ci,
        &[
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ],
    ) in chunks.iter().enumerate()
    {
        let m0 = swar_eq_mask(u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]), needle);
        if m0 != 0 {
            return Some(ci.saturating_mul(16).saturating_add(first_lane(m0)));
        }
        let m1 = swar_eq_mask(
            u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
            needle,
        );
        if m1 != 0 {
            return Some(
                ci.saturating_mul(16)
                    .saturating_add(8)
                    .saturating_add(first_lane(m1)),
            );
        }
    }
    let base = chunks.len().saturating_mul(16);
    tail.iter()
        .position(|&byte| byte == needle)
        .map(|j| base.saturating_add(j))
}

#[inline]
fn find_byte_swar_8(haystack: &[u8], needle: u8) -> Option<usize> {
    let (chunks, tail) = haystack.as_chunks::<8>();
    for (ci, &arr) in chunks.iter().enumerate() {
        let m = swar_eq_mask(u64::from_le_bytes(arr), needle);
        if m != 0 {
            return Some(ci.saturating_mul(8).saturating_add(first_lane(m)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    tail.iter()
        .position(|&byte| byte == needle)
        .map(|j| base.saturating_add(j))
}

#[inline]
fn trim_css_fast(s: &str) -> &str {
    let b = s.as_bytes();
    if let (Some(&first), Some(&last)) = (b.first(), b.last())
        && first > b' '
        && first < 0x80
        && last > b' '
        && last < 0x80
    {
        return s;
    }
    s.trim()
}

#[inline]
fn find_either_byte_swar(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    find_three_bytes_swar(haystack, a, b, b)
}

#[inline]
fn find_three_bytes_swar(haystack: &[u8], a: u8, b: u8, c: u8) -> Option<usize> {
    let (chunks, tail) = haystack.as_chunks::<8>();
    for (ci, &arr) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(arr);
        let m = swar_eq_mask(word, a) | swar_eq_mask(word, b) | swar_eq_mask(word, c);
        if m != 0 {
            return Some(ci.saturating_mul(8).saturating_add(first_lane(m)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    tail.iter()
        .position(|&byte| byte == a || byte == b || byte == c)
        .map(|j| base.saturating_add(j))
}

/// Path prefix, relative to `dist/public`, of the hashed asset Vite builds from `_root.css`.
const ROOT_CSS_PREFIX: &str = "assets/_root-";
/// Attributes that Vocs renders only on the client, so no static page carries them. The theme may
/// name one only while some `assets/*.js` chunk still renders it (as a quoted string).
const CLIENT_ONLY_HOOKS: [&str; 1] = ["data-v-openapi-placeholder"];
/// Pre-quoted form of [`CLIENT_ONLY_HOOKS`] searched in JS bundles without per-file formatting.
const QUOTED_CLIENT_ONLY_HOOKS: [(&str, &str); 1] = [(
    "data-v-openapi-placeholder",
    "\"data-v-openapi-placeholder\"",
)];
/// Vocs containers of spec Markdown. Rule I1n in `_root.css` keeps spec literals out of `nowrap`
/// through their `div[data-v-content]`; anything else would clip them on a phone.
const SPEC_PROSE_HOOKS: [&str; 3] = [
    "data-v-openapi-prose",
    "data-v-openapi-property-description",
    "data-v-openapi-description",
];
/// Spec prose containers the current spec renders; a Vocs rename must not hide them.
const REQUIRED_SPEC_PROSE_HOOKS: [&str; 2] = [
    "data-v-openapi-prose",
    "data-v-openapi-property-description",
];
/// What Vocs' own stylesheets must still contain, and why the theme relies on it.
const VOCS_CSS_NEEDLES: [(&str, &str); 2] = [
    (
        "[data-v-link]",
        "RustdocLink and StaticAssetLink share the Markdown link style through it",
    ),
    (
        "(width>=748px)",
        "the phone records in `_root.css` switch exactly at Vocs' md breakpoint, 748px",
    ),
];
/// One `codeHighlight.colorReplacements` entry of `vocs.config.ts` that the built pages prove.
pub(super) struct ShikiReplacement {
    /// The Shiki theme the entry sits under.
    pub(super) theme: &'static str,
    /// The theme's colour (lowercase), below AA on the docs code block.
    pub(super) from: &'static str,
    /// What replaces it.
    pub(super) to: &'static str,
    /// Lowercase inline-style declaration that must not appear (`--shiki-{scheme}:{from}`).
    from_decl: &'static str,
    /// Lowercase inline-style declaration that must appear on some page (`--shiki-{scheme}:{to}`).
    to_decl: &'static str,
}

/// The replacements that today's code samples exercise: no page may keep a `from` colour, and some
/// page must show each `to` colour, so a Shiki update that changes a theme colour fails here
/// instead of shipping it unreplaced. `docs check` ties each entry to `vocs.config.ts`.
pub(super) const SHIKI_REPLACEMENTS: [ShikiReplacement; 3] = [
    ShikiReplacement {
        theme: "github-light",
        from: "#d73a49",
        to: "#b31d28",
        from_decl: "--shiki-light:#d73a49",
        to_decl: "--shiki-light:#b31d28",
    },
    ShikiReplacement {
        theme: "github-light",
        from: "#6a737d",
        to: "var(--gl-ink-3)",
        from_decl: "--shiki-light:#6a737d",
        to_decl: "--shiki-light:var(--gl-ink-3)",
    },
    ShikiReplacement {
        theme: "github-dark-dimmed",
        from: "#768390",
        to: "var(--gl-ink-3)",
        from_decl: "--shiki-dark:#768390",
        to_decl: "--shiki-dark:var(--gl-ink-3)",
    },
];
/// The Vocs release `_root.css` was audited against. The theme cancels some of Vocs' chrome
/// property by property, and a release that draws it with another property passes every other
/// check, so an upgrade fails here until the overrides are re-checked.
const AUDITED_VOCS_VERSION: &str = "2.14.1";
/// What a Vocs upgrade must re-check: the chrome `_root.css` cancels property by property.
const VOCS_PROPERTY_OVERRIDES: &str = "the inline-code border, the table wrapper's border, radius and margins, the h2 top border, the pager's border and padding, the sidebar's active background, the OpenAPI placeholder opacity and the top-nav arrow colour";
/// Every `!important` declaration in the Vocs stylesheets the pages link (Vocs 2.14.1), as
/// `important_declarations` writes it: enclosing at-rules (cascade layers left out), selector,
/// then `{property}`; sorted. A layered important beats every plain rule of the theme, so an
/// added one may silently cancel a theme rule: check it against `_root.css`, then update the list.
const AUDITED_VOCS_IMPORTANT: [&str; 57] = [
    r".twoslash-popup-docs li{margin-bottom}",
    r".twoslash-tag-annotate-line{border-color}",
    r".twoslash-tag-error-line{border-color}",
    r".twoslash-tag-log-line{border-color}",
    r".twoslash-tag-warn-line{border-color}",
    r".twoslash:hover [data-v-twoslash-trigger]{cursor}",
    r".vocs\:backdrop-blur-md\!{--tw-backdrop-blur}",
    r".vocs\:backdrop-blur-md\!{-webkit-backdrop-filter}",
    r".vocs\:backdrop-blur-md\!{backdrop-filter}",
    r".vocs\:bg-surfaceTint\/20\!{background-color}",
    r".vocs\:data-active\:text-accent8\![data-active]{color}",
    r".vocs\:data-checked\:text-accent8\![data-checked]{color}",
    r".vocs\:h-10\!{height}",
    r".vocs\:w-\[290px\]\!{width}",
    r".vocs\:z-50\!{z-index}",
    r":is(article[data-v-content],[data-v-openapi-intro],[data-v-openapi-guide])>:not(:is(hgroup[data-v],h1[data-v]))+h2:not(:only-child){margin-top}",
    r"@media (width<=748px) [data-v-steps] [data-v-callout] [data-v-code-container]{margin-left}",
    r"@media (width<=748px) [data-v-steps] [data-v-callout]{margin-left}",
    r"@media (width<=748px) [data-v-steps] [data-v-code-container]{margin-left}",
    r"@media (width>=1080px) [data-v-sidebar] [data-v-logo-link]{display}",
    r"@media (width>=1376px) [data-v-content-width=full]:has([data-v-openapi-landing],[data-v-openapi-guide]) [data-v-gutter-right]{right}",
    r"@media not all and (width>=748px) [data-v-changelog] div[data-v-table-wrapper]{margin-inline}",
    r"@supports (color:color-mix(in lab, red, red)) .vocs\:bg-surfaceTint\/20\!{background-color}",
    r"@supports (color:color-mix(in lab, red, red)) [data-v-context=danger] code[data-v]:is([data-v-context=danger] code[data-v]){background-color}",
    r"@supports (color:color-mix(in lab, red, red)) [data-v-context=info] code[data-v]:is([data-v-context=info] code[data-v]){background-color}",
    r"@supports (color:color-mix(in lab, red, red)) [data-v-context=note] code[data-v]:is([data-v-context=note] code[data-v]){background-color}",
    r"@supports (color:color-mix(in lab, red, red)) [data-v-context=success] :is(code[data-v],span.shiki):is([data-v-context=success] :is(code[data-v],span.shiki)){background-color}",
    r"@supports (color:color-mix(in lab, red, red)) [data-v-context=tip] :is(code[data-v],span.shiki):is([data-v-context=tip] :is(code[data-v],span.shiki)){background-color}",
    r"@supports (color:color-mix(in lab, red, red)) [data-v-context=warning] code[data-v]:is([data-v-context=warning] code[data-v]){background-color}",
    r"[data-v-changelog] div[data-v-table-wrapper]{margin-inline}",
    r"[data-v-content-width=full]:has([data-v-openapi-landing],[data-v-openapi-guide]) [data-v-footer]{max-width}",
    r"[data-v-content]>:is(p,h3,h4,h5,h6,hgroup,strong,a,blockquote,ol,ul)+:is(p,h3,h4,h5,h6,hgroup,strong,a,blockquote,ol,ul),[data-v-content]>h2[data-v]+h3[data-v]{margin-top}",
    r"[data-v-context=danger] code[data-v]:is([data-v-context=danger] code[data-v]){background-color}",
    r"[data-v-context=info] code[data-v]:is([data-v-context=info] code[data-v]){background-color}",
    r"[data-v-context=note] code[data-v]:is([data-v-context=note] code[data-v]){background-color}",
    r"[data-v-context=success] :is(code[data-v],span.shiki):is([data-v-context=success] :is(code[data-v],span.shiki)){background-color}",
    r"[data-v-context=tip] :is(code[data-v],span.shiki):is([data-v-context=tip] :is(code[data-v],span.shiki)){background-color}",
    r"[data-v-context=warning] code[data-v]:is([data-v-context=warning] code[data-v]){background-color}",
    r"[data-v-openapi-disclosure-header]{margin}",
    r"[data-v-openapi-disclosure-header]{padding}",
    r"[data-v-openapi-endpoint-path]{padding-inline}",
    r"[data-v-openapi-h1],[data-v-openapi-h2],[data-v-openapi-info-title]{margin-top}",
    r"[data-v-openapi-operation-title]{margin-top}",
    r"[data-v-openapi-operation-title]{scroll-margin-top}",
    r"[data-v-openapi-property-head] .heading-anchor{margin-left}",
    r"[data-v-openapi-property-required]{font-size}",
    r"[data-v-openapi-property-required]{padding-block}",
    r"[data-v-openapi-property-required]{padding-inline}",
    r"[data-v-openapi-sample] [data-v-openapi-token=key]{color}",
    r"[data-v-openapi-sample] [data-v-openapi-token=value]{color}",
    r"[data-v-openapi-type]{font-size}",
    r"[data-v-openapi-values-item]{padding-inline}",
    r"[data-v-step-title]:before{content}",
    r"[data-v-step-title]{scroll-margin-top}",
    r"[hidden]:where(:not([hidden=until-found])){display}",
    r"hgroup[data-v]:not(:last-child),:is(article[data-v-content],[data-v-openapi-intro],[data-v-openapi-guide])>h1[data-v]:not(:last-child){margin-block-end}",
    r"sup[data-v]>a{color}",
];
/// File-name prefix of the stylesheet Vocs generates for code-group and code-title icons. It is
/// unlayered and linked after `_root.css`, so it may only style those titles.
const GROUP_ICONS_PREFIX: &str = "vocs-group-icons-";
/// The attributes every selector of that stylesheet must qualify.
const GROUP_ICON_HOOKS: [&str; 2] = ["data-v-code-group-tab", "data-v-code-title"];
/// At-rules a Vocs stylesheet may hold outside a cascade layer: a layer itself, and those that
/// hold no style rule (Tailwind registers its custom properties and keyframes at the top level).
const UNLAYERED_AT_RULES: [&str; 6] = [
    "layer",
    "charset",
    "property",
    "keyframes",
    "font-face",
    "counter-style",
];
/// Tokens the theme sets that only a Vocs stylesheet loaded on demand reads, and where they show.
const LAZY_CSS_TOKENS: [(&str, &str); 1] = [(
    "--vocs-text-color-link-hover",
    "the Scalar \"Try\" modal (`playground-modal-*.css`); Markdown links hover at Vocs' `text-link/80`",
)];
/// Text of the `OutlineFooter` slot in `docs/pages/_slots.tsx`, which exists only in client JS.
const OUTLINE_FOOTER_TEXT: &str = "View as Markdown";
/// Class of that link, styled by `_root.css`.
const OUTLINE_LINK_CLASS: &str = "hpm-outline-link";
/// Files of the installed Vocs package that carry the `OutlineFooter` slot from
/// `docs/pages/_slots.tsx` into the outline, the text each must contain, and what is lost without
/// it. The `_slots` chunk keeps every export of a `'use client'` module, so the built site alone
/// cannot show that Vocs still renders the slot.
const SLOT_WIRING: [(&str, &str, &str); 3] = [
    (
        "dist/internal/vite-plugins.js",
        "Slots.OutlineFooter",
        "the slots plugin no longer exports `OutlineFooter` from docs/pages/_slots.tsx",
    ),
    (
        "dist/react/Layout.client.js",
        "footer: OutlineFooter",
        "the layout no longer hands `OutlineFooter` to the outline",
    ),
    (
        "dist/react/internal/Outline.js",
        "\"data-v-outline-footer\"",
        "the outline no longer renders its footer slot",
    ),
];
/// How the minified theme asset writes every `light-dark()` token: as
/// `var(--lightningcss-light, a) var(--lightningcss-dark, b)`, defining neither variable.
const LIGHTNING_VAR: &str = "var(--lightningcss-";
/// Where Vocs' stylesheet switches those variables (the context that opens the rule, then the
/// declaration its body must hold) and the scheme choice each one serves.
const LIGHTNING_TOGGLES: [(&str, &str, &str); 4] = [
    (
        ":root{",
        "--lightningcss-light:initial",
        "the light default",
    ),
    (
        "(prefers-color-scheme:dark){",
        "--lightningcss-dark:initial",
        "a dark OS under the System theme",
    ),
    (
        "[data-vocs-theme=light]{",
        "--lightningcss-light:initial",
        "the Light theme choice",
    ),
    (
        "[data-vocs-theme=dark]{",
        "--lightningcss-dark:initial",
        "the Dark theme choice",
    ),
];
/// Directory of the `OpenAPI` override pages under the pages directory; `searchPriority: 0` keeps
/// them out of search.
const OVERRIDE_PAGES_DIR: &str = "api";
/// Built pages without a source page, so without a Markdown twin: Waku's not-found page and its
/// root shell.
const PAGES_WITHOUT_SOURCE: [&str; 3] = ["404.html", "404.d/", "_root.d/"];

/// One built HTML page: its path relative to `dist/public` and its markup.
struct BuiltPage {
    #[cfg(test)]
    rel: String,
    html: String,
}

/// One element of a page: its opening tag (from `<` up to, not including, `>`) and the index of
/// its parent element.
type Element<'a> = (&'a str, Option<usize>);

/// A built page read as elements, so text that merely quotes markup (a code sample, or the page
/// text Waku repeats raw in its `<script>` payload) never counts as an element.
struct ParsedPage<'a> {
    #[cfg(test)]
    rel: &'a str,
    #[cfg(test)]
    html: &'a str,
    tree: Vec<Element<'a>>,
}

impl<'a> ParsedPage<'a> {
    fn new(page: &'a BuiltPage) -> Self {
        Self {
            #[cfg(test)]
            rel: &page.rel,
            #[cfg(test)]
            html: &page.html,
            tree: elements(&page.html),
        }
    }

    /// The opening tag of every element.
    fn tags(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.tree.iter().map(|(open, _)| *open)
    }

    /// The opening tag of every element named `name`.
    #[cfg(test)]
    fn named(&self, name: &'static str) -> impl Iterator<Item = &'a str> + '_ {
        self.tags().filter(move |open| {
            element_name(open.get(1..).unwrap_or("")).eq_ignore_ascii_case(name)
        })
    }
}

/// What the contract needs from `dist/public/assets` besides the theme asset.
#[cfg(test)]
#[derive(Default)]
struct Bundle {
    /// Every Vocs stylesheet (`assets/*.css` except the `_root` asset), by file name.
    stylesheets: BTreeMap<String, String>,
    /// The [`CLIENT_ONLY_HOOKS`] that some `assets/*.js` chunk renders.
    client_hooks: BTreeSet<&'static str>,
    /// Every `assets/_slots-*.js` chunk (the client half of `docs/pages/_slots.tsx`), concatenated.
    slots_js: String,
    /// Each `assets/search-index-*.json`: its file name and contents.
    search_indexes: Vec<(String, String)>,
}

/// Vocs' own CSS as the contract reads it.
#[cfg(test)]
struct VocsCss {
    /// The Vocs stylesheets that some page links, concatenated: what styles the docs.
    linked: String,
    /// Every Vocs stylesheet, those loaded on demand (the `OpenAPI` playground) included.
    all: String,
}

#[cfg(test)]
impl VocsCss {
    /// Splits the bundle's stylesheets by whether some page links them (by file name).
    fn new(bundle: &Bundle, linked_names: &BTreeSet<String>) -> Self {
        let mut css = Self {
            linked: String::new(),
            all: String::new(),
        };
        for (name, text) in &bundle.stylesheets {
            if linked_names.contains(name) {
                css.linked.push_str(text);
                css.linked.push('\n');
            }
            css.all.push_str(text);
            css.all.push('\n');
        }
        css
    }
}

struct SheetAnalysis {
    cascade_violations: Vec<String>,
    important_decls: Vec<String>,
    toggles_found: [bool; LIGHTNING_TOGGLES.len()],
    needles_found: [bool; VOCS_CSS_NEEDLES.len()],
    read_tokens: HashSet<String>,
}

/// Single-pass streaming analysis of one Vocs stylesheet (no intermediate `Vec<CssStep>` and no
/// concatenated stylesheet buffer).
fn analyze_vocs_sheet(name: &str, css: &str) -> SheetAnalysis {
    let clean = if let Some(after_open) = css.strip_prefix("/*")
        && let Some(end_rel) = after_open.find("*/")
        && let Some(rest) = after_open.get(end_rel.saturating_add(2)..)
        && !rest.contains("/*")
    {
        std::borrow::Cow::Borrowed(rest)
    } else {
        without_css_comments(css)
    };
    let is_group_icons = name.starts_with(GROUP_ICONS_PREFIX);
    let (mut cascade_violations, mut important_decls) = (Vec::new(), Vec::new());
    let mut open: Vec<&str> = Vec::with_capacity(8);
    let check_unlayered = |text: &str, out: &mut Vec<String>| {
        if !UNLAYERED_AT_RULES.iter().any(|r| is_at_rule(text, r)) {
            let head: String = text.chars().take(80).collect();
            out.push(format!(
                "assets/{name}: top-level `{head}` is outside any cascade layer, so it competes with _root.css by specificity and order instead of losing to it (the theme's premise; see the _root.css header)"
            ));
        }
    };

    walk_css_steps_with_bang(&clean, |step, bang| match step {
        CssStep::Open(prelude) => {
            if is_group_icons {
                if !prelude.starts_with('@') {
                    for selector in split_selector_list(prelude) {
                        let only = match compounds(selector).as_slice() {
                            [(_, only)] => Some(parse_compound(only)),
                            _ => None,
                        };
                        if !only
                            .is_some_and(|c| c.attrs.iter().any(|a| GROUP_ICON_HOOKS.contains(a)))
                        {
                            cascade_violations.push(format!(
                                "assets/{name}: `{selector}` reaches past code titles; this sheet is unlayered and linked after _root.css, so it may only style one element qualified by {GROUP_ICON_HOOKS:?}"
                            ));
                        }
                    }
                }
            } else if open.is_empty() {
                check_unlayered(prelude, &mut cascade_violations);
            }
            open.push(prelude);
        }
        CssStep::Item(item) => {
            if !is_group_icons && open.is_empty() {
                check_unlayered(item, &mut cascade_violations);
            }
            if bang == BangSeen::Yes
                && let Some((property, _)) =
                    item.split_once(':').filter(|_| item_has_important(item))
            {
                let mut entry = String::new();
                for &prelude in &open {
                    if !is_at_rule(prelude, "layer") {
                        if !entry.is_empty() {
                            entry.push(' ');
                        }
                        entry.push_str(prelude);
                    }
                }
                let _ = write!(entry, "{{{}}}", property.trim());
                important_decls.push(entry);
            }
        }
        CssStep::Close => {
            open.pop();
        }
    });

    let mut toggles_found = [false; LIGHTNING_TOGGLES.len()];
    if clean.contains("--lightningcss-") {
        for (slot, &(context, declaration, _)) in toggles_found.iter_mut().zip(&LIGHTNING_TOGGLES) {
            *slot = clean.match_indices(context).any(|(idx, _)| {
                let rule = clean.get(idx..).unwrap_or("");
                let end = find_closing_brace_outside_strings(rule).unwrap_or(rule.len());
                rule.get(..end)
                    .is_some_and(|body| body.contains(declaration))
            });
        }
    }
    let mut needles_found = [false; VOCS_CSS_NEEDLES.len()];
    for (slot, &(needle, _)) in needles_found.iter_mut().zip(&VOCS_CSS_NEEDLES) {
        *slot = css.contains(needle);
    }
    let read_tokens = collect_read_vocs_tokens(css)
        .into_iter()
        .map(str::to_owned)
        .collect();
    SheetAnalysis {
        cascade_violations,
        important_decls,
        toggles_found,
        needles_found,
        read_tokens,
    }
}

#[derive(Default)]
struct SiteFiles {
    pages: Vec<(String, PathBuf, u64)>,
    assets: Vec<(String, PathBuf, u64)>,
    markdown: Vec<(PathBuf, u64)>,
    found_assets_dir: bool,
}

/// Collects `.html` pages, top-level `assets/` files, `assets/md/**/*.md`, and top-level
/// `llms*.txt` in one `symlink_metadata`-validated traversal (never descending into `rustdoc/`).
fn collect_site_files(root: &Path, dir: &Path, out: &mut SiteFiles) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    let is_root = dir == root;
    let is_assets_dir =
        dir.parent() == Some(root) && dir.file_name().and_then(|n| n.to_str()) == Some("assets");
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden in built docs output: {}",
                path.display()
            ));
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if meta.is_dir() {
            if rel == "assets" {
                out.found_assets_dir = true;
            }
            if rel != "rustdoc" {
                collect_site_files(root, &path, out)?;
            }
            continue;
        }
        let size = meta.len();
        if path.extension().is_some_and(|ext| ext == "html") {
            out.pages.push((rel, path, size));
        } else if is_assets_dir && meta.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            out.assets.push((name, path, size));
        } else if (rel.starts_with("assets/md/") && path.extension().is_some_and(|ext| ext == "md"))
            || (is_root
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("llms"))
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("txt")))
        {
            out.markdown.push((path, size));
        }
    }
    Ok(())
}

enum SiteWork<'a> {
    Html(usize, &'a str, &'a Path, u64),
    Css(usize, &'a str, &'a Path, u64),
    Js(usize, &'a str, &'a Path, u64),
    SearchIndex(usize, &'a str, &'a Path, u64),
    Markdown(usize, &'a Path, u64),
    VocsPkg,
}

impl SiteWork<'_> {
    const fn weight(&self) -> u64 {
        match *self {
            Self::Css(_, _, _, s) => s.saturating_mul(4),
            Self::Html(_, _, _, s) | Self::SearchIndex(_, _, _, s) => s.saturating_mul(2),
            Self::Js(_, _, _, s) | Self::Markdown(_, _, s) => s,
            Self::VocsPkg => 16 * 1024,
        }
    }
}

fn or_slice(dst: &mut [bool], src: &[bool]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d |= s;
    }
}

fn read_into_buf(buf: &mut String, path: &Path, size_hint: u64) -> Result<(), String> {
    buf.clear();
    let need = usize::try_from(size_hint).unwrap_or(0);
    if buf.capacity() < need {
        buf.reserve(need);
    }
    File::open(path)
        .and_then(|mut f| f.read_to_string(buf))
        .map(|_| ())
        .map_err(|e| format!("failed reading {}: {e}", path.display()))
}

struct HtmlPageResult {
    idx: usize,
    page_vios: Vec<String>,
    twin_vio: Option<String>,
    spec_moved: [usize; SPEC_PROSE_HOOKS.len()],
}

#[derive(Default)]
struct WorkerAcc {
    open_stack: Vec<(usize, usize, u16, u128)>,
    html_results: Vec<HtmlPageResult>,
    root_assets: HashSet<String>,
    linked_names: HashSet<String>,
    shiki_found: [bool; SHIKI_REPLACEMENTS.len()],
    spec_seen: [bool; SPEC_PROSE_HOOKS.len()],
    hooks_seen: Vec<bool>,
    hooks_rem: usize,
    matched_elems: Vec<bool>,
    elems_rem: usize,
    matched_pairs: Vec<bool>,
    pairs_rem: usize,
    sheets: Vec<(usize, String, SheetAnalysis)>,
    client_hooks_mask: u8,
    slots_chunks: Vec<(usize, String)>,
    search_indices: Vec<(usize, Vec<String>)>,
    jsx_leaks: Vec<(usize, String)>,
    vocs_pkg: Option<(Vec<String>, Vec<String>)>,
}

impl WorkerAcc {
    fn new(plan: Option<&ThemePagePlan<'_>>) -> Self {
        let (hl, hr, el, pl) = plan.map_or((0, 0, 0, 0), |p| {
            (
                p.all_hooks.len(),
                p.hook_ids.len(),
                p.elements_list.len(),
                p.pairs_list.len(),
            )
        });
        Self {
            open_stack: Vec::with_capacity(32),
            hooks_seen: vec![false; hl],
            hooks_rem: hr,
            matched_elems: vec![false; el],
            elems_rem: el,
            matched_pairs: vec![false; pl],
            pairs_rem: pl,
            ..Self::default()
        }
    }
}

fn build_site_work(files: &SiteFiles) -> Vec<SiteWork<'_>> {
    let mut work = Vec::with_capacity(
        files
            .pages
            .len()
            .saturating_add(files.assets.len())
            .saturating_add(files.markdown.len())
            .saturating_add(1),
    );
    work.push(SiteWork::VocsPkg);
    for (i, (rel, path, size)) in files.pages.iter().enumerate() {
        work.push(SiteWork::Html(i, rel, path, *size));
    }
    for (i, (name, path, size)) in files.assets.iter().enumerate() {
        match asset_kind(name) {
            AssetKind::VocsStylesheet => work.push(SiteWork::Css(i, name, path, *size)),
            AssetKind::Script => work.push(SiteWork::Js(i, name, path, *size)),
            AssetKind::SearchIndex => work.push(SiteWork::SearchIndex(i, name, path, *size)),
            AssetKind::Other => {}
        }
    }
    for (i, (path, size)) in files.markdown.iter().enumerate() {
        work.push(SiteWork::Markdown(i, path, *size));
    }
    work
}

fn execute_site_work(
    work: &[SiteWork<'_>],
    dist_public: &Path,
    vocs_package: &Path,
    plan_ref: Option<&ThemePagePlan<'_>>,
) -> Result<WorkerAcc, String> {
    let mut order: Vec<usize> = (0..work.len()).collect();
    order.sort_unstable_by(|&a, &b| {
        work.get(b)
            .map_or(0, SiteWork::weight)
            .cmp(&work.get(a).map_or(0, SiteWork::weight))
            .then_with(|| a.cmp(&b))
    });
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(work.len().max(1));
    let next_job = AtomicUsize::new(0);
    let order_ref = order.as_slice();

    let run_worker = || -> Result<WorkerAcc, (u8, usize, String)> {
        let mut acc = WorkerAcc::new(plan_ref);
        let mut buf = String::with_capacity(64 * 1024);
        while let Some(item) = order_ref
            .get(next_job.fetch_add(1, Ordering::Relaxed))
            .and_then(|&w| work.get(w))
        {
            run_site_work_item(
                item,
                dist_public,
                vocs_package,
                plan_ref,
                &mut buf,
                &mut acc,
            )?;
        }
        Ok(acc)
    };

    let results = if workers <= 1 {
        vec![run_worker()]
    } else {
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 0..workers.saturating_sub(1) {
                if let Ok(h) = thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(h);
                }
            }
            let mut out = Vec::with_capacity(handles.len().saturating_add(1));
            out.push(run_worker());
            for h in handles {
                out.push(h.join().unwrap_or_else(|_| {
                    Err((
                        u8::MAX,
                        usize::MAX,
                        String::from("contract worker panicked"),
                    ))
                }));
            }
            out
        })
    };
    merge_worker_results(results, plan_ref)
}

fn run_site_work_item(
    item: &SiteWork<'_>,
    dist_public: &Path,
    vocs_package: &Path,
    plan_ref: Option<&ThemePagePlan<'_>>,
    buf: &mut String,
    acc: &mut WorkerAcc,
) -> Result<(), (u8, usize, String)> {
    match *item {
        SiteWork::Html(idx, rel, path, size) => {
            read_into_buf(buf, path, size).map_err(|e| (0u8, idx, e))?;
            let res = scan_one_html_streaming(idx, rel, buf, plan_ref, acc);
            acc.html_results.push(res);
        }
        SiteWork::Css(idx, name, path, size) => {
            read_into_buf(buf, path, size).map_err(|e| (1u8, idx, e))?;
            acc.sheets
                .push((idx, name.to_owned(), analyze_vocs_sheet(name, buf)));
        }
        SiteWork::Js(idx, name, path, size) => {
            read_into_buf(buf, path, size).map_err(|e| (1u8, idx, e))?;
            for (bit, &(_, quoted)) in QUOTED_CLIENT_ONLY_HOOKS.iter().enumerate() {
                let flag = 1u8 << u32::try_from(bit).unwrap_or(0);
                if (acc.client_hooks_mask & flag) == 0 && buf.contains(quoted) {
                    acc.client_hooks_mask |= flag;
                }
            }
            if name.starts_with("_slots-") {
                acc.slots_chunks.push((idx, buf.clone()));
            }
        }
        SiteWork::SearchIndex(idx, name, path, size) => {
            read_into_buf(buf, path, size).map_err(|e| (1u8, idx, e))?;
            acc.search_indices
                .push((idx, search_index_violations(name, buf)));
        }
        SiteWork::Markdown(idx, path, size) => {
            read_into_buf(buf, path, size).map_err(|e| (2u8, idx, e))?;
            if buf.contains(JSX_IN_MARKDOWN) {
                let rel = path
                    .strip_prefix(dist_public)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(v) = jsx_leak(&rel, buf) {
                    acc.jsx_leaks.push((idx, v));
                }
            }
        }
        SiteWork::VocsPkg => {
            let ver = match fs::read_to_string(vocs_package.join("package.json")) {
                Ok(pkg) => vocs_version_violations(&pkg),
                Err(e) => vec![format!(
                    "cannot read vocs/package.json: {e} (run `npm --prefix apps/docs ci`)"
                )],
            };
            let slots = slot_wiring_violations(|rel| {
                let p = vocs_package.join(rel);
                fs::read_to_string(&p).map_err(|e| {
                    format!(
                        "cannot read {}: {e} (run `npm --prefix apps/docs ci`)",
                        p.display()
                    )
                })
            });
            acc.vocs_pkg = Some((ver, slots));
        }
    }
    Ok(())
}

fn merge_worker_results(
    results: Vec<Result<WorkerAcc, (u8, usize, String)>>,
    plan_ref: Option<&ThemePagePlan<'_>>,
) -> Result<WorkerAcc, String> {
    let mut first_err: Option<(u8, usize, String)> = None;
    let mut merged = WorkerAcc::new(plan_ref);
    for res in results {
        match res {
            Ok(acc) => {
                merged.html_results.extend(acc.html_results);
                merged.root_assets.extend(acc.root_assets);
                merged.linked_names.extend(acc.linked_names);
                or_slice(&mut merged.shiki_found, &acc.shiki_found);
                or_slice(&mut merged.spec_seen, &acc.spec_seen);
                or_slice(&mut merged.hooks_seen, &acc.hooks_seen);
                or_slice(&mut merged.matched_elems, &acc.matched_elems);
                or_slice(&mut merged.matched_pairs, &acc.matched_pairs);
                merged.sheets.extend(acc.sheets);
                merged.client_hooks_mask |= acc.client_hooks_mask;
                merged.slots_chunks.extend(acc.slots_chunks);
                merged.search_indices.extend(acc.search_indices);
                merged.jsx_leaks.extend(acc.jsx_leaks);
                if acc.vocs_pkg.is_some() {
                    merged.vocs_pkg = acc.vocs_pkg;
                }
            }
            Err(err)
                if first_err
                    .as_ref()
                    .is_none_or(|cur| (err.0, err.1) < (cur.0, cur.1)) =>
            {
                first_err = Some(err);
            }
            Err(_) => {}
        }
    }
    if let Some((_, _, msg)) = first_err {
        return Err(msg);
    }
    merged.html_results.sort_unstable_by_key(|r| r.idx);
    merged.sheets.sort_unstable_by_key(|(idx, _, _)| *idx);
    merged.slots_chunks.sort_unstable_by_key(|(idx, _)| *idx);
    merged.search_indices.sort_unstable_by_key(|(idx, _)| *idx);
    merged.jsx_leaks.sort_unstable_by_key(|(idx, _)| *idx);
    Ok(merged)
}

#[derive(Default)]
struct MergedCss {
    all_important: Vec<String>,
    toggles_found: [bool; LIGHTNING_TOGGLES.len()],
    needles_found: [bool; VOCS_CSS_NEEDLES.len()],
    read_linked: HashSet<String>,
    read_unlinked: HashSet<String>,
}

fn push_theme_tail_violations(
    asset: &str,
    css: &str,
    needles_found: [bool; VOCS_CSS_NEEDLES.len()],
    violations: &mut Vec<String>,
) {
    if !css.contains(&format!(".{OUTLINE_LINK_CLASS}{{")) {
        violations.push(format!(
            "{asset}: no `.{OUTLINE_LINK_CLASS}` rule, so the \"{OUTLINE_FOOTER_TEXT}\" link in docs/pages/_slots.tsx is unstyled"
        ));
    }
    for (found, &(needle, why)) in needles_found.into_iter().zip(&VOCS_CSS_NEEDLES) {
        if !found {
            violations.push(format!(
                "Vocs' stylesheets lack `{needle}`, which the docs rely on: {why}"
            ));
        }
    }
}

fn collect_theme_violations(
    dist_public: &Path,
    files: &SiteFiles,
    preloaded_root: Option<&(String, String)>,
    plan_ref: Option<&ThemePagePlan<'_>>,
    merged: &WorkerAcc,
    css_data: MergedCss,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let client_hooks: BTreeSet<&'static str> = QUOTED_CLIENT_ONLY_HOOKS
        .iter()
        .enumerate()
        .filter(|&(bit, _)| {
            (merged.client_hooks_mask & (1u8 << u32::try_from(bit).unwrap_or(0))) != 0
        })
        .map(|(_, &(hook, _))| hook)
        .collect();
    let root_assets_sorted: BTreeSet<String> = merged.root_assets.iter().cloned().collect();
    let asset = match single_asset(&root_assets_sorted) {
        Ok(Some(asset)) => asset,
        Ok(None) => return Ok(()),
        Err(violation) => {
            violations.push(violation);
            return Ok(());
        }
    };
    let css = if let Some((pre_rel, pre_css)) = preloaded_root
        && pre_rel == asset
    {
        std::borrow::Cow::Borrowed(pre_css.as_str())
    } else {
        match fs::read_to_string(dist_public.join(asset)) {
            Ok(text) => std::borrow::Cow::Owned(text),
            Err(e) => {
                violations.push(format!(
                    "{asset}: linked from the pages but unreadable: {e}"
                ));
                return Ok(());
            }
        }
    };
    let css_str = css.as_ref();
    violations.extend(
        root_css_violations(css_str)
            .into_iter()
            .map(|v| format!("{asset}: {v}")),
    );
    let used_plan = preloaded_root.is_some_and(|(r, _)| r == asset);
    if let Some(p) = plan_ref.filter(|_| used_plan) {
        violations.extend(p.missing_hooks_from_scan(&merged.hooks_seen, &client_hooks));
        if p.structure.is_some() {
            violations
                .extend(p.missing_elements_from_scan(&merged.matched_elems, &merged.matched_pairs));
        } else {
            let pages = read_pages_fallback(&files.pages)?;
            violations.extend(missing_elements(css_str, &parse_pages_parallel(&pages)));
        }
    } else {
        let pages = read_pages_fallback(&files.pages)?;
        let parsed = parse_pages_parallel(&pages);
        violations.extend(missing_hooks(css_str, &parsed, &client_hooks));
        violations.extend(missing_elements(css_str, &parsed));
    }
    violations.extend(unconsumed_vocs_tokens_from_sets(
        css_str,
        &css_data.read_linked,
        &css_data.read_unlinked,
    ));
    if without_css_comments(css_str).contains(LIGHTNING_VAR) {
        violations.extend(toggle_violations_from_flags(css_data.toggles_found));
    }
    violations.extend(important_violations_from_decls(css_data.all_important));
    push_theme_tail_violations(asset, css_str, css_data.needles_found, violations);
    Ok(())
}

fn preload_unique_root_css(files: &SiteFiles) -> Option<(String, String)> {
    let mut roots = files.assets.iter().filter(|(n, _, _)| {
        n.starts_with("_root-")
            && Path::new(n)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("css"))
    });
    let (name, path, _) = roots.next()?;
    if roots.next().is_some() {
        return None;
    }
    fs::read_to_string(path)
        .ok()
        .map(|css| (format!("assets/{name}"), css))
}

/// Checks every built page, the theme asset, the Vocs bundle and the slot wiring of the Vocs
/// package installed at `vocs_package`; returns a summary for the PASS line.
pub(super) fn assert_built_site(dist_public: &Path, vocs_package: &Path) -> Result<String, String> {
    let mut files = SiteFiles::default();
    collect_site_files(dist_public, dist_public, &mut files)?;
    if files.pages.is_empty() {
        return Err(format!(
            "docs theme contract: no HTML pages under {}",
            dist_public.display()
        ));
    }
    if !files.found_assets_dir {
        let assets_dir = dist_public.join("assets");
        let _ = fs::read_dir(&assets_dir)
            .map_err(|e| format!("read_dir {}: {e}", assets_dir.display()))?;
    }
    files.pages.sort_by(|a, b| a.0.cmp(&b.0));
    files.assets.sort_by(|a, b| a.0.cmp(&b.0));
    files.markdown.sort_by(|a, b| a.0.cmp(&b.0));

    let preloaded_root = preload_unique_root_css(&files);
    let plan = preloaded_root
        .as_ref()
        .map(|(_, css)| ThemePagePlan::new(css));
    let work = build_site_work(&files);
    let mut merged = execute_site_work(&work, dist_public, vocs_package, plan.as_ref())?;

    let (mut violations, mut twin_vios, mut spec_vios) = (Vec::new(), Vec::new(), Vec::new());
    for r in std::mem::take(&mut merged.html_results) {
        violations.extend(r.page_vios);
        twin_vios.extend(r.twin_vio);
        let rel = files.pages.get(r.idx).map_or("", |(p, _, _)| p.as_str());
        push_spec_moved_violations(rel, r.spec_moved, &mut spec_vios);
    }
    violations.extend(twin_vios);
    violations.extend(
        std::mem::take(&mut merged.jsx_leaks)
            .into_iter()
            .map(|(_, v)| v),
    );

    let mut css_data = MergedCss::default();
    for (_, name, analysis) in std::mem::take(&mut merged.sheets) {
        if merged.linked_names.contains(&name) {
            violations.extend(analysis.cascade_violations);
            css_data.all_important.extend(analysis.important_decls);
            or_slice(&mut css_data.toggles_found, &analysis.toggles_found);
            or_slice(&mut css_data.needles_found, &analysis.needles_found);
            css_data.read_linked.extend(analysis.read_tokens);
        } else {
            css_data.read_unlinked.extend(analysis.read_tokens);
        }
    }

    let (vocs_ver_vios, slot_vios) = merged.vocs_pkg.take().unwrap_or_default();
    violations.extend(vocs_ver_vios);
    push_spec_missing_violations(merged.spec_seen, &mut spec_vios);
    violations.extend(spec_vios);
    violations.extend(shiki_missing_violations(merged.shiki_found));

    let mut slots_js = String::new();
    for (_, chunk) in std::mem::take(&mut merged.slots_chunks) {
        slots_js.push_str(&chunk);
        slots_js.push('\n');
    }
    let search_indices = std::mem::take(&mut merged.search_indices);
    violations.extend(bundle_slots_and_count_violations(
        &slots_js,
        search_indices.len(),
    ));
    for (_, vios) in search_indices {
        violations.extend(vios);
    }
    violations.extend(slot_vios);

    collect_theme_violations(
        dist_public,
        &files,
        preloaded_root.as_ref(),
        plan.as_ref(),
        &merged,
        css_data,
        &mut violations,
    )?;

    if violations.is_empty() {
        Ok(format!("{} pages, theme contract held", files.pages.len()))
    } else {
        Err(format!(
            "docs theme contract failed with {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ))
    }
}

fn read_pages_fallback(paths: &[(String, PathBuf, u64)]) -> Result<Vec<BuiltPage>, String> {
    let mut pages = Vec::with_capacity(paths.len());
    for (rel, path, _) in paths {
        #[cfg(not(test))]
        let _ = rel;
        let html = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        pages.push(BuiltPage {
            #[cfg(test)]
            rel: rel.clone(),
            html,
        });
    }
    Ok(pages)
}

/// Parses `pages` into element trees in parallel using LPT scheduling, returning results in the
/// exact input order.
fn parse_pages_parallel<'a>(pages: &'a [BuiltPage]) -> Vec<ParsedPage<'a>> {
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(pages.len().max(1));
    if workers <= 1 {
        return pages.iter().map(ParsedPage::new).collect();
    }
    let mut indexed: Vec<(usize, &'a BuiltPage)> = pages.iter().enumerate().collect();
    indexed.sort_by(|a, b| {
        b.1.html
            .len()
            .cmp(&a.1.html.len())
            .then_with(|| a.0.cmp(&b.0))
    });
    let next_job = AtomicUsize::new(0);
    let indexed_ref = indexed.as_slice();
    let run = || {
        let mut local = Vec::new();
        while let Some(&(idx, page)) = indexed_ref.get(next_job.fetch_add(1, Ordering::Relaxed)) {
            local.push((idx, ParsedPage::new(page)));
        }
        local
    };
    let mut ordered = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 0..workers.saturating_sub(1) {
            if let Ok(h) = thread::Builder::new().spawn_scoped(scope, run) {
                handles.push(h);
            }
        }
        let mut merged = Vec::with_capacity(pages.len());
        merged.extend(run());
        for h in handles {
            if let Ok(local) = h.join() {
                merged.extend(local);
            }
        }
        merged
    });
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, p)| p).collect()
}

/// How the contract reads one top-level file of `assets/`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AssetKind {
    VocsStylesheet,
    Script,
    SearchIndex,
    Other,
}

fn asset_kind(name: &str) -> AssetKind {
    let ext = Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("css") if !name.starts_with("_root-") => AssetKind::VocsStylesheet,
        Some("js") => AssetKind::Script,
        Some("json") if name.starts_with("search-index-") => AssetKind::SearchIndex,
        _ => AssetKind::Other,
    }
}

/// The one theme asset every page links, `None` when no page links one (each page already reports
/// that), or a violation when pages link different assets.
fn single_asset(assets: &BTreeSet<String>) -> Result<Option<&str>, String> {
    let linked: Vec<&str> = assets.iter().map(String::as_str).collect();
    match linked.as_slice() {
        [] => Ok(None),
        [asset] => Ok(Some(asset)),
        several => Err(format!(
            "pages link {} different `_root` stylesheets ({several:?}); Vite builds one",
            several.len()
        )),
    }
}

/// Single-pass SWAR `--shiki-` scanner updating both `unreplaced` (`from_decl`) and `found`
/// (`to_decl`) flags in one scan of a `style` attribute value.
fn check_shiki_style(
    style: &str,
    unreplaced: &mut [bool; SHIKI_REPLACEMENTS.len()],
    found: &mut [bool; SHIKI_REPLACEMENTS.len()],
) {
    let all_unreplaced = unreplaced.iter().all(|&b| b);
    let all_found = found.iter().all(|&b| b);
    if all_unreplaced && all_found {
        return;
    }
    let bytes = style.as_bytes();
    let [r0, r1, r2] = &SHIKI_REPLACEMENTS;
    let [u0, u1, u2] = unreplaced;
    let [f0, f1, f2] = found;

    if all_found {
        let check_from = |hash: usize, back: usize, decl: &str, flag: &mut bool| {
            if !*flag
                && let Some(start) = hash.checked_sub(back)
                && bytes
                    .get(start..start.saturating_add(decl.len()))
                    .is_some_and(|s| s.eq_ignore_ascii_case(decl.as_bytes()))
            {
                *flag = true;
            }
        };
        let mut pos = 0usize;
        while let Some(rel) = bytes.get(pos..).and_then(|t| find_byte_swar(t, b'#')) {
            let hash = pos.saturating_add(rel);
            pos = hash.saturating_add(1);
            match bytes.get(pos).copied().map(|b| b | 0x20) {
                Some(b'd') => check_from(hash, 14, r0.from_decl, u0),
                Some(b'6') => check_from(hash, 14, r1.from_decl, u1),
                Some(b'7') => check_from(hash, 13, r2.from_decl, u2),
                _ => {}
            }
        }
        return;
    }

    let mut pos = 0usize;
    while let Some(rel) = bytes.get(pos..).and_then(|t| find_byte_swar(t, b'-')) {
        let at = pos.saturating_add(rel);
        if bytes.get(at.saturating_add(1)) == Some(&b'-')
            && bytes
                .get(at..at.saturating_add(8))
                .is_some_and(|h| h.eq_ignore_ascii_case(b"--shiki-"))
        {
            let rest = bytes.get(at..).unwrap_or(&[]);
            for (u, f, rep) in [
                (&mut *u0, &mut *f0, r0),
                (&mut *u1, &mut *f1, r1),
                (&mut *u2, &mut *f2, r2),
            ] {
                if !*u
                    && rest
                        .get(..rep.from_decl.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(rep.from_decl.as_bytes()))
                {
                    *u = true;
                }
                if !*f
                    && rest
                        .get(..rep.to_decl.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(rep.to_decl.as_bytes()))
                {
                    *f = true;
                }
            }
            pos = at.saturating_add(7);
        } else {
            pos = at.saturating_add(1);
        }
    }
}

fn shiki_missing_violations(found: [bool; SHIKI_REPLACEMENTS.len()]) -> Vec<String> {
    found
        .into_iter()
        .zip(&SHIKI_REPLACEMENTS)
        .filter(|&(seen, _)| !seen)
        .map(|(_, rep)| {
            format!(
                "no page has `{}`: `{}` no longer emits `{}`, so its replacement in vocs.config.ts stopped applying and the new colour ships unchecked (Shiki theme updated?)",
                rep.to_decl, rep.theme, rep.from
            )
        })
        .collect()
}

fn push_spec_moved_violations(
    rel: &str,
    moved: [usize; SPEC_PROSE_HOOKS.len()],
    out: &mut Vec<String>,
) {
    for (hook, count) in SPEC_PROSE_HOOKS.into_iter().zip(moved) {
        if count > 0 {
            out.push(format!(
                "{rel}: {count} `{hook}` element(s) are no longer a `div[data-v-content]`, so rule I1n in _root.css would turn their spec literals nowrap and clip them"
            ));
        }
    }
}

fn push_spec_missing_violations(seen: [bool; SPEC_PROSE_HOOKS.len()], out: &mut Vec<String>) {
    for req in REQUIRED_SPEC_PROSE_HOOKS {
        if !SPEC_PROSE_HOOKS
            .iter()
            .zip(seen)
            .any(|(&h, hit)| h == req && hit)
        {
            out.push(format!(
                "no page renders `{req}`; rule I1n in _root.css relies on Vocs' spec prose containers (renamed by Vocs?)"
            ));
        }
    }
}

fn bundle_slots_and_count_violations(slots_js: &str, search_index_count: usize) -> Vec<String> {
    let mut violations = Vec::new();
    for (needle, what) in [
        (OUTLINE_FOOTER_TEXT, "its text"),
        (OUTLINE_LINK_CLASS, "the class `_root.css` styles"),
    ] {
        if !slots_js.contains(needle) {
            violations.push(format!(
                "no `assets/_slots-*.js` chunk contains \"{needle}\" ({what}): the `OutlineFooter` link in docs/pages/_slots.tsx is gone or changed"
            ));
        }
    }
    if search_index_count == 0 {
        violations.push(String::from(
            "no `assets/search-index-*.json`: Vocs built no search index",
        ));
    }
    violations
}

/// A page's own violations; records the theme asset it links in `assets`.
#[cfg(test)]
fn page_violations(page: &ParsedPage<'_>, assets: &mut BTreeSet<String>) -> Vec<String> {
    let mut acc = WorkerAcc::new(None);
    let out = scan_one_html_streaming(0, page.rel, page.html, None, &mut acc);
    assets.extend(acc.root_assets);
    out.page_vios
}

/// Every [`SHIKI_REPLACEMENTS`] entry that no page shows: Shiki no longer emits the colour it
/// replaces, so the theme's colour reaches the pages unreplaced under some other value.
#[cfg(test)]
fn shiki_replacement_violations(pages: &[ParsedPage<'_>]) -> Vec<String> {
    let mut acc = WorkerAcc::new(None);
    for (i, page) in pages.iter().enumerate() {
        let _ = scan_one_html_streaming(i, page.rel, page.html, None, &mut acc);
    }
    shiki_missing_violations(acc.shiki_found)
}

/// Spec prose must stay in `div[data-v-content]` (rule I1n), and the containers must still exist.
#[cfg(test)]
fn spec_prose_violations(pages: &[ParsedPage<'_>]) -> Vec<String> {
    let mut acc = WorkerAcc::new(None);
    let mut violations = Vec::new();
    for (i, page) in pages.iter().enumerate() {
        let out = scan_one_html_streaming(i, page.rel, page.html, None, &mut acc);
        push_spec_moved_violations(page.rel, out.spec_moved, &mut violations);
    }
    push_spec_missing_violations(acc.spec_seen, &mut violations);
    violations
}

/// The Vocs bundle's own checks: the D2-b slot component and the search index.
#[cfg(test)]
fn bundle_violations(bundle: &Bundle) -> Vec<String> {
    let mut violations =
        bundle_slots_and_count_violations(&bundle.slots_js, bundle.search_indexes.len());
    for (name, index) in &bundle.search_indexes {
        violations.extend(search_index_violations(name, index));
    }
    violations
}

/// True when the search document `id` (a source path, absolute or relative to the pages
/// directory, or a route; then `#section`) belongs to an `OpenAPI` override page. Vocs' own spec
/// documents (`openapi:…`) do not.
fn is_override_document(id: &str) -> bool {
    if id.starts_with("openapi:") {
        return false;
    }
    let page = id.split('#').next().unwrap_or(id);
    let page = page
        .rsplit_once("/pages/")
        .map_or(page, |(_, rest)| rest)
        .trim_start_matches('/');
    page == OVERRIDE_PAGES_DIR
        || page
            .strip_prefix(OVERRIDE_PAGES_DIR)
            .is_some_and(|rest| rest.starts_with(['/', '.']))
}

/// Zero-alloc borrowing JSON string key that unescapes `\"`, `\\`, `\uXXXX`, and surrogate pairs
/// through `serde_json` identically to `serde_json::Value` map keys.
struct BorrowedKey<'a>(std::borrow::Cow<'a, str>);

impl<'de: 'a, 'a> serde::Deserialize<'de> for BorrowedKey<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KeyVisitor;

        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = BorrowedKey<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object key string")
            }

            fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(BorrowedKey(std::borrow::Cow::Borrowed(value)))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(BorrowedKey(std::borrow::Cow::Owned(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(BorrowedKey(std::borrow::Cow::Owned(value)))
            }
        }

        deserializer.deserialize_str(KeyVisitor)
    }
}

/// Decodes a JSON value that may be a string (returning `Some(Cow::Borrowed/Owned)`) or any
/// other JSON type (skipping it in-place without building a `serde_json::Value` DOM).
struct MaybeStr<'a>(Option<std::borrow::Cow<'a, str>>);

impl<'de: 'a, 'a> serde::Deserialize<'de> for MaybeStr<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MaybeStrVisitor;

        impl<'de> serde::de::Visitor<'de> for MaybeStrVisitor {
            type Value = MaybeStr<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(MaybeStr(Some(std::borrow::Cow::Borrowed(value))))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(MaybeStr(Some(std::borrow::Cow::Owned(value.to_owned()))))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(MaybeStr(Some(std::borrow::Cow::Owned(value))))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(MaybeStr(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(MaybeStr(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(MaybeStr(None))
            }
        }

        deserializer.deserialize_any(MaybeStrVisitor)
    }
}

/// Streaming scan of a Vocs `MiniSearch` JSON object that inspects ONLY `"documentIds"` and skips
/// the multi-megabyte inverted index via `serde::de::IgnoredAny` with zero DOM allocation.
struct DocumentIdsScan {
    valid_object: bool,
    first_override: Option<String>,
}

enum DocMapParsed {
    NotAnObject,
    Object(Option<String>),
}

impl<'de> serde::Deserialize<'de> for DocumentIdsScan {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DocMap;

        impl<'de> serde::de::Visitor<'de> for DocMap {
            type Value = DocMapParsed;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value for documentIds")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                // Track only keys that matched `is_override_document` (zero entries on clean
                // indexes) so duplicate keys overwriting an override entry match `serde_json::Map`
                // last-write-wins + sorted-key order identically.
                let mut overrides: BTreeMap<String, String> = BTreeMap::new();
                while let Some((key, val)) = map.next_entry::<BorrowedKey<'de>, MaybeStr<'de>>()? {
                    if let Some(id) = val.0
                        && is_override_document(&id)
                    {
                        overrides.insert(key.0.into_owned(), id.into_owned());
                    } else if !overrides.is_empty() {
                        overrides.remove(key.0.as_ref());
                    }
                }
                Ok(DocMapParsed::Object(overrides.into_values().next()))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(DocMapParsed::NotAnObject)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(DocMapParsed::NotAnObject)
            }
        }

        struct DocMapField(DocMapParsed);

        impl<'de> serde::Deserialize<'de> for DocMapField {
            fn deserialize<D2>(deserializer: D2) -> Result<Self, D2::Error>
            where
                D2: serde::Deserializer<'de>,
            {
                deserializer.deserialize_any(DocMap).map(Self)
            }
        }

        struct RootVisitor;

        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = DocumentIdsScan;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Vocs MiniSearch JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut valid_object = false;
                let mut first_override = None;
                while let Some(key) = map.next_key::<BorrowedKey<'de>>()? {
                    if key.0 == "documentIds" {
                        if let DocMapParsed::Object(found) = map.next_value::<DocMapField>()?.0 {
                            valid_object = true;
                            first_override = found;
                        } else {
                            valid_object = false;
                            first_override = None;
                        }
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(DocumentIdsScan {
                    valid_object,
                    first_override,
                })
            }
        }

        deserializer.deserialize_map(RootVisitor)
    }
}

/// The search index must parse, and must index no `OpenAPI` override page.
fn search_index_violations(name: &str, index: &str) -> Vec<String> {
    let Ok(scan) = serde_json::from_str::<DocumentIdsScan>(index) else {
        return vec![format!(
            "assets/{name}: not a search index with `documentIds`, so the override pages' absence from search cannot be checked"
        )];
    };
    if !scan.valid_object {
        return vec![format!(
            "assets/{name}: not a search index with `documentIds`, so the override pages' absence from search cannot be checked"
        )];
    }
    scan.first_override
        .map(|id| {
            format!(
                "assets/{name}: indexes an OpenAPI override page (`{id}`); its `searchPriority: 0` no longer keeps it out of search"
            )
        })
        .into_iter()
        .collect()
}

/// What a component left in a Markdown twin when it has no Markdown renderer: its JSX attributes.
const JSX_IN_MARKDOWN: &str = "className=";

/// The violation for one Markdown twin or `llms*.txt` file that still carries JSX.
fn jsx_leak(rel: &str, text: &str) -> Option<String> {
    text.contains(JSX_IN_MARKDOWN).then(|| {
        format!(
            "{rel}: carries JSX (`{JSX_IN_MARKDOWN}`); give the component a renderer in the `markdown` export of apps/docs/src/components/RustdocLink.tsx, so agents read Markdown"
        )
    })
}

/// Every page with a source page must link its Markdown twin as `{route}.md` (`/index.md` for
/// `/`): the "View as Markdown" link in `docs/pages/_slots.tsx` builds its href that way, and it
/// renders only on the client, where nothing else checks it.
#[cfg(test)]
fn markdown_twin_violations(pages: &[ParsedPage<'_>]) -> Vec<String> {
    let mut acc = WorkerAcc::new(None);
    pages
        .iter()
        .enumerate()
        .filter_map(|(i, page)| {
            scan_one_html_streaming(i, page.rel, page.html, None, &mut acc).twin_vio
        })
        .collect()
}

/// Every [`SLOT_WIRING`] file of the Vocs package that lacks its text; `read` returns a file's
/// contents by its path relative to the package, or the reason it cannot.
fn slot_wiring_violations(read: impl Fn(&str) -> Result<String, String>) -> Vec<String> {
    SLOT_WIRING
        .iter()
        .filter_map(|(rel, needle, what)| match read(rel) {
            Ok(text) if text.contains(needle) => None,
            Ok(_) => Some(format!(
                "vocs/{rel} lacks `{needle}`: {what}, so \"{OUTLINE_FOOTER_TEXT}\" silently disappears (re-check the OutlineFooter slot after a Vocs upgrade)"
            )),
            Err(e) => Some(format!("vocs/{rel}: {e}")),
        })
        .collect()
}

fn toggle_violations_from_flags(found: [bool; LIGHTNING_TOGGLES.len()]) -> Vec<String> {
    found
        .into_iter()
        .zip(&LIGHTNING_TOGGLES)
        .filter(|&(ok, _)| !ok)
        .map(|(_, (context, declaration, what))| {
            format!(
                "Vocs' stylesheets no longer set `{declaration}` in a `{context}…}}` rule ({what}): every Glacier Ledger token compiles to `{LIGHTNING_VAR}light|dark, …)` and would resolve to nothing (renamed by Vocs or Lightning CSS?)"
            )
        })
        .collect()
}

/// When the theme asset compiles `light-dark()` to Lightning CSS switches, every
/// [`LIGHTNING_TOGGLES`] entry that Vocs' stylesheets no longer provide.
#[cfg(test)]
fn lightning_toggle_violations(css: &str, vocs_css: &str) -> Vec<String> {
    if !without_css_comments(css).contains(LIGHTNING_VAR) {
        return Vec::new();
    }
    toggle_violations_from_flags(analyze_vocs_sheet("", vocs_css).toggles_found)
}

fn find_closing_brace_outside_strings(css: &str) -> Option<usize> {
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while let Some(rest) = bytes.get(i..) {
        let rel = find_three_bytes_swar(rest, b'}', b'"', b'\'')?;
        let idx = i.saturating_add(rel);
        let b = bytes.get(idx).copied().unwrap_or(0);
        if b == b'}' {
            return Some(idx);
        }
        i = skip_css_quoted(css, bytes, idx.saturating_add(1), b);
    }
    None
}

#[inline]
fn skip_css_quoted(css: &str, bytes: &[u8], mut i: usize, open: u8) -> usize {
    while let Some(rest) = bytes.get(i..) {
        let Some(rel) = find_either_byte_swar(rest, open, b'\\') else {
            return bytes.len();
        };
        let hit = i.saturating_add(rel);
        if bytes.get(hit) == Some(&b'\\') {
            i = hit.saturating_add(1);
            if let Some(after) = css.get(i..)
                && let Some(ch) = after.chars().next()
            {
                i = i.saturating_add(ch.len_utf8());
            }
        } else {
            return hit.saturating_add(1);
        }
    }
    bytes.len()
}

/// `css` without its comments; quoted strings are kept as written.
/// Uses a zero-allocation `Cow::Borrowed` fast path when no `/*` occurs and SWAR bulk skipping
/// when comments are present.
fn without_css_comments(css: &str) -> std::borrow::Cow<'_, str> {
    if !css.contains("/*") {
        return std::borrow::Cow::Borrowed(css);
    }
    let bytes = css.as_bytes();
    let mut out = String::with_capacity(css.len());
    let mut copy_from = 0usize;
    let mut i = 0usize;
    while let Some(rest) = bytes.get(i..) {
        let Some(rel) = find_three_bytes_swar(rest, b'/', b'"', b'\'') else {
            break;
        };
        let hit = i.saturating_add(rel);
        let b = bytes.get(hit).copied().unwrap_or(0);
        if b == b'/' {
            if bytes.get(hit.saturating_add(1)) == Some(&b'*') {
                if let Some(seg) = css.get(copy_from..hit) {
                    out.push_str(seg);
                }
                out.push(' ');
                let body_start = hit.saturating_add(2);
                if let Some(rel_end) = css.get(body_start..).and_then(|s| s.find("*/")) {
                    i = body_start.saturating_add(rel_end).saturating_add(2);
                } else {
                    i = bytes.len();
                }
                copy_from = i;
                if css.get(i..).is_some_and(|tail| !tail.contains("/*")) {
                    break;
                }
            } else {
                i = hit.saturating_add(1);
            }
        } else {
            i = skip_css_quoted(css, bytes, hit.saturating_add(1), b);
        }
    }
    if let Some(tail) = css.get(copy_from..) {
        out.push_str(tail);
    }
    std::borrow::Cow::Owned(out)
}

/// One step of a walk over comment-free CSS.
#[derive(Debug, PartialEq, Eq)]
enum CssStep<'a> {
    /// A block opens, with its prelude: an at-rule or a selector list.
    Open(&'a str),
    /// A declaration or a statement, ended by `;` or by its block's `}`.
    Item(&'a str),
    /// The innermost block closes.
    Close,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BangSeen {
    No,
    Yes,
}

#[inline]
fn skip_css_quoted_track_bang(
    css: &str,
    bytes: &[u8],
    mut i: usize,
    open: u8,
    bang: &mut BangSeen,
) -> usize {
    while let Some(rest) = bytes.get(i..) {
        let Some(rel) = find_three_bytes_swar(rest, open, b'\\', b'!') else {
            return bytes.len();
        };
        let hit = i.saturating_add(rel);
        let b = bytes.get(hit).copied().unwrap_or(0);
        if b == b'!' {
            *bang = BangSeen::Yes;
            i = hit.saturating_add(1);
        } else if b == b'\\' {
            i = hit.saturating_add(1);
            if let Some(after) = css.get(i..)
                && let Some(ch) = after.chars().next()
            {
                i = i.saturating_add(ch.len_utf8());
            }
        } else {
            return hit.saturating_add(1);
        }
    }
    bytes.len()
}

/// Streams the steps of comment-free `css` using inline 8-byte SWAR without allocating an
/// intermediate `Vec<CssStep>`, tracking whether each step contained `!` (including inside quoted
/// strings to match `item_has_important` byte-for-byte).
fn walk_css_steps_with_bang<'a>(css: &'a str, mut on_step: impl FnMut(CssStep<'a>, BangSeen)) {
    let bytes = css.as_bytes();
    let (mut parens, mut start, mut idx, mut saw_bang) = (0usize, 0usize, 0usize, BangSeen::No);
    let mut handle = |b: u8, abs: usize| -> Option<usize> {
        match b {
            b'!' => saw_bang = BangSeen::Yes,
            b'(' => parens = parens.saturating_add(1),
            b')' => parens = parens.saturating_sub(1),
            b'{' if parens == 0 => {
                on_step(
                    CssStep::Open(trim_css_fast(css.get(start..abs).unwrap_or(""))),
                    saw_bang,
                );
                saw_bang = BangSeen::No;
                start = abs.saturating_add(1);
            }
            b';' | b'}' if parens == 0 => {
                let text = trim_css_fast(css.get(start..abs).unwrap_or(""));
                if !text.is_empty() {
                    on_step(CssStep::Item(text), saw_bang);
                }
                if b == b'}' {
                    on_step(CssStep::Close, BangSeen::No);
                }
                saw_bang = BangSeen::No;
                start = abs.saturating_add(1);
            }
            b'"' | b'\'' => {
                return Some(skip_css_quoted_track_bang(
                    css,
                    bytes,
                    abs.saturating_add(1),
                    b,
                    &mut saw_bang,
                ));
            }
            b'\\' => {
                let mut next = abs.saturating_add(1);
                if let Some(ch) = css.get(next..).and_then(|after| after.chars().next()) {
                    if ch == '!' {
                        saw_bang = BangSeen::Yes;
                    }
                    next = next.saturating_add(ch.len_utf8());
                }
                return Some(next);
            }
            _ => {}
        }
        None
    };
    'outer: while let Some(rest) = bytes.get(idx..) {
        let base = idx;
        let (chunks, tail) = rest.as_chunks::<8>();
        for (ci, &arr) in chunks.iter().enumerate() {
            let word = u64::from_le_bytes(arr);
            let mut mask = swar_eq_mask(word & 0xFEFE_FEFE_FEFE_FEFE, b'(')
                | swar_eq_mask(word, b'{')
                | swar_eq_mask(word, b'}')
                | swar_eq_mask(word, b';')
                | swar_eq_mask(word, b'"')
                | swar_eq_mask(word, b'\'')
                | swar_eq_mask(word, b'\\')
                | swar_eq_mask(word, b'!');
            if mask == 0 {
                continue;
            }
            let chunk_pos = base.saturating_add(ci.saturating_mul(8));
            while mask != 0 {
                let lane = first_lane(mask);
                mask &= mask.wrapping_sub(1);
                if let Some(jump) = handle(
                    arr.get(lane).copied().unwrap_or(0),
                    chunk_pos.saturating_add(lane),
                ) {
                    idx = jump;
                    continue 'outer;
                }
            }
        }
        let tail_base = base.saturating_add(chunks.len().saturating_mul(8));
        for (j, &b) in tail.iter().enumerate() {
            if let Some(jump) = handle(b, tail_base.saturating_add(j)) {
                idx = jump;
                continue 'outer;
            }
        }
        break;
    }
}

#[cfg(test)]
fn css_steps(css: &str) -> Vec<CssStep<'_>> {
    let mut steps = Vec::new();
    walk_css_steps_with_bang(css, |step, _| steps.push(step));
    steps
}

/// True when the at-rule or statement `text` starts with `@{name}`, in any case.
fn is_at_rule(text: &str, name: &str) -> bool {
    text.strip_prefix('@').is_some_and(|rest| {
        rest.get(..name.len())
            .is_some_and(|word| word.eq_ignore_ascii_case(name))
            && rest
                .get(name.len()..)
                .is_some_and(|tail| !tail.starts_with(is_ident_char))
    })
}

/// True when `item` holds a CSS `!important` flag (with optional whitespace after `!`),
/// without allocating a lowercase copy.
fn item_has_important(item: &str) -> bool {
    let bytes = item.as_bytes();
    if !bytes.contains(&b'!') {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = bytes
        .get(from..)
        .and_then(|s| s.iter().position(|&b| b == b'!'))
    {
        let bang = from.saturating_add(rel);
        let after = bang.saturating_add(1);
        if let Some(rest) = item.get(after..) {
            let trimmed = rest.trim_start();
            if trimmed
                .get(..9)
                .is_some_and(|head| head.eq_ignore_ascii_case("important"))
            {
                return true;
            }
        }
        from = after;
    }
    false
}

/// Every `!important` declaration in `css` as its enclosing at-rule and selector preludes
/// (cascade layers left out), joined by spaces, then `{property}`.
#[cfg(test)]
fn important_declarations(css: &str) -> Vec<String> {
    let mut found = analyze_vocs_sheet("", css).important_decls;
    found.sort();
    found
}

/// The entries of sorted `found` that sorted `audited` lacks (added), and the reverse (removed),
/// counting repeats.
fn fingerprint_diff<'a>(found: &'a [String], audited: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    let (mut new, mut old) = (
        found.iter().map(String::as_str).peekable(),
        audited.iter().copied().peekable(),
    );
    loop {
        match (new.peek(), old.peek()) {
            (Some(a), Some(b)) if a == b => {
                new.next();
                old.next();
            }
            (Some(a), Some(b)) if a < b => added.extend(new.next()),
            (Some(_) | None, Some(_)) => removed.extend(old.next()),
            (Some(_), None) => added.extend(new.next()),
            (None, None) => break,
        }
    }
    (added, removed)
}

fn important_violations_from_decls(mut found: Vec<String>) -> Vec<String> {
    found.sort();
    let mut audited = AUDITED_VOCS_IMPORTANT.to_vec();
    audited.sort_unstable();
    let (added, removed) = fingerprint_diff(&found, &audited);
    if added.is_empty() && removed.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "Vocs' page stylesheets changed their important declarations (added: {added:?}; removed: {removed:?}); a layered important beats every plain rule of _root.css, so check each added one against the theme, then update AUDITED_VOCS_IMPORTANT in xtask/src/docs/contract.rs"
    )]
}

/// A change in the important declarations of the Vocs stylesheets the pages link: an added one
/// may cancel a theme rule (a swap keeps the count, so the declarations themselves are compared).
#[cfg(test)]
fn vocs_important_violations(linked: &str) -> Vec<String> {
    important_violations_from_decls(analyze_vocs_sheet("", linked).important_decls)
}

/// The cascade premise for one stylesheet the pages link: every style rule of Vocs' own sheets
/// sits in a cascade layer (see [`UNLAYERED_AT_RULES`]), so the theme's plain rules beat them; the
/// unlayered code-group icons sheet may only style code titles.
#[cfg(test)]
fn sheet_cascade_violations(name: &str, css: &str) -> Vec<String> {
    analyze_vocs_sheet(name, css).cascade_violations
}

/// Streaming extraction of top-level `"version"` string from `vocs/package.json`, skipping all
/// other fields via `serde::de::IgnoredAny`.
struct PackageVersionScan<'a> {
    version: Option<std::borrow::Cow<'a, str>>,
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for PackageVersionScan<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PkgVisitor;

        impl<'de> serde::de::Visitor<'de> for PkgVisitor {
            type Value = PackageVersionScan<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut version = None;
                while let Some(key) = map.next_key::<BorrowedKey<'de>>()? {
                    if key.0 == "version" {
                        version = map.next_value::<MaybeStr<'de>>()?.0;
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(PackageVersionScan { version })
            }
        }

        deserializer.deserialize_map(PkgVisitor)
    }
}

/// The installed Vocs must be the release the theme was audited against.
fn vocs_version_violations(package_json: &str) -> Vec<String> {
    let version = serde_json::from_str::<PackageVersionScan<'_>>(package_json)
        .ok()
        .and_then(|pkg| pkg.version);
    match version.as_deref() {
        Some(AUDITED_VOCS_VERSION) => Vec::new(),
        Some(other) => vec![format!(
            "vocs is {other}, not the {AUDITED_VOCS_VERSION} that _root.css was audited against. The theme cancels {VOCS_PROPERTY_OVERRIDES} property by property, and a release that draws any of them another way passes every other check: re-check each in a browser at phone and desktop widths in both schemes, then update AUDITED_VOCS_VERSION in xtask/src/docs/contract.rs"
        )],
        None => vec![String::from(
            "vocs/package.json has no string `version`, so the audited Vocs release cannot be confirmed",
        )],
    }
}

#[cfg(test)]
mod streaming_parity_tests {
    use super::{
        AUDITED_VOCS_VERSION, VOCS_PROPERTY_OVERRIDES, important_declarations,
        is_override_document, search_index_violations, vocs_version_violations,
        without_css_comments,
    };

    fn ref_search_index_violations(name: &str, index: &str) -> Vec<String> {
        let ids = serde_json::from_str::<serde_json::Value>(index)
            .ok()
            .and_then(|value| {
                value.get("documentIds").and_then(|ids| {
                    ids.as_object().map(|ids| {
                        ids.values()
                            .filter_map(serde_json::Value::as_str)
                            .map(String::from)
                            .collect::<Vec<_>>()
                    })
                })
            });
        let Some(ids) = ids else {
            return vec![format!(
                "assets/{name}: not a search index with `documentIds`, so the override pages' absence from search cannot be checked"
            )];
        };
        ids.iter()
            .filter(|id| is_override_document(id))
            .take(1)
            .map(|id| {
                format!(
                    "assets/{name}: indexes an OpenAPI override page (`{id}`); its `searchPriority: 0` no longer keeps it out of search"
                )
            })
            .collect()
    }

    fn ref_vocs_version_violations(package_json: &str) -> Vec<String> {
        let version = serde_json::from_str::<serde_json::Value>(package_json)
            .ok()
            .and_then(|package| {
                package
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(String::from)
            });
        match version.as_deref() {
            Some(AUDITED_VOCS_VERSION) => Vec::new(),
            Some(other) => vec![format!(
                "vocs is {other}, not the {AUDITED_VOCS_VERSION} that _root.css was audited against. The theme cancels {VOCS_PROPERTY_OVERRIDES} property by property, and a release that draws any of them another way passes every other check: re-check each in a browser at phone and desktop widths in both schemes, then update AUDITED_VOCS_VERSION in xtask/src/docs/contract.rs"
            )],
            None => vec![String::from(
                "vocs/package.json has no string `version`, so the audited Vocs release cannot be confirmed",
            )],
        }
    }

    fn ref_without_css_comments(css: &str) -> String {
        let mut out = String::with_capacity(css.len());
        let mut quote: Option<char> = None;
        let mut chars = css.chars().peekable();
        while let Some(ch) = chars.next() {
            if let Some(open) = quote {
                out.push(ch);
                if ch == '\\' {
                    out.extend(chars.next());
                } else if ch == open {
                    quote = None;
                }
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                let mut prev = ' ';
                for next in chars.by_ref() {
                    if prev == '*' && next == '/' {
                        break;
                    }
                    prev = next;
                }
                out.push(' ');
                continue;
            }
            if matches!(ch, '"' | '\'') {
                quote = Some(ch);
            }
            out.push(ch);
        }
        out
    }

    #[test]
    fn streaming_minisearch_matches_dom_across_escapes_duplicates_and_malformed_json() {
        let cases = [
            // Clean index with nested arrays/objects and escaped strings
            r#"{"index":[["q\"uote\\slash",{"0":{"1":2}}],["\u0061\uD83D\uDE00",{"1":[1,2,3]}]],"documentIds":{"0":"/guides/cli#h","1":"openapi:get-health","2":null,"3":42,"4":{"nested":[true,false]}}}"#,
            // Escaped key name `doc\u0075mentIds` and escaped value `\/pages\/api-overrides\/v1`
            r#"{"doc\u0075mentIds":{"2":"\/pages\/api-overrides\/b","1":"\/pages\/api-overrides\/a"}}"#,
            // Duplicate inner key overwriting an override entry with a safe page
            r#"{"documentIds":{"0":"api-overrides/bad","0":"/guides/safe"}}"#,
            // Duplicate inner key overwriting safe with override
            r#"{"documentIds":{"0":"/guides/safe","0":"api-overrides/bad"}}"#,
            // Duplicate top-level documentIds (last wins)
            r#"{"documentIds":{"0":"api-overrides/old"},"documentIds":{"0":"/guides/new"}}"#,
            r#"{"documentIds":{"0":"/guides/ok"},"documentIds":[]}"#,
            // Non-object root or non-object documentIds or missing or malformed
            "[]",
            r#""just a string""#,
            "null",
            r#"{"documentIds":null}"#,
            r#"{"documentIds":["api-overrides/a"]}"#,
            r#"{"documentIds":{"0":"ok"} trailing garbage"#,
            r#"{"documentIds":{"0":"ok""#,
            "{}",
        ];
        for (i, payload) in cases.iter().enumerate() {
            assert_eq!(
                search_index_violations("s.json", payload),
                ref_search_index_violations("s.json", payload),
                "search_index_violations parity mismatch on case {i}: {payload}"
            );
        }
    }

    #[test]
    fn streaming_package_version_matches_dom_across_escapes_and_edge_cases() {
        let cases = [
            r#"{"name":"vocs","version":"2.14.1","exports":{"a":{"b":[1,true,null]}}}"#,
            r#"{"ver\u0073ion":"2.14.1"}"#,
            r#"{"version":"2.14.\u0031"}"#,
            r#"{"version":"2.15.0\"quoted\\path"}"#,
            r#"{"version":123}"#,
            r#"{"version":null}"#,
            r#"{"version":"2.15.0","version":"2.14.1"}"#,
            r#"{"version":"2.14.1","version":99}"#,
            "[]",
            r#"{"version":"2.14.1" broken"#,
        ];
        for (i, payload) in cases.iter().enumerate() {
            assert_eq!(
                vocs_version_violations(payload),
                ref_vocs_version_violations(payload),
                "vocs_version_violations parity mismatch on case {i}: {payload}"
            );
        }
    }

    #[test]
    fn css_comment_and_important_scanners_match_reference_on_strings_escapes_and_unclosed() {
        let css_cases = [
            "a{color:red}",
            r#"a/* comment */{content:"/* not comment */";background:url('/* also kept */')}"#,
            r#"a{content:"escaped \" /* still in string */ \\" /* real */ ;color:blue}"#,
            r"a{content:'escaped \' /* kept */';color:red}/* unclosed comment",
            "a{/*/*/color:red}",
            "a/* multi\nline */b{content:\"\\é/* kept */\";color:green}",
            "@layer vocs{a{color:red !IMPORTANT;margin:0 ! \t\n important;content:'!important'}}",
            "a{content:'!notimportant';border:1px solid !important}",
        ];
        for (i, css) in css_cases.iter().enumerate() {
            let expected_clean = ref_without_css_comments(css);
            assert_eq!(
                without_css_comments(css).as_ref(),
                expected_clean.as_str(),
                "without_css_comments parity mismatch on case {i}: {css}"
            );
            // Reference check for important_declarations parity via comment-free input
            let imp = important_declarations(css);
            if i == 6 {
                assert_eq!(
                    imp,
                    vec!["a{color}", "a{content}", "a{margin}"],
                    "case {i} must preserve exact BEFORE !important detection including quoted strings"
                );
            } else if i == 7 {
                assert_eq!(imp, vec!["a{border}"]);
            }
        }
    }
}

/// The built theme asset checked against itself, the pages and Vocs' own stylesheets.
#[cfg(test)]
fn theme_asset_violations(
    asset: &str,
    css: &str,
    pages: &[ParsedPage<'_>],
    bundle: &Bundle,
    vocs_css: &VocsCss,
) -> Vec<String> {
    let mut violations: Vec<String> = root_css_violations(css)
        .into_iter()
        .map(|v| format!("{asset}: {v}"))
        .collect();
    violations.extend(missing_hooks(css, pages, &bundle.client_hooks));
    violations.extend(missing_elements(css, pages));
    violations.extend(unconsumed_vocs_tokens(css, vocs_css));
    violations.extend(lightning_toggle_violations(css, &vocs_css.linked));
    violations.extend(vocs_important_violations(&vocs_css.linked));
    let mut needles = [false; VOCS_CSS_NEEDLES.len()];
    for (slot, &(needle, _)) in needles.iter_mut().zip(&VOCS_CSS_NEEDLES) {
        *slot = vocs_css.linked.contains(needle);
    }
    push_theme_tail_violations(asset, css, needles, &mut violations);
    violations
}

/// The attributes of an opening tag (from `<` up to, not including, `>`), in order: each name, and
/// its value without quotes when it has one.
struct TagAttributes<'a> {
    rest: &'a str,
}

impl<'a> TagAttributes<'a> {
    fn new(open: &'a str) -> Self {
        let after = open.get(1..).unwrap_or("");
        Self {
            rest: after.get(element_name(after).len()..).unwrap_or(""),
        }
    }
}

impl<'a> Iterator for TagAttributes<'a> {
    type Item = (&'a str, Option<&'a str>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let rest = self
                .rest
                .trim_start_matches(|c: char| c.is_whitespace() || c == '/');
            if rest.is_empty() {
                self.rest = rest;
                return None;
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '=' || c == '/')
                .unwrap_or(rest.len());
            let name = rest.get(..end).unwrap_or("");
            let mut tail = rest.get(end..).unwrap_or("").trim_start();
            let mut value = None;
            if let Some(after_eq) = tail.strip_prefix('=') {
                let after = after_eq.trim_start();
                let (found, left) =
                    if let Some(quote @ (b'"' | b'\'')) = after.as_bytes().first().copied() {
                        let body = after.get(1..).unwrap_or("");
                        let close = find_byte_swar(body.as_bytes(), quote).unwrap_or(body.len());
                        (
                            body.get(..close).unwrap_or(""),
                            body.get(close.saturating_add(1)..).unwrap_or(""),
                        )
                    } else {
                        let close = after.find(char::is_whitespace).unwrap_or(after.len());
                        (
                            after.get(..close).unwrap_or(""),
                            after.get(close..).unwrap_or(""),
                        )
                    };
                value = Some(found);
                tail = left;
            }
            self.rest = tail;
            if !name.is_empty() {
                return Some((name, value));
            }
        }
    }
}

/// The value of attribute `name` in one opening tag.
#[cfg(test)]
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    TagAttributes::new(tag)
        .find(|(found, _)| found.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| value)
}

/// The `href` of every `<link rel="stylesheet">`.
#[cfg(test)]
fn stylesheet_hrefs<'a>(page: &ParsedPage<'a>) -> BTreeSet<&'a str> {
    page.named("link")
        .filter(|open| {
            attribute(open, "rel").is_some_and(|rel| {
                rel.split_whitespace()
                    .any(|token| token.eq_ignore_ascii_case("stylesheet"))
            })
        })
        .filter_map(|open| attribute(open, "href"))
        .collect()
}

/// The `href` of every `<link rel="stylesheet">` that points at the `_root` asset.
#[cfg(test)]
fn root_stylesheet_hrefs<'a>(page: &ParsedPage<'a>) -> BTreeSet<&'a str> {
    stylesheet_hrefs(page)
        .into_iter()
        .filter(|href| href.contains(ROOT_CSS_PREFIX))
        .collect()
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// The identifier that starts at byte `at` of `text`.
fn ident_at(text: &str, at: usize) -> &str {
    let rest = text.get(at..).unwrap_or("");
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    rest.get(..i).unwrap_or("")
}

/// Every attribute name inside an attribute selector of `css` (`[name]`, `[name=value]`, …),
/// ignoring `[` tokens inside quoted CSS strings (`#582` #18).
fn attribute_names(css: &str) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in css.char_indices() {
        if let Some(open) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' => {
                let name = ident_at(css, idx.saturating_add(1));
                if !name.is_empty() {
                    out.insert(name);
                }
            }
            _ => {}
        }
    }
    out
}

/// Every attribute the theme names that no page renders. A [`CLIENT_ONLY_HOOKS`] entry passes
/// when `client_hooks` (the ones a JS chunk renders) holds it instead.
fn missing_hooks(
    css: &str,
    pages: &[ParsedPage<'_>],
    client_hooks: &BTreeSet<&'static str>,
) -> Vec<String> {
    let needed = attribute_names(css);
    let mut unseen: HashSet<&str> = needed
        .iter()
        .copied()
        .filter(|name| !CLIENT_ONLY_HOOKS.contains(name))
        .collect();
    if !unseen.is_empty() {
        'scan: for page in pages {
            for open in page.tags() {
                for (name, _) in TagAttributes::new(open) {
                    if unseen.remove(name) && unseen.is_empty() {
                        break 'scan;
                    }
                }
            }
        }
    }
    needed
        .into_iter()
        .filter_map(|name| {
            if CLIENT_ONLY_HOOKS.contains(&name) {
                return (!client_hooks.contains(name)).then(|| {
                    format!("`[{name}]` in the theme is client-only, but no `assets/*.js` chunk renders it (renamed by Vocs?)")
                });
            }
            unseen.contains(name).then(|| {
                format!("`[{name}]` in the theme matches no element on any page (renamed by Vocs?)")
            })
        })
        .collect()
}

/// One compound selector of the theme, reduced to what a page must render: an element name, the
/// attributes it is qualified with, and for a leading `:is(a, b)` of bare element names, those
/// names. Classes, ids and pseudo-classes (with their arguments) are left out.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Compound<'a> {
    tag: Option<&'a str>,
    attrs: Vec<&'a str>,
    any_of: Vec<&'a str>,
}

impl Compound<'_> {
    /// The compound as the theme writes it, for messages.
    fn render(&self) -> String {
        let mut out = String::from(self.tag.unwrap_or(""));
        if !self.any_of.is_empty() {
            let _ = write!(out, ":is({})", self.any_of.join(", "));
        }
        for attr in &self.attrs {
            let _ = write!(out, "[{attr}]");
        }
        out
    }

    fn names_client_only_hook(&self) -> bool {
        self.attrs
            .iter()
            .any(|attr| CLIENT_ONLY_HOOKS.contains(attr))
    }

    /// True when the opening tag `open` (from `<` up to, not including, `>`) matches.
    fn matches(&self, open: &str) -> bool {
        let name = element_name(open.get(1..).unwrap_or(""));
        self.tag.is_none_or(|tag| name.eq_ignore_ascii_case(tag))
            && (self.any_of.is_empty()
                || self.any_of.iter().any(|tag| name.eq_ignore_ascii_case(tag)))
            && self.attrs.iter().all(|attr| has_attribute(open, attr))
    }
}

/// The element name at the start of `text` (after its `<` or `</`).
fn element_name(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_alphanumeric() || b == b'-' {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    text.get(..i).unwrap_or("")
}

/// True when the opening tag `open` carries the attribute `name`, with or without a value.
fn has_attribute(open: &str, name: &str) -> bool {
    TagAttributes::new(open).any(|(found, _)| found.eq_ignore_ascii_case(name))
}

/// Every complex selector of the minified `css`, one per comma-separated item of each rule's
/// prelude, skipping braces/semicolons inside quoted CSS strings (`#582` #18). At-rule preludes
/// (`@media …`) are skipped; the rules inside them are not.
fn selectors(css: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut prelude_start = 0_usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in css.char_indices() {
        if let Some(open) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' => {
                let prelude = css.get(prelude_start..idx).unwrap_or("").trim();
                if !prelude.starts_with('@') {
                    out.extend(split_selector_list(prelude));
                }
                prelude_start = idx.saturating_add(1);
            }
            '}' | ';' => prelude_start = idx.saturating_add(1),
            _ => {}
        }
    }
    out
}

/// Splits a selector list at its top-level commas (not those inside `(…)` or `[…]`).
pub(super) fn split_selector_list(list: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    for (idx, ch) in list.char_indices() {
        match ch {
            '(' | '[' => depth = depth.saturating_add(1),
            ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(list.get(start..idx).unwrap_or("").trim());
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    parts.push(list.get(start..).unwrap_or("").trim());
    parts.retain(|part| !part.is_empty());
    parts
}

/// The compounds of one complex selector, each with the combinator that joins it to the previous
/// one (`' '` for a descendant, `'>'`, `'+'` or `'~'`; `' '` for the first).
pub(super) fn compounds(selector: &str) -> Vec<(char, &str)> {
    let mut out = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    let mut combinator = ' ';
    let mut pending = ' ';
    for (idx, ch) in selector.char_indices() {
        let separates = depth == 0 && (ch.is_whitespace() || matches!(ch, '>' | '+' | '~'));
        match ch {
            '(' | '[' => depth = depth.saturating_add(1),
            ')' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if separates {
            let text = selector.get(start..idx).unwrap_or("");
            if !text.is_empty() {
                out.push((combinator, text));
                pending = ' ';
            }
            if ch != ' ' && !ch.is_whitespace() {
                pending = ch;
            }
            combinator = pending;
            start = idx.saturating_add(ch.len_utf8());
        }
    }
    let text = selector.get(start..).unwrap_or("");
    if !text.is_empty() {
        out.push((combinator, text));
    }
    out
}

/// Reduces one compound selector to a [`Compound`].
fn parse_compound(text: &str) -> Compound<'_> {
    let tag =
        Some(element_name(text)).filter(|name| name.starts_with(|c: char| c.is_ascii_alphabetic()));
    let mut attrs = Vec::new();
    let mut depth = 0_usize;
    for (idx, ch) in text.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            '[' if depth == 0 => attrs.push(ident_at(text, idx.saturating_add(1))),
            _ => {}
        }
    }
    attrs.retain(|attr| !attr.is_empty());
    let any_of = text
        .strip_prefix(":is(")
        .and_then(|rest| rest.get(..rest.find(')')?))
        .map(|list| list.split(',').map(str::trim).collect::<Vec<_>>())
        .filter(|names| {
            names
                .iter()
                .all(|name| !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric()))
        })
        .unwrap_or_default();
    Compound { tag, attrs, any_of }
}

/// What the theme needs the pages to render: every compound that names an element and an
/// attribute, or two attributes (a lone attribute is [`missing_hooks`]' job), and every
/// `parent > child` pair in which either side names an attribute.
fn required_structure(
    css: &str,
) -> (
    BTreeSet<Compound<'_>>,
    BTreeSet<(Compound<'_>, Compound<'_>)>,
) {
    let mut elements = BTreeSet::new();
    let mut children = BTreeSet::new();
    for selector in selectors(css) {
        let mut previous: Option<Compound<'_>> = None;
        for (combinator, text) in compounds(selector) {
            let compound = parse_compound(text);
            let named = compound.tag.is_some() || !compound.any_of.is_empty();
            let usable = !compound.names_client_only_hook();
            if usable
                && compound.any_of.is_empty()
                && compound.attrs.len() >= if named { 1 } else { 2 }
            {
                elements.insert(compound.clone());
            }
            if let Some(parent) = previous.as_ref().filter(|_| combinator == '>' && usable) {
                let parent_named = parent.tag.is_some() || !parent.attrs.is_empty();
                let child_named = named || !compound.attrs.is_empty();
                if parent_named
                    && child_named
                    && !parent.names_client_only_hook()
                    && (!parent.attrs.is_empty() || !compound.attrs.is_empty())
                {
                    children.insert((parent.clone(), compound.clone()));
                }
            }
            previous = Some(compound);
        }
    }
    (elements, children)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagTrigger {
    None,
    Inspect,
}

#[inline]
fn is_bad_shiki_hash(bytes: &[u8], hash: usize) -> bool {
    hash > 0
        && bytes.get(hash.saturating_sub(1)) == Some(&b':')
        && bytes
            .get(hash.saturating_add(1)..hash.saturating_add(3))
            .is_some_and(|pair| {
                matches!(
                    pair,
                    &[h0, h1]
                        if matches!([h0 | 0x20, h1 | 0x20], [b'd', b'7'] | [b'6', b'a'] | [b'7', b'6'])
                )
            })
}

/// Scans a quoted HTML attribute value `bytes[start..]` for its closing `quote`, simultaneously
/// checking via 8-byte SWAR whether any `:#d7`, `:#6a`, or `:#76` unreplaced Shiki hex occurs.
#[inline]
fn scan_quoted_for_close_and_shiki(
    bytes: &[u8],
    start: usize,
    quote: u8,
) -> (Option<usize>, TagTrigger) {
    let mut trig = TagTrigger::None;
    let Some(tail) = bytes.get(start..) else {
        return (None, trig);
    };
    let (chunks, rem) = tail.as_chunks::<8>();
    let mut carry_h = 0u64;
    for (ci, &arr) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(arr);
        let lo = word | 0x2020_2020_2020_2020;
        let mq = swar_eq_mask(word, quote);
        let mh = swar_eq_mask(word, b'#');
        let h_next = ((mh << 8) | carry_h)
            & (swar_eq_mask(lo, b'd') | swar_eq_mask(word, b'6') | swar_eq_mask(word, b'7'));
        carry_h = mh >> 56;
        let mut mask = mq | h_next;
        if mask == 0 {
            continue;
        }
        let chunk_pos = start.saturating_add(ci.saturating_mul(8));
        while mask != 0 {
            let lane = first_lane(mask);
            mask &= mask.wrapping_sub(1);
            let abs = chunk_pos.saturating_add(lane);
            if arr.get(lane).copied() == Some(quote) {
                return (Some(abs), trig);
            }
            if abs > 0 && is_bad_shiki_hash(bytes, abs.saturating_sub(1)) {
                trig = TagTrigger::Inspect;
            }
        }
    }
    let rem_base = start.saturating_add(chunks.len().saturating_mul(8));
    let mut prev_hash = carry_h != 0;
    for (j, &b) in rem.iter().enumerate() {
        let abs = rem_base.saturating_add(j);
        if b == quote {
            return (Some(abs), trig);
        }
        if prev_hash && is_bad_shiki_hash(bytes, abs.saturating_sub(1)) {
            trig = TagTrigger::Inspect;
        }
        prev_hash = b == b'#';
    }
    (None, trig)
}

/// Index of the `>` that ends the tag starting at `tag` (`<…`), outside single- or double-quoted
/// attribute values (`#582` #11), using 8-byte/16-byte SWAR.
fn tag_end(tag: &str) -> usize {
    let bytes = tag.as_bytes();
    let mut pos = 0usize;
    while let Some(tail) = bytes.get(pos..) {
        let Some(rel) = find_three_bytes_swar(tail, b'>', b'"', b'\'') else {
            return tag.len();
        };
        let idx = pos.saturating_add(rel);
        let Some(&b) = bytes.get(idx) else {
            return tag.len();
        };
        if b == b'>' {
            return idx;
        }
        let after = idx.saturating_add(1);
        let Some(close_rel) = bytes.get(after..).and_then(|s| find_byte_swar(s, b)) else {
            return tag.len();
        };
        pos = after.saturating_add(close_rel).saturating_add(1);
    }
    tag.len()
}

/// Single-pass SWAR `tag_end` for `fast_page` that simultaneously detects both ASCII
/// case-insensitive `v-` outside quotes (required by `data-v-ask-ai*`, `data-v-copy-for-ai*`, and
/// `data-v-openapi-*`) and `:#d7`/`:#6a`/`:#76` anywhere in the tag (quoted or unquoted).
fn tag_end_and_triggers(tag: &str) -> (usize, TagTrigger) {
    let bytes = tag.as_bytes();
    let mut pos = 0usize;
    let mut trig = TagTrigger::None;
    'outer: while let Some(tail) = bytes.get(pos..) {
        let base = pos;
        let (chunks, rem) = tail.as_chunks::<8>();
        for (ci, &arr) in chunks.iter().enumerate() {
            let word = u64::from_le_bytes(arr);
            let mut mask = swar_eq_mask(word, b'>')
                | swar_eq_mask(word, b'"')
                | swar_eq_mask(word, b'\'')
                | swar_eq_mask(word, b'#')
                | swar_eq_mask(word | 0x2020_2020_2020_2020, b'v');
            if mask == 0 {
                continue;
            }
            let chunk_pos = base.saturating_add(ci.saturating_mul(8));
            while mask != 0 {
                let lane = first_lane(mask);
                mask &= mask.wrapping_sub(1);
                let b = arr.get(lane).copied().unwrap_or(0);
                let abs = chunk_pos.saturating_add(lane);
                if b == b'>' {
                    return (abs, trig);
                }
                if b == b'"' || b == b'\'' {
                    let (close, q_trig) =
                        scan_quoted_for_close_and_shiki(bytes, abs.saturating_add(1), b);
                    if q_trig == TagTrigger::Inspect {
                        trig = TagTrigger::Inspect;
                    }
                    let Some(close_pos) = close else {
                        return (tag.len(), trig);
                    };
                    pos = close_pos.saturating_add(1);
                    continue 'outer;
                }
                if (b == b'#' && is_bad_shiki_hash(bytes, abs))
                    || ((b | 0x20) == b'v' && bytes.get(abs.saturating_add(1)) == Some(&b'-'))
                {
                    trig = TagTrigger::Inspect;
                }
            }
        }
        let rem_base = base.saturating_add(chunks.len().saturating_mul(8));
        for (j, &b) in rem.iter().enumerate() {
            let abs = rem_base.saturating_add(j);
            if b == b'>' {
                return (abs, trig);
            }
            if b == b'"' || b == b'\'' {
                let (close, q_trig) =
                    scan_quoted_for_close_and_shiki(bytes, abs.saturating_add(1), b);
                if q_trig == TagTrigger::Inspect {
                    trig = TagTrigger::Inspect;
                }
                let Some(close_pos) = close else {
                    return (tag.len(), trig);
                };
                pos = close_pos.saturating_add(1);
                continue 'outer;
            }
            if (b == b'#' && is_bad_shiki_hash(bytes, abs))
                || ((b | 0x20) == b'v' && bytes.get(abs.saturating_add(1)) == Some(&b'-'))
            {
                trig = TagTrigger::Inspect;
            }
        }
        return (tag.len(), trig);
    }
    (tag.len(), trig)
}

#[inline]
const fn is_raw_text_element(name: &str) -> bool {
    match name.len() {
        5 => name.eq_ignore_ascii_case("style"),
        6 => name.eq_ignore_ascii_case("script"),
        _ => false,
    }
}

#[inline]
const fn is_void_element(name: &str) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case("br") || name.eq_ignore_ascii_case("hr"),
        3 => {
            name.eq_ignore_ascii_case("col")
                || name.eq_ignore_ascii_case("img")
                || name.eq_ignore_ascii_case("wbr")
        }
        4 => {
            name.eq_ignore_ascii_case("area")
                || name.eq_ignore_ascii_case("base")
                || name.eq_ignore_ascii_case("link")
                || name.eq_ignore_ascii_case("meta")
        }
        5 => {
            name.eq_ignore_ascii_case("embed")
                || name.eq_ignore_ascii_case("input")
                || name.eq_ignore_ascii_case("param")
                || name.eq_ignore_ascii_case("track")
        }
        6 => name.eq_ignore_ascii_case("source"),
        _ => false,
    }
}

/// Finds the byte offset of an ASCII-case-insensitive closing tag `</name` followed by HTML
/// tag delimiter whitespace, `/`, or `>` (`#582` #11).
fn find_raw_text_end_tag(body: &str, tag_name: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let needle = tag_name.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = body.get(from..).and_then(|s| s.find("</")) {
        let start = from.saturating_add(rel);
        let after = start.saturating_add(2);
        let end = after.saturating_add(needle.len());
        if let Some(cand) = bytes.get(after..end)
            && cand.eq_ignore_ascii_case(needle)
        {
            let next = bytes.get(end).copied();
            if next.is_none_or(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>')) {
                return Some(start);
            }
        }
        from = after;
    }
    None
}

/// Every element of `html` as its opening tag (from `<` up to, not including, `>`) and the index
/// of its parent element. Comments and the content of `<script>` and `<style>` are skipped.
fn elements(html: &str) -> Vec<Element<'_>> {
    let mut out: Vec<Element<'_>> = Vec::with_capacity(html.len() / 64);
    let mut open: Vec<(usize, &str)> = Vec::with_capacity(32);
    let mut pos = 0_usize;
    while let Some(offset) = html.get(pos..).and_then(|rest| rest.find('<')) {
        let at = pos.saturating_add(offset);
        let rest = html.get(at..).unwrap_or("");
        if rest.starts_with("<!--") {
            pos = rest
                .find("-->")
                .map_or(html.len(), |end| at.saturating_add(end).saturating_add(3));
        } else if let Some(closing) = rest.strip_prefix("</") {
            let name = element_name(closing);
            if let Some(depth) = open
                .iter()
                .rposition(|(_, open_name)| open_name.eq_ignore_ascii_case(name))
            {
                open.truncate(depth);
            }
            pos = at.saturating_add(tag_end(rest)).saturating_add(1);
        } else if rest.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic) {
            let end = tag_end(rest);
            let tag = rest.get(..end).unwrap_or(rest);
            let name = element_name(rest.get(1..).unwrap_or(""));
            let index = out.len();
            out.push((tag, open.last().map(|(parent, _)| *parent)));
            pos = at.saturating_add(end).saturating_add(1);
            if is_raw_text_element(name) {
                pos = html
                    .get(pos..)
                    .and_then(|body| find_raw_text_end_tag(body, name))
                    .map_or(html.len(), |found| pos.saturating_add(found));
            } else if !(tag.ends_with('/') || is_void_element(name)) {
                open.push((index, name));
            }
        } else {
            pos = at.saturating_add(1);
        }
    }
    out
}

/// Sentinel tag ID for elements whose tag name appears in no required CSS compound.
const NO_TAG_ID: u16 = u16::MAX;

/// Compiled tag-name predicate for a [`Compound`] when total distinct tags <= 128.
#[derive(Clone, Copy)]
enum TagMatcher {
    Any,
    One(u16),
    AnyOf(u128),
    Impossible,
}

impl TagMatcher {
    fn matches(self, tid: u16) -> bool {
        match self {
            Self::Any => true,
            Self::One(want) => tid == want,
            Self::AnyOf(mask) => tid != NO_TAG_ID && (mask & (1u128 << u32::from(tid))) != 0,
            Self::Impossible => false,
        }
    }
}

/// Zero-allocation ASCII-case-insensitive lookup against a map with lowercase ASCII keys.
fn lookup_ascii_lower<T: Copy>(map: &HashMap<String, T>, s: &str) -> Option<T> {
    if !s.bytes().any(|b| b.is_ascii_uppercase()) {
        return map.get(s).copied();
    }
    let mut buf = [0u8; 64];
    if let Some(slot) = buf.get_mut(..s.len()) {
        for (dst, &src) in slot.iter_mut().zip(s.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower) = std::str::from_utf8(slot) {
            return map.get(lower).copied();
        }
    }
    let lower = s.to_ascii_lowercase();
    map.get(lower.as_str()).copied()
}

/// Interns `name` (ASCII-lowercased) into `map`, returning its bit/slot index if within `128`.
fn intern_ascii_lower_128(map: &mut HashMap<String, u16>, name: &str) -> Option<u16> {
    if let Some(id) = lookup_ascii_lower(map, name) {
        return Some(id);
    }
    let next = u16::try_from(map.len()).ok()?;
    if next >= 128 {
        return None;
    }
    map.insert(name.to_ascii_lowercase(), next);
    Some(next)
}

#[derive(Clone, Copy)]
struct CompiledCompound {
    tag: TagMatcher,
    attr_mask: u128,
}

impl CompiledCompound {
    fn matches(self, tid: u16, attrs: u128) -> bool {
        self.tag.matches(tid) && (attrs & self.attr_mask) == self.attr_mask
    }
}

fn compile_compound(
    compound: &Compound<'_>,
    tag_ids: &mut HashMap<String, u16>,
    attr_ids: &mut HashMap<String, u16>,
) -> Option<CompiledCompound> {
    let mut attr_mask = 0u128;
    for attr in &compound.attrs {
        let bit = intern_ascii_lower_128(attr_ids, attr)?;
        attr_mask |= 1u128 << u32::from(bit);
    }
    let tag = if let Some(t) = compound.tag {
        let tid = intern_ascii_lower_128(tag_ids, t)?;
        if !compound.any_of.is_empty()
            && !compound
                .any_of
                .iter()
                .any(|cand| cand.eq_ignore_ascii_case(t))
        {
            TagMatcher::Impossible
        } else {
            TagMatcher::One(tid)
        }
    } else if !compound.any_of.is_empty() {
        let mut mask = 0u128;
        for cand in &compound.any_of {
            let tid = intern_ascii_lower_128(tag_ids, cand)?;
            mask |= 1u128 << u32::from(tid);
        }
        TagMatcher::AnyOf(mask)
    } else {
        TagMatcher::Any
    };
    Some(CompiledCompound { tag, attr_mask })
}

struct CompiledStructureIndex {
    tag_ids: HashMap<String, u16>,
    attr_ids: HashMap<String, u16>,
    tag_first_bytes: u128,
    attr_first_bytes: u128,
    elem_by_tag: Vec<Vec<(usize, u128)>>,
    elem_other: Vec<(usize, CompiledCompound)>,
    pair_by_child_tag: Vec<Vec<(usize, CompiledCompound, u128)>>,
    pair_other: Vec<(usize, CompiledCompound, CompiledCompound)>,
    parent_tag_mask: u128,
    any_wildcard_parent: bool,
    elems_remaining: usize,
    pairs_remaining: usize,
}

#[derive(Clone, Copy)]
enum ByteCase {
    Exact,
    AsciiLower,
}

fn ascii_first_byte_mask<'a>(keys: impl Iterator<Item = &'a str>, case: ByteCase) -> u128 {
    let mut mask = 0u128;
    for k in keys {
        if let Some(&b) = k.as_bytes().first() {
            let idx = match case {
                ByteCase::Exact => b,
                ByteCase::AsciiLower => b.to_ascii_lowercase(),
            };
            if idx < 128 {
                mask |= 1u128 << u32::from(idx);
            }
        }
    }
    mask
}

impl CompiledStructureIndex {
    fn build(
        elements_list: &[Compound<'_>],
        pairs_list: &[(Compound<'_>, Compound<'_>)],
    ) -> Option<Self> {
        let mut tag_ids = HashMap::new();
        let mut attr_ids = HashMap::new();
        let mut compiled_elems = Vec::with_capacity(elements_list.len());
        for c in elements_list {
            compiled_elems.push(compile_compound(c, &mut tag_ids, &mut attr_ids)?);
        }
        let mut compiled_pairs = Vec::with_capacity(pairs_list.len());
        for (p, c) in pairs_list {
            let cp = compile_compound(p, &mut tag_ids, &mut attr_ids)?;
            let cc = compile_compound(c, &mut tag_ids, &mut attr_ids)?;
            compiled_pairs.push((cp, cc));
        }

        let num_tags = tag_ids.len();
        let mut elem_by_tag = vec![Vec::new(); num_tags];
        let mut elem_other = Vec::new();
        let mut elems_remaining = 0usize;
        for (idx, c) in compiled_elems.into_iter().enumerate() {
            match c.tag {
                TagMatcher::One(tid) => {
                    if let Some(bucket) = elem_by_tag.get_mut(usize::from(tid)) {
                        bucket.push((idx, c.attr_mask));
                        elems_remaining = elems_remaining.saturating_add(1);
                    }
                }
                TagMatcher::Any | TagMatcher::AnyOf(_) => {
                    elem_other.push((idx, c));
                    elems_remaining = elems_remaining.saturating_add(1);
                }
                TagMatcher::Impossible => {}
            }
        }

        let mut pair_by_child_tag = vec![Vec::new(); num_tags];
        let mut pair_other = Vec::new();
        let mut parent_tag_mask = 0u128;
        let mut any_wildcard_parent = false;
        let mut pairs_remaining = 0usize;
        for (idx, (cp, cc)) in compiled_pairs.into_iter().enumerate() {
            if matches!(cp.tag, TagMatcher::Impossible) || matches!(cc.tag, TagMatcher::Impossible)
            {
                continue;
            }
            match cp.tag {
                TagMatcher::Any => any_wildcard_parent = true,
                TagMatcher::One(tid) => parent_tag_mask |= 1u128 << u32::from(tid),
                TagMatcher::AnyOf(mask) => parent_tag_mask |= mask,
                TagMatcher::Impossible => {}
            }
            match cc.tag {
                TagMatcher::One(tid) => {
                    if let Some(bucket) = pair_by_child_tag.get_mut(usize::from(tid)) {
                        bucket.push((idx, cp, cc.attr_mask));
                        pairs_remaining = pairs_remaining.saturating_add(1);
                    }
                }
                TagMatcher::Any | TagMatcher::AnyOf(_) => {
                    pair_other.push((idx, cp, cc));
                    pairs_remaining = pairs_remaining.saturating_add(1);
                }
                TagMatcher::Impossible => {}
            }
        }

        let tag_first_bytes =
            ascii_first_byte_mask(tag_ids.keys().map(String::as_str), ByteCase::AsciiLower);
        let attr_first_bytes =
            ascii_first_byte_mask(attr_ids.keys().map(String::as_str), ByteCase::AsciiLower);
        Some(Self {
            tag_ids,
            attr_ids,
            tag_first_bytes,
            attr_first_bytes,
            elem_by_tag,
            elem_other,
            pair_by_child_tag,
            pair_other,
            parent_tag_mask,
            any_wildcard_parent,
            elems_remaining,
            pairs_remaining,
        })
    }

    fn scan_page(
        &mut self,
        tree: &[Element<'_>],
        node_sigs: &mut Vec<(u16, u128)>,
        matched_elems: &mut [bool],
        matched_pairs: &mut [bool],
    ) {
        node_sigs.clear();
        node_sigs.reserve(tree.len());
        for &(open, parent_idx) in tree {
            if self.elems_remaining == 0 && self.pairs_remaining == 0 {
                break;
            }
            let name = element_name(open.get(1..).unwrap_or(""));
            let tid = lookup_ascii_lower(&self.tag_ids, name).unwrap_or(NO_TAG_ID);
            let tid_usize = usize::from(tid);

            let check_elem_bucket = tid != NO_TAG_ID
                && self
                    .elem_by_tag
                    .get(tid_usize)
                    .is_some_and(|b| !b.is_empty());
            let check_elem = check_elem_bucket || !self.elem_other.is_empty();
            let check_pair_bucket = parent_idx.is_some()
                && tid != NO_TAG_ID
                && self
                    .pair_by_child_tag
                    .get(tid_usize)
                    .is_some_and(|b| !b.is_empty());
            let check_pair =
                check_pair_bucket || (parent_idx.is_some() && !self.pair_other.is_empty());
            let needed_as_parent = self.pairs_remaining > 0
                && (self.any_wildcard_parent
                    || (tid != NO_TAG_ID
                        && (self.parent_tag_mask & (1u128 << u32::from(tid))) != 0));

            let mut attr_mask = 0u128;
            if (check_elem || check_pair || needed_as_parent) && !self.attr_ids.is_empty() {
                for (attr_name, _) in TagAttributes::new(open) {
                    if let Some(bit) = lookup_ascii_lower(&self.attr_ids, attr_name) {
                        attr_mask |= 1u128 << u32::from(bit);
                    }
                }
            }
            node_sigs.push((tid, attr_mask));

            if check_elem {
                self.match_element_buckets(tid, attr_mask, matched_elems);
            }
            if check_pair
                && let Some((p_tid, p_attrs)) =
                    parent_idx.and_then(|pidx| node_sigs.get(pidx).copied())
            {
                self.match_pair_buckets(tid, attr_mask, p_tid, p_attrs, matched_pairs);
            }
        }
    }

    fn match_element_buckets(&mut self, tid: u16, attr_mask: u128, matched_elems: &mut [bool]) {
        if tid != NO_TAG_ID
            && let Some(bucket) = self.elem_by_tag.get_mut(usize::from(tid))
        {
            let mut i = 0usize;
            while i < bucket.len() {
                if let Some(&(orig_idx, req_mask)) = bucket.get(i)
                    && (attr_mask & req_mask) == req_mask
                {
                    if let Some(flag) = matched_elems.get_mut(orig_idx) {
                        *flag = true;
                    }
                    bucket.swap_remove(i);
                    self.elems_remaining = self.elems_remaining.saturating_sub(1);
                    continue;
                }
                i = i.saturating_add(1);
            }
        }
        let mut i = 0usize;
        while i < self.elem_other.len() {
            if let Some(&(orig_idx, compiled)) = self.elem_other.get(i)
                && compiled.matches(tid, attr_mask)
            {
                if let Some(flag) = matched_elems.get_mut(orig_idx) {
                    *flag = true;
                }
                self.elem_other.swap_remove(i);
                self.elems_remaining = self.elems_remaining.saturating_sub(1);
                continue;
            }
            i = i.saturating_add(1);
        }
    }

    fn match_pair_buckets(
        &mut self,
        tid: u16,
        attr_mask: u128,
        p_tid: u16,
        p_attrs: u128,
        matched_pairs: &mut [bool],
    ) {
        if tid != NO_TAG_ID
            && let Some(bucket) = self.pair_by_child_tag.get_mut(usize::from(tid))
        {
            let mut i = 0usize;
            while i < bucket.len() {
                if let Some(&(orig_idx, parent_c, child_req_mask)) = bucket.get(i)
                    && (attr_mask & child_req_mask) == child_req_mask
                    && parent_c.matches(p_tid, p_attrs)
                {
                    if let Some(flag) = matched_pairs.get_mut(orig_idx) {
                        *flag = true;
                    }
                    bucket.swap_remove(i);
                    self.pairs_remaining = self.pairs_remaining.saturating_sub(1);
                    continue;
                }
                i = i.saturating_add(1);
            }
        }
        let mut i = 0usize;
        while i < self.pair_other.len() {
            if let Some(&(orig_idx, parent_c, child_c)) = self.pair_other.get(i)
                && child_c.matches(tid, attr_mask)
                && parent_c.matches(p_tid, p_attrs)
            {
                if let Some(flag) = matched_pairs.get_mut(orig_idx) {
                    *flag = true;
                }
                self.pair_other.swap_remove(i);
                self.pairs_remaining = self.pairs_remaining.saturating_sub(1);
                continue;
            }
            i = i.saturating_add(1);
        }
    }

    fn plan_tag(&self, name: &str, acc: &WorkerAcc) -> (u16, bool, bool, usize) {
        if acc.elems_rem == 0 && acc.pairs_rem == 0 {
            return (NO_TAG_ID, false, false, 0);
        }
        let tb = name
            .as_bytes()
            .first()
            .copied()
            .unwrap_or(0)
            .to_ascii_lowercase();
        let tid = if tb < 128 && (self.tag_first_bytes & (1u128 << u32::from(tb))) != 0 {
            lookup_ascii_lower(&self.tag_ids, name).unwrap_or(NO_TAG_ID)
        } else {
            NO_TAG_ID
        };
        let tu = usize::from(tid);
        let ce = acc.elems_rem > 0
            && ((tid != NO_TAG_ID && self.elem_by_tag.get(tu).is_some_and(|b| !b.is_empty()))
                || !self.elem_other.is_empty());
        let cp = acc.pairs_rem > 0
            && !acc.open_stack.is_empty()
            && ((tid != NO_TAG_ID
                && self
                    .pair_by_child_tag
                    .get(tu)
                    .is_some_and(|b| !b.is_empty()))
                || !self.pair_other.is_empty());
        let np = acc.pairs_rem > 0
            && (self.any_wildcard_parent
                || (tid != NO_TAG_ID && (self.parent_tag_mask & (1u128 << u32::from(tid))) != 0));
        (
            tid,
            ce,
            cp,
            usize::from((ce || cp || np) && !self.attr_ids.is_empty()),
        )
    }

    fn match_tag_ro(
        &self,
        tid: u16,
        attr_mask: u128,
        parent: Option<(u16, u128)>,
        acc: &mut WorkerAcc,
    ) {
        let mark = |slots: &mut [bool], rem: &mut usize, idx: usize| {
            if let Some(slot) = slots.get_mut(idx)
                && !*slot
            {
                *slot = true;
                *rem = rem.saturating_sub(1);
            }
        };
        if acc.elems_rem > 0 {
            if tid != NO_TAG_ID
                && let Some(bucket) = self.elem_by_tag.get(usize::from(tid))
            {
                for &(idx, req) in bucket {
                    if (attr_mask & req) == req {
                        mark(&mut acc.matched_elems, &mut acc.elems_rem, idx);
                    }
                }
            }
            for &(idx, c) in &self.elem_other {
                if c.matches(tid, attr_mask) {
                    mark(&mut acc.matched_elems, &mut acc.elems_rem, idx);
                }
            }
        }
        if acc.pairs_rem > 0
            && let Some((p_tid, p_attrs)) = parent
        {
            if tid != NO_TAG_ID
                && let Some(bucket) = self.pair_by_child_tag.get(usize::from(tid))
            {
                for &(idx, pc, req) in bucket {
                    if (attr_mask & req) == req && pc.matches(p_tid, p_attrs) {
                        mark(&mut acc.matched_pairs, &mut acc.pairs_rem, idx);
                    }
                }
            }
            for &(idx, pc, cc) in &self.pair_other {
                if cc.matches(tid, attr_mask) && pc.matches(p_tid, p_attrs) {
                    mark(&mut acc.matched_pairs, &mut acc.pairs_rem, idx);
                }
            }
        }
    }
}

/// Pre-compiled immutable theme-asset hooks & DOM structure index shared across parallel HTML
/// streaming workers.
struct ThemePagePlan<'a> {
    all_hooks: Vec<&'a str>,
    hook_ids: HashMap<&'a str, usize>,
    hook_first_bytes: u128,
    elements_list: Vec<Compound<'a>>,
    pairs_list: Vec<(Compound<'a>, Compound<'a>)>,
    structure: Option<CompiledStructureIndex>,
}

impl<'a> ThemePagePlan<'a> {
    fn new(css: &'a str) -> Self {
        let all_hooks: Vec<&'a str> = attribute_names(css).into_iter().collect();
        let mut hook_ids = HashMap::with_capacity(all_hooks.len());
        for (idx, &name) in all_hooks.iter().enumerate() {
            if !CLIENT_ONLY_HOOKS.contains(&name) {
                hook_ids.insert(name, idx);
            }
        }
        let hook_first_bytes = ascii_first_byte_mask(hook_ids.keys().copied(), ByteCase::Exact);
        let (elements_set, pairs_set) = required_structure(css);
        let elements_list: Vec<Compound<'a>> = elements_set.into_iter().collect();
        let pairs_list: Vec<(Compound<'a>, Compound<'a>)> = pairs_set.into_iter().collect();
        let structure = CompiledStructureIndex::build(&elements_list, &pairs_list);
        Self {
            all_hooks,
            hook_ids,
            hook_first_bytes,
            elements_list,
            pairs_list,
            structure,
        }
    }

    fn missing_hooks_from_scan(
        &self,
        hooks_seen: &[bool],
        client_hooks: &BTreeSet<&'static str>,
    ) -> Vec<String> {
        self.all_hooks
            .iter()
            .enumerate()
            .filter_map(|(idx, &name)| {
                if CLIENT_ONLY_HOOKS.contains(&name) {
                    return (!client_hooks.contains(name)).then(|| {
                        format!("`[{name}]` in the theme is client-only, but no `assets/*.js` chunk renders it (renamed by Vocs?)")
                    });
                }
                (!hooks_seen.get(idx).copied().unwrap_or(false)).then(|| {
                    format!("`[{name}]` in the theme matches no element on any page (renamed by Vocs?)")
                })
            })
            .collect()
    }

    fn missing_elements_from_scan(
        &self,
        matched_elems: &[bool],
        matched_pairs: &[bool],
    ) -> Vec<String> {
        format_missing_structure(
            &self.elements_list,
            matched_elems,
            &self.pairs_list,
            matched_pairs,
        )
    }
}

fn format_missing_structure(
    elements_list: &[Compound<'_>],
    matched_elems: &[bool],
    pairs_list: &[(Compound<'_>, Compound<'_>)],
    matched_pairs: &[bool],
) -> Vec<String> {
    elements_list
        .iter()
        .zip(matched_elems)
        .filter(|&(_, &matched)| !matched)
        .map(|(c, _)| {
            format!("`{}` in the theme matches no element on any page (did Vocs move an attribute to another element?)", c.render())
        })
        .chain(
            pairs_list
                .iter()
                .zip(matched_pairs)
                .filter(|&(_, &matched)| !matched)
                .map(|((p, c), _)| {
                    format!("`{} > {}` in the theme matches no element on any page (did Vocs wrap the child in another element?)", p.render(), c.render())
                }),
        )
        .collect()
}

fn href_matches_twin(href: &str, route: &str) -> bool {
    if route.is_empty() {
        href.ends_with("/index.md")
    } else {
        href.strip_suffix(".md")
            .and_then(|s| s.strip_suffix(route))
            .is_some_and(|s| s.ends_with('/'))
    }
}

const PAGE_FLAG_STYLE: u8 = 1;
const PAGE_FLAG_ASK_AI: u8 = 2;
const PAGE_FLAG_COPY_AI: u8 = 4;
const PAGE_FLAG_TWIN_OK: u8 = 8;

struct PageScanState<'a> {
    page_roots: Vec<&'a str>,
    flags: u8,
    shiki_unreplaced: [bool; SHIKI_REPLACEMENTS.len()],
    spec_moved: [usize; SPEC_PROSE_HOOKS.len()],
    twin_route: Option<&'a str>,
    twin_hrefs: Vec<&'a str>,
}

fn record_link_attrs<'a>(
    rel_val: &str,
    first_href: Option<&'a str>,
    first_type: Option<&'a str>,
    ps: &mut PageScanState<'a>,
    acc: &mut WorkerAcc,
) {
    let Some(href) = first_href else {
        return;
    };
    if rel_val
        .split_whitespace()
        .any(|t| t.eq_ignore_ascii_case("stylesheet"))
    {
        if let Some(r_idx) = href.find(ROOT_CSS_PREFIX)
            && let Some(asset) = href.get(r_idx..)
            && !ps.page_roots.contains(&asset)
        {
            ps.page_roots.push(asset);
        }
        if let Some((_, sheet)) = href.rsplit_once("assets/")
            && !acc.linked_names.contains(sheet)
        {
            acc.linked_names.insert(sheet.to_owned());
        }
    }
    if let Some(route) = ps.twin_route
        && rel_val.eq_ignore_ascii_case("alternate")
        && first_type.is_some_and(|t| t.eq_ignore_ascii_case("text/markdown"))
    {
        if href_matches_twin(href, route) {
            ps.flags |= PAGE_FLAG_TWIN_OK;
        }
        ps.twin_hrefs.push(href);
    }
}

fn scan_opening_tag_attrs<'a>(
    tag: &'a str,
    name: &str,
    plan: Option<&ThemePagePlan<'_>>,
    structure: Option<&CompiledStructureIndex>,
    need_struct_attrs: usize,
    ps: &mut PageScanState<'a>,
    acc: &mut WorkerAcc,
) -> u128 {
    let is_link = name.eq_ignore_ascii_case("link");
    let mut attr_mask = 0u128;
    let (mut first_rel, mut first_href, mut first_type) = (None, None, None);
    let (mut saw_style, mut any_spec, mut has_content) = (false, false, false);
    let mut spec_matched = [false; SPEC_PROSE_HOOKS.len()];

    for (attr_name, attr_val) in TagAttributes::new(tag) {
        let fb = attr_name.as_bytes().first().copied().unwrap_or(0);
        if is_link {
            if first_rel.is_none()
                && matches!(fb, b'r' | b'R')
                && attr_name.eq_ignore_ascii_case("rel")
            {
                first_rel = Some(attr_val.unwrap_or(""));
            } else if first_href.is_none()
                && matches!(fb, b'h' | b'H')
                && attr_name.eq_ignore_ascii_case("href")
            {
                first_href = attr_val;
            } else if ps.twin_route.is_some()
                && first_type.is_none()
                && matches!(fb, b't' | b'T')
                && attr_name.eq_ignore_ascii_case("type")
            {
                first_type = attr_val;
            }
        }
        if matches!(fb, b'd' | b'D') {
            if (ps.flags & PAGE_FLAG_ASK_AI) == 0
                && attr_name
                    .get(..13)
                    .is_some_and(|h| h.eq_ignore_ascii_case("data-v-ask-ai"))
            {
                ps.flags |= PAGE_FLAG_ASK_AI;
            }
            if (ps.flags & PAGE_FLAG_COPY_AI) == 0
                && attr_name
                    .get(..18)
                    .is_some_and(|h| h.eq_ignore_ascii_case("data-v-copy-for-ai"))
            {
                ps.flags |= PAGE_FLAG_COPY_AI;
            }
            if attr_name.eq_ignore_ascii_case("data-v-content") {
                has_content = true;
            }
            for (slot, hook) in spec_matched.iter_mut().zip(SPEC_PROSE_HOOKS) {
                if attr_name.eq_ignore_ascii_case(hook) {
                    *slot = true;
                    any_spec = true;
                }
            }
        } else if !saw_style && matches!(fb, b's' | b'S') && attr_name.eq_ignore_ascii_case("style")
        {
            saw_style = true;
            if let Some(style) = attr_val {
                check_shiki_style(style, &mut ps.shiki_unreplaced, &mut acc.shiki_found);
            }
        }
        if acc.hooks_rem > 0
            && fb < 128
            && let Some(p) = plan
            && (p.hook_first_bytes & (1u128 << u32::from(fb))) != 0
            && let Some(&h_idx) = p.hook_ids.get(attr_name)
            && let Some(slot) = acc.hooks_seen.get_mut(h_idx)
            && !*slot
        {
            *slot = true;
            acc.hooks_rem = acc.hooks_rem.saturating_sub(1);
        }
        if need_struct_attrs != 0
            && let Some(s) = structure
        {
            let lfb = fb.to_ascii_lowercase();
            if lfb < 128
                && (s.attr_first_bytes & (1u128 << u32::from(lfb))) != 0
                && let Some(bit) = lookup_ascii_lower(&s.attr_ids, attr_name)
            {
                attr_mask |= 1u128 << u32::from(bit);
            }
        }
    }

    if is_link && let Some(rel_val) = first_rel {
        record_link_attrs(rel_val, first_href, first_type, ps, acc);
    }
    if any_spec {
        let is_valid = has_content && name.eq_ignore_ascii_case("div");
        for (i, &hit) in spec_matched.iter().enumerate() {
            if hit {
                if let Some(s) = acc.spec_seen.get_mut(i) {
                    *s = true;
                }
                if !is_valid && let Some(m) = ps.spec_moved.get_mut(i) {
                    *m = m.saturating_add(1);
                }
            }
        }
    }
    attr_mask
}

fn finish_page_scan(
    idx: usize,
    rel: &str,
    ps: &PageScanState<'_>,
    acc: &mut WorkerAcc,
) -> HtmlPageResult {
    let mut page_vios = Vec::new();
    match ps.page_roots.as_slice() {
        [] => page_vios.push(format!(
            "{rel}: no `{ROOT_CSS_PREFIX}*.css` stylesheet (is docs/pages/_root.css missing?)"
        )),
        [asset] => {
            if !acc.root_assets.contains(*asset) {
                acc.root_assets.insert((*asset).to_owned());
            }
        }
        several => {
            let sorted: BTreeSet<&str> = several.iter().copied().collect();
            page_vios.push(format!(
                "{rel}: links several `_root` stylesheets: {sorted:?}"
            ));
        }
    }
    if (ps.flags & PAGE_FLAG_STYLE) != 0 {
        page_vios.push(format!(
            "{rel}: has a `<style>` element; the theme ships only as the `_root` asset"
        ));
    }
    if (ps.flags & PAGE_FLAG_ASK_AI) != 0 {
        page_vios.push(format!(
            "{rel}: renders Ask AI (`data-v-ask-ai`); every page must set `showAskAi: false`"
        ));
    }
    if (ps.flags & PAGE_FLAG_COPY_AI) != 0 {
        page_vios.push(format!("{rel}: renders Copy page for AI (`data-v-copy-for-ai`); every page must set `showAskAi: false`"));
    }
    for (hit, rep) in ps.shiki_unreplaced.into_iter().zip(&SHIKI_REPLACEMENTS) {
        if hit {
            page_vios.push(format!(
                "{rel}: has `{}`, so `codeHighlight.colorReplacements` in vocs.config.ts no longer applies (theme name changed?)",
                rep.from_decl
            ));
        }
    }
    let twin_vio = ps.twin_route.and_then(|route| {
        ((ps.flags & PAGE_FLAG_TWIN_OK) == 0).then(|| {
            let twin = if route.is_empty() {
                String::from("/index.md")
            } else {
                format!("/{route}.md")
            };
            format!(
                "{rel}: links its Markdown twin as {:?}, not `…{twin}`; the \"{OUTLINE_FOOTER_TEXT}\" link in docs/pages/_slots.tsx (markdownHref) builds `…{twin}` and would 404",
                ps.twin_hrefs
            )
        })
    });
    HtmlPageResult {
        idx,
        page_vios,
        twin_vio,
        spec_moved: ps.spec_moved,
    }
}

/// Ultra-fast single-pass Shiki `<span style="...">` shortcut for `fast_page`:
/// finds closing `"` with 1-op SWAR, proves zero `from_decl` in 4 byte loads for standard 42-byte
/// `--shiki-light:#XXXXXX;--shiki-dark:#YYYYYY` dual-theme spans, and falls back to
/// `check_shiki_style` on any non-standard or candidate style value.
#[inline]
fn try_skip_shiki_span(
    html: &str,
    bytes: &[u8],
    at: usize,
    ps: &mut PageScanState<'_>,
    acc: &mut WorkerAcc,
) -> Option<usize> {
    if bytes.get(at..at.saturating_add(13)) != Some(b"<span style=\"") {
        return None;
    }
    let val_start = at.saturating_add(13);
    let rel = bytes
        .get(val_start..)
        .and_then(|r| find_byte_swar(r, b'"'))?;
    let close_q = val_start.saturating_add(rel);
    if bytes.get(close_q.saturating_add(1)) != Some(&b'>') {
        return None;
    }
    let style_bytes = bytes.get(val_start..close_q).unwrap_or(&[]);
    let standard_clean = style_bytes.len() == 42
        && style_bytes.get(14) == Some(&b'#')
        && style_bytes.get(21) == Some(&b';')
        && style_bytes.get(35) == Some(&b'#')
        && !matches!(
            style_bytes.get(15..17),
            Some(&[a, b])
                if matches!(
                    [a | 0x20, b | 0x20],
                    [b'd', b'7'] | [b'6', b'a'] | [b'7', b'6']
                )
        )
        && !matches!(
            style_bytes.get(36..38),
            Some(&[a, b]) if [a | 0x20, b | 0x20] == *b"76"
        );
    if !standard_clean && let Some(style) = html.get(val_start..close_q) {
        check_shiki_style(style, &mut ps.shiki_unreplaced, &mut acc.shiki_found);
    }
    Some(close_q.saturating_add(2))
}

/// Single-pass ultra-fast streaming HTML scanner once every theme hook, element, parent>child
/// pair, and replaced Shiki color has already been satisfied on an earlier page.
fn scan_one_html_fast_page<'a>(html: &'a str, ps: &mut PageScanState<'a>, acc: &mut WorkerAcc) {
    let bytes = html.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let at = if bytes.get(pos) == Some(&b'<') {
            pos
        } else {
            let Some(rel) = bytes.get(pos..).and_then(|r| find_byte_swar_8(r, b'<')) else {
                break;
            };
            pos.saturating_add(rel)
        };
        let b1 = bytes.get(at.saturating_add(1)).copied().unwrap_or(0);
        if b1 == b'/' {
            let mut p = at.saturating_add(2);
            loop {
                match bytes.get(p).copied() {
                    Some(b'>') => {
                        pos = p.saturating_add(1);
                        break;
                    }
                    Some(b'"' | b'\'') => {
                        let rest = html.get(at..).unwrap_or("");
                        pos = at.saturating_add(tag_end(rest)).saturating_add(1);
                        break;
                    }
                    Some(_) => p = p.saturating_add(1),
                    None => {
                        pos = html.len();
                        break;
                    }
                }
            }
        } else if b1 == b'!' {
            let rest = html.get(at..).unwrap_or("");
            if rest.starts_with("<!--") {
                pos = rest
                    .find("-->")
                    .map_or(html.len(), |end| at.saturating_add(end).saturating_add(3));
            } else {
                pos = at.saturating_add(1);
            }
        } else if b1.is_ascii_alphabetic() {
            if b1 == b's'
                && let Some(next_pos) = try_skip_shiki_span(html, bytes, at, ps, acc)
            {
                pos = next_pos;
                continue;
            }
            let rest = html.get(at..).unwrap_or("");
            let (end, trig) = tag_end_and_triggers(rest);
            let tag = rest.get(..end).unwrap_or(rest);
            pos = at.saturating_add(end).saturating_add(1);
            let lb1 = b1 | 0x20;
            if lb1 == b's' {
                let name = element_name(rest.get(1..).unwrap_or(""));
                if is_raw_text_element(name) {
                    if name.len() == 5 {
                        ps.flags |= PAGE_FLAG_STYLE;
                    }
                    if trig == TagTrigger::Inspect && tag.len() > name.len().saturating_add(1) {
                        let _ = scan_opening_tag_attrs(tag, name, None, None, 0, ps, acc);
                    }
                    pos = html
                        .get(pos..)
                        .and_then(|body| find_raw_text_end_tag(body, name))
                        .map_or(html.len(), |found| pos.saturating_add(found));
                } else if trig == TagTrigger::Inspect && tag.len() > name.len().saturating_add(1) {
                    let _ = scan_opening_tag_attrs(tag, name, None, None, 0, ps, acc);
                }
            } else if lb1 == b'l' || trig == TagTrigger::Inspect {
                let name = element_name(rest.get(1..).unwrap_or(""));
                if (trig == TagTrigger::Inspect || name.eq_ignore_ascii_case("link"))
                    && tag.len() > name.len().saturating_add(1)
                {
                    let _ = scan_opening_tag_attrs(tag, name, None, None, 0, ps, acc);
                }
            }
        } else {
            pos = at.saturating_add(1);
        }
    }
}

/// Streams `html` in one zero-`Vec<Element>` pass, checking page rules, linked sheets,
/// Markdown twin href, spec prose, Shiki replacements, theme hooks, and DOM structure together.
fn scan_one_html_streaming(
    idx: usize,
    rel: &str,
    html: &str,
    plan: Option<&ThemePagePlan<'_>>,
    acc: &mut WorkerAcc,
) -> HtmlPageResult {
    acc.open_stack.clear();
    let twin_route = (!PAGES_WITHOUT_SOURCE
        .iter()
        .any(|skip| rel.starts_with(skip)))
    .then(|| {
        rel.strip_suffix("index.html")
            .map(|r| r.trim_end_matches('/'))
    })
    .flatten();
    let mut ps = PageScanState {
        page_roots: Vec::with_capacity(2),
        flags: 0,
        shiki_unreplaced: [false; SHIKI_REPLACEMENTS.len()],
        spec_moved: [0usize; SPEC_PROSE_HOOKS.len()],
        twin_route,
        twin_hrefs: Vec::new(),
    };

    if acc.hooks_rem == 0
        && acc.elems_rem == 0
        && acc.pairs_rem == 0
        && acc.shiki_found.iter().all(|&b| b)
    {
        scan_one_html_fast_page(html, &mut ps, acc);
        return finish_page_scan(idx, rel, &ps, acc);
    }

    let structure = plan.and_then(|p| p.structure.as_ref());
    let mut pos = 0_usize;
    while let Some(offset) = html.get(pos..).and_then(|rest| rest.find('<')) {
        let at = pos.saturating_add(offset);
        let rest = html.get(at..).unwrap_or("");
        if rest.starts_with("<!--") {
            pos = rest
                .find("-->")
                .map_or(html.len(), |end| at.saturating_add(end).saturating_add(3));
        } else if let Some(closing) = rest.strip_prefix("</") {
            if acc.pairs_rem > 0 {
                let name = element_name(closing);
                if let Some(depth) = acc.open_stack.iter().rposition(|&(ns, ne, _, _)| {
                    html.get(ns..ne)
                        .is_some_and(|open| open.eq_ignore_ascii_case(name))
                }) {
                    acc.open_stack.truncate(depth);
                }
            }
            pos = at.saturating_add(tag_end(rest)).saturating_add(1);
        } else if rest.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic) {
            let end = tag_end(rest);
            let tag = rest.get(..end).unwrap_or(rest);
            let name_start = at.saturating_add(1);
            let name = element_name(rest.get(1..).unwrap_or(""));
            let name_end = name_start.saturating_add(name.len());
            if name.eq_ignore_ascii_case("style") {
                ps.flags |= PAGE_FLAG_STYLE;
            }
            let (tid, check_elem, check_pair, need_attrs) =
                structure.map_or((NO_TAG_ID, false, false, 0), |s| s.plan_tag(name, acc));
            let attr_mask = if tag.len() > name.len().saturating_add(1) {
                scan_opening_tag_attrs(tag, name, plan, structure, need_attrs, &mut ps, acc)
            } else {
                0u128
            };
            if (check_elem || check_pair)
                && let Some(s) = structure
            {
                let parent = acc.open_stack.last().map(|&(_, _, pt, pa)| (pt, pa));
                s.match_tag_ro(tid, attr_mask, parent, acc);
            }
            pos = at.saturating_add(end).saturating_add(1);
            if is_raw_text_element(name) {
                pos = html
                    .get(pos..)
                    .and_then(|body| find_raw_text_end_tag(body, name))
                    .map_or(html.len(), |found| pos.saturating_add(found));
            } else if acc.pairs_rem > 0 && !(tag.ends_with('/') || is_void_element(name)) {
                acc.open_stack.push((name_start, name_end, tid, attr_mask));
            }
        } else {
            pos = at.saturating_add(1);
        }
    }
    finish_page_scan(idx, rel, &ps, acc)
}

fn missing_elements_direct(
    mut elements_left: Vec<Compound<'_>>,
    mut pairs_left: Vec<(Compound<'_>, Compound<'_>)>,
    pages: &[ParsedPage<'_>],
) -> Vec<String> {
    for page in pages {
        if elements_left.is_empty() && pairs_left.is_empty() {
            break;
        }
        let tree = &page.tree;
        elements_left.retain(|compound| !tree.iter().any(|(open, _)| compound.matches(open)));
        pairs_left.retain(|(parent, child)| {
            !tree.iter().any(|(open, parent_idx)| {
                child.matches(open)
                    && parent_idx
                        .and_then(|idx| tree.get(idx))
                        .is_some_and(|(parent_open, _)| parent.matches(parent_open))
            })
        });
    }
    elements_left
        .into_iter()
        .map(|compound| {
            format!(
                "`{}` in the theme matches no element on any page (did Vocs move an attribute to another element?)",
                compound.render()
            )
        })
        .chain(pairs_left.into_iter().map(|(parent, child)| {
            format!(
                "`{} > {}` in the theme matches no element on any page (did Vocs wrap the child in another element?)",
                parent.render(),
                child.render()
            )
        }))
        .collect()
}

/// Every element compound and every `parent > child` pair the theme names that no page renders,
/// such as `article[data-v-content]` after Vocs moves the attribute to a `<main>`, or
/// `a[data-v-active][target] > svg` after Vocs wraps the icon in a `<span>`.
fn missing_elements(css: &str, pages: &[ParsedPage<'_>]) -> Vec<String> {
    let (elements_set, pairs_set) = required_structure(css);
    if elements_set.is_empty() && pairs_set.is_empty() {
        return Vec::new();
    }
    let elements_list: Vec<Compound<'_>> = elements_set.into_iter().collect();
    let pairs_list: Vec<(Compound<'_>, Compound<'_>)> = pairs_set.into_iter().collect();
    let Some(mut index) = CompiledStructureIndex::build(&elements_list, &pairs_list) else {
        return missing_elements_direct(elements_list, pairs_list, pages);
    };

    let mut matched_elems = vec![false; elements_list.len()];
    let mut matched_pairs = vec![false; pairs_list.len()];
    let mut node_sigs = Vec::new();
    for page in pages {
        if index.elems_remaining == 0 && index.pairs_remaining == 0 {
            break;
        }
        index.scan_page(
            &page.tree,
            &mut node_sigs,
            &mut matched_elems,
            &mut matched_pairs,
        );
    }

    format_missing_structure(&elements_list, &matched_elems, &pairs_list, &matched_pairs)
}

/// Collects every `--vocs-*` token name read as `var(--vocs-...)` or `var(--vocs-...,` in one
/// linear pass over `readers`.
fn collect_read_vocs_tokens(readers: &str) -> HashSet<&str> {
    let mut read = HashSet::new();
    for (idx, _) in readers.match_indices("var(--vocs-") {
        let name_start = idx.saturating_add("var(".len());
        let name = ident_at(readers, name_start);
        if let Some(after) = readers.get(name_start.saturating_add(name.len())..)
            && after.starts_with([')', ','])
        {
            read.insert(name);
        }
    }
    read
}

fn unconsumed_vocs_tokens_from_sets(
    css: &str,
    read_linked: &HashSet<String>,
    read_unlinked: &HashSet<String>,
) -> Vec<String> {
    let declared: BTreeSet<&str> = css
        .match_indices("--vocs-")
        .filter_map(|(idx, _)| {
            let name = ident_at(css, idx);
            let after = css.get(idx.saturating_add(name.len())..)?;
            after.starts_with(':').then_some(name)
        })
        .collect();
    if declared.is_empty() {
        return Vec::new();
    }
    declared
        .into_iter()
        .filter_map(|name| {
            let lazy = LAZY_CSS_TOKENS.iter().find(|(token, _)| *token == name);
            let found = read_linked.contains(name)
                || (lazy.is_some() && read_unlinked.contains(name));
            (!found).then(|| match lazy {
                Some((_, where_)) => format!(
                    "`{name}` is set by the theme for {where_}, but no Vocs stylesheet reads it any more (renamed by Vocs?)"
                ),
                None => format!(
                    "`{name}` is set by the theme but read by no Vocs stylesheet the pages link (renamed by Vocs?)"
                ),
            })
        })
        .collect()
}

/// Every `--vocs-*` token the theme sets that the Vocs stylesheets the pages link never read (for
/// a [`LAZY_CSS_TOKENS`] entry: that no Vocs stylesheet reads): the mapping would silently stop
/// applying after a Vocs rename. The theme asset itself never counts as a reader.
#[cfg(test)]
fn unconsumed_vocs_tokens(css: &str, vocs_css: &VocsCss) -> Vec<String> {
    let read_linked: HashSet<String> = collect_read_vocs_tokens(&vocs_css.linked)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let read_all: HashSet<String> = collect_read_vocs_tokens(&vocs_css.all)
        .into_iter()
        .map(str::to_owned)
        .collect();
    unconsumed_vocs_tokens_from_sets(css, &read_linked, &read_all)
}

/// The built theme asset's own checks.
fn root_css_violations(css: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (needle, why) in [
        (
            "!important",
            "Vocs rules are layered, so plain rules win without it",
        ),
        ("-gradient(", "the docs use no gradients"),
        (
            "@import",
            "the generated palette must be inlined by the bundler",
        ),
        ("@layer", "the theme must stay unlayered"),
    ] {
        if css.contains(needle) {
            violations.push(format!("contains `{needle}` ({why})"));
        }
    }
    for token in ["--gl-glacier", "--gl-cta-bg"] {
        if !css.contains(token) {
            violations.push(format!(
                "lacks `{token}`, so the generated Glacier Ledger palette was not inlined"
            ));
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use super::{
        AUDITED_VOCS_IMPORTANT, AssetKind, BuiltPage, Bundle, Compound, CssStep, ParsedPage,
        TagAttributes, VocsCss, asset_kind, attribute_names, bundle_violations, compounds,
        css_steps, element_name, elements, fingerprint_diff, important_declarations,
        is_override_document, jsx_leak, lightning_toggle_violations, markdown_twin_violations,
        missing_elements, missing_hooks, page_violations, parse_compound, required_structure,
        root_css_violations, root_stylesheet_hrefs, search_index_violations, selectors,
        sheet_cascade_violations, shiki_replacement_violations, single_asset,
        slot_wiring_violations, spec_prose_violations, stylesheet_hrefs, theme_asset_violations,
        unconsumed_vocs_tokens, vocs_important_violations, vocs_version_violations,
        without_css_comments,
    };

    /// The four Lightning CSS switches as Vocs 2.14.1 minifies them.
    const VOCS_TOGGLES: &str = ":root{color:var(--vocs-text-color-primary);--lightningcss-light:initial;--lightningcss-dark: ;color-scheme:light dark}\
        @media (prefers-color-scheme:dark){:root{--lightningcss-light: ;--lightningcss-dark:initial}}\
        :root[data-vocs-theme=light]{--lightningcss-light:initial;--lightningcss-dark: ;color-scheme:light}\
        :root[data-vocs-theme=dark]{--lightningcss-light: ;--lightningcss-dark:initial;color-scheme:dark}";

    const HEAD: &str = "<head><link rel=\"preload\" href=\"/base/assets/_root-a1.css\" as=\"style\"/>\
        <link rel=\"stylesheet\" href=\"/base/assets/index-b2.css\"/>\
        <link rel=\"stylesheet\" href=\"/base/assets/_root-a1.css\"/></head>";

    /// A search index with a guide section and a spec document, as Vocs 2.14.1 writes it.
    const INDEX_OK: &str = "{\"documentCount\":2,\"documentIds\":{\"0\":\"/repo/apps/docs/docs/pages/guides/api-keys.mdx#a\",\"1\":\"openapi:/api/strategy#post_compile\"}}";

    fn page(html: &str) -> BuiltPage {
        BuiltPage {
            rel: String::from("guides/x/index.html"),
            html: html.to_owned(),
        }
    }

    fn parse(pages: &[BuiltPage]) -> Vec<ParsedPage<'_>> {
        pages.iter().map(ParsedPage::new).collect()
    }

    fn bundle() -> Bundle {
        Bundle {
            stylesheets: BTreeMap::new(),
            client_hooks: BTreeSet::new(),
            slots_js: String::from("children:\"View as Markdown\",className:\"hpm-outline-link\""),
            search_indexes: vec![(String::from("search-index-1.json"), String::from(INDEX_OK))],
        }
    }

    /// Minified CSS that declares exactly the audited important declarations.
    fn audited_importants() -> String {
        let mut css = String::new();
        for (prelude, property) in AUDITED_VOCS_IMPORTANT
            .iter()
            .filter_map(|entry| entry.rsplit_once('{'))
        {
            let _ = write!(
                css,
                "{prelude}{{{}:0!important}}",
                property.trim_end_matches('}')
            );
        }
        css
    }

    /// Vocs CSS that the pages link, with Vocs 2.14.1's important declarations.
    fn vocs(linked: &str) -> VocsCss {
        let css = format!("{linked}{}", audited_importants());
        VocsCss {
            linked: css.clone(),
            all: css,
        }
    }

    #[test]
    fn finds_root_stylesheet_hrefs_and_ignores_preload() {
        let head = page(HEAD);
        let hrefs = root_stylesheet_hrefs(&ParsedPage::new(&head));
        assert_eq!(
            hrefs.into_iter().collect::<Vec<_>>(),
            ["/base/assets/_root-a1.css"],
            "only the stylesheet link to the _root asset"
        );
        let mut assets = BTreeSet::new();
        assert!(
            page_violations(&ParsedPage::new(&page(HEAD)), &mut assets).is_empty(),
            "a page with the link and nothing else passes"
        );
        assert_eq!(
            assets.into_iter().collect::<Vec<_>>(),
            ["assets/_root-a1.css"],
            "the asset path under dist/public"
        );
        let mut assets = BTreeSet::new();
        let bad = page("<head><style>a{}</style></head><div data-v-ask-ai-container=\"\"></div>");
        assert_eq!(
            page_violations(&ParsedPage::new(&bad), &mut assets).len(),
            3,
            "no link, an inline style and Ask AI are three violations"
        );
    }

    #[test]
    fn ask_ai_copy_for_ai_and_unreplaced_shiki_colours_are_reported() {
        for (html, needle) in [
            (
                "<div data-v-ask-ai=\"\"><button>Ask AI</button></div>",
                "Ask AI",
            ),
            (
                "<button data-v-copy-for-ai=\"\">Copy page for AI</button>",
                "Copy page for AI",
            ),
            (
                "<span style=\"--shiki-light:#D73A49\">fn</span>",
                "colorReplacements",
            ),
            (
                "<span style=\"--shiki-light:#6a737d\"># note</span>",
                "colorReplacements",
            ),
        ] {
            let mut assets = BTreeSet::new();
            let violations = page_violations(
                &ParsedPage::new(&page(&format!("{HEAD}{html}"))),
                &mut assets,
            );
            assert_eq!(violations.len(), 1, "`{html}`: {violations:?}");
            assert!(
                violations.first().is_some_and(|v| v.contains(needle)),
                "`{html}` names {needle}: {violations:?}"
            );
        }
        let mut assets = BTreeSet::new();
        assert!(
            page_violations(
                &ParsedPage::new(&page(&format!(
                    "{HEAD}<span style=\"--shiki-light:#b31d28\">fn</span>"
                ))),
                &mut assets
            )
            .is_empty(),
            "a replaced colour passes"
        );
    }

    #[test]
    fn several_root_assets_are_reported() {
        let one: BTreeSet<String> = [String::from("assets/_root-a.css")].into();
        assert_eq!(
            single_asset(&one),
            Ok(Some("assets/_root-a.css")),
            "one asset"
        );
        assert_eq!(single_asset(&BTreeSet::new()), Ok(None), "no asset");
        let two: BTreeSet<String> = [
            String::from("assets/_root-a.css"),
            String::from("assets/_root-b.css"),
        ]
        .into();
        let err = single_asset(&two).expect_err("two assets rejected");
        assert!(err.contains("2 different `_root` stylesheets"), "{err}");
    }

    #[test]
    fn collects_attribute_names_from_minified_css() {
        let css = "[data-v-sidebar-curtain],[data-v-sidebar-footer-curtain]{ display: none }\
            [data-v-sidebar-item][data-active]{font-weight:500}\
            article[data-v-content]>h2[data-v]{padding-top:0}\
            a[data-v-active][target=_blank]>svg{color:var(--vocs-text-color-muted)}\
            article[data-v-content] :not(pre)>code[data-v]:not(div[data-v-content] *){white-space:nowrap}";
        assert_eq!(
            attribute_names(css).into_iter().collect::<Vec<_>>(),
            [
                "data-active",
                "data-v",
                "data-v-active",
                "data-v-content",
                "data-v-sidebar-curtain",
                "data-v-sidebar-footer-curtain",
                "data-v-sidebar-item",
                "target",
            ],
            "every attribute once, data-v hooks or not"
        );
        let (elements, pairs) = required_structure(css);
        assert_eq!(
            elements.iter().map(Compound::render).collect::<Vec<_>>(),
            [
                "[data-v-sidebar-item][data-active]",
                "a[data-v-active][target]",
                "article[data-v-content]",
                "code[data-v]",
                "h2[data-v]",
            ],
            "top-level compounds with an element and an attribute, or two attributes"
        );
        assert_eq!(
            pairs
                .iter()
                .map(|(parent, child)| format!("{} > {}", parent.render(), child.render()))
                .collect::<Vec<_>>(),
            [
                "a[data-v-active][target] > svg",
                "article[data-v-content] > h2[data-v]",
            ],
            "child combinators whose sides can be matched; `:not(pre) > code` cannot"
        );
        let (elements, pairs) = required_structure(
            ":root[data-scheme=dark] .x[y] #z[w]{}@media (width<748px){p:not(div[data-v-content] *){}}",
        );
        assert!(
            elements.is_empty() && pairs.is_empty(),
            "pseudo-classes, classes, ids, lone attributes and negated compounds need nothing: {elements:?} {pairs:?}"
        );
    }

    #[test]
    fn selectors_split_into_compounds_and_combinators() {
        assert_eq!(
            selectors("@media (width<748px){a>b,c :is(d,e){}}f+g~h{}"),
            ["a>b", "c :is(d,e)", "f+g~h"],
            "rules inside at-rules count; at-rule preludes do not"
        );
        assert_eq!(
            compounds("table[data-v]:has(td>code) td:not(:a,:b)>code+i~u"),
            [
                (' ', "table[data-v]:has(td>code)"),
                (' ', "td:not(:a,:b)"),
                ('>', "code"),
                ('+', "i"),
                ('~', "u"),
            ],
            "combinators inside pseudo-class arguments do not split"
        );
        let alt = parse_compound(":is(p,ul,ol)");
        assert!(
            alt.tag.is_none() && alt.any_of == ["p", "ul", "ol"],
            "{alt:?}"
        );
        assert!(
            parse_compound(":is(.x,p)").any_of.is_empty(),
            "only bare element names"
        );
    }

    #[test]
    fn the_element_tree_follows_nesting_voids_and_raw_text() {
        let html = "<!doctype html><html><head><meta charset=\"utf-8\"><script>if (a<b) x('</p>')</script></head>\
            <body><!-- <p> --><a title=\"a > b\" data-v-active=\"false\"><svg><path d=\"M0\"/></svg></a><br><p>t</p></body></html>";
        let tree = elements(html);
        let names: Vec<(&str, Option<&str>)> = tree
            .iter()
            .map(|(open, parent)| {
                (
                    element_name(open.get(1..).unwrap_or("")),
                    parent
                        .and_then(|idx| tree.get(idx))
                        .map(|(p, _)| element_name(p.get(1..).unwrap_or(""))),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("html", None),
                ("head", Some("html")),
                ("meta", Some("head")),
                ("script", Some("head")),
                ("body", Some("html")),
                ("a", Some("body")),
                ("svg", Some("a")),
                ("path", Some("svg")),
                ("br", Some("body")),
                ("p", Some("body")),
            ],
            "comments and script text are skipped, voids and `/>` do not nest"
        );
    }

    #[test]
    fn missing_hook_is_reported() {
        let css = "[data-v-pagination] a{ padding: 0 }[data-v-content] p{max-width:68ch}";
        let pages = [page("<article data-v-content=\"\"><p>x</p></article>")];
        let missing = missing_hooks(css, &parse(&pages), &BTreeSet::new());
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(
            missing
                .first()
                .is_some_and(|m| m.contains("[data-v-pagination]")),
            "{missing:?}"
        );
        let sidebar = "[data-v-sidebar-item][data-active]{font-weight:500}";
        let pages = [page(
            "<a data-v-sidebar-item=\"\" aria-current=\"page\">x</a>",
        )];
        let missing = missing_hooks(sidebar, &parse(&pages), &BTreeSet::new());
        assert!(
            missing.len() == 1 && missing.first().is_some_and(|m| m.contains("[data-active]")),
            "a moved active state is reported: {missing:?}"
        );
    }

    #[test]
    fn client_only_hooks_must_be_rendered_by_a_chunk() {
        let css = "[data-v-openapi-sample] [data-v-openapi-placeholder]{ opacity: 1 }";
        let pages = [page("<div data-v-openapi-sample=\"true\"></div>")];
        let missing = missing_hooks(css, &parse(&pages), &BTreeSet::new());
        assert!(
            missing.len() == 1 && missing.first().is_some_and(|m| m.contains("client-only")),
            "{missing:?}"
        );
        let rendered: BTreeSet<&'static str> = ["data-v-openapi-placeholder"].into();
        assert!(
            missing_hooks(css, &parse(&pages), &rendered).is_empty(),
            "a hook a chunk renders passes"
        );
    }

    #[test]
    fn compound_selectors_need_one_matching_element() {
        let css = "article[data-v-content] p{max-width:68ch}a[data-v-active][target=_blank]>svg{color:currentColor}";
        let ok = [page(
            "<article data-v-content=\"true\"><a data-v-active=\"false\" target=\"_blank\">x<svg></svg></a></article>",
        )];
        assert!(
            missing_elements(css, &parse(&ok)).is_empty(),
            "both elements exist"
        );
        let moved = [page(
            "<main data-v-content=\"true\"><a data-v-active=\"false\">x</a><a target=\"_blank\">y<svg></svg></a></main>",
        )];
        let missing = missing_elements(css, &parse(&moved));
        assert_eq!(missing.len(), 3, "{missing:?}");
        assert!(
            missing
                .iter()
                .any(|m| m.contains("`article[data-v-content]`"))
                && missing
                    .iter()
                    .any(|m| m.contains("`a[data-v-active][target]`")),
            "the attributes must sit on one element of that name: {missing:?}"
        );
        let wrapped = [page(
            "<article data-v-content=\"true\"><a data-v-active=\"false\" target=\"_blank\">x<span><svg></svg></span></a></article>",
        )];
        let missing = missing_elements(css, &parse(&wrapped));
        assert!(
            missing.len() == 1
                && missing
                    .first()
                    .is_some_and(|m| m.contains("`a[data-v-active][target] > svg`")),
            "a child wrapped in another element is reported: {missing:?}"
        );
        let sidebar = "[data-v-sidebar-item][data-active]{font-weight:500}";
        let inner = [page(
            "<a data-v-sidebar-item=\"true\"><span data-active=\"true\">x</span></a>",
        )];
        assert_eq!(
            missing_elements(sidebar, &parse(&inner)).len(),
            1,
            "two attributes without an element name must sit on one element"
        );
        let prefix = [page("<articles data-v-content=\"true\"></articles>")];
        assert_eq!(
            missing_elements("article[data-v-content]{}", &parse(&prefix)).len(),
            1,
            "`<articles` is not `<article`"
        );
    }

    #[test]
    fn spec_prose_must_stay_in_content_divs() {
        let ok = [page(
            "<div data-v-openapi-prose=\"true\" data-v-content=\"true\"><p>a</p></div>\
             <div data-v-openapi-property-description=\"true\" data-v-content=\"true\">b</div>",
        )];
        assert!(
            spec_prose_violations(&parse(&ok)).is_empty(),
            "the Vocs 2.14.1 shape passes"
        );
        let stripped = [page(
            "<div data-v-openapi-prose=\"true\"><p>a</p></div>\
             <section data-v-openapi-property-description=\"true\" data-v-content=\"true\">b</section>",
        )];
        let violations = spec_prose_violations(&parse(&stripped));
        assert_eq!(violations.len(), 2, "{violations:?}");
        assert!(
            violations.iter().all(|v| v.contains("rule I1n")),
            "{violations:?}"
        );
        let renamed = [page(
            "<div data-v-openapi-text=\"true\" data-v-content=\"true\">a</div>",
        )];
        assert_eq!(
            spec_prose_violations(&parse(&renamed)).len(),
            2,
            "both required containers are missing"
        );
    }

    #[test]
    fn vocs_css_must_read_every_token_the_theme_sets() {
        // The theme reads `--vocs-text-color-link` itself; only Vocs' CSS counts as a reader.
        let theme = ":root{--vocs-text-color-link:var(--gl-ink);--vocs-text-color-link-hover:var(--gl-ink-2);--vocs-leading-p:1.75}a{color:var(--vocs-text-color-link)}";
        let linked =
            "a{color:var(--vocs-text-color-link-hover)}p{line-height:var(--vocs-leading-p,1.5)}";
        let unread = unconsumed_vocs_tokens(theme, &vocs(linked));
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(
            unread
                .first()
                .is_some_and(|m| m.contains("`--vocs-text-color-link`")),
            "a longer token name does not count as a read: {unread:?}"
        );
    }

    #[test]
    fn tokens_count_as_read_only_by_the_stylesheets_pages_link() {
        let theme = ":root{--vocs-leading-p:1.75;--vocs-text-color-link-hover:var(--gl-ink-2)}";
        let lazy_only = VocsCss {
            linked: String::from("a{color:var(--vocs-text-color-link)}"),
            all: String::from(
                "p{line-height:var(--vocs-leading-p)}.scalar a:hover{color:var(--vocs-text-color-link-hover)}",
            ),
        };
        let unread = unconsumed_vocs_tokens(theme, &lazy_only);
        assert!(
            unread.len() == 1
                && unread
                    .first()
                    .is_some_and(|m| m.contains("`--vocs-leading-p`") && m.contains("pages link")),
            "a token only the lazy playground CSS reads is unread, unless it is allowlisted: {unread:?}"
        );
        let gone = VocsCss {
            linked: String::from("p{line-height:var(--vocs-leading-p)}"),
            all: String::from("p{line-height:var(--vocs-leading-p)}"),
        };
        let unread = unconsumed_vocs_tokens(theme, &gone);
        assert!(
            unread.len() == 1
                && unread.first().is_some_and(
                    |m| m.contains("`--vocs-text-color-link-hover`") && m.contains("Try")
                ),
            "an allowlisted token still needs one Vocs reader: {unread:?}"
        );
    }

    #[test]
    fn important_declarations_name_their_context_selector_and_property() {
        let css = "/*! v */@layer base{@media (width<=748px){a,b{c:d!important;e:f}}}\
            g{h:url(x;y)!IMPORTANT}.x\\!{i:j ! important}/* k{l:m!important} */";
        assert_eq!(
            important_declarations(css),
            [".x\\!{i}", "@media (width<=748px) a,b{c}", "g{h}"],
            "layers drop out; comments, escapes and url() semicolons do not split"
        );
        assert_eq!(
            css_steps("a{--b:1}@layer x;"),
            [
                CssStep::Open("a"),
                CssStep::Item("--b:1"),
                CssStep::Close,
                CssStep::Item("@layer x"),
            ],
            "a block, its declaration, and a top-level statement"
        );
        assert_eq!(
            without_css_comments("a/* } */{content:'/* x */'}"),
            "a {content:'/* x */'}",
            "comments go, strings stay"
        );
    }

    #[test]
    fn vocs_important_declarations_are_compared_one_by_one() {
        assert!(
            vocs_important_violations(&audited_importants()).is_empty(),
            "the audited declarations pass"
        );
        let swapped = format!(
            "{}[data-v-content]>h2[data-v]{{border-top-width:1px!important}}",
            audited_importants().replace(
                ".twoslash-popup-docs li{margin-bottom:0!important}",
                ".twoslash-popup-docs li{margin-bottom:0}"
            )
        );
        let violations = vocs_important_violations(&swapped);
        assert!(
            violations.len() == 1
                && violations.first().is_some_and(|v| {
                    v.contains("added: [\"[data-v-content]>h2[data-v]{border-top-width}\"]")
                        && v.contains("removed: [\".twoslash-popup-docs li{margin-bottom}\"]")
                }),
            "a swap that keeps the count is reported: {violations:?}"
        );
        let found = vec![String::from("a"), String::from("a"), String::from("c")];
        assert_eq!(
            fingerprint_diff(&found, &["a", "b"]),
            (vec!["a", "c"], vec!["b"]),
            "repeats count"
        );
    }

    #[test]
    fn vocs_stylesheets_the_pages_link_stay_layered() {
        let layered = "/*! tailwindcss */@layer properties{@supports (x:y){*{--a:0}}}@layer theme,base;@layer vocs_base{a{color:red}}\
            @property --tw-x{syntax:\"*\";inherits:false}@keyframes spin{to{transform:rotate(360deg)}}";
        assert!(
            sheet_cascade_violations("index-a.css", layered).is_empty(),
            "layers, layer statements, registered properties, keyframes and a leading comment pass"
        );
        let unlayered = format!(
            "{layered}[data-v-sidebar-item][data-active]{{background-color:var(--x)}}@media (width>1px){{p{{margin:0}}}}"
        );
        let violations = sheet_cascade_violations("index-a.css", &unlayered);
        assert!(
            violations.len() == 2
                && violations
                    .iter()
                    .all(|v| v.starts_with("assets/index-a.css: top-level")),
            "an unlayered rule and an unlayered at-rule: {violations:?}"
        );
        let icons = "[data-v-code-group-tab][data-title=\"a b, c.hcl\"]::before,\n\
            [data-v-code-title][data-title=\"a b, c.hcl\"]::before {\n  content: '';\n  background: url(\"data:image/svg+xml,%3Csvg%3E\") no-repeat;\n}";
        assert!(
            sheet_cascade_violations("vocs-group-icons-1.css", icons).is_empty(),
            "the code-title icons pass"
        );
        let reaching = format!("{icons}[data-v-code-title] ~ p{{color:red}}h2[data-v]{{margin:0}}");
        assert_eq!(
            sheet_cascade_violations("vocs-group-icons-1.css", &reaching).len(),
            2,
            "a combinator past the title and an unrelated element are reported"
        );
    }

    #[test]
    fn the_installed_vocs_must_be_the_audited_release() {
        assert!(
            vocs_version_violations("{\"name\":\"vocs\",\"version\":\"2.14.1\"}").is_empty(),
            "the audited release passes"
        );
        let newer = vocs_version_violations("{\"version\":\"2.15.0\"}");
        assert!(
            newer.len() == 1
                && newer.first().is_some_and(|v| {
                    v.contains("2.15.0")
                        && v.contains("AUDITED_VOCS_VERSION")
                        && v.contains("pager")
                }),
            "{newer:?}"
        );
        assert_eq!(
            vocs_version_violations("not json").len(),
            1,
            "an unreadable package fails closed"
        );
    }

    #[test]
    fn shiki_replacements_must_show_on_some_page() {
        let replaced = [
            page("<span style=\"--shiki-light:#B31D28;--shiki-dark:#F47067\">fn</span>"),
            page(
                "<span style=\"--shiki-light:var(--gl-ink-3);--shiki-dark:var(--gl-ink-3)\"># x</span>",
            ),
        ];
        assert!(
            shiki_replacement_violations(&parse(&replaced)).is_empty(),
            "each replacement shows on some page"
        );
        let drifted = [page(
            "<span style=\"--shiki-light:#cf222e;--shiki-dark:#636e7b\">fn</span><span style=\"--shiki-light:#6e7781\"># x</span>",
        )];
        let violations = shiki_replacement_violations(&parse(&drifted));
        assert_eq!(
            violations.len(),
            3,
            "new theme colours no longer match the replacement keys: {violations:?}"
        );
    }

    #[test]
    fn asset_kinds_keep_the_theme_out_of_vocs_css() {
        for (name, kind) in [
            ("_root-x.css", AssetKind::Other),
            ("index-x.css", AssetKind::VocsStylesheet),
            ("playground-modal-x.css", AssetKind::VocsStylesheet),
            ("vocs-group-icons-x.CSS", AssetKind::VocsStylesheet),
            ("x.js", AssetKind::Script),
            ("_slots-x.js", AssetKind::Script),
            ("search-index-x.json", AssetKind::SearchIndex),
            ("other.json", AssetKind::Other),
            ("font.woff2", AssetKind::Other),
        ] {
            assert!(asset_kind(name) == kind, "`{name}`");
        }
        let mut bundle = bundle();
        for name in ["index-b2.css", "playground-modal-c3.css"] {
            bundle
                .stylesheets
                .insert(String::from(name), format!("/*{name}*/"));
        }
        let head = page(HEAD);
        let linked: BTreeSet<String> = stylesheet_hrefs(&ParsedPage::new(&head))
            .into_iter()
            .filter_map(|href| href.rsplit_once("assets/").map(|(_, name)| name.to_owned()))
            .collect();
        let css = VocsCss::new(&bundle, &linked);
        assert!(
            css.linked.contains("index-b2") && !css.linked.contains("playground"),
            "only linked stylesheets: {}",
            css.linked
        );
        assert!(css.all.contains("playground"), "{}", css.all);
    }

    #[test]
    fn theme_asset_needs_vocs_link_hook_and_md_breakpoint() {
        let css = ":root{--gl-glacier:x;--gl-cta-bg:var(--gl-glacier)}.hpm-outline-link{color:x}";
        let pages = [page("<p>x</p>")];
        assert!(
            theme_asset_violations(
                "assets/_root-a.css",
                css,
                &parse(&pages),
                &bundle(),
                &vocs("[data-v-link]{}@media not all and (width>=748px){}")
            )
            .is_empty(),
            "both needles present"
        );
        let violations = theme_asset_violations(
            "assets/_root-a.css",
            css,
            &parse(&pages),
            &bundle(),
            &vocs(""),
        );
        assert!(
            violations.len() == 1 && violations.iter().any(|v| v.contains("`[data-v-link]`")),
            "{violations:?}"
        );
        // Vocs' own important declarations name the breakpoint too, so moving it changes them.
        let moved = vocs("[data-v-link]{}")
            .linked
            .replace("(width>=748px)", "(width>=768px)");
        let violations = theme_asset_violations(
            "assets/_root-a.css",
            css,
            &parse(&pages),
            &bundle(),
            &VocsCss {
                linked: moved.clone(),
                all: moved,
            },
        );
        assert!(
            violations.len() == 2
                && violations.iter().any(|v| v.contains("`(width>=748px)`"))
                && violations
                    .iter()
                    .any(|v| v.contains("important declarations")),
            "{violations:?}"
        );
    }

    #[test]
    fn bundle_needs_the_slot_and_a_search_index_without_override_pages() {
        assert!(
            bundle_violations(&bundle()).is_empty(),
            "a sound bundle passes"
        );
        let mut broken = bundle();
        broken.slots_js = String::from("children:\"View as Markdown\",className:\"x\"");
        broken.search_indexes = vec![(
            String::from("search-index-1.json"),
            String::from(
                "{\"documentIds\":{\"0\":\"/repo/apps/docs/docs/pages/api/strategy.mdx#x\"}}",
            ),
        )];
        let violations = bundle_violations(&broken);
        assert_eq!(violations.len(), 2, "{violations:?}");
        assert!(
            violations
                .iter()
                .any(|v| v.contains("OutlineFooter") && v.contains("hpm-outline-link"))
                && violations.iter().any(|v| v.contains("searchPriority: 0")),
            "a renamed link class and an indexed override page: {violations:?}"
        );
        broken.slots_js.clear();
        assert_eq!(
            bundle_violations(&broken).len(),
            3,
            "no slot chunk: its text and its class are both missing"
        );
        let mut none = bundle();
        none.search_indexes.clear();
        assert_eq!(bundle_violations(&none).len(), 1, "no search index");
    }

    #[test]
    fn markup_quoted_in_text_or_the_script_payload_is_not_an_element() {
        let quoted = page(&format!(
            "{HEAD}<p>Write <code>&lt;style&gt;</code> and data-v-copy-for-ai=\"\" in prose.</p>\
             <script>self.__FLIGHT__.push(\"<style>a{{}}</style><div data-v-copy-for-ai=\\\"\\\" data-v-ask-ai-container=\\\"\\\">\")</script>"
        ));
        let mut assets = BTreeSet::new();
        assert!(
            page_violations(&ParsedPage::new(&quoted), &mut assets).is_empty(),
            "only real elements count"
        );
        let css = "[data-v-pagination] a{ padding: 0 }";
        let sample = [page(
            "<pre><code>&lt;nav data-v-pagination=\"\"&gt;</code></pre><script>\" data-v-pagination=\"</script>",
        )];
        assert_eq!(
            missing_hooks(css, &parse(&sample), &BTreeSet::new()).len(),
            1,
            "a hook named only in a code sample or the payload is missing"
        );
        let attrs: Vec<(&str, Option<&str>)> =
            TagAttributes::new("<a href=\"/x y\" data-v rel='noopener' target=_blank/").collect();
        assert_eq!(
            attrs,
            [
                ("href", Some("/x y")),
                ("data-v", None),
                ("rel", Some("noopener")),
                ("target", Some("_blank/")),
            ],
            "quoted, bare and unquoted attributes"
        );
    }

    #[test]
    fn override_pages_stay_out_of_search_whatever_the_id_form() {
        for (id, override_page) in [
            ("/repo/apps/docs/docs/pages/api/strategy.mdx#strategy", true),
            ("api/strategy.mdx#strategy", true),
            ("/api/index.mdx", true),
            ("/api#intro", true),
            ("openapi:/api/strategy#post_compile", false),
            ("/repo/api/hpm/apps/docs/docs/pages/guides/cli.mdx#x", false),
            ("guides/api-keys.mdx#x", false),
            ("apis/x.mdx", false),
        ] {
            assert_eq!(is_override_document(id), override_page, "`{id}`");
        }
        assert!(
            search_index_violations("s.json", INDEX_OK).is_empty(),
            "guides and spec documents pass"
        );
        let relative = "{\"documentIds\":{\"0\":\"api/strategy.mdx#strategy\"}}";
        assert_eq!(
            search_index_violations("s.json", relative).len(),
            1,
            "a relative id of an override page is reported"
        );
        assert_eq!(
            search_index_violations("s.json", "{}").len(),
            1,
            "an index without document ids fails closed"
        );
    }

    #[test]
    fn markdown_twins_carry_no_jsx() {
        assert_eq!(
            jsx_leak(
                "assets/md/x.md",
                "| `units` | `<AssetId>` |\n<FILE> and <b>bold</b>"
            ),
            None,
            "angle brackets in text and plain HTML pass"
        );
        assert!(
            jsx_leak(
                "llms-full.txt",
                "<div className=\"hpm-address-table\">\n  | a |"
            )
            .is_some_and(|v| v.contains("llms-full.txt") && v.contains("RustdocLink.tsx")),
            "a component without a Markdown renderer is reported"
        );
    }

    #[test]
    fn markdown_twin_links_follow_the_slot_naming() {
        let twin = |rel: &str, href: &str| BuiltPage {
            rel: String::from(rel),
            html: format!(
                "<head><link rel=\"alternate\" type=\"text/markdown\" href=\"{href}\"/></head>"
            ),
        };
        let ok = [
            twin("index.html", "/base/index.md"),
            twin("guides/cli/index.html", "/base/guides/cli.md"),
            BuiltPage {
                rel: String::from("404.html"),
                html: String::from("<p>x</p>"),
            },
            BuiltPage {
                rel: String::from("_root.d/index.html"),
                html: String::from("<p>x</p>"),
            },
        ];
        assert!(
            markdown_twin_violations(&parse(&ok)).is_empty(),
            "route.md, index.md and pages without a source pass"
        );
        let drifted = [
            twin("guides/cli/index.html", "/base/guides/cli/index.md"),
            BuiltPage {
                rel: String::from("api/index.html"),
                html: String::from("<head></head>"),
            },
        ];
        let violations = markdown_twin_violations(&parse(&drifted));
        assert!(
            violations.len() == 2
                && violations
                    .iter()
                    .all(|v| v.contains("markdownHref") && v.contains("View as Markdown")),
            "a renamed twin and a missing link: {violations:?}"
        );
    }

    #[test]
    fn slot_wiring_must_survive_in_the_vocs_package() {
        let wired = |rel: &str| -> Result<String, String> {
            Ok(match rel {
                "dist/internal/vite-plugins.js" => {
                    String::from("export const OutlineFooter = Slots.OutlineFooter ?? undefined")
                }
                "dist/react/Layout.client.js" => {
                    String::from("_jsx(Outline.Outline, { footer: OutlineFooter })")
                }
                _ => String::from("Footer && _jsx(\"div\", { \"data-v-outline-footer\": true })"),
            })
        };
        assert!(
            slot_wiring_violations(wired).is_empty(),
            "the Vocs 2.14.1 wiring passes"
        );
        let renamed = |rel: &str| -> Result<String, String> {
            wired(rel).map(|text| text.replace("Slots.OutlineFooter", "Slots.OutlineAside"))
        };
        let violations = slot_wiring_violations(renamed);
        assert!(
            violations.len() == 1
                && violations.first().is_some_and(
                    |v| v.contains("vite-plugins.js") && v.contains("View as Markdown")
                ),
            "a renamed slot export is reported: {violations:?}"
        );
        let missing = |_: &str| -> Result<String, String> { Err(String::from("no such file")) };
        assert_eq!(
            slot_wiring_violations(missing).len(),
            3,
            "an uninstalled package is reported per file"
        );
    }

    #[test]
    fn light_dark_tokens_need_vocs_lightning_toggles() {
        let theme = ":root{--gl-ink:var(--lightningcss-light,oklch(19% .016 262))var(--lightningcss-dark,oklch(96.2% .01 84))}";
        assert!(
            lightning_toggle_violations(theme, VOCS_TOGGLES).is_empty(),
            "the Vocs 2.14.1 switches pass"
        );
        let renamed = VOCS_TOGGLES.replace("lightningcss-", "lcss-");
        let violations = lightning_toggle_violations(theme, &renamed);
        assert_eq!(violations.len(), 4, "{violations:?}");
        let no_media =
            VOCS_TOGGLES.replace("(prefers-color-scheme:dark)", "(prefers-contrast:more)");
        let violations = lightning_toggle_violations(theme, &no_media);
        assert!(
            violations.len() == 1
                && violations
                    .first()
                    .is_some_and(|v| v.contains("System theme")),
            "each scheme choice is checked on its own: {violations:?}"
        );
        assert!(
            lightning_toggle_violations(":root{--gl-ink:light-dark(#000,#fff)}", "").is_empty(),
            "native light-dark() needs no switch"
        );
    }

    #[test]
    fn theme_asset_must_style_the_outline_link() {
        let linked =
            format!("[data-v-link]{{}}@media not all and (width>=748px){{}}{VOCS_TOGGLES}");
        let violations = theme_asset_violations(
            "assets/_root-a.css",
            ":root{--gl-glacier:x;--gl-cta-bg:var(--gl-glacier)}.hpm-outline-links{color:x}",
            &parse(&[page("<p>x</p>")]),
            &bundle(),
            &vocs(&linked),
        );
        assert!(
            violations.len() == 1
                && violations
                    .first()
                    .is_some_and(|v| v.contains("`.hpm-outline-link` rule")),
            "{violations:?}"
        );
    }

    #[test]
    fn root_css_violations_flag_important_gradient_import_and_layer() {
        let ok = ":root{--gl-glacier:red;--gl-cta-bg:var(--gl-glacier)}";
        assert!(root_css_violations(ok).is_empty(), "a clean asset passes");
        for bad in [
            "a{color:red!important}",
            "a{background:linear-gradient(red,blue)}",
            "@import 'x.css';",
            "@layer x{a{color:red}}",
        ] {
            assert_eq!(
                root_css_violations(&format!("{ok}{bad}")).len(),
                1,
                "`{bad}` is one violation"
            );
        }
        assert_eq!(
            root_css_violations("a{color:red}").len(),
            2,
            "a missing palette is reported for both tokens"
        );
    }

    #[test]
    fn parallel_page_parsing_preserves_exact_page_order() {
        let pages: Vec<BuiltPage> = (0..24usize)
            .map(|i| BuiltPage {
                rel: format!("guides/p{i:02}/index.html"),
                html: format!(
                    "<article data-v-content=\"\"><p data-idx=\"{i}\">p{i}</p></article>"
                ),
            })
            .collect();
        let parsed = super::parse_pages_parallel(&pages);
        let rels: Vec<&str> = parsed.iter().map(|p| p.rel).collect();
        let expected: Vec<String> = (0..24usize)
            .map(|i| format!("guides/p{i:02}/index.html"))
            .collect();
        assert_eq!(rels, expected);
    }

    #[test]
    fn missing_elements_indexed_matches_direct_across_case_is_wildcards_and_fallback() {
        let long_attr =
            "data-very-long-attribute-name-exceeding-sixty-four-bytes-for-heap-fallback";
        let css = format!(
            "article[data-v-content]{{}} \
             [data-a][data-b]{{}} \
             div[data-v-card] > :is(h2, h3)[data-v-title]{{}} \
             [data-parent] > span[data-child]{{}} \
             section[{long_attr}]{{}} \
             nav[data-missing] > a[data-nope]{{}}"
        );
        let html1 = format!(
            "<ARTICLE DATA-V-CONTENT><DIV DATA-V-CARD><H3 DATA-V-TITLE>t</H3></DIV>\
             <SECTION {}>ok</SECTION></ARTICLE>",
            long_attr.to_ascii_uppercase()
        );
        let html2 = "<div data-a data-b><div data-parent><span data-child>x</span></div></div>";
        let built = vec![page(&html1), page(html2)];
        let parsed = parse(&built);
        let (e_set, p_set) = required_structure(&css);
        let direct = super::missing_elements_direct(
            e_set.into_iter().collect(),
            p_set.into_iter().collect(),
            &parsed,
        );
        assert_eq!(missing_elements(&css, &parsed), direct);

        // Also test > 128 distinct attributes fallback path!
        let mut big_css = String::new();
        let mut big_html = String::from("<div>");
        for i in 0..140u32 {
            let _ = write!(big_css, "span[data-k{i}]{{color:red}}");
            if i % 3 != 0 {
                let _ = write!(big_html, "<span data-k{i}></span>");
            }
        }
        big_html.push_str("</div>");
        let built_big = vec![page(&big_html)];
        let parsed_big = parse(&built_big);
        let (be, bp) = required_structure(&big_css);
        let direct_big = super::missing_elements_direct(
            be.into_iter().collect(),
            bp.into_iter().collect(),
            &parsed_big,
        );
        assert_eq!(missing_elements(&big_css, &parsed_big), direct_big);
    }

    #[test]
    fn unconsumed_vocs_tokens_linear_matches_substring_oracle() {
        let theme = ":root{\
            --vocs-a:1;--vocs-a-b:2;--vocs-unspaced:3;--vocs-spaced:4;\
            --vocs-fallback:5;--vocs-missing:6;--vocs-color_background2:7;\
            --vocs-:8}";
        let linked = "a{x:var(--vocs-a-b);y:var(--vocs-unspaced);z:var(--vocs-spaced );\
                      w:var(--vocs-fallback,#fff);q:var(--vocs-);r:var(--vocs-a/*c*/)}";
        let all = format!("{linked}\nb{{k:var(--vocs-color_background2)}}");
        let vocs_css = VocsCss {
            linked: linked.to_owned(),
            all,
        };
        let actual = unconsumed_vocs_tokens(theme, &vocs_css);

        // Independent O(T * |V|) substring oracle
        let declared: BTreeSet<&str> = theme
            .match_indices("--vocs-")
            .filter_map(|(idx, _)| {
                let name = super::ident_at(theme, idx);
                let after = theme.get(idx.saturating_add(name.len())..)?;
                after.starts_with(':').then_some(name)
            })
            .collect();
        let expected: Vec<String> = declared
            .into_iter()
            .filter_map(|name| {
                let lazy = super::LAZY_CSS_TOKENS.iter().find(|(t, _)| *t == name);
                let readers = if lazy.is_some() {
                    &vocs_css.all
                } else {
                    &vocs_css.linked
                };
                let read = [")", ","]
                    .iter()
                    .any(|end| readers.contains(&format!("var({name}{end}")));
                (!read).then(|| match lazy {
                    Some((_, where_)) => format!(
                        "`{name}` is set by the theme for {where_}, but no Vocs stylesheet reads it any more (renamed by Vocs?)"
                    ),
                    None => format!(
                        "`{name}` is set by the theme but read by no Vocs stylesheet the pages link (renamed by Vocs?)"
                    ),
                })
            })
            .collect();
        assert_eq!(actual, expected);
    }

    fn build_audited_index_css() -> String {
        let mut index_css = format!("@layer base{{\n{VOCS_TOGGLES}\n{}\n", audited_importants());
        for &(needle, _) in &super::VOCS_CSS_NEEDLES {
            if needle.starts_with('[') {
                let _ = writeln!(index_css, "{needle}{{color:var(--vocs-color_link)}}");
            } else {
                let _ = writeln!(index_css, "@media {needle}{{body{{margin:0}}}}");
            }
        }
        index_css.push_str("}\n");
        index_css
    }

    fn write_clean_contract_fixture(dist: &std::path::Path, vocs_pkg: &std::path::Path) -> String {
        use std::fs;
        let assets = dist.join("assets");
        let md_dir = assets.join("md");
        for dir in [
            md_dir.clone(),
            dist.join("guides/intro"),
            dist.join("rustdoc"),
            vocs_pkg.join("dist/internal"),
            vocs_pkg.join("dist/react/internal"),
        ] {
            fs::create_dir_all(dir).expect("create fixture dir");
        }
        fs::write(
            vocs_pkg.join("package.json"),
            format!(
                r#"{{"name":"vocs","version":"{}"}}"#,
                super::AUDITED_VOCS_VERSION
            ),
        )
        .expect("write package.json");
        for &(rel, needle, _) in &super::SLOT_WIRING {
            fs::write(vocs_pkg.join(rel), format!("// {needle}\n")).expect("write slot file");
        }
        let lazy_tok = super::LAZY_CSS_TOKENS[0].0;
        let root_css = format!(
            ":root{{--gl-glacier:var(--lightningcss-light,#111)var(--lightningcss-dark,#eee);\
            --gl-cta-bg:#222;--vocs-color_link:#333;{lazy_tok}:#444}}\
            article[data-v-content]{{color:var(--gl-glacier)}}\
            ul[data-v-list]>li[data-v-item]{{margin:0}}\
            [data-v-openapi-placeholder]{{opacity:.5}}\
            .hpm-outline-link{{color:var(--gl-glacier)}}"
        );
        let index_css = build_audited_index_css();
        fs::write(assets.join("_root-1111.css"), &root_css).expect("write root css");
        fs::write(assets.join("index-aaaa.css"), &index_css).expect("write index css");
        fs::write(
            assets.join("vocs-group-icons-bbbb.css"),
            "[data-v-code-title]{color: inherit}",
        )
        .expect("write group icons css");
        fs::write(
            assets.join("playground-modal-cccc.css"),
            format!(".pg{{background: var({lazy_tok})}}"),
        )
        .expect("write lazy css");
        fs::write(
            assets.join("_slots-dddd.js"),
            format!(
                "export const s=\"{} {}\";",
                super::OUTLINE_FOOTER_TEXT,
                super::OUTLINE_LINK_CLASS
            ),
        )
        .expect("write slots js");
        fs::write(
            assets.join("chunk-eeee.js"),
            r#"const k="data-v-openapi-placeholder";"#,
        )
        .expect("write chunk js");
        fs::write(
            assets.join("search-index-ffff.json"),
            r#"{"documentIds":{"0":"/guides/intro"}}"#,
        )
        .expect("write search index");

        let mut shiki_spans = String::new();
        for r in &super::SHIKI_REPLACEMENTS {
            let _ = write!(shiki_spans, r#"<span style="{}">x</span>"#, r.to_decl);
        }
        let head = concat!(
            "<head>",
            r#"<link rel="stylesheet" href="/assets/index-aaaa.css"/>"#,
            r#"<link rel="stylesheet" href="/assets/vocs-group-icons-bbbb.css"/>"#,
            r#"<link rel="stylesheet" href="/assets/_root-1111.css"/>"#,
            r#"<link rel="alternate" type="text/markdown" href="/index.md"/>"#,
            "</head>",
        );
        let page0 = format!(
            "<!doctype html><html>{head}<body>\
             <article data-v-content><ul data-v-list><li data-v-item>ok</li></ul>\
             <div data-v-content data-v-openapi-prose>p</div>\
             <div data-v-content data-v-openapi-property-description>d</div>\
             {shiki_spans}</article></body></html>"
        );
        let page1 = "<!doctype html><html><head>\
             <link rel=\"stylesheet\" href=\"/assets/index-aaaa.css\"/>\
             <link rel=\"stylesheet\" href=\"/assets/_root-1111.css\"/>\
             <link rel=\"alternate\" type=\"text/markdown\" href=\"/guides/intro.md\"/>\
             </head><body><article data-v-content><p>hi</p></article></body></html>";
        fs::write(dist.join("index.html"), &page0).expect("write index.html");
        fs::write(dist.join("guides/intro/index.html"), page1).expect("write guide html");
        fs::write(dist.join("rustdoc/index.html"), "<style>ignored</style>")
            .expect("write rustdoc html");
        fs::write(md_dir.join("intro.md"), "# Intro\n\nClean.\n").expect("write md");
        fs::write(dist.join("llms.txt"), "# Docs\n").expect("write llms.txt");
        index_css
    }

    #[test]
    fn assert_built_site_streaming_unified_pool_clean_violations_and_fallbacks() {
        use std::fs;
        let base = std::env::temp_dir().join(format!(
            "hpm-contract-streaming-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dist = base.join("public");
        let vocs_pkg = base.join("vocs_pkg");
        let assets = dist.join("assets");
        let md_dir = assets.join("md");
        let index_css = write_clean_contract_fixture(&dist, &vocs_pkg);

        // 1. Clean site passes.
        assert_eq!(
            super::assert_built_site(&dist, &vocs_pkg).expect("clean site passes"),
            "2 pages, theme contract held"
        );

        // 2. Non-unique `_root-*.css` in assets/ triggers non-precompiled fallback & still passes!
        fs::write(assets.join("_root-stale.css"), "body{}").expect("write stale root");
        assert_eq!(
            super::assert_built_site(&dist, &vocs_pkg).expect("fallback path passes"),
            "2 pages, theme contract held"
        );
        fs::remove_file(assets.join("_root-stale.css")).expect("remove stale root");

        // 3. Multi-violation site catches page, twin, JSX, cascade, search-index, hook, structure.
        fs::write(
            dist.join("guides/intro/index.html"),
            format!(
                "<!doctype html><html><head>\
                 <link rel=\"stylesheet\" href=\"/assets/index-aaaa.css\"/>\
                 <link rel=\"stylesheet\" href=\"/assets/_root-1111.css\"/>\
                 <link rel=\"alternate\" type=\"text/markdown\" href=\"/wrong.md\"/>\
                 <style>.x{{}}</style></head><body>\
                 <span data-v-ask-ai style=\"{}\"></span>\
                 <section data-v-openapi-prose>moved</section></body></html>",
                super::SHIKI_REPLACEMENTS[0].from_decl
            ),
        )
        .expect("write broken guide");
        fs::write(md_dir.join("intro.md"), "<div className=\"leak\"/>").expect("write leaky md");
        fs::write(
            assets.join("search-index-ffff.json"),
            r#"{"documentIds":{"0":"api/overview.mdx#top"}}"#,
        )
        .expect("write broken search index");
        fs::write(
            assets.join("index-aaaa.css"),
            format!("{index_css}\n.unlayered{{color:red}}"),
        )
        .expect("write unlayered css");
        let err = super::assert_built_site(&dist, &vocs_pkg).expect_err("broken site must fail");
        for needle in [
            "has a `<style>` element",
            "renders Ask AI",
            "codeHighlight.colorReplacements",
            "links its Markdown twin",
            "carries JSX",
            "outside any cascade layer",
            "no longer a `div[data-v-content]`",
            "indexes an OpenAPI override page",
        ] {
            assert!(err.contains(needle), "missing `{needle}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fast_page_html_scanner_matches_general_path_on_adversarial_edge_cases() {
        let root_css = "article[data-v-content]>h2[data-v]{ padding: 0 }";
        let plan = super::ThemePagePlan::new(root_css);
        let warmup_html = format!(
            "{HEAD}<article data-v-content><h2 data-v>t</h2>\
             <span style=\"{}\">a</span><span style=\"{}\">b</span><span style=\"{}\">c</span>\
             </article>",
            super::SHIKI_REPLACEMENTS[0].to_decl,
            super::SHIKI_REPLACEMENTS[1].to_decl,
            super::SHIKI_REPLACEMENTS[2].to_decl,
        );

        let adversarial_pages = [
            // 1. Standard 42-byte Shiki spans with unreplaced colors at offset 0 and offset 22.
            format!(
                "{HEAD}<span style=\"--shiki-light:#D73A49;--shiki-dark:#ADBAC7\">k</span>\
                 <span style=\"--shiki-light:#24292E;--shiki-dark:#768390\">c</span>"
            ),
            // 2. Non-42-byte, single-quoted, unquoted, and multi-attribute Shiki spans.
            format!(
                "{HEAD}<span style='--shiki-light:#6a737d'>a</span>\
                 <span style=--shiki-dark:#768390>b</span>\
                 <span style=\"--shiki-light:#24292E;--shiki-dark:#ADBAC7\" data-v-ask-ai=\"\">c</span>"
            ),
            // 3. Quoted `>` inside attributes and closing tag, plus raw-text script/style & comments.
            format!(
                "{HEAD}<div title=\"a > b\" data-v-copy-for-ai=\"\">x</div title=\"x>y\">\
                 <!-- <style>a{{}}</style><div data-v-ask-ai></div> -->\
                 <script data-v-ask-ai>var s = \"<style>x{{}}</style>\";</script>\
                 <SECTION DATA-V-OPENAPI-PROSE>moved</SECTION>"
            ),
            // 4. Uppercase <LINK>, <STYLE>, and valid div[data-v-content][data-v-openapi-prose].
            String::from(
                "<HEAD><LINK REL=\"stylesheet\" HREF=\"/assets/_root-a1.css\"/>\
                 <LINK REL=\"alternate\" TYPE=\"text/markdown\" HREF=\"/guides/x.md\"/>\
                 <STYLE>.x{ color: red }</STYLE></HEAD>\
                 <DIV DATA-V-CONTENT DATA-V-OPENAPI-PROSE>ok</DIV>",
            ),
        ];

        for (case_idx, html) in adversarial_pages.iter().enumerate() {
            // Fast path: acc has hooks_rem=0, elems_rem=0, pairs_rem=0, shiki_found=[true; 3].
            let mut fast_acc = super::WorkerAcc::new(Some(&plan));
            let _ = super::scan_one_html_streaming(
                0,
                "index.html",
                &warmup_html,
                Some(&plan),
                &mut fast_acc,
            );
            assert_eq!(fast_acc.hooks_rem, 0);
            assert_eq!(fast_acc.elems_rem, 0);
            assert_eq!(fast_acc.pairs_rem, 0);
            assert!(fast_acc.shiki_found.iter().all(|&b| b));
            let fast_res = super::scan_one_html_streaming(
                1,
                "guides/x/index.html",
                html,
                Some(&plan),
                &mut fast_acc,
            );

            // General path: fresh acc with shiki_found=[false; 3] forces the general loop.
            let mut gen_acc = super::WorkerAcc::new(None);
            let gen_res =
                super::scan_one_html_streaming(1, "guides/x/index.html", html, None, &mut gen_acc);

            assert_eq!(
                fast_res.page_vios, gen_res.page_vios,
                "page_vios mismatch on case {case_idx}"
            );
            assert_eq!(
                fast_res.twin_vio, gen_res.twin_vio,
                "twin_vio mismatch on case {case_idx}"
            );
            assert_eq!(
                fast_res.spec_moved, gen_res.spec_moved,
                "spec_moved mismatch on case {case_idx}"
            );
            assert_eq!(
                fast_acc.spec_seen, gen_acc.spec_seen,
                "spec_seen mismatch on case {case_idx}"
            );
        }
    }

    #[test]
    fn swar_css_leading_comment_and_bang_tracking_match_reference() {
        let leading_only = format!(
            "/*! banner */@layer base{{{VOCS_TOGGLES}\
             a{{color:red!important;content:\"keep /* literal */\";border:1px solid ! IMPORTANT}}\
             .x\\!{{margin:0!important}}}}"
        );
        let analysis = super::analyze_vocs_sheet("index-aaaa.css", &leading_only);
        assert_eq!(analysis.cascade_violations, Vec::<String>::new());
        assert!(analysis.toggles_found.iter().all(|&b| b));
        let mut decls = analysis.important_decls;
        decls.sort();
        assert_eq!(decls, vec![".x\\!{margin}", "a{border}", "a{color}"]);

        let multi_comment =
            "/*! a */@layer base{a/* mid */{color:red!important;content:\"!important\"}}/* end */";
        let mut multi_decls =
            super::analyze_vocs_sheet("index-aaaa.css", multi_comment).important_decls;
        multi_decls.sort();
        assert_eq!(multi_decls, vec!["a{color}", "a{content}"]);
    }
}
