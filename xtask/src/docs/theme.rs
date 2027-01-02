//! Copies the Glacier Ledger palette from `apps/web/src/styles/tokens.css` into the docs (Vocs)
//! and rustdoc bar without colour math: values are copied verbatim as strings.
//!
//! The docs theme reads the palette as `var(--gl-*)` from `docs/glacier-tokens.generated.css`.
//! The rustdoc bar cannot load that file, so its four colours are spliced into a marked region
//! of `rustdoc/head.html` and inlined into the generated `/rustdoc/index.html`.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;

use super::{GeneratedFiles, insert_unique};

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline]
const fn swar_has_byte(word: u64, byte: u8) -> u64 {
    let x = word ^ u64::from_le_bytes([byte; 8]);
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
const fn swar_first_lane(mask: u64) -> usize {
    match mask.trailing_zeros() >> 3 {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 5,
        6 => 6,
        _ => 7,
    }
}

const CHAR_HEX: u8 = 0b01;
const CHAR_IDENT: u8 = 0b10;

/// Single 128-byte ASCII lookup table (`bit 0 = hex digit`, `bit 1 = CSS token ident char`).
/// Bytes `>= 0x80` return `false`, preserving exact UTF-8 char-boundary safety.
#[rustfmt::skip]
const CHAR_CLASS_LUT: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00..=0x0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10..=0x1F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, // 0x20..=0x2F ('-' at 0x2D)
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 0, 0, 0, 0, 0, 0, // 0x30..=0x3F ('0'..='9')
    0, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 0x40..=0x4F ('A'..='O')
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 2, // 0x50..=0x5F ('P'..='Z', '_' at 0x5F)
    0, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 0x60..=0x6F ('a'..='o')
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, // 0x70..=0x7F ('p'..='z')
];

#[inline]
fn is_hex_byte(b: u8) -> bool {
    CHAR_CLASS_LUT
        .get(usize::from(b))
        .is_some_and(|&c| (c & CHAR_HEX) != 0)
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    CHAR_CLASS_LUT
        .get(usize::from(b))
        .is_some_and(|&c| (c & CHAR_IDENT) != 0)
}

/// Fast deterministic Fx-style non-cryptographic hasher for internal CSS token-name maps/sets.
#[derive(Clone, Copy, Default)]
struct FastBuildHasher;

struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_le_bytes(chunk)).wrapping_mul(K);
        }
        for &b in rem {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
        }
        self.0 = h;
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let v = u64::try_from(i).unwrap_or(0);
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(K);
    }
}

type FastHashMap<'a, V> = HashMap<&'a str, V, FastBuildHasher>;

/// Returns a bitmask with `0x80` set in every lane containing `(`, `)`, `[`, `]`, `{`, `}`, or
/// `sep_byte` using only 4 SWAR operations (zero false positives, zero false negatives).
#[inline]
const fn swar_top_level_mask(word: u64, sep_byte: u8) -> u64 {
    let parens = swar_has_byte(word & 0xFEFE_FEFE_FEFE_FEFE, b'(');
    let open_br = swar_has_byte(word & 0xDFDF_DFDF_DFDF_DFDF, b'[');
    let close_br = swar_has_byte(word & 0xDFDF_DFDF_DFDF_DFDF, b']');
    parens | open_br | close_br | swar_has_byte(word, sep_byte)
}

#[inline]
fn swar_find_mask(
    bytes: &[u8],
    word_mask: impl Fn(u64) -> u64,
    byte_match: impl Fn(u8) -> bool,
) -> Option<usize> {
    let (chunks, rem) = bytes.as_chunks::<32>();
    let mut base = 0_usize;
    for chunk in chunks {
        let (words, _) = chunk.as_chunks::<8>();
        let &[c0, c1, c2, c3] = words else {
            break;
        };
        let m0 = word_mask(u64::from_le_bytes(c0));
        let m1 = word_mask(u64::from_le_bytes(c1));
        let m2 = word_mask(u64::from_le_bytes(c2));
        let m3 = word_mask(u64::from_le_bytes(c3));
        if (m0 | m1 | m2 | m3) != 0 {
            return if m0 != 0 {
                Some(base.saturating_add(swar_first_lane(m0)))
            } else if m1 != 0 {
                Some(base.saturating_add(8).saturating_add(swar_first_lane(m1)))
            } else if m2 != 0 {
                Some(base.saturating_add(16).saturating_add(swar_first_lane(m2)))
            } else {
                Some(base.saturating_add(24).saturating_add(swar_first_lane(m3)))
            };
        }
        base = base.saturating_add(32);
    }
    for (idx, &b) in rem.iter().enumerate() {
        if byte_match(b) {
            return Some(base.saturating_add(idx));
        }
    }
    None
}

#[inline]
fn swar_find_any3(bytes: &[u8], b1: u8, b2: u8, b3: u8) -> Option<usize> {
    swar_find_mask(
        bytes,
        |w| swar_has_byte(w, b1) | swar_has_byte(w, b2) | swar_has_byte(w, b3),
        |b| b == b1 || b == b2 || b == b3,
    )
}

#[inline]
fn swar_find_any2(bytes: &[u8], b1: u8, b2: u8) -> Option<usize> {
    swar_find_mask(
        bytes,
        |w| swar_has_byte(w, b1) | swar_has_byte(w, b2),
        |b| b == b1 || b == b2,
    )
}

/// Visits every byte index in `bytes` equal to `target` in ascending order using 32-byte unrolled
/// SWAR scanning; stops early when `visit` returns `true`.
#[inline]
fn swar_for_each_byte(bytes: &[u8], target: u8, mut visit: impl FnMut(usize) -> bool) {
    let (chunks, rem) = bytes.as_chunks::<32>();
    let mut base = 0_usize;
    for chunk in chunks {
        let (words, _) = chunk.as_chunks::<8>();
        let &[c0, c1, c2, c3] = words else {
            break;
        };
        let mut m0 = swar_has_byte(u64::from_le_bytes(c0), target);
        let mut m1 = swar_has_byte(u64::from_le_bytes(c1), target);
        let mut m2 = swar_has_byte(u64::from_le_bytes(c2), target);
        let mut m3 = swar_has_byte(u64::from_le_bytes(c3), target);
        if (m0 | m1 | m2 | m3) != 0 {
            while m0 != 0 {
                let idx = base.saturating_add(swar_first_lane(m0));
                m0 &= m0.wrapping_sub(1);
                if visit(idx) {
                    return;
                }
            }
            while m1 != 0 {
                let idx = base.saturating_add(8).saturating_add(swar_first_lane(m1));
                m1 &= m1.wrapping_sub(1);
                if visit(idx) {
                    return;
                }
            }
            while m2 != 0 {
                let idx = base.saturating_add(16).saturating_add(swar_first_lane(m2));
                m2 &= m2.wrapping_sub(1);
                if visit(idx) {
                    return;
                }
            }
            while m3 != 0 {
                let idx = base.saturating_add(24).saturating_add(swar_first_lane(m3));
                m3 &= m3.wrapping_sub(1);
                if visit(idx) {
                    return;
                }
            }
        }
        base = base.saturating_add(32);
    }
    for (off, &b) in rem.iter().enumerate() {
        if b == target && visit(base.saturating_add(off)) {
            return;
        }
    }
}

#[inline]
fn swar_find_comment_close(bytes: &[u8]) -> Option<usize> {
    let mut found = None;
    swar_for_each_byte(bytes, b'*', |hit| {
        if bytes.get(hit.saturating_add(1)) == Some(&b'/') {
            found = Some(hit);
            return true;
        }
        false
    });
    found
}

#[inline]
fn push_arena_str(arena: &mut String, s: &str) -> ArenaSpan {
    let start = arena.len();
    arena.push_str(s);
    ArenaSpan {
        start,
        end: arena.len(),
    }
}

#[inline]
fn push_arena_gl_var_ref(arena: &mut String, target: &str) -> ArenaSpan {
    let start = arena.len();
    arena.push_str("var(--gl-");
    arena.push_str(target);
    arena.push(')');
    ArenaSpan {
        start,
        end: arena.len(),
    }
}

#[inline]
fn push_prefix_var_references_into(arena: &mut String, text: &str) {
    const NEEDLE: &str = "var(--";
    let mut pos = 0_usize;
    while let Some(rel) = text.get(pos..).and_then(|rest| rest.find(NEEDLE)) {
        let hit = pos.saturating_add(rel);
        if let Some(before) = text.get(pos..hit) {
            arena.push_str(before);
        }
        arena.push_str("var(--gl-");
        pos = hit.saturating_add(NEEDLE.len());
    }
    if let Some(tail) = text.get(pos..) {
        arena.push_str(tail);
    }
}

#[inline]
fn push_normalized_half_into(arena: &mut String, half: &str) -> ArenaSpan {
    let start = arena.len();
    let trimmed = half.trim();
    let bytes = trimmed.as_bytes();
    let mut prev = 0_u8;
    let mut needs_collapse = false;
    let mut has_non_ascii = false;
    let mut has_double_dash = false;
    for &b in bytes {
        if b >= 0x80 {
            has_non_ascii = true;
            break;
        }
        if b == b' ' {
            if prev == b' ' {
                needs_collapse = true;
            }
        } else if b.is_ascii_whitespace() {
            needs_collapse = true;
        } else if b == b'-' && prev == b'-' {
            has_double_dash = true;
        }
        prev = b;
    }
    if !has_non_ascii && !needs_collapse {
        if has_double_dash && trimmed.contains("var(--") {
            push_prefix_var_references_into(arena, trimmed);
        } else {
            arena.push_str(trimmed);
        }
    } else {
        for (idx, word) in trimmed.split_whitespace().enumerate() {
            if idx > 0 {
                arena.push(' ');
            }
            if word.contains("var(--") {
                push_prefix_var_references_into(arena, word);
            } else {
                arena.push_str(word);
            }
        }
    }
    ArenaSpan {
        start,
        end: arena.len(),
    }
}

/// Glacier Ledger token source, relative to the workspace root.
pub(super) const TOKENS_SOURCE: &str = "apps/web/src/styles/tokens.css";
/// Generated palette for the docs theme (a `GeneratedFiles` key, relative to `apps/docs/`).
pub(super) const DOCS_TOKENS_PATH: &str = "docs/glacier-tokens.generated.css";
/// Rustdoc header whose marked region carries the bar colours (relative to `apps/docs/`).
pub(super) const RUSTDOC_HEAD_PATH: &str = "rustdoc/head.html";
const REGION_START: &str = "/* hpm:glacier-tokens:start */";
const REGION_END: &str = "/* hpm:glacier-tokens:end */";
/// Whether `apps/web` gives an alias its own value in dark mode.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DarkOverride {
    /// The alias may keep its light target in dark mode.
    Optional,
    /// The alias must have a dark override; without it, the dark rule was renamed or lost.
    Required,
}

/// Semantic aliases the docs use, folded per scheme like `apps/web` resolves them. The dark CTA
/// label is the canvas (`--cta-fg: var(--canvas)`), not the light label on a light fill.
const ALIASES: [(&str, DarkOverride); 2] = [
    ("cta-bg", DarkOverride::Optional),
    ("cta-fg", DarkOverride::Required),
];
/// Rustdoc bar variable -> palette token. Parsing fails closed if one of these is missing;
/// every other token the docs reference is validated by `docs check` step 9.
const BAR_TOKENS: [(&str, &str); 4] = [
    ("--hpm-bar-bg", "canvas"),
    ("--hpm-bar-fg", "ink"),
    ("--hpm-bar-border", "line-hair"),
    ("--hpm-bar-accent", "glacier"),
];
/// Cascade layer that holds the palette in `tokens.css`.
const TOKEN_LAYER: &str = "tokens";
/// The palette is the first `:root` block of the layer that declares this property.
const TOKEN_BLOCK_MARKER: &str = "--canvas:";
/// Selector of the per-scheme overrides `apps/web` applies in dark mode. Quote style, whitespace
/// and a `:root` qualifier do not matter (see [`is_dark_scheme_selector`]).
const DARK_SELECTOR: &str = "[data-scheme=\"dark\"]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArenaSpan {
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PaletteSlot {
    name: ArenaSpan,
    light: ArenaSpan,
    dark: ArenaSpan,
}

/// Borrowed view of one palette entry backed by [`Palette`]'s contiguous string arena: a token
/// name without its `--` prefix and its light and dark values, with `var(--x)` references already
/// rewritten to `var(--gl-x)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PaletteToken<'a> {
    name: &'a str,
    light: &'a str,
    dark: &'a str,
}

const PALETTE_IDX_MASK: u32 = 0x00ff_ffff;
const PALETTE_TAG_MASK: u32 = 0xff00_0000;
const MAX_PALETTE_INDEXED_SLOTS: usize = 0x00ff_ffff;

/// Hashes a palette token name into `(initial_bucket, packed_tag_bits)` for [`Palette`]'s
/// open-addressed lookup table. Top bit of `packed_tag_bits` is always set so occupied entries
/// are strictly non-zero.
#[inline]
fn hash_palette_name(name: &str, mask: usize) -> (usize, u32) {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = u64::try_from(name.len()).unwrap_or(0).wrapping_mul(K);
    let (chunks, rem) = name.as_bytes().as_chunks::<8>();
    for &chunk in chunks {
        h = (h.rotate_left(5) ^ u64::from_le_bytes(chunk)).wrapping_mul(K);
    }
    for &b in rem {
        h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    let tag_bits = (u32::try_from((h >> 57) & 0x7f).unwrap_or(0) | 0x80) << 24;
    let mask_u64 = u64::try_from(mask).unwrap_or(0);
    let bucket = usize::try_from(h & mask_u64).unwrap_or(0);
    (bucket, tag_bits)
}

#[inline]
fn palette_slot_at(
    tokens: &[PaletteSlot],
    aliases: &[PaletteSlot],
    dense_idx: usize,
) -> Option<PaletteSlot> {
    if let Some(&slot) = tokens.get(dense_idx) {
        Some(slot)
    } else {
        aliases.get(dense_idx.checked_sub(tokens.len())?).copied()
    }
}

/// Builds a flat 4-byte packed `(tag8 | dense_idx24)` open-addressed hash table over
/// `tokens` followed by `aliases`, preserving exact first-match (`tokens` before `aliases`)
/// lookup precedence with zero per-token string allocations.
fn build_palette_name_index(
    arena: &str,
    tokens: &[PaletteSlot],
    aliases: &[PaletteSlot],
) -> Vec<u32> {
    let total = tokens.len().saturating_add(aliases.len());
    if total == 0 || total > MAX_PALETTE_INDEXED_SLOTS {
        return Vec::new();
    }
    let Some(cap) = total.saturating_mul(2).max(8).checked_next_power_of_two() else {
        return Vec::new();
    };
    let mask = cap.saturating_sub(1);
    let mut table = vec![0_u32; cap];

    for (dense_idx, &slot) in tokens.iter().chain(aliases).enumerate() {
        let Some(idx_u32) = u32::try_from(dense_idx).ok() else {
            return Vec::new();
        };
        let name = arena.get(slot.name.start..slot.name.end).unwrap_or("");
        let (mut pos, tag_bits) = hash_palette_name(name, mask);
        for _ in 0..cap {
            let entry = table.get(pos).copied().unwrap_or(0);
            if entry == 0 {
                if let Some(dst) = table.get_mut(pos) {
                    *dst = tag_bits | idx_u32;
                }
                break;
            }
            if (entry & PALETTE_TAG_MASK) == tag_bits {
                let existing_idx = usize::try_from(entry & PALETTE_IDX_MASK).unwrap_or(usize::MAX);
                if let Some(existing_slot) = palette_slot_at(tokens, aliases, existing_idx)
                    && arena
                        .get(existing_slot.name.start..existing_slot.name.end)
                        .unwrap_or("")
                        == name
                {
                    break;
                }
            }
            pos = pos.wrapping_add(1) & mask;
        }
    }
    table
}

/// The Glacier Ledger palette: every `light-dark()` token in source order, then the folded
/// [`ALIASES`], stored in a single contiguous string arena with an `O(1)` packed name index
/// to avoid per-token heap allocations and linear scans.
#[derive(Debug)]
pub(super) struct Palette {
    arena: String,
    tokens: Vec<PaletteSlot>,
    aliases: Vec<PaletteSlot>,
    name_index: Vec<u32>,
}

impl Palette {
    fn new(arena: String, tokens: Vec<PaletteSlot>, aliases: Vec<PaletteSlot>) -> Self {
        let name_index = build_palette_name_index(&arena, &tokens, &aliases);
        Self {
            arena,
            tokens,
            aliases,
            name_index,
        }
    }

    #[inline]
    fn span_str(&self, span: ArenaSpan) -> &str {
        self.arena.get(span.start..span.end).unwrap_or("")
    }

    #[inline]
    fn slot_view(&self, slot: PaletteSlot) -> PaletteToken<'_> {
        PaletteToken {
            name: self.span_str(slot.name),
            light: self.span_str(slot.light),
            dark: self.span_str(slot.dark),
        }
    }

    /// The token or alias called `name` (without `--`), tokens first.
    pub(super) fn get(&self, name: &str) -> Option<PaletteToken<'_>> {
        if self.name_index.is_empty() {
            return self
                .tokens
                .iter()
                .chain(&self.aliases)
                .find(|slot| self.span_str(slot.name) == name)
                .map(|&slot| self.slot_view(slot));
        }
        let mask = self.name_index.len().saturating_sub(1);
        let (mut pos, tag_bits) = hash_palette_name(name, mask);
        for _ in 0..self.name_index.len() {
            let entry = self.name_index.get(pos).copied().unwrap_or(0);
            if entry == 0 {
                return None;
            }
            if (entry & PALETTE_TAG_MASK) == tag_bits {
                let dense_idx = usize::try_from(entry & PALETTE_IDX_MASK).unwrap_or(usize::MAX);
                if let Some(slot) = palette_slot_at(&self.tokens, &self.aliases, dense_idx)
                    && self.span_str(slot.name) == name
                {
                    return Some(self.slot_view(slot));
                }
            }
            pos = pos.wrapping_add(1) & mask;
        }
        None
    }

    /// True when `name` (without `--`) is a palette token or alias.
    pub(super) fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    #[cfg(test)]
    fn set_token_dark(&mut self, name: &str, dark: &str) {
        if let Some(pos) = self
            .tokens
            .iter()
            .position(|slot| self.span_str(slot.name) == name)
        {
            let span = push_arena_str(&mut self.arena, dark);
            if let Some(slot) = self.tokens.get_mut(pos) {
                slot.dark = span;
            }
        }
    }
}

/// Reads and parses the palette from [`TOKENS_SOURCE`].
pub(super) fn load_palette(workspace_root: &Path) -> Result<Palette, String> {
    let path = workspace_root.join(TOKENS_SOURCE);
    let source =
        fs::read_to_string(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    parse_palette(&source).map_err(|e| format!("{TOKENS_SOURCE}: {e}"))
}

/// Emits the docs palette and refreshes the rustdoc bar colours in `rustdoc/head.html`.
pub(super) fn generate(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    let palette = load_palette(workspace_root)?;
    insert_unique(
        files,
        String::from(DOCS_TOKENS_PATH),
        render_tokens_css(&palette),
    )?;

    let head_path = workspace_root
        .join("apps")
        .join("docs")
        .join(RUSTDOC_HEAD_PATH);
    let head = fs::read_to_string(&head_path)
        .map_err(|e| format!("failed reading {}: {e}", head_path.display()))?;
    let spliced = splice_region(&head, &rustdoc_bar_css(&palette)?)
        .map_err(|e| format!("apps/docs/{RUSTDOC_HEAD_PATH}: {e}"))?;
    insert_unique(files, String::from(RUSTDOC_HEAD_PATH), spliced)
}

fn parse_palette(source: &str) -> Result<Palette, String> {
    let clean = strip_comments(source)?;
    let layer = layer_body(&clean, TOKEN_LAYER)?;
    let rules = scan_layer_rules(layer)?;
    let root = rules.root.ok_or_else(|| {
        format!("no `:root` block in `@layer {TOKEN_LAYER}` declares `{TOKEN_BLOCK_MARKER}`")
    })?;
    // Without the dark rules, the CTA aliases would silently lose their dark half.
    if rules.lookalikes > 0 {
        return Err(format!(
            "{} rule(s) in `@layer {TOKEN_LAYER}` name `data-scheme` and `dark` but are not `{DARK_SELECTOR}`; the generator reads dark overrides only from that selector, so extend `is_dark_scheme_selector` (selector renamed?)",
            rules.lookalikes
        ));
    }
    if rules.dark_rules.is_empty() {
        return Err(format!(
            "no `{DARK_SELECTOR}` rule in `@layer {TOKEN_LAYER}`; the dark half of the CTA aliases comes from it (selector renamed?)"
        ));
    }
    let mut arena = String::with_capacity(root.len());
    let parsed_root = parse_root_block(root, &mut arena)?;
    let aliases = fold_aliases(
        &parsed_root.special_alias_values,
        &rules.dark_rules,
        &parsed_root.decl_kinds,
        &parsed_root.candidates,
        &mut arena,
    )?;
    let palette = Palette::new(arena, parsed_root.tokens, aliases);
    for (variable, token) in BAR_TOKENS {
        if palette.get(token).is_none() {
            return Err(format!(
                "missing token `--{token}`, which the rustdoc bar needs for `{variable}`"
            ));
        }
    }
    Ok(palette)
}

/// Removes every `/* … */` comment outside quoted CSS strings (`"..."` / `'...'`, respecting
/// backslash escapes). Emits a single space for each removed comment so adjacent tokens never
/// merge, and fails closed on an unterminated comment (`#582` #10).
pub(super) fn strip_comments(source: &str) -> Result<String, String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut copy_start = 0_usize;
    let mut i = 0_usize;

    while let Some(rest) = bytes.get(i..) {
        let Some(offset) = swar_find_any3(rest, b'"', b'\'', b'/') else {
            break;
        };
        i = i.saturating_add(offset);
        let Some(&b) = bytes.get(i) else {
            break;
        };
        match b {
            b'"' | b'\'' => {
                let open = b;
                i = i.saturating_add(1);
                while let Some(qrest) = bytes.get(i..) {
                    let Some(qoff) = swar_find_any2(qrest, open, b'\\') else {
                        i = len;
                        break;
                    };
                    i = i.saturating_add(qoff);
                    if bytes.get(i) == Some(&b'\\') {
                        i = i.saturating_add(2).min(len);
                    } else {
                        i = i.saturating_add(1);
                        break;
                    }
                }
            }
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'*') => {
                if let Some(chunk) = source.get(copy_start..i) {
                    out.push_str(chunk);
                }
                out.push(' ');
                let body_start = i.saturating_add(2);
                let Some(rel_end) = bytes.get(body_start..).and_then(swar_find_comment_close)
                else {
                    return Err(String::from("unterminated `/*` comment"));
                };
                i = body_start.saturating_add(rel_end).saturating_add(2);
                copy_start = i;
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }

    if let Some(tail) = source.get(copy_start..) {
        out.push_str(tail);
    }
    Ok(out)
}

/// Byte index of the `}` that closes the block whose body starts at `body_start`.
fn block_end(text: &str, body_start: usize) -> Result<usize, String> {
    let bytes = text.as_bytes().get(body_start..).unwrap_or(&[]);
    let mut depth = 0_usize;
    let mut pos = 0_usize;
    while let Some(rest) = bytes.get(pos..) {
        let Some(offset) = swar_find_any2(rest, b'{', b'}') else {
            break;
        };
        let hit = pos.saturating_add(offset);
        if bytes.get(hit) == Some(&b'{') {
            depth = depth.saturating_add(1);
        } else {
            match depth.checked_sub(1) {
                Some(outer) => depth = outer,
                None => return Ok(body_start.saturating_add(hit)),
            }
        }
        pos = hit.saturating_add(1);
    }
    Err(String::from("unterminated `{` block"))
}

/// The body of the `@layer {layer} { … }` block.
fn layer_body<'a>(source: &'a str, layer: &str) -> Result<&'a str, String> {
    const PREFIX: &str = "@layer ";
    let mut from = 0_usize;
    while let Some(found) = source.get(from..).and_then(|rest| rest.find(PREFIX)) {
        let after_prefix = from.saturating_add(found).saturating_add(PREFIX.len());
        let tail = source.get(after_prefix..).unwrap_or("");
        if let Some(after_layer) = tail.strip_prefix(layer) {
            let after = after_prefix.saturating_add(layer.len());
            if let Some(body) = after_layer.trim_start().strip_prefix('{') {
                let body_start = source.len().saturating_sub(body.len());
                let end =
                    block_end(source, body_start).map_err(|e| format!("`@layer {layer}`: {e}"))?;
                return source
                    .get(body_start..end)
                    .ok_or_else(|| format!("`@layer {layer}` has no body"));
            }
            from = after;
        } else {
            from = after_prefix;
        }
    }
    Err(format!("missing `@layer {layer} {{ … }}` block"))
}

/// True when `prelude` collapses to `:root` or `[data-night="true"], :root`.
#[inline]
fn is_root_selector(prelude: &str) -> bool {
    let mut words = prelude.split_whitespace();
    matches!(
        (words.next(), words.next(), words.next()),
        (Some(":root"), None, None) | (Some(r#"[data-night="true"],"#), Some(":root"), None)
    )
}

/// True for [`DARK_SELECTOR`] in any quote style (or none), with any whitespace, and with or
/// without a `:root` qualifier. Caller has already verified `prelude` contains `"data-scheme"`
/// and `"dark"`.
#[inline]
fn is_dark_scheme_selector_matched(prelude: &str) -> bool {
    if prelude.is_ascii() {
        let mut iter = prelude
            .as_bytes()
            .iter()
            .copied()
            .filter(|&b| !(b.is_ascii_whitespace() || b == b'"' || b == b'\''));
        return match iter.next() {
            Some(b'[') => iter.eq(b"data-scheme=dark]".iter().copied()),
            Some(b':') => iter.eq(b"root[data-scheme=dark]".iter().copied()),
            _ => false,
        };
    }
    let mut iter = prelude
        .chars()
        .filter(|c| !(c.is_whitespace() || matches!(c, '"' | '\'')));
    match iter.next() {
        Some('[') => iter.eq("data-scheme=dark]".chars()),
        Some(':') => iter.eq("root[data-scheme=dark]".chars()),
        _ => false,
    }
}

struct LayerRules<'a> {
    root: Option<&'a str>,
    lookalikes: usize,
    dark_rules: Vec<&'a str>,
}

/// Scans top-level rule bodies inside `layer` once, extracting the palette `:root` block,
/// dark-scheme override bodies, and any lookalike dark selectors. Nested rules (such as those
/// inside `@media`) are not descended into.
fn scan_layer_rules(layer: &str) -> Result<LayerRules<'_>, String> {
    let mut out = LayerRules {
        root: None,
        lookalikes: 0,
        dark_rules: Vec::new(),
    };
    let bytes = layer.as_bytes();
    let mut pos = 0_usize;
    while let Some(rest_bytes) = bytes.get(pos..) {
        let Some(stop) = swar_find_any3(rest_bytes, b'{', b';', b'}') else {
            break;
        };
        let abs_stop = pos.saturating_add(stop);
        let prelude = layer.get(pos..abs_stop).unwrap_or("");
        match bytes.get(abs_stop) {
            Some(&b'{') => {
                let body_start = abs_stop.saturating_add(1);
                let end = block_end(layer, body_start)
                    .map_err(|e| format!("`{}`: {e}", collapse_whitespace(prelude)))?;
                let body = layer.get(body_start..end).unwrap_or("");
                if out.root.is_none()
                    && is_root_selector(prelude)
                    && body.contains(TOKEN_BLOCK_MARKER)
                {
                    out.root = Some(body);
                }
                if prelude.contains("data-scheme") && prelude.contains("dark") {
                    if is_dark_scheme_selector_matched(prelude) {
                        out.dark_rules.push(body);
                    } else {
                        out.lookalikes = out.lookalikes.saturating_add(1);
                    }
                }
                pos = end.saturating_add(1);
            }
            Some(&b';') => pos = abs_stop.saturating_add(1),
            _ => return Err(String::from("unbalanced `}` in a cascade layer")),
        }
    }
    Ok(out)
}

/// Streams each top-level `sep_byte`-delimited slice outside `()`, `[]`, and `{}` into `visit`
/// using 16-byte unrolled 4-op SWAR scanning with zero intermediate `Vec<&str>` allocation.
fn for_each_top_level_ascii<'a, F>(text: &'a str, sep_byte: u8, mut visit: F) -> Result<(), String>
where
    F: FnMut(&'a str) -> Result<(), String>,
{
    let bytes = text.as_bytes();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    let mut handle = |idx: usize, b: u8| -> Result<(), String> {
        match b {
            b'(' | b'[' | b'{' => depth = depth.saturating_add(1),
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    format!("unbalanced `{}` in `{}`", char::from(b), text.trim())
                })?;
            }
            c if c == sep_byte && depth == 0 => {
                visit(text.get(start..idx).unwrap_or(""))?;
                start = idx.saturating_add(1);
            }
            _ => {}
        }
        Ok(())
    };

    let (chunks, rem) = bytes.as_chunks::<16>();
    let mut base = 0_usize;
    for chunk in chunks {
        let (words, _) = chunk.as_chunks::<8>();
        let &[c0, c1] = words else {
            break;
        };
        let mut m0 = swar_top_level_mask(u64::from_le_bytes(c0), sep_byte);
        let mut m1 = swar_top_level_mask(u64::from_le_bytes(c1), sep_byte);
        if (m0 | m1) != 0 {
            while m0 != 0 {
                let idx = base.saturating_add(swar_first_lane(m0));
                m0 &= m0.wrapping_sub(1);
                if let Some(&b) = bytes.get(idx) {
                    handle(idx, b)?;
                }
            }
            while m1 != 0 {
                let idx = base.saturating_add(8).saturating_add(swar_first_lane(m1));
                m1 &= m1.wrapping_sub(1);
                if let Some(&b) = bytes.get(idx) {
                    handle(idx, b)?;
                }
            }
        }
        base = base.saturating_add(16);
    }

    for (off, &b) in rem.iter().enumerate() {
        handle(base.saturating_add(off), b)?;
    }

    if depth != 0 {
        return Err(format!("unterminated bracket in `{}`", text.trim()));
    }
    visit(text.get(start..).unwrap_or(""))
}

/// `--name: value` -> `(name, value)` without the `--`. `None` for a blank or a property that is
/// not a custom property (such as `color-scheme`).
#[inline]
fn parse_declaration(decl: &str) -> Result<Option<(&str, &str)>, String> {
    let trimmed = decl.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((name, value)) = trimmed.split_once(':') else {
        return Err(format!("declaration `{trimmed}` has no `:`"));
    };
    Ok(name
        .trim()
        .strip_prefix("--")
        .map(|custom| (custom, value.trim())))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeclKind {
    LightDark,
    Candidate(usize),
    Other,
}

struct ParsedRootBlock<'a> {
    tokens: Vec<PaletteSlot>,
    decl_kinds: FastHashMap<'a, DeclKind>,
    candidates: Vec<(&'a str, &'a str)>,
    special_alias_values: [Option<&'a str>; ALIASES.len()],
}

/// Streams custom-property declarations directly from the `:root` body in one pass, checking for
/// duplicates, writing normalized `light-dark()` pairs into `arena`, and recording alias
/// candidates + special [`ALIASES`] values without allocating an intermediate declarations `Vec`.
fn parse_root_block<'a>(
    root_body: &'a str,
    arena: &mut String,
) -> Result<ParsedRootBlock<'a>, String> {
    let est = (root_body.len() / 48).max(16);
    let mut decl_kinds: FastHashMap<'a, DeclKind> =
        HashMap::with_capacity_and_hasher(est, FastBuildHasher);
    let mut tokens = Vec::with_capacity(est / 2);
    let mut candidates = Vec::with_capacity(est / 4);
    let mut special_alias_values: [Option<&'a str>; ALIASES.len()] = [None; ALIASES.len()];

    for_each_top_level_ascii(root_body, b';', |decl| {
        let Some((name, value)) = parse_declaration(decl)? else {
            return Ok(());
        };
        let entry = match decl_kinds.entry(name) {
            Entry::Occupied(_) => return Err(format!("duplicate token `--{name}`")),
            Entry::Vacant(v) => v,
        };
        let mut special_idx = None;
        for (idx, &(alias, _)) in ALIASES.iter().enumerate() {
            if name == alias {
                special_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = special_idx {
            if let Some(slot) = special_alias_values.get_mut(idx) {
                *slot = Some(value);
            }
            if let Some((light, dark)) =
                light_dark_halves_into(value, arena).map_err(|e| format!("`--{name}`: {e}"))?
            {
                entry.insert(DeclKind::LightDark);
                let name_span = push_arena_str(arena, name);
                tokens.push(PaletteSlot {
                    name: name_span,
                    light,
                    dark,
                });
            } else {
                entry.insert(DeclKind::Other);
            }
        } else if let Some((light, dark)) =
            light_dark_halves_into(value, arena).map_err(|e| format!("`--{name}`: {e}"))?
        {
            entry.insert(DeclKind::LightDark);
            let name_span = push_arena_str(arena, name);
            tokens.push(PaletteSlot {
                name: name_span,
                light,
                dark,
            });
        } else if let Some(target) = plain_var_target(value) {
            entry.insert(DeclKind::Candidate(candidates.len()));
            candidates.push((name, target));
        } else {
            entry.insert(DeclKind::Other);
        }
        Ok(())
    })?;

    Ok(ParsedRootBlock {
        tokens,
        decl_kinds,
        candidates,
        special_alias_values,
    })
}

/// Parses the two raw halves of `light-dark(a, b)`; `None` if `value` is not a `light-dark()`.
fn split_light_dark_raw(value: &str) -> Result<Option<(&str, &str)>, String> {
    let Some(open) = value.trim().strip_prefix("light-dark(") else {
        return Ok(None);
    };
    let inner = open
        .strip_suffix(')')
        .ok_or_else(|| format!("`{value}` does not end with `)`"))?;
    let mut depth = 0_usize;
    let mut comma_pos: Option<usize> = None;
    let mut comma_count = 0_usize;
    for (idx, &b) in inner.as_bytes().iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth = depth.saturating_add(1),
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    format!("unbalanced `{}` in `{}`", char::from(b), inner.trim())
                })?;
            }
            b',' if depth == 0 => {
                if comma_pos.is_none() {
                    comma_pos = Some(idx);
                }
                comma_count = comma_count.saturating_add(1);
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(format!("unterminated bracket in `{}`", inner.trim()));
    }
    let Some(split_idx) = comma_pos.filter(|_| comma_count == 1) else {
        return Err(format!(
            "`light-dark()` takes exactly 2 arguments, found {} in `{}`",
            comma_count.saturating_add(1),
            collapse_whitespace(value)
        ));
    };
    let light = inner.get(..split_idx).unwrap_or("");
    let dark = inner.get(split_idx.saturating_add(1)..).unwrap_or("");
    if light.trim().is_empty() || dark.trim().is_empty() {
        return Err(format!(
            "`light-dark()` has an empty argument in `{}`",
            collapse_whitespace(value)
        ));
    }
    Ok(Some((light, dark)))
}

/// The two normalized halves of `light-dark(a, b)` appended directly into `arena`.
fn light_dark_halves_into(
    value: &str,
    arena: &mut String,
) -> Result<Option<(ArenaSpan, ArenaSpan)>, String> {
    let Some((light, dark)) = split_light_dark_raw(value)? else {
        return Ok(None);
    };
    Ok(Some((
        push_normalized_half_into(arena, light),
        push_normalized_half_into(arena, dark),
    )))
}

/// `var(--x)` -> `x`; `None` for anything else, fallbacks included.
#[inline]
fn plain_var_target(value: &str) -> Option<&str> {
    let name = value.trim().strip_prefix("var(--")?.strip_suffix(')')?;
    let is_ident = !name.is_empty() && name.as_bytes().iter().all(|&b| is_ident_byte(b));
    is_ident.then_some(name)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AliasPassState {
    Unvisited,
    Visiting,
    Unresolved,
    Resolved(usize),
}

/// Computes the exact fixed-point resolution pass index for every candidate alias in `O(N)`
/// via iterative DFS memoization.
///
/// In the fixed-point loop over `root_decls`, a candidate pointing at a base token resolves in
/// pass 1; a candidate at index `i` pointing at candidate `j` resolves in `pass(j)` when `j < i`
/// (already inserted earlier in the same pass) and `pass(j) + 1` when `j > i`.
fn compute_alias_passes(
    candidates: &[(&str, &str)],
    decl_kinds: &FastHashMap<'_, DeclKind>,
) -> (Vec<AliasPassState>, usize, usize) {
    let mut states = vec![AliasPassState::Unvisited; candidates.len()];
    let mut stack: Vec<usize> = Vec::new();
    let mut max_pass = 0_usize;
    let mut resolved_count = 0_usize;

    for start in 0..candidates.len() {
        if states.get(start) != Some(&AliasPassState::Unvisited) {
            continue;
        }
        stack.clear();
        let mut cur = start;
        let resolved_anchor: Option<(usize, usize)> = loop {
            match states.get(cur).copied() {
                Some(AliasPassState::Unvisited) => {
                    if let Some(slot) = states.get_mut(cur) {
                        *slot = AliasPassState::Visiting;
                    }
                    stack.push(cur);
                    let Some(&(_, target)) = candidates.get(cur) else {
                        break None;
                    };
                    match decl_kinds.get(target).copied() {
                        Some(DeclKind::LightDark) => {
                            let _ = stack.pop();
                            if let Some(slot) = states.get_mut(cur) {
                                *slot = AliasPassState::Resolved(1);
                            }
                            max_pass = max_pass.max(1);
                            resolved_count = resolved_count.saturating_add(1);
                            break Some((cur, 1));
                        }
                        Some(DeclKind::Candidate(next)) => {
                            cur = next;
                        }
                        Some(DeclKind::Other) | None => {
                            break None;
                        }
                    }
                }
                Some(AliasPassState::Resolved(target_pass)) => {
                    break Some((cur, target_pass));
                }
                Some(AliasPassState::Visiting | AliasPassState::Unresolved) | None => {
                    break None;
                }
            }
        };

        if let Some((mut child_idx, mut child_pass)) = resolved_anchor {
            while let Some(parent_idx) = stack.pop() {
                let parent_pass = if child_idx < parent_idx {
                    child_pass
                } else {
                    child_pass.saturating_add(1)
                };
                if let Some(slot) = states.get_mut(parent_idx) {
                    *slot = AliasPassState::Resolved(parent_pass);
                }
                max_pass = max_pass.max(parent_pass);
                resolved_count = resolved_count.saturating_add(1);
                child_idx = parent_idx;
                child_pass = parent_pass;
            }
        } else {
            while let Some(node) = stack.pop() {
                if let Some(slot) = states.get_mut(node) {
                    *slot = AliasPassState::Unresolved;
                }
            }
        }
    }

    (states, max_pass, resolved_count)
}

/// Emits resolved candidate aliases in exact `(pass, source_index)` ascending order in `O(N)` via
/// counting-sort bucketing, writing strings directly into `arena`.
fn emit_resolved_aliases(
    candidates: &[(&str, &str)],
    states: &[AliasPassState],
    max_pass: usize,
    resolved_count: usize,
    arena: &mut String,
    aliases: &mut Vec<PaletteSlot>,
) {
    if max_pass == 1 {
        for (idx, &state) in states.iter().enumerate() {
            if matches!(state, AliasPassState::Resolved(_))
                && let Some(&(name, target)) = candidates.get(idx)
            {
                let name_span = push_arena_str(arena, name);
                let ref_span = push_arena_gl_var_ref(arena, target);
                aliases.push(PaletteSlot {
                    name: name_span,
                    light: ref_span,
                    dark: ref_span,
                });
            }
        }
    } else if max_pass > 1 {
        let mut counts = vec![0_usize; max_pass];
        for &state in states {
            if let AliasPassState::Resolved(pass) = state
                && let Some(slot) = counts.get_mut(pass.saturating_sub(1))
            {
                *slot = slot.saturating_add(1);
            }
        }
        let mut next_offset = 0_usize;
        for count in &mut counts {
            let start = next_offset;
            next_offset = next_offset.saturating_add(*count);
            *count = start;
        }
        let mut ordered = vec![0_usize; resolved_count];
        for (idx, &state) in states.iter().enumerate() {
            if let AliasPassState::Resolved(pass) = state
                && let Some(cursor) = counts.get_mut(pass.saturating_sub(1))
            {
                if let Some(dst) = ordered.get_mut(*cursor) {
                    *dst = idx;
                }
                *cursor = cursor.saturating_add(1);
            }
        }
        for idx in ordered {
            if let Some(&(name, target)) = candidates.get(idx) {
                let name_span = push_arena_str(arena, name);
                let ref_span = push_arena_gl_var_ref(arena, target);
                aliases.push(PaletteSlot {
                    name: name_span,
                    light: ref_span,
                    dark: ref_span,
                });
            }
        }
    }
}

/// Resolves [`ALIASES`] and plain palette alias chains in `O(N)` via iterative DFS pass-index
/// memoization, preserving the exact emission order and cycle/missing-ref semantics of iterative
/// fixed-point folding.
fn fold_aliases(
    root_special_values: &[Option<&str>; ALIASES.len()],
    dark_rules: &[&str],
    decl_kinds: &FastHashMap<'_, DeclKind>,
    candidates: &[(&str, &str)],
    arena: &mut String,
) -> Result<Vec<PaletteSlot>, String> {
    let mut dark_alias_values: [Option<&str>; ALIASES.len()] = [None; ALIASES.len()];
    for &rule_body in dark_rules {
        for_each_top_level_ascii(rule_body, b';', |decl| {
            if let Some((name, value)) = parse_declaration(decl)? {
                for (slot, &(alias, _)) in dark_alias_values.iter_mut().zip(&ALIASES) {
                    if name == alias {
                        *slot = Some(value);
                    }
                }
            }
            Ok(())
        })?;
    }

    let (states, max_pass, resolved_count) = compute_alias_passes(candidates, decl_kinds);
    let mut aliases = Vec::with_capacity(resolved_count.saturating_add(ALIASES.len()));
    emit_resolved_aliases(
        candidates,
        &states,
        max_pass,
        resolved_count,
        arena,
        &mut aliases,
    );

    for (idx, (alias, dark_override)) in ALIASES.into_iter().enumerate() {
        let light_raw = root_special_values
            .get(idx)
            .copied()
            .flatten()
            .ok_or_else(|| format!("missing alias `--{alias}` in the palette block"))?;
        let light = validate_alias_target(alias, light_raw, decl_kinds)?;
        let dark_raw = dark_alias_values.get(idx).copied().flatten();
        let dark_parsed = match dark_raw {
            Some(value) => Some(validate_alias_target(alias, value, decl_kinds)?),
            None => None,
        };
        let dark_target = match (dark_parsed, dark_override) {
            (Some(target), _) => target,
            (None, DarkOverride::Optional) => light,
            (None, DarkOverride::Required) => {
                return Err(format!(
                    "alias `--{alias}` has no override in a `{DARK_SELECTOR}` rule; apps/web gives it one, so its dark half would silently be the light one (rule renamed or moved?)"
                ));
            }
        };
        let name_span = push_arena_str(arena, alias);
        let light_span = push_arena_gl_var_ref(arena, light);
        let dark_span = if dark_target == light {
            light_span
        } else {
            push_arena_gl_var_ref(arena, dark_target)
        };
        aliases.push(PaletteSlot {
            name: name_span,
            light: light_span,
            dark: dark_span,
        });
    }
    Ok(aliases)
}

#[inline]
fn validate_alias_target<'a>(
    alias: &str,
    value: &'a str,
    decl_kinds: &FastHashMap<'_, DeclKind>,
) -> Result<&'a str, String> {
    let target = plain_var_target(value)
        .ok_or_else(|| format!("alias `--{alias}: {value}` is not a plain `var(--token)`"))?;
    if decl_kinds.get(target) == Some(&DeclKind::LightDark) {
        Ok(target)
    } else {
        Err(format!(
            "alias `--{alias}` points at `--{target}`, which is not a `light-dark()` token"
        ))
    }
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, word) in text.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// The generated docs palette (`docs/glacier-tokens.generated.css`).
fn render_tokens_css(palette: &Palette) -> String {
    let cap = palette
        .arena
        .len()
        .saturating_add(palette.tokens.len().saturating_mul(28))
        .saturating_add(palette.aliases.len().saturating_mul(20))
        .saturating_add(160);
    let mut out = String::with_capacity(cap);
    out.push_str("/* Generated by `cargo run -p xtask -- docs generate` from ");
    out.push_str(TOKENS_SOURCE);
    out.push_str(". Do not edit. */\n:root {\n");
    for &slot in &palette.tokens {
        let token = palette.slot_view(slot);
        out.push_str("  --gl-");
        out.push_str(token.name);
        out.push_str(": light-dark(");
        out.push_str(token.light);
        out.push_str(", ");
        out.push_str(token.dark);
        out.push_str(");\n");
    }
    for &slot in &palette.aliases {
        let alias = palette.slot_view(slot);
        out.push_str("  --gl-");
        out.push_str(alias.name);
        if slot.light == slot.dark || alias.light == alias.dark {
            out.push_str(": ");
            out.push_str(alias.light);
            out.push_str(";\n");
        } else {
            out.push_str(": light-dark(");
            out.push_str(alias.light);
            out.push_str(", ");
            out.push_str(alias.dark);
            out.push_str(");\n");
        }
    }
    out.push_str("}\n");
    out
}

/// The rustdoc bar colours (light, rustdoc's dark themes, and the system dark scheme), indented
/// for the `<style>` element of `rustdoc/head.html`.
pub(super) fn rustdoc_bar_css(palette: &Palette) -> Result<String, String> {
    let mut resolved = [("", "", ""); BAR_TOKENS.len()];
    for ((variable, name), dst) in BAR_TOKENS.into_iter().zip(&mut resolved) {
        let token = palette
            .get(name)
            .ok_or_else(|| format!("missing token `--{name}` for `{variable}`"))?;
        if token.light.contains("var(") || token.dark.contains("var(") {
            return Err(format!(
                "`--{name}` refers to another token; the rustdoc bar needs literal colours"
            ));
        }
        *dst = (variable, token.light, token.dark);
    }
    let mut out = String::with_capacity(768);
    out.push_str("  :root {\n");
    for &(variable, light, _) in &resolved {
        out.push_str("    ");
        out.push_str(variable);
        out.push_str(": ");
        out.push_str(light);
        out.push_str(";\n");
    }
    out.push_str("  }\n  :root[data-theme=\"dark\"],\n  :root[data-theme=\"ayu\"] {\n");
    for &(variable, _, dark) in &resolved {
        out.push_str("    ");
        out.push_str(variable);
        out.push_str(": ");
        out.push_str(dark);
        out.push_str(";\n");
    }
    out.push_str(
        "  }\n  @media (prefers-color-scheme: dark) {\n    :root:not([data-theme=\"light\"]) {\n",
    );
    for &(variable, _, dark) in &resolved {
        out.push_str("      ");
        out.push_str(variable);
        out.push_str(": ");
        out.push_str(dark);
        out.push_str(";\n");
    }
    out.push_str("    }\n  }\n");
    Ok(out)
}

#[inline]
fn try_push_hex_colour<'a>(text: &'a str, bytes: &[u8], idx: usize, out: &mut Vec<&'a str>) {
    let start = idx.saturating_add(1);
    if !bytes.get(start).is_some_and(|&b| is_hex_byte(b)) {
        return;
    }
    let mut cur = start.saturating_add(1);
    let limit = bytes.len().min(start.saturating_add(9));
    while cur < limit {
        let Some(&b) = bytes.get(cur) else {
            break;
        };
        if !is_hex_byte(b) {
            break;
        }
        cur = cur.saturating_add(1);
    }
    let digits = cur.saturating_sub(start);
    if matches!(digits, 3 | 4 | 6 | 8)
        && bytes.get(cur).is_none_or(|&b| !is_ident_byte(b))
        && let Some(colour) = text.get(idx..cur)
    {
        out.push(colour);
    }
}

/// Every hex colour in `text`: `#` and 3, 4, 6 or 8 hex digits, then a non-identifier character.
/// Shared by the `docs check` theme lint and the rustdoc index test.
pub(super) fn hex_colours(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    swar_for_each_byte(bytes, b'#', |idx| {
        try_push_hex_colour(text, bytes, idx, &mut out);
        false
    });
    out
}

#[inline]
fn try_push_gl_token_ref<'a>(
    text: &'a str,
    bytes: &[u8],
    paren_idx: usize,
    out: &mut Vec<&'a str>,
) {
    if bytes.get(paren_idx.saturating_add(1)) != Some(&b'-') {
        return;
    }
    let Some(start) = paren_idx.checked_sub(3) else {
        return;
    };
    let name_start = paren_idx.saturating_add(6);
    if bytes.get(start..name_start) != Some(b"var(--gl-") {
        return;
    }
    let mut end = name_start;
    while let Some(&b) = bytes.get(end) {
        if !is_ident_byte(b) {
            break;
        }
        end = end.saturating_add(1);
    }
    if end > name_start
        && let Some(name) = text.get(name_start..end)
    {
        out.push(name);
    }
}

/// The token names after every `var(--gl-` in `text`. A `var(--gl-*)` wildcard in prose names no
/// token and is skipped.
pub(super) fn gl_token_refs(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    swar_for_each_byte(bytes, b'(', |idx| {
        try_push_gl_token_ref(text, bytes, idx, &mut out);
        false
    });
    out
}

/// Replaces the lines strictly between the [`REGION_START`] and [`REGION_END`] marker lines with
/// `body`. Fails unless each marker appears exactly once, start first.
fn splice_region(source: &str, body: &str) -> Result<String, String> {
    const COMMON_PREFIX: &str = "/* hpm:glacier-tokens:";
    let dup_err =
        || format!("markers `{REGION_START}` and `{REGION_END}` must each appear once, in order");
    let bytes = source.as_bytes();
    let mut from = 0_usize;
    let mut start_line_end: Option<usize> = None;
    let mut end_line_begin: Option<usize> = None;

    while let Some(rel) = source.get(from..).and_then(|rest| rest.find(COMMON_PREFIX)) {
        let hit = from.saturating_add(rel);
        let line_start = bytes
            .get(..hit)
            .and_then(|prefix| prefix.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |nl| nl.saturating_add(1));
        let after_hit = hit.saturating_add(COMMON_PREFIX.len());
        let line_end = bytes
            .get(after_hit..)
            .and_then(|tail| tail.iter().position(|&b| b == b'\n'))
            .map_or(bytes.len(), |off| {
                after_hit.saturating_add(off).saturating_add(1)
            });
        let trimmed = source.get(line_start..line_end).map(str::trim);
        if trimmed == Some(REGION_START) {
            if start_line_end.is_some() {
                return Err(dup_err());
            }
            start_line_end = Some(line_end);
        } else if trimmed == Some(REGION_END) {
            if start_line_end.is_none() || end_line_begin.is_some() {
                return Err(dup_err());
            }
            end_line_begin = Some(line_start);
        }
        from = line_end;
    }

    let Some(head_end) = start_line_end else {
        return Err(format!("missing marker line `{REGION_START}`"));
    };
    let Some(tail_start) = end_line_begin else {
        return Err(format!("unterminated region: missing `{REGION_END}`"));
    };

    let head = source.get(..head_end).unwrap_or("");
    let tail = source.get(tail_start..).unwrap_or("");
    let mut out = String::with_capacity(
        head.len()
            .saturating_add(body.len())
            .saturating_add(tail.len()),
    );
    out.push_str(head);
    out.push_str(body);
    out.push_str(tail);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn split_top_level(text: &str, sep: char) -> Result<Vec<&str>, String> {
        let mut parts = Vec::new();
        if let Ok(sep_byte) = u8::try_from(u32::from(sep))
            && sep_byte.is_ascii()
        {
            for_each_top_level_ascii(text, sep_byte, |part| {
                parts.push(part);
                Ok(())
            })?;
            return Ok(parts);
        }
        let mut depth = 0_usize;
        let mut start = 0_usize;
        for (idx, ch) in text.char_indices() {
            match ch {
                '(' | '[' | '{' => depth = depth.saturating_add(1),
                ')' | ']' | '}' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| format!("unbalanced `{ch}` in `{}`", text.trim()))?;
                }
                c if c == sep && depth == 0 => {
                    parts.push(text.get(start..idx).unwrap_or(""));
                    start = idx.saturating_add(c.len_utf8());
                }
                _ => {}
            }
        }
        if depth != 0 {
            return Err(format!("unterminated bracket in `{}`", text.trim()));
        }
        parts.push(text.get(start..).unwrap_or(""));
        Ok(parts)
    }

    fn declarations(body: &str) -> Result<Vec<(&str, &str)>, String> {
        let mut out = Vec::new();
        for_each_top_level_ascii(body, b';', |decl| {
            if let Some(pair) = parse_declaration(decl)? {
                out.push(pair);
            }
            Ok(())
        })?;
        Ok(out)
    }

    fn light_dark_halves(value: &str) -> Result<Option<(String, String)>, String> {
        let mut buf = String::new();
        let Some((l, d)) = light_dark_halves_into(value, &mut buf)? else {
            return Ok(None);
        };
        Ok(Some((
            buf.get(l.start..l.end).unwrap_or("").to_owned(),
            buf.get(d.start..d.end).unwrap_or("").to_owned(),
        )))
    }

    fn prefix_var_references(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        push_prefix_var_references_into(&mut out, text);
        out
    }

    const FIXTURE: &str = r#"@layer base, tokens;
@layer tokens {
  :root { color-scheme: light dark; }
  [data-scheme="dark"] { color-scheme: dark; }

  :root {
    /* Surfaces */
    --canvas:    light-dark(oklch(0.964 0.013 82),  oklch(0.158 0.024 262));
    --ink: light-dark(oklch(0.190 0.016 262), oklch(0.962 0.010 84)); --line-hair: light-dark(oklch(0.865 0.014 82), oklch(0.300 0.022 262));
    --glacier:   light-dark(oklch(0.435 0.195 264), oklch(0.720 0.135 258));
    --on-glacier: light-dark(oklch(0.985 0.006 85), oklch(0.975 0.008 84));
    --on-signal: light-dark(var(--ink), var(--canvas));
    --paper:     var(--canvas);
    --cta-bg:    var(--glacier);
    --cta-fg:    var(--on-glacier);
    --glow:      0 0 0 1.5px var(--glacier);
  }

  [data-scheme="dark"] {
    --cta-fg: var(--canvas);
    --glow: 0 4px 18px -4px oklch(0.840 0.115 218 / 0.42);
  }

  @media (color-gamut: p3) {
    :root { --canvas: light-dark(oklch(0.9 0 0), oklch(0.1 0 0)); }
  }
}
"#;

    fn palette() -> Palette {
        parse_palette(FIXTURE).expect("fixture palette parses")
    }

    fn token<'a>(palette: &'a Palette, name: &str) -> PaletteToken<'a> {
        palette.get(name).expect("token exists")
    }

    #[test]
    fn parses_light_dark_pairs_and_folds_colour_aliases() {
        let palette = palette();
        let names: Vec<&str> = palette
            .tokens
            .iter()
            .map(|&s| palette.slot_view(s).name)
            .collect();
        assert_eq!(
            names,
            [
                "canvas",
                "ink",
                "line-hair",
                "glacier",
                "on-glacier",
                "on-signal"
            ],
            "light-dark tokens in source order; aliases, glows and the @media block skipped"
        );
        let canvas = token(&palette, "canvas");
        assert_eq!(
            canvas.light, "oklch(0.964 0.013 82)",
            "light half copied verbatim"
        );
        assert_eq!(
            canvas.dark, "oklch(0.158 0.024 262)",
            "dark half copied verbatim, whitespace collapsed"
        );
        assert_eq!(
            token(&palette, "line-hair").dark,
            "oklch(0.300 0.022 262)",
            "two declarations on one line both parse"
        );
        assert!(
            token(&palette, "paper").light == "var(--gl-canvas)",
            "plain palette aliases are preserved"
        );
    }

    #[test]
    fn rejects_duplicate_token() {
        let source = FIXTURE.replace(
            "--glacier:   light-dark",
            "--canvas: light-dark(oklch(0.5 0 0), oklch(0.5 0 0));\n    --glacier:   light-dark",
        );
        let err = parse_palette(&source).expect_err("duplicate rejected");
        assert!(err.contains("--canvas"), "error names the token: {err}");
    }

    #[test]
    fn rejects_missing_bar_token() {
        let source = FIXTURE.replace("--line-hair:", "--line-soft:");
        let err = parse_palette(&source).expect_err("missing bar token rejected");
        assert!(
            err.contains("--line-hair") && err.contains("--hpm-bar-border"),
            "error names the token and the bar variable: {err}"
        );
    }

    #[test]
    fn rejects_light_dark_without_two_arguments() {
        let three = FIXTURE.replace(
            "light-dark(oklch(0.435 0.195 264), oklch(0.720 0.135 258))",
            "light-dark(oklch(0.435 0.195 264), oklch(0.720 0.135 258), red)",
        );
        let err = parse_palette(&three).expect_err("three arguments rejected");
        assert!(
            err.contains("--glacier") && err.contains("found 3"),
            "{err}"
        );
        let one = FIXTURE.replace(
            "light-dark(oklch(0.435 0.195 264), oklch(0.720 0.135 258))",
            "light-dark(oklch(0.435 0.195 264))",
        );
        let err = parse_palette(&one).expect_err("one argument rejected");
        assert!(err.contains("found 1"), "{err}");
    }

    #[test]
    fn rejects_unterminated_declaration() {
        let open_paren = FIXTURE.replace("oklch(0.975 0.008 84));", "oklch(0.975 0.008 84);");
        let err = parse_palette(&open_paren).expect_err("unclosed bracket rejected");
        assert!(err.contains("unterminated bracket"), "{err}");
        let open_block = "@layer tokens { :root { --canvas: light-dark(a, b);";
        let err = parse_palette(open_block).expect_err("unterminated block rejected");
        assert!(err.contains("unterminated `{` block"), "{err}");
        let open_comment = FIXTURE.replace("/* Surfaces */", "/* Surfaces");
        let err = parse_palette(&open_comment).expect_err("unterminated comment rejected");
        assert!(err.contains("unterminated `/*` comment"), "{err}");
        let no_colon = FIXTURE.replace("--paper:     var(--canvas);", "--paper var(--canvas);");
        let err = parse_palette(&no_colon).expect_err("declaration without a colon rejected");
        assert!(err.contains("has no `:`"), "{err}");
    }

    #[test]
    fn rejects_missing_dark_scheme_rule() {
        let renamed = FIXTURE.replace("[data-scheme=\"dark\"]", "[data-theme=\"dark\"]");
        let err = parse_palette(&renamed).expect_err("a renamed dark rule fails closed");
        assert!(err.contains("[data-scheme=\"dark\"]"), "{err}");
        for variant in [
            ":root[data-scheme=\"dark\"]",
            "[data-scheme='dark']",
            ":root[data-scheme = dark]",
        ] {
            let css = render_tokens_css(
                &parse_palette(&FIXTURE.replace("[data-scheme=\"dark\"]", variant))
                    .expect("equivalent dark selector parses"),
            );
            assert!(
                css.contains("--gl-cta-fg: light-dark(var(--gl-on-glacier), var(--gl-canvas));"),
                "`{variant}` keeps the dark override: {css}"
            );
        }
    }

    #[test]
    fn rejects_a_renamed_or_missing_cta_dark_override() {
        // Only the override rule is renamed; the `color-scheme` rule still matches the selector.
        let renamed = FIXTURE.replacen(
            "[data-scheme=\"dark\"] {\n    --cta-fg",
            "[data-scheme=\"dark\"]:not([data-x]) {\n    --cta-fg",
            1,
        );
        assert_ne!(renamed, FIXTURE, "the fixture has the override rule");
        let err = parse_palette(&renamed).expect_err("a renamed override rule fails closed");
        assert!(err.contains("is_dark_scheme_selector"), "{err}");
        let moved = FIXTURE.replacen(
            "[data-scheme=\"dark\"] {\n    --cta-fg: var(--canvas);",
            "[data-contrast=\"more\"] {\n    --cta-fg: var(--canvas);",
            1,
        );
        assert_ne!(moved, FIXTURE, "the fixture has the override rule");
        let err = parse_palette(&moved).expect_err("a missing cta-fg override fails closed");
        assert!(
            err.contains("`--cta-fg` has no override"),
            "the required alias names itself: {err}"
        );
    }

    #[test]
    fn empty_light_dark_argument_is_named() {
        let err = light_dark_halves("light-dark(oklch(0.5 0 0), )").expect_err("empty half");
        assert!(err.contains("empty argument"), "{err}");
        let err = light_dark_halves("light-dark(a, b, c)").expect_err("three halves");
        assert!(err.contains("found 3"), "{err}");
    }

    #[test]
    fn hex_colours_finds_colours_only() {
        assert_eq!(
            hex_colours(
                "a { color: #fff; border: 1px solid #d7dde4 } #main-x #abcdefabc #12345 #1234"
            ),
            ["#fff", "#d7dde4", "#1234"],
            "3, 4, 6 and 8 digits are colours; ids, 5 digits and long runs are not"
        );
    }

    #[test]
    fn rejects_unbalanced_brackets_without_panicking() {
        assert!(
            split_top_level("a), b", ',').is_err(),
            "a stray closing bracket is an error"
        );
        let stray = FIXTURE.replace("--paper:     var(--canvas);", "--paper: var(--canvas));");
        assert!(
            parse_palette(&stray).is_err(),
            "a stray `)` in the palette block is an error"
        );
        assert!(
            parse_palette("@layer tokens { } } :root { --canvas: x; }").is_err(),
            "an extra closing brace does not panic"
        );
    }

    #[test]
    fn rewrites_var_references_to_gl_prefix() {
        let palette = palette();
        let on_signal = token(&palette, "on-signal");
        assert_eq!(on_signal.light, "var(--gl-ink)", "light reference prefixed");
        assert_eq!(
            on_signal.dark, "var(--gl-canvas)",
            "dark reference prefixed"
        );
        assert_eq!(
            prefix_var_references("calc(var(--a) + var(--b-c))"),
            "calc(var(--gl-a) + var(--gl-b-c))",
            "every reference is prefixed"
        );
    }

    #[test]
    fn folds_cta_aliases_with_the_dark_override() {
        let css = render_tokens_css(&palette());
        assert!(
            css.contains("\n  --gl-cta-bg: var(--gl-glacier);\n"),
            "an alias without a dark override is a plain var(): {css}"
        );
        assert!(
            css.contains("\n  --gl-cta-fg: light-dark(var(--gl-on-glacier), var(--gl-canvas));\n"),
            "the dark override becomes the dark half: {css}"
        );
        assert!(
            css.ends_with(
                "  --gl-cta-fg: light-dark(var(--gl-on-glacier), var(--gl-canvas));\n}\n"
            ),
            "aliases come last, in ALIASES order"
        );
        assert!(
            css.starts_with("/* Generated by `cargo run -p xtask -- docs generate` from apps/web/src/styles/tokens.css. Do not edit. */\n:root {\n  --gl-canvas: light-dark(oklch(0.964 0.013 82), oklch(0.158 0.024 262));\n"),
            "header, then tokens with collapsed whitespace: {css}"
        );
        assert!(!css.contains("Surfaces"), "source comments are not copied");
    }

    #[test]
    fn rejects_alias_that_is_not_a_plain_var() {
        let fallback = FIXTURE.replace(
            "--cta-bg:    var(--glacier);",
            "--cta-bg: var(--glacier, blue);",
        );
        let err = parse_palette(&fallback).expect_err("var() with fallback rejected");
        assert!(err.contains("--cta-bg"), "{err}");
        let dark = FIXTURE.replace("--cta-fg: var(--canvas);", "--cta-fg: oklch(0.1 0 0);");
        let err = parse_palette(&dark).expect_err("non-var dark override rejected");
        assert!(err.contains("--cta-fg"), "{err}");
        let missing = FIXTURE.replace("--cta-bg:    var(--glacier);", "");
        let err = parse_palette(&missing).expect_err("missing alias rejected");
        assert!(err.contains("--cta-bg"), "{err}");
        let not_token = FIXTURE.replace("--cta-bg:    var(--glacier);", "--cta-bg: var(--paper);");
        let err = parse_palette(&not_token).expect_err("alias of an alias rejected");
        assert!(err.contains("--paper"), "{err}");
    }

    #[test]
    fn real_tokens_css_yields_every_bar_token_and_alias() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../apps/web/src/styles/tokens.css");
        let source = fs::read_to_string(path).expect("tokens.css readable");
        let palette = parse_palette(&source).expect("real palette parses");
        let css = render_tokens_css(&palette);
        assert!(
            css.contains("\n  --gl-glacier: light-dark(oklch("),
            "the accent token is an oklch light-dark pair"
        );
        for family in [
            "cobalt", "signal", "lagoon", "saffron", "ember", "garnet", "slate", "lilac",
        ] {
            for part in ["bg", "border", "fg", "solid"] {
                assert!(palette.contains(&format!("tone-{family}-{part}")));
            }
        }
        for (variable, name) in BAR_TOKENS {
            assert!(
                palette.get(name).is_some(),
                "bar token `--{name}` for `{variable}` present"
            );
        }
        for (alias, _) in ALIASES {
            assert!(
                css.contains(&format!("\n  --gl-{alias}: ")),
                "alias `--gl-{alias}` emitted"
            );
        }
        assert!(
            !css.contains("ADR-") && !css.contains("SPEC-"),
            "source comments never leak"
        );
        rustdoc_bar_css(&palette).expect("bar colours are literal");
    }

    #[test]
    fn gl_token_refs_finds_every_reference() {
        let text = "a { color: var(--gl-ink); background: light-dark(var(--gl-canvas),var(--gl-ink-2)); }\n\
                    /* Colours come from var(--gl-*) tokens. */ 'var(--gl-ink-3)' var(--glacier)";
        assert_eq!(
            gl_token_refs(text),
            ["ink", "canvas", "ink-2", "ink-3"],
            "every --gl- reference, wildcards and other prefixes skipped"
        );
        let palette = palette();
        assert!(
            palette.contains("ink") && palette.contains("cta-fg"),
            "tokens and aliases"
        );
        assert!(!palette.contains("ink-9"), "unknown names");
    }

    #[test]
    fn splice_region_replaces_only_between_markers() {
        let source = "<style>\n  a {}\n  /* hpm:glacier-tokens:start */\n  old\n  lines\n  /* hpm:glacier-tokens:end */\n  b {}\n</style>\n";
        let spliced = splice_region(source, "  new\n").expect("markers present");
        assert_eq!(
            spliced,
            "<style>\n  a {}\n  /* hpm:glacier-tokens:start */\n  new\n  /* hpm:glacier-tokens:end */\n  b {}\n</style>\n",
            "only the region changes"
        );
        assert_eq!(
            splice_region(&spliced, "  new\n").expect("idempotent"),
            spliced,
            "splicing the same body again is a no-op"
        );
    }

    #[test]
    fn splice_region_rejects_missing_or_unterminated_marker() {
        assert!(
            splice_region("a\nb\n", "x\n").is_err(),
            "missing start marker"
        );
        assert!(
            splice_region("/* hpm:glacier-tokens:start */\nold\n", "x\n").is_err(),
            "missing end marker"
        );
        assert!(
            splice_region(
                "/* hpm:glacier-tokens:end */\n/* hpm:glacier-tokens:start */\n",
                "x\n"
            )
            .is_err(),
            "end before start"
        );
        assert!(
            splice_region(
                "/* hpm:glacier-tokens:start */\n/* hpm:glacier-tokens:end */\n/* hpm:glacier-tokens:start */\n/* hpm:glacier-tokens:end */\n",
                "x\n"
            )
            .is_err(),
            "a second region"
        );
    }

    #[test]
    fn rustdoc_bar_css_uses_light_then_dark_halves() {
        let css = rustdoc_bar_css(&palette()).expect("literal bar colours");
        let light = css
            .find("    --hpm-bar-bg: oklch(0.964 0.013 82);")
            .expect("light canvas");
        let dark = css
            .find("    --hpm-bar-bg: oklch(0.158 0.024 262);")
            .expect("dark canvas");
        assert!(light < dark, "light block first");
        assert!(
            css.contains("  :root[data-theme=\"dark\"],\n  :root[data-theme=\"ayu\"] {\n"),
            "rustdoc dark themes"
        );
        assert!(
            css.contains("      --hpm-bar-accent: oklch(0.720 0.135 258);\n    }\n  }\n"),
            "system dark scheme block"
        );
        let mut referencing = palette();
        referencing.set_token_dark("ink", "var(--gl-canvas)");
        assert!(
            rustdoc_bar_css(&referencing).is_err(),
            "a token reference cannot reach rustdoc"
        );
    }

    fn reference_fixed_point_aliases(
        root_decls: &[(&str, &str)],
        palette: &Palette,
    ) -> Vec<(String, String, String)> {
        let mut aliases = Vec::new();
        let mut known: std::collections::BTreeSet<&str> = palette
            .tokens
            .iter()
            .map(|&s| palette.slot_view(s).name)
            .collect();
        loop {
            let before = known.len();
            for &(name, value) in root_decls {
                if ALIASES.iter().any(|(alias, _)| name == *alias) || known.contains(name) {
                    continue;
                }
                if let Some(target) = plain_var_target(value)
                    && known.contains(target)
                {
                    known.insert(name);
                    let reference = format!("var(--gl-{target})");
                    aliases.push((name.to_owned(), reference.clone(), reference));
                }
            }
            if before == known.len() {
                break;
            }
        }
        aliases
    }

    fn reference_strip_comments(source: &str) -> Result<String, String> {
        let mut out = String::with_capacity(source.len());
        let mut chars = source.chars().peekable();
        let mut quote: Option<char> = None;
        while let Some(ch) = chars.next() {
            if let Some(open) = quote {
                out.push(ch);
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                } else if ch == open {
                    quote = None;
                }
                continue;
            }
            if matches!(ch, '"' | '\'') {
                quote = Some(ch);
                out.push(ch);
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                let _ = chars.next();
                let mut closed = false;
                while let Some(next) = chars.next() {
                    if next == '*' && chars.peek() == Some(&'/') {
                        let _ = chars.next();
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(String::from("unterminated `/*` comment"));
                }
                out.push(' ');
                continue;
            }
            out.push(ch);
        }
        Ok(out)
    }

    fn alias_chain_tuples(p: &Palette) -> Vec<(String, String, String)> {
        p.aliases
            .get(..p.aliases.len().saturating_sub(ALIASES.len()))
            .expect("chain prefix")
            .iter()
            .map(|&s| {
                let t = p.slot_view(s);
                (t.name.to_owned(), t.light.to_owned(), t.dark.to_owned())
            })
            .collect()
    }

    #[test]
    fn fold_aliases_matches_fixed_point_on_reverse_chains_cycles_and_missing_refs() {
        let mut body = String::from(concat!(
            "    --canvas: light-dark(oklch(0.96 0.01 82), oklch(0.16 0.02 262));\n",
            "    --ink: light-dark(oklch(0.19 0.02 262), oklch(0.96 0.01 84));\n",
            "    --line-hair: light-dark(oklch(0.86 0.01 82), oklch(0.30 0.02 262));\n",
            "    --glacier: light-dark(oklch(0.43 0.19 264), oklch(0.72 0.13 258));\n",
            "    --on-glacier: light-dark(oklch(0.98 0.01 85), oklch(0.97 0.01 84));\n",
            "    --glow: 0 0 0 2px var(--glacier);\n",
        ));
        // Reverse chain of 32 aliases (`--rev-00` -> `--rev-01` -> ... -> `--rev-31` -> `--canvas`).
        for idx in 0_usize..31 {
            let _ = writeln!(body, "    --rev-{idx:02}: var(--rev-{:02});", idx + 1);
        }
        body.push_str(concat!(
            "    --rev-31: var(--canvas);\n",
            "    --mix-a: var(--mix-b);\n",
            "    --mix-b: var(--mix-c);\n",
            "    --mix-c: var(--ink);\n",
            "    --mix-d: var(--mix-a);\n",
            "    --mix-e: var(--mix-b);\n",
            "    --mix-f: var(--mix-c);\n",
            "    --mix-g: var(--mix-d);\n",
            "    --self-cycle: var(--self-cycle);\n",
            "    --cyc-a: var(--cyc-b);\n",
            "    --cyc-b: var(--cyc-a);\n",
            "    --into-cyc: var(--cyc-a);\n",
            "    --tri-1: var(--tri-2);\n",
            "    --tri-2: var(--tri-3);\n",
            "    --tri-3: var(--tri-1);\n",
            "    --missing-leaf: var(--does-not-exist);\n",
            "    --missing-chain: var(--missing-leaf);\n",
            "    --ref-special: var(--cta-bg);\n",
            "    --ref-shadow: var(--glow);\n",
            "    --cta-bg: var(--glacier);\n",
            "    --cta-fg: var(--on-glacier);\n",
        ));
        let css = format!(
            "@layer tokens {{\n  :root {{\n{body}  }}\n  [data-scheme=\"dark\"] {{\n    --cta-fg: var(--canvas);\n  }}\n}}\n"
        );

        let palette = parse_palette(&css).expect("complex alias graph parses");
        let root_decls = declarations(&body).expect("root declarations parse");
        let expected_chain = reference_fixed_point_aliases(&root_decls, &palette);
        assert_eq!(
            alias_chain_tuples(&palette),
            expected_chain,
            "O(N) DFS pass-index folding must preserve exact fixed-point emission order"
        );
        for excluded in [
            "self-cycle",
            "cyc-a",
            "cyc-b",
            "into-cyc",
            "tri-1",
            "tri-2",
            "tri-3",
            "missing-leaf",
            "missing-chain",
            "ref-special",
            "ref-shadow",
        ] {
            assert!(
                !palette.contains(excluded),
                "unresolved/cyclic/non-palette alias `--{excluded}` must not be emitted"
            );
        }
        assert_eq!(
            palette
                .aliases
                .iter()
                .rev()
                .take(2)
                .map(|&s| palette.slot_view(s).name)
                .collect::<Vec<_>>(),
            ["cta-fg", "cta-bg"],
            "special ALIASES remain last in declared order"
        );

        // Also assert exact alias order parity on the real workspace tokens.css.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../apps/web/src/styles/tokens.css");
        let real_source = fs::read_to_string(path).expect("tokens.css readable");
        let clean = strip_comments(&real_source).expect("strip comments");
        let layer = layer_body(&clean, TOKEN_LAYER).expect("layer body");
        let rules = scan_layer_rules(layer).expect("scan layer rules");
        let real_decls = declarations(rules.root.expect("root block")).expect("real root decls");
        let real_palette = parse_palette(&real_source).expect("real palette");
        assert_eq!(
            alias_chain_tuples(&real_palette),
            reference_fixed_point_aliases(&real_decls, &real_palette),
            "real tokens.css alias emission order matches fixed-point reference"
        );
    }

    #[test]
    fn strip_comments_matches_reference_on_quotes_escapes_utf8_and_errors() {
        let cases = [
            "",
            "a { color: oklch(0.5 0.1 200 / 0.4); }",
            "/* lead */a/**/b/***/c/* tail */",
            "/* it's a \"quoted\" comment */ :root { --x: \"/* keep */\"; --y: '/* keep */'; }",
            "a { content: \"esc \\\" /* keep */ \\\\\"; content: 'esc \\' /* keep */'; }",
            "/* multi-byte — é */ a { content: \"é /* — */ \\—\"; } /* ok */",
            "/* a *//* b */--x: 1;",
            "\"unterminated quote\\",
        ];
        for case in cases {
            assert_eq!(
                strip_comments(case),
                reference_strip_comments(case),
                "bulk strip_comments must match char-by-char reference on: {case:?}"
            );
        }
        for bad in ["/*", "/*/", "a /* unterminated", "a /* * / still open"] {
            assert_eq!(
                strip_comments(bad),
                reference_strip_comments(bad),
                "unterminated comment must fail identically on: {bad:?}"
            );
            assert!(strip_comments(bad).is_err(), "expected error for {bad:?}");
        }

        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../apps/web/src/styles/tokens.css");
        let real_source = fs::read_to_string(path).expect("tokens.css readable");
        assert_eq!(
            strip_comments(&real_source),
            reference_strip_comments(&real_source),
            "real tokens.css comment stripping must be byte-exact"
        );
    }

    #[test]
    fn swar_scanners_match_reference_across_chunk_boundaries_and_utf8() {
        fn reference_hex(text: &str) -> Vec<&str> {
            let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            text.match_indices('#')
                .filter_map(|(idx, _)| {
                    let rest = text.get(idx.saturating_add(1)..)?;
                    let digits = rest
                        .find(|c: char| !c.is_ascii_hexdigit())
                        .unwrap_or(rest.len());
                    let ends_word = rest
                        .get(digits..)
                        .and_then(|tail| tail.chars().next())
                        .is_none_or(|c| !is_ident(c));
                    (matches!(digits, 3 | 4 | 6 | 8) && ends_word)
                        .then(|| text.get(idx..idx.saturating_add(digits).saturating_add(1)))
                        .flatten()
                })
                .collect()
        }
        fn reference_gl(text: &str) -> Vec<&str> {
            const NEEDLE: &str = "var(--gl-";
            text.match_indices(NEEDLE)
                .filter_map(|(idx, _)| {
                    let rest = text.get(idx.saturating_add(NEEDLE.len())..)?;
                    let end = rest
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                        .unwrap_or(rest.len());
                    rest.get(..end).filter(|name| !name.is_empty())
                })
                .collect()
        }

        // Sweep offsets 0..=40 so hits straddle every 8/16/32-byte SWAR lane and remainder tail.
        for pad in 0..=40 {
            let prefix = " ".repeat(pad);
            let sample = format!(
                concat!(
                    "{prefix}#fff #1234 #a1b2c3 #01234567 #deadbeef0 #12345 #abc— #defé ",
                    "var(--gl-canvas) var(--gl-ink_2) var(--gl-*) var(--gl-é) var(--glacier) ",
                    "/* comment {prefix} * / still */ \"quoted /* keep */ \\\" /* keep */\" 's \\' /* keep */'"
                ),
                prefix = prefix
            );
            assert_eq!(
                hex_colours(&sample),
                reference_hex(&sample),
                "hex_colours parity at pad={pad}"
            );
            assert_eq!(
                gl_token_refs(&sample),
                reference_gl(&sample),
                "gl_token_refs parity at pad={pad}"
            );
            assert_eq!(
                strip_comments(&sample),
                reference_strip_comments(&sample),
                "strip_comments parity at pad={pad}"
            );
        }

        // Verify splice_region ignores partial inline occurrences and handles duplicate starts
        // even when no end marker follows.
        let inline_noise = concat!(
            "before /* hpm:glacier-tokens:start */ inline\n",
            "/* hpm:glacier-tokens:start */\n",
            "old\n",
            "/* hpm:glacier-tokens:end */ trailing\n",
            "/* hpm:glacier-tokens:end */\n",
            "after\n"
        );
        assert_eq!(
            splice_region(inline_noise, "new\n").expect("inline partial markers ignored"),
            concat!(
                "before /* hpm:glacier-tokens:start */ inline\n",
                "/* hpm:glacier-tokens:start */\n",
                "new\n",
                "/* hpm:glacier-tokens:end */\n",
                "after\n"
            )
        );
        let dup_start_no_end =
            "/* hpm:glacier-tokens:start */\nmid\n/* hpm:glacier-tokens:start */\n";
        let err = splice_region(dup_start_no_end, "x\n").expect_err("duplicate start rejected");
        assert!(err.contains("each appear once"), "{err}");
    }

    #[test]
    fn palette_packed_index_matches_linear_scan_and_tokens_first_precedence() {
        fn linear_get<'a>(pal: &'a Palette, name: &str) -> Option<PaletteToken<'a>> {
            pal.tokens
                .iter()
                .chain(&pal.aliases)
                .find(|slot| pal.span_str(slot.name) == name)
                .map(|&slot| pal.slot_view(slot))
        }

        // 1. Real tokens.css parity across every token, alias, and missing probes.
        let real = palette();
        assert!(real.name_index.len() >= real.tokens.len());
        let real_names: Vec<String> = real
            .tokens
            .iter()
            .chain(&real.aliases)
            .map(|&slot| real.span_str(slot.name).to_owned())
            .collect();
        for name in &real_names {
            assert_eq!(real.get(name), linear_get(&real, name), "real `{name}`");
            assert!(real.contains(name));
        }
        for missing in ["", "ink-9", "nonexistent", "--ink", "canvas "] {
            assert_eq!(real.get(missing), None);
            assert!(!real.contains(missing));
        }

        // 2. Large N=512 palette with BAR_TOKENS at the very tail (tests O(1) rustdoc_bar_css too).
        let mut body = String::new();
        for i in 0..512_usize {
            let _ = writeln!(
                body,
                "    --tok-{i:04}: light-dark(oklch(0.5 0.1 {i}), oklch(0.2 0.1 {i}));"
            );
        }
        for i in 0..256_usize {
            let _ = writeln!(body, "    --alias-{i:04}: var(--tok-{i:04});");
        }
        body.push_str("    --canvas: light-dark(#fafaf9, #0c0a09);\n");
        body.push_str("    --ink: light-dark(#111827, #f9fafb);\n");
        body.push_str("    --line-hair: light-dark(#e5e7eb, #374151);\n");
        body.push_str("    --glacier: light-dark(#0284c7, #38bdf8);\n");
        body.push_str("    --cta-bg: var(--glacier);\n");
        body.push_str("    --cta-fg: var(--ink);\n");
        let css = format!(
            "@layer tokens {{\n  :root {{\n{body}  }}\n  [data-scheme=\"dark\"] {{\n    --cta-fg: var(--canvas);\n  }}\n}}\n"
        );
        let big = parse_palette(&css).expect("large palette parses");
        for i in 0..512_usize {
            let t = format!("tok-{i:04}");
            assert_eq!(big.get(&t), linear_get(&big, &t));
            assert!(big.contains(&t));
        }
        for i in 0..256_usize {
            let a = format!("alias-{i:04}");
            assert_eq!(big.get(&a), linear_get(&big, &a));
            assert!(big.contains(&a));
        }
        for missing in ["tok-0512", "alias-0256", "unknown-key"] {
            assert_eq!(big.get(missing), None);
        }
        let bar_css = rustdoc_bar_css(&big).expect("tail bar tokens resolve in O(1)");
        assert!(bar_css.contains("--hpm-bar-bg: #fafaf9;"));
        assert!(bar_css.contains("--hpm-bar-bg: #0c0a09;"));

        // 3. Explicit tokens-first precedence when an alias shares a token name + empty index fallback.
        let mut arena = String::new();
        let n_dup = push_arena_str(&mut arena, "shared");
        let tok_l = push_arena_str(&mut arena, "#111111");
        let tok_d = push_arena_str(&mut arena, "#222222");
        let ali_l = push_arena_str(&mut arena, "#333333");
        let ali_d = push_arena_str(&mut arena, "#444444");
        let tokens = vec![PaletteSlot {
            name: n_dup,
            light: tok_l,
            dark: tok_d,
        }];
        let aliases = vec![PaletteSlot {
            name: n_dup,
            light: ali_l,
            dark: ali_d,
        }];
        let indexed = Palette::new(arena.clone(), tokens.clone(), aliases.clone());
        let linear = Palette {
            arena,
            tokens,
            aliases,
            name_index: Vec::new(),
        };
        assert_eq!(indexed.get("shared"), linear.get("shared"));
        assert_eq!(indexed.get("shared").map(|t| t.light), Some("#111111"));
        assert_eq!(indexed.get("absent"), None);
        assert_eq!(linear.get("absent"), None);
    }
}
