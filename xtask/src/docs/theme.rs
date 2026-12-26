//! Copies the Glacier Ledger palette from `apps/web/src/styles/tokens.css` into the docs (Vocs)
//! and rustdoc bar without colour math: values are copied verbatim as strings.
//!
//! The docs theme reads the palette as `var(--gl-*)` from `docs/glacier-tokens.generated.css`.
//! The rustdoc bar cannot load that file, so its four colours are spliced into a marked region
//! of `rustdoc/head.html` and inlined into the generated `/rustdoc/index.html`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use super::{GeneratedFiles, insert_unique};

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

/// One palette entry: a token name without its `--` prefix and its light and dark values, with
/// `var(--x)` references already rewritten to `var(--gl-x)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PaletteToken {
    name: String,
    light: String,
    dark: String,
}

/// The Glacier Ledger palette: every `light-dark()` token in source order, then the folded
/// [`ALIASES`].
#[derive(Debug)]
pub(super) struct Palette {
    tokens: Vec<PaletteToken>,
    aliases: Vec<PaletteToken>,
}

impl Palette {
    /// The token or alias called `name` (without `--`), tokens first.
    pub(super) fn get(&self, name: &str) -> Option<&PaletteToken> {
        self.tokens
            .iter()
            .chain(&self.aliases)
            .find(|token| token.name == name)
    }

    /// True when `name` (without `--`) is a palette token or alias.
    pub(super) fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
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
    let dark = rules.dark_rules.join(";");

    let root_decls = declarations(root)?;
    let tokens = parse_tokens(&root_decls)?;
    let aliases = fold_aliases(&root_decls, &dark, &tokens)?;
    let palette = Palette { tokens, aliases };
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
        let Some(offset) = rest.iter().position(|&b| matches!(b, b'"' | b'\'' | b'/')) else {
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
                    let Some(qoff) = qrest.iter().position(|&c| c == open || c == b'\\') else {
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
                let Some(rel_end) = source.get(body_start..).and_then(|s| s.find("*/")) else {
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
    let mut depth = 0_usize;
    for (idx, &b) in text
        .as_bytes()
        .get(body_start..)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        match b {
            b'{' => depth = depth.saturating_add(1),
            b'}' => match depth.checked_sub(1) {
                Some(outer) => depth = outer,
                None => return Ok(body_start.saturating_add(idx)),
            },
            _ => {}
        }
    }
    Err(String::from("unterminated `{` block"))
}

/// The body of the `@layer {layer} { … }` block.
fn layer_body<'a>(source: &'a str, layer: &str) -> Result<&'a str, String> {
    let needle = format!("@layer {layer}");
    let mut from = 0_usize;
    while let Some(found) = source.get(from..).and_then(|rest| rest.find(&needle)) {
        let after = from.saturating_add(found).saturating_add(needle.len());
        let tail = source.get(after..).unwrap_or("");
        if let Some(body) = tail.trim_start().strip_prefix('{') {
            let body_start = source.len().saturating_sub(body.len());
            let end =
                block_end(source, body_start).map_err(|e| format!("`@layer {layer}`: {e}"))?;
            return source
                .get(body_start..end)
                .ok_or_else(|| format!("`@layer {layer}` has no body"));
        }
        from = after;
    }
    Err(format!("missing `@layer {layer} {{ … }}` block"))
}

/// True for [`DARK_SELECTOR`] in any quote style (or none), with any whitespace, and with or
/// without a `:root` qualifier.
fn is_dark_scheme_selector(prelude: &str) -> bool {
    if !prelude.contains("data-scheme") || !prelude.contains("dark") {
        return false;
    }
    let stripped = prelude
        .chars()
        .filter(|c| !(c.is_whitespace() || matches!(c, '"' | '\'')));
    stripped.clone().eq("[data-scheme=dark]".chars())
        || stripped.eq(":root[data-scheme=dark]".chars())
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
    let mut pos = 0_usize;
    while let Some(rest) = layer.get(pos..) {
        let Some(stop) = rest.find(['{', ';', '}']) else {
            break;
        };
        let prelude = rest.get(..stop).unwrap_or("");
        match rest.as_bytes().get(stop) {
            Some(&b'{') => {
                let body_start = pos.saturating_add(stop).saturating_add(1);
                let end = block_end(layer, body_start)
                    .map_err(|e| format!("`{}`: {e}", collapse_whitespace(prelude)))?;
                let body = layer.get(body_start..end).unwrap_or("");
                let collapsed = collapse_whitespace(prelude);
                if out.root.is_none()
                    && matches!(
                        collapsed.as_str(),
                        ":root" | r#"[data-night="true"], :root"#
                    )
                    && body.contains(TOKEN_BLOCK_MARKER)
                {
                    out.root = Some(body);
                }
                if is_dark_scheme_selector(&collapsed) {
                    out.dark_rules.push(body);
                } else if collapsed.contains("data-scheme") && collapsed.contains("dark") {
                    out.lookalikes = out.lookalikes.saturating_add(1);
                }
                pos = end.saturating_add(1);
            }
            Some(&b';') => pos = pos.saturating_add(stop).saturating_add(1),
            _ => return Err(String::from("unbalanced `}` in a cascade layer")),
        }
    }
    Ok(out)
}

/// Splits `text` at every `sep` outside `()`, `[]` and `{}`. Fails on unbalanced brackets.
fn split_top_level(text: &str, sep: char) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    if let Ok(sep_byte) = u8::try_from(u32::from(sep))
        && sep_byte.is_ascii()
    {
        for (idx, &b) in text.as_bytes().iter().enumerate() {
            match b {
                b'(' | b'[' | b'{' => depth = depth.saturating_add(1),
                b')' | b']' | b'}' => {
                    depth = depth.checked_sub(1).ok_or_else(|| {
                        format!("unbalanced `{}` in `{}`", char::from(b), text.trim())
                    })?;
                }
                c if c == sep_byte && depth == 0 => {
                    parts.push(text.get(start..idx).unwrap_or(""));
                    start = idx.saturating_add(1);
                }
                _ => {}
            }
        }
    } else {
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
    }
    if depth != 0 {
        return Err(format!("unterminated bracket in `{}`", text.trim()));
    }
    parts.push(text.get(start..).unwrap_or(""));
    Ok(parts)
}

/// `--name: value` -> `(name, value)` without the `--`. `None` for a blank or a property that is
/// not a custom property (such as `color-scheme`).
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

/// Every custom-property declaration of a rule body, in source order.
fn declarations(body: &str) -> Result<Vec<(&str, &str)>, String> {
    let mut out = Vec::new();
    for decl in split_top_level(body, ';')? {
        if let Some(pair) = parse_declaration(decl)? {
            out.push(pair);
        }
    }
    Ok(out)
}

/// The `light-dark()` declarations of the palette block. Fails on a duplicate name.
fn parse_tokens(decls: &[(&str, &str)]) -> Result<Vec<PaletteToken>, String> {
    let mut seen = HashSet::with_capacity(decls.len());
    let mut tokens = Vec::new();
    for &(name, value) in decls {
        if !seen.insert(name) {
            return Err(format!("duplicate token `--{name}`"));
        }
        if let Some((light, dark)) =
            light_dark_halves(value).map_err(|e| format!("`--{name}`: {e}"))?
        {
            tokens.push(PaletteToken {
                name: name.to_owned(),
                light,
                dark,
            });
        }
    }
    Ok(tokens)
}

/// The two normalized halves of `light-dark(a, b)`; `None` if `value` is not a `light-dark()`.
fn light_dark_halves(value: &str) -> Result<Option<(String, String)>, String> {
    let Some(open) = value.trim().strip_prefix("light-dark(") else {
        return Ok(None);
    };
    let inner = open
        .strip_suffix(')')
        .ok_or_else(|| format!("`{value}` does not end with `)`"))?;
    match split_top_level(inner, ',')?.as_slice() {
        [light, dark] if light.trim().is_empty() || dark.trim().is_empty() => Err(format!(
            "`light-dark()` has an empty argument in `{}`",
            collapse_whitespace(value)
        )),
        [light, dark] => Ok(Some((
            normalize_light_dark_half(light),
            normalize_light_dark_half(dark),
        ))),
        parts => Err(format!(
            "`light-dark()` takes exactly 2 arguments, found {} in `{}`",
            parts.len(),
            collapse_whitespace(value)
        )),
    }
}

fn normalize_light_dark_half(half: &str) -> String {
    let collapsed = collapse_whitespace(half);
    if collapsed.contains("var(--") {
        prefix_var_references(&collapsed)
    } else {
        collapsed
    }
}

/// `var(--x)` -> `x`; `None` for anything else, fallbacks included.
fn plain_var_target(value: &str) -> Option<&str> {
    let name = value.trim().strip_prefix("var(--")?.strip_suffix(')')?;
    let is_ident = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    is_ident.then_some(name)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AliasPassState {
    Unvisited,
    Visiting,
    Unresolved,
    Resolved(usize),
}

fn is_special_alias(name: &str) -> bool {
    ALIASES.iter().any(|(alias, _)| name == *alias)
}

/// Computes the exact fixed-point resolution pass index for every candidate alias in `O(N)`
/// via iterative DFS memoization.
///
/// In the fixed-point loop over `root_decls`, a candidate pointing at a base token resolves in
/// pass 1; a candidate at index `i` pointing at candidate `j` resolves in `pass(j)` when `j < i`
/// (already inserted earlier in the same pass) and `pass(j) + 1` when `j > i`.
fn compute_alias_passes(
    candidates: &[(&str, &str)],
    candidate_idx: &HashMap<&str, usize>,
    base_tokens: &HashSet<&str>,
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
                    if base_tokens.contains(target) {
                        let _ = stack.pop();
                        if let Some(slot) = states.get_mut(cur) {
                            *slot = AliasPassState::Resolved(1);
                        }
                        max_pass = max_pass.max(1);
                        resolved_count = resolved_count.saturating_add(1);
                        break Some((cur, 1));
                    }
                    if let Some(&next) = candidate_idx.get(target) {
                        cur = next;
                    } else {
                        break None;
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
/// counting-sort bucketing.
fn emit_resolved_aliases(
    candidates: &[(&str, &str)],
    states: &[AliasPassState],
    max_pass: usize,
    resolved_count: usize,
    aliases: &mut Vec<PaletteToken>,
) {
    if max_pass == 1 {
        for (idx, &state) in states.iter().enumerate() {
            if matches!(state, AliasPassState::Resolved(_))
                && let Some(&(name, target)) = candidates.get(idx)
            {
                let reference = format!("var(--gl-{target})");
                aliases.push(PaletteToken {
                    name: name.to_owned(),
                    light: reference.clone(),
                    dark: reference,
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
                let reference = format!("var(--gl-{target})");
                aliases.push(PaletteToken {
                    name: name.to_owned(),
                    light: reference.clone(),
                    dark: reference,
                });
            }
        }
    }
}

/// Resolves [`ALIASES`] and plain palette alias chains in `O(N)` via iterative DFS pass-index
/// memoization, preserving the exact emission order and cycle/missing-ref semantics of iterative
/// fixed-point folding.
fn fold_aliases(
    root_decls: &[(&str, &str)],
    dark: &str,
    tokens: &[PaletteToken],
) -> Result<Vec<PaletteToken>, String> {
    let dark_decls = declarations(dark)?;
    let mut base_tokens: HashSet<&str> = HashSet::with_capacity(tokens.len());
    for token in tokens {
        base_tokens.insert(token.name.as_str());
    }

    let candidate_cap = root_decls.len().saturating_sub(tokens.len());
    let mut candidates: Vec<(&str, &str)> = Vec::with_capacity(candidate_cap);
    let mut candidate_idx: HashMap<&str, usize> = HashMap::with_capacity(candidate_cap);
    for &(name, value) in root_decls {
        if is_special_alias(name) || base_tokens.contains(name) {
            continue;
        }
        if let Some(target) = plain_var_target(value)
            && let Entry::Vacant(entry) = candidate_idx.entry(name)
        {
            entry.insert(candidates.len());
            candidates.push((name, target));
        }
    }

    let (states, max_pass, resolved_count) =
        compute_alias_passes(&candidates, &candidate_idx, &base_tokens);
    let mut aliases = Vec::with_capacity(resolved_count.saturating_add(ALIASES.len()));
    emit_resolved_aliases(&candidates, &states, max_pass, resolved_count, &mut aliases);

    for (alias, dark_override) in ALIASES {
        let light = alias_target(root_decls, alias, &base_tokens)?
            .ok_or_else(|| format!("missing alias `--{alias}` in the palette block"))?;
        let dark_target = match (
            alias_target(&dark_decls, alias, &base_tokens)?,
            dark_override,
        ) {
            (Some(target), _) => target,
            (None, DarkOverride::Optional) => light,
            (None, DarkOverride::Required) => {
                return Err(format!(
                    "alias `--{alias}` has no override in a `{DARK_SELECTOR}` rule; apps/web gives it one, so its dark half would silently be the light one (rule renamed or moved?)"
                ));
            }
        };
        aliases.push(PaletteToken {
            name: alias.to_owned(),
            light: format!("var(--gl-{light})"),
            dark: format!("var(--gl-{dark_target})"),
        });
    }
    Ok(aliases)
}

/// The token that the last `--{alias}` declaration in `decls` points at, or `None` when `decls`
/// does not set the alias. Fails unless it is a plain `var()` of a palette token.
fn alias_target<'a>(
    decls: &[(&'a str, &'a str)],
    alias: &str,
    base_tokens: &HashSet<&str>,
) -> Result<Option<&'a str>, String> {
    let Some(&(_, value)) = decls.iter().rev().find(|(name, _)| *name == alias) else {
        return Ok(None);
    };
    let target = plain_var_target(value)
        .ok_or_else(|| format!("alias `--{alias}: {value}` is not a plain `var(--token)`"))?;
    if base_tokens.contains(target) {
        Ok(Some(target))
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

/// `var(--x)` -> `var(--gl-x)`.
fn prefix_var_references(text: &str) -> String {
    text.replace("var(--", "var(--gl-")
}

/// The generated docs palette (`docs/glacier-tokens.generated.css`).
fn render_tokens_css(palette: &Palette) -> String {
    let cap = palette
        .tokens
        .len()
        .saturating_mul(80)
        .saturating_add(palette.aliases.len().saturating_mul(48))
        .saturating_add(128)
        .max(4096);
    let mut out = String::with_capacity(cap);
    let _ = writeln!(
        out,
        "/* Generated by `cargo run -p xtask -- docs generate` from {TOKENS_SOURCE}. Do not edit. */"
    );
    out.push_str(":root {\n");
    for token in &palette.tokens {
        let _ = writeln!(
            out,
            "  --gl-{}: light-dark({}, {});",
            token.name, token.light, token.dark
        );
    }
    for alias in &palette.aliases {
        if alias.light == alias.dark {
            let _ = writeln!(out, "  --gl-{}: {};", alias.name, alias.light);
        } else {
            let _ = writeln!(
                out,
                "  --gl-{}: light-dark({}, {});",
                alias.name, alias.light, alias.dark
            );
        }
    }
    out.push_str("}\n");
    out
}

/// The rustdoc bar colours (light, rustdoc's dark themes, and the system dark scheme), indented
/// for the `<style>` element of `rustdoc/head.html`.
pub(super) fn rustdoc_bar_css(palette: &Palette) -> Result<String, String> {
    let mut light = String::new();
    let mut dark = String::new();
    let mut system_dark = String::new();
    for (variable, name) in BAR_TOKENS {
        let token = palette
            .get(name)
            .ok_or_else(|| format!("missing token `--{name}` for `{variable}`"))?;
        if token.light.contains("var(") || token.dark.contains("var(") {
            return Err(format!(
                "`--{name}` refers to another token; the rustdoc bar needs literal colours"
            ));
        }
        let _ = writeln!(light, "    {variable}: {};", token.light);
        let _ = writeln!(dark, "    {variable}: {};", token.dark);
        let _ = writeln!(system_dark, "      {variable}: {};", token.dark);
    }
    Ok(format!(
        "  :root {{\n{light}  }}\n  \
         :root[data-theme=\"dark\"],\n  :root[data-theme=\"ayu\"] {{\n{dark}  }}\n  \
         @media (prefers-color-scheme: dark) {{\n    :root:not([data-theme=\"light\"]) {{\n{system_dark}    }}\n  }}\n"
    ))
}

/// Every hex colour in `text`: `#` and 3, 4, 6 or 8 hex digits, then a non-identifier character.
/// Shared by the `docs check` theme lint and the rustdoc index test.
pub(super) fn hex_colours(text: &str) -> Vec<&str> {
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

/// The token names after every `var(--gl-` in `text`. A `var(--gl-*)` wildcard in prose names no
/// token and is skipped.
pub(super) fn gl_token_refs(text: &str) -> Vec<&str> {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegionState {
    Before,
    Inside,
    After,
}

/// Replaces the lines strictly between the [`REGION_START`] and [`REGION_END`] marker lines with
/// `body`. Fails unless each marker appears exactly once, start first.
fn splice_region(source: &str, body: &str) -> Result<String, String> {
    let mut out = String::with_capacity(source.len().saturating_add(body.len()));
    let mut state = RegionState::Before;
    for line in source.split_inclusive('\n') {
        let marker = line.trim();
        let is_start = marker == REGION_START;
        let is_end = marker == REGION_END;
        state = match (state, is_start, is_end) {
            (RegionState::Before, true, _) => {
                out.push_str(line);
                out.push_str(body);
                RegionState::Inside
            }
            (RegionState::Inside, _, true) => {
                out.push_str(line);
                RegionState::After
            }
            (RegionState::Before | RegionState::After, false, false) => {
                out.push_str(line);
                state
            }
            (RegionState::Inside, false, false) => state,
            _ => {
                return Err(format!(
                    "markers `{REGION_START}` and `{REGION_END}` must each appear once, in order"
                ));
            }
        };
    }
    match state {
        RegionState::After => Ok(out),
        RegionState::Before => Err(format!("missing marker line `{REGION_START}`")),
        RegionState::Inside => Err(format!("unterminated region: missing `{REGION_END}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn token<'a>(palette: &'a Palette, name: &str) -> &'a PaletteToken {
        palette.get(name).expect("token exists")
    }

    #[test]
    fn parses_light_dark_pairs_and_folds_colour_aliases() {
        let palette = palette();
        let names: Vec<&str> = palette.tokens.iter().map(|t| t.name.as_str()).collect();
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
        if let Some(ink) = referencing.tokens.iter_mut().find(|t| t.name == "ink") {
            ink.dark = String::from("var(--gl-canvas)");
        }
        assert!(
            rustdoc_bar_css(&referencing).is_err(),
            "a token reference cannot reach rustdoc"
        );
    }

    fn reference_fixed_point_aliases(
        root_decls: &[(&str, &str)],
        tokens: &[PaletteToken],
    ) -> Vec<PaletteToken> {
        let mut aliases = Vec::new();
        let mut known: std::collections::BTreeSet<&str> =
            tokens.iter().map(|t| t.name.as_str()).collect();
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
                    aliases.push(PaletteToken {
                        name: name.to_owned(),
                        light: reference.clone(),
                        dark: reference,
                    });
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

    #[test]
    fn fold_aliases_matches_fixed_point_on_reverse_chains_cycles_and_missing_refs() {
        let mut body = String::from(
            "\
    --canvas: light-dark(oklch(0.96 0.01 82), oklch(0.16 0.02 262));
    --ink: light-dark(oklch(0.19 0.02 262), oklch(0.96 0.01 84));
    --line-hair: light-dark(oklch(0.86 0.01 82), oklch(0.30 0.02 262));
    --glacier: light-dark(oklch(0.43 0.19 264), oklch(0.72 0.13 258));
    --on-glacier: light-dark(oklch(0.98 0.01 85), oklch(0.97 0.01 84));
    --glow: 0 0 0 2px var(--glacier);
",
        );
        // Reverse chain of 32 aliases (`--rev-00` -> `--rev-01` -> ... -> `--rev-31` -> `--canvas`).
        for idx in 0_usize..31 {
            let _ = writeln!(body, "    --rev-{idx:02}: var(--rev-{:02});", idx + 1);
        }
        body.push_str("    --rev-31: var(--canvas);\n");
        // Mixed forward + backward diamond chain to exercise within-pass propagation.
        body.push_str(
            "\
    --mix-a: var(--mix-b);
    --mix-b: var(--mix-c);
    --mix-c: var(--ink);
    --mix-d: var(--mix-a);
    --mix-e: var(--mix-b);
    --mix-f: var(--mix-c);
    --mix-g: var(--mix-d);
    --self-cycle: var(--self-cycle);
    --cyc-a: var(--cyc-b);
    --cyc-b: var(--cyc-a);
    --into-cyc: var(--cyc-a);
    --tri-1: var(--tri-2);
    --tri-2: var(--tri-3);
    --tri-3: var(--tri-1);
    --missing-leaf: var(--does-not-exist);
    --missing-chain: var(--missing-leaf);
    --ref-special: var(--cta-bg);
    --ref-shadow: var(--glow);
    --cta-bg: var(--glacier);
    --cta-fg: var(--on-glacier);
",
        );
        let css = format!(
            "@layer tokens {{\n  :root {{\n{body}  }}\n  [data-scheme=\"dark\"] {{\n    --cta-fg: var(--canvas);\n  }}\n}}\n"
        );

        let palette = parse_palette(&css).expect("complex alias graph parses");
        let root_decls = declarations(&body).expect("root declarations parse");
        let expected_chain = reference_fixed_point_aliases(&root_decls, &palette.tokens);
        let actual_chain = palette
            .aliases
            .get(..palette.aliases.len().saturating_sub(ALIASES.len()))
            .expect("chain prefix");

        assert_eq!(
            actual_chain,
            expected_chain.as_slice(),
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
                .map(|t| t.name.as_str())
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
        let real_root = rules.root.expect("root block");
        let real_decls = declarations(real_root).expect("real root decls");
        let real_palette = parse_palette(&real_source).expect("real palette");
        let real_expected = reference_fixed_point_aliases(&real_decls, &real_palette.tokens);
        let real_actual = real_palette
            .aliases
            .get(..real_palette.aliases.len().saturating_sub(ALIASES.len()))
            .expect("real chain aliases");
        assert_eq!(
            real_actual,
            real_expected.as_slice(),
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
}
