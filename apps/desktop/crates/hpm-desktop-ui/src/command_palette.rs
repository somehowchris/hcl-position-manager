//! `CommandPalette` — `Ctrl/Cmd+K` floating `e3` quick-jump overlay (`SPEC-16 §5.2.1`).
//!
//! Safety law: signing operations appear strictly as navigation jumps to Review Desk —
//! **NEVER 1-keystroke blind execution!**

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, TypeScalePreset, radius};
use iced::widget::{
    Id, button, column, container, mouse_area, row, scrollable, stack, text, text_input,
};
use iced::{Alignment, Background, Border, Color, Element, Length, Shadow, Vector};

use crate::color::{
    font_mono, font_sans, font_sans_medium, glacier_input_style, to_iced, to_iced_alpha,
};
use crate::glyph::status_glyph;

/// Maximum filtered entries surfaced inside [`command_palette`] at once.
pub const MAX_PALETTE_RESULTS: usize = 12;

/// Canonical widget ID for focusing the Command Palette search input on open (`P1-15`).
pub const PALETTE_SEARCH_INPUT_ID: &str = "hpm.shell.palette-search";

/// Canonical widget ID for scrolling the Command Palette result list to keep selection visible.
pub const PALETTE_SCROLL_ID: &str = "hpm.shell.palette-scroll";

/// Single searchable entry inside [`command_palette`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaletteEntry<Action> {
    /// Unique identifier (`hpm.shell.palette-item.<id>`).
    pub id: String,
    /// Category tag (`"Route"`, `"Position"`, `"Module"`, `"View"`).
    pub category: String,
    /// Display title.
    pub title: String,
    /// Concise secondary metadata (e.g. `"gap 34 bps · Base"`).
    pub subtitle: String,
    /// Optional shortcut badge (`"Ctrl+1"`).
    pub shortcut: Option<String>,
    /// Geometric status glyph.
    pub symbol: GlacierSymbol,
    /// Action dispatched when activated.
    pub action: Action,
}

const STACK_QUERY_BYTES: usize = 256;
const STACK_TOKEN_CAP: usize = 8;
const SWAR_ONES_8: u64 = 0x0101_0101_0101_0101;
const SWAR_HIGHS_8: u64 = 0x8080_8080_8080_8080;
const SWAR_ONES_4: u32 = 0x0101_0101;
const SWAR_HIGHS_4: u32 = 0x8080_8080;

/// Lower rank = rarer byte in typical Glacier Ledger route/position/module text.
/// Used solely to pick the two most selective probe positions in a needle and to order
/// commutative multi-token checks; never affects match semantics.
#[inline]
const fn byte_rarity_rank(b: u8) -> u8 {
    match b {
        b' ' => 255,
        b'e' => 240,
        b't' => 235,
        b'a' => 230,
        b'o' => 225,
        b'i' => 220,
        b'n' => 215,
        b's' => 210,
        b'r' => 205,
        b'l' => 200,
        b'0' | b'1' | b'2' | b'3' | b'4' => 170,
        b'p' | b'c' | b'd' | b'u' | b'h' => 160,
        b'b' | b'm' | b'g' | b'v' | b'f' | b'y' => 130,
        b'w' | b'k' | b'5' | b'6' | b'7' | b'8' | b'9' => 100,
        b'j' | b'x' | b'q' | b'z' => 60,
        _ if b >= 0x80 => 20,
        _ => 40,
    }
}

#[inline]
const fn ci_fold_byte(lower: u8) -> u8 {
    if lower.is_ascii_lowercase() {
        0x20
    } else {
        0x00
    }
}

#[inline]
const fn swar_eq_u64(word: u64, fold: u64, target: u64) -> u64 {
    let diff = (word | fold) ^ target;
    diff.wrapping_sub(SWAR_ONES_8) & !diff & SWAR_HIGHS_8
}

#[inline]
const fn swar_eq_u32(word: u32, fold: u32, target: u32) -> u32 {
    let diff = (word | fold) ^ target;
    diff.wrapping_sub(SWAR_ONES_4) & !diff & SWAR_HIGHS_4
}

/// Branchless 16-byte SIMD-friendly single-byte ASCII case-insensitive filter.
/// LLVM lowers this loop to baseline SSE2 (`por` + `pcmpeqb` + `pmovmskb`) with zero `unsafe`.
#[inline]
fn any_byte_16(chunk: &[u8; 16], fold: u8, target: u8) -> bool {
    let mut any = 0_u8;
    for &c in chunk {
        any |= u8::from((c | fold) == target);
    }
    any != 0
}

/// Precompiled ASCII case-insensitive substring matcher for a single already-lowercased token.
///
/// Soundness invariant across all 256 byte values:
/// - When `target` is in `b'a'..=b'z'`, `fold = 0x20`, and `(x | 0x20) == target` holds iff
///   `x == target` or `x == target.to_ascii_uppercase()` (zero false positives/negatives across
///   ASCII and non-ASCII UTF-8 bytes `>= 0x80`).
/// - Otherwise `fold = 0x00`, and `(x | 0x00) == target` holds iff `x == target`.
#[derive(Clone, Copy)]
struct CiNeedle<'a> {
    bytes: &'a [u8],
    idx_a: usize,
    idx_b: usize,
    fold_a: u8,
    target_a: u8,
    fold_b: u8,
    target_b: u8,
    fold_a64: u64,
    target_a64: u64,
    fold_a32: u32,
    target_a32: u32,
    selectivity: u32,
}

impl<'a> CiNeedle<'a> {
    const EMPTY: Self = Self {
        bytes: &[],
        idx_a: 0,
        idx_b: 0,
        fold_a: 0,
        target_a: 0,
        fold_b: 0,
        target_b: 0,
        fold_a64: 0,
        target_a64: 0,
        fold_a32: 0,
        target_a32: 0,
        selectivity: 0,
    };

    fn new(token_lower: &'a str) -> Self {
        let bytes = token_lower.as_bytes();
        let Some(&b0) = bytes.first() else {
            return Self::EMPTY;
        };
        let n_len = bytes.len();
        let (idx_a, idx_b, target_a, target_b) = if n_len == 1 {
            (0_usize, 0_usize, b0, b0)
        } else {
            // `idx_a` is the single rarest byte (scanned by 16B SIMD / 8B SWAR);
            // `idx_b` is the second rarest distinct byte (checked in O(1) before full verify).
            let mut best1_idx = 0_usize;
            let mut best1_rank = byte_rarity_rank(b0);
            let mut best2_idx = 1_usize;
            let mut best2_rank = bytes.get(1).copied().map_or(255, byte_rarity_rank);
            if best2_rank < best1_rank {
                core::mem::swap(&mut best1_idx, &mut best2_idx);
                core::mem::swap(&mut best1_rank, &mut best2_rank);
            }
            for (idx, &b) in bytes.iter().enumerate().skip(2) {
                let rank = byte_rarity_rank(b);
                if rank < best1_rank {
                    best2_idx = best1_idx;
                    best2_rank = best1_rank;
                    best1_idx = idx;
                    best1_rank = rank;
                } else if rank < best2_rank {
                    best2_idx = idx;
                    best2_rank = rank;
                }
            }
            let ta = bytes.get(best1_idx).copied().unwrap_or(b0);
            let tb = bytes.get(best2_idx).copied().unwrap_or(b0);
            (best1_idx, best2_idx, ta, tb)
        };

        let fold_a = ci_fold_byte(target_a);
        let fold_b = ci_fold_byte(target_b);
        let rarity_bonus = u32::from(255_u8.saturating_sub(byte_rarity_rank(target_a)))
            .saturating_add(u32::from(255_u8.saturating_sub(byte_rarity_rank(target_b))));
        let len_bonus = u32::try_from(n_len.min(64))
            .unwrap_or(64)
            .saturating_mul(16);

        Self {
            bytes,
            idx_a,
            idx_b,
            fold_a,
            target_a,
            fold_b,
            target_b,
            fold_a64: u64::from_ne_bytes([fold_a; 8]),
            target_a64: u64::from_ne_bytes([target_a; 8]),
            fold_a32: u32::from_ne_bytes([fold_a; 4]),
            target_a32: u32::from_ne_bytes([target_a; 4]),
            selectivity: rarity_bonus.saturating_add(len_bonus),
        }
    }

    #[inline]
    fn verify_candidate(&self, hay: &[u8], start: usize) -> bool {
        let Some(&cb) = hay.get(start.saturating_add(self.idx_b)) else {
            return false;
        };
        if (cb | self.fold_b) != self.target_b {
            return false;
        }
        if self.bytes.len() <= 2 {
            return true;
        }
        let end = start.saturating_add(self.bytes.len());
        hay.get(start..end)
            .is_some_and(|cand| cand.eq_ignore_ascii_case(self.bytes))
    }

    #[inline]
    fn verify_mask64(&self, hay: &[u8], base: usize, mut mask: u64) -> bool {
        while mask != 0 {
            let tz = mask.trailing_zeros();
            mask &= mask.wrapping_sub(1);
            if let Ok(lane) = usize::try_from(tz >> 3)
                && self.verify_candidate(hay, base.saturating_add(lane))
            {
                return true;
            }
        }
        false
    }

    #[inline]
    fn verify_mask32(&self, hay: &[u8], base: usize, mut mask: u32) -> bool {
        while mask != 0 {
            let tz = mask.trailing_zeros();
            mask &= mask.wrapping_sub(1);
            if let Ok(lane) = usize::try_from(tz >> 3)
                && self.verify_candidate(hay, base.saturating_add(lane))
            {
                return true;
            }
        }
        false
    }

    #[inline]
    fn verify_chunk16(&self, hay: &[u8], base: usize, chunk: &[u8; 16]) -> bool {
        let (halves, _) = chunk.as_chunks::<8>();
        if let [lo, hi] = halves {
            let m0 = swar_eq_u64(u64::from_le_bytes(*lo), self.fold_a64, self.target_a64);
            if m0 != 0 && self.verify_mask64(hay, base, m0) {
                return true;
            }
            let m1 = swar_eq_u64(u64::from_le_bytes(*hi), self.fold_a64, self.target_a64);
            if m1 != 0 && self.verify_mask64(hay, base.saturating_add(8), m1) {
                return true;
            }
        }
        false
    }

    #[inline]
    fn matches_single_byte(&self, hay: &[u8]) -> bool {
        let len = hay.len();
        if len >= 16 {
            let (chunks, rem) = hay.as_chunks::<16>();
            for chunk in chunks {
                if any_byte_16(chunk, self.fold_a, self.target_a) {
                    return true;
                }
            }
            if !rem.is_empty()
                && let Some(tail) = hay.get(len.saturating_sub(16)..)
                && let Ok(arr) = <[u8; 16]>::try_from(tail)
            {
                return any_byte_16(&arr, self.fold_a, self.target_a);
            }
            return false;
        }
        if len >= 8 {
            if let Some(head) = hay.get(..8)
                && let Ok(arr) = <[u8; 8]>::try_from(head)
                && swar_eq_u64(u64::from_le_bytes(arr), self.fold_a64, self.target_a64) != 0
            {
                return true;
            }
            if len > 8
                && let Some(tail) = hay.get(len.saturating_sub(8)..)
                && let Ok(arr) = <[u8; 8]>::try_from(tail)
                && swar_eq_u64(u64::from_le_bytes(arr), self.fold_a64, self.target_a64) != 0
            {
                return true;
            }
            return false;
        }
        if len >= 4 {
            if let Some(head) = hay.get(..4)
                && let Ok(arr) = <[u8; 4]>::try_from(head)
                && swar_eq_u32(u32::from_le_bytes(arr), self.fold_a32, self.target_a32) != 0
            {
                return true;
            }
            if len > 4
                && let Some(tail) = hay.get(len.saturating_sub(4)..)
                && let Ok(arr) = <[u8; 4]>::try_from(tail)
                && swar_eq_u32(u32::from_le_bytes(arr), self.fold_a32, self.target_a32) != 0
            {
                return true;
            }
            return false;
        }
        hay.iter().any(|&b| (b | self.fold_a) == self.target_a)
    }

    #[inline]
    fn matches_multi_byte(&self, hay: &[u8]) -> bool {
        let n_len = self.bytes.len();
        if hay.len() < n_len {
            return false;
        }
        let scan_len = hay.len().saturating_sub(n_len).saturating_add(1);
        let Some(slice_a) = hay.get(self.idx_a..self.idx_a.saturating_add(scan_len)) else {
            return false;
        };

        if scan_len >= 16 {
            let (chunks_a, rem_a) = slice_a.as_chunks::<16>();
            for (chunk_idx, ca) in chunks_a.iter().enumerate() {
                if any_byte_16(ca, self.fold_a, self.target_a)
                    && self.verify_chunk16(hay, chunk_idx << 4, ca)
                {
                    return true;
                }
            }
            if !rem_a.is_empty() {
                let tail_base = scan_len.saturating_sub(16);
                if let Some(ta) = slice_a.get(tail_base..)
                    && let Ok(arr_a) = <[u8; 16]>::try_from(ta)
                    && any_byte_16(&arr_a, self.fold_a, self.target_a)
                    && self.verify_chunk16(hay, tail_base, &arr_a)
                {
                    return true;
                }
            }
            return false;
        }

        if scan_len >= 8 {
            if let Some(ha) = slice_a.get(..8)
                && let Ok(arr_a) = <[u8; 8]>::try_from(ha)
            {
                let m = swar_eq_u64(u64::from_le_bytes(arr_a), self.fold_a64, self.target_a64);
                if m != 0 && self.verify_mask64(hay, 0, m) {
                    return true;
                }
            }
            if scan_len > 8 {
                let tail_base = scan_len.saturating_sub(8);
                if let Some(ta) = slice_a.get(tail_base..)
                    && let Ok(arr_a) = <[u8; 8]>::try_from(ta)
                {
                    let m = swar_eq_u64(u64::from_le_bytes(arr_a), self.fold_a64, self.target_a64);
                    if m != 0 && self.verify_mask64(hay, tail_base, m) {
                        return true;
                    }
                }
            }
            return false;
        }

        if scan_len >= 4 {
            if let Some(ha) = slice_a.get(..4)
                && let Ok(arr_a) = <[u8; 4]>::try_from(ha)
            {
                let m = swar_eq_u32(u32::from_le_bytes(arr_a), self.fold_a32, self.target_a32);
                if m != 0 && self.verify_mask32(hay, 0, m) {
                    return true;
                }
            }
            if scan_len > 4 {
                let tail_base = scan_len.saturating_sub(4);
                if let Some(ta) = slice_a.get(tail_base..)
                    && let Ok(arr_a) = <[u8; 4]>::try_from(ta)
                {
                    let m = swar_eq_u32(u32::from_le_bytes(arr_a), self.fold_a32, self.target_a32);
                    if m != 0 && self.verify_mask32(hay, tail_base, m) {
                        return true;
                    }
                }
            }
            return false;
        }

        for (idx, &ca) in slice_a.iter().enumerate() {
            if (ca | self.fold_a) == self.target_a && self.verify_candidate(hay, idx) {
                return true;
            }
        }
        false
    }

    #[inline]
    fn matches_str(&self, haystack: &str) -> bool {
        let hay = haystack.as_bytes();
        match self.bytes.len() {
            0 => true,
            1 => self.matches_single_byte(hay),
            _ => self.matches_multi_byte(hay),
        }
    }

    #[inline]
    fn matches_entry<Action>(&self, entry: &PaletteEntry<Action>) -> bool {
        // Tokens produced by `split_whitespace()` contain no `' '` separator, so a match inside
        // `"{category} {title} {subtitle}"` is equivalent to matching any of the three fields.
        self.matches_str(&entry.category)
            || self.matches_str(&entry.title)
            || self.matches_str(&entry.subtitle)
    }

    #[inline]
    fn matches_entry_multi<Action>(&self, entry: &PaletteEntry<Action>) -> bool {
        self.matches_multi_byte(entry.category.as_bytes())
            || self.matches_multi_byte(entry.title.as_bytes())
            || self.matches_multi_byte(entry.subtitle.as_bytes())
    }

    #[inline]
    fn matches_entry_single<Action>(&self, entry: &PaletteEntry<Action>) -> bool {
        self.matches_single_byte(entry.category.as_bytes())
            || self.matches_single_byte(entry.title.as_bytes())
            || self.matches_single_byte(entry.subtitle.as_bytes())
    }
}

fn collect_matching_needles<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    needles: &[CiNeedle<'_>],
    limit: Option<usize>,
) -> Vec<&'a PaletteEntry<Action>> {
    let mut out = Vec::new();
    let initial_cap = limit.unwrap_or(MAX_PALETTE_RESULTS).min(entries.len());

    // Monomorphic specialization for 1- and 2-token queries keeps precompiled SIMD/SWAR constants
    // pinned in registers across the full entries scan and hoists single- vs multi-byte dispatch.
    match needles {
        [n0] if n0.bytes.len() == 1 => {
            for entry in entries {
                if n0.matches_entry_single(entry) {
                    if out.is_empty() && initial_cap > 0 {
                        out.reserve_exact(initial_cap);
                    }
                    out.push(entry);
                    if let Some(max) = limit
                        && out.len() >= max
                    {
                        break;
                    }
                }
            }
        }
        [n0] => {
            for entry in entries {
                if n0.matches_entry_multi(entry) {
                    if out.is_empty() && initial_cap > 0 {
                        out.reserve_exact(initial_cap);
                    }
                    out.push(entry);
                    if let Some(max) = limit
                        && out.len() >= max
                    {
                        break;
                    }
                }
            }
        }
        [n0, n1] => {
            for entry in entries {
                if n0.matches_entry(entry) && n1.matches_entry(entry) {
                    if out.is_empty() && initial_cap > 0 {
                        out.reserve_exact(initial_cap);
                    }
                    out.push(entry);
                    if let Some(max) = limit
                        && out.len() >= max
                    {
                        break;
                    }
                }
            }
        }
        many => {
            for entry in entries {
                if many.iter().all(|n| n.matches_entry(entry)) {
                    if out.is_empty() && initial_cap > 0 {
                        out.reserve_exact(initial_cap);
                    }
                    out.push(entry);
                    if let Some(max) = limit
                        && out.len() >= max
                    {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn filter_with_lowercased_query<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    lower_query: &str,
    limit: Option<usize>,
) -> Vec<&'a PaletteEntry<Action>> {
    let mut stack_needles = [CiNeedle::EMPTY; STACK_TOKEN_CAP];
    let mut count = 0_usize;
    let mut overflow = false;
    for tok in lower_query.split_whitespace() {
        // Deduplicate exact repeated tokens (conjunction is idempotent).
        if stack_needles
            .iter()
            .take(count)
            .any(|existing| existing.bytes == tok.as_bytes())
        {
            continue;
        }
        if let Some(slot) = stack_needles.get_mut(count) {
            *slot = CiNeedle::new(tok);
            count = count.saturating_add(1);
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        if let Some(active) = stack_needles.get_mut(..count) {
            // Order tokens by descending selectivity so the rarest token rejects mismatches first.
            active.sort_unstable_by_key(|n| core::cmp::Reverse(n.selectivity));
            return collect_matching_needles(entries, active, limit);
        }
        return Vec::new();
    }

    let mut heap_needles: Vec<CiNeedle<'_>> = Vec::with_capacity(STACK_TOKEN_CAP.saturating_mul(2));
    for tok in lower_query.split_whitespace() {
        if !heap_needles.iter().any(|n| n.bytes == tok.as_bytes()) {
            heap_needles.push(CiNeedle::new(tok));
        }
    }
    heap_needles.sort_unstable_by_key(|n| core::cmp::Reverse(n.selectivity));
    collect_matching_needles(entries, &heap_needles, limit)
}

fn filter_palette_entries_inner<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    query: &str,
    limit: Option<usize>,
) -> Vec<&'a PaletteEntry<Action>> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        let take_len = limit.map_or(entries.len(), |max| max.min(entries.len()));
        return entries.iter().take(take_len).collect();
    }
    if limit == Some(0) {
        return Vec::new();
    }

    if trimmed.len() <= STACK_QUERY_BYTES {
        let mut lower_buf = [0_u8; STACK_QUERY_BYTES];
        let raw = trimmed.as_bytes();
        if let Some(dst) = lower_buf.get_mut(..raw.len()) {
            for (out_byte, &in_byte) in dst.iter_mut().zip(raw.iter()) {
                *out_byte = in_byte.to_ascii_lowercase();
            }
        }
        if let Some(lower_slice) = lower_buf.get(..raw.len())
            && let Ok(lower_str) = std::str::from_utf8(lower_slice)
        {
            return filter_with_lowercased_query(entries, lower_str, limit);
        }
    }

    let lower_owned = trimmed.to_ascii_lowercase();
    filter_with_lowercased_query(entries, &lower_owned, limit)
}

/// Filter [`PaletteEntry`] items with deterministic case-insensitive token matching.
#[must_use]
pub fn filter_palette_entries<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    query: &str,
) -> Vec<&'a PaletteEntry<Action>> {
    filter_palette_entries_inner(entries, query, None)
}

/// Render the floating `e3` Command Palette dialog (`hpm.shell.command-palette`).
///
/// Highlights `selected_index` with `signal_wash`, a left `signal_ink` accent bar, and
/// `signal_ink` title typography, and sizes the viewport cleanly to exact whole rows so the
/// 6th row is never clipped mid-line.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "stateless modal dialog component accepting explicit query, entries, selection, and message callbacks"
)]
pub fn command_palette<'a, Message: Clone + 'a>(
    query: &str,
    entries: &[PaletteEntry<Message>],
    selected_index: usize,
    theme: &DesktopTheme,
    on_query_change: fn(String) -> Message,
    on_activate: fn(usize) -> Message,
    on_submit: Message,
    on_close: Message,
    on_absorb: Message,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let overlay_bg = to_iced_alpha(p.raised, theme.materials.overlay_alpha);
    let border_c = to_iced(p.line_control);
    let rule_c = to_iced(p.line_hair);
    let well_c = to_iced(p.well);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let sig_wash = to_iced(p.signal_wash);
    let sig_ink = to_iced(p.signal_ink);
    let high_sep = p.is_high_contrast() || p.is_cvd_plus();
    let bw = theme.materials.tokens.control_border_px;

    let visible = filter_palette_entries_inner(entries, query, Some(MAX_PALETTE_RESULTS));
    let visible_count = visible.len();
    let active_idx = selected_index.min(visible_count.saturating_sub(1));

    let row_h = (theme.type_scale.body_px * 1.42 + theme.type_scale.label_px * 1.42 + 18.0)
        .ceil()
        .max(54.0);
    let row_gap = 4.0_f32;
    let max_visible_rows: usize = if theme.type_scale.preset == TypeScalePreset::Ax5 {
        4
    } else {
        6
    };

    let input = text_input(
        "Jump to route, position, HCL module, or toggle\u{2026}",
        query,
    )
    .id(Id::new(PALETTE_SEARCH_INPUT_ID))
    .on_input(on_query_change)
    .on_submit(on_submit)
    .padding([10, 12])
    .size(theme.type_scale.body_px)
    .font(font_sans())
    .style(glacier_input_style(theme));

    let esc_btn = button(
        text("Esc")
            .size(theme.type_scale.axis_tick_px)
            .font(font_mono())
            .color(ink2_c),
    )
    .on_press(on_close.clone())
    .padding([6, 10])
    .style(move |_t, _s| button::Style {
        background: Some(Background::Color(well_c)),
        text_color: ink2_c,
        border: Border {
            color: rule_c,
            width: 1.0,
            radius: radius::CHIP.into(),
        },
        ..button::Style::default()
    });

    let mut list = column![].spacing(row_gap);
    if visible.is_empty() {
        list = list.push(
            container(
                text("No matching routes, positions, or safe actions.")
                    .size(theme.type_scale.body_px)
                    .font(font_sans())
                    .color(ink3_c),
            )
            .padding([16, 12]),
        );
    } else {
        for (idx, entry) in visible.into_iter().enumerate() {
            let is_selected = idx == active_idx;
            let bar_color = if is_selected {
                sig_ink
            } else {
                Color::TRANSPARENT
            };
            let title_color = if is_selected { sig_ink } else { ink_c };
            let sub_color = if is_selected { ink2_c } else { ink3_c };
            let accent_bar = container(text(""))
                .width(Length::Fixed(3.0))
                .height(Length::Fixed((row_h - 20.0).max(24.0)))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(bar_color)),
                    border: Border {
                        radius: 2.0.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                });

            let mut item_row = row![
                accent_bar,
                status_glyph(entry.symbol, theme, 16.0),
                column![
                    text(entry.title.clone())
                        .size(theme.type_scale.body_px)
                        .font(font_sans_medium())
                        .color(title_color),
                    text(format!("{} · {}", entry.category, entry.subtitle))
                        .size(theme.type_scale.label_px)
                        .font(font_sans())
                        .color(sub_color),
                ]
                .spacing(1)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if let Some(sc) = &entry.shortcut {
                let chip_border = if is_selected {
                    sig_ink.scale_alpha(0.45)
                } else {
                    rule_c
                };
                item_row = item_row.push(
                    container(
                        text(sc.clone())
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(if is_selected { sig_ink } else { ink2_c }),
                    )
                    .padding([3, 7])
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(well_c)),
                        border: Border {
                            color: chip_border,
                            width: 1.0,
                            radius: radius::CHIP.into(),
                        },
                        ..container::Style::default()
                    }),
                );
            }

            let sel_border = if high_sep {
                sig_ink
            } else {
                sig_ink.scale_alpha(0.32)
            };
            let row_btn = button(
                container(item_row)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .align_y(Alignment::Center),
            )
            .on_press(on_activate(idx))
            .width(Length::Fill)
            .height(Length::Fixed(row_h))
            .padding([6, 10])
            .style(move |_t, status| {
                let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: if is_selected || hovered {
                        Some(Background::Color(sig_wash))
                    } else {
                        None
                    },
                    text_color: title_color,
                    border: Border {
                        color: if is_selected {
                            sel_border
                        } else {
                            Color::TRANSPARENT
                        },
                        width: if is_selected { 1.0 } else { 0.0 },
                        radius: radius::INPUT.into(),
                    },
                    ..button::Style::default()
                }
            });
            list = list.push(row_btn);
        }
    }

    // Exact whole-row list height so the 6th row is NEVER clipped mid-line.
    let list_h = if visible_count == 0 {
        56.0
    } else {
        let shown = visible_count.min(max_visible_rows);
        let n = f32::from(u16::try_from(shown).unwrap_or(6));
        n * row_h + (n - 1.0).max(0.0) * row_gap
    };

    let footer_hint = if visible_count > max_visible_rows {
        format!(
            "Up/Down navigate · Enter open · Esc close ({max_visible_rows} of {visible_count} shown)"
        )
    } else {
        "Up/Down navigate · Enter open · Esc close \u{2014} signing requires Review Desk."
            .to_owned()
    };

    let shadow_c = ink_c.scale_alpha(0.22);
    let scrim_c = ink_c.scale_alpha(0.32);

    let panel = container(
        column![
            row![input, esc_btn].spacing(8).align_y(Alignment::Center),
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(1.0))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(rule_c)),
                    ..container::Style::default()
                }),
            {
                let sc_c = ink3_c.scale_alpha(if theme.is_dark() { 0.34 } else { 0.26 });
                let sc_h = ink2_c.scale_alpha(0.55);
                scrollable(list)
                    .id(Id::new(PALETTE_SCROLL_ID))
                    .direction(scrollable::Direction::Vertical(
                        scrollable::Scrollbar::new()
                            .width(5)
                            .scroller_width(5)
                            .margin(1),
                    ))
                    .style(move |t, status| {
                        let mut st = scrollable::default(t, status);
                        let active = matches!(
                            status,
                            scrollable::Status::Hovered {
                                is_vertical_scrollbar_hovered: true,
                                ..
                            } | scrollable::Status::Dragged {
                                is_vertical_scrollbar_dragged: true,
                                ..
                            }
                        );
                        st.container = container::Style::default();
                        st.vertical_rail.background = None;
                        st.vertical_rail.border = Border::default();
                        st.vertical_rail.scroller.background =
                            Background::Color(if active { sc_h } else { sc_c });
                        st.vertical_rail.scroller.border = Border {
                            radius: 2.5.into(),
                            width: 0.0,
                            color: iced::Color::TRANSPARENT,
                        };
                        st
                    })
                    .height(Length::Fixed(list_h))
            },
            text(footer_hint)
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink3_c),
        ]
        .spacing(10),
    )
    .width(Length::Fixed(560.0))
    .padding(16)
    .style(move |_t| container::Style {
        background: Some(Background::Color(overlay_bg)),
        border: Border {
            color: border_c,
            width: bw,
            radius: radius::PANEL.into(),
        },
        shadow: Shadow {
            color: shadow_c,
            offset: Vector::new(0.0, 14.0),
            blur_radius: 28.0,
        },
        ..container::Style::default()
    });

    let backdrop = mouse_area(
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(scrim_c)),
                ..container::Style::default()
            }),
    )
    .on_press(on_close);

    let panel_foreground = container(mouse_area(panel).on_press(on_absorb))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .padding([56, 24]);

    stack![backdrop, panel_foreground]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

#[cfg(test)]
mod tests {
    use hpm_desktop_theme::GlacierSymbol;

    use super::{
        CiNeedle, MAX_PALETTE_RESULTS, PaletteEntry, ci_fold_byte, filter_palette_entries,
        filter_palette_entries_inner,
    };

    /// Naive reference implementation matching the original allocating algorithm.
    fn naive_filter<'a, Action>(
        entries: &'a [PaletteEntry<Action>],
        query: &str,
    ) -> Vec<&'a PaletteEntry<Action>> {
        let trimmed = query.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return entries.iter().collect();
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        entries
            .iter()
            .filter(|entry| {
                let hay = format!(
                    "{} {} {}",
                    entry.category.to_ascii_lowercase(),
                    entry.title.to_ascii_lowercase(),
                    entry.subtitle.to_ascii_lowercase()
                );
                tokens.iter().all(|tok| hay.contains(tok))
            })
            .collect()
    }

    fn make_entry(id: usize, category: &str, title: &str, subtitle: &str) -> PaletteEntry<usize> {
        PaletteEntry {
            id: format!("entry.{id}"),
            category: String::from(category),
            title: String::from(title),
            subtitle: String::from(subtitle),
            shortcut: None,
            symbol: GlacierSymbol::Live,
            action: id,
        }
    }

    #[test]
    fn filter_palette_entries_matches_naive_across_ascii_unicode_long_and_limit_cases() {
        let long_subtitle = format!("{} target_tail_token", "alpha beta gamma delta ".repeat(14));
        let mut entries = vec![
            make_entry(0, "Route", "Review Desk", "Pre-execution gate · Base"),
            make_entry(
                1,
                "Position",
                "Aerodrome CL",
                "gap −12.5% · Base · ExEx 200ms",
            ),
            make_entry(2, "Module", "Café Vault", "yield élan · Mainnet"),
            make_entry(3, "Module", "CAFÉ Upper", "yield ÉLAN · Arbitrum"),
            make_entry(
                4,
                "Action",
                "t1 t2 t3 t4 t5",
                "t6 t7 t8 t9 t10 t11 multi-token",
            ),
            make_entry(5, "View", "Long Query Target", &long_subtitle),
            make_entry(6, "", "EmptyCat", "boundary"),
            make_entry(7, "Route", "", "EmptyTitle"),
            make_entry(8, "Route", "EmptySub", ""),
        ];
        // Add 20 more matching entries to exercise MAX_PALETTE_RESULTS (12) truncation.
        for idx in 9..29 {
            entries.push(make_entry(
                idx,
                "Position",
                &format!("Pendle v4 Strategy #{idx}"),
                "gap 34 bps · Base · ExEx",
            ));
        }

        let long_matching_query = format!(
            "{} TARGET_TAIL_TOKEN",
            "alpha beta ".repeat(26) // > 256 bytes and > 8 tokens
        );
        assert!(
            long_matching_query.len() > 256,
            "long query test case must exceed 256-byte stack buffer"
        );
        let long_single_token_query = format!("{}target_tail_token", "x".repeat(260));
        assert!(
            long_single_token_query.len() > 256,
            "long single-token query must exceed 256-byte stack buffer"
        );

        let queries = [
            "",
            "   \t\n  ",
            "base",
            "BASE exex",
            "rOuTe ReViEw GaTe",
            "−12.5%",
            "gap −12.5% BASE",
            "café",
            "CAFÉ",
            "élan",
            "ÉLAN",
            "t1 t2 t3 t4 t5 t6 t7 t8",
            "t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11",
            "t1 T2 t3 T4 t5 T6 t7 T8 t9 T10 t11 multi-token",
            long_matching_query.as_str(),
            long_single_token_query.as_str(),
            "position pendle base",
            "emptycat",
            "emptytitle",
            "emptysub",
            "no_such_entry_anywhere_zzz",
            "base\u{00A0}exex", // non-breaking space split_whitespace edge case
        ];

        for query in queries {
            let expected = naive_filter(&entries, query);
            let actual = filter_palette_entries(&entries, query);
            assert_eq!(
                actual, expected,
                "filter_palette_entries diverged from naive reference for query {query:?}"
            );

            // Verify bounded top-K early-exit parity for 0, 1, 5, MAX_PALETTE_RESULTS, and len+5.
            for limit in [0_usize, 1, 5, MAX_PALETTE_RESULTS, entries.len() + 5] {
                let expected_limited: Vec<_> = expected.iter().copied().take(limit).collect();
                let actual_limited = filter_palette_entries_inner(&entries, query, Some(limit));
                assert_eq!(
                    actual_limited, expected_limited,
                    "limited filter (limit={limit}) diverged from naive reference for query {query:?}"
                );
            }
        }
    }

    #[test]
    fn ci_needle_differential_parity_across_all_byte_values_lengths_and_offsets() {
        // 1. Exhaustive 256 x 256 byte-fold equivalence: for every already-lowercased ASCII/UTF-8
        //    byte `n` and every haystack byte `x`, `(x | ci_fold_byte(n)) == n` matches
        //    `x.to_ascii_lowercase() == n`.
        for n in 0_u8..=255 {
            if n.is_ascii_uppercase() {
                continue;
            }
            let fold = ci_fold_byte(n);
            for x in 0_u8..=255 {
                assert_eq!(
                    (x | fold) == n,
                    x.to_ascii_lowercase() == n,
                    "byte-fold mismatch for x={x:#x} n={n:#x}"
                );
            }
        }

        // 2. Boundary symbol false-positive rejection: ASCII symbols adjacent to A..Z / a..z
        //    (`@`, `[`, `\`, `]`, `^`, `_`, `` ` ``, `{`, `|`, `}`, `~`) must NEVER alias letters!
        let tricky_hay = "@[\\]^_`{|}~ 0123456789 \u{2212}12.5% Caf\u{00e9} \u{00c9}LAN \u{20ac}";
        for needle in [
            "@",
            "[",
            "\\",
            "]",
            "^",
            "_",
            "`",
            "{",
            "|",
            "}",
            "~",
            "a",
            "z",
            "p",
            "q",
            "caf\u{00e9}",
            "caf\u{00c9}",
            "\u{00e9}lan",
            "\u{00c9}lan",
            "\u{2212}12.5%",
            "\u{20ac}",
            "0123456789",
        ] {
            let lower = needle.to_ascii_lowercase();
            let compiled = CiNeedle::new(&lower);
            assert_eq!(
                compiled.matches_str(tricky_hay),
                tricky_hay.to_ascii_lowercase().contains(&lower),
                "boundary mismatch for needle {needle:?}"
            );
        }

        // 3. Exhaustive length (1..=40) and offset (0..=hay_len-n_len) parity across all SWAR/SIMD
        //    tiers (1..3 scalar, 4..7 u32, 8..15 u64, 16..40 16B SSE2 + overlapping tails).
        let needles = [
            "z",
            "ab",
            "clx",
            "exex",
            "base9",
            "aerodrome",
            "pendle_v4_pt_yt",
        ];
        for raw_needle in needles {
            let lower = raw_needle.to_ascii_lowercase();
            let compiled = CiNeedle::new(&lower);
            let n_len = lower.len();
            for hay_len in 0..=44 {
                // Pure non-matching filler ('m'/'M' never appears in any test needle above except
                // "aerodrome", so use '.' which appears in none of them).
                let filler = ".".repeat(hay_len);
                assert_eq!(
                    compiled.matches_str(&filler),
                    filler.to_ascii_lowercase().contains(&lower),
                    "non-match parity failed for needle={lower:?} hay_len={hay_len}"
                );
                if hay_len >= n_len {
                    // Alternate uppercase/lowercase injection at EVERY single start offset.
                    let upper = lower.to_ascii_uppercase();
                    for start in 0..=(hay_len - n_len) {
                        let mut hay = String::with_capacity(hay_len);
                        hay.push_str(&".".repeat(start));
                        hay.push_str(if start % 2 == 0 { &upper } else { &lower });
                        hay.push_str(&".".repeat(hay_len - start - n_len));
                        assert!(
                            compiled.matches_str(&hay),
                            "positive parity missed needle={lower:?} hay_len={hay_len} start={start}"
                        );
                        // Corrupt one character to confirm negative parity on near-matches.
                        if n_len >= 2 {
                            let mut broken = hay.into_bytes();
                            if let Some(slot) = broken.get_mut(start + (n_len / 2)) {
                                *slot = b'!';
                            }
                            if let Ok(broken_str) = std::str::from_utf8(&broken) {
                                assert_eq!(
                                    compiled.matches_str(broken_str),
                                    broken_str.to_ascii_lowercase().contains(&lower),
                                    "near-match parity failed for needle={lower:?} hay_len={hay_len} start={start}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
