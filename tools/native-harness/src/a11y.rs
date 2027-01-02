//! Semantic accessibility tree modeling and auditing.
//!
//! Aligned with `cua-driver` `<snapshot_id>:N` tokens and `since` incremental diffs, adding
//! structural diffing, layout-shift detection, platform touch-target audits, WCAG contrast checks,
//! and duplicate-label verification.

use std::collections::HashSet;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::cli::DriverKind;
use crate::image_io::Rgba;

/// Logical bounding rectangle of an accessibility node.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct A11yRect {
    /// Left X coordinate in logical points/dp/px.
    pub x: f64,
    /// Top Y coordinate in logical points/dp/px.
    pub y: f64,
    /// Width in logical points/dp/px.
    pub width: f64,
    /// Height in logical points/dp/px.
    pub height: f64,
}

impl A11yRect {
    /// Construct a logical bounding rectangle.
    #[must_use]
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Euclidean displacement of top-left corner plus size delta.
    #[must_use]
    pub fn max_edge_shift(self, other: Self) -> f64 {
        let dx = (self.x - other.x).abs();
        let dy = (self.y - other.y).abs();
        let dw = (self.width - other.width).abs();
        let dh = (self.height - other.height).abs();
        dx.max(dy).max(dw).max(dh)
    }
}

/// Interactive and state metadata on an accessibility node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yState {
    /// Whether the control is enabled for interaction.
    pub enabled: bool,
    /// Whether the control currently owns keyboard/screen-reader focus.
    pub focused: bool,
    /// Whether the node is an interactive hit target (button, link, input, switch, slider, tab).
    pub interactive: bool,
}

impl Default for A11yState {
    fn default() -> Self {
        Self {
            enabled: true,
            focused: false,
            interactive: false,
        }
    }
}

/// Optional contrast metadata exposed by a surface or sampled from rendered pixels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContrastSample {
    /// Foreground hex color (`#RRGGBB`).
    pub foreground_hex: String,
    /// Background hex color (`#RRGGBB`).
    pub background_hex: String,
    /// Whether the element uses large text (`>= 18pt` / `14pt` bold) or non-text icon rules (`>= 3.0:1`).
    pub is_large_or_non_text: bool,
}

/// Single semantic accessibility tree node aligned with `cua-driver` `tree_format: "elements"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A11yNode {
    /// Snapshot-bound token `<snapshot_id>:N` (e.g. `"s00000001:4"`).
    pub element_token: String,
    /// Stable accessibility identifier (`accessibilityIdentifier` / `testTag` / `data-testid`).
    pub identifier: Option<String>,
    /// Semantic role (e.g. `window`, `heading`, `button`, `static_text`, `region`, `alert`).
    pub role: String,
    /// Accessible name / label read by `VoiceOver`, `TalkBack`, NVDA, or Orca.
    pub label: String,
    /// Current exposed value (e.g. formatted amount, toggle state, progress percentage).
    pub value: Option<String>,
    /// Parent node token if not the root.
    pub parent_token: Option<String>,
    /// Nesting depth in the tree.
    pub depth: u32,
    /// Logical frame bounds.
    pub bounds: A11yRect,
    /// Interaction & focus flags.
    pub state: A11yState,
    /// Optional color contrast sample for WCAG 2.2 luminance validation.
    pub contrast: Option<ContrastSample>,
}

impl A11yNode {
    /// Stable logical matching key across snapshots (prefers explicit `identifier`, falls back to role + label).
    #[must_use]
    pub fn stable_key(&self) -> String {
        StableKeyRef::from_node(self).to_owned_key()
    }
}

/// Borrowed counterpart to [`A11yNode::stable_key`] for zero-allocation map indexing.
#[derive(Debug, Clone, Copy)]
enum StableKeyRef<'a> {
    Id(&'a str),
    RoleLabel { role: &'a str, label: &'a str },
}

impl<'a> StableKeyRef<'a> {
    fn from_node(node: &'a A11yNode) -> Self {
        node.identifier.as_deref().map_or_else(
            || Self::RoleLabel {
                role: node.role.as_str(),
                label: node.label.as_str(),
            },
            Self::Id,
        )
    }

    const fn parts(self) -> (&'a str, &'a str, &'a str) {
        match self {
            Self::Id(id) => ("id:", id, ""),
            Self::RoleLabel { role, label } => (role, "::", label),
        }
    }

    fn to_owned_key(self) -> String {
        match self {
            Self::Id(id) => {
                let mut out = String::with_capacity(3_usize.saturating_add(id.len()));
                out.push_str("id:");
                out.push_str(id);
                out
            }
            Self::RoleLabel { role, label } => {
                let mut out =
                    String::with_capacity(role.len().saturating_add(2).saturating_add(label.len()));
                out.push_str(role);
                out.push_str("::");
                out.push_str(label);
                out
            }
        }
    }
}

impl PartialEq for StableKeyRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::Id(a), Self::Id(b)) => a == b,
            (
                Self::RoleLabel {
                    role: r1,
                    label: l1,
                },
                Self::RoleLabel {
                    role: r2,
                    label: l2,
                },
            ) if r1 == r2 => l1 == l2,
            _ => {
                let (a0, a1, a2) = self.parts();
                let (b0, b1, b2) = other.parts();
                let len_a = a0.len().saturating_add(a1.len()).saturating_add(a2.len());
                let len_b = b0.len().saturating_add(b1.len()).saturating_add(b2.len());
                len_a == len_b
                    && a0
                        .bytes()
                        .chain(a1.bytes())
                        .chain(a2.bytes())
                        .eq(b0.bytes().chain(b1.bytes()).chain(b2.bytes()))
            }
        }
    }
}

impl Eq for StableKeyRef<'_> {}

/// Boundary-independent 64-bit fast non-cryptographic streaming hash (processes 8 bytes per step
/// via `as_chunks::<8>()` without `unsafe` or `as` casts).
struct FastHasher64 {
    acc: u64,
    buf: u64,
    buf_len: u32,
    total_len: u64,
}

impl FastHasher64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    const K3: u64 = 0x94d0_49bb_1331_11eb;

    #[inline]
    const fn new() -> Self {
        Self {
            acc: 0x243f_6a88_85a3_08d3,
            buf: 0,
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    const fn mix_word(acc: u64, word: u64) -> u64 {
        (acc ^ word).rotate_left(27).wrapping_mul(Self::K1)
    }

    #[inline]
    fn write_bytes(&mut self, mut bytes: &[u8]) {
        self.total_len = self
            .total_len
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if self.buf_len > 0 {
            let need = usize::try_from(8_u32.saturating_sub(self.buf_len)).unwrap_or(0);
            let take = need.min(bytes.len());
            if let (Some(head), Some(tail)) = (bytes.get(..take), bytes.get(take..)) {
                for &b in head {
                    self.buf |= u64::from(b) << (self.buf_len.saturating_mul(8));
                    self.buf_len = self.buf_len.saturating_add(1);
                }
                bytes = tail;
            }
            if self.buf_len == 8 {
                self.acc = Self::mix_word(self.acc, self.buf);
                self.buf = 0;
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.acc = Self::mix_word(self.acc, u64::from_le_bytes(*chunk));
        }
        for &b in rem {
            self.buf |= u64::from(b) << (self.buf_len.saturating_mul(8));
            self.buf_len = self.buf_len.saturating_add(1);
        }
    }

    #[inline]
    fn write_ascii_lower_bytes(&mut self, bytes: &[u8]) {
        self.total_len = self
            .total_len
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        // Flush any buffered partial word first so the 8-byte SWAR loop runs aligned.
        let mut rest = bytes;
        if self.buf_len > 0 {
            let need = usize::try_from(8_u32.saturating_sub(self.buf_len)).unwrap_or(0);
            let take = need.min(rest.len());
            if let (Some(head), Some(tail)) = (rest.get(..take), rest.get(take..)) {
                for &b in head {
                    self.buf |=
                        u64::from(b.to_ascii_lowercase()) << (self.buf_len.saturating_mul(8));
                    self.buf_len = self.buf_len.saturating_add(1);
                }
                rest = tail;
            }
            if self.buf_len == 8 {
                self.acc = Self::mix_word(self.acc, self.buf);
                self.buf = 0;
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = rest.as_chunks::<8>();
        for chunk in chunks {
            let lower = swar_ascii_lower(u64::from_le_bytes(*chunk));
            self.acc = Self::mix_word(self.acc, lower);
        }
        for &b in rem {
            self.buf |= u64::from(b.to_ascii_lowercase()) << (self.buf_len.saturating_mul(8));
            self.buf_len = self.buf_len.saturating_add(1);
        }
    }

    #[inline]
    const fn finish(mut self) -> u64 {
        if self.buf_len > 0 {
            self.acc = Self::mix_word(self.acc, self.buf);
        }
        let mut h = self.acc ^ self.total_len;
        h ^= h >> 30;
        h = h.wrapping_mul(Self::K2);
        h ^= h >> 27;
        h = h.wrapping_mul(Self::K3);
        h ^ (h >> 31)
    }
}

/// Branchless 8-byte SWAR ASCII lowercase conversion (zero carry/borrow across byte lanes).
#[inline]
const fn swar_ascii_lower(w: u64) -> u64 {
    let not_high = !w & 0x8080_8080_8080_8080;
    let low7 = w & 0x7f7f_7f7f_7f7f_7f7f;
    let ge_a = low7.wrapping_add(0x3f3f_3f3f_3f3f_3f3f);
    let le_z = (0x7f7f_7f7f_7f7f_7f7f - low7).wrapping_add(0x5b5b_5b5b_5b5b_5b5b);
    let upper_mask = not_high & ge_a & le_z;
    w | (upper_mask >> 2)
}

#[inline]
fn hash_stable_key(key: StableKeyRef<'_>) -> u64 {
    let mut h = FastHasher64::new();
    match key {
        StableKeyRef::Id(id) => {
            h.write_bytes(b"id:");
            h.write_bytes(id.as_bytes());
        }
        StableKeyRef::RoleLabel { role, label } => {
            h.write_bytes(role.as_bytes());
            h.write_bytes(b"::");
            h.write_bytes(label.as_bytes());
        }
    }
    h.finish()
}

#[inline]
fn hash_role_and_lower_label(role: &str, label: &str) -> u64 {
    let mut h = FastHasher64::new();
    h.write_bytes(role.as_bytes());
    h.write_bytes(&[0xff]);
    h.write_ascii_lower_bytes(label.as_bytes());
    h.finish()
}

/// Compact 16-byte open-addressed slot mapping `StableKeyRef` to `(base_idx, actual_idx)`.
/// `0` denotes absent; `idx + 1` denotes `nodes[idx]`.
#[derive(Clone, Copy)]
struct NodePairSlot {
    hash: u64,
    base_idx_plus_1: u32,
    act_idx_plus_1: u32,
}

impl NodePairSlot {
    const EMPTY: Self = Self {
        hash: 0,
        base_idx_plus_1: 0,
        act_idx_plus_1: 0,
    };

    #[inline]
    const fn is_empty(self) -> bool {
        self.base_idx_plus_1 == 0 && self.act_idx_plus_1 == 0
    }

    #[inline]
    fn key<'a>(self, base: &'a [A11yNode], actual: &'a [A11yNode]) -> Option<StableKeyRef<'a>> {
        if self.base_idx_plus_1 != 0 {
            let idx = usize::try_from(self.base_idx_plus_1.saturating_sub(1)).ok()?;
            base.get(idx).map(StableKeyRef::from_node)
        } else if self.act_idx_plus_1 != 0 {
            let idx = usize::try_from(self.act_idx_plus_1.saturating_sub(1)).ok()?;
            actual.get(idx).map(StableKeyRef::from_node)
        } else {
            None
        }
    }
}

/// Flat 16-byte/slot index pairing baseline and actual `A11yNode`s by [`StableKeyRef`] without
/// `SipHash` or 56-byte `HashMap` bucket overhead.
struct FastNodePairTable {
    slots: Vec<NodePairSlot>,
    mask: usize,
    used: usize,
}

impl FastNodePairTable {
    fn build(base: &[A11yNode], actual: &[A11yNode]) -> Self {
        let est_entries = base.len().max(actual.len());
        let cap = est_entries
            .saturating_mul(2)
            .max(16)
            .checked_next_power_of_two()
            .unwrap_or(16);
        let mut table = Self {
            slots: vec![NodePairSlot::EMPTY; cap],
            mask: cap.saturating_sub(1),
            used: 0,
        };
        for (i, node) in base.iter().enumerate() {
            if let Ok(idx_p1) = u32::try_from(i.saturating_add(1)) {
                let key = StableKeyRef::from_node(node);
                let hash = hash_stable_key(key);
                table.insert_base(hash, key, idx_p1, base);
            }
        }
        for (i, node) in actual.iter().enumerate() {
            if let Ok(idx_p1) = u32::try_from(i.saturating_add(1)) {
                let key = StableKeyRef::from_node(node);
                let hash = hash_stable_key(key);
                table.insert_actual(hash, key, idx_p1, base, actual);
            }
        }
        table
    }

    fn grow(&mut self) {
        let new_cap = self.slots.len().saturating_mul(2).max(32);
        let new_mask = new_cap.saturating_sub(1);
        let mut next = vec![NodePairSlot::EMPTY; new_cap];
        for &old in &self.slots {
            if old.is_empty() {
                continue;
            }
            let mut pos =
                usize::try_from(old.hash & u64::try_from(new_mask).unwrap_or(0)).unwrap_or(0);
            for _ in 0..new_cap {
                let Some(slot) = next.get_mut(pos) else {
                    break;
                };
                if slot.is_empty() {
                    *slot = old;
                    break;
                }
                pos = pos.wrapping_add(1) & new_mask;
            }
        }
        self.slots = next;
        self.mask = new_mask;
    }

    #[inline]
    fn start_slot(&self, hash: u64) -> usize {
        usize::try_from(hash & u64::try_from(self.mask).unwrap_or(0)).unwrap_or(0)
    }

    fn insert_base(&mut self, hash: u64, key: StableKeyRef<'_>, idx_p1: u32, base: &[A11yNode]) {
        if self.used.saturating_mul(2) >= self.slots.len() {
            self.grow();
        }
        let mut pos = self.start_slot(hash);
        for _ in 0..self.slots.len() {
            let Some(slot) = self.slots.get_mut(pos) else {
                break;
            };
            if slot.base_idx_plus_1 == 0 {
                slot.hash = hash;
                slot.base_idx_plus_1 = idx_p1;
                self.used = self.used.saturating_add(1);
                return;
            }
            if slot.hash == hash
                && let Some(idx) = usize::try_from(slot.base_idx_plus_1.saturating_sub(1)).ok()
                && base.get(idx).map(StableKeyRef::from_node) == Some(key)
            {
                slot.base_idx_plus_1 = idx_p1;
                return;
            }
            pos = pos.wrapping_add(1) & self.mask;
        }
    }

    fn insert_actual(
        &mut self,
        hash: u64,
        key: StableKeyRef<'_>,
        idx_p1: u32,
        base: &[A11yNode],
        actual: &[A11yNode],
    ) {
        if self.used.saturating_mul(2) >= self.slots.len() {
            self.grow();
        }
        let mut pos = self.start_slot(hash);
        for _ in 0..self.slots.len() {
            let Some(slot) = self.slots.get_mut(pos) else {
                break;
            };
            if slot.is_empty() {
                slot.hash = hash;
                slot.act_idx_plus_1 = idx_p1;
                self.used = self.used.saturating_add(1);
                return;
            }
            if slot.hash == hash && slot.key(base, actual) == Some(key) {
                slot.act_idx_plus_1 = idx_p1;
                return;
            }
            pos = pos.wrapping_add(1) & self.mask;
        }
    }
}

/// Compact 16-byte slot tracking distinct element tokens per `(role, ascii_lower(label))`.
#[derive(Clone, Copy)]
struct DupLabelSlot {
    hash: u64,
    first_node_idx_plus_1: u32,
    dup_group_idx_plus_1: u32,
}

impl DupLabelSlot {
    const EMPTY: Self = Self {
        hash: 0,
        first_node_idx_plus_1: 0,
        dup_group_idx_plus_1: 0,
    };
}

struct DupLabelGroup<'a> {
    role: &'a str,
    label: &'a str,
    tokens: HashSet<&'a str>,
}

const DUP_STACK_CAP: usize = 16;

struct FastDupLabelTable<'a> {
    stack: [DupLabelSlot; DUP_STACK_CAP],
    heap: Vec<DupLabelSlot>,
    used: usize,
    dup_groups: Vec<DupLabelGroup<'a>>,
}

impl<'a> FastDupLabelTable<'a> {
    fn with_expected_nodes(node_count: usize) -> Self {
        let heap = if node_count <= 8 {
            Vec::new()
        } else {
            // Expect ~half of nodes interactive; grow automatically if >50% full.
            let cap = node_count
                .div_ceil(2)
                .saturating_mul(2)
                .max(16)
                .checked_next_power_of_two()
                .unwrap_or(16);
            vec![DupLabelSlot::EMPTY; cap]
        };
        Self {
            stack: [DupLabelSlot::EMPTY; DUP_STACK_CAP],
            heap,
            used: 0,
            dup_groups: Vec::new(),
        }
    }

    const fn capacity(&self) -> usize {
        if self.heap.is_empty() {
            DUP_STACK_CAP
        } else {
            self.heap.len()
        }
    }

    fn grow(&mut self) {
        let new_cap = self.capacity().saturating_mul(2).max(32);
        let new_mask = new_cap.saturating_sub(1);
        let mut next = vec![DupLabelSlot::EMPTY; new_cap];
        let old_slice: &[DupLabelSlot] = if self.heap.is_empty() {
            &self.stack
        } else {
            &self.heap
        };
        for &old in old_slice {
            if old.first_node_idx_plus_1 == 0 {
                continue;
            }
            let mut pos =
                usize::try_from(old.hash & u64::try_from(new_mask).unwrap_or(0)).unwrap_or(0);
            for _ in 0..new_cap {
                let Some(slot) = next.get_mut(pos) else {
                    break;
                };
                if slot.first_node_idx_plus_1 == 0 {
                    *slot = old;
                    break;
                }
                pos = pos.wrapping_add(1) & new_mask;
            }
        }
        self.heap = next;
    }

    fn record(
        &mut self,
        node_idx: usize,
        role: &'a str,
        trimmed_label: &'a str,
        token: &'a str,
        nodes: &'a [A11yNode],
    ) {
        let Ok(idx_p1) = u32::try_from(node_idx.saturating_add(1)) else {
            return;
        };
        if self.used.saturating_mul(2) >= self.capacity() {
            self.grow();
        }
        let hash = hash_role_and_lower_label(role, trimmed_label);
        let slots = if self.heap.is_empty() {
            self.stack.as_mut_slice()
        } else {
            self.heap.as_mut_slice()
        };
        let mask = slots.len().saturating_sub(1);
        let mut pos = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);

        for _ in 0..slots.len() {
            let Some(slot) = slots.get_mut(pos) else {
                break;
            };
            if slot.first_node_idx_plus_1 == 0 {
                slot.hash = hash;
                slot.first_node_idx_plus_1 = idx_p1;
                slot.dup_group_idx_plus_1 = 0;
                self.used = self.used.saturating_add(1);
                return;
            }
            if slot.hash == hash
                && let Some(first_idx) =
                    usize::try_from(slot.first_node_idx_plus_1.saturating_sub(1)).ok()
                && let Some(first_node) = nodes.get(first_idx)
                && first_node.role.as_str() == role
                && first_node.label.trim().eq_ignore_ascii_case(trimmed_label)
            {
                if slot.dup_group_idx_plus_1 == 0 {
                    let first_tok = first_node.element_token.as_str();
                    if first_tok != token {
                        let mut tokens = HashSet::with_capacity(4);
                        tokens.insert(first_tok);
                        tokens.insert(token);
                        self.dup_groups.push(DupLabelGroup {
                            role,
                            label: trimmed_label,
                            tokens,
                        });
                        if let Ok(group_p1) = u32::try_from(self.dup_groups.len()) {
                            slot.dup_group_idx_plus_1 = group_p1;
                        }
                    }
                } else if let Some(group_idx) =
                    usize::try_from(slot.dup_group_idx_plus_1.saturating_sub(1)).ok()
                    && let Some(group) = self.dup_groups.get_mut(group_idx)
                {
                    group.tokens.insert(token);
                }
                return;
            }
            pos = pos.wrapping_add(1) & mask;
        }
    }

    fn into_violations(self) -> Vec<DuplicateLabelViolation> {
        if self.dup_groups.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.dup_groups.len());
        for group in self.dup_groups {
            let occurrences = group.tokens.len();
            if occurrences > 1 {
                out.push(DuplicateLabelViolation {
                    role: group.role.to_owned(),
                    label: group.label.to_ascii_lowercase(),
                    occurrences,
                });
            }
        }
        if out.len() > 1 {
            out.sort_unstable_by(|a, b| a.role.cmp(&b.role).then_with(|| a.label.cmp(&b.label)));
        }
        out
    }
}

/// Direct-mapped 16-entry stack cache for repeated `(foreground_hex, background_hex)` WCAG
/// contrast lookups (1 probe per node on Glacier Ledger palettes).
const CONTRAST_CACHE_SIZE: usize = 16;

struct ContrastPairCache<'a> {
    entries: [Option<(&'a str, &'a str, Option<f64>)>; CONTRAST_CACHE_SIZE],
}

impl<'a> ContrastPairCache<'a> {
    const fn new() -> Self {
        Self {
            entries: [None; CONTRAST_CACHE_SIZE],
        }
    }

    #[inline]
    fn slot_index(fg_hex: &str, bg_hex: &str) -> usize {
        let fb = fg_hex.as_bytes();
        let bb = bg_hex.as_bytes();
        let mut h = fb.len().wrapping_mul(31) ^ bb.len();
        if let Some(&b) = fb.get(1) {
            h = h.wrapping_mul(33) ^ usize::from(b);
        }
        if let Some(&b) = fb.get(4) {
            h = h.wrapping_mul(33) ^ usize::from(b);
        }
        if let Some(&b) = bb.get(2) {
            h = h.wrapping_mul(33) ^ usize::from(b);
        }
        if let Some(&b) = bb.get(5) {
            h = h.wrapping_mul(33) ^ usize::from(b);
        }
        h & (CONTRAST_CACHE_SIZE - 1)
    }

    #[inline]
    fn get_or_compute(
        &mut self,
        fg_hex: &'a str,
        bg_hex: &'a str,
        srgb_lut: &mut Option<&'static [f64; 256]>,
    ) -> Option<f64> {
        let idx = Self::slot_index(fg_hex, bg_hex);
        if let Some(Some((c_fg, c_bg, ratio))) = self.entries.get(idx)
            && *c_fg == fg_hex
            && *c_bg == bg_hex
        {
            return *ratio;
        }
        let computed = match (parse_hex_rgba_stack(fg_hex), parse_hex_rgba_stack(bg_hex)) {
            (Some(fg), Some(bg)) => {
                let lut = *srgb_lut.get_or_insert_with(srgb_linear_lut);
                Some(contrast_ratio_lut(fg, bg, lut))
            }
            _ => None,
        };
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = Some((fg_hex, bg_hex, computed));
        }
        computed
    }
}

/// Zero-allocation ASCII case-insensitive substring test matching
/// `haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())`.
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let needle_bytes = needle.as_bytes();
    let Some((&first, rest_needle)) = needle_bytes.split_first() else {
        return true;
    };
    let hay_bytes = haystack.as_bytes();
    if needle_bytes.len() > hay_bytes.len() {
        return false;
    }
    let first_lo = first.to_ascii_lowercase();
    let first_hi = first.to_ascii_uppercase();
    let last_start = hay_bytes.len().saturating_sub(needle_bytes.len());
    let Some(search_starts) = hay_bytes.get(..=last_start) else {
        return false;
    };
    for (idx, &b) in search_starts.iter().enumerate() {
        if b == first_lo || b == first_hi {
            let start = idx.saturating_add(1);
            let end = idx.saturating_add(needle_bytes.len());
            if hay_bytes
                .get(start..end)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(rest_needle))
            {
                return true;
            }
        }
    }
    false
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    let Some(h) = decode_hex_nibble(hi) else {
        return None;
    };
    let Some(l) = decode_hex_nibble(lo) else {
        return None;
    };
    Some((h << 4) | l)
}

/// Zero-allocation stack `#RRGGBB` / `#RRGGBBAA` parser matching [`Rgba::from_hex`].
fn parse_hex_rgba_stack(hex_str: &str) -> Option<Rgba> {
    let trimmed = hex_str.trim();
    let trimmed = trimmed.strip_prefix('#').unwrap_or(trimmed);
    match *trimmed.as_bytes() {
        [r0, r1, g0, g1, b0, b1] => Some(Rgba::rgb(
            decode_hex_byte(r0, r1)?,
            decode_hex_byte(g0, g1)?,
            decode_hex_byte(b0, b1)?,
        )),
        [r0, r1, g0, g1, b0, b1, a0, a1] => Some(Rgba::new(
            decode_hex_byte(r0, r1)?,
            decode_hex_byte(g0, g1)?,
            decode_hex_byte(b0, b1)?,
            decode_hex_byte(a0, a1)?,
        )),
        _ => None,
    }
}

static SRGB_LINEAR_LUT: OnceLock<[f64; 256]> = OnceLock::new();

/// IEEE-754 bit-exact sRGB-to-linear lookup table matching [`Rgba::relative_luminance`].
fn srgb_linear_lut() -> &'static [f64; 256] {
    SRGB_LINEAR_LUT.get_or_init(|| {
        std::array::from_fn(|idx| {
            let c = u8::try_from(idx).unwrap_or(u8::MAX);
            let s = f64::from(c) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        })
    })
}

fn relative_luminance_lut(color: Rgba, lut: &[f64; 256]) -> f64 {
    let r = lut.get(usize::from(color.r)).copied().unwrap_or(0.0);
    let g = lut.get(usize::from(color.g)).copied().unwrap_or(0.0);
    let b = lut.get(usize::from(color.b)).copied().unwrap_or(0.0);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn contrast_ratio_lut(fg: Rgba, bg: Rgba, lut: &[f64; 256]) -> f64 {
    let l1 = relative_luminance_lut(fg, lut);
    let l2 = relative_luminance_lut(bg, lut);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

const fn bool_str(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

/// Snapshot of a window or screen accessibility tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A11yTree {
    /// Monotonic snapshot identifier (e.g. `"s00000001"`).
    pub snapshot_id: String,
    /// Platform label associated with this snapshot.
    pub platform: String,
    /// Logical viewport dimensions.
    pub viewport_width: f64,
    /// Logical viewport height.
    pub viewport_height: f64,
    /// Ordered accessibility elements in depth-first traversal order.
    pub nodes: Vec<A11yNode>,
}

impl A11yTree {
    /// Find an element by stable identifier or role+label match (case-insensitive substring).
    #[must_use]
    pub fn find_by_query(&self, query: &str) -> Vec<&A11yNode> {
        self.nodes
            .iter()
            .filter(|n| {
                n.identifier
                    .as_deref()
                    .is_some_and(|id| contains_ascii_ci(id, query))
                    || contains_ascii_ci(&n.label, query)
                    || contains_ascii_ci(&n.role, query)
            })
            .collect()
    }

    /// Find an element by exact `element_token`.
    #[must_use]
    pub fn get_by_token(&self, token: &str) -> Option<&A11yNode> {
        self.nodes.iter().find(|n| n.element_token == token)
    }

    /// Compute a `cua-driver`-style incremental `since` diff (`+`, `~`, `-` rows) between two snapshots.
    #[must_use]
    pub fn since_diff(&self, previous: &Self) -> Vec<SinceDiffRow> {
        if self.nodes.len() == previous.nodes.len()
            && self
                .nodes
                .iter()
                .zip(previous.nodes.iter())
                .all(|(cur, old)| {
                    StableKeyRef::from_node(cur) == StableKeyRef::from_node(old)
                        && old.role == cur.role
                        && old.label == cur.label
                        && old.value == cur.value
                        && old.state == cur.state
                })
        {
            return Vec::new();
        }

        let index = FastNodePairTable::build(&previous.nodes, &self.nodes);
        let mut rows = Vec::new();
        let mut removed = Vec::new();
        for slot in index.slots {
            if slot.is_empty() {
                continue;
            }
            let prev_node = (slot.base_idx_plus_1 != 0)
                .then(|| {
                    usize::try_from(slot.base_idx_plus_1.saturating_sub(1))
                        .ok()
                        .and_then(|i| previous.nodes.get(i))
                })
                .flatten();
            let cur_node = (slot.act_idx_plus_1 != 0)
                .then(|| {
                    usize::try_from(slot.act_idx_plus_1.saturating_sub(1))
                        .ok()
                        .and_then(|i| self.nodes.get(i))
                })
                .flatten();
            match (prev_node, cur_node) {
                (None, Some(node)) => rows.push(SinceDiffRow {
                    op: SinceDiffOp::Added,
                    stable_key: StableKeyRef::from_node(node).to_owned_key(),
                    element_token: node.element_token.clone(),
                    summary: format!("[{}] '{}' ({:?})", node.role, node.label, node.value),
                }),
                (Some(old), Some(node)) => {
                    if old.role != node.role
                        || old.label != node.label
                        || old.value != node.value
                        || old.state != node.state
                    {
                        rows.push(SinceDiffRow {
                            op: SinceDiffOp::Changed,
                            stable_key: StableKeyRef::from_node(node).to_owned_key(),
                            element_token: node.element_token.clone(),
                            summary: format!(
                                "label: '{}' -> '{}', value: {:?} -> {:?}, enabled: {} -> {}",
                                old.label,
                                node.label,
                                old.value,
                                node.value,
                                old.state.enabled,
                                node.state.enabled
                            ),
                        });
                    }
                }
                (Some(old), None) => removed.push(SinceDiffRow {
                    op: SinceDiffOp::Removed,
                    stable_key: StableKeyRef::from_node(old).to_owned_key(),
                    element_token: old.element_token.clone(),
                    summary: format!("[{}] '{}'", old.role, old.label),
                }),
                (None, None) => {}
            }
        }
        if rows.len() > 1 {
            rows.sort_unstable_by(|a, b| a.stable_key.cmp(&b.stable_key));
        }
        if removed.len() > 1 {
            removed.sort_unstable_by(|a, b| a.stable_key.cmp(&b.stable_key));
        }
        rows.extend(removed);
        rows
    }
}

/// Operation kind in a `cua-driver` `since` incremental snapshot diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SinceDiffOp {
    /// `+` Node appeared in the newer snapshot.
    Added,
    /// `~` Node properties or states changed.
    Changed,
    /// `-` Node disappeared from the tree.
    Removed,
}

/// Single incremental row returned by [`A11yTree::since_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinceDiffRow {
    /// Change operator (`added`, `changed`, `removed`).
    pub op: SinceDiffOp,
    /// Stable node key.
    pub stable_key: String,
    /// Snapshot-bound token.
    pub element_token: String,
    /// Human-readable delta summary.
    pub summary: String,
}

/// Policy configuration for semantic accessibility and layout auditing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A11yAuditConfig {
    /// Target platform policy determining minimum touch-target dimensions.
    pub platform: DriverKind,
    /// Sub-threshold pixel jitter ignored as rounding/subpixel noise (default `1.0`).
    pub jitter_tolerance_px: f64,
    /// Threshold above which a matched node's frame displacement is a layout shift (default `2.0`).
    pub max_layout_shift_px: f64,
    /// Minimum WCAG 2.2 text contrast ratio (default `4.5`).
    pub min_text_contrast: f64,
    /// Minimum WCAG 2.2 large-text / non-text icon contrast ratio (default `3.0`).
    pub min_non_text_contrast: f64,
}

impl A11yAuditConfig {
    /// Construct defaults tailored to `platform`.
    #[must_use]
    pub const fn for_platform(platform: DriverKind) -> Self {
        Self {
            platform,
            jitter_tolerance_px: 1.0,
            max_layout_shift_px: 2.0,
            min_text_contrast: 4.5,
            min_non_text_contrast: 3.0,
        }
    }
}

/// Semantic property change on a matched accessibility node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yNodeChange {
    /// Stable key of the mutated node.
    pub stable_key: String,
    /// Field that changed (`role`, `label`, `value`, `enabled`, `focused`).
    pub field: String,
    /// Baseline value.
    pub before: String,
    /// Actual value.
    pub after: String,
}

/// Detected layout shift exceeding `max_layout_shift_px`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutShift {
    /// Stable key of the shifted node.
    pub stable_key: String,
    /// Accessible label for readability.
    pub label: String,
    /// Baseline frame.
    pub before: A11yRect,
    /// Actual frame.
    pub after: A11yRect,
    /// Maximum edge displacement in logical pixels/points.
    pub max_delta_px: f64,
}

/// Interactive element failing minimum touch-target geometry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TouchTargetViolation {
    /// Stable key of the violating control.
    pub stable_key: String,
    /// Accessible role.
    pub role: String,
    /// Accessible label.
    pub label: String,
    /// Observed width.
    pub width: f64,
    /// Observed height.
    pub height: f64,
    /// Minimum required dimension for the platform.
    pub required_min_px: f64,
}

/// Element failing WCAG 2.2 contrast ratio.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContrastViolation {
    /// Stable key of the violating element.
    pub stable_key: String,
    /// Accessible label.
    pub label: String,
    /// Foreground color hex.
    pub foreground_hex: String,
    /// Background color hex.
    pub background_hex: String,
    /// Measured contrast ratio.
    pub contrast_ratio: f64,
    /// Minimum required contrast ratio (`4.5` or `3.0`).
    pub required_ratio: f64,
}

/// Duplicate interactive label ambiguity violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateLabelViolation {
    /// Role shared by colliding interactive elements.
    pub role: String,
    /// Duplicate label text.
    pub label: String,
    /// Number of occurrences without distinct semantic labels.
    pub occurrences: usize,
}

/// Complete accessibility and layout diff + audit report for a step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A11yDiffReport {
    /// Actual snapshot identifier.
    pub snapshot_id: String,
    /// Total node count in actual tree.
    pub node_count: usize,
    /// Count of nodes added relative to baseline.
    pub added_nodes: usize,
    /// Count of nodes removed relative to baseline.
    pub removed_nodes: usize,
    /// Count of semantic field mutations relative to baseline.
    pub changed_nodes: usize,
    /// List of added node keys.
    pub added_keys: Vec<String>,
    /// List of removed node keys.
    pub removed_keys: Vec<String>,
    /// Field-level semantic changes.
    pub node_changes: Vec<A11yNodeChange>,
    /// Layout shifts exceeding `max_layout_shift_px`.
    pub layout_shifts: Vec<LayoutShift>,
    /// Count of sub-threshold jitter shifts tolerated (`<= jitter_tolerance_px`).
    pub jitter_shifts_tolerated: usize,
    /// Interactive elements violating platform minimum hit-target size.
    pub touch_target_violations: Vec<TouchTargetViolation>,
    /// Elements failing WCAG 2.2 luminance contrast.
    pub contrast_violations: Vec<ContrastViolation>,
    /// Ambiguous duplicate interactive labels.
    pub duplicate_label_violations: Vec<DuplicateLabelViolation>,
    /// Overall pass verdict (`true` iff zero structural regressions, shifts, or audit violations).
    pub passed: bool,
}

/// Perform semantic diff (when baseline exists) plus standalone touch-target, contrast, and
/// duplicate-label audits on `actual`.
#[must_use]
pub fn diff_and_audit_a11y(
    baseline: Option<&A11yTree>,
    actual: &A11yTree,
    config: &A11yAuditConfig,
) -> A11yDiffReport {
    let mut added_keys = Vec::new();
    let mut removed_keys = Vec::new();
    let mut node_changes = Vec::new();
    let mut layout_shifts = Vec::new();
    let mut jitter_shifts_tolerated = 0_usize;

    if let Some(base) = baseline {
        let aligned_identical = config.max_layout_shift_px >= 0.0
            && base.nodes.len() == actual.nodes.len()
            && base.nodes.iter().zip(actual.nodes.iter()).all(|(b, a)| {
                StableKeyRef::from_node(b) == StableKeyRef::from_node(a)
                    && b.role == a.role
                    && b.label == a.label
                    && b.value == a.value
                    && b.state.enabled == a.state.enabled
                    && b.state.focused == a.state.focused
                    && b.bounds == a.bounds
            });

        if !aligned_identical {
            let index = FastNodePairTable::build(&base.nodes, &actual.nodes);
            for slot in index.slots {
                if slot.is_empty() {
                    continue;
                }
                let base_node = (slot.base_idx_plus_1 != 0)
                    .then(|| {
                        usize::try_from(slot.base_idx_plus_1.saturating_sub(1))
                            .ok()
                            .and_then(|i| base.nodes.get(i))
                    })
                    .flatten();
                let act_node = (slot.act_idx_plus_1 != 0)
                    .then(|| {
                        usize::try_from(slot.act_idx_plus_1.saturating_sub(1))
                            .ok()
                            .and_then(|i| actual.nodes.get(i))
                    })
                    .flatten();
                match (base_node, act_node) {
                    (None, Some(act_node)) => {
                        added_keys.push(StableKeyRef::from_node(act_node).to_owned_key());
                    }
                    (Some(base_node), None) => {
                        removed_keys.push(StableKeyRef::from_node(base_node).to_owned_key());
                    }
                    (Some(base_node), Some(act_node)) => {
                        let key = StableKeyRef::from_node(act_node);
                        if base_node.role != act_node.role {
                            node_changes.push(A11yNodeChange {
                                stable_key: key.to_owned_key(),
                                field: "role".to_owned(),
                                before: base_node.role.clone(),
                                after: act_node.role.clone(),
                            });
                        }
                        if base_node.label != act_node.label {
                            node_changes.push(A11yNodeChange {
                                stable_key: key.to_owned_key(),
                                field: "label".to_owned(),
                                before: base_node.label.clone(),
                                after: act_node.label.clone(),
                            });
                        }
                        if base_node.value != act_node.value {
                            node_changes.push(A11yNodeChange {
                                stable_key: key.to_owned_key(),
                                field: "value".to_owned(),
                                before: base_node.value.clone().unwrap_or_default(),
                                after: act_node.value.clone().unwrap_or_default(),
                            });
                        }
                        if base_node.state.enabled != act_node.state.enabled {
                            node_changes.push(A11yNodeChange {
                                stable_key: key.to_owned_key(),
                                field: "enabled".to_owned(),
                                before: bool_str(base_node.state.enabled).to_owned(),
                                after: bool_str(act_node.state.enabled).to_owned(),
                            });
                        }
                        if base_node.state.focused != act_node.state.focused {
                            node_changes.push(A11yNodeChange {
                                stable_key: key.to_owned_key(),
                                field: "focused".to_owned(),
                                before: bool_str(base_node.state.focused).to_owned(),
                                after: bool_str(act_node.state.focused).to_owned(),
                            });
                        }

                        let shift = base_node.bounds.max_edge_shift(act_node.bounds);
                        if shift > config.max_layout_shift_px {
                            layout_shifts.push(LayoutShift {
                                stable_key: key.to_owned_key(),
                                label: act_node.label.clone(),
                                before: base_node.bounds,
                                after: act_node.bounds,
                                max_delta_px: shift,
                            });
                        } else if shift > 0.0 && shift <= config.jitter_tolerance_px {
                            jitter_shifts_tolerated = jitter_shifts_tolerated.saturating_add(1);
                        }
                    }
                    (None, None) => {}
                }
            }

            if added_keys.len() > 1 {
                added_keys.sort_unstable();
            }
            if removed_keys.len() > 1 {
                removed_keys.sort_unstable();
            }
            if node_changes.len() > 1 {
                // Stable sort preserves the intra-node field emission order
                // (`role`, `label`, `value`, `enabled`, `focused`).
                node_changes.sort_by(|a, b| a.stable_key.cmp(&b.stable_key));
            }
            if layout_shifts.len() > 1 {
                layout_shifts.sort_unstable_by(|a, b| a.stable_key.cmp(&b.stable_key));
            }
        }
    }

    // Standalone accessibility audits on actual tree
    let min_target = config.platform.min_touch_target_px();
    let mut touch_target_violations = Vec::new();
    let mut contrast_violations = Vec::new();
    let mut interactive_labels: Option<FastDupLabelTable<'_>> = None;
    let mut srgb_lut: Option<&'static [f64; 256]> = None;
    let mut contrast_cache = ContrastPairCache::new();

    for (node_idx, node) in actual.nodes.iter().enumerate() {
        if node.state.interactive && node.state.enabled {
            if node.bounds.width < min_target || node.bounds.height < min_target {
                touch_target_violations.push(TouchTargetViolation {
                    stable_key: node.stable_key(),
                    role: node.role.clone(),
                    label: node.label.clone(),
                    width: node.bounds.width,
                    height: node.bounds.height,
                    required_min_px: min_target,
                });
            }

            let trimmed_label = node.label.trim();
            if !trimmed_label.is_empty() {
                let table = interactive_labels.get_or_insert_with(|| {
                    FastDupLabelTable::with_expected_nodes(actual.nodes.len())
                });
                table.record(
                    node_idx,
                    node.role.as_str(),
                    trimmed_label,
                    node.element_token.as_str(),
                    &actual.nodes,
                );
            }
        }

        if let Some(contrast) = &node.contrast
            && let Some(ratio) = contrast_cache.get_or_compute(
                &contrast.foreground_hex,
                &contrast.background_hex,
                &mut srgb_lut,
            )
        {
            let required = if contrast.is_large_or_non_text {
                config.min_non_text_contrast
            } else {
                config.min_text_contrast
            };
            if ratio < required {
                contrast_violations.push(ContrastViolation {
                    stable_key: node.stable_key(),
                    label: node.label.clone(),
                    foreground_hex: contrast.foreground_hex.clone(),
                    background_hex: contrast.background_hex.clone(),
                    contrast_ratio: ratio,
                    required_ratio: required,
                });
            }
        }
    }

    let duplicate_label_violations =
        interactive_labels.map_or_else(Vec::new, FastDupLabelTable::into_violations);

    let passed = added_keys.is_empty()
        && removed_keys.is_empty()
        && node_changes.is_empty()
        && layout_shifts.is_empty()
        && touch_target_violations.is_empty()
        && contrast_violations.is_empty()
        && duplicate_label_violations.is_empty();

    A11yDiffReport {
        snapshot_id: actual.snapshot_id.clone(),
        node_count: actual.nodes.len(),
        added_nodes: added_keys.len(),
        removed_nodes: removed_keys.len(),
        changed_nodes: node_changes.len(),
        added_keys,
        removed_keys,
        node_changes,
        layout_shifts,
        jitter_shifts_tolerated,
        touch_target_violations,
        contrast_violations,
        duplicate_label_violations,
        passed,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        A11yAuditConfig, A11yNode, A11yRect, A11yState, A11yTree, ContrastSample,
        diff_and_audit_a11y,
    };
    use crate::cli::DriverKind;

    fn sample_button(token: &str, id: &str, label: &str, bounds: A11yRect) -> A11yNode {
        A11yNode {
            element_token: token.to_owned(),
            identifier: Some(id.to_owned()),
            role: "button".to_owned(),
            label: label.to_owned(),
            value: None,
            parent_token: None,
            depth: 1,
            bounds,
            state: A11yState {
                enabled: true,
                focused: false,
                interactive: true,
            },
            contrast: Some(ContrastSample {
                foreground_hex: "#FBF7F1".to_owned(),
                background_hex: "#2A1F2D".to_owned(),
                is_large_or_non_text: false,
            }),
        }
    }

    #[test]
    fn enforces_ios_44pt_and_android_48dp_touch_targets() {
        let tree = A11yTree {
            snapshot_id: "s00000001".to_owned(),
            platform: "ios".to_owned(),
            viewport_width: 390.0,
            viewport_height: 844.0,
            nodes: vec![sample_button(
                "s00000001:1",
                "approve_cta",
                "Hand Off to Wallet",
                A11yRect::new(20.0, 720.0, 200.0, 44.0),
            )],
        };

        let ios_rep =
            diff_and_audit_a11y(None, &tree, &A11yAuditConfig::for_platform(DriverKind::Ios));
        assert!(ios_rep.passed);

        let android_rep = diff_and_audit_a11y(
            None,
            &tree,
            &A11yAuditConfig::for_platform(DriverKind::Android),
        );
        assert!(!android_rep.passed);
        assert_eq!(android_rep.touch_target_violations.len(), 1);
    }

    #[test]
    fn detects_layout_shift_contrast_and_duplicate_labels() {
        let base = A11yTree {
            snapshot_id: "s00000001".to_owned(),
            platform: "linux".to_owned(),
            viewport_width: 800.0,
            viewport_height: 520.0,
            nodes: vec![sample_button(
                "s00000001:1",
                "sign_btn",
                "Hand Off",
                A11yRect::new(40.0, 400.0, 180.0, 36.0),
            )],
        };

        let mut shifted_btn = sample_button(
            "s00000002:1",
            "sign_btn",
            "Hand Off",
            A11yRect::new(56.0, 400.0, 180.0, 36.0),
        );
        shifted_btn.contrast = Some(ContrastSample {
            foreground_hex: "#999999".to_owned(),
            background_hex: "#AAAAAA".to_owned(),
            is_large_or_non_text: false,
        });
        let dup_btn = sample_button(
            "s00000002:2",
            "sign_btn_2",
            "Hand Off",
            A11yRect::new(260.0, 400.0, 180.0, 36.0),
        );

        let actual = A11yTree {
            snapshot_id: "s00000002".to_owned(),
            platform: "linux".to_owned(),
            viewport_width: 800.0,
            viewport_height: 520.0,
            nodes: vec![shifted_btn, dup_btn],
        };

        let rep = diff_and_audit_a11y(
            Some(&base),
            &actual,
            &A11yAuditConfig::for_platform(DriverKind::Linux),
        );
        assert!(!rep.passed);
        assert_eq!(rep.layout_shifts.len(), 1);
        assert_eq!(rep.contrast_violations.len(), 1);
        assert_eq!(rep.duplicate_label_violations.len(), 1);
        assert_eq!(rep.added_nodes, 1);
    }

    #[test]
    fn stack_hex_parser_and_srgb_lut_match_rgba_bit_for_bit() {
        let samples = [
            "#000000",
            "#FFFFFF",
            "#fbf7f1",
            "  #2A1f2D  ",
            "1a2B3c4D",
            "#1a2B3c4d",
            "#123",
            "#GGGGGG",
            "#1234567",
            "#1234567890",
            "",
            "#ééé",
        ];
        for raw in samples {
            assert_eq!(super::parse_hex_rgba_stack(raw), super::Rgba::from_hex(raw));
        }

        let lut = super::srgb_linear_lut();
        for c in 0_u8..=u8::MAX {
            let color = super::Rgba::rgb(c, 255 - c, c.wrapping_mul(37));
            assert_eq!(
                super::relative_luminance_lut(color, lut).to_bits(),
                color.relative_luminance().to_bits()
            );
            let bg = super::Rgba::rgb(255 - c, c, c.wrapping_mul(13));
            assert_eq!(
                super::contrast_ratio_lut(color, bg, lut).to_bits(),
                color.contrast_ratio(bg).to_bits()
            );
        }
    }

    #[test]
    fn ascii_ci_search_and_deterministic_diff_ordering_hold_parity() {
        let pairs = [
            ("Hand Off to Wallet", "hand off"),
            ("Hand Off to Wallet", "WALLET"),
            ("Hand Off to Wallet", ""),
            ("abc", "abcd"),
            ("Café · 42 USDC", "usdc"),
            ("Café · 42 USDC", "CAFÉ"),
            ("button", "BUTTON"),
            ("aaab", "aab"),
        ];
        for (hay, needle) in pairs {
            let expected = hay
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase());
            assert_eq!(super::contains_ascii_ci(hay, needle), expected);
        }

        // Verify deterministic ordering of multi-field changes, added/removed keys, since_diff,
        // and case-insensitive duplicate labels (including same-token non-duplicate edge case).
        let base_a = sample_button(
            "s1:1",
            "z_btn",
            "  Save ",
            A11yRect::new(0.0, 0.0, 60.0, 48.0),
        );
        let mut base_b = sample_button(
            "s1:2",
            "a_btn",
            "Cancel",
            A11yRect::new(0.0, 60.0, 60.0, 48.0),
        );
        base_b.identifier = None;
        let base_removed = sample_button(
            "s1:3",
            "old_btn",
            "Old",
            A11yRect::new(0.0, 120.0, 60.0, 48.0),
        );

        let mut act_a = base_a.clone();
        act_a.element_token = "s2:1".to_owned();
        act_a.label = "SAVE".to_owned();
        act_a.value = Some("armed".to_owned());
        act_a.state.focused = true;

        let mut act_dup = sample_button(
            "s2:4",
            "z_btn_dup",
            " save  ",
            A11yRect::new(0.0, 180.0, 60.0, 48.0),
        );
        act_dup.role = "button".to_owned();
        // Same token repeated should NOT count as a second distinct occurrence
        let act_same_tok = sample_button(
            "s2:2",
            "unique_btn",
            "OnlyOnce",
            A11yRect::new(0.0, 240.0, 60.0, 48.0),
        );

        let base = A11yTree {
            snapshot_id: "s1".to_owned(),
            platform: "linux".to_owned(),
            viewport_width: 800.0,
            viewport_height: 600.0,
            nodes: vec![base_a, base_b, base_removed],
        };
        let actual = A11yTree {
            snapshot_id: "s2".to_owned(),
            platform: "linux".to_owned(),
            viewport_width: 800.0,
            viewport_height: 600.0,
            nodes: vec![act_dup, act_same_tok.clone(), act_same_tok, act_a],
        };

        let rep = diff_and_audit_a11y(
            Some(&base),
            &actual,
            &A11yAuditConfig::for_platform(DriverKind::Linux),
        );
        assert_eq!(rep.added_keys, vec!["id:unique_btn", "id:z_btn_dup"]);
        assert_eq!(rep.removed_keys, vec!["button::Cancel", "id:old_btn"]);
        let fields: Vec<&str> = rep.node_changes.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(fields, vec!["label", "value", "focused"]);
        assert_eq!(rep.duplicate_label_violations.len(), 1);
        assert_eq!(
            rep.duplicate_label_violations.first().map(|v| (
                v.role.as_str(),
                v.label.as_str(),
                v.occurrences
            )),
            Some(("button", "save", 2))
        );

        let since = actual.since_diff(&base);
        let since_keys: Vec<(super::SinceDiffOp, &str)> = since
            .iter()
            .map(|r| (r.op, r.stable_key.as_str()))
            .collect();
        assert_eq!(
            since_keys,
            vec![
                (super::SinceDiffOp::Added, "id:unique_btn"),
                (super::SinceDiffOp::Changed, "id:z_btn"),
                (super::SinceDiffOp::Added, "id:z_btn_dup"),
                (super::SinceDiffOp::Removed, "button::Cancel"),
                (super::SinceDiffOp::Removed, "id:old_btn"),
            ]
        );
    }

    #[test]
    fn swar_ascii_lower_boundary_hash_and_table_growth_hold_exact_parity() {
        // Exhaustive check of swar_ascii_lower across all 256 byte values in every lane.
        for base_b in 0_u8..=u8::MAX {
            let input: [u8; 8] = std::array::from_fn(|lane| {
                base_b.wrapping_add(u8::try_from(lane * 31).unwrap_or(0))
            });
            let expected: [u8; 8] = std::array::from_fn(|lane| {
                base_b
                    .wrapping_add(u8::try_from(lane * 31).unwrap_or(0))
                    .to_ascii_lowercase()
            });
            let got = super::swar_ascii_lower(u64::from_le_bytes(input)).to_le_bytes();
            assert_eq!(
                got, expected,
                "swar_ascii_lower mismatch at base_b={base_b}"
            );
        }

        // Cross-variant StableKeyRef hashing must agree whenever concatenated keys agree.
        let k_id = super::StableKeyRef::Id("a::b::longer_payload_0123456789");
        let k_rl = super::StableKeyRef::RoleLabel {
            role: "id:a",
            label: "b::longer_payload_0123456789",
        };
        assert_eq!(k_id, k_rl);
        assert_eq!(super::hash_stable_key(k_id), super::hash_stable_key(k_rl));

        // 100% interactive 40-node tree forces FastDupLabelTable::grow() + 3-way duplicate label.
        let mut nodes = Vec::with_capacity(40);
        for i in 0..40 {
            let label = if i % 15 == 0 {
                if i == 0 {
                    "Confirm".to_owned()
                } else {
                    "  CONFIRM  ".to_owned()
                }
            } else {
                format!("Action {i}")
            };
            nodes.push(sample_button(
                &format!("s9:{i}"),
                &format!("act_{i}"),
                &label,
                A11yRect::new(0.0, f64::from(i) * 50.0, 120.0, 48.0),
            ));
        }
        let tree = A11yTree {
            snapshot_id: "s9".to_owned(),
            platform: "ios".to_owned(),
            viewport_width: 393.0,
            viewport_height: 852.0,
            nodes,
        };
        let cfg = A11yAuditConfig::for_platform(DriverKind::Ios);
        let rep = diff_and_audit_a11y(Some(&tree), &tree, &cfg);
        assert_eq!(rep.added_nodes, 0);
        assert_eq!(rep.removed_nodes, 0);
        assert_eq!(rep.changed_nodes, 0);
        assert_eq!(tree.since_diff(&tree).len(), 0);
        assert_eq!(rep.duplicate_label_violations.len(), 1);
        assert_eq!(
            rep.duplicate_label_violations.first().map(|v| (
                v.role.as_str(),
                v.label.as_str(),
                v.occurrences
            )),
            Some(("button", "confirm", 3))
        );

        // Negative max_layout_shift_px must bypass aligned-identical fast path and report shift.
        let mut neg_cfg = cfg;
        neg_cfg.max_layout_shift_px = -0.5;
        let neg_rep = diff_and_audit_a11y(Some(&tree), &tree, &neg_cfg);
        assert_eq!(neg_rep.layout_shifts.len(), 40);
    }
}
