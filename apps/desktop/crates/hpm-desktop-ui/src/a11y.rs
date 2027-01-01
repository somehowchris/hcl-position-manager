//! Canonical Accessibility Tree & AccessKit Bridge (`ADR-031 §5`, `SPEC-16 §7.2`, `SPEC-18 §3.2`).
//!
//! Emits two synchronized semantic artifacts for every desktop window / headless capture:
//! 1. **Native [`accesskit::TreeUpdate`]** (backing Linux `AT-SPI2` via `accesskit_unix` and
//!    Windows `UIA` via `accesskit_windows`) with `author_id` set to `hpm.<surface>.<element>`.
//! 2. **Harness [`A11yTree`]** matching `tools/native-harness/src/a11y.rs` 1:1 so
//!    `hpm-native-harness diff --baseline-a11y ... --actual-a11y ...` can audit structural diff,
//!    layout shifts, WCAG 2.2 luminance contrast, duplicate interactive labels, and the `24px`
//!    desktop minimum hit-target floor (`WCAG 2.2 SC 2.5.8`) directly against real desktop runs.

use accesskit::{
    Action, ActionData, ActionRequest, Live, Node, NodeId, Rect, Role, TreeId, TreeInfo, TreeUpdate,
};
use serde::{Deserialize, Serialize};

/// Permitted top-level surfaces in the canonical `hpm.<surface>.<element>[.<id>]` taxonomy
/// (`ADR-031 §5`, `SPEC-16 §7.2`).
pub const CANONICAL_SURFACES: [&str; 13] = [
    "shell", "review", "railmap", "strata", "fleet", "history", "score", "sentinel", "saga",
    "signing", "island", "widget", "watch",
];

/// Minimum desktop interactive hit-target extent in logical pixels (`WCAG 2.2 SC 2.5.8`).
pub const DESKTOP_MIN_HIT_TARGET_PX: f64 = 24.0;

/// Validate that an identifier matches the canonical `hpm.<surface>.<element>[.<id>]` grammar
/// (`SPEC-16 §7.2`, strictly lowercase kebab-case segments).
#[must_use]
pub fn is_valid_canonical_id(id: &str) -> bool {
    let mut parts = id.split('.');
    let Some(prefix) = parts.next() else {
        return false;
    };
    if prefix != "hpm" {
        return false;
    }
    let Some(surface) = parts.next() else {
        return false;
    };
    if !CANONICAL_SURFACES.contains(&surface) {
        return false;
    }
    let Some(element) = parts.next() else {
        return false;
    };
    if !is_kebab_segment(element) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(item_id) => parts.next().is_none() && is_kebab_or_id_segment(item_id),
    }
}

fn is_kebab_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('-')
        && !seg.ends_with('-')
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_kebab_or_id_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Logical bounding rectangle aligned with `tools/native-harness/src/a11y.rs::A11yRect`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct A11yRect {
    /// Left X coordinate in logical px.
    pub x: f64,
    /// Top Y coordinate in logical px.
    pub y: f64,
    /// Width in logical px.
    pub width: f64,
    /// Height in logical px.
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

    /// Convert to an [`accesskit::Rect`].
    #[must_use]
    pub fn to_accesskit(self) -> Rect {
        Rect {
            x0: self.x,
            y0: self.y,
            x1: self.x + self.width,
            y1: self.y + self.height,
        }
    }
}

/// Interactive and focus state aligned with `tools/native-harness/src/a11y.rs::A11yState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yState {
    /// Whether the control is enabled for interaction.
    pub enabled: bool,
    /// Whether the control currently owns keyboard focus.
    pub focused: bool,
    /// Whether the node is an interactive hit target.
    pub interactive: bool,
}

/// Optional WCAG 2.2 luminance contrast sample (`#RRGGBB` hex pair).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContrastSample {
    /// Foreground color (`#RRGGBB`).
    pub foreground_hex: String,
    /// Background color (`#RRGGBB`).
    pub background_hex: String,
    /// True for large text (`>= 18pt` / `14pt` bold) or non-text UI glyphs (`>= 3.0:1`).
    pub is_large_or_non_text: bool,
}

/// Semantic ARIA/AccessKit live-region politeness hint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveRegion {
    /// No live announcement.
    #[default]
    Off,
    /// Announce when idle (TTL warnings, freshness pin updates).
    Polite,
    /// Announce immediately (Garnet Hazard Slab, Sentinel critical alert).
    Assertive,
}

/// Single accessibility node compatible with `tools/native-harness` AND AccessKit export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A11yNode {
    /// Snapshot-bound token `<snapshot_id>:N` (e.g. `"s00000001:4"`).
    pub element_token: String,
    /// Canonical `hpm.<surface>.<element>[.<id>]` identifier.
    pub identifier: Option<String>,
    /// Semantic role string (`window`, `navigation`, `toolbar`, `region`, `alert`, `heading`,
    /// `button`, `text_input`, `progress_indicator`, `grid`, `treegrid`, `row`, `static_text`,
    /// `dialog`, `status`, `list`, `image`).
    pub role: String,
    /// Accessible name read by Orca / NVDA / Narrator.
    pub label: String,
    /// Optional current value (formatted amount, TTL countdown, progress fraction).
    pub value: Option<String>,
    /// Parent element token (`None` for the root window node).
    pub parent_token: Option<String>,
    /// Nesting depth (`0` for root).
    pub depth: u32,
    /// Logical bounding rectangle.
    pub bounds: A11yRect,
    /// Interaction & focus flags.
    pub state: A11yState,
    /// Optional foreground/background hex pair for WCAG 2.2 contrast validation.
    pub contrast: Option<ContrastSample>,
    /// Optional description / disabled-lock recovery hint (omitted from harness JSON when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional live-region politeness hint.
    #[serde(default, skip_serializing_if = "is_live_off")]
    pub live: LiveRegion,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires taking &T"
)]
fn is_live_off(live: &LiveRegion) -> bool {
    *live == LiveRegion::Off
}

/// Complete accessibility snapshot compatible with `tools/native-harness/src/a11y.rs::A11yTree`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A11yTree {
    /// Monotonic snapshot identifier (`"s00000001"`).
    pub snapshot_id: String,
    /// Platform label (`"linux-desktop"` or `"windows-desktop"`).
    pub platform: String,
    /// Logical viewport width in px.
    pub viewport_width: f64,
    /// Logical viewport height in px.
    pub viewport_height: f64,
    /// Ordered accessibility elements in depth-first traversal order.
    pub nodes: Vec<A11yNode>,
}

/// Parameters for inserting a child semantic node into [`A11yTreeBuilder`].
#[derive(Debug, Clone)]
pub struct A11yNodeSpec {
    /// Canonical `hpm.<surface>.<element>[.<id>]` identifier.
    pub identifier: String,
    /// Semantic role string.
    pub role: &'static str,
    /// Accessible label.
    pub label: String,
    /// Current exposed value.
    pub value: Option<String>,
    /// Optional hint / lock recovery sentence.
    pub description: Option<String>,
    /// Logical frame bounds.
    pub bounds: A11yRect,
    /// Whether the node is enabled.
    pub enabled: bool,
    /// Whether the node currently owns focus.
    pub focused: bool,
    /// Whether the node is interactive (subject to `>= 24px` desktop hit-target floor).
    pub interactive: bool,
    /// Optional contrast sample (`#RRGGBB` fg/bg).
    pub contrast: Option<ContrastSample>,
    /// Live-region politeness.
    pub live: LiveRegion,
}

/// Deterministic depth-first builder emitting both [`A11yTree`] and [`accesskit::TreeUpdate`].
#[derive(Debug, Clone)]
pub struct A11yTreeBuilder {
    snapshot_id: String,
    platform: String,
    viewport_width: f64,
    viewport_height: f64,
    nodes: Vec<A11yNode>,
    children_map: Vec<Vec<NodeId>>,
    focused_index: Option<usize>,
}

/// Format `<snapshot_id>:<idx>` into an exact-capacity `String` without `core::fmt` overhead.
fn format_element_token(snapshot_id: &str, idx: usize) -> String {
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    let mut rem = idx;
    loop {
        let digit = u8::try_from(rem % 10).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        rem /= 10;
        if rem == 0 {
            break;
        }
    }
    let num_slice = digits.get(pos..).unwrap_or(&[]);
    let mut out = String::with_capacity(
        snapshot_id
            .len()
            .saturating_add(1)
            .saturating_add(num_slice.len()),
    );
    out.push_str(snapshot_id);
    out.push(':');
    if let Ok(num_str) = core::str::from_utf8(num_slice) {
        out.push_str(num_str);
    }
    out
}

impl A11yTreeBuilder {
    /// Initialize a builder with a root `window` node at token `<snapshot_id>:0`.
    #[must_use]
    pub fn new(
        snapshot_id: impl Into<String>,
        platform: impl Into<String>,
        window_title: impl Into<String>,
        viewport_width: f64,
        viewport_height: f64,
    ) -> Self {
        let snapshot_id = snapshot_id.into();
        let root = A11yNode {
            element_token: format!("{snapshot_id}:0"),
            identifier: Some("hpm.shell.window".to_owned()),
            role: "window".to_owned(),
            label: window_title.into(),
            value: None,
            parent_token: None,
            depth: 0,
            bounds: A11yRect::new(0.0, 0.0, viewport_width, viewport_height),
            state: A11yState {
                enabled: true,
                focused: false,
                interactive: false,
            },
            contrast: None,
            description: None,
            live: LiveRegion::Off,
        };
        Self {
            snapshot_id,
            platform: platform.into(),
            viewport_width,
            viewport_height,
            nodes: vec![root],
            children_map: vec![Vec::new()],
            focused_index: None,
        }
    }

    /// Return the index handle of the root window node (`0`).
    #[must_use]
    pub const fn root(&self) -> usize {
        0
    }

    /// Append a semantic child node under `parent_idx` and return its handle.
    pub fn push(&mut self, parent_idx: usize, spec: A11yNodeSpec) -> usize {
        let idx = self.nodes.len();
        let safe_parent = if parent_idx < self.nodes.len() {
            parent_idx
        } else {
            0
        };
        let parent_depth = self.nodes.get(safe_parent).map_or(0, |n| n.depth);
        let parent_token = self.nodes.get(safe_parent).map(|n| n.element_token.clone());

        if spec.focused {
            if let Some(prev_idx) = self.focused_index
                && let Some(prev) = self.nodes.get_mut(prev_idx)
            {
                prev.state.focused = false;
            }
            self.focused_index = Some(idx);
        }

        let node = A11yNode {
            element_token: format_element_token(&self.snapshot_id, idx),
            identifier: Some(spec.identifier),
            role: spec.role.to_owned(),
            label: spec.label,
            value: spec.value,
            parent_token,
            depth: parent_depth.saturating_add(1),
            bounds: spec.bounds,
            state: A11yState {
                enabled: spec.enabled,
                focused: spec.focused,
                interactive: spec.interactive,
            },
            contrast: spec.contrast,
            description: spec.description,
            live: spec.live,
        };
        self.nodes.push(node);
        self.children_map.push(Vec::new());
        if let Some(children) = self.children_map.get_mut(safe_parent) {
            children.push(node_id_for(idx));
        }
        idx
    }

    /// Consume the builder and return both the harness [`A11yTree`] and the native
    /// [`accesskit::TreeUpdate`] (AT-SPI2 / Windows UIA representation).
    #[must_use]
    pub fn finish(mut self) -> (A11yTree, TreeUpdate) {
        let mut ak_nodes = Vec::with_capacity(self.nodes.len());
        for (idx, n) in self.nodes.iter().enumerate() {
            let mut ak = Node::new(map_role(&n.role));
            ak.set_label(n.label.as_str());
            if let Some(id) = &n.identifier {
                ak.set_author_id(id.as_str());
            }
            if let Some(val) = &n.value {
                ak.set_value(val.as_str());
            }
            if let Some(desc) = &n.description {
                ak.set_description(desc.as_str());
            }
            if !n.state.enabled {
                ak.set_disabled();
            } else if n.state.interactive {
                ak.add_action(Action::Focus);
                ak.add_action(Action::ScrollIntoView);
                match n.role.as_str() {
                    "text_input" | "multiline_text_input" => {
                        ak.add_action(Action::Click);
                        ak.add_action(Action::SetValue);
                    }
                    "row" => {
                        ak.add_action(Action::Click);
                        ak.add_action(Action::Expand);
                        ak.add_action(Action::Collapse);
                    }
                    _ => {
                        ak.add_action(Action::Click);
                    }
                }
            }
            if matches!(n.role.as_str(), "treegrid" | "grid") {
                ak.add_action(Action::ScrollUp);
                ak.add_action(Action::ScrollDown);
            }
            ak.set_bounds(n.bounds.to_accesskit());
            match n.live {
                LiveRegion::Off => {}
                LiveRegion::Polite => ak.set_live(Live::Polite),
                LiveRegion::Assertive => ak.set_live(Live::Assertive),
            }
            if let Some(kids) = self.children_map.get_mut(idx)
                && !kids.is_empty()
            {
                ak.set_children(std::mem::take(kids));
            }
            ak_nodes.push((node_id_for(idx), ak));
        }

        let tree_update = TreeUpdate {
            nodes: ak_nodes,
            tree: Some(TreeInfo::new(node_id_for(0))),
            tree_id: TreeId::ROOT,
            focus: node_id_for(self.focused_index.unwrap_or(0)),
        };

        let harness_tree = A11yTree {
            snapshot_id: self.snapshot_id,
            platform: self.platform,
            viewport_width: self.viewport_width,
            viewport_height: self.viewport_height,
            nodes: self.nodes,
        };

        (harness_tree, tree_update)
    }
}

fn node_id_for(index: usize) -> NodeId {
    let raw = u64::try_from(index).unwrap_or(u64::MAX - 1);
    NodeId(raw.saturating_add(1))
}

fn map_role(role: &str) -> Role {
    match role {
        "window" => Role::Window,
        "navigation" => Role::Navigation,
        "toolbar" => Role::Toolbar,
        "alert" => Role::Alert,
        "heading" => Role::Heading,
        "button" => Role::Button,
        "text_input" => Role::TextInput,
        "multiline_text_input" => Role::MultilineTextInput,
        "progress_indicator" => Role::ProgressIndicator,
        "grid" => Role::Grid,
        "treegrid" => Role::TreeGrid,
        "row" => Role::Row,
        "static_text" => Role::Label,
        "dialog" => Role::Dialog,
        "status" => Role::Status,
        "list" => Role::List,
        "image" => Role::Image,
        "tab" => Role::Tab,
        "tablist" => Role::TabList,
        _ => Role::Region,
    }
}

/// Platform label string matching `.github/workflows/native-apps.yml`.
#[must_use]
pub const fn current_platform_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows-desktop"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "linux-desktop"
    }
}

/// Decoded assistive-technology action targeting a canonical `hpm.<surface>.<element>` ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedA11yAction {
    /// Activate or press an interactive control (`Action::Click`).
    Click {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
    /// Move keyboard/AT focus to an interactive control (`Action::Focus`).
    Focus {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
    /// Replace text value on a text input (`Action::SetValue`).
    SetValue {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
        /// Replacement string supplied by assistive technology.
        value: String,
    },
    /// Expand a collapsible row or disclosure control (`Action::Expand`).
    Expand {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
    /// Collapse an expanded row or disclosure control (`Action::Collapse`).
    Collapse {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
    /// Scroll a virtualized/windowed container backward (`Action::ScrollUp`).
    ScrollUp {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
    /// Scroll a virtualized/windowed container forward (`Action::ScrollDown`).
    ScrollDown {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
    /// Scroll a target element into the active accessible viewport window (`Action::ScrollIntoView`).
    ScrollIntoView {
        /// Canonical `hpm.*` author identifier.
        author_id: String,
    },
}

/// Byte span `[start, end)` inside [`AccessKitBridge::author_arena`]; `start == usize::MAX`
/// represents `None` so empty strings (`Some("")`) remain distinct from missing identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthorSpan {
    start: usize,
    end: usize,
}

impl AuthorSpan {
    const NONE: Self = Self {
        start: usize::MAX,
        end: 0,
    };

    const fn is_present(self) -> bool {
        self.start != usize::MAX
    }
}

/// Fast deterministic 8-byte-chunked `FxHash` for canonical `hpm.*` author IDs.
#[inline]
fn hash_author_id(id: &str) -> u32 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::try_from(id.len()).unwrap_or(0);
    let (chunks, tail) = id.as_bytes().as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_le_bytes(chunk);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
    }
    if !tail.is_empty() {
        let mut buf = [0u8; 8];
        if let Some(dst) = buf.get_mut(..tail.len()) {
            dst.copy_from_slice(tail);
        }
        let word = u64::from_le_bytes(buf);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    let [b0, b1, b2, b3, ..] = h.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// Live AccessKit tree synchronizer & action router (`P0-09`, `SPEC-16 §7.2`).
///
/// Tracks the latest synchronized [`TreeUpdate`] emitted from `AppCore` view-model revisions,
/// maps `accesskit::NodeId` <-> canonical `hpm.*` author IDs, and translates incoming
/// [`accesskit::ActionRequest`] events into deterministic [`ResolvedA11yAction`] values.
#[derive(Debug, Clone, Default)]
pub struct AccessKitBridge {
    revision: u64,
    latest_update: Option<TreeUpdate>,
    author_arena: String,
    author_spans: Vec<AuthorSpan>,
    /// Power-of-two open-addressed table of `(hash32, idx_plus_1)` (`idx_plus_1 == 0` is empty).
    author_index: Vec<(u32, u32)>,
    focused_index: Option<usize>,
}

impl AccessKitBridge {
    /// Create an empty live AccessKit bridge awaiting its first tree sync.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            revision: 0,
            latest_update: None,
            author_arena: String::new(),
            author_spans: Vec::new(),
            author_index: Vec::new(),
            focused_index: None,
        }
    }

    #[inline]
    fn author_str_at(&self, idx: usize) -> Option<&str> {
        let span = self.author_spans.get(idx).copied()?;
        if !span.is_present() {
            return None;
        }
        self.author_arena.get(span.start..span.end)
    }

    /// Synchronize the live bridge with the latest [`A11yTree`] and [`TreeUpdate`].
    pub fn sync_tree(&mut self, tree: &A11yTree, update: TreeUpdate) {
        let mut total_bytes: usize = 0;
        let mut id_count: usize = 0;
        for node in &tree.nodes {
            if let Some(id) = &node.identifier {
                total_bytes = total_bytes.saturating_add(id.len());
                id_count = id_count.saturating_add(1);
            }
        }

        self.author_arena.clear();
        if self.author_arena.capacity() < total_bytes {
            self.author_arena.reserve(total_bytes);
        }
        self.author_spans.clear();
        if self.author_spans.capacity() < tree.nodes.len() {
            self.author_spans.reserve(tree.nodes.len());
        }
        self.focused_index = None;

        if id_count == 0 {
            self.author_index.clear();
            self.author_spans.resize(tree.nodes.len(), AuthorSpan::NONE);
            self.latest_update = Some(update);
            self.revision = self.revision.saturating_add(1);
            return;
        }

        // `id_count <= tree.nodes.len() <= isize::MAX / size_of::<A11yNode>()`, so `id_count * 2`
        // always has an exact next power of two without overflow.
        let target_slots = id_count
            .saturating_mul(2)
            .max(16)
            .checked_next_power_of_two()
            .unwrap_or(16);
        if self.author_index.len() == target_slots {
            self.author_index.fill((0, 0));
        } else {
            self.author_index.clear();
            self.author_index.resize(target_slots, (0, 0));
        }
        let mask = target_slots.saturating_sub(1);

        for (idx, node) in tree.nodes.iter().enumerate() {
            if let Some(id) = &node.identifier {
                let start = self.author_arena.len();
                self.author_arena.push_str(id);
                let end = self.author_arena.len();
                self.author_spans.push(AuthorSpan { start, end });
                if node.state.focused {
                    self.focused_index = Some(idx);
                }
                if let Ok(idx_plus_1) = u32::try_from(idx.saturating_add(1)) {
                    let hash = hash_author_id(id);
                    let base = usize::try_from(hash).unwrap_or(0);
                    for step in 0..target_slots {
                        let slot = base.wrapping_add(step) & mask;
                        let Some(&(slot_hash, existing)) = self.author_index.get(slot) else {
                            break;
                        };
                        if existing == 0 {
                            if let Some(entry) = self.author_index.get_mut(slot) {
                                *entry = (hash, idx_plus_1);
                            }
                            break;
                        }
                        if slot_hash == hash {
                            let existing_idx =
                                usize::try_from(existing.saturating_sub(1)).unwrap_or(usize::MAX);
                            let matches = self
                                .author_spans
                                .get(existing_idx)
                                .copied()
                                .filter(|s| s.is_present())
                                .and_then(|s| self.author_arena.get(s.start..s.end))
                                == Some(id.as_str());
                            if matches {
                                // Last-wins semantics matching BTreeMap::insert for duplicate IDs.
                                if let Some(entry) = self.author_index.get_mut(slot) {
                                    entry.1 = idx_plus_1;
                                }
                                break;
                            }
                        }
                    }
                }
            } else {
                self.author_spans.push(AuthorSpan::NONE);
            }
        }
        self.latest_update = Some(update);
        self.revision = self.revision.saturating_add(1);
    }

    /// Incrementally update a single node's value in-place by canonical `hpm.*` author ID
    /// without rebuilding the full [`A11yTree`] or index tables (`O(1)` lookup, `O(1)` patch).
    pub fn update_value_for_author(&mut self, author_id: &str, value: String) -> bool {
        let Some(nid) = self.node_id_for_author(author_id) else {
            return false;
        };
        let Some(idx) = usize::try_from(nid.0.saturating_sub(1)).ok() else {
            return false;
        };
        let Some(update) = self.latest_update.as_mut() else {
            return false;
        };
        let Some((entry_id, node)) = update.nodes.get_mut(idx) else {
            return false;
        };
        if *entry_id != nid {
            return false;
        }
        node.set_value(value);
        true
    }

    /// Publish one changed value only if the previous value and author ID
    /// identify a unique node. A caller can rebuild the tree on any mismatch.
    /// Unlike a clock tick, this is one new frame for the live adapter.
    pub fn publish_unique_value(&mut self, author_id: &str, previous: &str, value: String) -> bool {
        let Some(update) = self.latest_update.as_mut() else {
            return false;
        };
        // Sanitizing different position IDs can produce identical author IDs.
        // The ordinary last-wins lookup cannot distinguish those nodes.
        let mut matches = update
            .nodes
            .iter_mut()
            .filter(|(_, node)| node.author_id() == Some(author_id));
        let Some((_, node)) = matches.next() else {
            return false;
        };
        if matches.next().is_some() || node.value() != Some(previous) {
            return false;
        }
        node.set_value(value);
        self.revision = self.revision.saturating_add(1);
        true
    }

    /// Monotonic count of synchronized [`TreeUpdate`] frames.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Borrow the latest synchronized [`TreeUpdate`].
    #[must_use]
    pub const fn latest_update(&self) -> Option<&TreeUpdate> {
        self.latest_update.as_ref()
    }

    /// Currently focused canonical `hpm.*` author ID, if any.
    #[must_use]
    pub fn focused_author_id(&self) -> Option<&str> {
        self.focused_index.and_then(|idx| self.author_str_at(idx))
    }

    /// Look up the canonical `hpm.*` author ID for an AccessKit [`NodeId`].
    #[must_use]
    pub fn author_id_for(&self, id: NodeId) -> Option<&str> {
        let idx = usize::try_from(id.0.checked_sub(1)?).ok()?;
        self.author_str_at(idx)
    }

    /// Look up the current AccessKit [`NodeId`] for a canonical `hpm.*` author ID.
    #[must_use]
    pub fn node_id_for_author(&self, author_id: &str) -> Option<NodeId> {
        let table_len = self.author_index.len();
        if table_len == 0 {
            return None;
        }
        let mask = table_len.saturating_sub(1);
        let hash = hash_author_id(author_id);
        let base = usize::try_from(hash).unwrap_or(0);
        for step in 0..table_len {
            let slot = base.wrapping_add(step) & mask;
            let &(slot_hash, idx_plus_1) = self.author_index.get(slot)?;
            if idx_plus_1 == 0 {
                return None;
            }
            if slot_hash == hash {
                let idx = usize::try_from(idx_plus_1.saturating_sub(1)).ok()?;
                if self.author_str_at(idx) == Some(author_id) {
                    return Some(node_id_for(idx));
                }
            }
        }
        None
    }

    /// Resolve an incoming [`ActionRequest`] into a typed [`ResolvedA11yAction`].
    #[must_use]
    pub fn resolve_action(&self, req: &ActionRequest) -> Option<ResolvedA11yAction> {
        let author_id = self.author_id_for(req.target_node)?.to_owned();
        match req.action {
            Action::Click => Some(ResolvedA11yAction::Click { author_id }),
            Action::Focus => Some(ResolvedA11yAction::Focus { author_id }),
            Action::SetValue => match req.data.as_ref() {
                Some(ActionData::Value(val)) => Some(ResolvedA11yAction::SetValue {
                    author_id,
                    value: val.to_string(),
                }),
                _ => None,
            },
            Action::Expand => Some(ResolvedA11yAction::Expand { author_id }),
            Action::Collapse => Some(ResolvedA11yAction::Collapse { author_id }),
            Action::ScrollUp => Some(ResolvedA11yAction::ScrollUp { author_id }),
            Action::ScrollDown => Some(ResolvedA11yAction::ScrollDown { author_id }),
            Action::ScrollIntoView => Some(ResolvedA11yAction::ScrollIntoView { author_id }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        A11yNodeSpec, A11yRect, A11yTreeBuilder, AccessKitBridge, LiveRegion, node_id_for,
    };

    fn make_spec(id: &str, focused: bool) -> A11yNodeSpec {
        A11yNodeSpec {
            identifier: id.to_owned(),
            role: "row",
            label: id.to_owned(),
            value: None,
            description: None,
            bounds: A11yRect::new(0.0, 0.0, 120.0, 32.0),
            enabled: true,
            focused,
            interactive: true,
            contrast: None,
            live: LiveRegion::Off,
        }
    }

    #[test]
    fn publishing_a_value_requires_a_unique_node_and_a_matching_old_value() {
        let mut bridge = AccessKitBridge::new();
        let id = "hpm.fleet.row.deposit";
        for count in [1, 2] {
            let mut builder = A11yTreeBuilder::new("live", "linux-desktop", "Fleet", 1280.0, 800.0);
            let root = builder.root();
            for _ in 0..count {
                let mut spec = make_spec(id, true);
                spec.value = Some("old".into());
                builder.push(root, spec);
            }
            let (tree, update) = builder.finish();
            bridge.sync_tree(&tree, update.clone());
            let rev = bridge.revision();
            assert!(!bridge.publish_unique_value(id, "stale", "new".into()));
            assert!(!bridge.publish_unique_value("missing", "old", "new".into()));
            assert_eq!(bridge.latest_update(), Some(&update));
            assert_eq!(bridge.revision(), rev);
            assert_eq!(
                bridge.publish_unique_value(id, "old", "new".into()),
                count == 1
            );
            assert_eq!(bridge.revision(), rev + u64::from(count == 1));
            if count == 2 {
                assert_eq!(bridge.latest_update(), Some(&update));
            }
        }
    }

    #[test]
    fn o1_focus_clear_keeps_single_focused_node_and_bridge_parity() {
        // 1. No focused child defaults AccessKit focus to root window node (NodeId(1)).
        let mut b_none = A11yTreeBuilder::new("s0", "linux-desktop", "Glacier", 1280.0, 800.0);
        let r0 = b_none.root();
        b_none.push(r0, make_spec("hpm.strata.row.a", false));
        let (tree0, update0) = b_none.finish();
        assert_eq!(update0.focus, node_id_for(0));
        assert!(tree0.nodes.iter().all(|n| !n.state.focused));

        let mut bridge = AccessKitBridge::new();
        bridge.sync_tree(&tree0, update0);
        assert_eq!(bridge.focused_author_id(), None);
        assert_eq!(
            bridge.author_id_for(node_id_for(1)),
            Some("hpm.strata.row.a")
        );
        assert_eq!(
            bridge.node_id_for_author("hpm.strata.row.a"),
            Some(node_id_for(1))
        );

        // 2. Repeated focused pushes clear ONLY the previous focused index in O(1).
        let mut b = A11yTreeBuilder::new("s1", "linux-desktop", "Glacier", 1280.0, 800.0);
        let root = b.root();
        let mut last_focused_idx = 0;
        for i in 0..200_usize {
            let focus = i % 7 == 0;
            let idx = b.push(root, make_spec(&format!("hpm.strata.row.n{i}"), focus));
            if focus {
                last_focused_idx = idx;
            }
        }
        let (tree, update) = b.finish();
        let focused_indices: Vec<usize> = tree
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.state.focused.then_some(i))
            .collect();
        assert_eq!(focused_indices, vec![last_focused_idx]);
        assert_eq!(update.focus, node_id_for(last_focused_idx));

        bridge.sync_tree(&tree, update);
        assert_eq!(
            bridge.focused_author_id(),
            tree.nodes
                .get(last_focused_idx)
                .and_then(|n| n.identifier.as_deref())
        );
        assert_eq!(
            bridge.author_id_for(node_id_for(last_focused_idx)),
            bridge.focused_author_id()
        );
        assert_eq!(bridge.author_id_for(accesskit::NodeId(0)), None);
        assert_eq!(bridge.author_id_for(node_id_for(999)), None);

        // 3. ScrollUp / ScrollDown / ScrollIntoView resolve cleanly to ResolvedA11yAction.
        let target = node_id_for(1);
        assert_eq!(
            bridge.resolve_action(&accesskit::ActionRequest {
                action: accesskit::Action::ScrollDown,
                target_tree: accesskit::TreeId::ROOT,
                target_node: target,
                data: None,
            }),
            Some(super::ResolvedA11yAction::ScrollDown {
                author_id: "hpm.strata.row.n0".to_owned(),
            })
        );
        assert_eq!(
            bridge.resolve_action(&accesskit::ActionRequest {
                action: accesskit::Action::ScrollUp,
                target_tree: accesskit::TreeId::ROOT,
                target_node: target,
                data: None,
            }),
            Some(super::ResolvedA11yAction::ScrollUp {
                author_id: "hpm.strata.row.n0".to_owned(),
            })
        );
        assert_eq!(
            bridge.resolve_action(&accesskit::ActionRequest {
                action: accesskit::Action::ScrollIntoView,
                target_tree: accesskit::TreeId::ROOT,
                target_node: target,
                data: None,
            }),
            Some(super::ResolvedA11yAction::ScrollIntoView {
                author_id: "hpm.strata.row.n0".to_owned(),
            })
        );
    }

    #[test]
    fn format_element_token_matches_std_fmt_across_boundaries() {
        for idx in [0_usize, 1, 9, 10, 99, 100, 9_999, 1_000_000, usize::MAX] {
            assert_eq!(
                super::format_element_token("live00000042", idx),
                format!("live00000042:{idx}")
            );
            assert_eq!(super::format_element_token("", idx), format!(":{idx}"));
        }
    }

    #[test]
    fn flat_arena_bridge_preserves_duplicates_empty_none_focus_and_resize_parity() {
        let mut b = A11yTreeBuilder::new("s2", "linux-desktop", "Glacier", 1440.0, 900.0);
        let root = b.root();
        let i_empty = b.push(root, make_spec("", false));
        let i_none = b.push(root, make_spec("hpm.strata.row.drop", true));
        let i_dup_first = b.push(root, make_spec("hpm.strata.row.dup", false));
        let i_8byte = b.push(root, make_spec("12345678", true));
        let i_16byte = b.push(root, make_spec("1234567890123456", false));
        let i_long = b.push(
            root,
            make_spec(
                "hpm.strata.row.very_long_canonical_identifier_spanning_multiple_eight_byte_chunks_0123456789",
                false,
            ),
        );
        let i_utf8 = b.push(root, make_spec("hpm.strata.row.café_λ", false));
        let i_dup_last = b.push(root, make_spec("hpm.strata.row.dup", false));
        let (mut tree, update) = b.finish();

        // Mark `i_none` as focused with `identifier: None` — must NOT overwrite focus from `i_8byte`.
        if let Some(node) = tree.nodes.get_mut(i_none) {
            node.identifier = None;
            node.state.focused = true;
        }
        if let Some(node) = tree.nodes.get_mut(i_8byte) {
            node.state.focused = true;
        }

        let mut bridge = AccessKitBridge::new();
        bridge.sync_tree(&tree, update);

        // `Some("")` vs `None` distinction.
        assert_eq!(bridge.author_id_for(node_id_for(i_empty)), Some(""));
        assert_eq!(bridge.node_id_for_author(""), Some(node_id_for(i_empty)));
        assert_eq!(bridge.author_id_for(node_id_for(i_none)), None);
        assert_eq!(bridge.node_id_for_author("hpm.strata.row.drop"), None);

        // Duplicate IDs: last-wins for `node_id_for_author` and `update_value_for_author`,
        // while `author_id_for` still resolves both nodes.
        assert_eq!(
            bridge.author_id_for(node_id_for(i_dup_first)),
            Some("hpm.strata.row.dup")
        );
        assert_eq!(
            bridge.author_id_for(node_id_for(i_dup_last)),
            Some("hpm.strata.row.dup")
        );
        assert_eq!(
            bridge.node_id_for_author("hpm.strata.row.dup"),
            Some(node_id_for(i_dup_last))
        );
        assert!(bridge.update_value_for_author("hpm.strata.row.dup", "$777".to_owned()));
        assert_eq!(
            bridge
                .latest_update()
                .and_then(|u| u.nodes.get(i_dup_last))
                .and_then(|(_, n)| n.value()),
            Some("$777")
        );
        assert_eq!(
            bridge
                .latest_update()
                .and_then(|u| u.nodes.get(i_dup_first))
                .and_then(|(_, n)| n.value()),
            None
        );

        // Focus ignores `identifier: None` and reports `i_8byte`.
        assert_eq!(bridge.focused_author_id(), Some("12345678"));

        // Exact 8-byte, 16-byte, long, and UTF-8 author lookups.
        assert_eq!(
            bridge.node_id_for_author("12345678"),
            Some(node_id_for(i_8byte))
        );
        assert_eq!(
            bridge.node_id_for_author("1234567890123456"),
            Some(node_id_for(i_16byte))
        );
        assert_eq!(
            bridge.node_id_for_author(
                "hpm.strata.row.very_long_canonical_identifier_spanning_multiple_eight_byte_chunks_0123456789"
            ),
            Some(node_id_for(i_long))
        );
        assert_eq!(
            bridge.node_id_for_author("hpm.strata.row.café_λ"),
            Some(node_id_for(i_utf8))
        );

        // Grow -> shrink -> empty -> re-populate reuse must leave zero stale entries.
        let mut big = A11yTreeBuilder::new("s3", "linux-desktop", "Glacier", 1440.0, 900.0);
        let r_big = big.root();
        for i in 0..512_usize {
            big.push(
                r_big,
                make_spec(&format!("hpm.strata.row.big_{i}"), i == 400),
            );
        }
        let (big_tree, big_upd) = big.finish();
        bridge.sync_tree(&big_tree, big_upd);
        assert_eq!(bridge.node_id_for_author("12345678"), None);
        assert_eq!(bridge.focused_author_id(), Some("hpm.strata.row.big_400"));
        for i in 0..512_usize {
            assert_eq!(
                bridge.node_id_for_author(&format!("hpm.strata.row.big_{i}")),
                Some(node_id_for(i + 1))
            );
        }

        // Sync empty / all-None tree clears everything cleanly.
        let empty_tree = super::A11yTree {
            snapshot_id: "s4".to_owned(),
            platform: "linux-desktop".to_owned(),
            viewport_width: 1440.0,
            viewport_height: 900.0,
            nodes: Vec::new(),
        };
        let empty_upd = accesskit::TreeUpdate {
            nodes: Vec::new(),
            tree: None,
            tree_id: accesskit::TreeId::ROOT,
            focus: node_id_for(0),
        };
        bridge.sync_tree(&empty_tree, empty_upd);
        assert_eq!(bridge.focused_author_id(), None);
        assert_eq!(bridge.author_id_for(node_id_for(0)), None);
        assert_eq!(bridge.node_id_for_author("hpm.strata.row.big_0"), None);
        assert!(!bridge.update_value_for_author("hpm.strata.row.big_0", "x".to_owned()));

        // Re-populate with a smaller tree after shrinking to empty.
        let mut small = A11yTreeBuilder::new("s5", "linux-desktop", "Glacier", 1440.0, 900.0);
        let r_small = small.root();
        let idx_small = small.push(r_small, make_spec("hpm.strata.row.fresh", true));
        let (small_tree, small_upd) = small.finish();
        bridge.sync_tree(&small_tree, small_upd);
        assert_eq!(
            bridge.node_id_for_author("hpm.strata.row.fresh"),
            Some(node_id_for(idx_small))
        );
        assert_eq!(bridge.focused_author_id(), Some("hpm.strata.row.fresh"));
        assert_eq!(bridge.node_id_for_author("hpm.strata.row.big_400"), None);
    }
}
