//! Canonical Accessibility Tree & AccessKit Bridge (`ADR-031 §5`, `SPEC-16 §7.2`, `SPEC-18 §3.2`).
//!
//! Emits two synchronized semantic artifacts for every desktop window / headless capture:
//! 1. **Native [`accesskit::TreeUpdate`]** (backing Linux `AT-SPI2` via `accesskit_unix` and
//!    Windows `UIA` via `accesskit_windows`) with `author_id` set to `hpm.<surface>.<element>`.
//! 2. **Harness [`A11yTree`]** matching `tools/native-harness/src/a11y.rs` 1:1 so
//!    `hpm-native-harness diff --baseline-a11y ... --actual-a11y ...` can audit structural diff,
//!    layout shifts, WCAG 2.2 luminance contrast, duplicate interactive labels, and the `24px`
//!    desktop minimum hit-target floor (`WCAG 2.2 SC 2.5.8`) directly against real desktop runs.

use std::collections::BTreeMap;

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
    children_map: Vec<Vec<usize>>,
    focused_index: usize,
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
            focused_index: 0,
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
            if let Some(prev) = self.nodes.get_mut(self.focused_index) {
                prev.state.focused = false;
            }
            self.focused_index = idx;
        }

        let node = A11yNode {
            element_token: format!("{}:{idx}", self.snapshot_id),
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
            children.push(idx);
        }
        idx
    }

    /// Consume the builder and return both the harness [`A11yTree`] and the native
    /// [`accesskit::TreeUpdate`] (AT-SPI2 / Windows UIA representation).
    #[must_use]
    pub fn finish(self) -> (A11yTree, TreeUpdate) {
        let mut ak_nodes = Vec::with_capacity(self.nodes.len());
        for (idx, n) in self.nodes.iter().enumerate() {
            let mut ak = Node::new(map_role(&n.role));
            ak.set_label(n.label.clone());
            if let Some(id) = &n.identifier {
                ak.set_author_id(id.clone());
            }
            if let Some(val) = &n.value {
                ak.set_value(val.clone());
            }
            if let Some(desc) = &n.description {
                ak.set_description(desc.clone());
            }
            if !n.state.enabled {
                ak.set_disabled();
            } else if n.state.interactive {
                ak.add_action(Action::Focus);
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
            ak.set_bounds(n.bounds.to_accesskit());
            match n.live {
                LiveRegion::Off => {}
                LiveRegion::Polite => ak.set_live(Live::Polite),
                LiveRegion::Assertive => ak.set_live(Live::Assertive),
            }
            if let Some(kids) = self.children_map.get(idx)
                && !kids.is_empty()
            {
                let child_ids: Vec<NodeId> = kids.iter().map(|&k| node_id_for(k)).collect();
                ak.set_children(child_ids);
            }
            ak_nodes.push((node_id_for(idx), ak));
        }

        let tree_update = TreeUpdate {
            nodes: ak_nodes,
            tree: Some(TreeInfo::new(node_id_for(0))),
            tree_id: TreeId::ROOT,
            focus: node_id_for(self.focused_index),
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
    node_to_author: BTreeMap<u64, String>,
    author_to_node: BTreeMap<String, NodeId>,
    focused_author_id: Option<String>,
}

impl AccessKitBridge {
    /// Create an empty live AccessKit bridge awaiting its first tree sync.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            revision: 0,
            latest_update: None,
            node_to_author: BTreeMap::new(),
            author_to_node: BTreeMap::new(),
            focused_author_id: None,
        }
    }

    /// Synchronize the live bridge with the latest [`A11yTree`] and [`TreeUpdate`].
    pub fn sync_tree(&mut self, tree: &A11yTree, update: TreeUpdate) {
        self.node_to_author.clear();
        self.author_to_node.clear();
        self.focused_author_id = None;
        for (idx, node) in tree.nodes.iter().enumerate() {
            let nid = node_id_for(idx);
            if let Some(id) = &node.identifier {
                self.node_to_author.insert(nid.0, id.clone());
                self.author_to_node.insert(id.clone(), nid);
                if node.state.focused {
                    self.focused_author_id = Some(id.clone());
                }
            }
        }
        self.latest_update = Some(update);
        self.revision = self.revision.saturating_add(1);
    }

    /// Incrementally update a single node's value in-place by canonical `hpm.*` author ID
    /// without rebuilding the full [`A11yTree`] or `BTreeMap` indices (`O(log N)` lookup, `O(1)` patch).
    pub fn update_value_for_author(&mut self, author_id: &str, value: String) -> bool {
        let Some(nid) = self.author_to_node.get(author_id).copied() else {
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
        self.focused_author_id.as_deref()
    }

    /// Look up the canonical `hpm.*` author ID for an AccessKit [`NodeId`].
    #[must_use]
    pub fn author_id_for(&self, id: NodeId) -> Option<&str> {
        self.node_to_author.get(&id.0).map(String::as_str)
    }

    /// Look up the current AccessKit [`NodeId`] for a canonical `hpm.*` author ID.
    #[must_use]
    pub fn node_id_for_author(&self, author_id: &str) -> Option<NodeId> {
        self.author_to_node.get(author_id).copied()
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
            _ => None,
        }
    }
}
