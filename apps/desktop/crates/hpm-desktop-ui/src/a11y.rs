//! Canonical Accessibility Tree & AccessKit Bridge (`ADR-031 §5`, `SPEC-16 §7.2`, `SPEC-18 §3.2`).
//!
//! Emits two synchronized semantic artifacts for every desktop window / headless capture:
//! 1. **Native [`accesskit::TreeUpdate`]** (backing Linux `AT-SPI2` via `accesskit_unix` and
//!    Windows `UIA` via `accesskit_windows`) with `author_id` set to `hpm.<surface>.<element>`.
//! 2. **Harness [`A11yTree`]** matching `tools/native-harness/src/a11y.rs` 1:1 so
//!    `hpm-native-harness diff --baseline-a11y ... --actual-a11y ...` can audit structural diff,
//!    layout shifts, WCAG 2.2 luminance contrast, duplicate interactive labels, and the `24px`
//!    desktop minimum hit-target floor (`WCAG 2.2 SC 2.5.8`) directly against real desktop runs.

use accesskit::{Live, Node, NodeId, Rect, Role, TreeId, TreeInfo, TreeUpdate};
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
