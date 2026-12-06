//! Semantic accessibility tree modeling and auditing.
//!
//! Aligned with `cua-driver` `<snapshot_id>:N` tokens and `since` incremental diffs, adding
//! structural diffing, layout-shift detection, platform touch-target audits, WCAG contrast checks,
//! and duplicate-label verification.

use std::collections::{BTreeMap, BTreeSet};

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
        self.identifier.as_ref().map_or_else(
            || format!("{}::{}", self.role, self.label),
            |id| format!("id:{id}"),
        )
    }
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
        let needle = query.to_ascii_lowercase();
        self.nodes
            .iter()
            .filter(|n| {
                n.identifier
                    .as_deref()
                    .is_some_and(|id| id.to_ascii_lowercase().contains(&needle))
                    || n.label.to_ascii_lowercase().contains(&needle)
                    || n.role.to_ascii_lowercase().contains(&needle)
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
        let prev_map: BTreeMap<String, &A11yNode> =
            previous.nodes.iter().map(|n| (n.stable_key(), n)).collect();
        let curr_map: BTreeMap<String, &A11yNode> =
            self.nodes.iter().map(|n| (n.stable_key(), n)).collect();

        let mut rows = Vec::new();
        for (key, node) in &curr_map {
            match prev_map.get(key) {
                None => rows.push(SinceDiffRow {
                    op: SinceDiffOp::Added,
                    stable_key: key.clone(),
                    element_token: node.element_token.clone(),
                    summary: format!("[{}] '{}' ({:?})", node.role, node.label, node.value),
                }),
                Some(old) => {
                    if old.role != node.role
                        || old.label != node.label
                        || old.value != node.value
                        || old.state != node.state
                    {
                        rows.push(SinceDiffRow {
                            op: SinceDiffOp::Changed,
                            stable_key: key.clone(),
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
            }
        }
        for (key, old) in &prev_map {
            if !curr_map.contains_key(key) {
                rows.push(SinceDiffRow {
                    op: SinceDiffOp::Removed,
                    stable_key: key.clone(),
                    element_token: old.element_token.clone(),
                    summary: format!("[{}] '{}'", old.role, old.label),
                });
            }
        }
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
        let base_map: BTreeMap<String, &A11yNode> =
            base.nodes.iter().map(|n| (n.stable_key(), n)).collect();
        let act_map: BTreeMap<String, &A11yNode> =
            actual.nodes.iter().map(|n| (n.stable_key(), n)).collect();

        for (key, act_node) in &act_map {
            match base_map.get(key) {
                None => added_keys.push(key.clone()),
                Some(base_node) => {
                    if base_node.role != act_node.role {
                        node_changes.push(A11yNodeChange {
                            stable_key: key.clone(),
                            field: "role".to_owned(),
                            before: base_node.role.clone(),
                            after: act_node.role.clone(),
                        });
                    }
                    if base_node.label != act_node.label {
                        node_changes.push(A11yNodeChange {
                            stable_key: key.clone(),
                            field: "label".to_owned(),
                            before: base_node.label.clone(),
                            after: act_node.label.clone(),
                        });
                    }
                    if base_node.value != act_node.value {
                        node_changes.push(A11yNodeChange {
                            stable_key: key.clone(),
                            field: "value".to_owned(),
                            before: base_node.value.clone().unwrap_or_default(),
                            after: act_node.value.clone().unwrap_or_default(),
                        });
                    }
                    if base_node.state.enabled != act_node.state.enabled {
                        node_changes.push(A11yNodeChange {
                            stable_key: key.clone(),
                            field: "enabled".to_owned(),
                            before: base_node.state.enabled.to_string(),
                            after: act_node.state.enabled.to_string(),
                        });
                    }
                    if base_node.state.focused != act_node.state.focused {
                        node_changes.push(A11yNodeChange {
                            stable_key: key.clone(),
                            field: "focused".to_owned(),
                            before: base_node.state.focused.to_string(),
                            after: act_node.state.focused.to_string(),
                        });
                    }

                    let shift = base_node.bounds.max_edge_shift(act_node.bounds);
                    if shift > config.max_layout_shift_px {
                        layout_shifts.push(LayoutShift {
                            stable_key: key.clone(),
                            label: act_node.label.clone(),
                            before: base_node.bounds,
                            after: act_node.bounds,
                            max_delta_px: shift,
                        });
                    } else if shift > 0.0 && shift <= config.jitter_tolerance_px {
                        jitter_shifts_tolerated = jitter_shifts_tolerated.saturating_add(1);
                    }
                }
            }
        }

        for key in base_map.keys() {
            if !act_map.contains_key(key) {
                removed_keys.push(key.clone());
            }
        }
    }

    // Standalone accessibility audits on actual tree
    let min_target = config.platform.min_touch_target_px();
    let mut touch_target_violations = Vec::new();
    let mut contrast_violations = Vec::new();
    let mut interactive_label_counts: BTreeMap<(String, String), BTreeSet<String>> =
        BTreeMap::new();

    for node in &actual.nodes {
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

            let normalized_label = node.label.trim().to_ascii_lowercase();
            if !normalized_label.is_empty() {
                interactive_label_counts
                    .entry((node.role.clone(), normalized_label))
                    .or_default()
                    .insert(node.element_token.clone());
            }
        }

        if let Some(contrast) = &node.contrast
            && let (Some(fg), Some(bg)) = (
                Rgba::from_hex(&contrast.foreground_hex),
                Rgba::from_hex(&contrast.background_hex),
            )
        {
            let ratio = fg.contrast_ratio(bg);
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

    let mut duplicate_label_violations = Vec::new();
    for ((role, label), tokens) in interactive_label_counts {
        if tokens.len() > 1 {
            duplicate_label_violations.push(DuplicateLabelViolation {
                role,
                label,
                occurrences: tokens.len(),
            });
        }
    }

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
}
