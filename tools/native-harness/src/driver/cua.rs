//! `cua-driver` CLI / JSON-RPC protocol client aligned with element tokens (`<snapshot_id>:N`),
//! bounded `get_window_state`, `since:"latest"` incremental diffs, `run_steps`, and `verify_state`.

use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::a11y::{A11yNode, A11yRect, A11yState, A11yTree};
use crate::error::{HarnessError, HarnessResult};

/// Configuration for invoking the local `cua-driver` binary.
#[derive(Debug, Clone)]
pub struct CuaClient {
    /// Executable name or path (defaults to `CUA_DRIVER_PATH` env or `"cua-driver"`).
    pub binary: String,
    /// Explicit non-default named CLI session label (kept consistent across calls per `RUNTIME.md`).
    pub session: String,
    /// Optional target PID bound to the active native application window.
    pub pid: Option<u32>,
    /// Optional target window ID bound to the active native application window.
    pub window_id: Option<u64>,
    /// Maximum elements per bounded accessibility walk (default `250`).
    pub max_elements: u32,
}

impl CuaClient {
    /// Construct a new `cua-driver` client bound to a deterministic session label.
    #[must_use]
    pub fn new(session: impl Into<String>) -> Self {
        let binary = std::env::var("CUA_DRIVER_PATH").unwrap_or_else(|_| "cua-driver".to_owned());
        Self {
            binary,
            session: session.into(),
            pid: None,
            window_id: None,
            max_elements: 250,
        }
    }

    /// Build the canonical JSON argument payload for `cua-driver get_window_state`.
    #[must_use]
    pub fn build_get_window_state_args(
        &self,
        since_latest: bool,
        screenshot_out_file: Option<&Path>,
        query: Option<&str>,
    ) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("session".to_owned(), json!(self.session));
        map.insert("tree_format".to_owned(), json!("elements"));
        map.insert("max_elements".to_owned(), json!(self.max_elements));
        if let Some(pid) = self.pid {
            map.insert("pid".to_owned(), json!(pid));
        }
        if let Some(wid) = self.window_id {
            map.insert("window_id".to_owned(), json!(wid));
        }
        if since_latest {
            map.insert("since".to_owned(), json!("latest"));
        }
        if let Some(q) = query {
            map.insert("query".to_owned(), json!(q));
        }
        if let Some(out) = screenshot_out_file {
            map.insert("include_screenshot".to_owned(), json!(true));
            map.insert(
                "screenshot_out_file".to_owned(),
                json!(out.display().to_string()),
            );
        }
        Value::Object(map)
    }

    /// Build a `cua-driver run_steps` batch payload with `observe:{}` and background delivery default.
    #[must_use]
    pub fn build_run_steps_args(&self, steps: Vec<Value>, include_screenshot: bool) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("session".to_owned(), json!(self.session));
        map.insert("delivery_mode".to_owned(), json!("background"));
        if let Some(pid) = self.pid {
            map.insert("pid".to_owned(), json!(pid));
        }
        if let Some(wid) = self.window_id {
            map.insert("window_id".to_owned(), json!(wid));
        }
        map.insert("steps".to_owned(), Value::Array(steps));
        map.insert(
            "observe".to_owned(),
            json!({
                "since": "latest",
                "tree_format": "elements",
                "max_elements": self.max_elements,
                "include_screenshot": include_screenshot
            }),
        );
        Value::Object(map)
    }

    /// Build a `click` step object using a snapshot-bound `element_token` (`<snapshot_id>:N`).
    #[must_use]
    pub fn click_step(&self, element_token: &str) -> Value {
        let mut args = serde_json::Map::new();
        args.insert("element_token".to_owned(), json!(element_token));
        if let (Some(pid), Some(wid)) = (self.pid, self.window_id) {
            args.insert(
                "target".to_owned(),
                json!({ "kind": "window", "pid": pid, "window_id": wid }),
            );
        }
        json!({ "tool": "click", "args": Value::Object(args) })
    }

    /// Build a `set_value` step object using a snapshot-bound `element_token`.
    #[must_use]
    pub fn set_value_step(&self, element_token: &str, value: &str) -> Value {
        let mut args = serde_json::Map::new();
        args.insert("element_token".to_owned(), json!(element_token));
        args.insert("value".to_owned(), json!(value));
        if let Some(pid) = self.pid {
            args.insert("pid".to_owned(), json!(pid));
        }
        json!({ "tool": "set_value", "args": Value::Object(args) })
    }

    /// Execute a `cua-driver <tool> '<json>'` command and parse JSON stdout.
    pub fn invoke(&self, tool: &str, args: &Value) -> HarnessResult<Value> {
        let payload = serde_json::to_string(args).map_err(|err| {
            HarnessError::json(format!("serializing cua-driver {tool} args"), err)
        })?;
        let output = Command::new(&self.binary)
            .arg(tool)
            .arg(&payload)
            .output()
            .map_err(|err| HarnessError::Command {
                program: self.binary.clone(),
                message: format!("failed to spawn '{tool}': {err}"),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(HarnessError::Command {
                program: self.binary.clone(),
                message: format!("'{tool}' exited with {}: {}", output.status, stderr.trim()),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str(stdout.trim())
            .map_err(|err| HarnessError::json(format!("parsing cua-driver {tool} output"), err))
    }

    /// Start the explicit CLI session.
    pub fn start_session(&self) -> HarnessResult<Value> {
        self.invoke("start_session", &json!({ "session": self.session }))
    }

    /// End the explicit CLI session (never calls `cua-driver stop` on a shared daemon).
    pub fn end_session(&self) -> HarnessResult<Value> {
        self.invoke("end_session", &json!({ "session": self.session }))
    }
}

/// Wire format of an element inside `cua-driver get_window_state` (`tree_format: "elements"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CuaWireElement {
    #[serde(default)]
    element_token: String,
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    role: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    depth: u32,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    focused: bool,
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    frame: Option<CuaWireFrame>,
    #[serde(default)]
    screenshot_frame: Option<CuaWireFrame>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CuaWireFrame {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CuaWindowStateResponse {
    #[serde(default)]
    snapshot_id: String,
    #[serde(default)]
    elements: Vec<CuaWireElement>,
    #[serde(default)]
    viewport: Option<CuaWireFrame>,
}

/// Parse a `cua-driver get_window_state` (`tree_format: "elements"`) JSON payload into [`A11yTree`].
pub fn parse_cua_window_state(
    raw_json: &Value,
    platform: &str,
    fallback_width: f64,
    fallback_height: f64,
) -> HarnessResult<A11yTree> {
    let container = raw_json.get("structuredContent").unwrap_or(raw_json);
    let parsed: CuaWindowStateResponse = serde_json::from_value(container.clone())
        .map_err(|err| HarnessError::json("decoding cua-driver window state", err))?;

    let snapshot_id = if parsed.snapshot_id.is_empty() {
        "s00000001".to_owned()
    } else {
        parsed.snapshot_id
    };

    let (vw, vh) = parsed
        .viewport
        .map_or((fallback_width, fallback_height), |v| (v.width, v.height));

    let mut nodes = Vec::with_capacity(parsed.elements.len());
    for (idx, el) in parsed.elements.into_iter().enumerate() {
        let token = if el.element_token.is_empty() {
            format!("{snapshot_id}:{idx}")
        } else {
            el.element_token
        };
        let label = el.label.or(el.name).unwrap_or_default();
        let frame = el
            .screenshot_frame
            .or(el.frame)
            .map_or(A11yRect::new(0.0, 0.0, 0.0, 0.0), |f| {
                A11yRect::new(f.x, f.y, f.width, f.height)
            });
        let role_lower = el.role.to_ascii_lowercase();
        let interactive = !el.actions.is_empty()
            || matches!(
                role_lower.as_str(),
                "button"
                    | "push_button"
                    | "link"
                    | "text_field"
                    | "checkbox"
                    | "switch"
                    | "tab"
                    | "menu_item"
                    | "slider"
            );

        nodes.push(A11yNode {
            element_token: token,
            identifier: el.identifier,
            role: if el.role.is_empty() {
                "unknown".to_owned()
            } else {
                el.role
            },
            label,
            value: el.value,
            parent_token: el.parent,
            depth: el.depth,
            bounds: frame,
            state: A11yState {
                enabled: el.enabled,
                focused: el.focused,
                interactive,
            },
            contrast: None,
        });
    }

    Ok(A11yTree {
        snapshot_id,
        platform: platform.to_owned(),
        viewport_width: vw,
        viewport_height: vh,
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{CuaClient, parse_cua_window_state};

    #[test]
    fn parses_cua_driver_elements_with_snapshot_tokens() {
        let payload = json!({
            "structuredContent": {
                "snapshot_id": "s0000002a",
                "viewport": { "x": 0.0, "y": 0.0, "width": 800.0, "height": 520.0 },
                "elements": [
                    {
                        "element_token": "s0000002a:1",
                        "identifier": "verdict_heading",
                        "role": "heading",
                        "label": "Verified to sign",
                        "depth": 1,
                        "enabled": true,
                        "focused": false,
                        "frame": { "x": 24.0, "y": 24.0, "width": 320.0, "height": 36.0 }
                    },
                    {
                        "element_token": "s0000002a:2",
                        "identifier": "handoff_wallet_btn",
                        "role": "button",
                        "label": "Hand Off to External Wallet",
                        "actions": ["press"],
                        "depth": 2,
                        "enabled": true,
                        "focused": true,
                        "screenshot_frame": { "x": 40.0, "y": 420.0, "width": 240.0, "height": 44.0 }
                    }
                ]
            }
        });

        let tree =
            parse_cua_window_state(&payload, "linux", 800.0, 520.0).expect("valid cua payload");
        assert_eq!(tree.snapshot_id, "s0000002a");
        assert_eq!(tree.nodes.len(), 2);
        let btn = tree.get_by_token("s0000002a:2");
        assert!(btn.is_some());
        if let Some(b) = btn {
            assert!(b.state.interactive);
            assert!(b.state.focused);
        }

        let mut client = CuaClient::new("ci-run-1");
        client.pid = Some(844);
        client.window_id = Some(10_725);
        let batch = client.build_run_steps_args(vec![client.click_step("s0000002a:2")], true);
        assert_eq!(batch.get("delivery_mode"), Some(&json!("background")));
        assert_eq!(
            batch.get("observe").and_then(|o| o.get("since")),
            Some(&json!("latest"))
        );
    }
}
