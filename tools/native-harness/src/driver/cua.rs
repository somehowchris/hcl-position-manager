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

const fn is_interactive_role(role: &str) -> bool {
    role.eq_ignore_ascii_case("button")
        || role.eq_ignore_ascii_case("push_button")
        || role.eq_ignore_ascii_case("link")
        || role.eq_ignore_ascii_case("text_field")
        || role.eq_ignore_ascii_case("checkbox")
        || role.eq_ignore_ascii_case("switch")
        || role.eq_ignore_ascii_case("tab")
        || role.eq_ignore_ascii_case("menu_item")
        || role.eq_ignore_ascii_case("slider")
}

/// Optional string field decoded directly from a JSON object without cloning the `Value`.
enum OptionalStringField<'a> {
    Absent,
    Present(&'a str),
    InvalidType,
}

fn read_opt_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> OptionalStringField<'a> {
    match obj.get(key) {
        None | Some(Value::Null) => OptionalStringField::Absent,
        Some(Value::String(s)) => OptionalStringField::Present(s.as_str()),
        Some(_) => OptionalStringField::InvalidType,
    }
}

fn read_default_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    match obj.get(key) {
        None => Some(""),
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => None,
    }
}

impl<'a> OptionalStringField<'a> {
    const fn into_result(self) -> Result<Option<&'a str>, ()> {
        match self {
            Self::Absent => Ok(None),
            Self::Present(s) => Ok(Some(s)),
            Self::InvalidType => Err(()),
        }
    }
}

/// Optional frame field decoded directly from a JSON object without cloning the `Value`.
enum OptionalFrameField {
    Absent,
    Present(CuaWireFrame),
    InvalidType,
}

impl OptionalFrameField {
    const fn into_result(self) -> Result<Option<CuaWireFrame>, ()> {
        match self {
            Self::Absent => Ok(None),
            Self::Present(f) => Ok(Some(f)),
            Self::InvalidType => Err(()),
        }
    }
}

fn read_opt_frame(obj: &serde_json::Map<String, Value>, key: &str) -> OptionalFrameField {
    match obj.get(key) {
        None | Some(Value::Null) => OptionalFrameField::Absent,
        Some(Value::Object(frame_obj)) => {
            let (Some(x), Some(y), Some(width), Some(height)) = (
                frame_obj.get("x").and_then(Value::as_f64),
                frame_obj.get("y").and_then(Value::as_f64),
                frame_obj.get("width").and_then(Value::as_f64),
                frame_obj.get("height").and_then(Value::as_f64),
            ) else {
                return OptionalFrameField::InvalidType;
            };
            OptionalFrameField::Present(CuaWireFrame {
                x,
                y,
                width,
                height,
            })
        }
        Some(_) => OptionalFrameField::InvalidType,
    }
}

fn parse_cua_element_fast(item: &Value, snapshot_id: &str, idx: usize) -> Option<A11yNode> {
    let el = item.as_object()?;
    let element_token_raw = read_default_str(el, "element_token")?;
    let identifier = read_opt_str(el, "identifier")
        .into_result()
        .ok()?
        .map(str::to_owned);
    let role_raw = read_default_str(el, "role")?;
    let label_field = read_opt_str(el, "label").into_result().ok()?;
    let name_field = read_opt_str(el, "name").into_result().ok()?;
    let value = read_opt_str(el, "value")
        .into_result()
        .ok()?
        .map(str::to_owned);
    let parent_token = read_opt_str(el, "parent")
        .into_result()
        .ok()?
        .map(str::to_owned);
    let depth = match el.get("depth") {
        None => 0,
        Some(Value::Number(n)) => u32::try_from(n.as_u64()?).ok()?,
        Some(_) => return None,
    };
    let enabled = match el.get("enabled") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return None,
    };
    let focused = match el.get("focused") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return None,
    };
    let has_actions = match el.get("actions") {
        None => false,
        Some(Value::Array(arr)) => {
            if !arr.iter().all(Value::is_string) {
                return None;
            }
            !arr.is_empty()
        }
        Some(_) => return None,
    };
    let screenshot_frame = read_opt_frame(el, "screenshot_frame").into_result().ok()?;
    let frame = read_opt_frame(el, "frame").into_result().ok()?;

    let token = if element_token_raw.is_empty() {
        format!("{snapshot_id}:{idx}")
    } else {
        element_token_raw.to_owned()
    };
    let label = label_field.or(name_field).unwrap_or("").to_owned();
    let bounds = screenshot_frame
        .or(frame)
        .map_or(A11yRect::new(0.0, 0.0, 0.0, 0.0), |f| {
            A11yRect::new(f.x, f.y, f.width, f.height)
        });
    let interactive = has_actions || is_interactive_role(role_raw);

    Some(A11yNode {
        element_token: token,
        identifier,
        role: if role_raw.is_empty() {
            "unknown".to_owned()
        } else {
            role_raw.to_owned()
        },
        label,
        value,
        parent_token,
        depth,
        bounds,
        state: A11yState {
            enabled,
            focused,
            interactive,
        },
        contrast: None,
    })
}

fn parse_cua_window_state_fast(
    container: &Value,
    platform: &str,
    fallback_width: f64,
    fallback_height: f64,
) -> Option<A11yTree> {
    let obj = container.as_object()?;
    let snapshot_id_raw = read_default_str(obj, "snapshot_id")?;
    let viewport = match read_opt_frame(obj, "viewport") {
        OptionalFrameField::Absent => None,
        OptionalFrameField::Present(f) => Some(f),
        OptionalFrameField::InvalidType => return None,
    };
    let elements = match obj.get("elements") {
        None => &[][..],
        Some(Value::Array(arr)) => arr.as_slice(),
        Some(_) => return None,
    };

    let snapshot_id = if snapshot_id_raw.is_empty() {
        "s00000001".to_owned()
    } else {
        snapshot_id_raw.to_owned()
    };
    let (vw, vh) = viewport.map_or((fallback_width, fallback_height), |v| (v.width, v.height));

    let mut nodes = Vec::with_capacity(elements.len());
    for (idx, item) in elements.iter().enumerate() {
        nodes.push(parse_cua_element_fast(item, &snapshot_id, idx)?);
    }

    Some(A11yTree {
        snapshot_id,
        platform: platform.to_owned(),
        viewport_width: vw,
        viewport_height: vh,
        nodes,
    })
}

fn a11y_tree_from_wire(
    parsed: CuaWindowStateResponse,
    platform: &str,
    fallback_width: f64,
    fallback_height: f64,
) -> A11yTree {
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
        let interactive = !el.actions.is_empty() || is_interactive_role(&el.role);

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

    A11yTree {
        snapshot_id,
        platform: platform.to_owned(),
        viewport_width: vw,
        viewport_height: vh,
        nodes,
    }
}

/// Parse a `cua-driver get_window_state` (`tree_format: "elements"`) JSON payload into [`A11yTree`].
pub fn parse_cua_window_state(
    raw_json: &Value,
    platform: &str,
    fallback_width: f64,
    fallback_height: f64,
) -> HarnessResult<A11yTree> {
    let container = raw_json.get("structuredContent").unwrap_or(raw_json);
    if let Some(tree) =
        parse_cua_window_state_fast(container, platform, fallback_width, fallback_height)
    {
        return Ok(tree);
    }
    let parsed = CuaWindowStateResponse::deserialize(container)
        .map_err(|err| HarnessError::json("decoding cua-driver window state", err))?;
    Ok(a11y_tree_from_wire(
        parsed,
        platform,
        fallback_width,
        fallback_height,
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{CuaClient, CuaWindowStateResponse, a11y_tree_from_wire, parse_cua_window_state};

    fn reference_parse(
        raw_json: &serde_json::Value,
        platform: &str,
        fallback_width: f64,
        fallback_height: f64,
    ) -> Result<crate::a11y::A11yTree, String> {
        let container = raw_json.get("structuredContent").unwrap_or(raw_json);
        let parsed: CuaWindowStateResponse =
            serde_json::from_value(container.clone()).map_err(|err| err.to_string())?;
        Ok(a11y_tree_from_wire(
            parsed,
            platform,
            fallback_width,
            fallback_height,
        ))
    }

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

    #[test]
    fn fast_cua_parser_matches_serde_reference_across_valid_and_invalid_payloads() {
        let valid_cases = [
            json!({}),
            json!({
                "snapshot_id": "",
                "viewport": null,
                "elements": [
                    {},
                    {
                        "element_token": "",
                        "identifier": null,
                        "role": "TEXT_FIELD",
                        "label": null,
                        "name": "Wallet Input",
                        "value": "0x1234",
                        "parent": "s00000001:0",
                        "depth": 3,
                        "enabled": false,
                        "focused": true,
                        "actions": [],
                        "frame": { "x": 1, "y": 2, "width": 100, "height": 40 },
                        "screenshot_frame": null
                    },
                    {
                        "element_token": "custom:9",
                        "role": "StaticText",
                        "label": "Label Wins",
                        "name": "Name Ignored",
                        "actions": ["press", "focus"],
                        "frame": { "x": 1.0, "y": 2.0, "width": 3.0, "height": 4.0 },
                        "screenshot_frame": { "x": 10.5, "y": 20.5, "width": 30.5, "height": 40.5 }
                    },
                    {
                        "role": "Menu_Item"
                    }
                ]
            }),
            json!({
                "structuredContent": {
                    "snapshot_id": "snap-42",
                    "viewport": { "x": 0, "y": 0, "width": 1440, "height": 900 },
                    "elements": [
                        { "role": "Push_Button", "label": "Confirm" },
                        { "role": "Switch", "enabled": true },
                        { "role": "Slider", "value": "50%" },
                        { "role": "CheckBox" },
                        { "role": "Tab" },
                        { "role": "Link" }
                    ]
                }
            }),
        ];

        for case in &valid_cases {
            let fast = parse_cua_window_state(case, "macos", 1280.0, 720.0)
                .expect("valid case must parse");
            let reference = reference_parse(case, "macos", 1280.0, 720.0)
                .expect("reference parse must succeed");
            assert_eq!(
                serde_json::to_value(&fast).expect("fast json"),
                serde_json::to_value(&reference).expect("ref json"),
                "parity mismatch on {case}"
            );
        }
    }

    #[test]
    fn fast_cua_parser_matches_serde_reference_on_invalid_payloads() {
        let invalid_cases = [
            json!("not-an-object"),
            json!({ "snapshot_id": null }),
            json!({ "snapshot_id": 123 }),
            json!({ "elements": "bad" }),
            json!({ "elements": [ { "depth": -1 } ] }),
            json!({ "elements": [ { "enabled": "yes" } ] }),
            json!({ "elements": [ { "actions": [123] } ] }),
            json!({ "elements": [ { "frame": { "x": 1.0, "y": 2.0 } } ] }),
            json!({
                "elements": [{
                    "screenshot_frame": { "x": 1.0, "y": 2.0, "width": 3.0, "height": 4.0 },
                    "frame": { "x": "bad", "y": 2.0, "width": 3.0, "height": 4.0 }
                }]
            }),
        ];

        for bad in &invalid_cases {
            assert!(
                parse_cua_window_state(bad, "linux", 800.0, 600.0).is_err(),
                "fast parser must reject invalid case {bad}"
            );
            assert!(
                reference_parse(bad, "linux", 800.0, 600.0).is_err(),
                "reference parser must reject invalid case {bad}"
            );
        }
    }
}
