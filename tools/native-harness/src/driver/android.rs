//! Android Emulator driver via `adb`.
//!
//! Configures System UI Demo Mode (`09:41`, 100% battery), `uiautomator dump` XML accessibility
//! parsing, `screencap`, dark/light/font-scale/animation-scale, deep-link (`am start`), and
//! Jetpack Glance widget capture.

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use png::{ColorType, Decoder, Transformations};

use crate::a11y::{A11yNode, A11yRect, A11yState, A11yTree};
use crate::cli::DriverKind;
use crate::driver::{DriverCapabilities, DriverObservation};
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::RgbaImage;
use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode};

/// Android Emulator UI test driver backed by `adb`.
#[derive(Debug)]
pub struct AndroidEmulatorDriver {
    serial: Option<String>,
    snapshot_counter: u32,
    last_tree: Option<A11yTree>,
}

impl Default for AndroidEmulatorDriver {
    fn default() -> Self {
        Self {
            serial: std::env::var("HPM_ANDROID_SERIAL").ok(),
            snapshot_counter: 0,
            last_tree: None,
        }
    }
}

impl AndroidEmulatorDriver {
    /// Static capability report for Android Emulator.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            driver: DriverKind::Android,
            supports_cua_protocol: false,
            supports_motion_capture: true,
            supports_deterministic_status_bar: true,
            a11y_backend: "adb shell uiautomator dump (Android AccessibilityNodeInfo XML)"
                .to_owned(),
            capture_backend: "adb exec-out screencap -p (App + Jetpack Glance Widget)".to_owned(),
        }
    }

    /// Build deterministic `adb` commands enabling System UI Demo Mode, dark/light mode,
    /// font scale, and zero animation scales (when `reduce_motion` is true).
    #[must_use]
    pub fn deterministic_adb_plan(
        serial: Option<&str>,
        env: &DeterministicEnv,
    ) -> Vec<Vec<String>> {
        Self::deterministic_shell_commands(env)
            .into_iter()
            .map(|shell_args| {
                let mut cmd = vec!["adb".to_owned()];
                if let Some(s) = serial {
                    cmd.push("-s".to_owned());
                    cmd.push(s.to_owned());
                }
                cmd.push("shell".to_owned());
                cmd.extend(shell_args);
                cmd
            })
            .collect()
    }

    /// Build a single fail-fast POSIX shell script combining all deterministic `adb shell`
    /// commands in exact execution order (`&&`-chained so the first failure stops immediately
    /// and preserves its exit status).
    #[must_use]
    pub fn deterministic_adb_batch_script(env: &DeterministicEnv) -> String {
        Self::deterministic_shell_commands(env)
            .into_iter()
            .map(|args| {
                args.into_iter()
                    .map(|tok| shell_quote_token(&tok))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join(" && ")
    }

    /// Build a single batched `adb [-s <serial>] shell <script>` argv that applies the full
    /// deterministic environment in one host/adbd/device shell invocation instead of 11.
    #[must_use]
    pub fn deterministic_adb_batch_command(
        serial: Option<&str>,
        env: &DeterministicEnv,
    ) -> Vec<String> {
        let mut cmd = vec!["adb".to_owned()];
        if let Some(s) = serial {
            cmd.push("-s".to_owned());
            cmd.push(s.to_owned());
        }
        cmd.push("shell".to_owned());
        cmd.push(Self::deterministic_adb_batch_script(env));
        cmd
    }

    fn deterministic_shell_commands(env: &DeterministicEnv) -> Vec<Vec<String>> {
        let cmd = |args: &[&str]| -> Vec<String> { args.iter().map(|a| (*a).to_owned()).collect() };

        let night = match env.theme {
            ThemeMode::Light => "no",
            ThemeMode::Dark => "yes",
        };
        let hhmm: String = env
            .frozen_clock
            .chars()
            .filter(char::is_ascii_digit)
            .take(4)
            .collect();
        let clock_hhmm = if hhmm.len() == 4 {
            hhmm
        } else {
            "0941".to_owned()
        };
        let anim_scale = if env.reduce_motion { "0.0" } else { "1.0" };
        let font_scale = format!("{:.2}", env.font_scale.clamp(0.85, 2.0));

        vec![
            cmd(&["settings", "put", "global", "sysui_demo_allowed", "1"]),
            cmd(&[
                "am",
                "broadcast",
                "-a",
                "com.android.systemui.demo",
                "-e",
                "command",
                "enter",
            ]),
            cmd(&[
                "am",
                "broadcast",
                "-a",
                "com.android.systemui.demo",
                "-e",
                "command",
                "clock",
                "-e",
                "hhmm",
                &clock_hhmm,
            ]),
            cmd(&[
                "am",
                "broadcast",
                "-a",
                "com.android.systemui.demo",
                "-e",
                "command",
                "battery",
                "-e",
                "plugged",
                "false",
                "-e",
                "level",
                "100",
            ]),
            cmd(&[
                "am",
                "broadcast",
                "-a",
                "com.android.systemui.demo",
                "-e",
                "command",
                "network",
                "-e",
                "wifi",
                "show",
                "-e",
                "level",
                "4",
            ]),
            cmd(&[
                "am",
                "broadcast",
                "-a",
                "com.android.systemui.demo",
                "-e",
                "command",
                "notifications",
                "-e",
                "visible",
                "false",
            ]),
            cmd(&["cmd", "uimode", "night", night]),
            cmd(&["settings", "put", "system", "font_scale", &font_scale]),
            cmd(&[
                "settings",
                "put",
                "global",
                "window_animation_scale",
                anim_scale,
            ]),
            cmd(&[
                "settings",
                "put",
                "global",
                "transition_animation_scale",
                anim_scale,
            ]),
            cmd(&[
                "settings",
                "put",
                "global",
                "animator_duration_scale",
                anim_scale,
            ]),
        ]
    }

    /// Prepare Android emulator demo mode, theme, font scale, and launch target package if set.
    pub fn prepare_scenario(
        &mut self,
        scenario: &ScenarioSpec,
        _work_dir: &Path,
    ) -> HarnessResult<Vec<String>> {
        self.last_tree = None;
        let mut trace = Vec::new();
        let batch_cmd =
            Self::deterministic_adb_batch_command(self.serial.as_deref(), &scenario.env);
        run_argv(&batch_cmd)?;
        trace.push(batch_cmd.join(" "));
        if let Some(pkg) = &scenario.app_target {
            let cmd = self.adb_cmd(&[
                "shell",
                "monkey",
                "-p",
                pkg,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ]);
            run_argv(&cmd)?;
            trace.push(cmd.join(" "));
        }
        Ok(trace)
    }

    /// Execute one scenario step on Android Emulator.
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
        work_dir: &Path,
    ) -> HarnessResult<DriverObservation> {
        let mut trace = Vec::new();

        match action {
            StepAction::Snapshot | StepAction::CaptureMotion { .. } => {}
            StepAction::Click { target } => {
                let (cx, cy) = self.resolve_center(target)?;
                let xs = format!("{cx:.0}");
                let ys = format!("{cy:.0}");
                let cmd = self.adb_cmd(&["shell", "input", "tap", &xs, &ys]);
                run_argv(&cmd)?;
                trace.push(cmd.join(" "));
            }
            StepAction::SetValue { target, value } => {
                let (cx, cy) = self.resolve_center(target)?;
                let xs = format!("{cx:.0}");
                let ys = format!("{cy:.0}");
                let tap_cmd = self.adb_cmd(&["shell", "input", "tap", &xs, &ys]);
                run_argv(&tap_cmd)?;
                let escaped = value.replace(' ', "%s");
                let text_cmd = self.adb_cmd(&["shell", "input", "text", &escaped]);
                run_argv(&text_cmd)?;
                trace.push(text_cmd.join(" "));
            }
            StepAction::DeepLink { url } => {
                let cmd = self.adb_cmd(&[
                    "shell",
                    "am",
                    "start",
                    "-W",
                    "-a",
                    "android.intent.action.VIEW",
                    "-d",
                    url,
                ]);
                run_argv(&cmd)?;
                trace.push(cmd.join(" "));
            }
            StepAction::PushNotification {
                bundle_id,
                title,
                body,
            } => {
                let cmd = self.adb_cmd(&[
                    "shell",
                    "am",
                    "broadcast",
                    "-a",
                    "io.hpm.TEST_NOTIFICATION",
                    "-p",
                    bundle_id,
                    "--es",
                    "title",
                    title,
                    "--es",
                    "body",
                    body,
                ]);
                run_argv(&cmd)?;
                trace.push(cmd.join(" "));
            }
            StepAction::SetEnvironment { env } => {
                let batch_cmd = Self::deterministic_adb_batch_command(self.serial.as_deref(), env);
                run_argv(&batch_cmd)?;
                trace.push(batch_cmd.join(" "));
            }
        }

        // Dump UIAutomator accessibility XML and capture PNG screenshot
        let remote_xml = "/sdcard/hpm-window-dump.xml";
        let dump_cmd = self.adb_cmd(&["shell", "uiautomator", "dump", remote_xml]);
        run_argv(&dump_cmd)?;
        let xml_bytes = run_argv_stdout(&self.adb_cmd(&["exec-out", "cat", remote_xml]))?;
        let xml_str = String::from_utf8_lossy(&xml_bytes);
        trace.push("adb shell uiautomator dump".to_owned());

        let png_bytes = run_argv_stdout(&self.adb_cmd(&["exec-out", "screencap", "-p"]))?;
        let shot_path = work_dir.join("android-capture.png");
        fs::write(&shot_path, &png_bytes).map_err(|err| HarnessError::io(&shot_path, err))?;
        let screenshot = decode_png_bytes(&png_bytes, &shot_path)?;
        trace.push("adb exec-out screencap -p".to_owned());

        self.snapshot_counter = self.snapshot_counter.saturating_add(1);
        let snap_id = format!("s{:08x}", self.snapshot_counter);
        let a11y = parse_uiautomator_xml(
            &xml_str,
            &snap_id,
            f64::from(screenshot.width()),
            f64::from(screenshot.height()),
            scenario.viewport.scale_factor.max(1.0),
        );

        let since_diff = self
            .last_tree
            .as_ref()
            .map_or_else(Vec::new, |prev| a11y.since_diff(prev));
        self.last_tree = Some(a11y.clone());

        Ok(DriverObservation {
            screenshot,
            a11y,
            since_diff,
            motion_frames: None,
            driver_trace: trace,
        })
    }

    /// Exit Android System UI Demo Mode cleanly on teardown.
    pub fn teardown_scenario(&mut self, _scenario: &ScenarioSpec) -> HarnessResult<()> {
        let cmd = self.adb_cmd(&[
            "shell",
            "am",
            "broadcast",
            "-a",
            "com.android.systemui.demo",
            "-e",
            "command",
            "exit",
        ]);
        let _ = run_argv(&cmd);
        Ok(())
    }

    fn adb_cmd(&self, args: &[&str]) -> Vec<String> {
        let mut out = vec!["adb".to_owned()];
        if let Some(s) = &self.serial {
            out.push("-s".to_owned());
            out.push(s.clone());
        }
        for a in args {
            out.push((*a).to_owned());
        }
        out
    }

    fn resolve_center(&self, query: &str) -> HarnessResult<(f64, f64)> {
        let tree = self.last_tree.as_ref().ok_or_else(|| {
            HarnessError::driver(
                "android",
                "no uiautomator snapshot captured yet; run a snapshot step first",
            )
        })?;
        let node = tree.find_by_query(query).first().copied().ok_or_else(|| {
            HarnessError::driver(
                "android",
                format!("no uiautomator element matched query '{query}'"),
            )
        })?;
        Ok((
            node.bounds.x + node.bounds.width / 2.0,
            node.bounds.y + node.bounds.height / 2.0,
        ))
    }
}

/// Pure-Rust parser for Android `uiautomator dump` XML hierarchy into [`A11yTree`].
///
/// Extracts `resource-id`, `class`, `text`, `content-desc`, `enabled`, `focused`, `clickable`,
/// and `bounds="[x1,y1][x2,y2]"` converted to logical `dp` by dividing by `density`.
#[must_use]
pub fn parse_uiautomator_xml(
    xml: &str,
    snapshot_id: &str,
    viewport_width: f64,
    viewport_height: f64,
    density: f64,
) -> A11yTree {
    let scale = density.max(1.0);
    let mut nodes = Vec::with_capacity(xml.len() / 320);
    let mut cursor = xml;
    let mut idx: usize = 0;

    while let Some(start) = cursor.find("<node ") {
        let Some(after_start) = cursor.get(start..) else {
            break;
        };
        let Some((attrs, next_offset)) = parse_node_tag_single_pass(after_start) else {
            break;
        };

        let resource_id = attrs
            .resource_id
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let class_name = attrs.class_name.unwrap_or("android.view.View");
        let text_ref = attrs.text.unwrap_or("");
        let desc_ref = attrs.content_desc.unwrap_or("");
        let enabled = attrs.enabled.is_none_or(|v| v == "true");
        let focused = attrs.focused.is_some_and(|v| v == "true");
        let clickable = attrs.clickable.is_some_and(|v| v == "true");
        let bounds = attrs.bounds.map_or_else(
            || A11yRect::new(0.0, 0.0, 0.0, 0.0),
            |raw| parse_android_bounds(raw, scale),
        );

        let label = if desc_ref.is_empty() {
            text_ref.to_owned()
        } else {
            desc_ref.to_owned()
        };
        let value = (!text_ref.is_empty()).then(|| text_ref.to_owned());
        let role = simplify_android_role(class_name);

        nodes.push(A11yNode {
            element_token: format_element_token(snapshot_id, idx),
            identifier: resource_id,
            role,
            label,
            value,
            parent_token: None,
            depth: 1,
            bounds,
            state: A11yState {
                enabled,
                focused,
                interactive: clickable,
            },
            contrast: None,
        });
        idx = idx.saturating_add(1);

        let Some(next) = after_start.get(next_offset..) else {
            break;
        };
        cursor = next;
    }

    A11yTree {
        snapshot_id: snapshot_id.to_owned(),
        platform: "android".to_owned(),
        viewport_width: viewport_width / scale,
        viewport_height: viewport_height / scale,
        nodes,
    }
}

#[derive(Default)]
struct ParsedNodeAttrs<'a> {
    resource_id: Option<&'a str>,
    class_name: Option<&'a str>,
    text: Option<&'a str>,
    content_desc: Option<&'a str>,
    enabled: Option<&'a str>,
    focused: Option<&'a str>,
    clickable: Option<&'a str>,
    bounds: Option<&'a str>,
}

/// Scans a `<node ...>` tag starting at index 0 of `after_start` in a single linear byte pass,
/// returning the extracted attribute slices and the byte offset immediately after `'>'`.
///
/// Falls back to static-needle scanning on malformed/unquoted tags, or returns `None` if no
/// closing `'>'` exists before EOF (matching `after_start.find('>')`).
fn parse_node_tag_single_pass(after_start: &str) -> Option<(ParsedNodeAttrs<'_>, usize)> {
    let bytes = after_start.as_bytes();
    let mut attrs = ParsedNodeAttrs::default();
    let mut i: usize = 6; // immediately after "<node "

    while let Some(tail) = bytes.get(i..) {
        let mut ws = 0usize;
        for &b in tail {
            if b.is_ascii_whitespace() {
                ws = ws.saturating_add(1);
            } else {
                break;
            }
        }
        i = i.saturating_add(ws);
        let &first = bytes.get(i)?;
        if first == b'>' {
            return Some((attrs, i.saturating_add(1)));
        }
        if first == b'/' {
            let next_i = i.saturating_add(1);
            if bytes.get(next_i) == Some(&b'>') {
                return Some((attrs, next_i.saturating_add(1)));
            }
            return parse_node_tag_fallback(after_start);
        }

        // Scan attribute name up to '=' (rejecting '>' so malformed tags fall back cleanly).
        let name_tail = bytes.get(i..)?;
        let mut key_start = i;
        let mut key_end = i;
        let mut eq_offset: Option<usize> = None;
        let mut off = 0usize;
        while let Some(&b) = name_tail.get(off) {
            if b == b'=' {
                eq_offset = Some(off);
                break;
            }
            if b == b'>' {
                return Some((attrs, i.saturating_add(off).saturating_add(1)));
            }
            if b.is_ascii_whitespace() {
                off = off.saturating_add(1);
                while name_tail.get(off).is_some_and(u8::is_ascii_whitespace) {
                    off = off.saturating_add(1);
                }
                if name_tail.get(off) == Some(&b'=') {
                    eq_offset = Some(off);
                    break;
                }
                if name_tail.get(off) == Some(&b'>') {
                    return Some((attrs, i.saturating_add(off).saturating_add(1)));
                }
                key_start = i.saturating_add(off);
                key_end = key_start;
                continue;
            }
            off = off.saturating_add(1);
            key_end = i.saturating_add(off);
        }
        let eq_off = eq_offset?;
        let quote_pos = i.saturating_add(eq_off).saturating_add(1);
        match bytes.get(quote_pos) {
            Some(&b'"') => {
                let val_start = quote_pos.saturating_add(1);
                let val_tail = bytes.get(val_start..)?;
                let mut val_len = 0usize;
                let mut closed = false;
                for &b in val_tail {
                    if b == b'"' {
                        closed = true;
                        break;
                    }
                    if b == b'>' {
                        // A literal '>' inside a value matches baseline `after_start.find('>')`
                        // truncation; fall back so edge-case parity stays exact.
                        return parse_node_tag_fallback(after_start);
                    }
                    val_len = val_len.saturating_add(1);
                }
                if !closed {
                    return parse_node_tag_fallback(after_start);
                }
                let val_end = val_start.saturating_add(val_len);
                if let Some(key) = bytes.get(key_start..key_end) {
                    match key {
                        b"text" => {
                            if attrs.text.is_none() {
                                attrs.text = after_start.get(val_start..val_end);
                            }
                        }
                        b"class" => {
                            if attrs.class_name.is_none() {
                                attrs.class_name = after_start.get(val_start..val_end);
                            }
                        }
                        b"bounds" => {
                            if attrs.bounds.is_none() {
                                attrs.bounds = after_start.get(val_start..val_end);
                            }
                        }
                        b"enabled" => {
                            if attrs.enabled.is_none() {
                                attrs.enabled = after_start.get(val_start..val_end);
                            }
                        }
                        b"focused" => {
                            if attrs.focused.is_none() {
                                attrs.focused = after_start.get(val_start..val_end);
                            }
                        }
                        b"clickable" => {
                            if attrs.clickable.is_none() {
                                attrs.clickable = after_start.get(val_start..val_end);
                            }
                        }
                        b"resource-id" => {
                            if attrs.resource_id.is_none() {
                                attrs.resource_id = after_start.get(val_start..val_end);
                            }
                        }
                        b"content-desc" if attrs.content_desc.is_none() => {
                            attrs.content_desc = after_start.get(val_start..val_end);
                        }
                        _ => {}
                    }
                }
                i = val_end.saturating_add(1);
            }
            Some(&b'\'') => {
                let val_start = quote_pos.saturating_add(1);
                let val_tail = bytes.get(val_start..)?;
                let mut val_len = 0usize;
                let mut closed = false;
                for &b in val_tail {
                    if b == b'\'' {
                        closed = true;
                        break;
                    }
                    if b == b'>' {
                        return parse_node_tag_fallback(after_start);
                    }
                    val_len = val_len.saturating_add(1);
                }
                if !closed {
                    return parse_node_tag_fallback(after_start);
                }
                i = val_start.saturating_add(val_len).saturating_add(1);
            }
            _ => return parse_node_tag_fallback(after_start),
        }
    }

    None
}

fn parse_node_tag_fallback(after_start: &str) -> Option<(ParsedNodeAttrs<'_>, usize)> {
    let end = after_start.find('>')?;
    let tag = after_start.get(..end)?;
    let attrs = ParsedNodeAttrs {
        resource_id: extract_xml_attr_ref(tag, "resource-id=\""),
        class_name: extract_xml_attr_ref(tag, "class=\""),
        text: extract_xml_attr_ref(tag, "text=\""),
        content_desc: extract_xml_attr_ref(tag, "content-desc=\""),
        enabled: extract_xml_attr_ref(tag, "enabled=\""),
        focused: extract_xml_attr_ref(tag, "focused=\""),
        clickable: extract_xml_attr_ref(tag, "clickable=\""),
        bounds: extract_xml_attr_ref(tag, "bounds=\""),
    };
    Some((attrs, end.saturating_add(1)))
}

fn extract_xml_attr_ref<'a>(tag: &'a str, needle: &str) -> Option<&'a str> {
    let pos = tag.find(needle)?;
    let rest = tag.get(pos.saturating_add(needle.len())..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

fn format_element_token(snapshot_id: &str, mut idx: usize) -> String {
    let mut digits = [0_u8; 20];
    let mut pos = digits.len();
    if idx == 0 {
        pos = pos.saturating_sub(1);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0';
        }
    } else {
        while idx > 0 {
            let d = u8::try_from(idx % 10).unwrap_or(0);
            idx /= 10;
            pos = pos.saturating_sub(1);
            if let Some(slot) = digits.get_mut(pos) {
                *slot = b'0'.saturating_add(d);
            }
        }
    }
    let digit_slice = digits.get(pos..).unwrap_or(b"0");
    let digit_str = core::str::from_utf8(digit_slice).unwrap_or("0");
    let mut out = String::with_capacity(
        snapshot_id
            .len()
            .saturating_add(1)
            .saturating_add(digit_str.len()),
    );
    out.push_str(snapshot_id);
    out.push(':');
    out.push_str(digit_str);
    out
}

/// Parses an ASCII integer up to 9 digits from `bytes` starting at `pos`, stopping at `delim`.
/// Returns `(value_f64, next_pos_after_delim)` on exact match, or `None` to trigger fallback.
#[inline]
fn parse_int_until(bytes: &[u8], mut pos: usize, delim: u8) -> Option<(f64, usize)> {
    let neg = if bytes.get(pos) == Some(&b'-') {
        pos = pos.saturating_add(1);
        true
    } else {
        false
    };
    let tail = bytes.get(pos..)?;
    let mut acc: u32 = 0;
    let mut digits: usize = 0;
    for &b in tail {
        if b == delim {
            if digits == 0 {
                return None;
            }
            let val = f64::from(acc);
            return Some((
                if neg { -val } else { val },
                pos.saturating_add(digits).saturating_add(1),
            ));
        }
        if !b.is_ascii_digit() || digits >= 9 {
            return None;
        }
        acc = acc
            .saturating_mul(10)
            .saturating_add(u32::from(b.saturating_sub(b'0')));
        digits = digits.saturating_add(1);
    }
    None
}

fn parse_android_bounds(raw: &str, density: f64) -> A11yRect {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return A11yRect::new(0.0, 0.0, 0.0, 0.0);
    }
    // Single-pass fast path for standard integer Android bounds `"[x1,y1][x2,y2]"`.
    if bytes.first() == Some(&b'[')
        && let Some((x1, p1)) = parse_int_until(bytes, 1, b',')
        && let Some((y1, p2)) = parse_int_until(bytes, p1, b']')
        && bytes.get(p2) == Some(&b'[')
        && let Some((x2, p3)) = parse_int_until(bytes, p2.saturating_add(1), b',')
        && let Some((y2, p4)) = parse_int_until(bytes, p3, b']')
        && p4 == bytes.len()
    {
        let w = (x2 - x1).max(0.0) / density;
        let h = (y2 - y1).max(0.0) / density;
        return A11yRect::new(x1 / density, y1 / density, w, h);
    }
    parse_android_bounds_slow(raw, density)
}

fn parse_android_bounds_slow(raw: &str, density: f64) -> A11yRect {
    // Zero-alloc fast path for decimal / whitespace `[x1,y1][x2,y2]`.
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Some((left, right)) = inner.split_once("][")
        && !left.bytes().any(|b| b == b'[' || b == b']')
        && !right.bytes().any(|b| b == b'[' || b == b']')
        && let Some((s_x1, s_y1)) = left.split_once(',')
        && let Some((s_x2, s_y2)) = right.split_once(',')
        && !s_y1.contains(',')
        && !s_y2.contains(',')
        && let (Ok(x1), Ok(y1), Ok(x2), Ok(y2)) = (
            s_x1.trim().parse::<f64>(),
            s_y1.trim().parse::<f64>(),
            s_x2.trim().parse::<f64>(),
            s_y2.trim().parse::<f64>(),
        )
    {
        let w = (x2 - x1).max(0.0) / density;
        let h = (y2 - y1).max(0.0) / density;
        return A11yRect::new(x1 / density, y1 / density, w, h);
    }
    let cleaned = raw.replace("][", ",").replace(['[', ']'], "");
    let nums: Vec<f64> = cleaned
        .split(',')
        .filter_map(|p| p.trim().parse::<f64>().ok())
        .collect();
    if let [x1, y1, x2, y2] = nums.as_slice() {
        let w = (x2 - x1).max(0.0) / density;
        let h = (y2 - y1).max(0.0) / density;
        A11yRect::new(x1 / density, y1 / density, w, h)
    } else {
        A11yRect::new(0.0, 0.0, 0.0, 0.0)
    }
}

fn simplify_android_role(class_name: &str) -> String {
    match class_name {
        "android.widget.Button" | "android.widget.ImageButton" => return "button".to_owned(),
        "android.widget.TextView" => return "static_text".to_owned(),
        "android.widget.EditText" => return "text_field".to_owned(),
        "android.widget.Switch" | "android.widget.CheckBox" => return "switch".to_owned(),
        "android.view.View" => return "view".to_owned(),
        "android.view.ViewGroup" => return "viewgroup".to_owned(),
        "android.widget.LinearLayout" => return "linearlayout".to_owned(),
        "android.widget.FrameLayout" => return "framelayout".to_owned(),
        "android.widget.RelativeLayout" => return "relativelayout".to_owned(),
        "android.widget.ImageView" => return "imageview".to_owned(),
        _ => {}
    }
    let short = class_name.rsplit('.').next().unwrap_or(class_name);
    match short {
        "Button" | "ImageButton" => "button".to_owned(),
        "TextView" => "static_text".to_owned(),
        "EditText" => "text_field".to_owned(),
        "Switch" | "CheckBox" => "switch".to_owned(),
        other => other.to_ascii_lowercase(),
    }
}

fn shell_quote_token(token: &str) -> String {
    if !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'=' | b'+')
        })
    {
        token.to_owned()
    } else {
        format!("'{}'", token.replace('\'', "'\\''"))
    }
}

/// Decode an in-memory PNG payload into an 8-bit RGBA image, matching `RgbaImage::load_png`
/// transformations while avoiding a redundant disk re-read after writing the artifact PNG.
fn decode_png_bytes(bytes: &[u8], artifact_path: &Path) -> HarnessResult<RgbaImage> {
    let mut decoder = Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(
        Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().map_err(|err| HarnessError::PngDecode {
        path: artifact_path.to_path_buf(),
        message: err.to_string(),
    })?;
    let buf_len = reader
        .output_buffer_size()
        .ok_or_else(|| HarnessError::PngDecode {
            path: artifact_path.to_path_buf(),
            message: "PNG output buffer size overflow".to_owned(),
        })?;
    let mut buf = vec![0_u8; buf_len];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|err| HarnessError::PngDecode {
            path: artifact_path.to_path_buf(),
            message: err.to_string(),
        })?;
    let frame_len = info.buffer_size();
    if buf.len() < frame_len {
        return Err(HarnessError::PngDecode {
            path: artifact_path.to_path_buf(),
            message: "truncated PNG frame buffer".to_owned(),
        });
    }

    let pixels = match info.color_type {
        ColorType::Rgba => {
            buf.truncate(frame_len);
            buf
        }
        ColorType::Rgb => {
            let frame_bytes = buf
                .get(..frame_len)
                .ok_or_else(|| HarnessError::PngDecode {
                    path: artifact_path.to_path_buf(),
                    message: "truncated PNG frame buffer".to_owned(),
                })?;
            let mut out = Vec::with_capacity((frame_bytes.len() / 3) * 4);
            for &[r, g, b] in frame_bytes.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        ColorType::GrayscaleAlpha => {
            let frame_bytes = buf
                .get(..frame_len)
                .ok_or_else(|| HarnessError::PngDecode {
                    path: artifact_path.to_path_buf(),
                    message: "truncated PNG frame buffer".to_owned(),
                })?;
            let mut out = Vec::with_capacity((frame_bytes.len() / 2) * 4);
            for &[l, a] in frame_bytes.as_chunks::<2>().0 {
                out.extend_from_slice(&[l, l, l, a]);
            }
            out
        }
        ColorType::Grayscale => {
            let frame_bytes = buf
                .get(..frame_len)
                .ok_or_else(|| HarnessError::PngDecode {
                    path: artifact_path.to_path_buf(),
                    message: "truncated PNG frame buffer".to_owned(),
                })?;
            let mut out = Vec::with_capacity(frame_bytes.len() * 4);
            for &l in frame_bytes {
                out.extend_from_slice(&[l, l, l, 255]);
            }
            out
        }
        ColorType::Indexed => {
            return Err(HarnessError::PngDecode {
                path: artifact_path.to_path_buf(),
                message: "unexpanded indexed PNG color type".to_owned(),
            });
        }
    };

    RgbaImage::from_raw(info.width, info.height, pixels)
}

fn run_argv(argv: &[String]) -> HarnessResult<()> {
    let _ = run_argv_stdout(argv)?;
    Ok(())
}

fn run_argv_stdout(command_line: &[String]) -> HarnessResult<Vec<u8>> {
    let Some((prog, args)) = command_line.split_first() else {
        return Err(HarnessError::InvalidInput("empty command argv".to_owned()));
    };
    let output = Command::new(prog)
        .args(args)
        .output()
        .map_err(|err| HarnessError::Command {
            program: prog.clone(),
            message: err.to_string(),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HarnessError::Command {
            program: prog.clone(),
            message: format!("exited with {}: {}", output.status, stderr.trim()),
        });
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{AndroidEmulatorDriver, decode_png_bytes, parse_uiautomator_xml};
    use crate::error::HarnessError;
    use crate::image_io::{Rgba, RgbaImage};
    use crate::scenario::{DeterministicEnv, ThemeMode};

    #[test]
    fn parses_android_uiautomator_xml_and_converts_bounds_to_dp() {
        let xml = r#"<hierarchy rotation="0">
            <node index="0" text="Verified to sign" resource-id="io.hpm:id/verdict" class="android.widget.TextView" content-desc="" clickable="false" enabled="true" focused="false" bounds="[48,96][720,168]" />
            <node index="1" text="Hand Off to Wallet" resource-id="io.hpm:id/handoff_btn" class="android.widget.Button" content-desc="Hand Off to External Wallet" clickable="true" enabled="true" focused="true" bounds="[48,1500][648,1650]" />
        </hierarchy>"#;
        let tree = parse_uiautomator_xml(xml, "s00000001", 1080.0, 2400.0, 3.0);
        assert_eq!(tree.nodes.len(), 2);
        let btn = tree.nodes.get(1);
        assert!(btn.is_some());
        if let Some(b) = btn {
            assert_eq!(b.role, "button");
            assert_eq!(b.label, "Hand Off to External Wallet");
            assert!(b.state.interactive);
            assert!((b.bounds.height - 50.0).abs() < 0.01);
        }
    }

    #[test]
    fn builds_android_demo_mode_plan() {
        let plan = AndroidEmulatorDriver::deterministic_adb_plan(
            Some("emulator-5554"),
            &DeterministicEnv {
                theme: ThemeMode::Dark,
                reduce_motion: true,
                frozen_clock: "09:41".to_owned(),
                ..DeterministicEnv::default()
            },
        );
        assert!(plan.iter().any(|c| c.contains(&"0941".to_owned())));
        assert!(
            plan.iter()
                .any(|c| c.contains(&"night".to_owned()) && c.contains(&"yes".to_owned()))
        );
        assert!(
            plan.iter()
                .any(|c| c.contains(&"animator_duration_scale".to_owned())
                    && c.contains(&"0.0".to_owned()))
        );
    }

    #[test]
    fn batches_android_demo_mode_plan_with_exact_command_parity() {
        let cases = [
            (
                Some("emulator-5554"),
                DeterministicEnv {
                    theme: ThemeMode::Dark,
                    reduce_motion: true,
                    frozen_clock: "09:41".to_owned(),
                    font_scale: 1.35,
                    ..DeterministicEnv::default()
                },
            ),
            (
                None,
                DeterministicEnv {
                    theme: ThemeMode::Light,
                    reduce_motion: false,
                    frozen_clock: "14:25".to_owned(),
                    font_scale: 0.85,
                    ..DeterministicEnv::default()
                },
            ),
        ];

        for (serial, env) in cases {
            let plan = AndroidEmulatorDriver::deterministic_adb_plan(serial, &env);
            let batch_cmd = AndroidEmulatorDriver::deterministic_adb_batch_command(serial, &env);
            let prefix_len = if serial.is_some() { 4 } else { 2 };

            assert_eq!(plan.len(), 11);
            assert_eq!(batch_cmd.len(), prefix_len + 1);
            assert_eq!(batch_cmd.first().map(String::as_str), Some("adb"));
            if let Some(s) = serial {
                assert_eq!(batch_cmd.get(1).map(String::as_str), Some("-s"));
                assert_eq!(batch_cmd.get(2).map(String::as_str), Some(s));
                assert_eq!(batch_cmd.get(3).map(String::as_str), Some("shell"));
            } else {
                assert_eq!(batch_cmd.get(1).map(String::as_str), Some("shell"));
            }

            let expected_commands: Vec<String> = plan
                .iter()
                .map(|argv| {
                    argv.get(prefix_len..)
                        .map_or_else(String::new, |rest| rest.join(" "))
                })
                .collect();
            let batched_commands: Vec<&str> = batch_cmd
                .last()
                .map_or_else(Vec::new, |script| script.split(" && ").collect());

            assert_eq!(batched_commands.len(), expected_commands.len());
            for (actual, expected) in batched_commands.iter().zip(expected_commands.iter()) {
                assert_eq!(*actual, expected.as_str());
            }
        }
    }

    #[test]
    fn decodes_in_memory_png_bytes_identically_to_disk_load() {
        let img_res = RgbaImage::new_filled(16, 12, Rgba::new(12, 34, 56, 255));
        assert!(img_res.is_ok());
        let Ok(mut img) = img_res else {
            return;
        };
        img.set_pixel(0, 0, Rgba::new(255, 0, 128, 255));
        img.set_pixel(7, 5, Rgba::new(10, 200, 90, 180));
        img.set_pixel(15, 11, Rgba::new(0, 0, 0, 0));

        let png_res = img.encode_png_bytes();
        assert!(png_res.is_ok());
        let Ok(png_bytes) = png_res else {
            return;
        };

        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok());
        let Ok(dir) = dir_res else {
            return;
        };
        let shot_path = dir.path().join("android-capture.png");
        let write_res = fs::write(&shot_path, &png_bytes);
        assert!(write_res.is_ok());

        let disk_res = RgbaImage::load_png(&shot_path);
        let mem_res = decode_png_bytes(&png_bytes, &shot_path);
        assert!(disk_res.is_ok());
        assert!(mem_res.is_ok());
        if let (Ok(from_disk), Ok(from_mem)) = (disk_res, mem_res) {
            assert_eq!(from_mem.width(), from_disk.width());
            assert_eq!(from_mem.height(), from_disk.height());
            assert_eq!(from_mem.as_bytes(), from_disk.as_bytes());
            assert_eq!(from_mem, img);
        }

        let err = decode_png_bytes(b"not-a-valid-png", &shot_path);
        assert!(matches!(
            err,
            Err(HarnessError::PngDecode { ref path, .. }) if path == &shot_path
        ));
    }

    #[test]
    fn parse_uiautomator_xml_edge_cases_match_reference_semantics() {
        // Empty, non-node, and truncated tags
        let empty = parse_uiautomator_xml("", "s0", 1080.0, 2400.0, 0.5);
        assert_eq!(empty.nodes.len(), 0);
        assert!((empty.viewport_width - 1080.0).abs() < 1e-9);

        let truncated = parse_uiautomator_xml(
            r#"<node text="ok" bounds="[0,0][10,10]" /><node text="cut" bounds="[0,0]"#,
            "s1",
            100.0,
            200.0,
            2.0,
        );
        assert_eq!(truncated.nodes.len(), 1);
        assert_eq!(
            truncated.nodes.first().map(|n| n.element_token.as_str()),
            Some("s1:0")
        );

        // Nested nodes, UTF-8 text, duplicate attrs (first wins), single-quoted & unquoted fallback,
        // literal '>' inside value, negative/float/large/malformed/inverted bounds, custom classes.
        let xml = concat!(
            r#"<hierarchy rotation="0">"#,
            r#"<node text="first" text="second" resource-id="" class="androidx.compose.ui.platform.ComposeView" bounds="[-12,-6][108,204]">"#,
            r#"<node text="€12,345 ✓" content-desc="" class="android.widget.EditText" clickable="true" enabled="false" focused="true" bounds="[10.5,20.25][100.5,200.75]" />"#,
            r#"<node foo='single' bare text="unquoted_ok" class="com.app.CustomSwitch" bounds="[1000000000,0][2000000000,300]" />"#,
            r#"<node foo=unquoted text="fallback_val" bounds="[200,200][100,100]" />"#,
            r#"<node text="A > B" bounds="[0,0][30,60]" />"#,
            r#"<node bounds="[ 3 , 6 ][ 33 , 66 ]" />"#,
            r#"<node bounds="3,6,33,66" />"#,
            r#"<node bounds="[1,2][3,4][5]" />"#,
            r#"<node bounds="" />"#,
            r#"</node></hierarchy>"#,
        );
        let tree = parse_uiautomator_xml(xml, "snap42", 900.0, 1800.0, 3.0);
        assert_eq!(tree.nodes.len(), 9);

        // Node 0: duplicate attr (first wins), empty resource-id -> None, default enabled=true, negative bounds
        if let Some(n0) = tree.nodes.first() {
            assert_eq!(n0.element_token, "snap42:0");
            assert_eq!(n0.identifier, None);
            assert_eq!(n0.role, "composeview");
            assert_eq!(n0.label, "first");
            assert_eq!(n0.value.as_deref(), Some("first"));
            assert!(n0.state.enabled);
            assert!(!n0.state.interactive);
            assert!((n0.bounds.x - (-4.0)).abs() < 1e-9);
            assert!((n0.bounds.y - (-2.0)).abs() < 1e-9);
            assert!((n0.bounds.width - 40.0).abs() < 1e-9);
            assert!((n0.bounds.height - 70.0).abs() < 1e-9);
        }

        // Node 1: UTF-8, EditText -> text_field, float bounds, enabled=false, focused=true
        if let Some(n1) = tree.nodes.get(1) {
            assert_eq!(n1.role, "text_field");
            assert_eq!(n1.label, "€12,345 ✓");
            assert_eq!(n1.value.as_deref(), Some("€12,345 ✓"));
            assert!(!n1.state.enabled);
            assert!(n1.state.focused);
            assert!(n1.state.interactive);
            assert!((n1.bounds.x - 3.5).abs() < 1e-9);
            assert!((n1.bounds.width - 30.0).abs() < 1e-9);
        }

        // Node 2: >9-digit integer bounds, single-quoted + bare token skipped
        if let Some(n2) = tree.nodes.get(2) {
            assert_eq!(n2.label, "unquoted_ok");
            assert_eq!(n2.role, "customswitch");
            assert!((n2.bounds.height - 100.0).abs() < 1e-9);
        }

        // Node 3: unquoted attribute fallback + inverted bounds clamped to 0
        if let Some(n3) = tree.nodes.get(3) {
            assert_eq!(n3.label, "fallback_val");
            assert!((n3.bounds.width - 0.0).abs() < 1e-9);
            assert!((n3.bounds.height - 0.0).abs() < 1e-9);
        }

        // Node 4: literal '>' inside attr value matches baseline `find('>')` truncation
        if let Some(n4) = tree.nodes.get(4) {
            assert_eq!(n4.label, "");
            assert_eq!(n4.value, None);
        }

        // Node 5 & 6: spaced brackets and comma-only bounds
        for idx in [5usize, 6usize] {
            if let Some(n) = tree.nodes.get(idx) {
                assert_eq!(n.role, "view");
                assert!((n.bounds.x - 1.0).abs() < 1e-9);
                assert!((n.bounds.y - 2.0).abs() < 1e-9);
                assert!((n.bounds.width - 10.0).abs() < 1e-9);
                assert!((n.bounds.height - 20.0).abs() < 1e-9);
            }
        }

        // Node 7 & 8: invalid 5-number and empty bounds -> zero rect
        for idx in [7usize, 8usize] {
            if let Some(n) = tree.nodes.get(idx) {
                assert!((n.bounds.x - 0.0).abs() < 1e-9);
                assert!((n.bounds.width - 0.0).abs() < 1e-9);
            }
        }
    }
}
