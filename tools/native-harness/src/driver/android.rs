//! Android Emulator driver via `adb`.
//!
//! Configures System UI Demo Mode (`09:41`, 100% battery), `uiautomator dump` XML accessibility
//! parsing, `screencap`, dark/light/font-scale/animation-scale, deep-link (`am start`), and
//! Jetpack Glance widget capture.

use std::fs;
use std::path::Path;
use std::process::Command;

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
        let prefix = |args: &[&str]| -> Vec<String> {
            let mut v = vec!["adb".to_owned()];
            if let Some(s) = serial {
                v.push("-s".to_owned());
                v.push(s.to_owned());
            }
            for a in args {
                v.push((*a).to_owned());
            }
            v
        };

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
            prefix(&[
                "shell",
                "settings",
                "put",
                "global",
                "sysui_demo_allowed",
                "1",
            ]),
            prefix(&[
                "shell",
                "am",
                "broadcast",
                "-a",
                "com.android.systemui.demo",
                "-e",
                "command",
                "enter",
            ]),
            prefix(&[
                "shell",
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
            prefix(&[
                "shell",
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
            prefix(&[
                "shell",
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
            prefix(&[
                "shell",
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
            prefix(&["shell", "cmd", "uimode", "night", night]),
            prefix(&[
                "shell",
                "settings",
                "put",
                "system",
                "font_scale",
                &font_scale,
            ]),
            prefix(&[
                "shell",
                "settings",
                "put",
                "global",
                "window_animation_scale",
                anim_scale,
            ]),
            prefix(&[
                "shell",
                "settings",
                "put",
                "global",
                "transition_animation_scale",
                anim_scale,
            ]),
            prefix(&[
                "shell",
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
        for cmd in Self::deterministic_adb_plan(self.serial.as_deref(), &scenario.env) {
            run_argv(&cmd)?;
            trace.push(cmd.join(" "));
        }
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
                for cmd in Self::deterministic_adb_plan(self.serial.as_deref(), env) {
                    run_argv(&cmd)?;
                    trace.push(cmd.join(" "));
                }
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
        let screenshot = RgbaImage::load_png(&shot_path)?;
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
    let mut nodes = Vec::new();
    let mut cursor = xml;
    let mut idx: usize = 0;

    while let Some(start) = cursor.find("<node ") {
        let Some(after_start) = cursor.get(start..) else {
            break;
        };
        let Some(end) = after_start.find('>') else {
            break;
        };
        let Some(tag) = after_start.get(..end) else {
            break;
        };

        let resource_id = extract_xml_attr(tag, "resource-id").filter(|s| !s.is_empty());
        let class_name =
            extract_xml_attr(tag, "class").unwrap_or_else(|| "android.view.View".to_owned());
        let text = extract_xml_attr(tag, "text").unwrap_or_default();
        let content_desc = extract_xml_attr(tag, "content-desc").unwrap_or_default();
        let enabled = extract_xml_attr(tag, "enabled").is_none_or(|v| v == "true");
        let focused = extract_xml_attr(tag, "focused").is_some_and(|v| v == "true");
        let clickable = extract_xml_attr(tag, "clickable").is_some_and(|v| v == "true");
        let bounds_raw = extract_xml_attr(tag, "bounds").unwrap_or_default();
        let bounds = parse_android_bounds(&bounds_raw, scale);

        let label = if content_desc.is_empty() {
            text.clone()
        } else {
            content_desc
        };
        let role = simplify_android_role(&class_name);

        nodes.push(A11yNode {
            element_token: format!("{snapshot_id}:{idx}"),
            identifier: resource_id,
            role,
            label,
            value: if text.is_empty() { None } else { Some(text) },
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

        let Some(next) = after_start.get(end.saturating_add(1)..) else {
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

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let pos = tag.find(&needle)?;
    let rest = tag.get(pos.saturating_add(needle.len())..)?;
    let end = rest.find('"')?;
    rest.get(..end).map(str::to_owned)
}

fn parse_android_bounds(raw: &str, density: f64) -> A11yRect {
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
    let short = class_name.rsplit('.').next().unwrap_or(class_name);
    match short {
        "Button" | "ImageButton" => "button".to_owned(),
        "TextView" => "static_text".to_owned(),
        "EditText" => "text_field".to_owned(),
        "Switch" | "CheckBox" => "switch".to_owned(),
        other => other.to_ascii_lowercase(),
    }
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
    use super::{AndroidEmulatorDriver, parse_uiautomator_xml};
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
}
