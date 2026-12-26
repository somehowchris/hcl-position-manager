//! iOS and watchOS Simulator driver via `xcrun simctl`.
//!
//! Handles simulator boot, deterministic `status_bar` override, Dark/Light/Dynamic Type/Reduce
//! Motion, push payload and deep-link injection, Live Activity / Widget / watchOS companion
//! capture, and the `XCUITest` bridge.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde::Deserialize;
use serde_json::json;

use crate::a11y::{A11yNode, A11yRect, A11yState, A11yTree};
use crate::cli::DriverKind;
use crate::driver::{DriverCapabilities, DriverObservation};
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::RgbaImage;
use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode};

/// Apple Simulator family targeted by [`IosSimulatorDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleSimFamily {
    /// iOS / iPadOS simulator (`xcrun simctl`).
    Ios,
    /// watchOS companion simulator (`xcrun simctl` paired device).
    WatchOs,
}

/// iOS / watchOS Simulator driver.
#[derive(Debug)]
pub struct IosSimulatorDriver {
    family: AppleSimFamily,
    device_udid: String,
    xcuitest_xctestrun: Option<String>,
    snapshot_counter: u32,
    last_tree: Option<A11yTree>,
}

impl IosSimulatorDriver {
    /// Default iOS Simulator driver targeting `booted` (or `HPM_IOS_SIM_UDID` env).
    #[must_use]
    pub fn ios_default() -> Self {
        let udid = std::env::var("HPM_IOS_SIM_UDID").unwrap_or_else(|_| "booted".to_owned());
        let xctestrun = std::env::var("HPM_IOS_XCTESTRUN").ok();
        Self {
            family: AppleSimFamily::Ios,
            device_udid: udid,
            xcuitest_xctestrun: xctestrun,
            snapshot_counter: 0,
            last_tree: None,
        }
    }

    /// Default watchOS companion Simulator driver targeting `HPM_WATCHOS_SIM_UDID` or `booted`.
    #[must_use]
    pub fn watchos_default() -> Self {
        let udid = std::env::var("HPM_WATCHOS_SIM_UDID").unwrap_or_else(|_| "booted".to_owned());
        let xctestrun = std::env::var("HPM_WATCHOS_XCTESTRUN").ok();
        Self {
            family: AppleSimFamily::WatchOs,
            device_udid: udid,
            xcuitest_xctestrun: xctestrun,
            snapshot_counter: 0,
            last_tree: None,
        }
    }

    /// Return the corresponding [`DriverKind`].
    #[must_use]
    pub const fn kind(&self) -> DriverKind {
        match self.family {
            AppleSimFamily::Ios => DriverKind::Ios,
            AppleSimFamily::WatchOs => DriverKind::Watchos,
        }
    }

    /// Static driver capability summary.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            driver: self.kind(),
            supports_cua_protocol: false,
            supports_motion_capture: true,
            supports_deterministic_status_bar: true,
            a11y_backend: "XCUITest XCUIApplication accessibility hierarchy bridge".to_owned(),
            capture_backend: match self.family {
                AppleSimFamily::Ios => {
                    "xcrun simctl io screenshot (App + Dynamic Island + WidgetKit)".to_owned()
                }
                AppleSimFamily::WatchOs => {
                    "xcrun simctl io screenshot (watchOS companion + Smart Stack)".to_owned()
                }
            },
        }
    }

    /// Build exact `xcrun simctl` commands for deterministic status bar, appearance, Dynamic Type,
    /// and Reduce Motion configuration.
    #[must_use]
    pub fn deterministic_simctl_plan(
        udid: &str,
        family: AppleSimFamily,
        env: &DeterministicEnv,
    ) -> Vec<Vec<String>> {
        let appearance = match env.theme {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        };
        let content_size = map_font_scale_to_dynamic_type(env.font_scale);
        let mut cmds = Vec::new();

        if udid != "booted" {
            cmds.push(vec![
                "xcrun".to_owned(),
                "simctl".to_owned(),
                "bootstatus".to_owned(),
                udid.to_owned(),
                "-b".to_owned(),
            ]);
        }

        if family == AppleSimFamily::Ios {
            cmds.push(vec![
                "xcrun".to_owned(),
                "simctl".to_owned(),
                "status_bar".to_owned(),
                udid.to_owned(),
                "override".to_owned(),
                "--time".to_owned(),
                env.frozen_clock.clone(),
                "--dataNetwork".to_owned(),
                "5g".to_owned(),
                "--wifiMode".to_owned(),
                "active".to_owned(),
                "--wifiBars".to_owned(),
                "3".to_owned(),
                "--cellularMode".to_owned(),
                "active".to_owned(),
                "--cellularBars".to_owned(),
                "4".to_owned(),
                "--batteryState".to_owned(),
                "charged".to_owned(),
                "--batteryLevel".to_owned(),
                "100".to_owned(),
            ]);
        }

        cmds.push(vec![
            "xcrun".to_owned(),
            "simctl".to_owned(),
            "ui".to_owned(),
            udid.to_owned(),
            "appearance".to_owned(),
            appearance.to_owned(),
        ]);

        cmds.push(vec![
            "xcrun".to_owned(),
            "simctl".to_owned(),
            "ui".to_owned(),
            udid.to_owned(),
            "content_size".to_owned(),
            content_size.to_owned(),
        ]);

        let reduce_motion_flag = if env.reduce_motion { "1" } else { "0" };
        cmds.push(vec![
            "xcrun".to_owned(),
            "simctl".to_owned(),
            "spawn".to_owned(),
            udid.to_owned(),
            "defaults".to_owned(),
            "write".to_owned(),
            "com.apple.Accessibility".to_owned(),
            "ReduceMotionEnabled".to_owned(),
            "-int".to_owned(),
            reduce_motion_flag.to_owned(),
        ]);

        cmds
    }

    /// Build `xcodebuild test-without-building` arguments for driving an `XCUITest` bridge action.
    #[must_use]
    pub fn build_xcuitest_bridge_command(
        xctestrun: &str,
        udid: &str,
        action_json_path: &Path,
        a11y_out_path: &Path,
    ) -> Vec<String> {
        vec![
            "xcodebuild".to_owned(),
            "test-without-building".to_owned(),
            "-xctestrun".to_owned(),
            xctestrun.to_owned(),
            "-destination".to_owned(),
            format!("id={udid}"),
            format!("TEST_RUNNER_HPM_ACTION_JSON={}", action_json_path.display()),
            format!("TEST_RUNNER_HPM_A11Y_OUT={}", a11y_out_path.display()),
        ]
    }

    /// Prepare simulator boot, status-bar freeze, appearance, Dynamic Type, and app launch.
    pub fn prepare_scenario(
        &mut self,
        scenario: &ScenarioSpec,
        _work_dir: &Path,
    ) -> HarnessResult<Vec<String>> {
        self.last_tree = None;
        let plan = Self::deterministic_simctl_plan(&self.device_udid, self.family, &scenario.env);
        let mut trace = run_simctl_plan(&plan)?;
        if let Some(bundle_id) = &scenario.app_target {
            let launch_cmd = vec![
                "xcrun".to_owned(),
                "simctl".to_owned(),
                "launch".to_owned(),
                self.device_udid.clone(),
                bundle_id.clone(),
            ];
            run_argv(&launch_cmd)?;
            trace.push(launch_cmd.join(" "));
        }
        Ok(trace)
    }

    /// Execute one scenario step on iOS / watchOS Simulator.
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
        work_dir: &Path,
    ) -> HarnessResult<DriverObservation> {
        let mut trace = Vec::new();
        let a11y_out = work_dir.join("ios-a11y.json");

        match action {
            StepAction::Snapshot | StepAction::CaptureMotion { .. } => {}
            StepAction::DeepLink { url } => {
                let cmd = vec![
                    "xcrun".to_owned(),
                    "simctl".to_owned(),
                    "openurl".to_owned(),
                    self.device_udid.clone(),
                    url.clone(),
                ];
                run_argv(&cmd)?;
                trace.push(cmd.join(" "));
            }
            StepAction::PushNotification {
                bundle_id,
                title,
                body,
            } => {
                let payload_path = work_dir.join("apns-payload.json");
                let payload = json!({
                    "aps": {
                        "alert": { "title": title, "body": body },
                        "sound": "default"
                    }
                });
                let bytes = serde_json::to_vec_pretty(&payload)
                    .map_err(|err| HarnessError::json("encoding APNs payload", err))?;
                fs::write(&payload_path, bytes)
                    .map_err(|err| HarnessError::io(&payload_path, err))?;
                let cmd = vec![
                    "xcrun".to_owned(),
                    "simctl".to_owned(),
                    "push".to_owned(),
                    self.device_udid.clone(),
                    bundle_id.clone(),
                    payload_path.display().to_string(),
                ];
                run_argv(&cmd)?;
                trace.push(cmd.join(" "));
            }
            StepAction::SetEnvironment { env } => {
                let plan = Self::deterministic_simctl_plan(&self.device_udid, self.family, env);
                trace.extend(run_simctl_plan(&plan)?);
            }
            StepAction::Click { .. } | StepAction::SetValue { .. } => {
                let xctestrun = self.xcuitest_xctestrun.as_deref().ok_or_else(|| {
                    HarnessError::driver(
                        self.kind().as_str(),
                        "interactive iOS/watchOS steps require HPM_IOS_XCTESTRUN (or HPM_WATCHOS_XCTESTRUN) for the XCUITest bridge",
                    )
                })?;
                let action_json = work_dir.join("xcuitest-action.json");
                let bytes = serde_json::to_vec_pretty(action)
                    .map_err(|err| HarnessError::json("encoding XCUITest action", err))?;
                fs::write(&action_json, bytes)
                    .map_err(|err| HarnessError::io(&action_json, err))?;
                let cmd = Self::build_xcuitest_bridge_command(
                    xctestrun,
                    &self.device_udid,
                    &action_json,
                    &a11y_out,
                );
                run_argv(&cmd)?;
                trace.push(cmd.join(" "));
            }
        }

        let shot_path = work_dir.join("ios-capture.png");
        let shot_cmd = vec![
            "xcrun".to_owned(),
            "simctl".to_owned(),
            "io".to_owned(),
            self.device_udid.clone(),
            "screenshot".to_owned(),
            "--type=png".to_owned(),
            shot_path.display().to_string(),
        ];
        run_argv(&shot_cmd)?;
        trace.push(shot_cmd.join(" "));

        let screenshot = RgbaImage::load_png(&shot_path)?;
        self.snapshot_counter = self.snapshot_counter.saturating_add(1);
        let a11y = if a11y_out.exists() {
            let raw =
                fs::read_to_string(&a11y_out).map_err(|err| HarnessError::io(&a11y_out, err))?;
            serde_json::from_str(&raw)
                .map_err(|err| HarnessError::json("parsing XCUITest a11y dump", err))?
        } else {
            A11yTree {
                snapshot_id: format!("s{:08x}", self.snapshot_counter),
                platform: self.kind().as_str().to_owned(),
                viewport_width: f64::from(screenshot.width()),
                viewport_height: f64::from(screenshot.height()),
                nodes: vec![A11yNode {
                    element_token: format!("s{:08x}:0", self.snapshot_counter),
                    identifier: Some(scenario.surface.clone()),
                    role: "application".to_owned(),
                    label: scenario.name.clone(),
                    value: None,
                    parent_token: None,
                    depth: 0,
                    bounds: A11yRect::new(
                        0.0,
                        0.0,
                        f64::from(screenshot.width()),
                        f64::from(screenshot.height()),
                    ),
                    state: A11yState::default(),
                    contrast: None,
                }],
            }
        };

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

    /// Clear `status_bar override` when leaving a scenario.
    pub fn teardown_scenario(&mut self, _scenario: &ScenarioSpec) -> HarnessResult<()> {
        if self.family == AppleSimFamily::Ios {
            let _ = run_argv(&[
                "xcrun".to_owned(),
                "simctl".to_owned(),
                "status_bar".to_owned(),
                self.device_udid.clone(),
                "clear".to_owned(),
            ]);
        }
        Ok(())
    }
}

/// Summary of an Apple Simulator device parsed from `xcrun simctl list devices --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimDeviceInfo {
    /// Simulator UDID.
    pub udid: String,
    /// Display name (e.g. `"iPhone 16 Pro"` or `"Apple Watch Series 10 (46mm)"`).
    pub name: String,
    /// Runtime state (`"Booted"`, `"Shutdown"`).
    pub state: String,
    /// Runtime identifier string.
    pub runtime: String,
}

#[derive(Debug, Deserialize)]
struct SimctlListResponse {
    devices: std::collections::BTreeMap<String, Vec<SimctlDeviceWire>>,
}

#[derive(Debug, Deserialize)]
struct SimctlDeviceWire {
    udid: String,
    name: String,
    state: String,
    #[serde(rename = "isAvailable", default)]
    is_available: bool,
}

/// Parse `xcrun simctl list devices --json` stdout into available simulators.
pub fn parse_simctl_devices_json(raw: &str) -> HarnessResult<Vec<SimDeviceInfo>> {
    let parsed: SimctlListResponse = serde_json::from_str(raw)
        .map_err(|err| HarnessError::json("parsing simctl devices JSON", err))?;
    let mut out = Vec::new();
    for (runtime, list) in parsed.devices {
        for dev in list {
            if dev.is_available {
                out.push(SimDeviceInfo {
                    udid: dev.udid,
                    name: dev.name,
                    state: dev.state,
                    runtime: runtime.clone(),
                });
            }
        }
    }
    Ok(out)
}

fn map_font_scale_to_dynamic_type(scale: f64) -> &'static str {
    if scale <= 0.85 {
        "small"
    } else if scale <= 1.05 {
        "large"
    } else if scale <= 1.25 {
        "extra-large"
    } else if scale <= 1.50 {
        "extra-extra-large"
    } else {
        "accessibility-large"
    }
}

/// Execute a deterministic `simctl` plan, treating `boot`/`bootstatus` as an explicit barrier
/// before running independent `status_bar`, `appearance`, `content_size`, and accessibility
/// overrides concurrently while preserving canonical trace order and first-error-by-index semantics.
fn run_simctl_plan(commands: &[Vec<String>]) -> HarnessResult<Vec<String>> {
    if let Some((first, rest)) = commands.split_first()
        && matches!(
            first.get(2).map(String::as_str),
            Some("boot" | "bootstatus")
        )
    {
        run_argv(first)?;
        let mut trace = Vec::with_capacity(commands.len());
        trace.push(first.join(" "));
        trace.extend(run_argv_parallel(rest)?);
        return Ok(trace);
    }
    run_argv_parallel(commands)
}

fn run_argv_parallel(commands: &[Vec<String>]) -> HarnessResult<Vec<String>> {
    if commands.is_empty() {
        return Ok(Vec::new());
    }
    if let [single] = commands {
        run_argv(single)?;
        return Ok(vec![single.join(" ")]);
    }

    let results: Vec<HarnessResult<()>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(commands.len());
        for cmd in commands {
            handles.push(scope.spawn(move || run_argv(cmd)));
        }
        let mut out = Vec::with_capacity(handles.len());
        for (idx, handle) in handles.into_iter().enumerate() {
            let res = handle.join().unwrap_or_else(|_| {
                let program = commands
                    .get(idx)
                    .and_then(|cmd| cmd.first())
                    .cloned()
                    .unwrap_or_else(|| "<unknown>".to_owned());
                Err(HarnessError::Command {
                    program,
                    message: "command worker thread panicked".to_owned(),
                })
            });
            out.push(res);
        }
        out
    });

    for res in results {
        res?;
    }

    Ok(commands.iter().map(|cmd| cmd.join(" ")).collect())
}

fn run_argv(command_line: &[String]) -> HarnessResult<()> {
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{AppleSimFamily, IosSimulatorDriver, parse_simctl_devices_json};
    #[cfg(unix)]
    use super::{run_argv_parallel, run_simctl_plan};
    use crate::scenario::{DeterministicEnv, ThemeMode};

    #[test]
    fn builds_ios_status_bar_override_and_dynamic_type_plan() {
        let cmds = IosSimulatorDriver::deterministic_simctl_plan(
            "SIM-UUID-123",
            AppleSimFamily::Ios,
            &DeterministicEnv {
                theme: ThemeMode::Dark,
                reduce_motion: true,
                font_scale: 1.6,
                frozen_clock: "09:41".to_owned(),
                scale_factor: 3.0,
            },
        );
        assert!(
            cmds.iter()
                .any(|c| c.contains(&"status_bar".to_owned()) && c.contains(&"09:41".to_owned()))
        );
        assert!(
            cmds.iter()
                .any(|c| c.contains(&"appearance".to_owned()) && c.contains(&"dark".to_owned()))
        );
        assert!(
            cmds.iter()
                .any(|c| c.contains(&"accessibility-large".to_owned()))
        );
    }

    #[test]
    fn parses_simctl_list_devices_json() {
        let json = r#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
                    {"udid": "U-1", "name": "iPhone 16 Pro", "state": "Booted", "isAvailable": true},
                    {"udid": "U-2", "name": "Old", "state": "Shutdown", "isAvailable": false}
                ],
                "com.apple.CoreSimulator.SimRuntime.watchOS-11-2": [
                    {"udid": "W-1", "name": "Apple Watch Series 10 (46mm)", "state": "Booted", "isAvailable": true}
                ]
            }
        }"#;
        let devices = parse_simctl_devices_json(json).expect("valid simctl JSON");
        assert_eq!(devices.len(), 2);
        assert!(devices.iter().any(|d| d.name.contains("iPhone 16 Pro")));
        assert!(devices.iter().any(|d| d.name.contains("Apple Watch")));
    }

    #[cfg(unix)]
    #[test]
    fn run_simctl_plan_enforces_boot_barrier_trace_order_and_first_error() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let marker = tmp.path().join("booted.flag");
        let script = tmp.path().join("fake-xcrun.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 case \"$2\" in\n\
                   bootstatus)\n\
                     sleep 0.05\n\
                     : > '{}'\n\
                     ;;\n\
                   status_bar)\n\
                     [ -f '{}' ] || {{ echo 'boot barrier violated' >&2; exit 2; }}\n\
                     sleep 0.06\n\
                     ;;\n\
                   ui)\n\
                     [ -f '{}' ] || {{ echo 'boot barrier violated' >&2; exit 2; }}\n\
                     sleep 0.01\n\
                     ;;\n\
                   spawn)\n\
                     [ -f '{}' ] || {{ echo 'boot barrier violated' >&2; exit 2; }}\n\
                     sleep 0.03\n\
                     ;;\n\
                 esac\n",
                marker.display(),
                marker.display(),
                marker.display(),
                marker.display()
            ),
        )
        .expect("write fake-xcrun");
        let mut perms = fs::metadata(&script).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod");
        let bin = script.display().to_string();

        let plan = vec![
            vec![
                bin.clone(),
                "simctl".to_owned(),
                "bootstatus".to_owned(),
                "UDID".to_owned(),
            ],
            vec![
                bin.clone(),
                "simctl".to_owned(),
                "status_bar".to_owned(),
                "UDID".to_owned(),
            ],
            vec![
                bin.clone(),
                "simctl".to_owned(),
                "ui".to_owned(),
                "UDID".to_owned(),
                "appearance".to_owned(),
            ],
            vec![
                bin,
                "simctl".to_owned(),
                "spawn".to_owned(),
                "UDID".to_owned(),
                "defaults".to_owned(),
            ],
        ];
        let trace = run_simctl_plan(&plan).expect("plan succeeds with boot barrier");
        let expected: Vec<String> = plan.iter().map(|c| c.join(" ")).collect();
        assert_eq!(trace, expected);

        // First-error-by-index: slower index-0 error must win over faster index-1 error
        let fail_script = tmp.path().join("fail.sh");
        fs::write(
            &fail_script,
            "#!/bin/sh\nsleep \"$1\"\necho \"$2\" >&2\nexit 1\n",
        )
        .expect("write fail.sh");
        let mut fperms = fs::metadata(&fail_script).expect("meta").permissions();
        fperms.set_mode(0o755);
        fs::set_permissions(&fail_script, fperms).expect("chmod");
        let fbin = fail_script.display().to_string();

        let err = run_argv_parallel(&[
            vec![fbin.clone(), "0.06".to_owned(), "ios-err-first".to_owned()],
            vec![fbin, "0.01".to_owned(), "ios-err-second".to_owned()],
        ])
        .expect_err("must fail");
        assert!(
            err.to_string().contains("ios-err-first"),
            "expected first-by-index error, got: {err}"
        );
    }
}
