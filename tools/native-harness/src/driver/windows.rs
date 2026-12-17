//! Windows native desktop driver: `cua-driver` / UI Automation (UIA) + Windows Graphics Capture.

use std::path::Path;
use std::process::Command;

use crate::a11y::A11yTree;
use crate::cli::DriverKind;
use crate::driver::cua::{CuaClient, parse_cua_window_state};
use crate::driver::{DriverCapabilities, DriverObservation};
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::RgbaImage;
use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode};

/// Windows desktop UI test driver backed by `cua-driver` (UIA + Graphics Capture).
#[derive(Debug)]
pub struct WindowsDriver {
    cua: CuaClient,
    last_tree: Option<A11yTree>,
}

impl Default for WindowsDriver {
    fn default() -> Self {
        Self {
            cua: CuaClient::new("hpm-windows-ci"),
            last_tree: None,
        }
    }
}

impl WindowsDriver {
    /// Static capability report for Windows.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            driver: DriverKind::Windows,
            supports_cua_protocol: true,
            supports_motion_capture: true,
            supports_deterministic_status_bar: false,
            a11y_backend: "cua-driver / Microsoft UI Automation (UIA)".to_owned(),
            capture_backend: "cua-driver + Windows Graphics Capture (WGC)".to_owned(),
        }
    }

    /// Build deterministic PowerShell commands for Windows Light/Dark app theme and Reduce Motion.
    #[must_use]
    pub fn deterministic_setup_commands(env: &DeterministicEnv) -> Vec<Vec<String>> {
        let apps_use_light = match env.theme {
            ThemeMode::Light => "1",
            ThemeMode::Dark => "0",
        };
        let anim_enabled = if env.reduce_motion { "0" } else { "1" };
        vec![
            vec![
                "powershell".to_owned(),
                "-NoProfile".to_owned(),
                "-NonInteractive".to_owned(),
                "-Command".to_owned(),
                format!(
                    "Set-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize -Name AppsUseLightTheme -Value {apps_use_light}"
                ),
            ],
            vec![
                "powershell".to_owned(),
                "-NoProfile".to_owned(),
                "-NonInteractive".to_owned(),
                "-Command".to_owned(),
                format!(
                    "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop\\WindowMetrics' -Name MinAnimate -Value '{anim_enabled}'"
                ),
            ],
        ]
    }

    /// Prepare Windows UIA & `cua-driver` session.
    pub fn prepare_scenario(
        &mut self,
        scenario: &ScenarioSpec,
        _work_dir: &Path,
    ) -> HarnessResult<Vec<String>> {
        self.last_tree = None;
        let mut trace = Vec::new();
        for cmd in Self::deterministic_setup_commands(&scenario.env) {
            run_argv(&cmd)?;
            trace.push(cmd.join(" "));
        }
        let _ = self.cua.start_session()?;
        if let Some(app) = &scenario.app_target {
            let _ = self.cua.invoke(
                "launch_app",
                &serde_json::json!({ "session": self.cua.session, "app": app }),
            )?;
            trace.push(format!("cua-driver launch_app {app}"));
        }
        Ok(trace)
    }

    /// Execute one scenario step on Windows via `cua-driver` (UIA + Graphics Capture).
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
        work_dir: &Path,
    ) -> HarnessResult<DriverObservation> {
        let shot_path = work_dir.join("windows-capture.png");
        let mut trace = Vec::new();

        match action {
            StepAction::Snapshot | StepAction::CaptureMotion { .. } => {}
            StepAction::Click { target } => {
                let token = self.resolve_token(target)?;
                let batch = self
                    .cua
                    .build_run_steps_args(vec![self.cua.click_step(&token)], false);
                let _ = self.cua.invoke("run_steps", &batch)?;
                trace.push(format!("cua-driver click {token}"));
            }
            StepAction::SetValue { target, value } => {
                let token = self.resolve_token(target)?;
                let batch = self
                    .cua
                    .build_run_steps_args(vec![self.cua.set_value_step(&token, value)], false);
                let _ = self.cua.invoke("run_steps", &batch)?;
                trace.push(format!("cua-driver set_value {token}"));
            }
            StepAction::DeepLink { url } => {
                run_argv(&[
                    "cmd".to_owned(),
                    "/C".to_owned(),
                    "start".to_owned(),
                    String::new(),
                    url.clone(),
                ])?;
                trace.push(format!("cmd /C start {url}"));
            }
            StepAction::PushNotification { title, .. } => {
                trace.push(format!("windows toast placeholder '{title}'"));
            }
            StepAction::SetEnvironment { env } => {
                for cmd in Self::deterministic_setup_commands(env) {
                    run_argv(&cmd)?;
                    trace.push(cmd.join(" "));
                }
            }
        }

        let obs_args =
            self.cua
                .build_get_window_state_args(self.last_tree.is_some(), Some(&shot_path), None);
        let raw_state = self.cua.invoke("get_window_state", &obs_args)?;
        let a11y = parse_cua_window_state(
            &raw_state,
            "windows",
            f64::from(scenario.viewport.width),
            f64::from(scenario.viewport.height),
        )?;

        if !shot_path.exists() {
            return Err(HarnessError::driver(
                "windows",
                format!(
                    "Windows Graphics Capture via cua-driver did not write '{}'",
                    shot_path.display()
                ),
            ));
        }

        let screenshot = RgbaImage::load_png(&shot_path)?;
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

    /// Close the named `cua-driver` session cleanly.
    pub fn teardown_scenario(&mut self, _scenario: &ScenarioSpec) -> HarnessResult<()> {
        let _ = self.cua.end_session();
        Ok(())
    }

    fn resolve_token(&self, query: &str) -> HarnessResult<String> {
        let tree = self.last_tree.as_ref().ok_or_else(|| {
            HarnessError::driver(
                "windows",
                "no UIA snapshot captured yet; run a snapshot step first",
            )
        })?;
        tree.find_by_query(query)
            .first()
            .map(|n| n.element_token.clone())
            .ok_or_else(|| {
                HarnessError::driver("windows", format!("no UIA element matched query '{query}'"))
            })
    }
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
    use super::WindowsDriver;
    use crate::scenario::{DeterministicEnv, ThemeMode};

    #[test]
    fn builds_windows_theme_and_motion_commands() {
        let cmds = WindowsDriver::deterministic_setup_commands(&DeterministicEnv {
            theme: ThemeMode::Dark,
            reduce_motion: true,
            ..DeterministicEnv::default()
        });
        assert_eq!(cmds.len(), 2);
        assert!(
            cmds.first()
                .is_some_and(|c| c.iter().any(|s| s.contains("AppsUseLightTheme -Value 0")))
        );
    }
}
