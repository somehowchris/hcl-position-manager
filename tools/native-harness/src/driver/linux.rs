//! Linux native desktop driver: Wayland/X11/Xvfb + `cua-driver` + AT-SPI2 + `grim`/`import`
//! screenshot capture and deterministic theme/DPI environment setup.

use std::path::Path;
use std::process::Command;

use crate::a11y::A11yTree;
use crate::cli::DriverKind;
use crate::driver::cua::{CuaClient, parse_cua_window_state};
use crate::driver::{DriverCapabilities, DriverObservation};
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::RgbaImage;
use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode};

/// Display server transport detected or configured on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxDisplayBackend {
    /// Native Wayland compositor (`CUA_DRIVER_RS_ENABLE_WAYLAND=1`, `grim` capture).
    Wayland,
    /// X11 or headless `Xvfb` virtual framebuffer (`DISPLAY=:99`, `import` / `cua-driver` capture).
    X11OrXvfb,
}

/// Linux desktop UI test driver.
#[derive(Debug)]
pub struct LinuxDriver {
    cua: CuaClient,
    backend: LinuxDisplayBackend,
    last_tree: Option<A11yTree>,
    env_vars: Vec<(String, String)>,
}

impl Default for LinuxDriver {
    fn default() -> Self {
        let backend = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            LinuxDisplayBackend::Wayland
        } else {
            LinuxDisplayBackend::X11OrXvfb
        };
        Self {
            cua: CuaClient::new("hpm-linux-ci"),
            backend,
            last_tree: None,
            env_vars: Vec::new(),
        }
    }
}

impl LinuxDriver {
    /// Return static capabilities of `LinuxDriver`.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            driver: DriverKind::Linux,
            supports_cua_protocol: true,
            supports_motion_capture: true,
            supports_deterministic_status_bar: false,
            a11y_backend: "cua-driver / AT-SPI2 (D-Bus)".to_owned(),
            capture_backend: match self.backend {
                LinuxDisplayBackend::Wayland => "cua-driver + grim (Wayland)".to_owned(),
                LinuxDisplayBackend::X11OrXvfb => "cua-driver + Xvfb/ImageMagick import".to_owned(),
            },
        }
    }

    /// Build deterministic theme, DPI, font-scale, and Reduce Motion environment variables for Linux apps.
    #[must_use]
    pub fn deterministic_env_plan(
        env: &DeterministicEnv,
        backend: LinuxDisplayBackend,
    ) -> Vec<(String, String)> {
        let gtk_theme = match env.theme {
            ThemeMode::Light => "Adwaita",
            ThemeMode::Dark => "Adwaita:dark",
        };
        let mut vars = vec![
            ("GTK_THEME".to_owned(), gtk_theme.to_owned()),
            ("HPM_TEST_FIXTURE_MODE".to_owned(), "1".to_owned()),
            (
                "HPM_TEST_THEME".to_owned(),
                match env.theme {
                    ThemeMode::Light => "light".to_owned(),
                    ThemeMode::Dark => "dark".to_owned(),
                },
            ),
            (
                "HPM_TEST_DISABLE_MOTION".to_owned(),
                if env.reduce_motion { "1" } else { "0" }.to_owned(),
            ),
            ("HPM_TEST_CVD".to_owned(), "off".to_owned()),
            ("HPM_TEST_CONTRAST".to_owned(), "standard".to_owned()),
            ("HPM_TEST_LOCALE".to_owned(), "en-US".to_owned()),
            ("HPM_TEST_FROZEN_CLOCK".to_owned(), env.frozen_clock.clone()),
            (
                "GDK_SCALE".to_owned(),
                format!("{:.0}", env.scale_factor.max(1.0)),
            ),
            (
                "QT_SCALE_FACTOR".to_owned(),
                format!("{:.2}", env.scale_factor),
            ),
            ("GTK_MODULES".to_owned(), "gail:atk-bridge".to_owned()),
            ("NO_AT_BRIDGE".to_owned(), "0".to_owned()),
            ("ACCESSIBILITY_ENABLED".to_owned(), "1".to_owned()),
        ];
        if backend == LinuxDisplayBackend::Wayland {
            vars.push(("CUA_DRIVER_RS_ENABLE_WAYLAND".to_owned(), "1".to_owned()));
        }
        vars
    }

    /// Prepare deterministic Linux display & `cua-driver` session for `scenario`.
    pub fn prepare_scenario(
        &mut self,
        scenario: &ScenarioSpec,
        _work_dir: &Path,
    ) -> HarnessResult<Vec<String>> {
        self.env_vars = Self::deterministic_env_plan(&scenario.env, self.backend);
        self.last_tree = None;
        let _ = self.cua.start_session()?;
        let mut trace = vec![format!(
            "linux: configured {} deterministic env vars ({:?})",
            self.env_vars.len(),
            self.backend
        )];

        if let Some(app) = &scenario.app_target {
            let launch_args = serde_json::json!({
                "session": self.cua.session,
                "app": app,
            });
            let _ = self.cua.invoke("launch_app", &launch_args)?;
            trace.push(format!("cua-driver launch_app {app}"));
        }
        Ok(trace)
    }

    /// Execute a scenario step via `cua-driver` (with `grim`/`import` screenshot fallback).
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
        work_dir: &Path,
    ) -> HarnessResult<DriverObservation> {
        let shot_path = work_dir.join("linux-capture.png");
        let mut trace = Vec::new();

        match action {
            StepAction::Snapshot | StepAction::CaptureMotion { .. } => {}
            StepAction::Click { target } => {
                let token = self.resolve_token(target)?;
                let step = self.cua.click_step(&token);
                let batch = self.cua.build_run_steps_args(vec![step], false);
                let _ = self.cua.invoke("run_steps", &batch)?;
                trace.push(format!("cua-driver run_steps click {token}"));
            }
            StepAction::SetValue { target, value } => {
                let token = self.resolve_token(target)?;
                let step = self.cua.set_value_step(&token, value);
                let batch = self.cua.build_run_steps_args(vec![step], false);
                let _ = self.cua.invoke("run_steps", &batch)?;
                trace.push(format!("cua-driver run_steps set_value {token}"));
            }
            StepAction::DeepLink { url } => {
                run_helper_cmd("xdg-open", &[url])?;
                trace.push(format!("xdg-open {url}"));
            }
            StepAction::PushNotification { title, body, .. } => {
                run_helper_cmd("notify-send", &[title, body])?;
                trace.push(format!("notify-send '{title}'"));
            }
            StepAction::SetEnvironment { env } => {
                self.env_vars = Self::deterministic_env_plan(env, self.backend);
                trace.push(format!("linux: updated theme={:?}", env.theme));
            }
        }

        let obs_args =
            self.cua
                .build_get_window_state_args(self.last_tree.is_some(), Some(&shot_path), None);
        let raw_state = self.cua.invoke("get_window_state", &obs_args)?;
        trace.push("cua-driver get_window_state (elements + screenshot)".to_owned());

        let a11y = parse_cua_window_state(
            &raw_state,
            "linux",
            f64::from(scenario.viewport.width),
            f64::from(scenario.viewport.height),
        )?;

        if !shot_path.exists() {
            self.capture_fallback_screenshot(&shot_path)?;
            trace.push(format!("linux fallback screenshot via {:?}", self.backend));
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
                "linux",
                "no accessibility snapshot captured yet; run a snapshot step before acting",
            )
        })?;
        let matches = tree.find_by_query(query);
        matches
            .first()
            .map(|n| n.element_token.clone())
            .ok_or_else(|| {
                HarnessError::driver(
                    "linux",
                    format!(
                        "element matching '{query}' not found in snapshot {}",
                        tree.snapshot_id
                    ),
                )
            })
    }

    fn capture_fallback_screenshot(&self, out: &Path) -> HarnessResult<()> {
        let out_str = out.display().to_string();
        match self.backend {
            LinuxDisplayBackend::Wayland => run_helper_cmd("grim", &[&out_str]),
            LinuxDisplayBackend::X11OrXvfb => {
                run_helper_cmd("import", &["-window", "root", &out_str])
            }
        }
    }
}

fn run_helper_cmd(program: &str, args: &[&str]) -> HarnessResult<()> {
    let output =
        Command::new(program)
            .args(args)
            .output()
            .map_err(|err| HarnessError::Command {
                program: program.to_owned(),
                message: err.to_string(),
            })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HarnessError::Command {
            program: program.to_owned(),
            message: format!("exited with {}: {}", output.status, stderr.trim()),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LinuxDisplayBackend, LinuxDriver};
    use crate::scenario::{DeterministicEnv, ThemeMode};

    #[test]
    fn builds_deterministic_wayland_and_x11_env() {
        let env = DeterministicEnv {
            theme: ThemeMode::Dark,
            reduce_motion: true,
            scale_factor: 2.0,
            ..DeterministicEnv::default()
        };
        let vars = LinuxDriver::deterministic_env_plan(&env, LinuxDisplayBackend::Wayland);
        assert!(
            vars.iter()
                .any(|(k, v)| k == "GTK_THEME" && v == "Adwaita:dark")
        );
        assert!(
            vars.iter()
                .any(|(k, v)| k == "CUA_DRIVER_RS_ENABLE_WAYLAND" && v == "1")
        );
        assert!(
            vars.iter()
                .any(|(k, v)| k == "ACCESSIBILITY_ENABLED" && v == "1")
        );
    }
}
