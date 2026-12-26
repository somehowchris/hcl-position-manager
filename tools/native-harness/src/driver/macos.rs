//! macOS native desktop driver: `cua-driver` / `AXUIElement` + `screencapture` +
//! deterministic Appearance (Light/Dark) and Reduce Motion controls.

use std::path::Path;
use std::process::Command;

use crate::a11y::A11yTree;
use crate::cli::DriverKind;
use crate::driver::cua::{CuaClient, parse_cua_window_state};
use crate::driver::{DriverCapabilities, DriverObservation};
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::RgbaImage;
use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode};

/// macOS desktop UI test driver.
#[derive(Debug)]
pub struct MacOsDriver {
    cua: CuaClient,
    last_tree: Option<A11yTree>,
}

impl Default for MacOsDriver {
    fn default() -> Self {
        Self {
            cua: CuaClient::new("hpm-macos-ci"),
            last_tree: None,
        }
    }
}

impl MacOsDriver {
    /// Static capability report for macOS.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            driver: DriverKind::Macos,
            supports_cua_protocol: true,
            supports_motion_capture: true,
            supports_deterministic_status_bar: false,
            a11y_backend: "cua-driver / AXUIElement (NSAccessibility)".to_owned(),
            capture_backend: "cua-driver + screencapture -x -o".to_owned(),
        }
    }

    /// Build exact macOS `defaults` / `osascript` commands for deterministic Dark/Light & Reduce Motion setup.
    #[must_use]
    pub fn deterministic_setup_commands(env: &DeterministicEnv) -> Vec<Vec<String>> {
        let dark_bool = match env.theme {
            ThemeMode::Light => "false",
            ThemeMode::Dark => "true",
        };
        let reduce_motion = if env.reduce_motion { "true" } else { "false" };
        vec![
            vec![
                "osascript".to_owned(),
                "-e".to_owned(),
                format!(
                    "tell application \"System Events\" to tell appearance preferences to set dark mode to {dark_bool}"
                ),
            ],
            vec![
                "defaults".to_owned(),
                "write".to_owned(),
                "com.apple.universalaccess".to_owned(),
                "reduceMotion".to_owned(),
                "-bool".to_owned(),
                reduce_motion.to_owned(),
            ],
        ]
    }

    /// Prepare macOS appearance & `cua-driver` session for `scenario`.
    pub fn prepare_scenario(
        &mut self,
        scenario: &ScenarioSpec,
        _work_dir: &Path,
    ) -> HarnessResult<Vec<String>> {
        self.last_tree = None;
        let cmds = Self::deterministic_setup_commands(&scenario.env);
        let mut trace = run_argv_parallel(&cmds)?;
        let _ = self.cua.start_session()?;
        if let Some(bundle_id) = &scenario.app_target {
            let _ = self.cua.invoke(
                "launch_app",
                &serde_json::json!({
                    "session": self.cua.session,
                    "bundle_id": bundle_id,
                }),
            )?;
            trace.push(format!("cua-driver launch_app {bundle_id}"));
        }
        Ok(trace)
    }

    /// Execute one scenario step on macOS via `cua-driver` + `screencapture` fallback.
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
        work_dir: &Path,
    ) -> HarnessResult<DriverObservation> {
        let shot_path = work_dir.join("macos-capture.png");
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
                run_argv(&["open".to_owned(), url.clone()])?;
                trace.push(format!("open {url}"));
            }
            StepAction::PushNotification { title, body, .. } => {
                let script = format!("display notification \"{body}\" with title \"{title}\"");
                run_argv(&["osascript".to_owned(), "-e".to_owned(), script])?;
                trace.push(format!("osascript notification '{title}'"));
            }
            StepAction::SetEnvironment { env } => {
                let cmds = Self::deterministic_setup_commands(env);
                trace.extend(run_argv_parallel(&cmds)?);
            }
        }

        let obs_args =
            self.cua
                .build_get_window_state_args(self.last_tree.is_some(), Some(&shot_path), None);
        let raw_state = self.cua.invoke("get_window_state", &obs_args)?;
        let a11y = parse_cua_window_state(
            &raw_state,
            "macos",
            f64::from(scenario.viewport.width),
            f64::from(scenario.viewport.height),
        )?;

        if !shot_path.exists() {
            run_argv(&[
                "screencapture".to_owned(),
                "-x".to_owned(),
                "-o".to_owned(),
                shot_path.display().to_string(),
            ])?;
            trace.push("screencapture -x -o".to_owned());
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

    /// End the `cua-driver` session without stopping a shared daemon.
    pub fn teardown_scenario(&mut self, _scenario: &ScenarioSpec) -> HarnessResult<()> {
        let _ = self.cua.end_session();
        Ok(())
    }

    fn resolve_token(&self, query: &str) -> HarnessResult<String> {
        let tree = self.last_tree.as_ref().ok_or_else(|| {
            HarnessError::driver(
                "macos",
                "no AXUIElement snapshot captured yet; run a snapshot step first",
            )
        })?;
        tree.find_by_query(query)
            .first()
            .map(|n| n.element_token.clone())
            .ok_or_else(|| {
                HarnessError::driver("macos", format!("no AX element matched query '{query}'"))
            })
    }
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
    use super::MacOsDriver;
    #[cfg(unix)]
    use super::run_argv_parallel;
    use crate::scenario::{DeterministicEnv, ThemeMode};

    #[test]
    fn builds_macos_dark_mode_and_reduce_motion_commands() {
        let cmds = MacOsDriver::deterministic_setup_commands(&DeterministicEnv {
            theme: ThemeMode::Dark,
            reduce_motion: true,
            ..DeterministicEnv::default()
        });
        assert_eq!(cmds.len(), 2);
        assert!(
            cmds.first()
                .is_some_and(|c| c.iter().any(|s| s.contains("dark mode to true")))
        );
        assert!(
            cmds.get(1)
                .is_some_and(|c| c.iter().any(|s| s == "reduceMotion"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_argv_parallel_preserves_trace_order_and_first_error_by_index() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let ok_script = tmp.path().join("ok.sh");
        fs::write(&ok_script, "#!/bin/sh\nsleep \"$1\"\n").expect("write ok.sh");
        let mut perms = fs::metadata(&ok_script).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&ok_script, perms).expect("chmod");
        let ok_bin = ok_script.display().to_string();

        let cmds = vec![
            vec![ok_bin.clone(), "0.05".to_owned(), "appearance".to_owned()],
            vec![ok_bin, "0.01".to_owned(), "reduce-motion".to_owned()],
        ];
        let trace = run_argv_parallel(&cmds).expect("parallel ok");
        let expected: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(trace, expected);

        let fail_script = tmp.path().join("fail.sh");
        fs::write(
            &fail_script,
            "#!/bin/sh\nsleep \"$1\"\necho \"$2\" >&2\nexit 1\n",
        )
        .expect("write fail.sh");
        let mut fperms = fs::metadata(&fail_script).expect("meta").permissions();
        fperms.set_mode(0o755);
        fs::set_permissions(&fail_script, fperms).expect("chmod");
        let fail_bin = fail_script.display().to_string();

        let err = run_argv_parallel(&[
            vec![
                fail_bin.clone(),
                "0.05".to_owned(),
                "macos-err-0".to_owned(),
            ],
            vec![fail_bin, "0.01".to_owned(), "macos-err-1".to_owned()],
        ])
        .expect_err("must fail");
        assert!(
            err.to_string().contains("macos-err-0"),
            "expected first-by-index error, got: {err}"
        );
    }
}
