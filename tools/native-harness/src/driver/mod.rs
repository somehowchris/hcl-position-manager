//! Static-enum cross-platform driver architecture (zero `dyn`, `#![forbid(unsafe_code)]`).

pub mod android;
pub mod cua;
pub mod ios;
pub mod linux;
pub mod macos;
pub mod synthetic;
pub mod windows;

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::a11y::{A11yTree, SinceDiffRow};
use crate::cli::{DriverKind, FaultInjection};
use crate::error::HarnessResult;
use crate::image_io::RgbaImage;
use crate::motion::CapturedMotionFrame;
use crate::scenario::{ScenarioSpec, StepAction};

use self::android::AndroidEmulatorDriver;
use self::ios::IosSimulatorDriver;
use self::linux::LinuxDriver;
use self::macos::MacOsDriver;
use self::synthetic::SyntheticDriver;
use self::windows::WindowsDriver;

// Run the installed shell directly. A newly written executable can still be
// open for writing in another test's child process, causing ETXTBSY on Linux.
#[cfg(all(test, unix))]
fn delayed_command(delay: &str, label: &str, exit_code: u8) -> Vec<String> {
    vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        r#"sleep "$1" || exit 2; echo "$2" >&2; exit "$3""#.to_owned(),
        "fixture".to_owned(),
        delay.to_owned(),
        label.to_owned(),
        exit_code.to_string(),
    ]
}

/// Observation returned by a platform driver after executing a step.
#[derive(Debug, Clone)]
pub struct DriverObservation {
    /// Captured RGBA surface screenshot.
    pub screenshot: RgbaImage,
    /// Captured semantic accessibility tree with `<snapshot_id>:N` tokens.
    pub a11y: A11yTree,
    /// Incremental `cua-driver` `since` diff rows relative to the previous observation.
    pub since_diff: Vec<SinceDiffRow>,
    /// Multi-frame animation samples (populated for `CaptureMotion` actions).
    pub motion_frames: Option<Vec<CapturedMotionFrame>>,
    /// External commands or driver RPC calls executed for traceability.
    pub driver_trace: Vec<String>,
}

/// Capabilities declared statically by a platform driver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverCapabilities {
    /// Driver kind identifier.
    pub driver: DriverKind,
    /// Whether this driver uses `cua-driver` element tokens & bounded `since` diffs.
    pub supports_cua_protocol: bool,
    /// Whether multi-frame motion capture is supported.
    pub supports_motion_capture: bool,
    /// Whether OS-level status bar freezing (clock/battery/signal) is supported.
    pub supports_deterministic_status_bar: bool,
    /// Primary accessibility backend name.
    pub a11y_backend: String,
    /// Primary screenshot capture backend name.
    pub capture_backend: String,
}

/// Static-dispatch enum across all supported native UI test drivers (zero `dyn` trait objects).
#[derive(Debug)]
pub enum PlatformDriver {
    /// Deterministic pure-Rust in-process renderer & a11y engine for headless Linux CI self-tests.
    Synthetic(SyntheticDriver),
    /// Linux Wayland/X11/Xvfb + `cua-driver` + AT-SPI2 + `grim`/`import`.
    Linux(LinuxDriver),
    /// macOS `cua-driver` + `AXUIElement` + `screencapture` + Appearance.
    MacOs(MacOsDriver),
    /// Windows `cua-driver` + UI Automation + Windows Graphics Capture.
    Windows(WindowsDriver),
    /// iOS / watchOS Simulator via `xcrun simctl` + `status_bar` override + `XCUITest` bridge.
    IosSimulator(IosSimulatorDriver),
    /// Android Emulator via `adb` demo mode + `uiautomator dump` + `screencap`.
    AndroidEmulator(AndroidEmulatorDriver),
}

impl PlatformDriver {
    /// Construct the concrete driver for `kind`.
    #[must_use]
    pub fn for_kind(kind: DriverKind, fault_injection: FaultInjection) -> Self {
        match kind {
            DriverKind::Synthetic => Self::Synthetic(SyntheticDriver::new(fault_injection)),
            DriverKind::Linux => Self::Linux(LinuxDriver::default()),
            DriverKind::Macos => Self::MacOs(MacOsDriver::default()),
            DriverKind::Windows => Self::Windows(WindowsDriver::default()),
            DriverKind::Ios => Self::IosSimulator(IosSimulatorDriver::ios_default()),
            DriverKind::Watchos => Self::IosSimulator(IosSimulatorDriver::watchos_default()),
            DriverKind::Android => Self::AndroidEmulator(AndroidEmulatorDriver::default()),
        }
    }

    /// Driver kind tag.
    #[must_use]
    pub const fn kind(&self) -> DriverKind {
        match self {
            Self::Synthetic(_) => DriverKind::Synthetic,
            Self::Linux(_) => DriverKind::Linux,
            Self::MacOs(_) => DriverKind::Macos,
            Self::Windows(_) => DriverKind::Windows,
            Self::IosSimulator(d) => d.kind(),
            Self::AndroidEmulator(_) => DriverKind::Android,
        }
    }

    /// Static driver capability summary.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        match self {
            Self::Synthetic(d) => d.capabilities(),
            Self::Linux(d) => d.capabilities(),
            Self::MacOs(d) => d.capabilities(),
            Self::Windows(d) => d.capabilities(),
            Self::IosSimulator(d) => d.capabilities(),
            Self::AndroidEmulator(d) => d.capabilities(),
        }
    }

    /// Prepare the platform environment and launch/attach to the scenario surface.
    pub fn prepare_scenario(
        &mut self,
        scenario: &ScenarioSpec,
        work_dir: &Path,
    ) -> HarnessResult<Vec<String>> {
        match self {
            Self::Synthetic(d) => Ok(d.prepare_scenario(scenario)),
            Self::Linux(d) => d.prepare_scenario(scenario, work_dir),
            Self::MacOs(d) => d.prepare_scenario(scenario, work_dir),
            Self::Windows(d) => d.prepare_scenario(scenario, work_dir),
            Self::IosSimulator(d) => d.prepare_scenario(scenario, work_dir),
            Self::AndroidEmulator(d) => d.prepare_scenario(scenario, work_dir),
        }
    }

    /// Execute a single scenario step action and return the resulting visual + semantic observation.
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
        work_dir: &Path,
    ) -> HarnessResult<DriverObservation> {
        match self {
            Self::Synthetic(d) => d.execute_step(scenario, action),
            Self::Linux(d) => d.execute_step(scenario, action, work_dir),
            Self::MacOs(d) => d.execute_step(scenario, action, work_dir),
            Self::Windows(d) => d.execute_step(scenario, action, work_dir),
            Self::IosSimulator(d) => d.execute_step(scenario, action, work_dir),
            Self::AndroidEmulator(d) => d.execute_step(scenario, action, work_dir),
        }
    }

    /// Cleanly end the driver session after a scenario completes.
    pub fn teardown_scenario(&mut self, scenario: &ScenarioSpec) -> HarnessResult<()> {
        match self {
            Self::Synthetic(_) => Ok(()),
            Self::Linux(d) => d.teardown_scenario(scenario),
            Self::MacOs(d) => d.teardown_scenario(scenario),
            Self::Windows(d) => d.teardown_scenario(scenario),
            Self::IosSimulator(d) => d.teardown_scenario(scenario),
            Self::AndroidEmulator(d) => d.teardown_scenario(scenario),
        }
    }
}
