//! Host capability probing (`hpm-native-harness doctor`) across Linux, macOS, Windows,
//! iOS, watchOS, Android, `cua-driver`, `Xvfb`, `adb`, `xcrun`, and `docker`.

use std::env;
use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::cli::DoctorPlatform;

/// Single binary/capability probe outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolProbe {
    /// Tool identifier (e.g. `cua-driver`, `Xvfb`, `adb`, `xcrun`, `docker`).
    pub name: String,
    /// Whether the executable was found on `PATH` (or override env).
    pub available: bool,
    /// Resolved executable path when available.
    pub resolved_path: Option<String>,
    /// Version banner line if retrieved.
    pub version: Option<String>,
}

/// Platform driver readiness summary reported by `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformReadiness {
    /// Platform name (`synthetic`, `linux`, `macos`, `windows`, `ios`, `watchos`, `android`).
    pub platform: String,
    /// `true` if all mandatory tools for this platform are present on this host.
    pub ready: bool,
    /// Summary of missing prerequisites or active backend details.
    pub detail: String,
}

/// Complete host capability report emitted by `hpm-native-harness doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Host operating system (`std::env::consts::OS`).
    pub host_os: String,
    /// Host CPU architecture (`std::env::consts::ARCH`).
    pub host_arch: String,
    /// Individual executable probes.
    pub tools: Vec<ToolProbe>,
    /// Per-platform driver readiness evaluations.
    pub platforms: Vec<PlatformReadiness>,
    /// Whether the requested `--platform` target is ready.
    pub requested_platform_ready: bool,
}

/// Probe host capabilities across all supported desktop, mobile, and wearable platforms.
#[must_use]
pub fn run_doctor(target: DoctorPlatform) -> DoctorReport {
    let host_os = env::consts::OS.to_owned();
    let host_arch = env::consts::ARCH.to_owned();

    let cua_bin = env::var("CUA_DRIVER_PATH").unwrap_or_else(|_| "cua-driver".to_owned());
    let tools = vec![
        probe_tool("cua-driver", &cua_bin, &["--version"]),
        probe_tool("Xvfb", "Xvfb", &["-help"]),
        probe_tool("grim", "grim", &["-h"]),
        probe_tool("import", "import", &["-version"]),
        probe_tool("adb", "adb", &["version"]),
        probe_tool("emulator", "emulator", &["-version"]),
        probe_tool("xcrun", "xcrun", &["--version"]),
        probe_tool("screencapture", "screencapture", &["-h"]),
        probe_tool("docker", "docker", &["--version"]),
    ];

    let has = |name: &str| -> bool { tools.iter().any(|t| t.name == name && t.available) };
    let has_display =
        env::var_os("WAYLAND_DISPLAY").is_some() || env::var_os("DISPLAY").is_some() || has("Xvfb");

    let linux_ready = host_os == "linux" && has("cua-driver") && has_display;
    let macos_ready = host_os == "macos" && has("cua-driver") && has("screencapture");
    let windows_ready = host_os == "windows" && has("cua-driver");
    let ios_ready = host_os == "macos" && has("xcrun");
    let watchos_ready = host_os == "macos" && has("xcrun");
    let android_ready = has("adb");

    let platforms = vec![
        PlatformReadiness {
            platform: "synthetic".to_owned(),
            ready: true,
            detail: "always ready (pure-Rust deterministic in-process renderer + a11y engine)"
                .to_owned(),
        },
        PlatformReadiness {
            platform: "linux".to_owned(),
            ready: linux_ready,
            detail: if linux_ready {
                "ready (cua-driver + display/Xvfb available)".to_owned()
            } else {
                "requires Linux host + cua-driver + Wayland/X11/Xvfb".to_owned()
            },
        },
        PlatformReadiness {
            platform: "macos".to_owned(),
            ready: macos_ready,
            detail: if macos_ready {
                "ready (cua-driver + screencapture available)".to_owned()
            } else {
                "requires macOS host + cua-driver + Accessibility/Screen Recording TCC".to_owned()
            },
        },
        PlatformReadiness {
            platform: "windows".to_owned(),
            ready: windows_ready,
            detail: if windows_ready {
                "ready (cua-driver UIA + WGC available)".to_owned()
            } else {
                "requires Windows host + cua-driver".to_owned()
            },
        },
        PlatformReadiness {
            platform: "ios".to_owned(),
            ready: ios_ready,
            detail: if ios_ready {
                "ready (xcrun simctl available)".to_owned()
            } else {
                "requires macOS host + Xcode Command Line Tools (xcrun simctl)".to_owned()
            },
        },
        PlatformReadiness {
            platform: "watchos".to_owned(),
            ready: watchos_ready,
            detail: if watchos_ready {
                "ready (xcrun simctl watchOS companion runtime)".to_owned()
            } else {
                "requires macOS host + Xcode watchOS Simulator runtime".to_owned()
            },
        },
        PlatformReadiness {
            platform: "android".to_owned(),
            ready: android_ready,
            detail: if android_ready {
                "ready (adb available; attach emulator or device)".to_owned()
            } else {
                "requires Android SDK platform-tools (adb) + emulator/AVD".to_owned()
            },
        },
    ];

    let requested_platform_ready = match target {
        DoctorPlatform::Auto | DoctorPlatform::Synthetic => true,
        DoctorPlatform::Linux => linux_ready,
        DoctorPlatform::Macos => macos_ready,
        DoctorPlatform::Windows => windows_ready,
        DoctorPlatform::Ios => ios_ready,
        DoctorPlatform::Watchos => watchos_ready,
        DoctorPlatform::Android => android_ready,
    };

    DoctorReport {
        schema_version: "1.0.0".to_owned(),
        host_os,
        host_arch,
        tools,
        platforms,
        requested_platform_ready,
    }
}

/// Format [`DoctorReport`] as concise human-readable text.
#[must_use]
pub fn format_doctor_human(report: &DoctorReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "hpm-native-harness doctor ({}/{})",
        report.host_os, report.host_arch
    );
    out.push_str("Tools:\n");
    for tool in &report.tools {
        let status = if tool.available { "OK  " } else { "MISS" };
        let info = tool
            .version
            .as_deref()
            .or(tool.resolved_path.as_deref())
            .unwrap_or("not found on PATH");
        let _ = writeln!(out, "  [{status}] {:<14} {info}", tool.name);
    }
    out.push_str("Platforms:\n");
    for plat in &report.platforms {
        let status = if plat.ready { "READY" } else { "WAIT " };
        let _ = writeln!(out, "  [{status}] {:<10} {}", plat.platform, plat.detail);
    }
    out
}

fn probe_tool(display_name: &str, executable: &str, version_args: &[&str]) -> ToolProbe {
    let resolved = find_in_path(executable);
    let Some(path) = resolved else {
        return ToolProbe {
            name: display_name.to_owned(),
            available: false,
            resolved_path: None,
            version: None,
        };
    };

    let version = Command::new(&path)
        .args(version_args)
        .output()
        .ok()
        .and_then(|out| {
            let text = if out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stderr).into_owned()
            } else {
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
            text.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(str::to_owned)
        });

    ToolProbe {
        name: display_name.to_owned(),
        available: true,
        resolved_path: Some(path.display().to_string()),
        version,
    }
}

fn find_in_path(executable: &str) -> Option<PathBuf> {
    let candidate = PathBuf::from(executable);
    if candidate.components().count() > 1 && candidate.is_file() {
        return Some(candidate);
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let full = dir.join(executable);
        if full.is_file() {
            return Some(full);
        }
        #[cfg(windows)]
        {
            let with_exe = dir.join(format!("{executable}.exe"));
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}
