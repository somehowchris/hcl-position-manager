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

const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline]
const fn swar_all_digits(word: u64) -> bool {
    ((word.wrapping_sub(0x3030_3030_3030_3030) | word.wrapping_add(0x4646_4646_4646_4646))
        & SWAR_HI)
        == 0
}

#[inline]
fn strip_lit<'a, const N: usize>(bytes: &'a [u8], lit: &[u8; N]) -> Option<&'a [u8]> {
    let (head, tail) = bytes.split_first_chunk::<N>()?;
    if head == lit { Some(tail) } else { None }
}

#[inline]
fn skip_ws(mut bytes: &[u8]) -> &[u8] {
    let Some(&first) = bytes.first() else {
        return bytes;
    };
    if first > b' ' {
        return bytes;
    }
    if let Some(after) = strip_lit(bytes, b"\n        ") {
        bytes = after;
    } else if first == b' ' {
        let Some(next) = bytes.get(1..) else {
            return &[];
        };
        if next.first().is_none_or(|&byte| byte > b' ') {
            return next;
        }
        bytes = next;
    }
    skip_ws_slow(bytes)
}

#[cold]
const fn skip_ws_slow(mut bytes: &[u8]) -> &[u8] {
    while let Some((&byte, next)) = bytes.split_first() {
        if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
            bytes = next;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn eat_colon_ws(bytes: &[u8]) -> Option<&[u8]> {
    if let Some(after) = strip_lit(bytes, b" : ") {
        return Some(after);
    }
    if let Some(after) = strip_lit(bytes, b":") {
        return Some(skip_ws(after));
    }
    let after = eat_ws_byte(bytes, b':')?;
    Some(skip_ws(after))
}

#[inline]
fn eat_ws_byte(bytes: &[u8], expected: u8) -> Option<&[u8]> {
    let trimmed = skip_ws(bytes);
    let (&first, tail) = trimmed.split_first()?;
    if first == expected { Some(tail) } else { None }
}

const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;
const SWAR_BSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_CTRL: u64 = 0x2020_2020_2020_2020;

#[inline]
const fn swar_str_stop_mask(word: u64) -> u64 {
    let xq = word ^ SWAR_QUOTE;
    let has_quote = xq.wrapping_sub(SWAR_LO) & !xq & SWAR_HI;
    let xb = word ^ SWAR_BSLASH;
    let has_bslash = xb.wrapping_sub(SWAR_LO) & !xb & SWAR_HI;
    let has_ctrl = word.wrapping_sub(SWAR_CTRL) & !word & SWAR_HI;
    has_quote | has_bslash | has_ctrl
}

#[inline]
fn skip_plain_str(mut tail: &[u8]) -> Option<&[u8]> {
    while let Some((chunk, next)) = tail.split_first_chunk::<16>() {
        let w0 = u64::from_le_bytes(*chunk.first_chunk::<8>()?);
        let w1 = u64::from_le_bytes(*chunk.last_chunk::<8>()?);
        let m0 = swar_str_stop_mask(w0);
        let m1 = swar_str_stop_mask(w1);
        if (m0 | m1) == 0 {
            tail = next;
            continue;
        }
        let (word, mask, base) = if m0 != 0 {
            (w0, m0, 0usize)
        } else {
            (w1, m1, 8usize)
        };
        let shift = mask.trailing_zeros() & !7;
        if ((word >> shift) & 0xFF) == u64::from(b'"') {
            return tail.get(
                base.wrapping_add(usize::try_from(shift >> 3).unwrap_or(0))
                    .wrapping_add(1)..,
            );
        }
        return None;
    }
    skip_plain_str_tail(tail)
}

#[cold]
fn skip_plain_str_tail(tail: &[u8]) -> Option<&[u8]> {
    for (idx, &byte) in tail.iter().enumerate() {
        if byte == b'"' {
            return tail.get(idx.wrapping_add(1)..);
        }
        if byte == b'\\' || byte < 0x20 {
            return None;
        }
    }
    None
}

#[inline]
fn scan_plain_str_after_quote(after_q: &[u8]) -> Option<(&[u8], &[u8])> {
    let after = skip_plain_str(after_q)?;
    let len = after_q.len().checked_sub(after.len())?.checked_sub(1)?;
    Some((after_q.get(..len)?, after))
}

#[inline]
fn scan_plain_str(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = skip_ws(bytes);
    let after_q = strip_lit(trimmed, b"\"")?;
    scan_plain_str_after_quote(after_q)
}

#[inline]
fn scan_plain_str_span_after_quote(
    full_len: usize,
    after_q: &[u8],
) -> Option<((usize, usize), &[u8])> {
    let start = full_len.checked_sub(after_q.len())?;
    let after = skip_plain_str(after_q)?;
    let len = after_q.len().checked_sub(after.len())?.checked_sub(1)?;
    Some(((start, len), after))
}

#[inline]
fn scan_plain_str_span(full_len: usize, bytes: &[u8]) -> Option<((usize, usize), &[u8])> {
    let after_q = strip_lit(skip_ws(bytes), b"\"")?;
    scan_plain_str_span_after_quote(full_len, after_q)
}

#[inline]
fn skip_json_int(mut bytes: &[u8]) -> Option<&[u8]> {
    if let Some(after) = strip_lit(bytes, b"-") {
        bytes = after;
    }
    let (&first, mut tail) = bytes.split_first()?;
    if first == b'0' {
        return (!tail
            .first()
            .is_some_and(|&byte| byte.is_ascii_digit() || matches!(byte, b'.' | b'e' | b'E')))
        .then_some(tail);
    }
    if !(b'1'..=b'9').contains(&first) {
        return None;
    }
    while let Some((chunk, next)) = tail.split_first_chunk::<8>() {
        if swar_all_digits(u64::from_le_bytes(*chunk)) {
            tail = next;
        } else {
            break;
        }
    }
    while let Some((&byte, next)) = tail.split_first() {
        if byte.is_ascii_digit() {
            tail = next;
        } else if matches!(byte, b'.' | b'e' | b'E') {
            return None;
        } else {
            break;
        }
    }
    Some(tail)
}

#[cold]
fn skip_json_val_slow(trimmed: &[u8], depth: u8) -> Option<&[u8]> {
    let &first = trimmed.first()?;
    match first {
        b'"' => skip_plain_str(trimmed.get(1..)?),
        b'-' | b'0'..=b'9' => skip_json_int(trimmed),
        b't' => strip_lit(trimmed, b"true"),
        b'f' => strip_lit(trimmed, b"false"),
        b'n' => strip_lit(trimmed, b"null"),
        b'{' | b'[' => skip_json_compound(trimmed, depth),
        _ => None,
    }
}

#[inline]
fn skip_json_val_trimmed(trimmed: &[u8], depth: u8) -> Option<&[u8]> {
    if let Some(after_q) = strip_lit(trimmed, b"\"") {
        return skip_plain_str(after_q);
    }
    if let Some(&first) = trimmed.first()
        && first.is_ascii_digit()
    {
        return skip_json_int(trimmed);
    }
    skip_json_val_slow(trimmed, depth)
}

#[cold]
fn skip_json_compound(bytes: &[u8], depth: u8) -> Option<&[u8]> {
    if depth >= 32 {
        return None;
    }
    let (&open, rest) = bytes.split_first()?;
    let mut rem = skip_ws(rest);
    if open == b'{' {
        if let Some(after) = strip_lit(rem, b"}") {
            return Some(after);
        }
        loop {
            let after_key = skip_plain_str(strip_lit(skip_ws(rem), b"\"")?)?;
            let after_colon = eat_colon_ws(after_key)?;
            rem = skip_ws(skip_json_val_trimmed(after_colon, depth.saturating_add(1))?);
            if let Some(after) = strip_lit(rem, b",") {
                rem = after;
            } else {
                return strip_lit(rem, b"}");
            }
        }
    }
    if let Some(after) = strip_lit(rem, b"]") {
        return Some(after);
    }
    loop {
        rem = skip_ws(skip_json_val_trimmed(
            skip_ws(rem),
            depth.saturating_add(1),
        )?);
        if let Some(after) = strip_lit(rem, b",") {
            rem = after;
        } else {
            return strip_lit(rem, b"]");
        }
    }
}

#[derive(Clone, Copy)]
struct DevSpans {
    udid: (usize, usize),
    name: (usize, usize),
    state: (usize, usize),
}

#[derive(Clone, Copy)]
struct RuntimeBucket {
    rt_span: (usize, usize),
    dev_start: usize,
    dev_len: usize,
}

#[derive(Default)]
struct DevAccum {
    udid: (usize, usize),
    name: (usize, usize),
    state: (usize, usize),
    seen: u8,
    avail_flag: u8,
}

#[cold]
fn parse_device_field_slow<'a>(
    full_len: usize,
    after_open_quote: &'a [u8],
    acc: &mut DevAccum,
) -> Option<&'a [u8]> {
    let (key, after_key) = scan_plain_str_after_quote(after_open_quote)?;
    let val_start = eat_colon_ws(after_key)?;
    match key {
        b"udid" => {
            if (acc.seen & 1) != 0 {
                return None;
            }
            let (span, next) =
                scan_plain_str_span_after_quote(full_len, strip_lit(val_start, b"\"")?)?;
            acc.udid = span;
            acc.seen |= 1;
            Some(next)
        }
        b"name" => {
            if (acc.seen & 2) != 0 {
                return None;
            }
            let (span, next) =
                scan_plain_str_span_after_quote(full_len, strip_lit(val_start, b"\"")?)?;
            acc.name = span;
            acc.seen |= 2;
            Some(next)
        }
        b"state" => {
            if (acc.seen & 4) != 0 {
                return None;
            }
            let (span, next) =
                scan_plain_str_span_after_quote(full_len, strip_lit(val_start, b"\"")?)?;
            acc.state = span;
            acc.seen |= 4;
            Some(next)
        }
        b"isAvailable" => {
            if (acc.seen & 8) != 0 {
                return None;
            }
            acc.seen |= 8;
            if let Some(next) = strip_lit(val_start, b"true") {
                acc.avail_flag = 1;
                Some(next)
            } else if let Some(next) = strip_lit(val_start, b"false") {
                acc.avail_flag = 0;
                Some(next)
            } else {
                None
            }
        }
        _ => skip_json_val_trimmed(val_start, 0),
    }
}

fn parse_device_array_fast<'a>(
    full_len: usize,
    bytes: &'a [u8],
    avail: &mut Vec<DevSpans>,
) -> Option<&'a [u8]> {
    let mut rem = skip_ws(eat_ws_byte(bytes, b'[')?);
    if let Some(after) = strip_lit(rem, b"]") {
        return Some(after);
    }
    loop {
        let mut after_open_quote = if let Some(after) = strip_lit(rem, b"{\n        \"") {
            after
        } else {
            strip_lit(skip_ws(eat_ws_byte(rem, b'{')?), b"\"")?
        };
        let mut acc = DevAccum::default();
        loop {
            rem = match *after_open_quote.first()? {
                b'u' => {
                    if let Some(after_q) = strip_lit(after_open_quote, b"udid\" : \"")
                        .or_else(|| strip_lit(after_open_quote, b"udid\":\""))
                    {
                        if (acc.seen & 1) != 0 {
                            return None;
                        }
                        let (span, next) = scan_plain_str_span_after_quote(full_len, after_q)?;
                        acc.udid = span;
                        acc.seen |= 1;
                        next
                    } else {
                        parse_device_field_slow(full_len, after_open_quote, &mut acc)?
                    }
                }
                b'n' => {
                    if let Some(after_q) = strip_lit(after_open_quote, b"name\" : \"")
                        .or_else(|| strip_lit(after_open_quote, b"name\":\""))
                    {
                        if (acc.seen & 2) != 0 {
                            return None;
                        }
                        let (span, next) = scan_plain_str_span_after_quote(full_len, after_q)?;
                        acc.name = span;
                        acc.seen |= 2;
                        next
                    } else {
                        parse_device_field_slow(full_len, after_open_quote, &mut acc)?
                    }
                }
                b's' => {
                    if let Some(after_q) = strip_lit(after_open_quote, b"state\" : \"")
                        .or_else(|| strip_lit(after_open_quote, b"state\":\""))
                    {
                        if (acc.seen & 4) != 0 {
                            return None;
                        }
                        let (span, next) = scan_plain_str_span_after_quote(full_len, after_q)?;
                        acc.state = span;
                        acc.seen |= 4;
                        next
                    } else {
                        parse_device_field_slow(full_len, after_open_quote, &mut acc)?
                    }
                }
                b'i' => {
                    if let Some(val_start) = strip_lit(after_open_quote, b"isAvailable\" : ")
                        .or_else(|| strip_lit(after_open_quote, b"isAvailable\":"))
                    {
                        if (acc.seen & 8) != 0 {
                            return None;
                        }
                        acc.seen |= 8;
                        if let Some(next) = strip_lit(val_start, b"false") {
                            acc.avail_flag = 0;
                            next
                        } else {
                            let next = strip_lit(val_start, b"true")?;
                            acc.avail_flag = 1;
                            next
                        }
                    } else {
                        parse_device_field_slow(full_len, after_open_quote, &mut acc)?
                    }
                }
                _ => {
                    let after_key = skip_plain_str(after_open_quote)?;
                    if let Some(after_q) =
                        strip_lit(after_key, b" : \"").or_else(|| strip_lit(after_key, b":\""))
                    {
                        skip_plain_str(after_q)?
                    } else if let Some(val_start) =
                        strip_lit(after_key, b" : ").or_else(|| strip_lit(after_key, b":"))
                    {
                        if val_start.first().is_some_and(u8::is_ascii_digit) {
                            skip_json_int(val_start)?
                        } else {
                            skip_json_val_slow(skip_ws(val_start), 0)?
                        }
                    } else {
                        let val_start = eat_colon_ws(after_key)?;
                        skip_json_val_slow(val_start, 0)?
                    }
                }
            };
            if let Some(next_q) = strip_lit(rem, b",\n        \"") {
                after_open_quote = next_q;
                continue;
            }
            if let Some(next_q) = strip_lit(rem, b",\"") {
                after_open_quote = next_q;
                continue;
            }
            if let Some(after_obj) = strip_lit(rem, b"\n      }") {
                rem = after_obj;
                break;
            }
            rem = skip_ws(rem);
            if let Some(after) = strip_lit(rem, b",") {
                after_open_quote = strip_lit(skip_ws(after), b"\"")?;
            } else {
                rem = strip_lit(rem, b"}")?;
                break;
            }
        }
        if (acc.seen & 7) != 7 {
            return None;
        }
        if acc.avail_flag != 0 {
            avail.push(DevSpans {
                udid: acc.udid,
                name: acc.name,
                state: acc.state,
            });
        }
        if let Some(after) = strip_lit(rem, b",\n      ") {
            rem = after;
            continue;
        }
        rem = skip_ws(rem);
        if let Some(after) = strip_lit(rem, b",") {
            rem = after;
        } else {
            return strip_lit(rem, b"]");
        }
    }
}

fn parse_simctl_devices_fast(raw: &str) -> Option<Vec<SimDeviceInfo>> {
    let full_len = raw.len();
    let mut rem = skip_ws(eat_ws_byte(raw.as_bytes(), b'{')?);
    if rem.starts_with(b"}") {
        return None;
    }

    let mut runtimes: Vec<RuntimeBucket> = Vec::with_capacity(24);
    let mut avail: Vec<DevSpans> = Vec::with_capacity((full_len / 2048).max(16));
    let mut seen_devices = false;

    loop {
        let (key, after_key) = scan_plain_str(rem)?;
        let after_colon = eat_colon_ws(after_key)?;
        if key == b"devices" {
            if seen_devices {
                return None;
            }
            seen_devices = true;
            let mut dev_rem = skip_ws(eat_ws_byte(after_colon, b'{')?);
            if let Some(after_empty) = strip_lit(dev_rem, b"}") {
                rem = after_empty;
            } else {
                loop {
                    let (rt_span, after_rt) = scan_plain_str_span(full_len, dev_rem)?;
                    let after_rt_colon = eat_colon_ws(after_rt)?;
                    let dev_start = avail.len();
                    dev_rem = skip_ws(parse_device_array_fast(
                        full_len,
                        after_rt_colon,
                        &mut avail,
                    )?);
                    let dev_len = avail.len().saturating_sub(dev_start);
                    runtimes.push(RuntimeBucket {
                        rt_span,
                        dev_start,
                        dev_len,
                    });
                    if let Some(after_comma) = strip_lit(dev_rem, b",") {
                        dev_rem = after_comma;
                    } else {
                        rem = strip_lit(dev_rem, b"}")?;
                        break;
                    }
                }
            }
        } else {
            rem = skip_json_val_trimmed(after_colon, 0)?;
        }
        rem = skip_ws(rem);
        if let Some(after_comma) = strip_lit(rem, b",") {
            rem = after_comma;
        } else {
            rem = strip_lit(rem, b"}")?;
            break;
        }
    }

    if !seen_devices || !skip_ws(rem).is_empty() {
        return None;
    }

    let span_str =
        |span: (usize, usize)| -> Option<&str> { raw.get(span.0..span.0.saturating_add(span.1)) };
    let mut is_strictly_sorted = true;
    for pair in runtimes.windows(2) {
        let (Some(&prev), Some(&curr)) = (pair.first(), pair.get(1)) else {
            break;
        };
        let ord = span_str(prev.rt_span)?.cmp(span_str(curr.rt_span)?);
        if ord.is_eq() {
            return None;
        }
        if ord.is_gt() {
            is_strictly_sorted = false;
        }
    }
    if !is_strictly_sorted {
        runtimes.sort_unstable_by(|lhs, rhs| {
            let l_rt = span_str(lhs.rt_span).unwrap_or("");
            let r_rt = span_str(rhs.rt_span).unwrap_or("");
            l_rt.cmp(r_rt)
        });
        for pair in runtimes.windows(2) {
            let (Some(&prev), Some(&curr)) = (pair.first(), pair.get(1)) else {
                break;
            };
            if span_str(prev.rt_span)? == span_str(curr.rt_span)? {
                return None;
            }
        }
    }

    let mut out = Vec::with_capacity(avail.len());
    for bucket in runtimes {
        if bucket.dev_len == 0 {
            continue;
        }
        let runtime = span_str(bucket.rt_span)?;
        let slice = avail.get(bucket.dev_start..bucket.dev_start.saturating_add(bucket.dev_len))?;
        for dev in slice {
            out.push(SimDeviceInfo {
                udid: String::from(span_str(dev.udid)?),
                name: String::from(span_str(dev.name)?),
                state: String::from(span_str(dev.state)?),
                runtime: String::from(runtime),
            });
        }
    }
    Some(out)
}

#[cold]
#[inline(never)]
fn parse_simctl_devices_slow(raw: &str) -> HarnessResult<Vec<SimDeviceInfo>> {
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
                    runtime: String::from(runtime.as_str()),
                });
            }
        }
    }
    Ok(out)
}

/// Parse `xcrun simctl list devices --json` stdout into available simulators.
pub fn parse_simctl_devices_json(raw: &str) -> HarnessResult<Vec<SimDeviceInfo>> {
    if let Some(devices) = parse_simctl_devices_fast(raw) {
        return Ok(devices);
    }
    parse_simctl_devices_slow(raw)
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
        use crate::driver::delayed_command;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let marker = tmp.path().join("booted.flag");
        let script = tmp.path().join("fake-xcrun.sh");
        std::fs::write(
            &script,
            r#"
if [ "$1" = bootstatus ]; then
    sleep "$3"
    : > "$2"
else
    [ -f "$2" ] || { echo 'boot barrier violated' >&2; exit 2; }
    sleep "$3"
fi
"#,
        )
        .expect("write fake-xcrun");

        // Keep the simctl verb in argv[2] so the real boot barrier is exercised.
        let command = |verb: &str, delay: &str| {
            vec![
                "/bin/sh".to_owned(),
                script.display().to_string(),
                verb.to_owned(),
                marker.display().to_string(),
                delay.to_owned(),
            ]
        };
        let plan = [
            command("bootstatus", "0.05"),
            command("status_bar", "0.06"),
            command("ui", "0.01"),
            command("spawn", "0.03"),
        ];
        let trace = run_simctl_plan(&plan).expect("plan succeeds with boot barrier");
        let expected: Vec<String> = plan.iter().map(|c| c.join(" ")).collect();
        assert_eq!(trace, expected);

        // First-error-by-index: slower index-0 error must win over faster index-1 error
        let err = run_argv_parallel(&[
            delayed_command("0.06", "ios-err-first", 1),
            delayed_command("0.01", "ios-err-second", 1),
        ])
        .expect_err("must fail");
        assert!(
            err.to_string().contains("ios-err-first"),
            "expected first-by-index error, got: {err}"
        );
    }

    #[test]
    fn fast_simctl_devices_parser_matches_serde_across_edge_and_adversarial_cases() {
        use super::{parse_simctl_devices_fast, parse_simctl_devices_slow};

        // 1. Unsorted runtimes, mixed compact/pretty spacing, nested unknown fields, omitted isAvailable.
        let cases = [
            r#"{
              "runtimes": [{"name": "iOS 18.2", "isAvailable": true}],
              "devices" : {
                "com.apple.CoreSimulator.SimRuntime.watchOS-11-2" : [
                  {
                    "extraNested" : {"a": [1, 2, -3, true, false, null], "b": "ok"},
                    "state" : "Booted",
                    "name" : "Apple Watch Ultra 2",
                    "udid" : "W-2",
                    "isAvailable" : true
                  },
                  {"udid": "W-OMIT", "name": "MissingAvail", "state": "Shutdown"}
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2" : [
                  {"udid":"I-1","name":"iPhone 16 Pro","state":"Booted","isAvailable":true,"dataPathSize":0},
                  {"udid":"I-2","name":"Old Phone","state":"Shutdown","isAvailable":false}
                ],
                "com.apple.CoreSimulator.SimRuntime.tvOS-18-0" : []
              },
              "pairs": {}
            }"#,
            r#"{"devices":{}}"#,
            // Escaped string triggers fallback cleanly with bit-exact parity.
            r#"{"devices":{"rt-b":[{"udid":"U1","name":"iPhone \"16\" Pro","state":"Booted","isAvailable":true}],"rt-a":[{"udid":"U0","name":"Plain","state":"Shutdown","isAvailable":true}]}}"#,
            // Duplicate runtime key (BTreeMap overwrites earlier entry) triggers fallback cleanly.
            r#"{"devices":{"rt-a":[{"udid":"U1","name":"First","state":"Booted","isAvailable":true}],"rt-a":[{"udid":"U2","name":"Second","state":"Shutdown","isAvailable":true}]}}"#,
            // Escaped newline and unicode escape in ignored field.
            r#"{"devices":{"rt-a":[{"note":"line1\nline2\u0020","udid":"U3","name":"Third","state":"Booted","isAvailable":true}]}}"#,
            // Float in ignored field falls back cleanly.
            r#"{"devices":{"rt-a":[{"score":1.5e2,"udid":"U4","name":"Fourth","state":"Booted","isAvailable":true}]}}"#,
        ];

        for (idx, raw) in cases.iter().enumerate() {
            let actual = parse_simctl_devices_json(raw).expect("valid case");
            let expected = parse_simctl_devices_slow(raw).expect("reference serde");
            assert_eq!(actual, expected, "parity mismatch on case {idx}");
            if idx < 2 {
                assert!(
                    parse_simctl_devices_fast(raw).is_some(),
                    "case {idx} should stay on SWAR fast path"
                );
            }
        }

        // 2. Adversarial / malformed inputs must fail closed identically to serde_json.
        let invalid_cases = [
            "{}",
            r#"{"devices":{"rt":[{"udid":"U1","name":"N"}]}}"#,
            r#"{"devices":{"rt":[{"udid":"U1","udid":"U2","name":"N","state":"S","isAvailable":true}]}}"#,
            r#"{"devices":{"rt":[{"udid":"U1","name":"N","state":"S","isAvailable":"true"}]}}"#,
            r#"{"devices":{"rt":[{"udid":123,"name":"N","state":"S","isAvailable":true}]}}"#,
            r#"{"devices":{"rt":[{"udid":"U1","name":"N","state":"S","isAvailable":true},]}}"#,
            r#"{"devices":{"rt":[{"udid":"U1","name":"N","state":"S","isAvailable":true}]}} trailing"#,
            r#"{"devices":{"rt":[{"udid":"U1","name":"bad\x01ctrl","state":"S","isAvailable":true}]}}"#,
            r#"{"devices":{},"devices":{}}"#,
            r#"{"devices":{"rt":[{"n":01,"udid":"U1","name":"N","state":"S","isAvailable":true}]}}"#,
        ];
        for raw in invalid_cases {
            assert!(
                parse_simctl_devices_fast(raw).is_none(),
                "fast path must reject invalid input: {raw}"
            );
            assert!(
                parse_simctl_devices_json(raw).is_err(),
                "parse_simctl_devices_json must fail closed: {raw}"
            );
        }
    }
}
