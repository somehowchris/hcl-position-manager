//! TOML / JSON scenario suite schema and loader for native UI tests.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cli::DriverKind;
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::PixelRect;
use crate::motion::MotionBudget;

/// Appearance & accessibility environment setup requested before a scenario executes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeMode {
    /// Sunlit Firn parchment light mode.
    #[default]
    Light,
    /// Velvet obsidian-plum night dark mode.
    Dark,
}

/// Deterministic environment configuration applied by platform drivers before launching/capturing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeterministicEnv {
    /// Color scheme (`light` or `dark`).
    #[serde(default)]
    pub theme: ThemeMode,
    /// Reduce Motion OS accessibility preference.
    #[serde(default)]
    pub reduce_motion: bool,
    /// Dynamic Type / font scale multiplier (default `1.0`).
    #[serde(default = "default_scale")]
    pub font_scale: f64,
    /// Fixed status-bar clock text (`09:41` Apple/Android canonical default).
    #[serde(default = "default_clock")]
    pub frozen_clock: String,
    /// Display scale factor (`1.0`, `2.0`, `3.0`).
    #[serde(default = "default_scale")]
    pub scale_factor: f64,
}

const fn default_scale() -> f64 {
    1.0
}

fn default_clock() -> String {
    "09:41".to_owned()
}

impl Default for DeterministicEnv {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Light,
            reduce_motion: false,
            font_scale: 1.0,
            frozen_clock: default_clock(),
            scale_factor: 1.0,
        }
    }
}

/// Viewport geometry for a scenario.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ViewportSpec {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Logical-to-physical scale factor (`1.0`, `2.0`, `3.0`).
    #[serde(default = "default_scale")]
    pub scale_factor: f64,
}

impl Default for ViewportSpec {
    fn default() -> Self {
        Self {
            width: 640,
            height: 420,
            scale_factor: 1.0,
        }
    }
}

/// Action performed by a platform driver during a scenario step.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StepAction {
    /// Capture current visual surface and accessibility tree without mutating state.
    Snapshot,
    /// Click/tap an interactive element resolved by `identifier` or semantic query.
    Click {
        /// Accessibility identifier or semantic query (`cua-driver` element token lookup).
        target: String,
    },
    /// Set text/value on an input control.
    SetValue {
        /// Accessibility identifier or semantic query.
        target: String,
        /// Value to enter.
        value: String,
    },
    /// Send a deep link / Universal Link / App Link URL to the native app.
    DeepLink {
        /// Deep-link URI (e.g. `hpm://review/plan-clean` or `hpm://saga/wave-0`).
        url: String,
    },
    /// Inject a synthetic push notification payload (iOS `simctl push` / Android broadcast / synthetic).
    PushNotification {
        /// Target bundle or package identifier.
        bundle_id: String,
        /// Title shown in alert or Dynamic Island.
        title: String,
        /// Body text (zero PII / zero secrets).
        body: String,
    },
    /// Trigger an animation or transition and capture a multi-frame motion timeline.
    CaptureMotion {
        /// Named transition trigger (e.g. `advance-bridge-saga`, `seal-certificate`).
        trigger: String,
        /// Number of frames to capture (`>= 2`).
        #[serde(default = "default_motion_frames")]
        frames: u32,
        /// Motion pacing budget thresholds.
        #[serde(default)]
        budget: MotionBudget,
    },
    /// Switch active OS theme or Reduce Motion mid-scenario to verify live adaptation.
    SetEnvironment {
        /// Updated deterministic environment configuration.
        env: DeterministicEnv,
    },
}

const fn default_motion_frames() -> u32 {
    6
}

/// Visual and semantic assertions attached to a scenario step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepAssertions {
    /// Maximum allowed differing pixel ratio against golden (`default: 0.001`).
    #[serde(default = "default_max_diff_ratio")]
    pub max_diff_ratio: f64,
    /// Minimum allowed windowed SSIM against golden (`default: 0.995`).
    #[serde(default = "default_min_ssim")]
    pub min_ssim: f64,
    /// Normalized perceptual YIQ delta threshold (`default: 0.08`).
    #[serde(default = "default_yiq_threshold")]
    pub yiq_threshold: f64,
    /// Maximum allowed layout shift in logical px/pt (`default: 2.0`).
    #[serde(default = "default_max_layout_shift")]
    pub max_layout_shift_px: f64,
    /// Ignore-mask rectangles excluded from visual diffing.
    #[serde(default)]
    pub ignore_rects: Vec<PixelRect>,
    /// Required accessibility node queries that must exist in the captured tree.
    #[serde(default)]
    pub expect_present: Vec<String>,
    /// Accessibility node queries asserting a specific enabled/disabled state (`target -> enabled`).
    #[serde(default)]
    pub expect_enabled: Vec<ExpectedEnabledState>,
    /// Override target platform policy for touch-target audit (e.g., verify iOS `44pt` on synthetic CI!).
    #[serde(default)]
    pub audit_platform: Option<DriverKind>,
}

/// Declarative assertion that a control matches expected enabled state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectedEnabledState {
    /// Element identifier or semantic query.
    pub target: String,
    /// Required enabled flag (`true` = enabled, `false` = disabled).
    pub enabled: bool,
}

const fn default_max_diff_ratio() -> f64 {
    0.001
}

const fn default_min_ssim() -> f64 {
    0.995
}

const fn default_yiq_threshold() -> f64 {
    0.08
}

const fn default_max_layout_shift() -> f64 {
    2.0
}

impl Default for StepAssertions {
    fn default() -> Self {
        Self {
            max_diff_ratio: default_max_diff_ratio(),
            min_ssim: default_min_ssim(),
            yiq_threshold: default_yiq_threshold(),
            max_layout_shift_px: default_max_layout_shift(),
            ignore_rects: Vec::new(),
            expect_present: Vec::new(),
            expect_enabled: Vec::new(),
            audit_platform: None,
        }
    }
}

/// Single step in a native UI scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioStep {
    /// Stable step identifier (used for golden paths and PR summaries).
    pub id: String,
    /// Human description shown in trace viewer.
    #[serde(default)]
    pub description: String,
    /// Driver action to perform.
    pub action: StepAction,
    /// Visual, semantic, and motion assertions.
    #[serde(default)]
    pub assertions: StepAssertions,
}

/// End-to-end test scenario targeting a native app surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioSpec {
    /// Unique kebab-case scenario identifier.
    pub id: String,
    /// Human-readable scenario name.
    pub name: String,
    /// Logical surface key (e.g. `review-desk`, `dynamic-island-saga`, `watchos-sentinel`).
    pub surface: String,
    /// Optional app binary path, bundle ID, or Android package name for real OS drivers.
    #[serde(default)]
    pub app_target: Option<String>,
    /// Viewport dimensions.
    #[serde(default)]
    pub viewport: ViewportSpec,
    /// Deterministic OS environment applied before scenario starts.
    #[serde(default)]
    pub env: DeterministicEnv,
    /// Ordered sequence of steps.
    pub steps: Vec<ScenarioStep>,
}

/// Suite of scenarios loaded from TOML or JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioSuite {
    /// Suite display identifier.
    pub suite_name: String,
    /// Suite schema version (`"1.0.0"`).
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Scenarios included in this suite.
    pub scenarios: Vec<ScenarioSpec>,
}

fn default_schema_version() -> String {
    "1.0.0".to_owned()
}

/// Load a [`ScenarioSuite`] from a single `.toml`/`.json` file or merge all `.toml`/`.json` files in a directory.
pub fn load_suite(path: &Path) -> HarnessResult<ScenarioSuite> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(_err) if path.is_dir() => {
            let mut files = Vec::new();
            for entry_res in fs::read_dir(path).map_err(|err| HarnessError::io(path, err))? {
                let p = entry_res.map_err(|err| HarnessError::io(path, err))?.path();
                if p.is_file()
                    && let Some(ext) = p.extension().and_then(|e| e.to_str())
                    && (ext.eq_ignore_ascii_case("toml") || ext.eq_ignore_ascii_case("json"))
                {
                    files.push(p);
                }
            }
            files.sort();
            if files.is_empty() {
                return Err(HarnessError::InvalidInput(format!(
                    "no .toml or .json scenario files found in '{}'",
                    path.display()
                )));
            }
            let mut scenarios = Vec::new();
            for file_path in &files {
                let text = fs::read_to_string(file_path)
                    .map_err(|err| HarnessError::io(file_path, err))?;
                scenarios.extend(load_single_suite_raw(file_path, &text)?.scenarios);
            }
            let suite_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("native-suite")
                .to_owned();
            return Ok(ScenarioSuite {
                suite_name,
                schema_version: default_schema_version(),
                scenarios,
            });
        }
        Err(err) => return Err(HarnessError::io(path, err)),
    };
    load_single_suite_raw(path, &raw)
}

fn load_single_suite_raw(path: &Path, raw: &str) -> HarnessResult<ScenarioSuite> {
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let suite: ScenarioSuite = if is_json {
        serde_json::from_str(raw).map_err(|err| {
            HarnessError::json(format!("parsing scenario '{}'", path.display()), err)
        })?
    } else if let Some(fast) = try_parse_scenario_suite_toml_fast(raw) {
        fast
    } else {
        toml::from_str(raw).map_err(|err| HarnessError::Toml {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?
    };
    if suite.scenarios.is_empty() {
        return Err(HarnessError::InvalidInput(format!(
            "scenario suite '{}' contains zero scenarios",
            path.display()
        )));
    }
    Ok(suite)
}

#[derive(Clone, Copy)]
enum Sec {
    Root,
    Scen,
    Vp,
    Env,
    Step,
    Act,
    ActEnv,
    Budget,
    Assrt,
    Enabled,
}

#[derive(Clone, Copy)]
enum ActKind {
    Snap,
    Click,
    Motion,
    SetEnv,
}

#[derive(Clone, Copy, Default)]
struct ActDraft<'a> {
    kind: Option<ActKind>,
    arg: Option<&'a str>,
    frames: Option<u32>,
    seen: u16,
}

#[derive(Default)]
struct StepDraft<'a> {
    id: Option<&'a str>,
    desc: Option<&'a str>,
    seen: u16,
    tbls: u16,
    act: Option<ActDraft<'a>>,
    act_env: Option<(DeterministicEnv, u16)>,
    budget: Option<(MotionBudget, u16)>,
    assrt: Option<(StepAssertions, u16)>,
    en_item: Option<(Option<&'a str>, bool, u16)>,
}

#[derive(Default)]
struct ScenDraft<'a> {
    id: Option<&'a str>,
    name: Option<&'a str>,
    surface: Option<&'a str>,
    app: Option<&'a str>,
    seen: u16,
    tbls: u16,
    vp: Option<(ViewportSpec, u16)>,
    env: Option<(DeterministicEnv, u16)>,
    steps: Vec<ScenarioStep>,
    step: Option<StepDraft<'a>>,
}

struct TomlCur<'a> {
    raw: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TomlCur<'a> {
    fn skip_hws(&mut self) {
        self.scan(|b| b == b' ' || b == b'\t');
    }

    fn take(&mut self, b: u8) -> Option<()> {
        (self.bytes.get(self.pos) == Some(&b)).then(|| self.pos = self.pos.saturating_add(1))
    }

    fn scan(&mut self, pred: fn(u8) -> bool) -> usize {
        let s = self.pos;
        while self.bytes.get(self.pos).copied().is_some_and(pred) {
            self.pos = self.pos.saturating_add(1);
        }
        self.pos.saturating_sub(s)
    }

    fn skip_eol(&mut self) -> Option<()> {
        self.skip_hws();
        if self.take(b'#').is_some() {
            while let Some(&b) = self.bytes.get(self.pos) {
                if b == b'\n' || b == b'\r' {
                    break;
                }
                ((b >= 0x20 && b != 0x7F) || b == b'\t').then_some(())?;
                self.pos = self.pos.saturating_add(1);
            }
        }
        let step = match self.bytes.get(self.pos) {
            None => 0,
            Some(b'\n') => 1,
            Some(b'\r') if self.bytes.get(self.pos.saturating_add(1)) == Some(&b'\n') => 2,
            _ => return None,
        };
        self.pos = self.pos.saturating_add(step);
        Some(())
    }

    fn read_header(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let dbl = self.bytes.get(self.pos.saturating_add(1)) == Some(&b'[');
        self.pos = self.pos.saturating_add(1 + usize::from(dbl));
        self.scan(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
        self.take(b']')?;
        if dbl {
            self.take(b']')?;
        }
        let hdr = self.raw.get(start..self.pos)?;
        self.skip_eol().map(|()| hdr)
    }

    fn read_key_eq(&mut self) -> Option<&'a str> {
        let start = self.pos;
        (self.scan(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') > 0).then_some(())?;
        let key = self.raw.get(start..self.pos)?;
        self.skip_hws();
        self.take(b'=')?;
        self.skip_hws();
        Some(key)
    }

    fn read_str_tok(&mut self) -> Option<&'a str> {
        self.take(b'"')?;
        let start = self.pos;
        (self.bytes.get(start..start.saturating_add(2)) != Some(b"\"\"")).then_some(())?;
        self.scan(|b| b != b'"' && b != b'\\' && b != 0x7F && (b >= 0x20 || b == b'\t'));
        let s = self.raw.get(start..self.pos)?;
        self.take(b'"').map(|()| s)
    }

    fn read_str(&mut self) -> Option<&'a str> {
        let s = self.read_str_tok()?;
        self.skip_eol().map(|()| s)
    }

    fn read_bool(&mut self) -> Option<bool> {
        let (val, n) = if self.bytes.get(self.pos..self.pos.saturating_add(4)) == Some(b"true") {
            (true, 4)
        } else if self.bytes.get(self.pos..self.pos.saturating_add(5)) == Some(b"false") {
            (false, 5)
        } else {
            return None;
        };
        self.pos = self.pos.saturating_add(n);
        self.skip_eol().map(|()| val)
    }

    fn read_uint<T: std::str::FromStr>(&mut self) -> Option<T> {
        let start = self.pos;
        let len = self.scan(|b| b.is_ascii_digit());
        (len > 0 && (len == 1 || self.bytes.get(start) != Some(&b'0'))).then_some(())?;
        let digits = self.raw.get(start..self.pos)?;
        self.skip_eol()?;
        digits.parse::<T>().ok()
    }

    fn read_f64(&mut self) -> Option<f64> {
        let start = self.pos;
        let int_len = self.scan(|b| b.is_ascii_digit());
        (int_len > 0 && (int_len == 1 || self.bytes.get(start) != Some(&b'0'))).then_some(())?;
        if self.take(b'.').is_some() {
            (self.scan(|b| b.is_ascii_digit()) > 0).then_some(())?;
        } else if int_len > 18 {
            return None;
        }
        let num = self.raw.get(start..self.pos)?;
        self.skip_eol()?;
        num.parse::<f64>().ok().filter(|v| v.is_finite())
    }

    fn read_str_arr(&mut self, allow_items: bool) -> Option<Vec<String>> {
        self.take(b'[')?;
        let mut out = Vec::with_capacity(if allow_items { 4 } else { 0 });
        loop {
            self.skip_hws();
            if self.take(b']').is_some() {
                return self.skip_eol().map(|()| out);
            }
            allow_items.then_some(())?;
            out.push(self.read_str_tok()?.to_owned());
            self.skip_hws();
            if self.take(b',').is_none() {
                self.take(b']')?;
                return self.skip_eol().map(|()| out);
            }
        }
    }
}

const fn bit(m: &mut u16, b: u16) -> Option<()> {
    if (*m & b) != 0 {
        return None;
    }
    *m |= b;
    Some(())
}

fn set<T>(m: &mut u16, b: u16, d: &mut T, v: Option<T>) -> Option<()> {
    bit(m, b)?;
    *d = v?;
    Some(())
}

fn set_str<'a>(m: &mut u16, b: u16, d: &mut Option<&'a str>, c: &mut TomlCur<'a>) -> Option<()> {
    bit(m, b)?;
    *d = Some(c.read_str()?);
    Some(())
}

fn flush_enabled(st: &mut StepDraft<'_>) -> Option<()> {
    if let Some((target, enabled, m)) = st.en_item.take() {
        (m == 0b11).then_some(())?;
        st.assrt
            .get_or_insert_with(|| (StepAssertions::default(), 0))
            .0
            .expect_enabled
            .push(ExpectedEnabledState {
                target: target?.to_owned(),
                enabled,
            });
    }
    Some(())
}

fn finish_step(mut st: StepDraft<'_>) -> Option<ScenarioStep> {
    flush_enabled(&mut st)?;
    let act = st.act?;
    let no_sub = st.act_env.is_none() && st.budget.is_none();
    let action = match act.kind? {
        ActKind::Snap if act.seen == 1 && no_sub => StepAction::Snapshot,
        ActKind::Click if act.seen == 0b11 && no_sub => StepAction::Click {
            target: act.arg?.to_owned(),
        },
        ActKind::Motion
            if (act.seen & !0b1101) == 0 && (act.seen & 0b100) != 0 && st.act_env.is_none() =>
        {
            let budget = match st.budget {
                Some((b, 0xFF)) => b,
                Some(_) => return None,
                None => MotionBudget::default(),
            };
            StepAction::CaptureMotion {
                trigger: act.arg?.to_owned(),
                frames: act.frames.unwrap_or_else(default_motion_frames),
                budget,
            }
        }
        ActKind::SetEnv if act.seen == 1 && st.budget.is_none() => {
            StepAction::SetEnvironment { env: st.act_env?.0 }
        }
        _ => return None,
    };
    Some(ScenarioStep {
        id: st.id?.to_owned(),
        description: st.desc.map_or_else(String::new, str::to_owned),
        action,
        assertions: st.assrt.map_or_else(StepAssertions::default, |(a, _)| a),
    })
}

fn finish_scen(mut sc: ScenDraft<'_>) -> Option<ScenarioSpec> {
    if let Some(st) = sc.step.take() {
        sc.steps.push(finish_step(st)?);
    }
    ((sc.tbls & 4) != 0 || (sc.seen & 16) != 0).then_some(())?;
    let viewport = match sc.vp {
        Some((vp, m)) if (m & 3) == 3 => vp,
        Some(_) => return None,
        None => ViewportSpec::default(),
    };
    Some(ScenarioSpec {
        id: sc.id?.to_owned(),
        name: sc.name?.to_owned(),
        surface: sc.surface?.to_owned(),
        app_target: sc.app.map(str::to_owned),
        viewport,
        env: sc.env.map_or_else(DeterministicEnv::default, |(e, _)| e),
        steps: sc.steps,
    })
}

fn open_tbl<T: Default>(m: &mut u16, b: u16, slot: &mut Option<(T, u16)>) -> Option<()> {
    bit(m, b)?;
    *slot = Some((T::default(), 0));
    Some(())
}

fn enter_header(
    hdr: &str,
    sec: &mut Sec,
    scenarios: &mut Vec<ScenarioSpec>,
    cur_sc: &mut Option<ScenDraft<'_>>,
) -> Option<()> {
    if hdr == "[[scenarios]]" {
        if let Some(sc) = cur_sc.take() {
            scenarios.push(finish_scen(sc)?);
        }
        *cur_sc = Some(ScenDraft {
            steps: Vec::with_capacity(4),
            ..ScenDraft::default()
        });
        *sec = Sec::Scen;
        return Some(());
    }
    let sc = cur_sc.as_mut()?;
    *sec = match hdr {
        "[scenarios.viewport]" => open_tbl(&mut sc.tbls, 1, &mut sc.vp).map(|()| Sec::Vp)?,
        "[scenarios.env]" => open_tbl(&mut sc.tbls, 2, &mut sc.env).map(|()| Sec::Env)?,
        "[[scenarios.steps]]" => {
            ((sc.seen & 16) == 0).then_some(())?;
            if let Some(st) = sc.step.take() {
                sc.steps.push(finish_step(st)?);
            }
            sc.tbls |= 4;
            sc.step = Some(StepDraft::default());
            Sec::Step
        }
        _ => {
            let st = sc.step.as_mut()?;
            flush_enabled(st)?;
            match hdr {
                "[scenarios.steps.action]" => {
                    bit(&mut st.tbls, 1)?;
                    st.act = Some(ActDraft::default());
                    Sec::Act
                }
                "[scenarios.steps.action.env]" => {
                    open_tbl(&mut st.tbls, 2, &mut st.act_env).map(|()| Sec::ActEnv)?
                }
                "[scenarios.steps.action.budget]" => {
                    open_tbl(&mut st.tbls, 4, &mut st.budget).map(|()| Sec::Budget)?
                }
                "[scenarios.steps.assertions]" => {
                    bit(&mut st.tbls, 8)?;
                    st.assrt
                        .get_or_insert_with(|| (StepAssertions::default(), 0));
                    Sec::Assrt
                }
                "[[scenarios.steps.assertions.expect_enabled]]" => {
                    let (_, m) = st
                        .assrt
                        .get_or_insert_with(|| (StepAssertions::default(), 0));
                    ((*m & 64) == 0).then_some(())?;
                    *m |= 1 << 9;
                    st.en_item = Some((None, false, 0));
                    Sec::Enabled
                }
                _ => return None,
            }
        }
    };
    Some(())
}

fn apply_env((e, m): &mut (DeterministicEnv, u16), k: &str, c: &mut TomlCur<'_>) -> Option<()> {
    match k {
        "theme" => set(
            m,
            1,
            &mut e.theme,
            match c.read_str()? {
                "light" => Some(ThemeMode::Light),
                "dark" => Some(ThemeMode::Dark),
                _ => None,
            },
        ),
        "reduce_motion" => set(m, 2, &mut e.reduce_motion, c.read_bool()),
        "font_scale" => set(m, 4, &mut e.font_scale, c.read_f64()),
        "frozen_clock" => {
            bit(m, 8)?;
            c.read_str()?.clone_into(&mut e.frozen_clock);
            Some(())
        }
        "scale_factor" => set(m, 16, &mut e.scale_factor, c.read_f64()),
        _ => None,
    }
}

fn apply_assrt(a: &mut StepAssertions, m: &mut u16, k: &str, c: &mut TomlCur<'_>) -> Option<()> {
    match k {
        "max_diff_ratio" => set(m, 1, &mut a.max_diff_ratio, c.read_f64()),
        "min_ssim" => set(m, 2, &mut a.min_ssim, c.read_f64()),
        "yiq_threshold" => set(m, 4, &mut a.yiq_threshold, c.read_f64()),
        "max_layout_shift_px" => set(m, 8, &mut a.max_layout_shift_px, c.read_f64()),
        "ignore_rects" => bit(m, 16).and_then(|()| c.read_str_arr(false)).map(|_| ()),
        "expect_present" => set(m, 32, &mut a.expect_present, c.read_str_arr(true)),
        "expect_enabled" if (*m & (1 << 9)) == 0 => {
            bit(m, 64).and_then(|()| c.read_str_arr(false)).map(|_| ())
        }
        "audit_platform" => set(
            m,
            128,
            &mut a.audit_platform,
            match c.read_str()? {
                "synthetic" => Some(Some(DriverKind::Synthetic)),
                "linux" => Some(Some(DriverKind::Linux)),
                "macos" => Some(Some(DriverKind::Macos)),
                "windows" => Some(Some(DriverKind::Windows)),
                "ios" => Some(Some(DriverKind::Ios)),
                "watchos" => Some(Some(DriverKind::Watchos)),
                "android" => Some(Some(DriverKind::Android)),
                _ => None,
            },
        ),
        _ => None,
    }
}

fn apply_step<'a>(sec: Sec, st: &mut StepDraft<'a>, k: &str, c: &mut TomlCur<'a>) -> Option<()> {
    match sec {
        Sec::Step => match k {
            "id" => set_str(&mut st.seen, 1, &mut st.id, c),
            "description" => set_str(&mut st.seen, 2, &mut st.desc, c),
            _ => None,
        },
        Sec::Act => {
            let a = st.act.as_mut()?;
            match k {
                "kind" => set(
                    &mut a.seen,
                    1,
                    &mut a.kind,
                    match c.read_str()? {
                        "snapshot" => Some(Some(ActKind::Snap)),
                        "click" => Some(Some(ActKind::Click)),
                        "capture-motion" => Some(Some(ActKind::Motion)),
                        "set-environment" => Some(Some(ActKind::SetEnv)),
                        _ => None,
                    },
                ),
                "target" => set_str(&mut a.seen, 2, &mut a.arg, c),
                "trigger" => set_str(&mut a.seen, 4, &mut a.arg, c),
                "frames" => set(&mut a.seen, 8, &mut a.frames, Some(Some(c.read_uint()?))),
                _ => None,
            }
        }
        Sec::ActEnv => apply_env(st.act_env.as_mut()?, k, c),
        Sec::Budget => {
            let (b, m) = st.budget.as_mut()?;
            match k {
                "min_frames" => set(m, 1, &mut b.min_frames, c.read_uint()),
                "max_frame_time_ms" => set(m, 2, &mut b.max_frame_time_ms, c.read_f64()),
                "p95_frame_time_ms" => set(m, 4, &mut b.p95_frame_time_ms, c.read_f64()),
                "max_settle_ms" => set(m, 8, &mut b.max_settle_ms, c.read_f64()),
                "max_dropped_frames" => set(m, 16, &mut b.max_dropped_frames, c.read_uint()),
                "min_end_progress" => set(m, 32, &mut b.min_end_progress, c.read_f64()),
                "require_monotonic_progress" => {
                    set(m, 64, &mut b.require_monotonic_progress, c.read_bool())
                }
                "require_visual_change" => set(m, 128, &mut b.require_visual_change, c.read_bool()),
                _ => None,
            }
        }
        Sec::Assrt => {
            let (a, m) = st.assrt.as_mut()?;
            apply_assrt(a, m, k, c)
        }
        Sec::Enabled => {
            let (target, enabled, m) = st.en_item.as_mut()?;
            match k {
                "target" => set_str(m, 1, target, c),
                "enabled" => set(m, 2, enabled, c.read_bool()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Fast single-pass zero-AST TOML parser for canonical [`ScenarioSuite`] files.
///
/// Validates TOML control bytes, CRLF endings, duplicate keys/tables, and required fields in one
/// sequential byte pass, returning `None` on escapes, multiline syntax, inline tables, rare action
/// variants, or validation errors so `toml::from_str` handles them identically.
fn try_parse_scenario_suite_toml_fast(raw: &str) -> Option<ScenarioSuite> {
    let mut cur = TomlCur {
        raw,
        bytes: raw.as_bytes(),
        pos: 0,
    };
    let mut sec = Sec::Root;
    let mut suite_name: Option<&str> = None;
    let mut schema_version: Option<&str> = None;
    let mut root_seen = 0u16;
    let mut scenarios = Vec::with_capacity(4);
    let mut cur_sc: Option<ScenDraft<'_>> = None;

    while cur.pos < cur.bytes.len() {
        cur.skip_hws();
        match cur.bytes.get(cur.pos) {
            None => break,
            Some(b'\n' | b'\r' | b'#') => cur.skip_eol()?,
            Some(b'[') => enter_header(cur.read_header()?, &mut sec, &mut scenarios, &mut cur_sc)?,
            Some(_) => {
                let k = cur.read_key_eq()?;
                match sec {
                    Sec::Root => match k {
                        "suite_name" => set_str(&mut root_seen, 1, &mut suite_name, &mut cur)?,
                        "schema_version" => {
                            set_str(&mut root_seen, 2, &mut schema_version, &mut cur)?;
                        }
                        _ => return None,
                    },
                    Sec::Scen => {
                        let sc = cur_sc.as_mut()?;
                        match k {
                            "id" => set_str(&mut sc.seen, 1, &mut sc.id, &mut cur)?,
                            "name" => set_str(&mut sc.seen, 2, &mut sc.name, &mut cur)?,
                            "surface" => set_str(&mut sc.seen, 4, &mut sc.surface, &mut cur)?,
                            "app_target" => set_str(&mut sc.seen, 8, &mut sc.app, &mut cur)?,
                            "steps" if (sc.tbls & 4) == 0 => {
                                bit(&mut sc.seen, 16)?;
                                cur.read_str_arr(false)?;
                            }
                            _ => return None,
                        }
                    }
                    Sec::Vp => {
                        let (vp, m) = cur_sc.as_mut()?.vp.as_mut()?;
                        match k {
                            "width" => set(m, 1, &mut vp.width, cur.read_uint())?,
                            "height" => set(m, 2, &mut vp.height, cur.read_uint())?,
                            "scale_factor" => set(m, 4, &mut vp.scale_factor, cur.read_f64())?,
                            _ => return None,
                        }
                    }
                    Sec::Env => apply_env(cur_sc.as_mut()?.env.as_mut()?, k, &mut cur)?,
                    _ => apply_step(sec, cur_sc.as_mut()?.step.as_mut()?, k, &mut cur)?,
                }
            }
        }
    }

    if let Some(sc) = cur_sc.take() {
        scenarios.push(finish_scen(sc)?);
    }
    (!scenarios.is_empty()).then_some(())?;
    Some(ScenarioSuite {
        suite_name: suite_name?.to_owned(),
        schema_version: schema_version.map_or_else(default_schema_version, str::to_owned),
        scenarios,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{ScenarioSuite, load_suite, try_parse_scenario_suite_toml_fast};

    fn assert_toml_parity(raw: &str, expect_fast_hit: bool) {
        let fast = try_parse_scenario_suite_toml_fast(raw);
        let reference = toml::from_str::<ScenarioSuite>(raw);
        assert_eq!(
            fast.is_some(),
            expect_fast_hit,
            "unexpected fast-path eligibility for:\n{raw}"
        );
        if let Some(fast_suite) = fast {
            let ref_suite = reference.expect("fast path must never accept invalid TOML");
            let fast_json = serde_json::to_string(&fast_suite).expect("serialize fast");
            let ref_json = serde_json::to_string(&ref_suite).expect("serialize ref");
            assert_eq!(
                fast_json, ref_json,
                "fast TOML parser diverged from toml::from_str"
            );
        }
    }

    #[test]
    fn fast_toml_parser_matches_reference_on_glacier_core_fixture() {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/suites/glacier-core.toml");
        let raw = std::fs::read_to_string(&fixture).expect("read glacier-core.toml");
        assert_toml_parity(&raw, true);

        let crlf = raw.replace('\n', "\r\n");
        assert_toml_parity(&crlf, true);

        let loaded = load_suite(&fixture).expect("load_suite glacier-core");
        let reference: ScenarioSuite = toml::from_str(&raw).expect("reference parse");
        assert_eq!(
            serde_json::to_string(&loaded).expect("json loaded"),
            serde_json::to_string(&reference).expect("json ref")
        );
    }

    #[test]
    fn fast_toml_parser_covers_canonical_actions_defaults_and_comments() {
        let raw = r#"
# Leading comment
suite_name = "full-coverage # not a comment" # trailing comment
schema_version = "1.0.0"

[[scenarios]]
id = "all-actions"
name = "Canonical Actions & Assertions"
surface = "review-desk"
app_target = "/usr/bin/hpm-desktop"

[scenarios.viewport]
width = 1280
height = 800
scale_factor = 2.0

[scenarios.env]
theme = "dark"
reduce_motion = true
font_scale = 1.25
scale_factor = 2

[[scenarios.steps]]
id = "s-click"
description = "Click CTA with # inside"
[scenarios.steps.action]
kind = "click"
target = "btn.submit"
[scenarios.steps.assertions]
expect_present = ["a", "b # c", ]
ignore_rects = []
expect_enabled = []
audit_platform = "macos"

[[scenarios.steps]]
id = "s-motion-default-budget"
[scenarios.steps.action]
kind = "capture-motion"
trigger = "seal"

[[scenarios.steps]]
id = "s-env"
[scenarios.steps.action]
kind = "set-environment"
[scenarios.steps.action.env]
theme = "light"
frozen_clock = "10:15"
"#;
        assert_toml_parity(raw, true);
    }

    #[test]
    fn fast_toml_parser_falls_back_cleanly_on_rare_variants_duplicates_escapes_and_errors() {
        let escaped = "suite_name = \"esc\\nname\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\nsteps = []\n";
        let rare_actions = r#"
suite_name = "rare"
[[scenarios]]
id = "r"
name = "Rare"
surface = "desk"
[[scenarios.steps]]
id = "s1"
[scenarios.steps.action]
kind = "set-value"
target = "in"
value = "42"
[[scenarios.steps.assertions.ignore_rects]]
x = 10
y = 20
width = 30
height = 40
[[scenarios.steps]]
id = "s2"
[scenarios.steps.action]
kind = "deep-link"
url = "hpm://review/1"
[[scenarios.steps]]
id = "s3"
[scenarios.steps.action]
kind = "push-notification"
bundle_id = "org.hpm.app"
title = "T"
body = "B"
"#;
        let ctrl_comment = format!(
            "suite_name = \"a\"\n# bad ctrl {}\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\nsteps = []\n",
            char::from(7)
        );
        let fallback_cases: &[&str] = &[
            escaped,
            rare_actions,
            ctrl_comment.as_str(),
            "suite_name = \"a\"\nsuite_name = \"b\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\nsteps = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[scenarios.env]\ntheme=\"light\"\n[scenarios.env]\ntheme=\"dark\"\nsteps = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[scenarios.viewport]\nwidth = 100\nsteps = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[[scenarios.steps]]\nid=\"s1\"\n[scenarios.steps.action]\nkind=\"set-environment\"\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[[scenarios.steps]]\nid=\"s1\"\n[scenarios.steps.action]\nkind=\"snapshot\"\ntarget=\"extra\"\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[[scenarios.steps]]\nid=\"s1\"\n[scenarios.steps.action]\nkind=\"capture-motion\"\ntrigger=\"go\"\n[scenarios.steps.action.budget]\nmin_frames = 4\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[scenarios.viewport]\nwidth = 01\nheight = 10\nsteps = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[scenarios.env]\nfont_scale = 1.\nsteps = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[scenarios.env]\nfont_scale = -0\nsteps = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[scenarios.env]\nfont_scale = 99999999999999999999\nsteps = []\n",
            "suite_name = \"a\"\r[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\nsteps = []\n",
            "suite_name = \"a\"\n",
            "suite_name = \"a\"\nscenarios = []\n",
            "suite_name = \"a\"\n[[scenarios]]\nid=\"a\"\nname=\"b\"\nsurface=\"c\"\n[[scenarios.steps]]\nid=\"s1\"\n[scenarios.steps.action]\nkind=\"snapshot\"\n[scenarios.steps.assertions]\nexpect_enabled = []\n[[scenarios.steps.assertions.expect_enabled]]\ntarget=\"x\"\nenabled=true\n",
        ];
        for raw in fallback_cases {
            assert_toml_parity(raw, false);
        }

        let dir = tempfile::tempdir().expect("tempdir");
        for (fname, content) in [("escaped.toml", escaped), ("rare.toml", rare_actions)] {
            let p = dir.path().join(fname);
            std::fs::write(&p, content).expect("write fallback file");
            let loaded = load_suite(&p).expect("load_suite via fallback");
            let reference: ScenarioSuite = toml::from_str(content).expect("ref parse");
            assert_eq!(
                serde_json::to_string(&loaded).expect("json loaded"),
                serde_json::to_string(&reference).expect("json ref")
            );
        }

        let missing_scen = dir.path().join("missing.toml");
        std::fs::write(&missing_scen, "suite_name = \"a\"\n").expect("write missing");
        assert!(matches!(
            load_suite(&missing_scen),
            Err(crate::error::HarnessError::Toml { .. })
        ));
        let empty_scen = dir.path().join("empty.toml");
        std::fs::write(&empty_scen, "suite_name = \"a\"\nscenarios = []\n").expect("write empty");
        assert!(matches!(
            load_suite(&empty_scen),
            Err(crate::error::HarnessError::InvalidInput(_))
        ));

        let sub_dir = dir.path().join("suite-dir");
        std::fs::create_dir(&sub_dir).expect("mkdir");
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/suites/glacier-core.toml");
        let fixture_raw = std::fs::read_to_string(&fixture).expect("read fixture");
        std::fs::write(sub_dir.join("01.toml"), &fixture_raw).expect("write 01");
        std::fs::write(sub_dir.join("02.toml"), &fixture_raw).expect("write 02");
        let merged = load_suite(&sub_dir).expect("load_suite dir");
        assert_eq!(merged.suite_name, "suite-dir");
        assert_eq!(merged.scenarios.len(), 6);
    }
}
