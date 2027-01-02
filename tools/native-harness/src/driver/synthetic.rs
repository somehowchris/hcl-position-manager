//! Deterministic pure-Rust in-process UI & accessibility renderer (`SyntheticDriver`).
//!
//! Renders authentic Glacier Ledger ("Firn & Ice") native surfaces across desktop, mobile/Dynamic
//! Island, and watchOS viewports so the entire harness — scenario execution, interactive clicks,
//! multi-frame animation pacing, perceptual visual diffing, semantic a11y/bounds auditing, HTML
//! trace viewer, golden approval, and PR summaries — runs live on headless Linux CI today.

use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::thread;

use crate::a11y::{A11yNode, A11yRect, A11yState, A11yTree, ContrastSample};
use crate::cli::{DriverKind, FaultInjection};
use crate::driver::{DriverCapabilities, DriverObservation};
use crate::error::HarnessResult;
use crate::image_io::{PixelRect, Rgba, RgbaImage};
use crate::motion::{CapturedMotionFrame, MotionFrameSample};
use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode};

/// Glacier Ledger ("Firn & Ice") sRGB approximations of `apps/web/src/styles/tokens.css`.
#[derive(Debug, Clone, Copy)]
struct Palette {
    canvas: Rgba,
    surface: Rgba,
    well: Rgba,
    ink: Rgba,
    ink_2: Rgba,
    hairline: Rgba,
    glacier_field: Rgba,
    on_glacier: Rgba,
    cta_bg: Rgba,
    cta_fg: Rgba,
    lagoon: Rgba,
    garnet_wash: Rgba,
    garnet_mark: Rgba,
    signal_core: Rgba,
}

impl Palette {
    const fn for_theme(theme: &ThemeMode) -> Self {
        match theme {
            ThemeMode::Light => Self {
                canvas: Rgba::rgb(245, 238, 228),   // #f5eee4 Sunlit Cream Parchment
                surface: Rgba::rgb(254, 251, 248),  // #fefbf8 Alabaster Sheet
                well: Rgba::rgb(239, 229, 218),     // #efe5da Warm Firn Well
                ink: Rgba::rgb(35, 25, 38),         // Deep Plum Ink (>= 14:1 on canvas)
                ink_2: Rgba::rgb(89, 77, 94),       // Secondary Ink (>= 5.2:1)
                hairline: Rgba::rgb(212, 203, 192), // Editorial 1px Rule
                glacier_field: Rgba::rgb(33, 17, 32), // #211120 Velvet Dusk-Plum Field
                on_glacier: Rgba::rgb(252, 248, 242), // #fcf8f2 Warm Bone on Field (>= 14:1)
                cta_bg: Rgba::rgb(74, 29, 62),      // #4a1d3e Brand Dusk-Plum CTA
                cta_fg: Rgba::rgb(252, 248, 242),   // #fcf8f2 AAA on CTA
                lagoon: Rgba::rgb(46, 134, 120),    // Lagoon Verified
                garnet_wash: Rgba::rgb(245, 224, 226), // Garnet Hazard Paper
                garnet_mark: Rgba::rgb(172, 34, 48), // Garnet Hazard Border/Glyph
                signal_core: Rgba::rgb(253, 160, 139), // #fda08b Rationed Live Signal
            },
            ThemeMode::Dark => Self {
                canvas: Rgba::rgb(21, 12, 19),   // #150c13 Velvet Obsidian-Plum Night
                surface: Rgba::rgb(33, 21, 30),  // #21151e Elevated Night Sheet
                well: Rgba::rgb(14, 6, 12),      // #0e060c Deep Night Well
                ink: Rgba::rgb(246, 241, 234),   // Crisp Bone Ink
                ink_2: Rgba::rgb(194, 181, 198), // Muted Lavender Ink
                hairline: Rgba::rgb(68, 56, 74), // Night Editorial Rule
                glacier_field: Rgba::rgb(31, 15, 31), // #1f0f1f Dusk-Plum Verdict Band
                on_glacier: Rgba::rgb(251, 247, 242), // #fbf7f2 Crisp Bone
                cta_bg: Rgba::rgb(250, 144, 115), // #fa9073 Poppy-Vermilion Dark CTA
                cta_fg: Rgba::rgb(14, 6, 12),    // #0e060c Deep Ink on Dark CTA
                lagoon: Rgba::rgb(82, 188, 166), // Lagoon Night
                garnet_wash: Rgba::rgb(66, 28, 36), // Garnet Night Hazard
                garnet_mark: Rgba::rgb(226, 78, 92), // Garnet Night Border
                signal_core: Rgba::rgb(102, 221, 252), // #66ddfc Cherenkov Cyan Live Wire
            },
        }
    }
}

/// Interactive state machine inside [`SyntheticDriver`].
#[derive(Debug, Clone)]
struct SurfaceState {
    env: DeterministicEnv,
    hazard_active: bool,
    saga_progress: f64,
    sentinel_acknowledged: bool,
    last_notification: Option<String>,
    input_digest: String,
}

impl Default for SurfaceState {
    fn default() -> Self {
        Self {
            env: DeterministicEnv::default(),
            hazard_active: false,
            saga_progress: 0.0,
            sentinel_acknowledged: false,
            last_notification: None,
            input_digest: String::new(),
        }
    }
}

/// Pure-Rust deterministic UI & accessibility driver for live headless CI testing.
#[derive(Debug)]
pub struct SyntheticDriver {
    fault: FaultInjection,
    state: SurfaceState,
    snapshot_counter: u32,
    last_tree: Option<A11yTree>,
}

impl SyntheticDriver {
    /// Create a new synthetic driver with optional controlled fault injection.
    #[must_use]
    pub fn new(fault: FaultInjection) -> Self {
        Self {
            fault,
            state: SurfaceState::default(),
            snapshot_counter: 0,
            last_tree: None,
        }
    }

    /// Static driver capabilities.
    #[must_use]
    pub fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            driver: DriverKind::Synthetic,
            supports_cua_protocol: true,
            supports_motion_capture: true,
            supports_deterministic_status_bar: true,
            a11y_backend: "In-process deterministic Glacier Ledger A11yTree".to_owned(),
            capture_backend: "In-process pure-Rust RGBA renderer (zero GPU/display deps)"
                .to_owned(),
        }
    }

    /// Reset surface state for a new scenario.
    pub fn prepare_scenario(&mut self, scenario: &ScenarioSpec) -> Vec<String> {
        self.state = SurfaceState {
            env: scenario.env.clone(),
            ..SurfaceState::default()
        };
        self.last_tree = None;
        vec![format!(
            "synthetic: prepared '{}' ({}x{}, theme={:?}, fault={:?})",
            scenario.surface,
            scenario.viewport.width,
            scenario.viewport.height,
            scenario.env.theme,
            self.fault
        )]
    }

    /// Execute one step, returning deterministic RGBA capture, semantic `A11yTree`, `since` diff,
    /// and optional multi-frame motion sequence.
    pub fn execute_step(
        &mut self,
        scenario: &ScenarioSpec,
        action: &StepAction,
    ) -> HarnessResult<DriverObservation> {
        let mut trace = Vec::new();
        let mut motion_result = None;

        match action {
            StepAction::Snapshot => {
                trace.push(format!("synthetic snapshot surface={}", scenario.surface));
            }
            StepAction::Click { target } => {
                trace.push(format!("synthetic click target={target}"));
                let lower = target.to_ascii_lowercase();
                if lower.contains("hazard") || lower.contains("critical") {
                    self.state.hazard_active = true;
                } else if lower.contains("clean") || lower.contains("dismiss") {
                    self.state.hazard_active = false;
                } else if lower.contains("acknowledge") || lower.contains("triage") {
                    self.state.sentinel_acknowledged = true;
                }
            }
            StepAction::SetValue { target, value } => {
                trace.push(format!("synthetic set_value target={target} value={value}"));
                self.state.input_digest.clone_from(value);
            }
            StepAction::DeepLink { url } => {
                trace.push(format!("synthetic deep_link url={url}"));
                if url.contains("hazard") || url.contains("critical") {
                    self.state.hazard_active = true;
                } else if url.contains("wave-1") {
                    self.state.saga_progress = 1.0;
                }
            }
            StepAction::PushNotification { title, body, .. } => {
                trace.push(format!("synthetic push title='{title}'"));
                self.state.last_notification = Some(format!("{title}: {body}"));
            }
            StepAction::SetEnvironment { env } => {
                trace.push(format!("synthetic set_env theme={:?}", env.theme));
                self.state.env = env.clone();
            }
            StepAction::CaptureMotion {
                trigger,
                frames,
                budget: _,
            } => {
                let count = (*frames).max(2);
                let captured = self.capture_motion_frames(scenario, count)?;
                trace.push(format!(
                    "synthetic capture_motion trigger={trigger} frames={count}"
                ));
                motion_result = Some(captured);
            }
        }

        let (screenshot, a11y, motion_frames) = if let Some((frames, shot)) = motion_result {
            let a11y = self.build_surface_a11y(scenario);
            (shot, a11y, Some(frames))
        } else {
            let (shot, a11y) = self.render_surface(scenario)?;
            (shot, a11y, None)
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
            motion_frames,
            driver_trace: trace,
        })
    }

    const fn surface_style(&self) -> (Palette, u32) {
        let mut pal = Palette::for_theme(&self.state.env.theme);
        let shift_px: u32 = match self.fault {
            FaultInjection::VisualShift | FaultInjection::All => 14,
            _ => 0,
        };
        if matches!(self.fault, FaultInjection::ColorDrift | FaultInjection::All) {
            // Deliberate off-brand harsh neon green regression to prove perceptual detection
            pal.cta_bg = Rgba::rgb(42, 224, 96);
            pal.glacier_field = Rgba::rgb(30, 140, 80);
        }
        (pal, shift_px)
    }

    fn next_snapshot_id(&mut self) -> String {
        self.snapshot_counter = self.snapshot_counter.saturating_add(1);
        format!("s{:08x}", self.snapshot_counter)
    }

    fn capture_motion_frames(
        &mut self,
        scenario: &ScenarioSpec,
        count: u32,
    ) -> HarnessResult<(Vec<CapturedMotionFrame>, RgbaImage)> {
        let w = scenario.viewport.width;
        let h = scenario.viewport.height;
        let (pal, shift_px) = self.surface_style();
        let (base, overlay) = match scenario.surface.as_str() {
            "dynamic-island-saga" => {
                let layout = self.dynamic_island_layout(w, h, shift_px);
                (
                    self.render_dynamic_island_base(w, h, pal, layout)?,
                    Some(layout),
                )
            }
            "watchos-sentinel" => (
                self.render_watchos_sentinel_image(w, h, pal, shift_px)?,
                None,
            ),
            _ => (self.render_review_desk_image(w, h, pal, shift_px)?, None),
        };

        let denom = f64::from(count.saturating_sub(1).max(1));
        let params = MotionFrameParams {
            pal,
            overlay,
            count,
            denom,
            step_ms: if self.state.env.reduce_motion {
                16.0
            } else {
                12.5
            },
            jank_enabled: matches!(self.fault, FaultInjection::FrameJank | FaultInjection::All),
            reduce_motion: self.state.env.reduce_motion,
        };

        // Preserve exact final `saga_progress` and `snapshot_counter` progression as if each
        // frame had sequentially invoked `render_surface`.
        if count > 0 {
            self.state.saga_progress = f64::from(count.saturating_sub(1)) / denom;
        }
        self.snapshot_counter = self.snapshot_counter.saturating_add(count);

        if count == 0 {
            return Ok((Vec::new(), base));
        }

        let total_copy_bytes = u64::from(count)
            .saturating_mul(u64::from(w))
            .saturating_mul(u64::from(h))
            .saturating_mul(4);
        let workers = if count >= 4 && total_copy_bytes >= MOTION_PARALLEL_MIN_BYTES {
            thread::available_parallelism()
                .map_or(1, NonZeroUsize::get)
                .min(MAX_MOTION_WORKERS)
                .min(usize::try_from(count).unwrap_or(1))
        } else {
            1
        };

        let mut captured = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        let mut progress_buf = if params.overlay.is_some() {
            String::with_capacity(48)
        } else {
            String::new()
        };
        let last_idx = count.saturating_sub(1);
        let screenshot = if workers <= 1 {
            let mut shot = None;
            for slot in 0..count {
                let cloned = base.clone();
                if slot == last_idx {
                    shot = Some(build_final_screenshot(cloned, params, &mut progress_buf));
                } else {
                    captured.push(build_motion_frame(cloned, slot, params, &mut progress_buf));
                }
            }
            shot
        } else {
            let w_u32 = u32::try_from(workers).unwrap_or(1).max(1);
            let base_slots = count / w_u32;
            let extra_slots = count % w_u32;
            let chunks = thread::scope(|scope| {
                let mut tasks = Vec::with_capacity(workers);
                let mut start: u32 = 0;
                for worker_idx in 0..w_u32 {
                    let take = base_slots.saturating_add(u32::from(worker_idx < extra_slots));
                    if take == 0 {
                        break;
                    }
                    let end = start.saturating_add(take).min(count);
                    if end == count {
                        tasks.push(MotionTask::Inline(build_motion_clone_chunk(
                            &base, start, end, params,
                        )));
                        break;
                    }
                    let base_ref = &base;
                    tasks.push(spawn_motion_task(scope, move || {
                        build_motion_clone_chunk(base_ref, start, end, params)
                    }));
                    start = end;
                }
                let mut out = Vec::with_capacity(tasks.len());
                for task in tasks {
                    if let Some(chunk) = task.join_ok() {
                        out.push(chunk);
                    }
                }
                out
            });
            let mut shot = None;
            for chunk in chunks {
                if let Some(s) = collect_motion_chunk(chunk, &mut captured) {
                    shot = Some(s);
                }
            }
            shot
        };

        // Move `base` directly into the final frame (avoiding both an extra clone and a
        // throwaway placeholder allocation) once all read-only worker borrows have joined.
        let final_frame = build_motion_frame(base, last_idx, params, &mut progress_buf);
        let screenshot = match screenshot {
            Some(img) => img,
            None => build_final_screenshot(
                RgbaImage::new_filled(w, h, pal.canvas)?,
                params,
                &mut progress_buf,
            ),
        };
        captured.push(final_frame);

        Ok((captured, screenshot))
    }

    fn build_surface_a11y(&mut self, scenario: &ScenarioSpec) -> A11yTree {
        let snap_id = self.next_snapshot_id();
        let w = scenario.viewport.width;
        let h = scenario.viewport.height;
        let (pal, shift_px) = self.surface_style();
        match scenario.surface.as_str() {
            "dynamic-island-saga" => {
                let layout = self.dynamic_island_layout(w, h, shift_px);
                self.build_dynamic_island_a11y(w, h, &snap_id, pal, layout)
            }
            "watchos-sentinel" => self.build_watchos_sentinel_a11y(w, h, &snap_id, pal, shift_px),
            _ => self.build_review_desk_a11y(w, h, &snap_id, pal, shift_px),
        }
    }

    fn render_surface(&mut self, scenario: &ScenarioSpec) -> HarnessResult<(RgbaImage, A11yTree)> {
        let snap_id = self.next_snapshot_id();
        let w = scenario.viewport.width;
        let h = scenario.viewport.height;
        let (pal, shift_px) = self.surface_style();

        match scenario.surface.as_str() {
            "dynamic-island-saga" => {
                let layout = self.dynamic_island_layout(w, h, shift_px);
                let mut img = self.render_dynamic_island_base(w, h, pal, layout)?;
                let mut progress_buf = String::with_capacity(48);
                paint_dynamic_island_overlay(
                    &mut img,
                    pal,
                    layout,
                    self.state.saga_progress,
                    &mut progress_buf,
                );
                let tree = self.build_dynamic_island_a11y(w, h, &snap_id, pal, layout);
                Ok((img, tree))
            }
            "watchos-sentinel" => {
                let img = self.render_watchos_sentinel_image(w, h, pal, shift_px)?;
                let tree = self.build_watchos_sentinel_a11y(w, h, &snap_id, pal, shift_px);
                Ok((img, tree))
            }
            _ => {
                let img = self.render_review_desk_image(w, h, pal, shift_px)?;
                let tree = self.build_review_desk_a11y(w, h, &snap_id, pal, shift_px);
                Ok((img, tree))
            }
        }
    }

    fn render_review_desk_image(
        &self,
        w: u32,
        h: u32,
        pal: Palette,
        shift_px: u32,
    ) -> HarnessResult<RgbaImage> {
        let mut img = RgbaImage::new_filled(w, h, pal.canvas)?;

        // Top editorial header bar (0..44)
        img.fill_rect(PixelRect::new(0, 0, w, 44), pal.surface);
        img.fill_rect(PixelRect::new(0, 43, w, 1), pal.hairline);
        img.draw_text(20, 16, "HPM GLACIER LEDGER  |  REVIEW DESK", 2, pal.ink);
        img.draw_text(
            w.saturating_sub(86),
            16,
            &self.state.env.frozen_clock,
            2,
            pal.ink_2,
        );

        // Verdict band (clean Velvet Dusk-Plum OR 4-sided Garnet Hazard Slab)
        let band_rect = PixelRect::new(20, 60, w.saturating_sub(40), 92);
        let (verdict_fill, verdict_ink, verdict_title, verdict_sub) = if self.state.hazard_active {
            (
                pal.garnet_wash,
                pal.garnet_mark,
                "DO NOT SIGN.",
                "CRITICAL: UNLIMITED APPROVAL DETECTED — SIGNING BLOCKED",
            )
        } else {
            (
                pal.glacier_field,
                pal.on_glacier,
                "VERIFIED TO SIGN",
                "REVM SIMULATION & GUARD V2 POST-CONDITIONS GREEN",
            )
        };
        img.fill_rounded_rect(band_rect, 8, verdict_fill);
        if self.state.hazard_active {
            img.stroke_rect(band_rect, 3, pal.garnet_mark);
        }
        img.draw_text(36, 78, verdict_title, 3, verdict_ink);
        img.draw_text(36, 118, verdict_sub, 1, verdict_ink);

        // Ghost vs Solid liquidity card (left)
        let card_rect = PixelRect::new(20, 170, w.saturating_sub(40), 120);
        img.fill_rounded_rect(card_rect, 8, pal.surface);
        img.stroke_rect(card_rect, 1, pal.hairline);
        img.draw_text(36, 186, "ON-CHAIN MARK (GHOST):   $48,912.40", 2, pal.ink);
        img.draw_text(36, 214, "SWAP REALIZABLE (SOLID): $48,690.15", 2, pal.ink);
        img.draw_text(36, 242, "EXIT GAP: -45 BPS  |  ZERO CUSTODY", 1, pal.ink_2);
        // Firn bar vs Ice bar
        img.fill_rect(PixelRect::new(36, 260, w.saturating_sub(96), 10), pal.well);
        img.fill_rect(
            PixelRect::new(36, 260, w.saturating_sub(116), 10),
            pal.lagoon,
        );

        // Action rail at bottom: Primary CTA + Inspect Hazard toggle
        let cta_h: u32 = if matches!(
            self.fault,
            FaultInjection::A11yTargetSize | FaultInjection::All
        ) {
            16
        } else {
            44
        };
        let cta_rect = PixelRect::new(20_u32.saturating_add(shift_px), 316, 290, cta_h);
        let sign_enabled = !self.state.hazard_active;
        let cta_fill = if sign_enabled { pal.cta_bg } else { pal.well };
        let cta_ink = if sign_enabled { pal.cta_fg } else { pal.ink_2 };
        img.fill_rounded_rect(cta_rect, 10, cta_fill);
        img.draw_text(
            cta_rect.x.saturating_add(16),
            cta_rect.y.saturating_add(cta_h / 2).saturating_sub(4),
            if sign_enabled {
                "HAND OFF TO WALLET"
            } else {
                "SIGNING LOCKED"
            },
            2,
            cta_ink,
        );

        let inspect_rect = PixelRect::new(330, 316, 220, 44);
        img.fill_rounded_rect(inspect_rect, 10, pal.surface);
        img.stroke_rect(inspect_rect, 1, pal.hairline);
        img.draw_text(
            inspect_rect.x.saturating_add(16),
            inspect_rect.y.saturating_add(15),
            if self.state.hazard_active {
                "DISMISS HAZARD"
            } else {
                "INSPECT HAZARD"
            },
            2,
            pal.ink,
        );

        Ok(img)
    }

    fn build_review_desk_a11y(
        &self,
        w: u32,
        h: u32,
        snap_id: &str,
        pal: Palette,
        shift_px: u32,
    ) -> A11yTree {
        let mut nodes = Vec::with_capacity(4);
        let band_rect = PixelRect::new(20, 60, w.saturating_sub(40), 92);
        let (verdict_fill, verdict_ink, verdict_title, verdict_sub) = if self.state.hazard_active {
            (
                pal.garnet_wash,
                pal.garnet_mark,
                "DO NOT SIGN.",
                "CRITICAL: UNLIMITED APPROVAL DETECTED — SIGNING BLOCKED",
            )
        } else {
            (
                pal.glacier_field,
                pal.on_glacier,
                "VERIFIED TO SIGN",
                "REVM SIMULATION & GUARD V2 POST-CONDITIONS GREEN",
            )
        };
        let heading_label = if matches!(self.fault, FaultInjection::A11yLabel | FaultInjection::All)
        {
            "MUTATED REGRESSION HEADING".to_owned()
        } else {
            verdict_title.to_owned()
        };

        nodes.push(A11yNode {
            element_token: format!("{snap_id}:1"),
            identifier: Some("hpm.review.verdict-heading".to_owned()),
            role: "heading".to_owned(),
            label: heading_label,
            value: Some(verdict_sub.to_owned()),
            parent_token: None,
            depth: 1,
            bounds: A11yRect::new(
                f64::from(band_rect.x),
                f64::from(band_rect.y),
                f64::from(band_rect.width),
                f64::from(band_rect.height),
            ),
            state: A11yState {
                enabled: true,
                focused: false,
                interactive: false,
            },
            contrast: Some(ContrastSample {
                foreground_hex: verdict_ink.to_hex(),
                background_hex: verdict_fill.to_hex(),
                is_large_or_non_text: true,
            }),
        });

        let card_rect = PixelRect::new(20, 170, w.saturating_sub(40), 120);
        nodes.push(A11yNode {
            element_token: format!("{snap_id}:2"),
            identifier: Some("hpm.review.dual-valuation".to_owned()),
            role: "region".to_owned(),
            label: "Dual Valuation Ghost and Solid".to_owned(),
            value: Some("$48,912.40 / $48,690.15".to_owned()),
            parent_token: None,
            depth: 1,
            bounds: A11yRect::new(
                f64::from(card_rect.x),
                f64::from(card_rect.y),
                f64::from(card_rect.width),
                f64::from(card_rect.height),
            ),
            state: A11yState::default(),
            contrast: Some(ContrastSample {
                foreground_hex: pal.ink.to_hex(),
                background_hex: pal.surface.to_hex(),
                is_large_or_non_text: false,
            }),
        });

        let cta_h: u32 = if matches!(
            self.fault,
            FaultInjection::A11yTargetSize | FaultInjection::All
        ) {
            16
        } else {
            44
        };
        let cta_rect = PixelRect::new(20_u32.saturating_add(shift_px), 316, 290, cta_h);
        let sign_enabled = !self.state.hazard_active;
        let cta_fill = if sign_enabled { pal.cta_bg } else { pal.well };
        let cta_ink = if sign_enabled { pal.cta_fg } else { pal.ink_2 };
        let inspect_rect = PixelRect::new(330, 316, 220, 44);

        nodes.push(A11yNode {
            element_token: format!("{snap_id}:3"),
            identifier: Some("hpm.review.handoff-wallet-btn".to_owned()),
            role: "button".to_owned(),
            label: "Hand Off to External Wallet".to_owned(),
            value: Some(if sign_enabled { "ready" } else { "blocked" }.to_owned()),
            parent_token: None,
            depth: 1,
            bounds: A11yRect::new(
                f64::from(cta_rect.x),
                f64::from(cta_rect.y),
                f64::from(cta_rect.width),
                f64::from(cta_rect.height),
            ),
            state: A11yState {
                enabled: sign_enabled,
                focused: sign_enabled,
                interactive: true,
            },
            contrast: Some(ContrastSample {
                foreground_hex: cta_ink.to_hex(),
                background_hex: cta_fill.to_hex(),
                is_large_or_non_text: false,
            }),
        });

        nodes.push(A11yNode {
            element_token: format!("{snap_id}:4"),
            identifier: Some("hpm.review.inspect-hazard-btn".to_owned()),
            role: "button".to_owned(),
            label: "Inspect Hazard".to_owned(),
            value: None,
            parent_token: None,
            depth: 1,
            bounds: A11yRect::new(
                f64::from(inspect_rect.x),
                f64::from(inspect_rect.y),
                f64::from(inspect_rect.width),
                f64::from(inspect_rect.height),
            ),
            state: A11yState {
                enabled: true,
                focused: false,
                interactive: true,
            },
            contrast: Some(ContrastSample {
                foreground_hex: pal.ink.to_hex(),
                background_hex: pal.surface.to_hex(),
                is_large_or_non_text: false,
            }),
        });

        A11yTree {
            snapshot_id: snap_id.to_owned(),
            platform: "synthetic".to_owned(),
            viewport_width: f64::from(w),
            viewport_height: f64::from(h),
            nodes,
        }
    }

    const fn dynamic_island_layout(&self, w: u32, h: u32, shift_px: u32) -> DynamicIslandLayout {
        let island_rect = PixelRect::new(
            20_u32.saturating_add(shift_px),
            44,
            w.saturating_sub(40),
            132,
        );
        let track_w = island_rect.width.saturating_sub(40);
        let track_rect = PixelRect::new(
            island_rect.x.saturating_add(20),
            island_rect.y.saturating_add(84),
            track_w,
            14,
        );
        let btn_h: u32 = if matches!(
            self.fault,
            FaultInjection::A11yTargetSize | FaultInjection::All
        ) {
            28
        } else {
            48
        };
        let btn_rect = PixelRect::new(20, h.saturating_sub(74), w.saturating_sub(40), btn_h);
        let btn_disjoint = btn_rect.y >= island_rect.y.saturating_add(island_rect.height);
        DynamicIslandLayout {
            island_rect,
            track_rect,
            btn_rect,
            btn_h,
            btn_disjoint,
        }
    }

    fn render_dynamic_island_base(
        &self,
        w: u32,
        h: u32,
        pal: Palette,
        layout: DynamicIslandLayout,
    ) -> HarnessResult<RgbaImage> {
        let mut img = RgbaImage::new_filled(w, h, pal.canvas)?;

        // Status bar (0..36)
        img.draw_text(20, 12, &self.state.env.frozen_clock, 2, pal.ink);
        img.draw_text(w.saturating_sub(78), 12, "5G 100%", 1, pal.ink_2);

        // Dynamic Island Expanded Live Activity Pill static shell
        img.fill_rounded_rect(layout.island_rect, 24, Rgba::rgb(16, 13, 20));
        img.stroke_rect(layout.island_rect, 1, Rgba::rgb(72, 60, 82));
        img.draw_text(
            layout.island_rect.x.saturating_add(20),
            layout.island_rect.y.saturating_add(22),
            "HPM CROSS-CHAIN SAGA",
            2,
            Rgba::rgb(251, 247, 241),
        );
        // Static track background under animated fill
        img.fill_rounded_rect(layout.track_rect, 7, Rgba::rgb(46, 38, 54));

        // Bottom primary action (iOS 44pt+ compliant) when disjoint from island pill
        if layout.btn_disjoint {
            paint_dynamic_island_cta(&mut img, pal, layout);
        }

        Ok(img)
    }

    fn build_dynamic_island_a11y(
        &self,
        w: u32,
        h: u32,
        snap_id: &str,
        pal: Palette,
        layout: DynamicIslandLayout,
    ) -> A11yTree {
        let pct_int = progress_percent(self.state.saga_progress);
        let stage_text = saga_stage_text(pct_int);
        let nodes = vec![
            A11yNode {
                element_token: format!("{snap_id}:1"),
                identifier: Some("hpm.island.saga-activity".to_owned()),
                role: "region".to_owned(),
                label: "Cross-Chain Bridge Saga Live Activity".to_owned(),
                value: Some(format!("{pct_int}% {stage_text}")),
                parent_token: None,
                depth: 1,
                bounds: A11yRect::new(
                    f64::from(layout.island_rect.x),
                    f64::from(layout.island_rect.y),
                    f64::from(layout.island_rect.width),
                    f64::from(layout.island_rect.height),
                ),
                state: A11yState::default(),
                contrast: Some(ContrastSample {
                    foreground_hex: "#FBF7F1".to_owned(),
                    background_hex: "#100D14".to_owned(),
                    is_large_or_non_text: false,
                }),
            },
            A11yNode {
                element_token: format!("{snap_id}:2"),
                identifier: Some("hpm.island.open-phase-b-btn".to_owned()),
                role: "button".to_owned(),
                label: "Open Phase B Approval".to_owned(),
                value: None,
                parent_token: None,
                depth: 1,
                bounds: A11yRect::new(
                    f64::from(layout.btn_rect.x),
                    f64::from(layout.btn_rect.y),
                    f64::from(layout.btn_rect.width),
                    f64::from(layout.btn_rect.height),
                ),
                state: A11yState {
                    enabled: true,
                    focused: false,
                    interactive: true,
                },
                contrast: Some(ContrastSample {
                    foreground_hex: pal.cta_fg.to_hex(),
                    background_hex: pal.cta_bg.to_hex(),
                    is_large_or_non_text: false,
                }),
            },
        ];

        A11yTree {
            snapshot_id: snap_id.to_owned(),
            platform: "synthetic".to_owned(),
            viewport_width: f64::from(w),
            viewport_height: f64::from(h),
            nodes,
        }
    }

    fn render_watchos_sentinel_image(
        &self,
        w: u32,
        h: u32,
        pal: Palette,
        shift_px: u32,
    ) -> HarnessResult<RgbaImage> {
        let mut img = RgbaImage::new_filled(w, h, Rgba::rgb(0, 0, 0))?;

        // Watch bezel hairline
        img.stroke_rect(
            PixelRect::new(4, 4, w.saturating_sub(8), h.saturating_sub(8)),
            2,
            Rgba::rgb(54, 44, 62),
        );
        img.draw_text(
            18,
            16,
            &self.state.env.frozen_clock,
            2,
            Rgba::rgb(246, 241, 234),
        );
        img.draw_text(18, 42, "SENTINEL SHIELD", 2, pal.lagoon);

        // Health Factor ring gauge
        let cx = w / 2;
        let cy = 112;
        img.fill_circle(cx, cy, 42, Rgba::rgb(33, 21, 30));
        img.fill_circle(cx, cy, 34, pal.lagoon);
        img.fill_circle(cx, cy, 26, Rgba::rgb(0, 0, 0));
        img.draw_text(
            cx.saturating_sub(24),
            cy.saturating_sub(6),
            "1.84X",
            2,
            Rgba::rgb(246, 241, 234),
        );

        let status_label = if self.state.sentinel_acknowledged {
            "TRIAGED -> HANDOFF READY"
        } else {
            "BASE GUARD: ARMED"
        };
        img.draw_text(18, 166, status_label, 1, Rgba::rgb(218, 208, 224));

        // 44pt+ watchOS action pill (zero private keys on watch!)
        let btn_h: u32 = if matches!(
            self.fault,
            FaultInjection::A11yTargetSize | FaultInjection::All
        ) {
            24
        } else {
            46
        };
        let btn_rect = PixelRect::new(
            16_u32.saturating_add(shift_px),
            h.saturating_sub(62),
            w.saturating_sub(32),
            btn_h,
        );
        img.fill_rounded_rect(btn_rect, 16, pal.cta_bg);
        img.draw_text(
            btn_rect.x.saturating_add(16),
            btn_rect.y.saturating_add(btn_h / 2).saturating_sub(5),
            if self.state.sentinel_acknowledged {
                "HANDOFF IPHONE"
            } else {
                "ACKNOWLEDGE"
            },
            2,
            pal.cta_fg,
        );

        Ok(img)
    }

    fn build_watchos_sentinel_a11y(
        &self,
        w: u32,
        h: u32,
        snap_id: &str,
        pal: Palette,
        shift_px: u32,
    ) -> A11yTree {
        let cx = w / 2;
        let btn_h: u32 = if matches!(
            self.fault,
            FaultInjection::A11yTargetSize | FaultInjection::All
        ) {
            24
        } else {
            46
        };
        let btn_rect = PixelRect::new(
            16_u32.saturating_add(shift_px),
            h.saturating_sub(62),
            w.saturating_sub(32),
            btn_h,
        );

        let nodes = vec![
            A11yNode {
                element_token: format!("{snap_id}:1"),
                identifier: Some("hpm.watch.health-gauge".to_owned()),
                role: "static_text".to_owned(),
                label: "Position Health Factor".to_owned(),
                value: Some("1.84x".to_owned()),
                parent_token: None,
                depth: 1,
                bounds: A11yRect::new(f64::from(cx.saturating_sub(42)), 70.0, 84.0, 84.0),
                state: A11yState::default(),
                contrast: Some(ContrastSample {
                    foreground_hex: "#F6F1EA".to_owned(),
                    background_hex: "#000000".to_owned(),
                    is_large_or_non_text: false,
                }),
            },
            A11yNode {
                element_token: format!("{snap_id}:2"),
                identifier: Some("hpm.watch.triage-btn".to_owned()),
                role: "button".to_owned(),
                label: if self.state.sentinel_acknowledged {
                    "Handoff to iPhone".to_owned()
                } else {
                    "Acknowledge Alert".to_owned()
                },
                value: None,
                parent_token: None,
                depth: 1,
                bounds: A11yRect::new(
                    f64::from(btn_rect.x),
                    f64::from(btn_rect.y),
                    f64::from(btn_rect.width),
                    f64::from(btn_rect.height),
                ),
                state: A11yState {
                    enabled: true,
                    focused: true,
                    interactive: true,
                },
                contrast: Some(ContrastSample {
                    foreground_hex: pal.cta_fg.to_hex(),
                    background_hex: pal.cta_bg.to_hex(),
                    is_large_or_non_text: false,
                }),
            },
        ];

        A11yTree {
            snapshot_id: snap_id.to_owned(),
            platform: "watchos".to_owned(),
            viewport_width: f64::from(w),
            viewport_height: f64::from(h),
            nodes,
        }
    }
}

const MOTION_PARALLEL_MIN_BYTES: u64 = 24 * 1024 * 1024;
const MAX_MOTION_WORKERS: usize = 16;

#[derive(Debug, Clone, Copy)]
struct MotionFrameParams {
    pal: Palette,
    overlay: Option<DynamicIslandLayout>,
    count: u32,
    denom: f64,
    step_ms: f64,
    jank_enabled: bool,
    reduce_motion: bool,
}

enum MotionChunk {
    SingleFrame(CapturedMotionFrame),
    SingleShot(RgbaImage),
    Many {
        frames: Vec<CapturedMotionFrame>,
        screenshot: Option<RgbaImage>,
    },
}

enum MotionTask<'scope, T> {
    Spawned(thread::ScopedJoinHandle<'scope, T>),
    Inline(T),
}

impl<T> MotionTask<'_, T> {
    fn join_ok(self) -> Option<T> {
        match self {
            Self::Spawned(handle) => handle.join().ok(),
            Self::Inline(value) => Some(value),
        }
    }
}

fn spawn_motion_task<'scope, 'env, F, T>(
    scope: &'scope thread::Scope<'scope, 'env>,
    job: F,
) -> MotionTask<'scope, T>
where
    F: FnOnce() -> T + Copy + Send + 'scope,
    T: Send + 'scope,
{
    thread::Builder::new()
        .spawn_scoped(scope, job)
        .map_or_else(|_| MotionTask::Inline(job()), MotionTask::Spawned)
}

fn build_motion_frame(
    mut image: RgbaImage,
    idx: u32,
    params: MotionFrameParams,
    progress_buf: &mut String,
) -> CapturedMotionFrame {
    let progress = f64::from(idx) / params.denom;
    let frame_duration_ms = if params.jank_enabled && idx == params.count / 2 {
        38.4
    } else if params.reduce_motion {
        6.2
    } else {
        8.1
    };
    if let Some(layout) = params.overlay {
        paint_dynamic_island_overlay(&mut image, params.pal, layout, progress, progress_buf);
    }
    CapturedMotionFrame {
        sample: MotionFrameSample {
            frame_index: idx,
            timestamp_ms: f64::from(idx) * params.step_ms,
            frame_duration_ms,
            progress,
            inter_frame_diff_ratio: 0.0,
        },
        image,
    }
}

fn build_final_screenshot(
    mut image: RgbaImage,
    params: MotionFrameParams,
    progress_buf: &mut String,
) -> RgbaImage {
    if let Some(layout) = params.overlay {
        let progress = f64::from(params.count.saturating_sub(1)) / params.denom;
        paint_dynamic_island_overlay(&mut image, params.pal, layout, progress, progress_buf);
    }
    image
}

/// Builds cloned motion frames for slots in `start..end`, where `slot == count - 1` produces the
/// cloned final observation screenshot (while `base` itself is moved into the last motion frame).
fn build_motion_clone_chunk(
    base: &RgbaImage,
    start: u32,
    end: u32,
    params: MotionFrameParams,
) -> MotionChunk {
    let mut progress_buf = if params.overlay.is_some() {
        String::with_capacity(48)
    } else {
        String::new()
    };
    let last_slot = params.count.saturating_sub(1);
    let slot_count = end.saturating_sub(start);
    let frame_cap = if slot_count <= 1 {
        0
    } else {
        usize::try_from(slot_count).unwrap_or(0)
    };
    let mut frames = Vec::with_capacity(frame_cap);
    let mut screenshot = None;
    for slot in start..end {
        let cloned = base.clone();
        if slot == last_slot {
            let shot = build_final_screenshot(cloned, params, &mut progress_buf);
            if slot_count == 1 {
                return MotionChunk::SingleShot(shot);
            }
            screenshot = Some(shot);
        } else {
            let frame = build_motion_frame(cloned, slot, params, &mut progress_buf);
            if slot_count == 1 {
                return MotionChunk::SingleFrame(frame);
            }
            frames.push(frame);
        }
    }
    MotionChunk::Many { frames, screenshot }
}

fn collect_motion_chunk(
    chunk: MotionChunk,
    captured: &mut Vec<CapturedMotionFrame>,
) -> Option<RgbaImage> {
    match chunk {
        MotionChunk::SingleFrame(frame) => {
            captured.push(frame);
            None
        }
        MotionChunk::SingleShot(shot) => Some(shot),
        MotionChunk::Many { frames, screenshot } => {
            captured.extend(frames);
            screenshot
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DynamicIslandLayout {
    island_rect: PixelRect,
    track_rect: PixelRect,
    btn_rect: PixelRect,
    btn_h: u32,
    btn_disjoint: bool,
}

fn progress_percent(saga_progress: f64) -> u32 {
    let threshold = saga_progress * 100.0 + 0.5;
    if threshold.is_nan() || threshold < 0.0 {
        return 0;
    }
    let mut lo = 0_u32;
    let mut hi = 100_u32;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= threshold {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    lo
}

const fn saga_stage_text(pct_int: u32) -> &'static str {
    if pct_int >= 100 {
        "WAVE 1 READY ON BASE"
    } else if pct_int >= 50 {
        "ACROSS BRIDGE IN TRANSIT"
    } else {
        "WAVE 0 CONFIRMED ON ARB"
    }
}

fn paint_dynamic_island_cta(img: &mut RgbaImage, pal: Palette, layout: DynamicIslandLayout) {
    img.fill_rounded_rect(layout.btn_rect, 12, pal.cta_bg);
    img.draw_text(
        layout.btn_rect.x.saturating_add(20),
        layout
            .btn_rect
            .y
            .saturating_add(layout.btn_h / 2)
            .saturating_sub(5),
        "OPEN PHASE B APPROVAL",
        2,
        pal.cta_fg,
    );
}

fn paint_dynamic_island_overlay(
    img: &mut RgbaImage,
    pal: Palette,
    layout: DynamicIslandLayout,
    saga_progress: f64,
    progress_buf: &mut String,
) {
    let pct_int = progress_percent(saga_progress);
    let stage_text = saga_stage_text(pct_int);
    img.draw_text(
        layout.island_rect.x.saturating_add(20),
        layout.island_rect.y.saturating_add(50),
        stage_text,
        2,
        pal.signal_core,
    );

    let fill_w = (layout.track_rect.width.saturating_mul(pct_int)) / 100;
    if fill_w > 0 {
        img.fill_rounded_rect(
            PixelRect::new(layout.track_rect.x, layout.track_rect.y, fill_w.max(8), 14),
            7,
            pal.lagoon,
        );
    }

    progress_buf.clear();
    let _ = write!(progress_buf, "PROGRESS {pct_int}%  |  ZERO-KEY WATCH MODE");
    img.draw_text(
        layout.island_rect.x.saturating_add(20),
        layout.island_rect.y.saturating_add(108),
        progress_buf,
        1,
        Rgba::rgb(198, 188, 206),
    );

    if !layout.btn_disjoint {
        paint_dynamic_island_cta(img, pal, layout);
    }
}

#[cfg(test)]
mod tests {
    use super::{SyntheticDriver, progress_percent};
    use crate::cli::FaultInjection;
    use crate::motion::MotionBudget;
    use crate::scenario::{DeterministicEnv, ScenarioSpec, StepAction, ThemeMode, ViewportSpec};

    fn test_scenario(surface: &str, width: u32, height: u32, theme: ThemeMode) -> ScenarioSpec {
        ScenarioSpec {
            id: format!("test-{surface}"),
            name: "Test".to_owned(),
            surface: surface.to_owned(),
            app_target: None,
            viewport: ViewportSpec {
                width,
                height,
                scale_factor: 1.0,
            },
            env: DeterministicEnv {
                theme,
                ..DeterministicEnv::default()
            },
            steps: Vec::new(),
        }
    }

    #[test]
    fn progress_percent_matches_linear_reference() {
        let linear = |p: f64| -> u32 {
            (0_u32..=100_u32)
                .take_while(|v| f64::from(*v) <= p * 100.0 + 0.5)
                .last()
                .unwrap_or(0)
        };
        for p in [
            -1.0,
            -0.01,
            -0.005,
            0.0,
            0.0049,
            0.005,
            0.5,
            0.995,
            1.0,
            2.0,
            f64::NAN,
        ] {
            assert_eq!(progress_percent(p), linear(p));
        }
        for count in 2_u32..=60 {
            let denom = f64::from(count.saturating_sub(1));
            for idx in 0..count {
                let p = f64::from(idx) / denom;
                assert_eq!(progress_percent(p), linear(p));
            }
        }
    }

    #[test]
    fn capture_motion_preserves_pixel_parity_and_snapshot_counter() {
        let cases = [
            ("dynamic-island-saga", 390, 844, ThemeMode::Dark, 8_u32),
            ("dynamic-island-saga", 1290, 900, ThemeMode::Light, 8_u32),
            ("dynamic-island-saga", 390, 200, ThemeMode::Light, 4_u32),
            ("review-desk", 1440, 900, ThemeMode::Dark, 8_u32),
            ("watchos-sentinel", 198, 242, ThemeMode::Dark, 4_u32),
        ];

        for (surface, w, h, theme, frames) in cases {
            let scen = test_scenario(surface, w, h, theme);
            let mut drv = SyntheticDriver::new(FaultInjection::FrameJank);
            let _ = drv.prepare_scenario(&scen);
            let action = StepAction::CaptureMotion {
                trigger: "test".to_owned(),
                frames,
                budget: MotionBudget::default(),
            };
            let obs_res = drv.execute_step(&scen, &action);
            assert!(
                obs_res.is_ok(),
                "capture motion should succeed for {surface}"
            );
            if let Ok(obs) = obs_res {
                let expected_snap = format!("s{:08x}", frames.saturating_add(1));
                assert_eq!(obs.a11y.snapshot_id, expected_snap);

                let captured = obs.motion_frames.as_deref().unwrap_or(&[]);
                assert_eq!(captured.len(), usize::try_from(frames).unwrap_or(0));

                // Final screenshot must match the last motion frame pixel-for-pixel.
                assert_eq!(
                    captured.last().map(|f| f.image.pixel_sha256()),
                    Some(obs.screenshot.pixel_sha256())
                );

                // Every motion frame must match a fresh single-frame render at the exact same
                // progress, frame_index, timestamp_ms, and jank duration.
                let mut ref_drv = SyntheticDriver::new(FaultInjection::FrameJank);
                let _ = ref_drv.prepare_scenario(&scen);
                for (expected_idx, frame) in captured.iter().enumerate() {
                    assert_eq!(
                        usize::try_from(frame.sample.frame_index).ok(),
                        Some(expected_idx)
                    );
                    let expected_dur = if frame.sample.frame_index == frames / 2 {
                        38.4_f64
                    } else {
                        8.1_f64
                    };
                    assert_eq!(
                        frame.sample.frame_duration_ms.to_bits(),
                        expected_dur.to_bits()
                    );
                    ref_drv.state.saga_progress = frame.sample.progress;
                    let ref_res = ref_drv.render_surface(&scen);
                    assert!(ref_res.is_ok(), "reference render should succeed");
                    if let Ok((ref_img, _)) = ref_res {
                        assert_eq!(frame.image.pixel_sha256(), ref_img.pixel_sha256());
                    }
                }
            }
        }
    }
}
