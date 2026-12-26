//! Deterministic pure-Rust in-process UI & accessibility renderer (`SyntheticDriver`).
//!
//! Renders authentic Glacier Ledger ("Firn & Ice") native surfaces across desktop, mobile/Dynamic
//! Island, and watchOS viewports so the entire harness — scenario execution, interactive clicks,
//! multi-frame animation pacing, perceptual visual diffing, semantic a11y/bounds auditing, HTML
//! trace viewer, golden approval, and PR summaries — runs live on headless Linux CI today.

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
        let mut motion_frames = None;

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
                let mut captured = Vec::new();
                let jank_enabled =
                    matches!(self.fault, FaultInjection::FrameJank | FaultInjection::All);
                let step_ms = if self.state.env.reduce_motion {
                    16.0
                } else {
                    12.5
                };
                for idx in 0..count {
                    let denom = f64::from(count.saturating_sub(1).max(1));
                    let progress = f64::from(idx) / denom;
                    self.state.saga_progress = progress;
                    let frame_duration_ms = if jank_enabled && idx == count / 2 {
                        38.4
                    } else if self.state.env.reduce_motion {
                        6.2
                    } else {
                        8.1
                    };
                    let (img, _) = self.render_surface(scenario)?;
                    captured.push(CapturedMotionFrame {
                        sample: MotionFrameSample {
                            frame_index: idx,
                            timestamp_ms: f64::from(idx) * step_ms,
                            frame_duration_ms,
                            progress,
                            inter_frame_diff_ratio: 0.0,
                        },
                        image: img,
                    });
                }
                trace.push(format!(
                    "synthetic capture_motion trigger={trigger} frames={count}"
                ));
                motion_frames = Some(captured);
            }
        }

        let (screenshot, a11y) = self.render_surface(scenario)?;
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

    fn render_surface(&mut self, scenario: &ScenarioSpec) -> HarnessResult<(RgbaImage, A11yTree)> {
        self.snapshot_counter = self.snapshot_counter.saturating_add(1);
        let snap_id = format!("s{:08x}", self.snapshot_counter);
        let w = scenario.viewport.width;
        let h = scenario.viewport.height;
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

        match scenario.surface.as_str() {
            "dynamic-island-saga" => self.render_dynamic_island_saga(w, h, &snap_id, pal, shift_px),
            "watchos-sentinel" => self.render_watchos_sentinel(w, h, &snap_id, pal, shift_px),
            _ => self.render_review_desk(w, h, &snap_id, pal, shift_px),
        }
    }

    fn render_review_desk(
        &self,
        w: u32,
        h: u32,
        snap_id: &str,
        pal: Palette,
        shift_px: u32,
    ) -> HarnessResult<(RgbaImage, A11yTree)> {
        let mut img = RgbaImage::new_filled(w, h, pal.canvas)?;
        let mut nodes = Vec::new();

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

        let tree = A11yTree {
            snapshot_id: snap_id.to_owned(),
            platform: "synthetic".to_owned(),
            viewport_width: f64::from(w),
            viewport_height: f64::from(h),
            nodes,
        };
        Ok((img, tree))
    }

    fn render_dynamic_island_saga(
        &self,
        w: u32,
        h: u32,
        snap_id: &str,
        pal: Palette,
        shift_px: u32,
    ) -> HarnessResult<(RgbaImage, A11yTree)> {
        let mut img = RgbaImage::new_filled(w, h, pal.canvas)?;
        let mut nodes = Vec::new();

        // Status bar (0..36)
        img.draw_text(20, 12, &self.state.env.frozen_clock, 2, pal.ink);
        img.draw_text(w.saturating_sub(78), 12, "5G 100%", 1, pal.ink_2);

        // Dynamic Island Expanded Live Activity Pill
        let island_rect = PixelRect::new(
            20_u32.saturating_add(shift_px),
            44,
            w.saturating_sub(40),
            132,
        );
        img.fill_rounded_rect(island_rect, 24, Rgba::rgb(16, 13, 20));
        img.stroke_rect(island_rect, 1, Rgba::rgb(72, 60, 82));

        let pct_int = (0_u32..=100_u32)
            .take_while(|v| f64::from(*v) <= self.state.saga_progress * 100.0 + 0.5)
            .last()
            .unwrap_or(0);

        let stage_text = if pct_int >= 100 {
            "WAVE 1 READY ON BASE"
        } else if pct_int >= 50 {
            "ACROSS BRIDGE IN TRANSIT"
        } else {
            "WAVE 0 CONFIRMED ON ARB"
        };

        img.draw_text(
            island_rect.x.saturating_add(20),
            island_rect.y.saturating_add(22),
            "HPM CROSS-CHAIN SAGA",
            2,
            Rgba::rgb(251, 247, 241),
        );
        img.draw_text(
            island_rect.x.saturating_add(20),
            island_rect.y.saturating_add(50),
            stage_text,
            2,
            pal.signal_core,
        );

        // Animated progress bar inside Dynamic Island
        let track_w = island_rect.width.saturating_sub(40);
        let fill_w = (track_w.saturating_mul(pct_int)) / 100;
        let track_rect = PixelRect::new(
            island_rect.x.saturating_add(20),
            island_rect.y.saturating_add(84),
            track_w,
            14,
        );
        img.fill_rounded_rect(track_rect, 7, Rgba::rgb(46, 38, 54));
        if fill_w > 0 {
            img.fill_rounded_rect(
                PixelRect::new(track_rect.x, track_rect.y, fill_w.max(8), 14),
                7,
                pal.lagoon,
            );
        }
        img.draw_text(
            island_rect.x.saturating_add(20),
            island_rect.y.saturating_add(108),
            &format!("PROGRESS {pct_int}%  |  ZERO-KEY WATCH MODE"),
            1,
            Rgba::rgb(198, 188, 206),
        );

        // Bottom primary action (iOS 44pt+ compliant)
        let btn_h: u32 = if matches!(
            self.fault,
            FaultInjection::A11yTargetSize | FaultInjection::All
        ) {
            28
        } else {
            48
        };
        let btn_rect = PixelRect::new(20, h.saturating_sub(74), w.saturating_sub(40), btn_h);
        img.fill_rounded_rect(btn_rect, 12, pal.cta_bg);
        img.draw_text(
            btn_rect.x.saturating_add(20),
            btn_rect.y.saturating_add(btn_h / 2).saturating_sub(5),
            "OPEN PHASE B APPROVAL",
            2,
            pal.cta_fg,
        );

        nodes.push(A11yNode {
            element_token: format!("{snap_id}:1"),
            identifier: Some("hpm.island.saga-activity".to_owned()),
            role: "region".to_owned(),
            label: "Cross-Chain Bridge Saga Live Activity".to_owned(),
            value: Some(format!("{pct_int}% {stage_text}")),
            parent_token: None,
            depth: 1,
            bounds: A11yRect::new(
                f64::from(island_rect.x),
                f64::from(island_rect.y),
                f64::from(island_rect.width),
                f64::from(island_rect.height),
            ),
            state: A11yState::default(),
            contrast: Some(ContrastSample {
                foreground_hex: "#FBF7F1".to_owned(),
                background_hex: "#100D14".to_owned(),
                is_large_or_non_text: false,
            }),
        });
        nodes.push(A11yNode {
            element_token: format!("{snap_id}:2"),
            identifier: Some("hpm.island.open-phase-b-btn".to_owned()),
            role: "button".to_owned(),
            label: "Open Phase B Approval".to_owned(),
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
                focused: false,
                interactive: true,
            },
            contrast: Some(ContrastSample {
                foreground_hex: pal.cta_fg.to_hex(),
                background_hex: pal.cta_bg.to_hex(),
                is_large_or_non_text: false,
            }),
        });

        Ok((
            img,
            A11yTree {
                snapshot_id: snap_id.to_owned(),
                platform: "synthetic".to_owned(),
                viewport_width: f64::from(w),
                viewport_height: f64::from(h),
                nodes,
            },
        ))
    }

    fn render_watchos_sentinel(
        &self,
        w: u32,
        h: u32,
        snap_id: &str,
        pal: Palette,
        shift_px: u32,
    ) -> HarnessResult<(RgbaImage, A11yTree)> {
        let mut img = RgbaImage::new_filled(w, h, Rgba::rgb(0, 0, 0))?;
        let mut nodes = Vec::new();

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

        nodes.push(A11yNode {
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
        });
        nodes.push(A11yNode {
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
        });

        Ok((
            img,
            A11yTree {
                snapshot_id: snap_id.to_owned(),
                platform: "watchos".to_owned(),
                viewport_width: f64::from(w),
                viewport_height: f64::from(h),
                nodes,
            },
        ))
    }
}
