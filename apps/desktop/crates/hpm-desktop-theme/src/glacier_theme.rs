//! GENERATED FILE - DO NOT EDIT BY HAND.
//!
//! Source: `design-tokens/tokens.native.json` (schema `1.0.0`) <- `apps/web/src/styles/tokens.css`.
//! Source SHA-256: `567bb937a6275c8e3e9df15574801ca19b75defe5b32f37d3eef3838372ffd9b`.
//! Generator: `scripts/native-tokens/generate-native-tokens.py`.
//! Palette and type scale: `SPEC-10`. Platform metadata: `SPEC-16`.
//!
//! Zero `unsafe`, zero `dyn`, zero runtime float conversions, and zero `as` casts.
//! Works directly with GPUI (`gpui::hsla(c.h, c.s, c.l, c.a)`) or Iced (`rgba` / `srgb_u8`).

#![forbid(unsafe_code)]
#![allow(clippy::approx_constant)]

/// Canonical token schema version.
pub const SCHEMA_VERSION: &str = "1.0.0";
/// Canonical CSS palette source path relative to workspace root.
pub const SOURCE_PALETTE: &str = "apps/web/src/styles/tokens.css";
/// Exact SHA-256 digest of `apps/web/src/styles/tokens.css` verified at generation time.
pub const SOURCE_SHA256: &str = "567bb937a6275c8e3e9df15574801ca19b75defe5b32f37d3eef3838372ffd9b";
/// Total verified `sRGB` in-gamut tokens in both schemes.
pub const IN_GAMUT_TOKEN_COUNT: usize = 190;
/// Verified semantic tokens per color scheme.
pub const TOKENS_PER_SCHEME: usize = 95;
/// Maximum simultaneous glowing elements permitted per viewport.
pub const MAX_GLOW_CLAIMANTS_PER_VIEWPORT: usize = 1;
/// Certificate TTL threshold (seconds) where the meter transitions to Saffron warning.
pub const SAFFRON_TTL_WARNING_THRESHOLD_S: u64 = 20;
/// Certificate TTL threshold (seconds) where the meter transitions to Garnet expired.
pub const GARNET_TTL_EXPIRED_S: u64 = 0;

/// Normalized HSLA color compatible with `gpui::Hsla` (`h`, `s`, `l`, `a` in `0.0..=1.0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hsla {
    /// Normalized hue in `0.0..=1.0`.
    pub h: f32,
    /// Normalized saturation in `0.0..=1.0`.
    pub s: f32,
    /// Normalized lightness in `0.0..=1.0`.
    pub l: f32,
    /// Opacity in `0.0..=1.0`.
    pub a: f32,
}

impl Hsla {
    /// Constructs a normalized `Hsla` color.
    pub const fn new(h: f32, s: f32, l: f32, a: f32) -> Self {
        Self { h, s, l, a }
    }

    /// Returns `(h, s, l, a)` components.
    pub const fn to_tuple(self) -> (f32, f32, f32, f32) {
        (self.h, self.s, self.l, self.a)
    }
}

/// Normalized companded `sRGB` RGBA color (`0.0..=1.0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rgba {
    /// Red channel in `0.0..=1.0`.
    pub r: f32,
    /// Green channel in `0.0..=1.0`.
    pub g: f32,
    /// Blue channel in `0.0..=1.0`.
    pub b: f32,
    /// Opacity in `0.0..=1.0`.
    pub a: f32,
}

impl Rgba {
    /// Constructs a normalized `Rgba` color.
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    /// Returns `[r, g, b, a]` components.
    pub const fn to_array(self) -> [f32; 4] {
        [self.r, self.g, self.b, self.a]
    }
}

/// 8-bit `sRGB` RGBA color bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SrgbU8 {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
    /// Alpha channel (`0..=255`).
    pub a: u8,
}

impl SrgbU8 {
    /// Constructs an 8-bit `SrgbU8` value.
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Returns `[r, g, b, a]` bytes suitable for PNG rasterizers.
    pub const fn to_rgba_bytes(self) -> [u8; 4] {
        [self.r, self.g, self.b, self.a]
    }
}

/// Wide-gamut Display P3 color (`0.0..=1.0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DisplayP3 {
    /// Red channel in Display P3.
    pub r: f32,
    /// Green channel in Display P3.
    pub g: f32,
    /// Blue channel in Display P3.
    pub b: f32,
    /// Opacity in `0.0..=1.0`.
    pub a: f32,
}

impl DisplayP3 {
    /// Constructs a `DisplayP3` color.
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }
}

/// OKLCH perceptual color coordinate.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Oklch {
    /// Perceptual lightness `L` (`0.0..=1.0`).
    pub l: f32,
    /// Chroma `C`.
    pub c: f32,
    /// Hue angle in degrees (`0.0..360.0`).
    pub h: f32,
    /// Opacity in `0.0..=1.0`.
    pub a: f32,
}

impl Oklch {
    /// Constructs an `Oklch` coordinate.
    pub const fn new(l: f32, c: f32, h: f32, a: f32) -> Self {
        Self { l, c, h, a }
    }
}

/// Complete pre-verified color token across all color spaces.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColorToken {
    /// Canonical kebab-case token name (matches `tokens.css` without `--`).
    pub name: &'static str,
    /// Lowercase `#rrggbb` `sRGB` hex string.
    pub hex: &'static str,
    /// Packed `0xAARRGGBB` integer.
    pub argb_u32: u32,
    /// Exact 8-bit `sRGB` RGBA tuple.
    pub srgb_u8: SrgbU8,
    /// Normalized `sRGB` RGBA floats.
    pub rgba: Rgba,
    /// Companded Display P3 floats.
    pub display_p3: DisplayP3,
    /// Normalized HSLA for `gpui::Hsla`.
    pub hsla: Hsla,
    /// Source OKLCH perceptual coordinate.
    pub oklch: Oklch,
}

/// Appearance family (`Light` or `Dark`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GlacierAppearance {
    /// Archival parchment and Swiss ultramarine.
    Light,
    /// Blue-black slate and luminous cobalt.
    Dark,
}

/// Contrast accessibility mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContrastPreference {
    /// Default contrast.
    Standard,
    /// Increased contrast (`ink-3 -> ink-2`, `line-hair -> line-control`, opaque chrome).
    More,
}

/// Color-vision deficiency mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CvdPreference {
    /// Standard Machado-2009 verified palette.
    Off,
    /// `CVD+` high-lightness-separation marks + mandatory categorical patterns.
    Plus,
}

/// Translucency accessibility setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransparencyPreference {
    /// Allow Layer A functional chrome translucency when compositor supports it.
    Allow,
    /// Collapse all Layer A chrome to opaque `surface` / `well`.
    Reduce,
}

/// Configuration struct used to resolve a [`GlacierTheme`] or [`GlacierPalette`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ThemeConfig {
    /// Base appearance (`Light` or `Dark`).
    pub appearance: GlacierAppearance,
    /// Contrast preference.
    pub contrast: ContrastPreference,
    /// `CVD+` preference.
    pub cvd: CvdPreference,
    /// Reduce-transparency preference.
    pub transparency: TransparencyPreference,
}

impl ThemeConfig {
    /// Standard Light configuration.
    pub const LIGHT: Self = Self {
        appearance: GlacierAppearance::Light,
        contrast: ContrastPreference::Standard,
        cvd: CvdPreference::Off,
        transparency: TransparencyPreference::Allow,
    };

    /// Standard Dark configuration.
    pub const DARK: Self = Self {
        appearance: GlacierAppearance::Dark,
        contrast: ContrastPreference::Standard,
        cvd: CvdPreference::Off,
        transparency: TransparencyPreference::Allow,
    };

    /// High-contrast Light configuration.
    pub const HIGH_CONTRAST_LIGHT: Self = Self {
        appearance: GlacierAppearance::Light,
        contrast: ContrastPreference::More,
        cvd: CvdPreference::Off,
        transparency: TransparencyPreference::Reduce,
    };

    /// High-contrast Dark configuration.
    pub const HIGH_CONTRAST_DARK: Self = Self {
        appearance: GlacierAppearance::Dark,
        contrast: ContrastPreference::More,
        cvd: CvdPreference::Off,
        transparency: TransparencyPreference::Reduce,
    };

    /// `CVD+` Light configuration.
    pub const CVD_PLUS_LIGHT: Self = Self {
        appearance: GlacierAppearance::Light,
        contrast: ContrastPreference::Standard,
        cvd: CvdPreference::Plus,
        transparency: TransparencyPreference::Reduce,
    };

    /// `CVD+` Dark configuration.
    pub const CVD_PLUS_DARK: Self = Self {
        appearance: GlacierAppearance::Dark,
        contrast: ContrastPreference::Standard,
        cvd: CvdPreference::Plus,
        transparency: TransparencyPreference::Reduce,
    };
}

/// Closed priority enum for Single-Glow Arbitration (`SPEC-16` section 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum GlowClaimant {
    /// Highest priority: armed primary sign/export CTA.
    ArmedSign = 0,
    /// Active live execution node.
    LiveNode = 1,
    /// History timeline now marker.
    NowMarker = 2,
    /// Lowest priority: active row/node selection.
    ActiveSelection = 3,
}

impl GlowClaimant {
    /// Returns numeric priority rank (`0` is highest).
    pub const fn priority_rank(self) -> u8 {
        match self {
            Self::ArmedSign => 0,
            Self::LiveNode => 1,
            Self::NowMarker => 2,
            Self::ActiveSelection => 3,
        }
    }
}

/// Deterministic zero-allocation Single-Glow Arbitrator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GlowArbitrator {
    winner: Option<GlowClaimant>,
}

impl GlowArbitrator {
    /// Creates an empty arbitrator for one viewport frame.
    pub const fn new() -> Self {
        Self { winner: None }
    }

    /// Registers a claimant; keeps the highest-priority claimant only.
    pub const fn register(&mut self, claimant: GlowClaimant) {
        match self.winner {
            None => self.winner = Some(claimant),
            Some(current) => {
                if claimant.priority_rank() < current.priority_rank() {
                    self.winner = Some(claimant);
                }
            }
        }
    }

    /// Returns the single claimant permitted to draw a glow halo.
    pub const fn winner(self) -> Option<GlowClaimant> {
        self.winner
    }
}

/// Analytic spring specification (`SPEC-16` section 6.1).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpringSpec {
    /// Perceptual duration in seconds.
    pub duration_s: f32,
    /// `SwiftUI` bounce factor.
    pub bounce: f32,
    /// Spring response in seconds.
    pub response: f32,
    /// Damping ratio (`zeta`).
    pub damping_fraction: f32,
    /// Mass (`m`).
    pub mass: f32,
    /// Stiffness (`k`).
    pub stiffness: f32,
    /// Damping coefficient (`c`).
    pub damping: f32,
    /// Whether this spring is rationed off monetary tables and Hazard Slabs.
    pub rationed: bool,
}

impl SpringSpec {
    /// Canonical `motion.snappy` spring (`SPEC-16` section 6.1).
    pub const fn snappy() -> Self {
        Self {
            duration_s: 0.24,
            bounce: 0.05,
            response: 0.24,
            damping_fraction: 0.95,
            mass: 1.0,
            stiffness: 685.4,
            damping: 49.7,
            rationed: false,
        }
    }

    /// Canonical `motion.smooth` spring (`SPEC-16` section 6.1).
    pub const fn smooth() -> Self {
        Self {
            duration_s: 0.36,
            bounce: 0.00,
            response: 0.36,
            damping_fraction: 1.00,
            mass: 1.0,
            stiffness: 304.6,
            damping: 34.9,
            rationed: false,
        }
    }

    /// Canonical `motion.bouncy` spring (`SPEC-16` section 6.1).
    pub const fn bouncy() -> Self {
        Self {
            duration_s: 0.42,
            bounce: 0.22,
            response: 0.42,
            damping_fraction: 0.78,
            mass: 1.0,
            stiffness: 223.8,
            damping: 23.3,
            rationed: true,
        }
    }
}

/// The Seal authored certificate ring timing (`SPEC-16` section 6.1).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SealCurve {
    /// Clockwise draw duration in milliseconds (`340`).
    pub draw_ms: u32,
    /// Hold delay before settle fade in milliseconds (`1400`).
    pub settle_delay_ms: u32,
    /// Settle fade duration in milliseconds (`640`).
    pub settle_fade_ms: u32,
    /// Enter cubic-bezier control points `[x1, y1, x2, y2]`.
    pub bezier_enter: [f32; 4],
    /// Exit cubic-bezier control points `[x1, y1, x2, y2]`.
    pub bezier_exit: [f32; 4],
}

impl SealCurve {
    /// Canonical `340ms` Seal ring draw specification.
    pub const fn draw_340ms() -> Self {
        Self {
            draw_ms: 340,
            settle_delay_ms: 1400,
            settle_fade_ms: 640,
            bezier_enter: [0.22, 1.00, 0.36, 1.00],
            bezier_exit: [0.55, 0.00, 1.00, 0.45],
        }
    }
}

/// Reduced-motion crossfade duration in milliseconds (`SPEC-16` section 6.1).
pub const REDUCED_MOTION_FADE_MS: u32 = 120;
/// Live marching-edge animation cycle in milliseconds.
pub const MARCH_CYCLE_MS: u32 = 1200;
/// Shimmer anti-flash reveal delay in milliseconds (`SPEC-16` section 6).
pub const SHIMMER_DELAY_MS: u32 = 250;
/// The Latch clockwise Seal ring draw duration in milliseconds (`SPEC-16` section 6.4).
pub const LATCH_SEAL_DRAW_MS: u32 = 340;
/// Hold-to-Arm confirmation hold duration in milliseconds (`SPEC-16` section 6.4).
pub const HOLD_TO_ARM_MS: u32 = 720;
/// Still Water post-release settle delay in milliseconds (`SPEC-16` section 6.4).
pub const STILL_WATER_SETTLE_MS: u32 = 800;
/// Still Water idle ambient motion fade threshold in milliseconds.
pub const STILL_WATER_IDLE_FADE_MS: u32 = 20000;
/// Minimum update interval in milliseconds for numeric rolling transitions.
pub const NUMERIC_ROLL_MIN_INTERVAL_MS: u32 = 1000;
/// Minimum interval in milliseconds between throttled `haptic.tick` cues.
pub const HAPTIC_TICK_MIN_INTERVAL_MS: u32 = 45;
/// OpenType features enabled on all financial UI numbers.
pub const NUMERIC_FONT_FEATURES: [&str; 2] = ["tnum", "lnum"];
/// OpenType stylistic alternates matching `tokens.css`.
pub const EDITORIAL_FONT_FEATURES: [&str; 4] = ["cv02", "cv03", "cv04", "cv11"];

/// Two-Layer material boundary constants (`SPEC-16` section 3).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaterialTokens {
    /// Linux Wayland `ext-background-effect-v1` blur radius in pixels.
    pub linux_blur_sigma_px: f32,
    /// Linux translucent chrome `canvas` opacity when blur is active.
    pub linux_canvas_alpha: f32,
    /// Windows 11 main window DWM backdrop (`Mica Alt`).
    pub windows_main_backdrop: &'static str,
    /// Windows 11 transient overlay backdrop (`Acrylic`).
    pub windows_overlay_backdrop: &'static str,
    /// Whether Layer A chrome has collapsed to opaque `surface` / `well`.
    pub opaque_chrome: bool,
    /// Active border width in pixels (`1.5` under increased contrast).
    pub control_border_px: f32,
    /// Focus ring width in pixels (`2.0`).
    pub focus_ring_px: f32,
    /// Focus ring offset in pixels (`3.0`).
    pub focus_ring_offset_px: f32,
}

/// Spacing constants (`pt` / logical `px`).
pub mod spacing {
    /// Spacing token `unit`.
    pub const UNIT: f32 = 4.0;
    /// Spacing token `xs`.
    pub const XS: f32 = 8.0;
    /// Spacing token `sm`.
    pub const SM: f32 = 12.0;
    /// Spacing token `md`.
    pub const MD: f32 = 16.0;
    /// Spacing token `lg`.
    pub const LG: f32 = 24.0;
    /// Spacing token `xl`.
    pub const XL: f32 = 32.0;
    /// Spacing token `section`.
    pub const SECTION: f32 = 40.0;
    /// Spacing token `section_lg`.
    pub const SECTION_LG: f32 = 48.0;
    /// Spacing token `hazard_band_pt`.
    pub const HAZARD_BAND_PT: f32 = 6.0;
    /// Spacing token `ttl_track_height_pt`.
    pub const TTL_TRACK_HEIGHT_PT: f32 = 6.0;
    /// Spacing token `sidebar_min_pt`.
    pub const SIDEBAR_MIN_PT: f32 = 220.0;
    /// Spacing token `sidebar_max_pt`.
    pub const SIDEBAR_MAX_PT: f32 = 260.0;
    /// Spacing token `inspector_min_pt`.
    pub const INSPECTOR_MIN_PT: f32 = 320.0;
    /// Spacing token `inspector_max_pt`.
    pub const INSPECTOR_MAX_PT: f32 = 440.0;
    /// Spacing token `menubar_width_pt`.
    pub const MENUBAR_WIDTH_PT: f32 = 340.0;
}

/// Corner radius constants (`pt` / logical `px`).
pub mod radius {
    /// Corner radius token `action`.
    pub const ACTION: f32 = 2.0;
    /// Corner radius token `control`.
    pub const CONTROL: f32 = 6.0;
    /// Corner radius token `well`.
    pub const WELL: f32 = 8.0;
    /// Corner radius token `sheet`.
    pub const SHEET: f32 = 10.0;
    /// Corner radius token `panel`.
    pub const PANEL: f32 = 12.0;
    /// Corner radius token `chip`.
    pub const CHIP: f32 = 6.0;
    /// Corner radius token `badge`.
    pub const BADGE: f32 = 6.0;
    /// Corner radius token `input`.
    pub const INPUT: f32 = 6.0;
    /// Corner radius token `web_card`.
    pub const WEB_CARD: f32 = 12.0;
    /// Corner radius token `card`.
    pub const CARD: f32 = 12.0;
    /// Corner radius token `watch_card`.
    pub const WATCH_CARD: f32 = 12.0;
    /// Corner radius token `pill`.
    pub const PILL: f32 = 9999.0;
}

/// Platform minimum touch-target constants (`SPEC-16` section 7.2).
pub mod touch_targets {
    /// `iOS` / `iPadOS` minimum hit target (`pt`).
    pub const IOS_PT: f32 = 44.0;
    /// `watchOS` minimum hit target (`pt`).
    pub const WATCHOS_PT: f32 = 44.0;
    /// Android minimum hit target (`dp`).
    pub const ANDROID_DP: f32 = 48.0;
    /// Desktop WCAG 2.5.8 floor (`px`).
    pub const DESKTOP_PX: f32 = 24.0;
    /// Desktop recommended control height (`px`).
    pub const DESKTOP_RECOMMENDED_PX: f32 = 28.0;
    /// Desktop dense table row height (`px`).
    pub const DESKTOP_DENSE_ROW_PX: f32 = 32.0;
    /// Desktop primary CTA height (`px`).
    pub const DESKTOP_PRIMARY_CTA_PX: f32 = 44.0;
}

/// Semantic haptic vocabulary (`SPEC-16` section 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GlacierHaptic {
    /// Haptic cue `haptic.tick`.
    Tick,
    /// Haptic cue `haptic.confirm`.
    Confirm,
    /// Haptic cue `haptic.approval_sealed`.
    ApprovalSealed,
    /// Haptic cue `haptic.sentinel_warning`.
    SentinelWarning,
    /// Haptic cue `haptic.urgent_threat`.
    UrgentThreat,
    /// Haptic cue `haptic.settlement_complete`.
    SettlementComplete,
}

impl GlacierHaptic {
    /// Returns the canonical string identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tick => "tick",
            Self::Confirm => "confirm",
            Self::ApprovalSealed => "approval_sealed",
            Self::SentinelWarning => "sentinel_warning",
            Self::UrgentThreat => "urgent_threat",
            Self::SettlementComplete => "settlement_complete",
        }
    }
}

/// All 16 canonical status glyph identifiers plus the brand mark (`SPEC-16` section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GlacierSymbol {
    /// `hpm.status.not-started`.
    NotStarted,
    /// `hpm.status.simulated`.
    Simulated,
    /// `hpm.status.queued`.
    Queued,
    /// `hpm.status.live`.
    Live,
    /// `hpm.status.awaiting-approval`.
    AwaitingApproval,
    /// `hpm.status.succeeded`.
    Succeeded,
    /// `hpm.status.final-sealed`.
    FinalSealed,
    /// `hpm.status.caution`.
    Caution,
    /// `hpm.status.failed`.
    Failed,
    /// `hpm.status.critical`.
    Critical,
    /// `hpm.status.incomplete`.
    Incomplete,
    /// `hpm.status.skipped`.
    Skipped,
    /// `hpm.status.bridge-pending`.
    BridgePending,
    /// `hpm.status.bridge-attested`.
    BridgeAttested,
    /// `hpm.status.bridge-finalized`.
    BridgeFinalized,
    /// `hpm.status.atomic-bundle`.
    AtomicBundle,
    /// `hpm.brand.alpine-peak`.
    AlpinePeak,
}

impl GlacierSymbol {
    /// All 16 `hpm.status.*` symbol variants.
    pub const STATUS_ALL: [Self; 16] = [
        Self::NotStarted,
        Self::Simulated,
        Self::Queued,
        Self::Live,
        Self::AwaitingApproval,
        Self::Succeeded,
        Self::FinalSealed,
        Self::Caution,
        Self::Failed,
        Self::Critical,
        Self::Incomplete,
        Self::Skipped,
        Self::BridgePending,
        Self::BridgeAttested,
        Self::BridgeFinalized,
        Self::AtomicBundle,
    ];

    /// Returns the canonical symbol identifier string.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NotStarted => "hpm.status.not-started",
            Self::Simulated => "hpm.status.simulated",
            Self::Queued => "hpm.status.queued",
            Self::Live => "hpm.status.live",
            Self::AwaitingApproval => "hpm.status.awaiting-approval",
            Self::Succeeded => "hpm.status.succeeded",
            Self::FinalSealed => "hpm.status.final-sealed",
            Self::Caution => "hpm.status.caution",
            Self::Failed => "hpm.status.failed",
            Self::Critical => "hpm.status.critical",
            Self::Incomplete => "hpm.status.incomplete",
            Self::Skipped => "hpm.status.skipped",
            Self::BridgePending => "hpm.status.bridge-pending",
            Self::BridgeAttested => "hpm.status.bridge-attested",
            Self::BridgeFinalized => "hpm.status.bridge-finalized",
            Self::AtomicBundle => "hpm.status.atomic-bundle",
            Self::AlpinePeak => "hpm.brand.alpine-peak",
        }
    }
}

/// Desktop typography role metric (`SPEC-16` section 4.2).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeRoleSpec {
    /// Canonical role identifier.
    pub id: &'static str,
    /// Voice (`display`, `sans`, or `mono`).
    pub voice: &'static str,
    /// Font size in logical desktop `px`.
    pub size_px: f32,
    /// Line height in logical desktop `px`.
    pub line_height_px: f32,
    /// CSS/OpenType numeric weight (`400` or `500`).
    pub weight: u16,
    /// Letter spacing in `em`.
    pub tracking_em: f32,
    /// Opt-in editorial italic.
    pub italic: bool,
    /// Whether tabular lining numerals (`tnum, lnum`) are mandatory.
    pub tabular_nums: bool,
}

/// Desktop typography voice names and role scale.
pub mod typography {
    use super::TypeRoleSpec;

    /// Display editorial serif font family.
    pub const DISPLAY_FAMILY: &str = "Instrument Serif";
    /// Primary UI and financial sans font family (Linux / CI snapshots).
    pub const SANS_FAMILY: &str = "Geist Sans";
    /// Windows native UI sans font family.
    pub const WINDOWS_SANS_FAMILY: &str = "Segoe UI Variable";
    /// Primary technical monospace font family (Linux / CI snapshots).
    pub const MONO_FAMILY: &str = "Geist Mono";
    /// Windows native monospace font family.
    pub const WINDOWS_MONO_FAMILY: &str = "Cascadia Mono";
    /// Role `glacier.brand`.
    pub const BRAND: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.brand",
        voice: "sans",
        size_px: 20.0,
        line_height_px: 28.0,
        weight: 550,
        tracking_em: -0.015,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.verdict`.
    pub const VERDICT: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.verdict",
        voice: "sans",
        size_px: 52.0,
        line_height_px: 56.0,
        weight: 500,
        tracking_em: -0.040,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.pageTitle`.
    pub const PAGE_TITLE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.pageTitle",
        voice: "sans",
        size_px: 36.0,
        line_height_px: 40.0,
        weight: 500,
        tracking_em: -0.035,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.figure`.
    pub const FIGURE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.figure",
        voice: "sans",
        size_px: 28.0,
        line_height_px: 36.0,
        weight: 500,
        tracking_em: -0.020,
        italic: false,
        tabular_nums: true,
    };
    /// Role `glacier.title`.
    pub const TITLE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.title",
        voice: "sans",
        size_px: 16.0,
        line_height_px: 24.0,
        weight: 550,
        tracking_em: -0.010,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.bodyLg`.
    pub const BODY_LG: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.bodyLg",
        voice: "sans",
        size_px: 17.0,
        line_height_px: 28.0,
        weight: 400,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.body`.
    pub const BODY: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.body",
        voice: "sans",
        size_px: 14.0,
        line_height_px: 20.0,
        weight: 400,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.label`.
    pub const LABEL: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.label",
        voice: "sans",
        size_px: 12.0,
        line_height_px: 16.0,
        weight: 500,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.code`.
    pub const CODE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.code",
        voice: "mono",
        size_px: 13.0,
        line_height_px: 20.0,
        weight: 400,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: true,
    };
    /// Role `glacier.hash`.
    pub const HASH: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.hash",
        voice: "mono",
        size_px: 12.0,
        line_height_px: 20.0,
        weight: 400,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: true,
    };
    /// Role `glacier.axisTick`.
    pub const AXIS_TICK: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.axisTick",
        voice: "mono",
        size_px: 11.0,
        line_height_px: 15.0,
        weight: 400,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: true,
    };
    /// Role `glacier.figureXl`.
    pub const FIGURE_XL: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.figureXl",
        voice: "sans",
        size_px: 40.0,
        line_height_px: 44.0,
        weight: 500,
        tracking_em: -0.030,
        italic: false,
        tabular_nums: true,
    };
    /// Role `glacier.section`.
    pub const SECTION: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.section",
        voice: "sans",
        size_px: 20.0,
        line_height_px: 28.0,
        weight: 550,
        tracking_em: -0.015,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.control`.
    pub const CONTROL: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.control",
        voice: "sans",
        size_px: 14.0,
        line_height_px: 20.0,
        weight: 500,
        tracking_em: -0.005,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.table`.
    pub const TABLE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.table",
        voice: "sans",
        size_px: 13.0,
        line_height_px: 20.0,
        weight: 450,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: true,
    };
    /// Role `glacier.editorial`.
    pub const EDITORIAL: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.editorial",
        voice: "display",
        size_px: 52.0,
        line_height_px: 56.0,
        weight: 400,
        tracking_em: -0.025,
        italic: true,
        tabular_nums: false,
    };
    /// Role `glacier.prose`.
    pub const PROSE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.prose",
        voice: "sans",
        size_px: 17.0,
        line_height_px: 28.0,
        weight: 400,
        tracking_em: 0.000,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.page`.
    pub const PAGE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.page",
        voice: "sans",
        size_px: 36.0,
        line_height_px: 40.0,
        weight: 500,
        tracking_em: -0.035,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.verdictMobile`.
    pub const VERDICT_MOBILE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.verdictMobile",
        voice: "sans",
        size_px: 36.0,
        line_height_px: 40.0,
        weight: 500,
        tracking_em: -0.035,
        italic: false,
        tabular_nums: false,
    };
    /// Role `glacier.pageMobile`.
    pub const PAGE_MOBILE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.pageMobile",
        voice: "sans",
        size_px: 28.0,
        line_height_px: 32.0,
        weight: 500,
        tracking_em: -0.025,
        italic: false,
        tabular_nums: false,
    };
}

/// Full pre-verified multi-space palette (`ColorToken` for every semantic role).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlacierPalette {
    /// Token `--canvas`.
    pub canvas: ColorToken,
    /// Token `--surface`.
    pub surface: ColorToken,
    /// Token `--raised`.
    pub raised: ColorToken,
    /// Token `--well`.
    pub well: ColorToken,
    /// Token `--ink`.
    pub ink: ColorToken,
    /// Token `--ink-2`.
    pub ink_2: ColorToken,
    /// Token `--ink-3`.
    pub ink_3: ColorToken,
    /// Token `--line-hair`.
    pub line_hair: ColorToken,
    /// Token `--line-control`.
    pub line_control: ColorToken,
    /// Token `--glacier`.
    pub glacier: ColorToken,
    /// Token `--glacier-field`.
    pub glacier_field: ColorToken,
    /// Token `--on-glacier`.
    pub on_glacier: ColorToken,
    /// Token `--signal-core`.
    pub signal_core: ColorToken,
    /// Token `--signal-ink`.
    pub signal_ink: ColorToken,
    /// Token `--signal-wash`.
    pub signal_wash: ColorToken,
    /// Token `--lagoon-ink`.
    pub lagoon_ink: ColorToken,
    /// Token `--lagoon-mark`.
    pub lagoon_mark: ColorToken,
    /// Token `--lagoon-wash`.
    pub lagoon_wash: ColorToken,
    /// Token `--ember-ink`.
    pub ember_ink: ColorToken,
    /// Token `--ember-mark`.
    pub ember_mark: ColorToken,
    /// Token `--ember-wash`.
    pub ember_wash: ColorToken,
    /// Token `--saffron-ink`.
    pub saffron_ink: ColorToken,
    /// Token `--saffron-mark`.
    pub saffron_mark: ColorToken,
    /// Token `--saffron-wash`.
    pub saffron_wash: ColorToken,
    /// Token `--garnet-ink`.
    pub garnet_ink: ColorToken,
    /// Token `--garnet-mark`.
    pub garnet_mark: ColorToken,
    /// Token `--garnet-wash`.
    pub garnet_wash: ColorToken,
    /// Token `--lilac-ink`.
    pub lilac_ink: ColorToken,
    /// Token `--lilac-mark`.
    pub lilac_mark: ColorToken,
    /// Token `--lilac-wash`.
    pub lilac_wash: ColorToken,
    /// Token `--slate-mark`.
    pub slate_mark: ColorToken,
    /// Token `--cvd-gain-mark`.
    pub cvd_gain_mark: ColorToken,
    /// Token `--cvd-loss-mark`.
    pub cvd_loss_mark: ColorToken,
    /// Token `--hairline`.
    pub hairline: ColorToken,
    /// Token `--brand`.
    pub brand: ColorToken,
    /// Token `--field`.
    pub field: ColorToken,
    /// Token `--field-ink`.
    pub field_ink: ColorToken,
    /// Token `--field-dim`.
    pub field_dim: ColorToken,
    /// Token `--field-stroke`.
    pub field_stroke: ColorToken,
    /// Token `--art-sand`.
    pub art_sand: ColorToken,
    /// Token `--action`.
    pub action: ColorToken,
    /// Token `--on-action`.
    pub on_action: ColorToken,
    /// Token `--on-glacier-field`.
    pub on_glacier_field: ColorToken,
    /// Token `--hcl-keyword`.
    pub hcl_keyword: ColorToken,
    /// Token `--accent-system`.
    pub accent_system: ColorToken,
    /// Token `--focus-line-wash`.
    pub focus_line_wash: ColorToken,
    /// Token `--cta-bg`.
    pub cta_bg: ColorToken,
    /// Token `--cta-fg`.
    pub cta_fg: ColorToken,
    /// Token `--on-signal`.
    pub on_signal: ColorToken,
    /// Token `--ring-hair`.
    pub ring_hair: ColorToken,
    /// Token `--gain-mark`.
    pub gain_mark: ColorToken,
    /// Token `--loss-mark`.
    pub loss_mark: ColorToken,
    /// Token `--ttl-nominal`.
    pub ttl_nominal: ColorToken,
    /// Token `--ttl-warning`.
    pub ttl_warning: ColorToken,
    /// Token `--paper`.
    pub paper: ColorToken,
    /// Token `--sheet`.
    pub sheet: ColorToken,
    /// Token `--rule`.
    pub rule: ColorToken,
    /// Token `--selection-bg`.
    pub selection_bg: ColorToken,
    /// Token `--field-ink-2`.
    pub field_ink_2: ColorToken,
    /// Token `--field-ink-3`.
    pub field_ink_3: ColorToken,
    /// Token `--field-rule`.
    pub field_rule: ColorToken,
    /// Token `--field-wash`.
    pub field_wash: ColorToken,
    /// Token `--field-warn`.
    pub field_warn: ColorToken,
    /// Token `--tone-cobalt-bg`.
    pub tone_cobalt_bg: ColorToken,
    /// Token `--tone-cobalt-border`.
    pub tone_cobalt_border: ColorToken,
    /// Token `--tone-cobalt-fg`.
    pub tone_cobalt_fg: ColorToken,
    /// Token `--tone-cobalt-solid`.
    pub tone_cobalt_solid: ColorToken,
    /// Token `--tone-signal-bg`.
    pub tone_signal_bg: ColorToken,
    /// Token `--tone-signal-border`.
    pub tone_signal_border: ColorToken,
    /// Token `--tone-signal-fg`.
    pub tone_signal_fg: ColorToken,
    /// Token `--tone-signal-solid`.
    pub tone_signal_solid: ColorToken,
    /// Token `--tone-lagoon-bg`.
    pub tone_lagoon_bg: ColorToken,
    /// Token `--tone-lagoon-border`.
    pub tone_lagoon_border: ColorToken,
    /// Token `--tone-lagoon-fg`.
    pub tone_lagoon_fg: ColorToken,
    /// Token `--tone-lagoon-solid`.
    pub tone_lagoon_solid: ColorToken,
    /// Token `--tone-saffron-bg`.
    pub tone_saffron_bg: ColorToken,
    /// Token `--tone-saffron-border`.
    pub tone_saffron_border: ColorToken,
    /// Token `--tone-saffron-fg`.
    pub tone_saffron_fg: ColorToken,
    /// Token `--tone-saffron-solid`.
    pub tone_saffron_solid: ColorToken,
    /// Token `--tone-ember-bg`.
    pub tone_ember_bg: ColorToken,
    /// Token `--tone-ember-border`.
    pub tone_ember_border: ColorToken,
    /// Token `--tone-ember-fg`.
    pub tone_ember_fg: ColorToken,
    /// Token `--tone-ember-solid`.
    pub tone_ember_solid: ColorToken,
    /// Token `--tone-garnet-bg`.
    pub tone_garnet_bg: ColorToken,
    /// Token `--tone-garnet-border`.
    pub tone_garnet_border: ColorToken,
    /// Token `--tone-garnet-fg`.
    pub tone_garnet_fg: ColorToken,
    /// Token `--tone-garnet-solid`.
    pub tone_garnet_solid: ColorToken,
    /// Token `--tone-slate-bg`.
    pub tone_slate_bg: ColorToken,
    /// Token `--tone-slate-border`.
    pub tone_slate_border: ColorToken,
    /// Token `--tone-slate-fg`.
    pub tone_slate_fg: ColorToken,
    /// Token `--tone-slate-solid`.
    pub tone_slate_solid: ColorToken,
    /// Token `--tone-lilac-bg`.
    pub tone_lilac_bg: ColorToken,
    /// Token `--tone-lilac-border`.
    pub tone_lilac_border: ColorToken,
    /// Token `--tone-lilac-fg`.
    pub tone_lilac_fg: ColorToken,
    /// Token `--tone-lilac-solid`.
    pub tone_lilac_solid: ColorToken,
    /// Compatibility alias of the verified signal core in Display P3.
    pub signal_core_p3_boost: ColorToken,
    /// Top-margin micro-dot paper field ink.
    pub dot_grid_ink: ColorToken,
    /// Rail Map chain swimlane tint A.
    pub lane_tint_a: ColorToken,
    /// Rail Map chain swimlane tint B.
    pub lane_tint_b: ColorToken,
    /// Certificate TTL meter resting fill (`ink` under `CVD+`).
    pub ttl_fill_rest: ColorToken,
    /// Certificate TTL meter warning fill (`<= 20s`; `ink` under `CVD+`).
    pub ttl_fill_warn: ColorToken,
    /// Certificate TTL meter expired fill (Garnet).
    pub ttl_fill_expired: ColorToken,
    /// Caution band border (stable in all modes).
    pub caution_border: ColorToken,
    /// Active appearance, contrast, `CVD+`, and transparency configuration.
    pub config: ThemeConfig,
}

impl GlacierPalette {
    /// Baseline `light` palette (95 verified `sRGB` in-gamut tokens).
    pub const LIGHT: Self = Self {
        canvas: ColorToken {
            name: "canvas",
            hex: "#f7f0e4",
            argb_u32: 0xFFF7_F0E4,
            srgb_u8: SrgbU8::new(247, 240, 228, 255),
            rgba: Rgba::new(0.9682, 0.9409, 0.8925, 1.0000),
            display_p3: DisplayP3::new(0.9635, 0.9418, 0.8975, 1.0000),
            hsla: Hsla::new(0.1064, 0.5439, 0.9304, 1.0000),
            oklch: Oklch::new(0.9570, 0.0180, 82.00, 1.0000),
        },
        surface: ColorToken {
            name: "surface",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        raised: ColorToken {
            name: "raised",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        well: ColorToken {
            name: "well",
            hex: "#f0e6d8",
            argb_u32: 0xFFF0_E6D8,
            srgb_u8: SrgbU8::new(240, 230, 216, 255),
            rgba: Rgba::new(0.9405, 0.9023, 0.8457, 1.0000),
            display_p3: DisplayP3::new(0.9339, 0.9036, 0.8517, 1.0000),
            hsla: Hsla::new(0.0996, 0.4434, 0.8931, 1.0000),
            oklch: Oklch::new(0.9290, 0.0220, 78.00, 1.0000),
        },
        ink: ColorToken {
            name: "ink",
            hex: "#140b12",
            argb_u32: 0xFF14_0B12,
            srgb_u8: SrgbU8::new(20, 11, 18, 255),
            rgba: Rgba::new(0.0773, 0.0444, 0.0721, 1.0000),
            display_p3: DisplayP3::new(0.0723, 0.0457, 0.0705, 1.0000),
            hsla: Hsla::new(0.8596, 0.2707, 0.0609, 1.0000),
            oklch: Oklch::new(0.1660, 0.0200, 332.00, 1.0000),
        },
        ink_2: ColorToken {
            name: "ink-2",
            hex: "#4c4049",
            argb_u32: 0xFF4C_4049,
            srgb_u8: SrgbU8::new(76, 64, 73, 255),
            rgba: Rgba::new(0.2985, 0.2506, 0.2852, 1.0000),
            display_p3: DisplayP3::new(0.2907, 0.2524, 0.2831, 1.0000),
            hsla: Hsla::new(0.8798, 0.0873, 0.2746, 1.0000),
            oklch: Oklch::new(0.3870, 0.0220, 336.00, 1.0000),
        },
        ink_3: ColorToken {
            name: "ink-3",
            hex: "#665b62",
            argb_u32: 0xFF66_5B62,
            srgb_u8: SrgbU8::new(102, 91, 98, 255),
            rgba: Rgba::new(0.3996, 0.3567, 0.3853, 1.0000),
            display_p3: DisplayP3::new(0.3924, 0.3583, 0.3836, 1.0000),
            hsla: Hsla::new(0.8889, 0.0567, 0.3782, 1.0000),
            oklch: Oklch::new(0.4840, 0.0180, 338.00, 1.0000),
        },
        line_hair: ColorToken {
            name: "line-hair",
            hex: "#d6cec2",
            argb_u32: 0xFFD6_CEC2,
            srgb_u8: SrgbU8::new(214, 206, 194, 255),
            rgba: Rgba::new(0.8391, 0.8067, 0.7622, 1.0000),
            display_p3: DisplayP3::new(0.8335, 0.8078, 0.7669, 1.0000),
            hsla: Hsla::new(0.0963, 0.1929, 0.8007, 1.0000),
            oklch: Oklch::new(0.8540, 0.0180, 76.00, 1.0000),
        },
        line_control: ColorToken {
            name: "line-control",
            hex: "#796d76",
            argb_u32: 0xFF79_6D76,
            srgb_u8: SrgbU8::new(121, 109, 118, 255),
            rgba: Rgba::new(0.4758, 0.4256, 0.4614, 1.0000),
            display_p3: DisplayP3::new(0.4674, 0.4274, 0.4592, 1.0000),
            hsla: Hsla::new(0.8811, 0.0557, 0.4507, 1.0000),
            oklch: Oklch::new(0.5480, 0.0210, 336.00, 1.0000),
        },
        glacier: ColorToken {
            name: "glacier",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        glacier_field: ColorToken {
            name: "glacier-field",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        on_glacier: ColorToken {
            name: "on-glacier",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        signal_core: ColorToken {
            name: "signal-core",
            hex: "#45d5f3",
            argb_u32: 0xFF45_D5F3,
            srgb_u8: SrgbU8::new(69, 213, 243, 255),
            rgba: Rgba::new(0.2689, 0.8357, 0.9548, 1.0000),
            display_p3: DisplayP3::new(0.4450, 0.8244, 0.9400, 1.0000),
            hsla: Hsla::new(0.5289, 0.8835, 0.6119, 1.0000),
            oklch: Oklch::new(0.8100, 0.1260, 215.00, 1.0000),
        },
        signal_ink: ColorToken {
            name: "signal-ink",
            hex: "#066d82",
            argb_u32: 0xFF06_6D82,
            srgb_u8: SrgbU8::new(6, 109, 130, 255),
            rgba: Rgba::new(0.0253, 0.4261, 0.5097, 1.0000),
            display_p3: DisplayP3::new(0.1848, 0.4194, 0.5002, 1.0000),
            hsla: Hsla::new(0.5288, 0.9054, 0.2675, 1.0000),
            oklch: Oklch::new(0.4930, 0.0870, 218.00, 1.0000),
        },
        signal_wash: ColorToken {
            name: "signal-wash",
            hex: "#d3effa",
            argb_u32: 0xFFD3_EFFA,
            srgb_u8: SrgbU8::new(211, 239, 250, 255),
            rgba: Rgba::new(0.8288, 0.9382, 0.9823, 1.0000),
            display_p3: DisplayP3::new(0.8496, 0.9348, 0.9768, 1.0000),
            hsla: Hsla::new(0.5479, 0.8121, 0.9055, 1.0000),
            oklch: Oklch::new(0.9360, 0.0330, 224.00, 1.0000),
        },
        lagoon_ink: ColorToken {
            name: "lagoon-ink",
            hex: "#0e4725",
            argb_u32: 0xFF0E_4725,
            srgb_u8: SrgbU8::new(14, 71, 37, 255),
            rgba: Rgba::new(0.0534, 0.2765, 0.1469, 1.0000),
            display_p3: DisplayP3::new(0.1259, 0.2722, 0.1592, 1.0000),
            hsla: Hsla::new(0.4032, 0.6763, 0.1649, 1.0000),
            oklch: Oklch::new(0.3510, 0.0810, 153.00, 1.0000),
        },
        lagoon_mark: ColorToken {
            name: "lagoon-mark",
            hex: "#038d68",
            argb_u32: 0xFF03_8D68,
            srgb_u8: SrgbU8::new(3, 141, 104, 255),
            rgba: Rgba::new(0.0135, 0.5545, 0.4066, 1.0000),
            display_p3: DisplayP3::new(0.2438, 0.5460, 0.4164, 1.0000),
            hsla: Hsla::new(0.4544, 0.9523, 0.2840, 1.0000),
            oklch: Oklch::new(0.5720, 0.1180, 166.00, 1.0000),
        },
        lagoon_wash: ColorToken {
            name: "lagoon-wash",
            hex: "#e0f6e7",
            argb_u32: 0xFFE0_F6E7,
            srgb_u8: SrgbU8::new(224, 246, 231, 255),
            rgba: Rgba::new(0.8775, 0.9653, 0.9055, 1.0000),
            display_p3: DisplayP3::new(0.8939, 0.9625, 0.9096, 1.0000),
            hsla: Hsla::new(0.3865, 0.5582, 0.9214, 1.0000),
            oklch: Oklch::new(0.9530, 0.0310, 156.00, 1.0000),
        },
        ember_ink: ColorToken {
            name: "ember-ink",
            hex: "#964a0b",
            argb_u32: 0xFF96_4A0B,
            srgb_u8: SrgbU8::new(150, 74, 11, 255),
            rgba: Rgba::new(0.5883, 0.2890, 0.0451, 1.0000),
            display_p3: DisplayP3::new(0.5497, 0.3051, 0.1195, 1.0000),
            hsla: Hsla::new(0.0748, 0.8576, 0.3167, 1.0000),
            oklch: Oklch::new(0.4950, 0.1220, 52.00, 1.0000),
        },
        ember_mark: ColorToken {
            name: "ember-mark",
            hex: "#cf5919",
            argb_u32: 0xFFCF_5919,
            srgb_u8: SrgbU8::new(207, 89, 25, 255),
            rgba: Rgba::new(0.8104, 0.3481, 0.0973, 1.0000),
            display_p3: DisplayP3::new(0.7540, 0.3760, 0.1777, 1.0000),
            hsla: Hsla::new(0.0586, 0.7855, 0.4538, 1.0000),
            oklch: Oklch::new(0.6050, 0.1650, 44.00, 1.0000),
        },
        ember_wash: ColorToken {
            name: "ember-wash",
            hex: "#fde9df",
            argb_u32: 0xFFFD_E9DF,
            srgb_u8: SrgbU8::new(253, 233, 223, 255),
            rgba: Rgba::new(0.9929, 0.9149, 0.8734, 1.0000),
            display_p3: DisplayP3::new(0.9797, 0.9176, 0.8787, 1.0000),
            hsla: Hsla::new(0.0579, 0.8938, 0.9332, 1.0000),
            oklch: Oklch::new(0.9480, 0.0260, 50.00, 1.0000),
        },
        saffron_ink: ColorToken {
            name: "saffron-ink",
            hex: "#614702",
            argb_u32: 0xFF61_4702,
            srgb_u8: SrgbU8::new(97, 71, 2, 255),
            rgba: Rgba::new(0.3808, 0.2782, 0.0090, 1.0000),
            display_p3: DisplayP3::new(0.3651, 0.2823, 0.0803, 1.0000),
            hsla: Hsla::new(0.1207, 0.9536, 0.1949, 1.0000),
            oklch: Oklch::new(0.4150, 0.0840, 84.00, 1.0000),
        },
        saffron_mark: ColorToken {
            name: "saffron-mark",
            hex: "#edb529",
            argb_u32: 0xFFED_B529,
            srgb_u8: SrgbU8::new(237, 181, 41, 255),
            rgba: Rgba::new(0.9311, 0.7084, 0.1608, 1.0000),
            display_p3: DisplayP3::new(0.8968, 0.7173, 0.2893, 1.0000),
            hsla: Hsla::new(0.1185, 0.8482, 0.5459, 1.0000),
            oklch: Oklch::new(0.8030, 0.1550, 84.00, 1.0000),
        },
        saffron_wash: ColorToken {
            name: "saffron-wash",
            hex: "#fdf1cc",
            argb_u32: 0xFFFD_F1CC,
            srgb_u8: SrgbU8::new(253, 241, 204, 255),
            rgba: Rgba::new(0.9935, 0.9438, 0.8019, 1.0000),
            display_p3: DisplayP3::new(0.9849, 0.9455, 0.8170, 1.0000),
            hsla: Hsla::new(0.1234, 0.9366, 0.8977, 1.0000),
            oklch: Oklch::new(0.9580, 0.0490, 91.00, 1.0000),
        },
        garnet_ink: ColorToken {
            name: "garnet-ink",
            hex: "#780126",
            argb_u32: 0xFF78_0126,
            srgb_u8: SrgbU8::new(120, 1, 38, 255),
            rgba: Rgba::new(0.4705, 0.0043, 0.1496, 1.0000),
            display_p3: DisplayP3::new(0.4295, 0.0749, 0.1559, 1.0000),
            hsla: Hsla::new(0.9481, 0.9819, 0.2374, 1.0000),
            oklch: Oklch::new(0.3650, 0.1450, 14.00, 1.0000),
        },
        garnet_mark: ColorToken {
            name: "garnet-mark",
            hex: "#780126",
            argb_u32: 0xFF78_0126,
            srgb_u8: SrgbU8::new(120, 1, 38, 255),
            rgba: Rgba::new(0.4705, 0.0043, 0.1496, 1.0000),
            display_p3: DisplayP3::new(0.4295, 0.0749, 0.1559, 1.0000),
            hsla: Hsla::new(0.9481, 0.9819, 0.2374, 1.0000),
            oklch: Oklch::new(0.3650, 0.1450, 14.00, 1.0000),
        },
        garnet_wash: ColorToken {
            name: "garnet-wash",
            hex: "#fee5e7",
            argb_u32: 0xFFFE_E5E7,
            srgb_u8: SrgbU8::new(254, 229, 231, 255),
            rgba: Rgba::new(0.9963, 0.8967, 0.9048, 1.0000),
            display_p3: DisplayP3::new(0.9796, 0.9002, 0.9059, 1.0000),
            hsla: Hsla::new(0.9864, 0.9308, 0.9465, 1.0000),
            oklch: Oklch::new(0.9420, 0.0280, 12.00, 1.0000),
        },
        lilac_ink: ColorToken {
            name: "lilac-ink",
            hex: "#63347d",
            argb_u32: 0xFF63_347D,
            srgb_u8: SrgbU8::new(99, 52, 125, 255),
            rgba: Rgba::new(0.3879, 0.2031, 0.4893, 1.0000),
            display_p3: DisplayP3::new(0.3631, 0.2124, 0.4738, 1.0000),
            hsla: Hsla::new(0.7743, 0.4133, 0.3462, 1.0000),
            oklch: Oklch::new(0.4180, 0.1250, 312.00, 1.0000),
        },
        lilac_mark: ColorToken {
            name: "lilac-mark",
            hex: "#8a55ab",
            argb_u32: 0xFF8A_55AB,
            srgb_u8: SrgbU8::new(138, 85, 171, 255),
            rgba: Rgba::new(0.5413, 0.3325, 0.6714, 1.0000),
            display_p3: DisplayP3::new(0.5118, 0.3421, 0.6520, 1.0000),
            hsla: Hsla::new(0.7693, 0.3402, 0.5020, 1.0000),
            oklch: Oklch::new(0.5450, 0.1400, 311.00, 1.0000),
        },
        lilac_wash: ColorToken {
            name: "lilac-wash",
            hex: "#f2e8f9",
            argb_u32: 0xFFF2_E8F9,
            srgb_u8: SrgbU8::new(242, 232, 249, 255),
            rgba: Rgba::new(0.9485, 0.9103, 0.9774, 1.0000),
            display_p3: DisplayP3::new(0.9419, 0.9116, 0.9722, 1.0000),
            hsla: Hsla::new(0.7617, 0.5972, 0.9438, 1.0000),
            oklch: Oklch::new(0.9440, 0.0250, 311.00, 1.0000),
        },
        slate_mark: ColorToken {
            name: "slate-mark",
            hex: "#776973",
            argb_u32: 0xFF77_6973,
            srgb_u8: SrgbU8::new(119, 105, 115, 255),
            rgba: Rgba::new(0.4677, 0.4108, 0.4515, 1.0000),
            display_p3: DisplayP3::new(0.4582, 0.4128, 0.4490, 1.0000),
            hsla: Hsla::new(0.8806, 0.0648, 0.4392, 1.0000),
            oklch: Oklch::new(0.5370, 0.0240, 336.00, 1.0000),
        },
        cvd_gain_mark: ColorToken {
            name: "cvd-gain-mark",
            hex: "#05373c",
            argb_u32: 0xFF05_373C,
            srgb_u8: SrgbU8::new(5, 55, 60, 255),
            rgba: Rgba::new(0.0181, 0.2165, 0.2338, 1.0000),
            display_p3: DisplayP3::new(0.0860, 0.2129, 0.2306, 1.0000),
            hsla: Hsla::new(0.5133, 0.8563, 0.1259, 1.0000),
            oklch: Oklch::new(0.3090, 0.0500, 204.00, 1.0000),
        },
        cvd_loss_mark: ColorToken {
            name: "cvd-loss-mark",
            hex: "#ba691a",
            argb_u32: 0xFFBA_691A,
            srgb_u8: SrgbU8::new(186, 105, 26, 255),
            rgba: Rgba::new(0.7294, 0.4101, 0.1013, 1.0000),
            display_p3: DisplayP3::new(0.6863, 0.4258, 0.1822, 1.0000),
            hsla: Hsla::new(0.0819, 0.7561, 0.4153, 1.0000),
            oklch: Oklch::new(0.6000, 0.1340, 58.00, 1.0000),
        },
        hairline: ColorToken {
            name: "hairline",
            hex: "#d6cec2",
            argb_u32: 0xFFD6_CEC2,
            srgb_u8: SrgbU8::new(214, 206, 194, 255),
            rgba: Rgba::new(0.8391, 0.8067, 0.7622, 1.0000),
            display_p3: DisplayP3::new(0.8335, 0.8078, 0.7669, 1.0000),
            hsla: Hsla::new(0.0963, 0.1929, 0.8007, 1.0000),
            oklch: Oklch::new(0.8540, 0.0180, 76.00, 1.0000),
        },
        brand: ColorToken {
            name: "brand",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        field: ColorToken {
            name: "field",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        field_ink: ColorToken {
            name: "field-ink",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        field_dim: ColorToken {
            name: "field-dim",
            hex: "#e6d7e2",
            argb_u32: 0xFFE6_D7E2,
            srgb_u8: SrgbU8::new(230, 215, 226, 255),
            rgba: Rgba::new(0.9020, 0.8440, 0.8879, 1.0000),
            display_p3: DisplayP3::new(0.8921, 0.8460, 0.8851, 1.0000),
            hsla: Hsla::new(0.8738, 0.2282, 0.8730, 1.0000),
            oklch: Oklch::new(0.8950, 0.0220, 334.00, 1.0000),
        },
        field_stroke: ColorToken {
            name: "field-stroke",
            hex: "#bfa4b9",
            argb_u32: 0xFFBF_A4B9,
            srgb_u8: SrgbU8::new(191, 164, 185, 255),
            rgba: Rgba::new(0.7499, 0.6450, 0.7257, 1.0000),
            display_p3: DisplayP3::new(0.7327, 0.6488, 0.7207, 1.0000),
            hsla: Hsla::new(0.8717, 0.1734, 0.6974, 1.0000),
            oklch: Oklch::new(0.7500, 0.0420, 334.00, 1.0000),
        },
        art_sand: ColorToken {
            name: "art-sand",
            hex: "#eee1cf",
            argb_u32: 0xFFEE_E1CF,
            srgb_u8: SrgbU8::new(238, 225, 207, 255),
            rgba: Rgba::new(0.9332, 0.8819, 0.8113, 1.0000),
            display_p3: DisplayP3::new(0.9244, 0.8836, 0.8189, 1.0000),
            hsla: Hsla::new(0.0965, 0.4774, 0.8722, 1.0000),
            oklch: Oklch::new(0.9150, 0.0280, 76.00, 1.0000),
        },
        action: ColorToken {
            name: "action",
            hex: "#581d65",
            argb_u32: 0xFF58_1D65,
            srgb_u8: SrgbU8::new(88, 29, 101, 255),
            rgba: Rgba::new(0.3449, 0.1128, 0.3951, 1.0000),
            display_p3: DisplayP3::new(0.3177, 0.1281, 0.3817, 1.0000),
            hsla: Hsla::new(0.8037, 0.5559, 0.2539, 1.0000),
            oklch: Oklch::new(0.3550, 0.1300, 320.00, 1.0000),
        },
        on_action: ColorToken {
            name: "on-action",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        on_glacier_field: ColorToken {
            name: "on-glacier-field",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        hcl_keyword: ColorToken {
            name: "hcl-keyword",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        accent_system: ColorToken {
            name: "accent-system",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        focus_line_wash: ColorToken {
            name: "focus-line-wash",
            hex: "#d3effa",
            argb_u32: 0xFFD3_EFFA,
            srgb_u8: SrgbU8::new(211, 239, 250, 255),
            rgba: Rgba::new(0.8288, 0.9382, 0.9823, 1.0000),
            display_p3: DisplayP3::new(0.8496, 0.9348, 0.9768, 1.0000),
            hsla: Hsla::new(0.5479, 0.8121, 0.9055, 1.0000),
            oklch: Oklch::new(0.9360, 0.0330, 224.00, 1.0000),
        },
        cta_bg: ColorToken {
            name: "cta-bg",
            hex: "#581d65",
            argb_u32: 0xFF58_1D65,
            srgb_u8: SrgbU8::new(88, 29, 101, 255),
            rgba: Rgba::new(0.3449, 0.1128, 0.3951, 1.0000),
            display_p3: DisplayP3::new(0.3177, 0.1281, 0.3817, 1.0000),
            hsla: Hsla::new(0.8037, 0.5559, 0.2539, 1.0000),
            oklch: Oklch::new(0.3550, 0.1300, 320.00, 1.0000),
        },
        cta_fg: ColorToken {
            name: "cta-fg",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        on_signal: ColorToken {
            name: "on-signal",
            hex: "#140b12",
            argb_u32: 0xFF14_0B12,
            srgb_u8: SrgbU8::new(20, 11, 18, 255),
            rgba: Rgba::new(0.0773, 0.0444, 0.0721, 1.0000),
            display_p3: DisplayP3::new(0.0723, 0.0457, 0.0705, 1.0000),
            hsla: Hsla::new(0.8596, 0.2707, 0.0609, 1.0000),
            oklch: Oklch::new(0.1660, 0.0200, 332.00, 1.0000),
        },
        ring_hair: ColorToken {
            name: "ring-hair",
            hex: "#d6cec2",
            argb_u32: 0xFFD6_CEC2,
            srgb_u8: SrgbU8::new(214, 206, 194, 255),
            rgba: Rgba::new(0.8391, 0.8067, 0.7622, 1.0000),
            display_p3: DisplayP3::new(0.8335, 0.8078, 0.7669, 1.0000),
            hsla: Hsla::new(0.0963, 0.1929, 0.8007, 1.0000),
            oklch: Oklch::new(0.8540, 0.0180, 76.00, 1.0000),
        },
        gain_mark: ColorToken {
            name: "gain-mark",
            hex: "#038d68",
            argb_u32: 0xFF03_8D68,
            srgb_u8: SrgbU8::new(3, 141, 104, 255),
            rgba: Rgba::new(0.0135, 0.5545, 0.4066, 1.0000),
            display_p3: DisplayP3::new(0.2438, 0.5460, 0.4164, 1.0000),
            hsla: Hsla::new(0.4544, 0.9523, 0.2840, 1.0000),
            oklch: Oklch::new(0.5720, 0.1180, 166.00, 1.0000),
        },
        loss_mark: ColorToken {
            name: "loss-mark",
            hex: "#cf5919",
            argb_u32: 0xFFCF_5919,
            srgb_u8: SrgbU8::new(207, 89, 25, 255),
            rgba: Rgba::new(0.8104, 0.3481, 0.0973, 1.0000),
            display_p3: DisplayP3::new(0.7540, 0.3760, 0.1777, 1.0000),
            hsla: Hsla::new(0.0586, 0.7855, 0.4538, 1.0000),
            oklch: Oklch::new(0.6050, 0.1650, 44.00, 1.0000),
        },
        ttl_nominal: ColorToken {
            name: "ttl-nominal",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        ttl_warning: ColorToken {
            name: "ttl-warning",
            hex: "#edb529",
            argb_u32: 0xFFED_B529,
            srgb_u8: SrgbU8::new(237, 181, 41, 255),
            rgba: Rgba::new(0.9311, 0.7084, 0.1608, 1.0000),
            display_p3: DisplayP3::new(0.8968, 0.7173, 0.2893, 1.0000),
            hsla: Hsla::new(0.1185, 0.8482, 0.5459, 1.0000),
            oklch: Oklch::new(0.8030, 0.1550, 84.00, 1.0000),
        },
        paper: ColorToken {
            name: "paper",
            hex: "#f7f0e4",
            argb_u32: 0xFFF7_F0E4,
            srgb_u8: SrgbU8::new(247, 240, 228, 255),
            rgba: Rgba::new(0.9682, 0.9409, 0.8925, 1.0000),
            display_p3: DisplayP3::new(0.9635, 0.9418, 0.8975, 1.0000),
            hsla: Hsla::new(0.1064, 0.5439, 0.9304, 1.0000),
            oklch: Oklch::new(0.9570, 0.0180, 82.00, 1.0000),
        },
        sheet: ColorToken {
            name: "sheet",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        rule: ColorToken {
            name: "rule",
            hex: "#d6cec2",
            argb_u32: 0xFFD6_CEC2,
            srgb_u8: SrgbU8::new(214, 206, 194, 255),
            rgba: Rgba::new(0.8391, 0.8067, 0.7622, 1.0000),
            display_p3: DisplayP3::new(0.8335, 0.8078, 0.7669, 1.0000),
            hsla: Hsla::new(0.0963, 0.1929, 0.8007, 1.0000),
            oklch: Oklch::new(0.8540, 0.0180, 76.00, 1.0000),
        },
        selection_bg: ColorToken {
            name: "selection-bg",
            hex: "#d3effa",
            argb_u32: 0xFFD3_EFFA,
            srgb_u8: SrgbU8::new(211, 239, 250, 255),
            rgba: Rgba::new(0.8288, 0.9382, 0.9823, 1.0000),
            display_p3: DisplayP3::new(0.8496, 0.9348, 0.9768, 1.0000),
            hsla: Hsla::new(0.5479, 0.8121, 0.9055, 1.0000),
            oklch: Oklch::new(0.9360, 0.0330, 224.00, 1.0000),
        },
        field_ink_2: ColorToken {
            name: "field-ink-2",
            hex: "#e6d7e2",
            argb_u32: 0xFFE6_D7E2,
            srgb_u8: SrgbU8::new(230, 215, 226, 255),
            rgba: Rgba::new(0.9020, 0.8440, 0.8879, 1.0000),
            display_p3: DisplayP3::new(0.8921, 0.8460, 0.8851, 1.0000),
            hsla: Hsla::new(0.8738, 0.2282, 0.8730, 1.0000),
            oklch: Oklch::new(0.8950, 0.0220, 334.00, 1.0000),
        },
        field_ink_3: ColorToken {
            name: "field-ink-3",
            hex: "#e6d7e2",
            argb_u32: 0xFFE6_D7E2,
            srgb_u8: SrgbU8::new(230, 215, 226, 255),
            rgba: Rgba::new(0.9020, 0.8440, 0.8879, 1.0000),
            display_p3: DisplayP3::new(0.8921, 0.8460, 0.8851, 1.0000),
            hsla: Hsla::new(0.8738, 0.2282, 0.8730, 1.0000),
            oklch: Oklch::new(0.8950, 0.0220, 334.00, 1.0000),
        },
        field_rule: ColorToken {
            name: "field-rule",
            hex: "#bfa4b9",
            argb_u32: 0xFFBF_A4B9,
            srgb_u8: SrgbU8::new(191, 164, 185, 255),
            rgba: Rgba::new(0.7499, 0.6450, 0.7257, 1.0000),
            display_p3: DisplayP3::new(0.7327, 0.6488, 0.7207, 1.0000),
            hsla: Hsla::new(0.8717, 0.1734, 0.6974, 1.0000),
            oklch: Oklch::new(0.7500, 0.0420, 334.00, 1.0000),
        },
        field_wash: ColorToken {
            name: "field-wash",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        field_warn: ColorToken {
            name: "field-warn",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        tone_cobalt_bg: ColorToken {
            name: "tone-cobalt-bg",
            hex: "#f4e7f4",
            argb_u32: 0xFFF4_E7F4,
            srgb_u8: SrgbU8::new(244, 231, 244, 255),
            rgba: Rgba::new(0.9556, 0.9047, 0.9551, 1.0000),
            display_p3: DisplayP3::new(0.9468, 0.9064, 0.9516, 1.0000),
            hsla: Hsla::new(0.8348, 0.3641, 0.9301, 1.0000),
            oklch: Oklch::new(0.9410, 0.0220, 326.00, 1.0000),
        },
        tone_cobalt_border: ColorToken {
            name: "tone-cobalt-border",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        tone_cobalt_fg: ColorToken {
            name: "tone-cobalt-fg",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        tone_cobalt_solid: ColorToken {
            name: "tone-cobalt-solid",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        tone_signal_bg: ColorToken {
            name: "tone-signal-bg",
            hex: "#d3effa",
            argb_u32: 0xFFD3_EFFA,
            srgb_u8: SrgbU8::new(211, 239, 250, 255),
            rgba: Rgba::new(0.8288, 0.9382, 0.9823, 1.0000),
            display_p3: DisplayP3::new(0.8496, 0.9348, 0.9768, 1.0000),
            hsla: Hsla::new(0.5479, 0.8121, 0.9055, 1.0000),
            oklch: Oklch::new(0.9360, 0.0330, 224.00, 1.0000),
        },
        tone_signal_border: ColorToken {
            name: "tone-signal-border",
            hex: "#066d82",
            argb_u32: 0xFF06_6D82,
            srgb_u8: SrgbU8::new(6, 109, 130, 255),
            rgba: Rgba::new(0.0253, 0.4261, 0.5097, 1.0000),
            display_p3: DisplayP3::new(0.1848, 0.4194, 0.5002, 1.0000),
            hsla: Hsla::new(0.5288, 0.9054, 0.2675, 1.0000),
            oklch: Oklch::new(0.4930, 0.0870, 218.00, 1.0000),
        },
        tone_signal_fg: ColorToken {
            name: "tone-signal-fg",
            hex: "#066d82",
            argb_u32: 0xFF06_6D82,
            srgb_u8: SrgbU8::new(6, 109, 130, 255),
            rgba: Rgba::new(0.0253, 0.4261, 0.5097, 1.0000),
            display_p3: DisplayP3::new(0.1848, 0.4194, 0.5002, 1.0000),
            hsla: Hsla::new(0.5288, 0.9054, 0.2675, 1.0000),
            oklch: Oklch::new(0.4930, 0.0870, 218.00, 1.0000),
        },
        tone_signal_solid: ColorToken {
            name: "tone-signal-solid",
            hex: "#45d5f3",
            argb_u32: 0xFF45_D5F3,
            srgb_u8: SrgbU8::new(69, 213, 243, 255),
            rgba: Rgba::new(0.2689, 0.8357, 0.9548, 1.0000),
            display_p3: DisplayP3::new(0.4450, 0.8244, 0.9400, 1.0000),
            hsla: Hsla::new(0.5289, 0.8835, 0.6119, 1.0000),
            oklch: Oklch::new(0.8100, 0.1260, 215.00, 1.0000),
        },
        tone_lagoon_bg: ColorToken {
            name: "tone-lagoon-bg",
            hex: "#e0f6e7",
            argb_u32: 0xFFE0_F6E7,
            srgb_u8: SrgbU8::new(224, 246, 231, 255),
            rgba: Rgba::new(0.8775, 0.9653, 0.9055, 1.0000),
            display_p3: DisplayP3::new(0.8939, 0.9625, 0.9096, 1.0000),
            hsla: Hsla::new(0.3865, 0.5582, 0.9214, 1.0000),
            oklch: Oklch::new(0.9530, 0.0310, 156.00, 1.0000),
        },
        tone_lagoon_border: ColorToken {
            name: "tone-lagoon-border",
            hex: "#038d68",
            argb_u32: 0xFF03_8D68,
            srgb_u8: SrgbU8::new(3, 141, 104, 255),
            rgba: Rgba::new(0.0135, 0.5545, 0.4066, 1.0000),
            display_p3: DisplayP3::new(0.2438, 0.5460, 0.4164, 1.0000),
            hsla: Hsla::new(0.4544, 0.9523, 0.2840, 1.0000),
            oklch: Oklch::new(0.5720, 0.1180, 166.00, 1.0000),
        },
        tone_lagoon_fg: ColorToken {
            name: "tone-lagoon-fg",
            hex: "#0e4725",
            argb_u32: 0xFF0E_4725,
            srgb_u8: SrgbU8::new(14, 71, 37, 255),
            rgba: Rgba::new(0.0534, 0.2765, 0.1469, 1.0000),
            display_p3: DisplayP3::new(0.1259, 0.2722, 0.1592, 1.0000),
            hsla: Hsla::new(0.4032, 0.6763, 0.1649, 1.0000),
            oklch: Oklch::new(0.3510, 0.0810, 153.00, 1.0000),
        },
        tone_lagoon_solid: ColorToken {
            name: "tone-lagoon-solid",
            hex: "#038d68",
            argb_u32: 0xFF03_8D68,
            srgb_u8: SrgbU8::new(3, 141, 104, 255),
            rgba: Rgba::new(0.0135, 0.5545, 0.4066, 1.0000),
            display_p3: DisplayP3::new(0.2438, 0.5460, 0.4164, 1.0000),
            hsla: Hsla::new(0.4544, 0.9523, 0.2840, 1.0000),
            oklch: Oklch::new(0.5720, 0.1180, 166.00, 1.0000),
        },
        tone_saffron_bg: ColorToken {
            name: "tone-saffron-bg",
            hex: "#fdf1cc",
            argb_u32: 0xFFFD_F1CC,
            srgb_u8: SrgbU8::new(253, 241, 204, 255),
            rgba: Rgba::new(0.9935, 0.9438, 0.8019, 1.0000),
            display_p3: DisplayP3::new(0.9849, 0.9455, 0.8170, 1.0000),
            hsla: Hsla::new(0.1234, 0.9366, 0.8977, 1.0000),
            oklch: Oklch::new(0.9580, 0.0490, 91.00, 1.0000),
        },
        tone_saffron_border: ColorToken {
            name: "tone-saffron-border",
            hex: "#614702",
            argb_u32: 0xFF61_4702,
            srgb_u8: SrgbU8::new(97, 71, 2, 255),
            rgba: Rgba::new(0.3808, 0.2782, 0.0090, 1.0000),
            display_p3: DisplayP3::new(0.3651, 0.2823, 0.0803, 1.0000),
            hsla: Hsla::new(0.1207, 0.9536, 0.1949, 1.0000),
            oklch: Oklch::new(0.4150, 0.0840, 84.00, 1.0000),
        },
        tone_saffron_fg: ColorToken {
            name: "tone-saffron-fg",
            hex: "#614702",
            argb_u32: 0xFF61_4702,
            srgb_u8: SrgbU8::new(97, 71, 2, 255),
            rgba: Rgba::new(0.3808, 0.2782, 0.0090, 1.0000),
            display_p3: DisplayP3::new(0.3651, 0.2823, 0.0803, 1.0000),
            hsla: Hsla::new(0.1207, 0.9536, 0.1949, 1.0000),
            oklch: Oklch::new(0.4150, 0.0840, 84.00, 1.0000),
        },
        tone_saffron_solid: ColorToken {
            name: "tone-saffron-solid",
            hex: "#edb529",
            argb_u32: 0xFFED_B529,
            srgb_u8: SrgbU8::new(237, 181, 41, 255),
            rgba: Rgba::new(0.9311, 0.7084, 0.1608, 1.0000),
            display_p3: DisplayP3::new(0.8968, 0.7173, 0.2893, 1.0000),
            hsla: Hsla::new(0.1185, 0.8482, 0.5459, 1.0000),
            oklch: Oklch::new(0.8030, 0.1550, 84.00, 1.0000),
        },
        tone_ember_bg: ColorToken {
            name: "tone-ember-bg",
            hex: "#fde9df",
            argb_u32: 0xFFFD_E9DF,
            srgb_u8: SrgbU8::new(253, 233, 223, 255),
            rgba: Rgba::new(0.9929, 0.9149, 0.8734, 1.0000),
            display_p3: DisplayP3::new(0.9797, 0.9176, 0.8787, 1.0000),
            hsla: Hsla::new(0.0579, 0.8938, 0.9332, 1.0000),
            oklch: Oklch::new(0.9480, 0.0260, 50.00, 1.0000),
        },
        tone_ember_border: ColorToken {
            name: "tone-ember-border",
            hex: "#cf5919",
            argb_u32: 0xFFCF_5919,
            srgb_u8: SrgbU8::new(207, 89, 25, 255),
            rgba: Rgba::new(0.8104, 0.3481, 0.0973, 1.0000),
            display_p3: DisplayP3::new(0.7540, 0.3760, 0.1777, 1.0000),
            hsla: Hsla::new(0.0586, 0.7855, 0.4538, 1.0000),
            oklch: Oklch::new(0.6050, 0.1650, 44.00, 1.0000),
        },
        tone_ember_fg: ColorToken {
            name: "tone-ember-fg",
            hex: "#964a0b",
            argb_u32: 0xFF96_4A0B,
            srgb_u8: SrgbU8::new(150, 74, 11, 255),
            rgba: Rgba::new(0.5883, 0.2890, 0.0451, 1.0000),
            display_p3: DisplayP3::new(0.5497, 0.3051, 0.1195, 1.0000),
            hsla: Hsla::new(0.0748, 0.8576, 0.3167, 1.0000),
            oklch: Oklch::new(0.4950, 0.1220, 52.00, 1.0000),
        },
        tone_ember_solid: ColorToken {
            name: "tone-ember-solid",
            hex: "#cf5919",
            argb_u32: 0xFFCF_5919,
            srgb_u8: SrgbU8::new(207, 89, 25, 255),
            rgba: Rgba::new(0.8104, 0.3481, 0.0973, 1.0000),
            display_p3: DisplayP3::new(0.7540, 0.3760, 0.1777, 1.0000),
            hsla: Hsla::new(0.0586, 0.7855, 0.4538, 1.0000),
            oklch: Oklch::new(0.6050, 0.1650, 44.00, 1.0000),
        },
        tone_garnet_bg: ColorToken {
            name: "tone-garnet-bg",
            hex: "#fee5e7",
            argb_u32: 0xFFFE_E5E7,
            srgb_u8: SrgbU8::new(254, 229, 231, 255),
            rgba: Rgba::new(0.9963, 0.8967, 0.9048, 1.0000),
            display_p3: DisplayP3::new(0.9796, 0.9002, 0.9059, 1.0000),
            hsla: Hsla::new(0.9864, 0.9308, 0.9465, 1.0000),
            oklch: Oklch::new(0.9420, 0.0280, 12.00, 1.0000),
        },
        tone_garnet_border: ColorToken {
            name: "tone-garnet-border",
            hex: "#780126",
            argb_u32: 0xFF78_0126,
            srgb_u8: SrgbU8::new(120, 1, 38, 255),
            rgba: Rgba::new(0.4705, 0.0043, 0.1496, 1.0000),
            display_p3: DisplayP3::new(0.4295, 0.0749, 0.1559, 1.0000),
            hsla: Hsla::new(0.9481, 0.9819, 0.2374, 1.0000),
            oklch: Oklch::new(0.3650, 0.1450, 14.00, 1.0000),
        },
        tone_garnet_fg: ColorToken {
            name: "tone-garnet-fg",
            hex: "#780126",
            argb_u32: 0xFF78_0126,
            srgb_u8: SrgbU8::new(120, 1, 38, 255),
            rgba: Rgba::new(0.4705, 0.0043, 0.1496, 1.0000),
            display_p3: DisplayP3::new(0.4295, 0.0749, 0.1559, 1.0000),
            hsla: Hsla::new(0.9481, 0.9819, 0.2374, 1.0000),
            oklch: Oklch::new(0.3650, 0.1450, 14.00, 1.0000),
        },
        tone_garnet_solid: ColorToken {
            name: "tone-garnet-solid",
            hex: "#780126",
            argb_u32: 0xFF78_0126,
            srgb_u8: SrgbU8::new(120, 1, 38, 255),
            rgba: Rgba::new(0.4705, 0.0043, 0.1496, 1.0000),
            display_p3: DisplayP3::new(0.4295, 0.0749, 0.1559, 1.0000),
            hsla: Hsla::new(0.9481, 0.9819, 0.2374, 1.0000),
            oklch: Oklch::new(0.3650, 0.1450, 14.00, 1.0000),
        },
        tone_slate_bg: ColorToken {
            name: "tone-slate-bg",
            hex: "#f1eaef",
            argb_u32: 0xFFF1_EAEF,
            srgb_u8: SrgbU8::new(241, 234, 239, 255),
            rgba: Rgba::new(0.9441, 0.9164, 0.9358, 1.0000),
            display_p3: DisplayP3::new(0.9392, 0.9174, 0.9346, 1.0000),
            hsla: Hsla::new(0.8831, 0.1981, 0.9302, 1.0000),
            oklch: Oklch::new(0.9430, 0.0100, 336.00, 1.0000),
        },
        tone_slate_border: ColorToken {
            name: "tone-slate-border",
            hex: "#776973",
            argb_u32: 0xFF77_6973,
            srgb_u8: SrgbU8::new(119, 105, 115, 255),
            rgba: Rgba::new(0.4677, 0.4108, 0.4515, 1.0000),
            display_p3: DisplayP3::new(0.4582, 0.4128, 0.4490, 1.0000),
            hsla: Hsla::new(0.8806, 0.0648, 0.4392, 1.0000),
            oklch: Oklch::new(0.5370, 0.0240, 336.00, 1.0000),
        },
        tone_slate_fg: ColorToken {
            name: "tone-slate-fg",
            hex: "#4c4049",
            argb_u32: 0xFF4C_4049,
            srgb_u8: SrgbU8::new(76, 64, 73, 255),
            rgba: Rgba::new(0.2985, 0.2506, 0.2852, 1.0000),
            display_p3: DisplayP3::new(0.2907, 0.2524, 0.2831, 1.0000),
            hsla: Hsla::new(0.8798, 0.0873, 0.2746, 1.0000),
            oklch: Oklch::new(0.3870, 0.0220, 336.00, 1.0000),
        },
        tone_slate_solid: ColorToken {
            name: "tone-slate-solid",
            hex: "#776973",
            argb_u32: 0xFF77_6973,
            srgb_u8: SrgbU8::new(119, 105, 115, 255),
            rgba: Rgba::new(0.4677, 0.4108, 0.4515, 1.0000),
            display_p3: DisplayP3::new(0.4582, 0.4128, 0.4490, 1.0000),
            hsla: Hsla::new(0.8806, 0.0648, 0.4392, 1.0000),
            oklch: Oklch::new(0.5370, 0.0240, 336.00, 1.0000),
        },
        tone_lilac_bg: ColorToken {
            name: "tone-lilac-bg",
            hex: "#f2e8f9",
            argb_u32: 0xFFF2_E8F9,
            srgb_u8: SrgbU8::new(242, 232, 249, 255),
            rgba: Rgba::new(0.9485, 0.9103, 0.9774, 1.0000),
            display_p3: DisplayP3::new(0.9419, 0.9116, 0.9722, 1.0000),
            hsla: Hsla::new(0.7617, 0.5972, 0.9438, 1.0000),
            oklch: Oklch::new(0.9440, 0.0250, 311.00, 1.0000),
        },
        tone_lilac_border: ColorToken {
            name: "tone-lilac-border",
            hex: "#8a55ab",
            argb_u32: 0xFF8A_55AB,
            srgb_u8: SrgbU8::new(138, 85, 171, 255),
            rgba: Rgba::new(0.5413, 0.3325, 0.6714, 1.0000),
            display_p3: DisplayP3::new(0.5118, 0.3421, 0.6520, 1.0000),
            hsla: Hsla::new(0.7693, 0.3402, 0.5020, 1.0000),
            oklch: Oklch::new(0.5450, 0.1400, 311.00, 1.0000),
        },
        tone_lilac_fg: ColorToken {
            name: "tone-lilac-fg",
            hex: "#63347d",
            argb_u32: 0xFF63_347D,
            srgb_u8: SrgbU8::new(99, 52, 125, 255),
            rgba: Rgba::new(0.3879, 0.2031, 0.4893, 1.0000),
            display_p3: DisplayP3::new(0.3631, 0.2124, 0.4738, 1.0000),
            hsla: Hsla::new(0.7743, 0.4133, 0.3462, 1.0000),
            oklch: Oklch::new(0.4180, 0.1250, 312.00, 1.0000),
        },
        tone_lilac_solid: ColorToken {
            name: "tone-lilac-solid",
            hex: "#8a55ab",
            argb_u32: 0xFF8A_55AB,
            srgb_u8: SrgbU8::new(138, 85, 171, 255),
            rgba: Rgba::new(0.5413, 0.3325, 0.6714, 1.0000),
            display_p3: DisplayP3::new(0.5118, 0.3421, 0.6520, 1.0000),
            hsla: Hsla::new(0.7693, 0.3402, 0.5020, 1.0000),
            oklch: Oklch::new(0.5450, 0.1400, 311.00, 1.0000),
        },
        signal_core_p3_boost: ColorToken {
            name: "signal-core-p3-boost",
            hex: "#45d5f3",
            argb_u32: 0xFF45_D5F3,
            srgb_u8: SrgbU8::new(69, 213, 243, 255),
            rgba: Rgba::new(0.2689, 0.8357, 0.9548, 1.0000),
            display_p3: DisplayP3::new(0.4450, 0.8244, 0.9400, 1.0000),
            hsla: Hsla::new(0.5289, 0.8835, 0.6119, 1.0000),
            oklch: Oklch::new(0.8100, 0.1260, 215.00, 1.0000),
        },
        dot_grid_ink: ColorToken {
            name: "dot-grid-ink",
            hex: "#220d22",
            argb_u32: 0x1622_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 22),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 0.0850),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 0.0850),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 0.0850),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 0.0850),
        },
        lane_tint_a: ColorToken {
            name: "lane-tint-a",
            hex: "#581d65",
            argb_u32: 0x0A58_1D65,
            srgb_u8: SrgbU8::new(88, 29, 101, 10),
            rgba: Rgba::new(0.3449, 0.1128, 0.3951, 0.0380),
            display_p3: DisplayP3::new(0.3177, 0.1281, 0.3817, 0.0380),
            hsla: Hsla::new(0.8037, 0.5559, 0.2539, 0.0380),
            oklch: Oklch::new(0.3550, 0.1300, 320.00, 0.0380),
        },
        lane_tint_b: ColorToken {
            name: "lane-tint-b",
            hex: "#038d68",
            argb_u32: 0x0903_8D68,
            srgb_u8: SrgbU8::new(3, 141, 104, 9),
            rgba: Rgba::new(0.0135, 0.5545, 0.4066, 0.0360),
            display_p3: DisplayP3::new(0.2438, 0.5460, 0.4164, 0.0360),
            hsla: Hsla::new(0.4544, 0.9523, 0.2840, 0.0360),
            oklch: Oklch::new(0.5720, 0.1180, 166.00, 0.0360),
        },
        ttl_fill_rest: ColorToken {
            name: "ttl-fill-rest",
            hex: "#220d22",
            argb_u32: 0xFF22_0D22,
            srgb_u8: SrgbU8::new(34, 13, 34, 255),
            rgba: Rgba::new(0.1314, 0.0501, 0.1320, 1.0000),
            display_p3: DisplayP3::new(0.1207, 0.0543, 0.1277, 1.0000),
            hsla: Hsla::new(0.8322, 0.4496, 0.0910, 1.0000),
            oklch: Oklch::new(0.2000, 0.0500, 327.00, 1.0000),
        },
        ttl_fill_warn: ColorToken {
            name: "ttl-fill-warn",
            hex: "#edb529",
            argb_u32: 0xFFED_B529,
            srgb_u8: SrgbU8::new(237, 181, 41, 255),
            rgba: Rgba::new(0.9311, 0.7084, 0.1608, 1.0000),
            display_p3: DisplayP3::new(0.8968, 0.7173, 0.2893, 1.0000),
            hsla: Hsla::new(0.1185, 0.8482, 0.5459, 1.0000),
            oklch: Oklch::new(0.8030, 0.1550, 84.00, 1.0000),
        },
        ttl_fill_expired: ColorToken {
            name: "ttl-fill-expired",
            hex: "#780126",
            argb_u32: 0xFF78_0126,
            srgb_u8: SrgbU8::new(120, 1, 38, 255),
            rgba: Rgba::new(0.4705, 0.0043, 0.1496, 1.0000),
            display_p3: DisplayP3::new(0.4295, 0.0749, 0.1559, 1.0000),
            hsla: Hsla::new(0.9481, 0.9819, 0.2374, 1.0000),
            oklch: Oklch::new(0.3650, 0.1450, 14.00, 1.0000),
        },
        caution_border: ColorToken {
            name: "caution-border",
            hex: "#614702",
            argb_u32: 0xFF61_4702,
            srgb_u8: SrgbU8::new(97, 71, 2, 255),
            rgba: Rgba::new(0.3808, 0.2782, 0.0090, 1.0000),
            display_p3: DisplayP3::new(0.3651, 0.2823, 0.0803, 1.0000),
            hsla: Hsla::new(0.1207, 0.9536, 0.1949, 1.0000),
            oklch: Oklch::new(0.4150, 0.0840, 84.00, 1.0000),
        },
        config: ThemeConfig::LIGHT,
    };

    /// Baseline `dark` palette (95 verified `sRGB` in-gamut tokens).
    pub const DARK: Self = Self {
        canvas: ColorToken {
            name: "canvas",
            hex: "#130b12",
            argb_u32: 0xFF13_0B12,
            srgb_u8: SrgbU8::new(19, 11, 18, 255),
            rgba: Rgba::new(0.0762, 0.0440, 0.0695, 1.0000),
            display_p3: DisplayP3::new(0.0713, 0.0453, 0.0680, 1.0000),
            hsla: Hsla::new(0.8682, 0.2677, 0.0601, 1.0000),
            oklch: Oklch::new(0.1650, 0.0190, 334.00, 1.0000),
        },
        surface: ColorToken {
            name: "surface",
            hex: "#1d131b",
            argb_u32: 0xFF1D_131B,
            srgb_u8: SrgbU8::new(29, 19, 27, 255),
            rgba: Rgba::new(0.1155, 0.0761, 0.1071, 1.0000),
            display_p3: DisplayP3::new(0.1094, 0.0777, 0.1053, 1.0000),
            hsla: Hsla::new(0.8687, 0.2056, 0.0958, 1.0000),
            oklch: Oklch::new(0.2050, 0.0220, 334.00, 1.0000),
        },
        raised: ColorToken {
            name: "raised",
            hex: "#261b24",
            argb_u32: 0xFF26_1B24,
            srgb_u8: SrgbU8::new(38, 27, 36, 255),
            rgba: Rgba::new(0.1497, 0.1050, 0.1401, 1.0000),
            display_p3: DisplayP3::new(0.1428, 0.1068, 0.1381, 1.0000),
            hsla: Hsla::new(0.8691, 0.1754, 0.1274, 1.0000),
            oklch: Oklch::new(0.2390, 0.0240, 334.00, 1.0000),
        },
        well: ColorToken {
            name: "well",
            hex: "#0c060b",
            argb_u32: 0xFF0C_060B,
            srgb_u8: SrgbU8::new(12, 6, 11, 255),
            rgba: Rgba::new(0.0467, 0.0234, 0.0414, 1.0000),
            display_p3: DisplayP3::new(0.0428, 0.0242, 0.0402, 1.0000),
            hsla: Hsla::new(0.8716, 0.3326, 0.0350, 1.0000),
            oklch: Oklch::new(0.1340, 0.0160, 334.00, 1.0000),
        },
        ink: ColorToken {
            name: "ink",
            hex: "#fdf9f2",
            argb_u32: 0xFFFD_F9F2,
            srgb_u8: SrgbU8::new(253, 249, 242, 255),
            rgba: Rgba::new(0.9906, 0.9765, 0.9491, 1.0000),
            display_p3: DisplayP3::new(0.9881, 0.9770, 0.9519, 1.0000),
            hsla: Hsla::new(0.1100, 0.6887, 0.9699, 1.0000),
            oklch: Oklch::new(0.9830, 0.0100, 84.00, 1.0000),
        },
        ink_2: ColorToken {
            name: "ink-2",
            hex: "#c8bcc1",
            argb_u32: 0xFFC8_BCC1,
            srgb_u8: SrgbU8::new(200, 188, 193, 255),
            rgba: Rgba::new(0.7854, 0.7357, 0.7566, 1.0000),
            display_p3: DisplayP3::new(0.7769, 0.7374, 0.7556, 1.0000),
            hsla: Hsla::new(0.9299, 0.1037, 0.7605, 1.0000),
            oklch: Oklch::new(0.8060, 0.0160, 350.00, 1.0000),
        },
        ink_3: ColorToken {
            name: "ink-3",
            hex: "#9e9398",
            argb_u32: 0xFF9E_9398,
            srgb_u8: SrgbU8::new(158, 147, 152, 255),
            rgba: Rgba::new(0.6208, 0.5751, 0.5978, 1.0000),
            display_p3: DisplayP3::new(0.6130, 0.5767, 0.5966, 1.0000),
            hsla: Hsla::new(0.9174, 0.0568, 0.5980, 1.0000),
            oklch: Oklch::new(0.6740, 0.0160, 346.00, 1.0000),
        },
        line_hair: ColorToken {
            name: "line-hair",
            hex: "#3c3038",
            argb_u32: 0xFF3C_3038,
            srgb_u8: SrgbU8::new(60, 48, 56, 255),
            rgba: Rgba::new(0.2338, 0.1880, 0.2212, 1.0000),
            display_p3: DisplayP3::new(0.2264, 0.1897, 0.2192, 1.0000),
            hsla: Hsla::new(0.8791, 0.1085, 0.2109, 1.0000),
            oklch: Oklch::new(0.3250, 0.0220, 336.00, 1.0000),
        },
        line_control: ColorToken {
            name: "line-control",
            hex: "#7f727a",
            argb_u32: 0xFF7F_727A,
            srgb_u8: SrgbU8::new(127, 114, 122, 255),
            rgba: Rgba::new(0.4989, 0.4455, 0.4787, 1.0000),
            display_p3: DisplayP3::new(0.4899, 0.4474, 0.4768, 1.0000),
            hsla: Hsla::new(0.8963, 0.0565, 0.4722, 1.0000),
            oklch: Oklch::new(0.5660, 0.0210, 340.00, 1.0000),
        },
        glacier: ColorToken {
            name: "glacier",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        glacier_field: ColorToken {
            name: "glacier-field",
            hex: "#2b1625",
            argb_u32: 0xFF2B_1625,
            srgb_u8: SrgbU8::new(43, 22, 37, 255),
            rgba: Rgba::new(0.1686, 0.0868, 0.1458, 1.0000),
            display_p3: DisplayP3::new(0.1572, 0.0906, 0.1427, 1.0000),
            hsla: Hsla::new(0.8799, 0.3205, 0.1277, 1.0000),
            oklch: Oklch::new(0.2360, 0.0420, 338.00, 1.0000),
        },
        on_glacier: ColorToken {
            name: "on-glacier",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        signal_core: ColorToken {
            name: "signal-core",
            hex: "#27e3de",
            argb_u32: 0xFF27_E3DE,
            srgb_u8: SrgbU8::new(39, 227, 222, 255),
            rgba: Rgba::new(0.1519, 0.8886, 0.8696, 1.0000),
            display_p3: DisplayP3::new(0.4266, 0.8758, 0.8646, 1.0000),
            hsla: Hsla::new(0.4957, 0.7678, 0.5202, 1.0000),
            oklch: Oklch::new(0.8290, 0.1370, 192.00, 1.0000),
        },
        signal_ink: ColorToken {
            name: "signal-ink",
            hex: "#149eb8",
            argb_u32: 0xFF14_9EB8,
            srgb_u8: SrgbU8::new(20, 158, 184, 255),
            rgba: Rgba::new(0.0766, 0.6213, 0.7214, 1.0000),
            display_p3: DisplayP3::new(0.2863, 0.6121, 0.7092, 1.0000),
            hsla: Hsla::new(0.5259, 0.8079, 0.3990, 1.0000),
            oklch: Oklch::new(0.6460, 0.1110, 215.00, 1.0000),
        },
        signal_wash: ColorToken {
            name: "signal-wash",
            hex: "#0b2c36",
            argb_u32: 0xFF0B_2C36,
            srgb_u8: SrgbU8::new(11, 44, 54, 255),
            rgba: Rgba::new(0.0421, 0.1708, 0.2122, 1.0000),
            display_p3: DisplayP3::new(0.0790, 0.1681, 0.2078, 1.0000),
            hsla: Hsla::new(0.5406, 0.6691, 0.1271, 1.0000),
            oklch: Oklch::new(0.2730, 0.0420, 223.00, 1.0000),
        },
        lagoon_ink: ColorToken {
            name: "lagoon-ink",
            hex: "#92d48b",
            argb_u32: 0xFF92_D48B,
            srgb_u8: SrgbU8::new(146, 212, 139, 255),
            rgba: Rgba::new(0.5741, 0.8303, 0.5454, 1.0000),
            display_p3: DisplayP3::new(0.6297, 0.8234, 0.5729, 1.0000),
            hsla: Hsla::new(0.3165, 0.4564, 0.6879, 1.0000),
            oklch: Oklch::new(0.8070, 0.1200, 142.00, 1.0000),
        },
        lagoon_mark: ColorToken {
            name: "lagoon-mark",
            hex: "#259375",
            argb_u32: 0xFF25_9375,
            srgb_u8: SrgbU8::new(37, 147, 117, 255),
            rgba: Rgba::new(0.1444, 0.5762, 0.4583, 1.0000),
            display_p3: DisplayP3::new(0.2867, 0.5680, 0.4649, 1.0000),
            hsla: Hsla::new(0.4545, 0.5992, 0.3603, 1.0000),
            oklch: Oklch::new(0.5950, 0.1070, 170.00, 1.0000),
        },
        lagoon_wash: ColorToken {
            name: "lagoon-wash",
            hex: "#14291c",
            argb_u32: 0xFF14_291C,
            srgb_u8: SrgbU8::new(20, 41, 28, 255),
            rgba: Rgba::new(0.0786, 0.1623, 0.1114, 1.0000),
            display_p3: DisplayP3::new(0.0984, 0.1602, 0.1153, 1.0000),
            hsla: Hsla::new(0.3985, 0.3472, 0.1205, 1.0000),
            oklch: Oklch::new(0.2600, 0.0370, 156.00, 1.0000),
        },
        ember_ink: ColorToken {
            name: "ember-ink",
            hex: "#ffac7b",
            argb_u32: 0xFFFF_AC7B,
            srgb_u8: SrgbU8::new(255, 172, 123, 255),
            rgba: Rgba::new(0.9992, 0.6737, 0.4817, 1.0000),
            display_p3: DisplayP3::new(0.9519, 0.6879, 0.5134, 1.0000),
            hsla: Hsla::new(0.0618, 0.9968, 0.7404, 1.0000),
            oklch: Oklch::new(0.8140, 0.1170, 51.00, 1.0000),
        },
        ember_mark: ColorToken {
            name: "ember-mark",
            hex: "#faa06e",
            argb_u32: 0xFFFA_A06E,
            srgb_u8: SrgbU8::new(250, 160, 110, 255),
            rgba: Rgba::new(0.9814, 0.6269, 0.4321, 1.0000),
            display_p3: DisplayP3::new(0.9311, 0.6430, 0.4664, 1.0000),
            hsla: Hsla::new(0.0591, 0.9364, 0.7067, 1.0000),
            oklch: Oklch::new(0.7860, 0.1260, 49.00, 1.0000),
        },
        ember_wash: ColorToken {
            name: "ember-wash",
            hex: "#381d11",
            argb_u32: 0xFF38_1D11,
            srgb_u8: SrgbU8::new(56, 29, 17, 255),
            rgba: Rgba::new(0.2182, 0.1139, 0.0656, 1.0000),
            display_p3: DisplayP3::new(0.2039, 0.1188, 0.0749, 1.0000),
            hsla: Hsla::new(0.0527, 0.5377, 0.1419, 1.0000),
            oklch: Oklch::new(0.2640, 0.0470, 45.00, 1.0000),
        },
        saffron_ink: ColorToken {
            name: "saffron-ink",
            hex: "#fcd066",
            argb_u32: 0xFFFC_D066,
            srgb_u8: SrgbU8::new(252, 208, 102, 255),
            rgba: Rgba::new(0.9878, 0.8168, 0.4019, 1.0000),
            display_p3: DisplayP3::new(0.9604, 0.8233, 0.4668, 1.0000),
            hsla: Hsla::new(0.1180, 0.9601, 0.6949, 1.0000),
            oklch: Oklch::new(0.8760, 0.1330, 87.00, 1.0000),
        },
        saffron_mark: ColorToken {
            name: "saffron-mark",
            hex: "#fcd44b",
            argb_u32: 0xFFFC_D44B,
            srgb_u8: SrgbU8::new(252, 212, 75, 255),
            rgba: Rgba::new(0.9888, 0.8295, 0.2944, 1.0000),
            display_p3: DisplayP3::new(0.9630, 0.8355, 0.3933, 1.0000),
            hsla: Hsla::new(0.1285, 0.9687, 0.6416, 1.0000),
            oklch: Oklch::new(0.8800, 0.1550, 92.00, 1.0000),
        },
        saffron_wash: ColorToken {
            name: "saffron-wash",
            hex: "#30250e",
            argb_u32: 0xFF30_250E,
            srgb_u8: SrgbU8::new(48, 37, 14, 255),
            rgba: Rgba::new(0.1868, 0.1438, 0.0536, 1.0000),
            display_p3: DisplayP3::new(0.1800, 0.1455, 0.0675, 1.0000),
            hsla: Hsla::new(0.1129, 0.5541, 0.1202, 1.0000),
            oklch: Oklch::new(0.2700, 0.0400, 84.00, 1.0000),
        },
        garnet_ink: ColorToken {
            name: "garnet-ink",
            hex: "#fb5376",
            argb_u32: 0xFFFB_5376,
            srgb_u8: SrgbU8::new(251, 83, 118, 255),
            rgba: Rgba::new(0.9847, 0.3244, 0.4636, 1.0000),
            display_p3: DisplayP3::new(0.9110, 0.3736, 0.4712, 1.0000),
            hsla: Hsla::new(0.9649, 0.9556, 0.6545, 1.0000),
            oklch: Oklch::new(0.6800, 0.2040, 12.00, 1.0000),
        },
        garnet_mark: ColorToken {
            name: "garnet-mark",
            hex: "#fb5376",
            argb_u32: 0xFFFB_5376,
            srgb_u8: SrgbU8::new(251, 83, 118, 255),
            rgba: Rgba::new(0.9847, 0.3244, 0.4636, 1.0000),
            display_p3: DisplayP3::new(0.9110, 0.3736, 0.4712, 1.0000),
            hsla: Hsla::new(0.9649, 0.9556, 0.6545, 1.0000),
            oklch: Oklch::new(0.6800, 0.2040, 12.00, 1.0000),
        },
        garnet_wash: ColorToken {
            name: "garnet-wash",
            hex: "#391118",
            argb_u32: 0xFF39_1118,
            srgb_u8: SrgbU8::new(57, 17, 24, 255),
            rgba: Rgba::new(0.2223, 0.0649, 0.0938, 1.0000),
            display_p3: DisplayP3::new(0.2036, 0.0750, 0.0956, 1.0000),
            hsla: Hsla::new(0.9693, 0.5482, 0.1436, 1.0000),
            oklch: Oklch::new(0.2440, 0.0640, 12.00, 1.0000),
        },
        lilac_ink: ColorToken {
            name: "lilac-ink",
            hex: "#d2acea",
            argb_u32: 0xFFD2_ACEA,
            srgb_u8: SrgbU8::new(210, 172, 234, 255),
            rgba: Rgba::new(0.8249, 0.6757, 0.9193, 1.0000),
            display_p3: DisplayP3::new(0.8011, 0.6814, 0.9030, 1.0000),
            hsla: Hsla::new(0.7688, 0.6015, 0.7975, 1.0000),
            oklch: Oklch::new(0.8000, 0.0950, 312.00, 1.0000),
        },
        lilac_mark: ColorToken {
            name: "lilac-mark",
            hex: "#ba88dc",
            argb_u32: 0xFFBA_88DC,
            srgb_u8: SrgbU8::new(186, 136, 220, 255),
            rgba: Rgba::new(0.7302, 0.5324, 0.8613, 1.0000),
            display_p3: DisplayP3::new(0.7003, 0.5405, 0.8408, 1.0000),
            hsla: Hsla::new(0.7669, 0.5424, 0.6968, 1.0000),
            oklch: Oklch::new(0.7060, 0.1300, 311.00, 1.0000),
        },
        lilac_wash: ColorToken {
            name: "lilac-wash",
            hex: "#2c1e34",
            argb_u32: 0xFF2C_1E34,
            srgb_u8: SrgbU8::new(44, 30, 52, 255),
            rgba: Rgba::new(0.1717, 0.1170, 0.2050, 1.0000),
            display_p3: DisplayP3::new(0.1634, 0.1192, 0.1995, 1.0000),
            hsla: Hsla::new(0.7703, 0.2734, 0.1610, 1.0000),
            oklch: Oklch::new(0.2620, 0.0450, 312.00, 1.0000),
        },
        slate_mark: ColorToken {
            name: "slate-mark",
            hex: "#968791",
            argb_u32: 0xFF96_8791,
            srgb_u8: SrgbU8::new(150, 135, 145, 255),
            rgba: Rgba::new(0.5900, 0.5287, 0.5695, 1.0000),
            display_p3: DisplayP3::new(0.5797, 0.5308, 0.5671, 1.0000),
            hsla: Hsla::new(0.8889, 0.0695, 0.5593, 1.0000),
            oklch: Oklch::new(0.6400, 0.0240, 338.00, 1.0000),
        },
        cvd_gain_mark: ColorToken {
            name: "cvd-gain-mark",
            hex: "#137a89",
            argb_u32: 0xFF13_7A89,
            srgb_u8: SrgbU8::new(19, 122, 137, 255),
            rgba: Rgba::new(0.0756, 0.4801, 0.5373, 1.0000),
            display_p3: DisplayP3::new(0.2217, 0.4729, 0.5293, 1.0000),
            hsla: Hsla::new(0.5207, 0.7533, 0.3065, 1.0000),
            oklch: Oklch::new(0.5340, 0.0880, 210.00, 1.0000),
        },
        cvd_loss_mark: ColorToken {
            name: "cvd-loss-mark",
            hex: "#fba272",
            argb_u32: 0xFFFB_A272,
            srgb_u8: SrgbU8::new(251, 162, 114, 255),
            rgba: Rgba::new(0.9862, 0.6335, 0.4486, 1.0000),
            display_p3: DisplayP3::new(0.9361, 0.6494, 0.4810, 1.0000),
            hsla: Hsla::new(0.0573, 0.9513, 0.7174, 1.0000),
            oklch: Oklch::new(0.7910, 0.1240, 48.00, 1.0000),
        },
        hairline: ColorToken {
            name: "hairline",
            hex: "#3c3038",
            argb_u32: 0xFF3C_3038,
            srgb_u8: SrgbU8::new(60, 48, 56, 255),
            rgba: Rgba::new(0.2338, 0.1880, 0.2212, 1.0000),
            display_p3: DisplayP3::new(0.2264, 0.1897, 0.2192, 1.0000),
            hsla: Hsla::new(0.8791, 0.1085, 0.2109, 1.0000),
            oklch: Oklch::new(0.3250, 0.0220, 336.00, 1.0000),
        },
        brand: ColorToken {
            name: "brand",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        field: ColorToken {
            name: "field",
            hex: "#2b1625",
            argb_u32: 0xFF2B_1625,
            srgb_u8: SrgbU8::new(43, 22, 37, 255),
            rgba: Rgba::new(0.1686, 0.0868, 0.1458, 1.0000),
            display_p3: DisplayP3::new(0.1572, 0.0906, 0.1427, 1.0000),
            hsla: Hsla::new(0.8799, 0.3205, 0.1277, 1.0000),
            oklch: Oklch::new(0.2360, 0.0420, 338.00, 1.0000),
        },
        field_ink: ColorToken {
            name: "field-ink",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        field_dim: ColorToken {
            name: "field-dim",
            hex: "#e6d7e2",
            argb_u32: 0xFFE6_D7E2,
            srgb_u8: SrgbU8::new(230, 215, 226, 255),
            rgba: Rgba::new(0.9034, 0.8437, 0.8860, 1.0000),
            display_p3: DisplayP3::new(0.8932, 0.8458, 0.8833, 1.0000),
            hsla: Hsla::new(0.8820, 0.2361, 0.8736, 1.0000),
            oklch: Oklch::new(0.8950, 0.0220, 336.00, 1.0000),
        },
        field_stroke: ColorToken {
            name: "field-stroke",
            hex: "#c0a4b8",
            argb_u32: 0xFFC0_A4B8,
            srgb_u8: SrgbU8::new(192, 164, 184, 255),
            rgba: Rgba::new(0.7524, 0.6444, 0.7222, 1.0000),
            display_p3: DisplayP3::new(0.7347, 0.6484, 0.7175, 1.0000),
            hsla: Hsla::new(0.8799, 0.1790, 0.6984, 1.0000),
            oklch: Oklch::new(0.7500, 0.0420, 336.00, 1.0000),
        },
        art_sand: ColorToken {
            name: "art-sand",
            hex: "#eee1cf",
            argb_u32: 0xFFEE_E1CF,
            srgb_u8: SrgbU8::new(238, 225, 207, 255),
            rgba: Rgba::new(0.9332, 0.8819, 0.8113, 1.0000),
            display_p3: DisplayP3::new(0.9244, 0.8836, 0.8189, 1.0000),
            hsla: Hsla::new(0.0965, 0.4774, 0.8722, 1.0000),
            oklch: Oklch::new(0.9150, 0.0280, 76.00, 1.0000),
        },
        action: ColorToken {
            name: "action",
            hex: "#fdf9f2",
            argb_u32: 0xFFFD_F9F2,
            srgb_u8: SrgbU8::new(253, 249, 242, 255),
            rgba: Rgba::new(0.9906, 0.9765, 0.9491, 1.0000),
            display_p3: DisplayP3::new(0.9881, 0.9770, 0.9519, 1.0000),
            hsla: Hsla::new(0.1100, 0.6887, 0.9699, 1.0000),
            oklch: Oklch::new(0.9830, 0.0100, 84.00, 1.0000),
        },
        on_action: ColorToken {
            name: "on-action",
            hex: "#130b12",
            argb_u32: 0xFF13_0B12,
            srgb_u8: SrgbU8::new(19, 11, 18, 255),
            rgba: Rgba::new(0.0762, 0.0440, 0.0695, 1.0000),
            display_p3: DisplayP3::new(0.0713, 0.0453, 0.0680, 1.0000),
            hsla: Hsla::new(0.8682, 0.2677, 0.0601, 1.0000),
            oklch: Oklch::new(0.1650, 0.0190, 334.00, 1.0000),
        },
        on_glacier_field: ColorToken {
            name: "on-glacier-field",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        hcl_keyword: ColorToken {
            name: "hcl-keyword",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        accent_system: ColorToken {
            name: "accent-system",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        focus_line_wash: ColorToken {
            name: "focus-line-wash",
            hex: "#0b2c36",
            argb_u32: 0xFF0B_2C36,
            srgb_u8: SrgbU8::new(11, 44, 54, 255),
            rgba: Rgba::new(0.0421, 0.1708, 0.2122, 1.0000),
            display_p3: DisplayP3::new(0.0790, 0.1681, 0.2078, 1.0000),
            hsla: Hsla::new(0.5406, 0.6691, 0.1271, 1.0000),
            oklch: Oklch::new(0.2730, 0.0420, 223.00, 1.0000),
        },
        cta_bg: ColorToken {
            name: "cta-bg",
            hex: "#fdf9f2",
            argb_u32: 0xFFFD_F9F2,
            srgb_u8: SrgbU8::new(253, 249, 242, 255),
            rgba: Rgba::new(0.9906, 0.9765, 0.9491, 1.0000),
            display_p3: DisplayP3::new(0.9881, 0.9770, 0.9519, 1.0000),
            hsla: Hsla::new(0.1100, 0.6887, 0.9699, 1.0000),
            oklch: Oklch::new(0.9830, 0.0100, 84.00, 1.0000),
        },
        cta_fg: ColorToken {
            name: "cta-fg",
            hex: "#130b12",
            argb_u32: 0xFF13_0B12,
            srgb_u8: SrgbU8::new(19, 11, 18, 255),
            rgba: Rgba::new(0.0762, 0.0440, 0.0695, 1.0000),
            display_p3: DisplayP3::new(0.0713, 0.0453, 0.0680, 1.0000),
            hsla: Hsla::new(0.8682, 0.2677, 0.0601, 1.0000),
            oklch: Oklch::new(0.1650, 0.0190, 334.00, 1.0000),
        },
        on_signal: ColorToken {
            name: "on-signal",
            hex: "#0c060b",
            argb_u32: 0xFF0C_060B,
            srgb_u8: SrgbU8::new(12, 6, 11, 255),
            rgba: Rgba::new(0.0467, 0.0234, 0.0414, 1.0000),
            display_p3: DisplayP3::new(0.0428, 0.0242, 0.0402, 1.0000),
            hsla: Hsla::new(0.8716, 0.3326, 0.0350, 1.0000),
            oklch: Oklch::new(0.1340, 0.0160, 334.00, 1.0000),
        },
        ring_hair: ColorToken {
            name: "ring-hair",
            hex: "#3c3038",
            argb_u32: 0xFF3C_3038,
            srgb_u8: SrgbU8::new(60, 48, 56, 255),
            rgba: Rgba::new(0.2338, 0.1880, 0.2212, 1.0000),
            display_p3: DisplayP3::new(0.2264, 0.1897, 0.2192, 1.0000),
            hsla: Hsla::new(0.8791, 0.1085, 0.2109, 1.0000),
            oklch: Oklch::new(0.3250, 0.0220, 336.00, 1.0000),
        },
        gain_mark: ColorToken {
            name: "gain-mark",
            hex: "#259375",
            argb_u32: 0xFF25_9375,
            srgb_u8: SrgbU8::new(37, 147, 117, 255),
            rgba: Rgba::new(0.1444, 0.5762, 0.4583, 1.0000),
            display_p3: DisplayP3::new(0.2867, 0.5680, 0.4649, 1.0000),
            hsla: Hsla::new(0.4545, 0.5992, 0.3603, 1.0000),
            oklch: Oklch::new(0.5950, 0.1070, 170.00, 1.0000),
        },
        loss_mark: ColorToken {
            name: "loss-mark",
            hex: "#faa06e",
            argb_u32: 0xFFFA_A06E,
            srgb_u8: SrgbU8::new(250, 160, 110, 255),
            rgba: Rgba::new(0.9814, 0.6269, 0.4321, 1.0000),
            display_p3: DisplayP3::new(0.9311, 0.6430, 0.4664, 1.0000),
            hsla: Hsla::new(0.0591, 0.9364, 0.7067, 1.0000),
            oklch: Oklch::new(0.7860, 0.1260, 49.00, 1.0000),
        },
        ttl_nominal: ColorToken {
            name: "ttl-nominal",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        ttl_warning: ColorToken {
            name: "ttl-warning",
            hex: "#fcd44b",
            argb_u32: 0xFFFC_D44B,
            srgb_u8: SrgbU8::new(252, 212, 75, 255),
            rgba: Rgba::new(0.9888, 0.8295, 0.2944, 1.0000),
            display_p3: DisplayP3::new(0.9630, 0.8355, 0.3933, 1.0000),
            hsla: Hsla::new(0.1285, 0.9687, 0.6416, 1.0000),
            oklch: Oklch::new(0.8800, 0.1550, 92.00, 1.0000),
        },
        paper: ColorToken {
            name: "paper",
            hex: "#130b12",
            argb_u32: 0xFF13_0B12,
            srgb_u8: SrgbU8::new(19, 11, 18, 255),
            rgba: Rgba::new(0.0762, 0.0440, 0.0695, 1.0000),
            display_p3: DisplayP3::new(0.0713, 0.0453, 0.0680, 1.0000),
            hsla: Hsla::new(0.8682, 0.2677, 0.0601, 1.0000),
            oklch: Oklch::new(0.1650, 0.0190, 334.00, 1.0000),
        },
        sheet: ColorToken {
            name: "sheet",
            hex: "#1d131b",
            argb_u32: 0xFF1D_131B,
            srgb_u8: SrgbU8::new(29, 19, 27, 255),
            rgba: Rgba::new(0.1155, 0.0761, 0.1071, 1.0000),
            display_p3: DisplayP3::new(0.1094, 0.0777, 0.1053, 1.0000),
            hsla: Hsla::new(0.8687, 0.2056, 0.0958, 1.0000),
            oklch: Oklch::new(0.2050, 0.0220, 334.00, 1.0000),
        },
        rule: ColorToken {
            name: "rule",
            hex: "#3c3038",
            argb_u32: 0xFF3C_3038,
            srgb_u8: SrgbU8::new(60, 48, 56, 255),
            rgba: Rgba::new(0.2338, 0.1880, 0.2212, 1.0000),
            display_p3: DisplayP3::new(0.2264, 0.1897, 0.2192, 1.0000),
            hsla: Hsla::new(0.8791, 0.1085, 0.2109, 1.0000),
            oklch: Oklch::new(0.3250, 0.0220, 336.00, 1.0000),
        },
        selection_bg: ColorToken {
            name: "selection-bg",
            hex: "#0b2c36",
            argb_u32: 0xFF0B_2C36,
            srgb_u8: SrgbU8::new(11, 44, 54, 255),
            rgba: Rgba::new(0.0421, 0.1708, 0.2122, 1.0000),
            display_p3: DisplayP3::new(0.0790, 0.1681, 0.2078, 1.0000),
            hsla: Hsla::new(0.5406, 0.6691, 0.1271, 1.0000),
            oklch: Oklch::new(0.2730, 0.0420, 223.00, 1.0000),
        },
        field_ink_2: ColorToken {
            name: "field-ink-2",
            hex: "#e6d7e2",
            argb_u32: 0xFFE6_D7E2,
            srgb_u8: SrgbU8::new(230, 215, 226, 255),
            rgba: Rgba::new(0.9034, 0.8437, 0.8860, 1.0000),
            display_p3: DisplayP3::new(0.8932, 0.8458, 0.8833, 1.0000),
            hsla: Hsla::new(0.8820, 0.2361, 0.8736, 1.0000),
            oklch: Oklch::new(0.8950, 0.0220, 336.00, 1.0000),
        },
        field_ink_3: ColorToken {
            name: "field-ink-3",
            hex: "#e6d7e2",
            argb_u32: 0xFFE6_D7E2,
            srgb_u8: SrgbU8::new(230, 215, 226, 255),
            rgba: Rgba::new(0.9034, 0.8437, 0.8860, 1.0000),
            display_p3: DisplayP3::new(0.8932, 0.8458, 0.8833, 1.0000),
            hsla: Hsla::new(0.8820, 0.2361, 0.8736, 1.0000),
            oklch: Oklch::new(0.8950, 0.0220, 336.00, 1.0000),
        },
        field_rule: ColorToken {
            name: "field-rule",
            hex: "#c0a4b8",
            argb_u32: 0xFFC0_A4B8,
            srgb_u8: SrgbU8::new(192, 164, 184, 255),
            rgba: Rgba::new(0.7524, 0.6444, 0.7222, 1.0000),
            display_p3: DisplayP3::new(0.7347, 0.6484, 0.7175, 1.0000),
            hsla: Hsla::new(0.8799, 0.1790, 0.6984, 1.0000),
            oklch: Oklch::new(0.7500, 0.0420, 336.00, 1.0000),
        },
        field_wash: ColorToken {
            name: "field-wash",
            hex: "#2b1625",
            argb_u32: 0xFF2B_1625,
            srgb_u8: SrgbU8::new(43, 22, 37, 255),
            rgba: Rgba::new(0.1686, 0.0868, 0.1458, 1.0000),
            display_p3: DisplayP3::new(0.1572, 0.0906, 0.1427, 1.0000),
            hsla: Hsla::new(0.8799, 0.3205, 0.1277, 1.0000),
            oklch: Oklch::new(0.2360, 0.0420, 338.00, 1.0000),
        },
        field_warn: ColorToken {
            name: "field-warn",
            hex: "#ffffff",
            argb_u32: 0xFFFF_FFFF,
            srgb_u8: SrgbU8::new(255, 255, 255, 255),
            rgba: Rgba::new(1.0000, 1.0000, 1.0000, 1.0000),
            display_p3: DisplayP3::new(1.0000, 1.0000, 1.0000, 1.0000),
            hsla: Hsla::new(0.0000, 0.0000, 1.0000, 1.0000),
            oklch: Oklch::new(1.0000, 0.0000, 0.00, 1.0000),
        },
        tone_cobalt_bg: ColorToken {
            name: "tone-cobalt-bg",
            hex: "#301c31",
            argb_u32: 0xFF30_1C31,
            srgb_u8: SrgbU8::new(48, 28, 49, 255),
            rgba: Rgba::new(0.1888, 0.1082, 0.1908, 1.0000),
            display_p3: DisplayP3::new(0.1773, 0.1118, 0.1861, 1.0000),
            hsla: Hsla::new(0.8293, 0.2764, 0.1495, 1.0000),
            oklch: Oklch::new(0.2610, 0.0480, 326.00, 1.0000),
        },
        tone_cobalt_border: ColorToken {
            name: "tone-cobalt-border",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        tone_cobalt_fg: ColorToken {
            name: "tone-cobalt-fg",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        tone_cobalt_solid: ColorToken {
            name: "tone-cobalt-solid",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        tone_signal_bg: ColorToken {
            name: "tone-signal-bg",
            hex: "#0b2c36",
            argb_u32: 0xFF0B_2C36,
            srgb_u8: SrgbU8::new(11, 44, 54, 255),
            rgba: Rgba::new(0.0421, 0.1708, 0.2122, 1.0000),
            display_p3: DisplayP3::new(0.0790, 0.1681, 0.2078, 1.0000),
            hsla: Hsla::new(0.5406, 0.6691, 0.1271, 1.0000),
            oklch: Oklch::new(0.2730, 0.0420, 223.00, 1.0000),
        },
        tone_signal_border: ColorToken {
            name: "tone-signal-border",
            hex: "#149eb8",
            argb_u32: 0xFF14_9EB8,
            srgb_u8: SrgbU8::new(20, 158, 184, 255),
            rgba: Rgba::new(0.0766, 0.6213, 0.7214, 1.0000),
            display_p3: DisplayP3::new(0.2863, 0.6121, 0.7092, 1.0000),
            hsla: Hsla::new(0.5259, 0.8079, 0.3990, 1.0000),
            oklch: Oklch::new(0.6460, 0.1110, 215.00, 1.0000),
        },
        tone_signal_fg: ColorToken {
            name: "tone-signal-fg",
            hex: "#149eb8",
            argb_u32: 0xFF14_9EB8,
            srgb_u8: SrgbU8::new(20, 158, 184, 255),
            rgba: Rgba::new(0.0766, 0.6213, 0.7214, 1.0000),
            display_p3: DisplayP3::new(0.2863, 0.6121, 0.7092, 1.0000),
            hsla: Hsla::new(0.5259, 0.8079, 0.3990, 1.0000),
            oklch: Oklch::new(0.6460, 0.1110, 215.00, 1.0000),
        },
        tone_signal_solid: ColorToken {
            name: "tone-signal-solid",
            hex: "#27e3de",
            argb_u32: 0xFF27_E3DE,
            srgb_u8: SrgbU8::new(39, 227, 222, 255),
            rgba: Rgba::new(0.1519, 0.8886, 0.8696, 1.0000),
            display_p3: DisplayP3::new(0.4266, 0.8758, 0.8646, 1.0000),
            hsla: Hsla::new(0.4957, 0.7678, 0.5202, 1.0000),
            oklch: Oklch::new(0.8290, 0.1370, 192.00, 1.0000),
        },
        tone_lagoon_bg: ColorToken {
            name: "tone-lagoon-bg",
            hex: "#14291c",
            argb_u32: 0xFF14_291C,
            srgb_u8: SrgbU8::new(20, 41, 28, 255),
            rgba: Rgba::new(0.0786, 0.1623, 0.1114, 1.0000),
            display_p3: DisplayP3::new(0.0984, 0.1602, 0.1153, 1.0000),
            hsla: Hsla::new(0.3985, 0.3472, 0.1205, 1.0000),
            oklch: Oklch::new(0.2600, 0.0370, 156.00, 1.0000),
        },
        tone_lagoon_border: ColorToken {
            name: "tone-lagoon-border",
            hex: "#259375",
            argb_u32: 0xFF25_9375,
            srgb_u8: SrgbU8::new(37, 147, 117, 255),
            rgba: Rgba::new(0.1444, 0.5762, 0.4583, 1.0000),
            display_p3: DisplayP3::new(0.2867, 0.5680, 0.4649, 1.0000),
            hsla: Hsla::new(0.4545, 0.5992, 0.3603, 1.0000),
            oklch: Oklch::new(0.5950, 0.1070, 170.00, 1.0000),
        },
        tone_lagoon_fg: ColorToken {
            name: "tone-lagoon-fg",
            hex: "#92d48b",
            argb_u32: 0xFF92_D48B,
            srgb_u8: SrgbU8::new(146, 212, 139, 255),
            rgba: Rgba::new(0.5741, 0.8303, 0.5454, 1.0000),
            display_p3: DisplayP3::new(0.6297, 0.8234, 0.5729, 1.0000),
            hsla: Hsla::new(0.3165, 0.4564, 0.6879, 1.0000),
            oklch: Oklch::new(0.8070, 0.1200, 142.00, 1.0000),
        },
        tone_lagoon_solid: ColorToken {
            name: "tone-lagoon-solid",
            hex: "#259375",
            argb_u32: 0xFF25_9375,
            srgb_u8: SrgbU8::new(37, 147, 117, 255),
            rgba: Rgba::new(0.1444, 0.5762, 0.4583, 1.0000),
            display_p3: DisplayP3::new(0.2867, 0.5680, 0.4649, 1.0000),
            hsla: Hsla::new(0.4545, 0.5992, 0.3603, 1.0000),
            oklch: Oklch::new(0.5950, 0.1070, 170.00, 1.0000),
        },
        tone_saffron_bg: ColorToken {
            name: "tone-saffron-bg",
            hex: "#30250e",
            argb_u32: 0xFF30_250E,
            srgb_u8: SrgbU8::new(48, 37, 14, 255),
            rgba: Rgba::new(0.1868, 0.1438, 0.0536, 1.0000),
            display_p3: DisplayP3::new(0.1800, 0.1455, 0.0675, 1.0000),
            hsla: Hsla::new(0.1129, 0.5541, 0.1202, 1.0000),
            oklch: Oklch::new(0.2700, 0.0400, 84.00, 1.0000),
        },
        tone_saffron_border: ColorToken {
            name: "tone-saffron-border",
            hex: "#fcd066",
            argb_u32: 0xFFFC_D066,
            srgb_u8: SrgbU8::new(252, 208, 102, 255),
            rgba: Rgba::new(0.9878, 0.8168, 0.4019, 1.0000),
            display_p3: DisplayP3::new(0.9604, 0.8233, 0.4668, 1.0000),
            hsla: Hsla::new(0.1180, 0.9601, 0.6949, 1.0000),
            oklch: Oklch::new(0.8760, 0.1330, 87.00, 1.0000),
        },
        tone_saffron_fg: ColorToken {
            name: "tone-saffron-fg",
            hex: "#fcd066",
            argb_u32: 0xFFFC_D066,
            srgb_u8: SrgbU8::new(252, 208, 102, 255),
            rgba: Rgba::new(0.9878, 0.8168, 0.4019, 1.0000),
            display_p3: DisplayP3::new(0.9604, 0.8233, 0.4668, 1.0000),
            hsla: Hsla::new(0.1180, 0.9601, 0.6949, 1.0000),
            oklch: Oklch::new(0.8760, 0.1330, 87.00, 1.0000),
        },
        tone_saffron_solid: ColorToken {
            name: "tone-saffron-solid",
            hex: "#fcd44b",
            argb_u32: 0xFFFC_D44B,
            srgb_u8: SrgbU8::new(252, 212, 75, 255),
            rgba: Rgba::new(0.9888, 0.8295, 0.2944, 1.0000),
            display_p3: DisplayP3::new(0.9630, 0.8355, 0.3933, 1.0000),
            hsla: Hsla::new(0.1285, 0.9687, 0.6416, 1.0000),
            oklch: Oklch::new(0.8800, 0.1550, 92.00, 1.0000),
        },
        tone_ember_bg: ColorToken {
            name: "tone-ember-bg",
            hex: "#381d11",
            argb_u32: 0xFF38_1D11,
            srgb_u8: SrgbU8::new(56, 29, 17, 255),
            rgba: Rgba::new(0.2182, 0.1139, 0.0656, 1.0000),
            display_p3: DisplayP3::new(0.2039, 0.1188, 0.0749, 1.0000),
            hsla: Hsla::new(0.0527, 0.5377, 0.1419, 1.0000),
            oklch: Oklch::new(0.2640, 0.0470, 45.00, 1.0000),
        },
        tone_ember_border: ColorToken {
            name: "tone-ember-border",
            hex: "#faa06e",
            argb_u32: 0xFFFA_A06E,
            srgb_u8: SrgbU8::new(250, 160, 110, 255),
            rgba: Rgba::new(0.9814, 0.6269, 0.4321, 1.0000),
            display_p3: DisplayP3::new(0.9311, 0.6430, 0.4664, 1.0000),
            hsla: Hsla::new(0.0591, 0.9364, 0.7067, 1.0000),
            oklch: Oklch::new(0.7860, 0.1260, 49.00, 1.0000),
        },
        tone_ember_fg: ColorToken {
            name: "tone-ember-fg",
            hex: "#ffac7b",
            argb_u32: 0xFFFF_AC7B,
            srgb_u8: SrgbU8::new(255, 172, 123, 255),
            rgba: Rgba::new(0.9992, 0.6737, 0.4817, 1.0000),
            display_p3: DisplayP3::new(0.9519, 0.6879, 0.5134, 1.0000),
            hsla: Hsla::new(0.0618, 0.9968, 0.7404, 1.0000),
            oklch: Oklch::new(0.8140, 0.1170, 51.00, 1.0000),
        },
        tone_ember_solid: ColorToken {
            name: "tone-ember-solid",
            hex: "#faa06e",
            argb_u32: 0xFFFA_A06E,
            srgb_u8: SrgbU8::new(250, 160, 110, 255),
            rgba: Rgba::new(0.9814, 0.6269, 0.4321, 1.0000),
            display_p3: DisplayP3::new(0.9311, 0.6430, 0.4664, 1.0000),
            hsla: Hsla::new(0.0591, 0.9364, 0.7067, 1.0000),
            oklch: Oklch::new(0.7860, 0.1260, 49.00, 1.0000),
        },
        tone_garnet_bg: ColorToken {
            name: "tone-garnet-bg",
            hex: "#391118",
            argb_u32: 0xFF39_1118,
            srgb_u8: SrgbU8::new(57, 17, 24, 255),
            rgba: Rgba::new(0.2223, 0.0649, 0.0938, 1.0000),
            display_p3: DisplayP3::new(0.2036, 0.0750, 0.0956, 1.0000),
            hsla: Hsla::new(0.9693, 0.5482, 0.1436, 1.0000),
            oklch: Oklch::new(0.2440, 0.0640, 12.00, 1.0000),
        },
        tone_garnet_border: ColorToken {
            name: "tone-garnet-border",
            hex: "#fb5376",
            argb_u32: 0xFFFB_5376,
            srgb_u8: SrgbU8::new(251, 83, 118, 255),
            rgba: Rgba::new(0.9847, 0.3244, 0.4636, 1.0000),
            display_p3: DisplayP3::new(0.9110, 0.3736, 0.4712, 1.0000),
            hsla: Hsla::new(0.9649, 0.9556, 0.6545, 1.0000),
            oklch: Oklch::new(0.6800, 0.2040, 12.00, 1.0000),
        },
        tone_garnet_fg: ColorToken {
            name: "tone-garnet-fg",
            hex: "#fb5376",
            argb_u32: 0xFFFB_5376,
            srgb_u8: SrgbU8::new(251, 83, 118, 255),
            rgba: Rgba::new(0.9847, 0.3244, 0.4636, 1.0000),
            display_p3: DisplayP3::new(0.9110, 0.3736, 0.4712, 1.0000),
            hsla: Hsla::new(0.9649, 0.9556, 0.6545, 1.0000),
            oklch: Oklch::new(0.6800, 0.2040, 12.00, 1.0000),
        },
        tone_garnet_solid: ColorToken {
            name: "tone-garnet-solid",
            hex: "#fb5376",
            argb_u32: 0xFFFB_5376,
            srgb_u8: SrgbU8::new(251, 83, 118, 255),
            rgba: Rgba::new(0.9847, 0.3244, 0.4636, 1.0000),
            display_p3: DisplayP3::new(0.9110, 0.3736, 0.4712, 1.0000),
            hsla: Hsla::new(0.9649, 0.9556, 0.6545, 1.0000),
            oklch: Oklch::new(0.6800, 0.2040, 12.00, 1.0000),
        },
        tone_slate_bg: ColorToken {
            name: "tone-slate-bg",
            hex: "#2b2329",
            argb_u32: 0xFF2B_2329,
            srgb_u8: SrgbU8::new(43, 35, 41, 255),
            rgba: Rgba::new(0.1681, 0.1382, 0.1597, 1.0000),
            display_p3: DisplayP3::new(0.1632, 0.1393, 0.1584, 1.0000),
            hsla: Hsla::new(0.8799, 0.0974, 0.1531, 1.0000),
            oklch: Oklch::new(0.2680, 0.0150, 336.00, 1.0000),
        },
        tone_slate_border: ColorToken {
            name: "tone-slate-border",
            hex: "#968791",
            argb_u32: 0xFF96_8791,
            srgb_u8: SrgbU8::new(150, 135, 145, 255),
            rgba: Rgba::new(0.5900, 0.5287, 0.5695, 1.0000),
            display_p3: DisplayP3::new(0.5797, 0.5308, 0.5671, 1.0000),
            hsla: Hsla::new(0.8889, 0.0695, 0.5593, 1.0000),
            oklch: Oklch::new(0.6400, 0.0240, 338.00, 1.0000),
        },
        tone_slate_fg: ColorToken {
            name: "tone-slate-fg",
            hex: "#c8bcc1",
            argb_u32: 0xFFC8_BCC1,
            srgb_u8: SrgbU8::new(200, 188, 193, 255),
            rgba: Rgba::new(0.7854, 0.7357, 0.7566, 1.0000),
            display_p3: DisplayP3::new(0.7769, 0.7374, 0.7556, 1.0000),
            hsla: Hsla::new(0.9299, 0.1037, 0.7605, 1.0000),
            oklch: Oklch::new(0.8060, 0.0160, 350.00, 1.0000),
        },
        tone_slate_solid: ColorToken {
            name: "tone-slate-solid",
            hex: "#968791",
            argb_u32: 0xFF96_8791,
            srgb_u8: SrgbU8::new(150, 135, 145, 255),
            rgba: Rgba::new(0.5900, 0.5287, 0.5695, 1.0000),
            display_p3: DisplayP3::new(0.5797, 0.5308, 0.5671, 1.0000),
            hsla: Hsla::new(0.8889, 0.0695, 0.5593, 1.0000),
            oklch: Oklch::new(0.6400, 0.0240, 338.00, 1.0000),
        },
        tone_lilac_bg: ColorToken {
            name: "tone-lilac-bg",
            hex: "#2c1e34",
            argb_u32: 0xFF2C_1E34,
            srgb_u8: SrgbU8::new(44, 30, 52, 255),
            rgba: Rgba::new(0.1717, 0.1170, 0.2050, 1.0000),
            display_p3: DisplayP3::new(0.1634, 0.1192, 0.1995, 1.0000),
            hsla: Hsla::new(0.7703, 0.2734, 0.1610, 1.0000),
            oklch: Oklch::new(0.2620, 0.0450, 312.00, 1.0000),
        },
        tone_lilac_border: ColorToken {
            name: "tone-lilac-border",
            hex: "#ba88dc",
            argb_u32: 0xFFBA_88DC,
            srgb_u8: SrgbU8::new(186, 136, 220, 255),
            rgba: Rgba::new(0.7302, 0.5324, 0.8613, 1.0000),
            display_p3: DisplayP3::new(0.7003, 0.5405, 0.8408, 1.0000),
            hsla: Hsla::new(0.7669, 0.5424, 0.6968, 1.0000),
            oklch: Oklch::new(0.7060, 0.1300, 311.00, 1.0000),
        },
        tone_lilac_fg: ColorToken {
            name: "tone-lilac-fg",
            hex: "#d2acea",
            argb_u32: 0xFFD2_ACEA,
            srgb_u8: SrgbU8::new(210, 172, 234, 255),
            rgba: Rgba::new(0.8249, 0.6757, 0.9193, 1.0000),
            display_p3: DisplayP3::new(0.8011, 0.6814, 0.9030, 1.0000),
            hsla: Hsla::new(0.7688, 0.6015, 0.7975, 1.0000),
            oklch: Oklch::new(0.8000, 0.0950, 312.00, 1.0000),
        },
        tone_lilac_solid: ColorToken {
            name: "tone-lilac-solid",
            hex: "#ba88dc",
            argb_u32: 0xFFBA_88DC,
            srgb_u8: SrgbU8::new(186, 136, 220, 255),
            rgba: Rgba::new(0.7302, 0.5324, 0.8613, 1.0000),
            display_p3: DisplayP3::new(0.7003, 0.5405, 0.8408, 1.0000),
            hsla: Hsla::new(0.7669, 0.5424, 0.6968, 1.0000),
            oklch: Oklch::new(0.7060, 0.1300, 311.00, 1.0000),
        },
        signal_core_p3_boost: ColorToken {
            name: "signal-core-p3-boost",
            hex: "#27e3de",
            argb_u32: 0xFF27_E3DE,
            srgb_u8: SrgbU8::new(39, 227, 222, 255),
            rgba: Rgba::new(0.1519, 0.8886, 0.8696, 1.0000),
            display_p3: DisplayP3::new(0.4266, 0.8758, 0.8646, 1.0000),
            hsla: Hsla::new(0.4957, 0.7678, 0.5202, 1.0000),
            oklch: Oklch::new(0.8290, 0.1370, 192.00, 1.0000),
        },
        dot_grid_ink: ColorToken {
            name: "dot-grid-ink",
            hex: "#fdf9f2",
            argb_u32: 0x13FD_F9F2,
            srgb_u8: SrgbU8::new(253, 249, 242, 19),
            rgba: Rgba::new(0.9906, 0.9765, 0.9491, 0.0750),
            display_p3: DisplayP3::new(0.9881, 0.9770, 0.9519, 0.0750),
            hsla: Hsla::new(0.1100, 0.6887, 0.9699, 0.0750),
            oklch: Oklch::new(0.9830, 0.0100, 84.00, 0.0750),
        },
        lane_tint_a: ColorToken {
            name: "lane-tint-a",
            hex: "#c79afd",
            argb_u32: 0x0EC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 14),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 0.0550),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 0.0550),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 0.0550),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 0.0550),
        },
        lane_tint_b: ColorToken {
            name: "lane-tint-b",
            hex: "#259375",
            argb_u32: 0x0C25_9375,
            srgb_u8: SrgbU8::new(37, 147, 117, 12),
            rgba: Rgba::new(0.1444, 0.5762, 0.4583, 0.0480),
            display_p3: DisplayP3::new(0.2867, 0.5680, 0.4649, 0.0480),
            hsla: Hsla::new(0.4545, 0.5992, 0.3603, 0.0480),
            oklch: Oklch::new(0.5950, 0.1070, 170.00, 0.0480),
        },
        ttl_fill_rest: ColorToken {
            name: "ttl-fill-rest",
            hex: "#c79afd",
            argb_u32: 0xFFC7_9AFD,
            srgb_u8: SrgbU8::new(199, 154, 253, 255),
            rgba: Rgba::new(0.7796, 0.6036, 0.9928, 1.0000),
            display_p3: DisplayP3::new(0.7522, 0.6106, 0.9681, 1.0000),
            hsla: Hsla::new(0.7420, 0.9645, 0.7982, 1.0000),
            oklch: Oklch::new(0.7650, 0.1450, 304.00, 1.0000),
        },
        ttl_fill_warn: ColorToken {
            name: "ttl-fill-warn",
            hex: "#fcd44b",
            argb_u32: 0xFFFC_D44B,
            srgb_u8: SrgbU8::new(252, 212, 75, 255),
            rgba: Rgba::new(0.9888, 0.8295, 0.2944, 1.0000),
            display_p3: DisplayP3::new(0.9630, 0.8355, 0.3933, 1.0000),
            hsla: Hsla::new(0.1285, 0.9687, 0.6416, 1.0000),
            oklch: Oklch::new(0.8800, 0.1550, 92.00, 1.0000),
        },
        ttl_fill_expired: ColorToken {
            name: "ttl-fill-expired",
            hex: "#fb5376",
            argb_u32: 0xFFFB_5376,
            srgb_u8: SrgbU8::new(251, 83, 118, 255),
            rgba: Rgba::new(0.9847, 0.3244, 0.4636, 1.0000),
            display_p3: DisplayP3::new(0.9110, 0.3736, 0.4712, 1.0000),
            hsla: Hsla::new(0.9649, 0.9556, 0.6545, 1.0000),
            oklch: Oklch::new(0.6800, 0.2040, 12.00, 1.0000),
        },
        caution_border: ColorToken {
            name: "caution-border",
            hex: "#fcd066",
            argb_u32: 0xFFFC_D066,
            srgb_u8: SrgbU8::new(252, 208, 102, 255),
            rgba: Rgba::new(0.9878, 0.8168, 0.4019, 1.0000),
            display_p3: DisplayP3::new(0.9604, 0.8233, 0.4668, 1.0000),
            hsla: Hsla::new(0.1180, 0.9601, 0.6949, 1.0000),
            oklch: Oklch::new(0.8760, 0.1330, 87.00, 1.0000),
        },
        config: ThemeConfig::DARK,
    };

    /// Resolves a [`GlacierPalette`] for the requested accessibility and appearance configuration.
    pub const fn resolve(config: ThemeConfig) -> Self {
        let mut p = match config.appearance {
            GlacierAppearance::Light => Self::LIGHT,
            GlacierAppearance::Dark => Self::DARK,
        };
        if matches!(config.cvd, CvdPreference::Plus) {
            p.ink_3 = p.ink_2;
            p.line_hair = p.line_control;
            p.hairline = p.line_control;
            p.ring_hair = p.line_control;
            p.rule = p.line_control;
            p.lagoon_mark = p.cvd_gain_mark;
            p.gain_mark = p.cvd_gain_mark;
            p.ember_mark = p.cvd_loss_mark;
            p.loss_mark = p.cvd_loss_mark;
            p.ttl_nominal = p.ink;
            p.ttl_warning = p.ink;
        }
        if matches!(config.contrast, ContrastPreference::More) {
            p.ink_3 = p.ink_2;
            p.line_control = p.ink_2;
            p.line_hair = p.ink_2;
            p.hairline = p.ink_2;
            p.ring_hair = p.ink_2;
            p.rule = p.ink_2;
            p.tone_cobalt_fg = p.ink;
            p.tone_signal_fg = p.ink;
            p.tone_lagoon_fg = p.ink;
            p.tone_saffron_fg = p.ink;
            p.tone_ember_fg = p.ink;
            p.tone_garnet_fg = p.ink;
            p.tone_slate_fg = p.ink;
            p.tone_lilac_fg = p.ink;
            p.signal_ink = p.ink;
            p.lagoon_ink = p.ink;
            p.saffron_ink = p.ink;
            p.ember_ink = p.ink;
            p.garnet_ink = p.ink;
            p.lilac_ink = p.ink;
        }
        p.ttl_fill_rest = p.ttl_nominal;
        p.ttl_fill_warn = p.ttl_warning;
        p.config = config;
        p
    }

    /// High-contrast Light palette.
    pub const HIGH_CONTRAST_LIGHT: Self = Self::resolve(ThemeConfig::HIGH_CONTRAST_LIGHT);
    /// High-contrast Dark palette.
    pub const HIGH_CONTRAST_DARK: Self = Self::resolve(ThemeConfig::HIGH_CONTRAST_DARK);
    /// `CVD+` Light palette.
    pub const CVD_PLUS_LIGHT: Self = Self::resolve(ThemeConfig::CVD_PLUS_LIGHT);
    /// `CVD+` Dark palette.
    pub const CVD_PLUS_DARK: Self = Self::resolve(ThemeConfig::CVD_PLUS_DARK);

    /// Returns all canonical semantic color tokens in specification order.
    pub const fn semantic_tokens(&self) -> [ColorToken; TOKENS_PER_SCHEME] {
        [
            self.canvas,
            self.surface,
            self.raised,
            self.well,
            self.ink,
            self.ink_2,
            self.ink_3,
            self.line_hair,
            self.line_control,
            self.glacier,
            self.glacier_field,
            self.on_glacier,
            self.signal_core,
            self.signal_ink,
            self.signal_wash,
            self.lagoon_ink,
            self.lagoon_mark,
            self.lagoon_wash,
            self.ember_ink,
            self.ember_mark,
            self.ember_wash,
            self.saffron_ink,
            self.saffron_mark,
            self.saffron_wash,
            self.garnet_ink,
            self.garnet_mark,
            self.garnet_wash,
            self.lilac_ink,
            self.lilac_mark,
            self.lilac_wash,
            self.slate_mark,
            self.cvd_gain_mark,
            self.cvd_loss_mark,
            self.hairline,
            self.brand,
            self.field,
            self.field_ink,
            self.field_dim,
            self.field_stroke,
            self.art_sand,
            self.action,
            self.on_action,
            self.on_glacier_field,
            self.hcl_keyword,
            self.accent_system,
            self.focus_line_wash,
            self.cta_bg,
            self.cta_fg,
            self.on_signal,
            self.ring_hair,
            self.gain_mark,
            self.loss_mark,
            self.ttl_nominal,
            self.ttl_warning,
            self.paper,
            self.sheet,
            self.rule,
            self.selection_bg,
            self.field_ink_2,
            self.field_ink_3,
            self.field_rule,
            self.field_wash,
            self.field_warn,
            self.tone_cobalt_bg,
            self.tone_cobalt_border,
            self.tone_cobalt_fg,
            self.tone_cobalt_solid,
            self.tone_signal_bg,
            self.tone_signal_border,
            self.tone_signal_fg,
            self.tone_signal_solid,
            self.tone_lagoon_bg,
            self.tone_lagoon_border,
            self.tone_lagoon_fg,
            self.tone_lagoon_solid,
            self.tone_saffron_bg,
            self.tone_saffron_border,
            self.tone_saffron_fg,
            self.tone_saffron_solid,
            self.tone_ember_bg,
            self.tone_ember_border,
            self.tone_ember_fg,
            self.tone_ember_solid,
            self.tone_garnet_bg,
            self.tone_garnet_border,
            self.tone_garnet_fg,
            self.tone_garnet_solid,
            self.tone_slate_bg,
            self.tone_slate_border,
            self.tone_slate_fg,
            self.tone_slate_solid,
            self.tone_lilac_bg,
            self.tone_lilac_border,
            self.tone_lilac_fg,
            self.tone_lilac_solid,
        ]
    }

    /// Returns `true` when `CVD+` mode is active.
    pub const fn is_cvd_plus(&self) -> bool {
        matches!(self.config.cvd, CvdPreference::Plus)
    }

    /// Returns `true` when increased contrast mode is active.
    pub const fn is_high_contrast(&self) -> bool {
        matches!(self.config.contrast, ContrastPreference::More)
    }

    /// Returns `true` when Layer A chrome collapses to opaque `surface` / `well`.
    pub const fn prefers_opaque_chrome(&self) -> bool {
        matches!(self.config.transparency, TransparencyPreference::Reduce)
            || self.is_high_contrast()
            || self.is_cvd_plus()
    }

    /// Returns whether categorical hatch/stipple patterns are mandatory (`true` in `CVD+`).
    pub const fn force_categorical_patterns(&self) -> bool {
        self.is_cvd_plus()
    }

    /// Returns the recommended status glyph size in logical pixels (`20.0` in `CVD+`).
    pub const fn status_glyph_size_px(&self) -> f32 {
        match self.config.cvd {
            CvdPreference::Plus => 20.0,
            CvdPreference::Off => 16.0,
        }
    }

    /// Returns Two-Layer material tokens reflecting opaque-collapse state.
    pub const fn materials(&self) -> MaterialTokens {
        let opaque = self.prefers_opaque_chrome();
        let border = match self.config.contrast {
            ContrastPreference::More => 2.0,
            ContrastPreference::Standard => 1.0,
        };
        MaterialTokens {
            linux_blur_sigma_px: 14.0,
            linux_canvas_alpha: if opaque { 1.0 } else { 0.88 },
            windows_main_backdrop: "DWMSBT_TABBEDWINDOW",
            windows_overlay_backdrop: "DWMSBT_TRANSIENTWINDOW",
            opaque_chrome: opaque,
            control_border_px: border,
            focus_ring_px: 2.0,
            focus_ring_offset_px: 3.0,
        }
    }
}

/// Flat `Hsla` theme structure mirroring `SPEC-16` section 2.4.2.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlacierTheme {
    /// `Hsla` for `--canvas`.
    pub canvas: Hsla,
    /// `Hsla` for `--surface`.
    pub surface: Hsla,
    /// `Hsla` for `--raised`.
    pub raised: Hsla,
    /// `Hsla` for `--well`.
    pub well: Hsla,
    /// `Hsla` for `--ink`.
    pub ink: Hsla,
    /// `Hsla` for `--ink-2`.
    pub ink_2: Hsla,
    /// `Hsla` for `--ink-3`.
    pub ink_3: Hsla,
    /// `Hsla` for `--line-hair`.
    pub line_hair: Hsla,
    /// `Hsla` for `--line-control`.
    pub line_control: Hsla,
    /// `Hsla` for `--glacier`.
    pub glacier: Hsla,
    /// `Hsla` for `--glacier-field`.
    pub glacier_field: Hsla,
    /// `Hsla` for `--on-glacier`.
    pub on_glacier: Hsla,
    /// `Hsla` for `--signal-core`.
    pub signal_core: Hsla,
    /// `Hsla` for `--signal-ink`.
    pub signal_ink: Hsla,
    /// `Hsla` for `--signal-wash`.
    pub signal_wash: Hsla,
    /// `Hsla` for `--lagoon-ink`.
    pub lagoon_ink: Hsla,
    /// `Hsla` for `--lagoon-mark`.
    pub lagoon_mark: Hsla,
    /// `Hsla` for `--lagoon-wash`.
    pub lagoon_wash: Hsla,
    /// `Hsla` for `--ember-ink`.
    pub ember_ink: Hsla,
    /// `Hsla` for `--ember-mark`.
    pub ember_mark: Hsla,
    /// `Hsla` for `--ember-wash`.
    pub ember_wash: Hsla,
    /// `Hsla` for `--saffron-ink`.
    pub saffron_ink: Hsla,
    /// `Hsla` for `--saffron-mark`.
    pub saffron_mark: Hsla,
    /// `Hsla` for `--saffron-wash`.
    pub saffron_wash: Hsla,
    /// `Hsla` for `--garnet-ink`.
    pub garnet_ink: Hsla,
    /// `Hsla` for `--garnet-mark`.
    pub garnet_mark: Hsla,
    /// `Hsla` for `--garnet-wash`.
    pub garnet_wash: Hsla,
    /// `Hsla` for `--lilac-ink`.
    pub lilac_ink: Hsla,
    /// `Hsla` for `--lilac-mark`.
    pub lilac_mark: Hsla,
    /// `Hsla` for `--lilac-wash`.
    pub lilac_wash: Hsla,
    /// `Hsla` for `--slate-mark`.
    pub slate_mark: Hsla,
    /// `Hsla` for `--cvd-gain-mark`.
    pub cvd_gain_mark: Hsla,
    /// `Hsla` for `--cvd-loss-mark`.
    pub cvd_loss_mark: Hsla,
    /// `Hsla` for `--hairline`.
    pub hairline: Hsla,
    /// `Hsla` for `--brand`.
    pub brand: Hsla,
    /// `Hsla` for `--field`.
    pub field: Hsla,
    /// `Hsla` for `--field-ink`.
    pub field_ink: Hsla,
    /// `Hsla` for `--field-dim`.
    pub field_dim: Hsla,
    /// `Hsla` for `--field-stroke`.
    pub field_stroke: Hsla,
    /// `Hsla` for `--art-sand`.
    pub art_sand: Hsla,
    /// `Hsla` for `--action`.
    pub action: Hsla,
    /// `Hsla` for `--on-action`.
    pub on_action: Hsla,
    /// `Hsla` for `--on-glacier-field`.
    pub on_glacier_field: Hsla,
    /// `Hsla` for `--hcl-keyword`.
    pub hcl_keyword: Hsla,
    /// `Hsla` for `--accent-system`.
    pub accent_system: Hsla,
    /// `Hsla` for `--focus-line-wash`.
    pub focus_line_wash: Hsla,
    /// `Hsla` for `--cta-bg`.
    pub cta_bg: Hsla,
    /// `Hsla` for `--cta-fg`.
    pub cta_fg: Hsla,
    /// `Hsla` for `--on-signal`.
    pub on_signal: Hsla,
    /// `Hsla` for `--ring-hair`.
    pub ring_hair: Hsla,
    /// `Hsla` for `--gain-mark`.
    pub gain_mark: Hsla,
    /// `Hsla` for `--loss-mark`.
    pub loss_mark: Hsla,
    /// `Hsla` for `--ttl-nominal`.
    pub ttl_nominal: Hsla,
    /// `Hsla` for `--ttl-warning`.
    pub ttl_warning: Hsla,
    /// `Hsla` for `--paper`.
    pub paper: Hsla,
    /// `Hsla` for `--sheet`.
    pub sheet: Hsla,
    /// `Hsla` for `--rule`.
    pub rule: Hsla,
    /// `Hsla` for `--selection-bg`.
    pub selection_bg: Hsla,
    /// `Hsla` for `--field-ink-2`.
    pub field_ink_2: Hsla,
    /// `Hsla` for `--field-ink-3`.
    pub field_ink_3: Hsla,
    /// `Hsla` for `--field-rule`.
    pub field_rule: Hsla,
    /// `Hsla` for `--field-wash`.
    pub field_wash: Hsla,
    /// `Hsla` for `--field-warn`.
    pub field_warn: Hsla,
    /// `Hsla` for `--tone-cobalt-bg`.
    pub tone_cobalt_bg: Hsla,
    /// `Hsla` for `--tone-cobalt-border`.
    pub tone_cobalt_border: Hsla,
    /// `Hsla` for `--tone-cobalt-fg`.
    pub tone_cobalt_fg: Hsla,
    /// `Hsla` for `--tone-cobalt-solid`.
    pub tone_cobalt_solid: Hsla,
    /// `Hsla` for `--tone-signal-bg`.
    pub tone_signal_bg: Hsla,
    /// `Hsla` for `--tone-signal-border`.
    pub tone_signal_border: Hsla,
    /// `Hsla` for `--tone-signal-fg`.
    pub tone_signal_fg: Hsla,
    /// `Hsla` for `--tone-signal-solid`.
    pub tone_signal_solid: Hsla,
    /// `Hsla` for `--tone-lagoon-bg`.
    pub tone_lagoon_bg: Hsla,
    /// `Hsla` for `--tone-lagoon-border`.
    pub tone_lagoon_border: Hsla,
    /// `Hsla` for `--tone-lagoon-fg`.
    pub tone_lagoon_fg: Hsla,
    /// `Hsla` for `--tone-lagoon-solid`.
    pub tone_lagoon_solid: Hsla,
    /// `Hsla` for `--tone-saffron-bg`.
    pub tone_saffron_bg: Hsla,
    /// `Hsla` for `--tone-saffron-border`.
    pub tone_saffron_border: Hsla,
    /// `Hsla` for `--tone-saffron-fg`.
    pub tone_saffron_fg: Hsla,
    /// `Hsla` for `--tone-saffron-solid`.
    pub tone_saffron_solid: Hsla,
    /// `Hsla` for `--tone-ember-bg`.
    pub tone_ember_bg: Hsla,
    /// `Hsla` for `--tone-ember-border`.
    pub tone_ember_border: Hsla,
    /// `Hsla` for `--tone-ember-fg`.
    pub tone_ember_fg: Hsla,
    /// `Hsla` for `--tone-ember-solid`.
    pub tone_ember_solid: Hsla,
    /// `Hsla` for `--tone-garnet-bg`.
    pub tone_garnet_bg: Hsla,
    /// `Hsla` for `--tone-garnet-border`.
    pub tone_garnet_border: Hsla,
    /// `Hsla` for `--tone-garnet-fg`.
    pub tone_garnet_fg: Hsla,
    /// `Hsla` for `--tone-garnet-solid`.
    pub tone_garnet_solid: Hsla,
    /// `Hsla` for `--tone-slate-bg`.
    pub tone_slate_bg: Hsla,
    /// `Hsla` for `--tone-slate-border`.
    pub tone_slate_border: Hsla,
    /// `Hsla` for `--tone-slate-fg`.
    pub tone_slate_fg: Hsla,
    /// `Hsla` for `--tone-slate-solid`.
    pub tone_slate_solid: Hsla,
    /// `Hsla` for `--tone-lilac-bg`.
    pub tone_lilac_bg: Hsla,
    /// `Hsla` for `--tone-lilac-border`.
    pub tone_lilac_border: Hsla,
    /// `Hsla` for `--tone-lilac-fg`.
    pub tone_lilac_fg: Hsla,
    /// `Hsla` for `--tone-lilac-solid`.
    pub tone_lilac_solid: Hsla,
    /// TTL meter resting fill (`ink` under `CVD+`).
    pub ttl_fill_rest: Hsla,
    /// TTL meter warning fill (`<= 20s`; `ink` under `CVD+`).
    pub ttl_fill_warn: Hsla,
    /// TTL meter expired fill (Garnet).
    pub ttl_fill_expired: Hsla,
    /// Caution band border (stable in all modes).
    pub caution_border: Hsla,
    /// Active appearance, contrast, `CVD+`, and transparency configuration.
    pub config: ThemeConfig,
}

impl GlacierTheme {
    /// Standard Light theme.
    pub const LIGHT: Self = Self::from_config(ThemeConfig::LIGHT);
    /// Standard Dark theme.
    pub const DARK: Self = Self::from_config(ThemeConfig::DARK);
    /// High-contrast Light theme.
    pub const HIGH_CONTRAST_LIGHT: Self = Self::from_config(ThemeConfig::HIGH_CONTRAST_LIGHT);
    /// High-contrast Dark theme.
    pub const HIGH_CONTRAST_DARK: Self = Self::from_config(ThemeConfig::HIGH_CONTRAST_DARK);
    /// `CVD+` Light theme.
    pub const CVD_PLUS_LIGHT: Self = Self::from_config(ThemeConfig::CVD_PLUS_LIGHT);
    /// `CVD+` Dark theme.
    pub const CVD_PLUS_DARK: Self = Self::from_config(ThemeConfig::CVD_PLUS_DARK);

    /// Builds a [`GlacierTheme`] from a [`ThemeConfig`].
    pub const fn from_config(config: ThemeConfig) -> Self {
        let p = GlacierPalette::resolve(config);
        Self {
            canvas: p.canvas.hsla,
            surface: p.surface.hsla,
            raised: p.raised.hsla,
            well: p.well.hsla,
            ink: p.ink.hsla,
            ink_2: p.ink_2.hsla,
            ink_3: p.ink_3.hsla,
            line_hair: p.line_hair.hsla,
            line_control: p.line_control.hsla,
            glacier: p.glacier.hsla,
            glacier_field: p.glacier_field.hsla,
            on_glacier: p.on_glacier.hsla,
            signal_core: p.signal_core.hsla,
            signal_ink: p.signal_ink.hsla,
            signal_wash: p.signal_wash.hsla,
            lagoon_ink: p.lagoon_ink.hsla,
            lagoon_mark: p.lagoon_mark.hsla,
            lagoon_wash: p.lagoon_wash.hsla,
            ember_ink: p.ember_ink.hsla,
            ember_mark: p.ember_mark.hsla,
            ember_wash: p.ember_wash.hsla,
            saffron_ink: p.saffron_ink.hsla,
            saffron_mark: p.saffron_mark.hsla,
            saffron_wash: p.saffron_wash.hsla,
            garnet_ink: p.garnet_ink.hsla,
            garnet_mark: p.garnet_mark.hsla,
            garnet_wash: p.garnet_wash.hsla,
            lilac_ink: p.lilac_ink.hsla,
            lilac_mark: p.lilac_mark.hsla,
            lilac_wash: p.lilac_wash.hsla,
            slate_mark: p.slate_mark.hsla,
            cvd_gain_mark: p.cvd_gain_mark.hsla,
            cvd_loss_mark: p.cvd_loss_mark.hsla,
            hairline: p.hairline.hsla,
            brand: p.brand.hsla,
            field: p.field.hsla,
            field_ink: p.field_ink.hsla,
            field_dim: p.field_dim.hsla,
            field_stroke: p.field_stroke.hsla,
            art_sand: p.art_sand.hsla,
            action: p.action.hsla,
            on_action: p.on_action.hsla,
            on_glacier_field: p.on_glacier_field.hsla,
            hcl_keyword: p.hcl_keyword.hsla,
            accent_system: p.accent_system.hsla,
            focus_line_wash: p.focus_line_wash.hsla,
            cta_bg: p.cta_bg.hsla,
            cta_fg: p.cta_fg.hsla,
            on_signal: p.on_signal.hsla,
            ring_hair: p.ring_hair.hsla,
            gain_mark: p.gain_mark.hsla,
            loss_mark: p.loss_mark.hsla,
            ttl_nominal: p.ttl_nominal.hsla,
            ttl_warning: p.ttl_warning.hsla,
            paper: p.paper.hsla,
            sheet: p.sheet.hsla,
            rule: p.rule.hsla,
            selection_bg: p.selection_bg.hsla,
            field_ink_2: p.field_ink_2.hsla,
            field_ink_3: p.field_ink_3.hsla,
            field_rule: p.field_rule.hsla,
            field_wash: p.field_wash.hsla,
            field_warn: p.field_warn.hsla,
            tone_cobalt_bg: p.tone_cobalt_bg.hsla,
            tone_cobalt_border: p.tone_cobalt_border.hsla,
            tone_cobalt_fg: p.tone_cobalt_fg.hsla,
            tone_cobalt_solid: p.tone_cobalt_solid.hsla,
            tone_signal_bg: p.tone_signal_bg.hsla,
            tone_signal_border: p.tone_signal_border.hsla,
            tone_signal_fg: p.tone_signal_fg.hsla,
            tone_signal_solid: p.tone_signal_solid.hsla,
            tone_lagoon_bg: p.tone_lagoon_bg.hsla,
            tone_lagoon_border: p.tone_lagoon_border.hsla,
            tone_lagoon_fg: p.tone_lagoon_fg.hsla,
            tone_lagoon_solid: p.tone_lagoon_solid.hsla,
            tone_saffron_bg: p.tone_saffron_bg.hsla,
            tone_saffron_border: p.tone_saffron_border.hsla,
            tone_saffron_fg: p.tone_saffron_fg.hsla,
            tone_saffron_solid: p.tone_saffron_solid.hsla,
            tone_ember_bg: p.tone_ember_bg.hsla,
            tone_ember_border: p.tone_ember_border.hsla,
            tone_ember_fg: p.tone_ember_fg.hsla,
            tone_ember_solid: p.tone_ember_solid.hsla,
            tone_garnet_bg: p.tone_garnet_bg.hsla,
            tone_garnet_border: p.tone_garnet_border.hsla,
            tone_garnet_fg: p.tone_garnet_fg.hsla,
            tone_garnet_solid: p.tone_garnet_solid.hsla,
            tone_slate_bg: p.tone_slate_bg.hsla,
            tone_slate_border: p.tone_slate_border.hsla,
            tone_slate_fg: p.tone_slate_fg.hsla,
            tone_slate_solid: p.tone_slate_solid.hsla,
            tone_lilac_bg: p.tone_lilac_bg.hsla,
            tone_lilac_border: p.tone_lilac_border.hsla,
            tone_lilac_fg: p.tone_lilac_fg.hsla,
            tone_lilac_solid: p.tone_lilac_solid.hsla,
            ttl_fill_rest: p.ttl_fill_rest.hsla,
            ttl_fill_warn: p.ttl_fill_warn.hsla,
            ttl_fill_expired: p.ttl_fill_expired.hsla,
            caution_border: p.caution_border.hsla,
            config,
        }
    }

    /// Returns the paired multi-space [`GlacierPalette`] for this theme.
    pub const fn palette(&self) -> GlacierPalette {
        GlacierPalette::resolve(self.config)
    }

    /// Returns `true` when `CVD+` mode is active.
    pub const fn is_cvd_plus(&self) -> bool {
        matches!(self.config.cvd, CvdPreference::Plus)
    }

    /// Returns `true` when increased contrast mode is active.
    pub const fn is_high_contrast(&self) -> bool {
        matches!(self.config.contrast, ContrastPreference::More)
    }

    /// Returns `true` when Layer A chrome collapses to opaque `surface` / `well`.
    pub const fn prefers_opaque_chrome(&self) -> bool {
        self.palette().prefers_opaque_chrome()
    }

    /// Returns Two-Layer material tokens reflecting opaque-collapse state.
    pub const fn materials(&self) -> MaterialTokens {
        self.palette().materials()
    }
}
