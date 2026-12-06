//! GENERATED FILE - DO NOT EDIT BY HAND.
//!
//! Source: `design-tokens/tokens.native.json` (schema `1.0.0`) <- `apps/web/src/styles/tokens.css`.
//! Source SHA-256: `86ca688623c85baa571d3b962faf149790658208ceb9ca22473ca58ea0cde298`.
//! Generator: `scripts/native-tokens/generate-native-tokens.py`.
//! Spec: `docs/specs/16-native-apple-glacier-design-system.md` (`SPEC-16`).
//!
//! Zero `unsafe`, zero `dyn`, zero runtime float conversions, and zero `as` casts.
//! Works directly with GPUI (`gpui::hsla(c.h, c.s, c.l, c.a)`) or Iced (`rgba` / `srgb_u8`).

#![forbid(unsafe_code)]

/// Canonical token schema version.
pub const SCHEMA_VERSION: &str = "1.0.0";
/// Canonical CSS palette source path relative to workspace root.
pub const SOURCE_PALETTE: &str = "apps/web/src/styles/tokens.css";
/// Exact SHA-256 digest of `apps/web/src/styles/tokens.css` verified at generation time.
pub const SOURCE_SHA256: &str = "86ca688623c85baa571d3b962faf149790658208ceb9ca22473ca58ea0cde298";
/// Total verified `sRGB` in-gamut tokens (`33` Light + `33` Dark).
pub const IN_GAMUT_TOKEN_COUNT: usize = 66;
/// Verified semantic tokens per color scheme.
pub const TOKENS_PER_SCHEME: usize = 33;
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
    /// Sunlit Cream Parchment & Velvet Dusk Plum.
    Light,
    /// Velvet Obsidian-Plum Night & Cherenkov Signal.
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
    /// Clockwise draw duration in milliseconds (`480`).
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
    /// Canonical `480ms` Seal ring draw specification.
    pub const fn draw_480ms() -> Self {
        Self {
            draw_ms: 480,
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
    /// Corner radius token `sheet`.
    pub const SHEET: f32 = 0.0;
    /// Corner radius token `chip`.
    pub const CHIP: f32 = 4.0;
    /// Corner radius token `badge`.
    pub const BADGE: f32 = 6.0;
    /// Corner radius token `input`.
    pub const INPUT: f32 = 8.0;
    /// Corner radius token `web_card`.
    pub const WEB_CARD: f32 = 10.0;
    /// Corner radius token `card`.
    pub const CARD: f32 = 12.0;
    /// Corner radius token `watch_card`.
    pub const WATCH_CARD: f32 = 14.0;
    /// Corner radius token `panel`.
    pub const PANEL: f32 = 16.0;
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
    pub const DESKTOP_DENSE_ROW_PX: f32 = 28.0;
    /// Desktop primary CTA height (`px`).
    pub const DESKTOP_PRIMARY_CTA_PX: f32 = 36.0;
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
        voice: "display",
        size_px: 24.0,
        line_height_px: 24.0,
        weight: 400,
        tracking_em: -0.020,
        tabular_nums: false,
    };
    /// Role `glacier.verdict`.
    pub const VERDICT: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.verdict",
        voice: "display",
        size_px: 48.0,
        line_height_px: 50.0,
        weight: 400,
        tracking_em: -0.030,
        tabular_nums: false,
    };
    /// Role `glacier.pageTitle`.
    pub const PAGE_TITLE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.pageTitle",
        voice: "display",
        size_px: 34.0,
        line_height_px: 38.0,
        weight: 400,
        tracking_em: -0.025,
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
        tabular_nums: true,
    };
    /// Role `glacier.title`.
    pub const TITLE: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.title",
        voice: "sans",
        size_px: 17.0,
        line_height_px: 24.0,
        weight: 500,
        tracking_em: -0.010,
        tabular_nums: false,
    };
    /// Role `glacier.bodyLg`.
    pub const BODY_LG: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.bodyLg",
        voice: "sans",
        size_px: 16.0,
        line_height_px: 24.0,
        weight: 400,
        tracking_em: 0.000,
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
        tabular_nums: true,
    };
    /// Role `glacier.hash`.
    pub const HASH: TypeRoleSpec = TypeRoleSpec {
        id: "glacier.hash",
        voice: "mono",
        size_px: 12.0,
        line_height_px: 16.0,
        weight: 400,
        tracking_em: 0.000,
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
        tabular_nums: true,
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
    /// Display P3 boosted `--signal-core` (`@media (color-gamut: p3)`).
    pub signal_core_p3_boost: ColorToken,
    /// Interactive primary action fill (`glacier` `#4a1d3e` Light, `ink` `#f7f2eb` Dark; zero coral/ember collision).
    pub action: ColorToken,
    /// Foreground over `action` (`on-glacier` `#fcf8f2` Light, `canvas` `#150c13` Dark; AAA).
    pub on_action: ColorToken,
    /// Explicit foreground over `glacier-field` (aliases `on-glacier`; AAA).
    pub on_glacier_field: ColorToken,
    /// HCL syntax block/control keyword ink (`glacier` `#4a1d3e` Light, luminous mauve `#eccde2` Dark).
    pub hcl_keyword: ColorToken,
    /// Native system accent color (`glacier` Light, `signal-ink` `#71b4e2` Dark).
    pub accent_system: ColorToken,
    /// HCL editor deep-linked `focusLine` wash (aliases `signal-wash`; replaces `saffron-wash`).
    pub focus_line_wash: ColorToken,
    /// Primary CTA foreground (`on-glacier` Light, `canvas` Dark).
    pub cta_fg: ColorToken,
    /// Foreground over `signal-core` (`ink` Light, `well` Dark).
    pub on_signal: ColorToken,
    /// Translucent perimeter ring hairline (promotes to `line-control` under high contrast).
    pub ring_hair: ColorToken,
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
    /// Caution band border (`saffron-ink` under `CVD+`).
    pub caution_border: ColorToken,
    /// Active appearance, contrast, `CVD+`, and transparency configuration.
    pub config: ThemeConfig,
}

impl GlacierPalette {
    /// Baseline `light` palette (`33` verified `sRGB` in-gamut tokens).
    pub const LIGHT: Self = Self {
        canvas: ColorToken {
            name: "canvas",
            hex: "#f5eee4",
            argb_u32: 0xFFF5_EEE4,
            srgb_u8: SrgbU8::new(245, 238, 228, 255),
            rgba: Rgba::new(0.9627, 0.9331, 0.8925, 1.0000),
            display_p3: DisplayP3::new(0.9575, 0.9341, 0.8968, 1.0000),
            hsla: Hsla::new(0.0963, 0.4847, 0.9276, 1.0000),
            oklch: Oklch::new(0.9520, 0.0160, 76.00, 1.0000),
        },
        surface: ColorToken {
            name: "surface",
            hex: "#fefbf8",
            argb_u32: 0xFFFE_FBF8,
            srgb_u8: SrgbU8::new(254, 251, 248, 255),
            rgba: Rgba::new(0.9950, 0.9856, 0.9729, 1.0000),
            display_p3: DisplayP3::new(0.9933, 0.9859, 0.9742, 1.0000),
            hsla: Hsla::new(0.0962, 0.6867, 0.9839, 1.0000),
            oklch: Oklch::new(0.9900, 0.0050, 76.00, 1.0000),
        },
        raised: ColorToken {
            name: "raised",
            hex: "#fffefd",
            argb_u32: 0xFFFF_FEFD,
            srgb_u8: SrgbU8::new(255, 254, 253, 255),
            rgba: Rgba::new(0.9993, 0.9956, 0.9905, 1.0000),
            display_p3: DisplayP3::new(0.9986, 0.9957, 0.9910, 1.0000),
            hsla: Hsla::new(0.0962, 0.8649, 0.9949, 1.0000),
            oklch: Oklch::new(0.9970, 0.0020, 76.00, 1.0000),
        },
        well: ColorToken {
            name: "well",
            hex: "#efe5da",
            argb_u32: 0xFFEF_E5DA,
            srgb_u8: SrgbU8::new(239, 229, 218, 255),
            rgba: Rgba::new(0.9357, 0.8971, 0.8549, 1.0000),
            display_p3: DisplayP3::new(0.9290, 0.8984, 0.8595, 1.0000),
            hsla: Hsla::new(0.0869, 0.3862, 0.8953, 1.0000),
            oklch: Oklch::new(0.9260, 0.0180, 70.00, 1.0000),
        },
        ink: ColorToken {
            name: "ink",
            hex: "#190f17",
            argb_u32: 0xFF19_0F17,
            srgb_u8: SrgbU8::new(25, 15, 23, 255),
            rgba: Rgba::new(0.0982, 0.0576, 0.0919, 1.0000),
            display_p3: DisplayP3::new(0.0921, 0.0593, 0.0899, 1.0000),
            hsla: Hsla::new(0.8591, 0.2608, 0.0779, 1.0000),
            oklch: Oklch::new(0.1850, 0.0240, 332.00, 1.0000),
        },
        ink_2: ColorToken {
            name: "ink-2",
            hex: "#53464f",
            argb_u32: 0xFF53_464F,
            srgb_u8: SrgbU8::new(83, 70, 79, 255),
            rgba: Rgba::new(0.3260, 0.2729, 0.3112, 1.0000),
            display_p3: DisplayP3::new(0.3173, 0.2749, 0.3089, 1.0000),
            hsla: Hsla::new(0.8797, 0.0885, 0.2994, 1.0000),
            oklch: Oklch::new(0.4100, 0.0240, 336.00, 1.0000),
        },
        ink_3: ColorToken {
            name: "ink-3",
            hex: "#6b5e66",
            argb_u32: 0xFF6B_5E66,
            srgb_u8: SrgbU8::new(107, 94, 102, 255),
            rgba: Rgba::new(0.4194, 0.3703, 0.4009, 1.0000),
            display_p3: DisplayP3::new(0.4112, 0.3720, 0.3991, 1.0000),
            hsla: Hsla::new(0.8960, 0.0623, 0.3948, 1.0000),
            oklch: Oklch::new(0.4980, 0.0200, 340.00, 1.0000),
        },
        line_hair: ColorToken {
            name: "line-hair",
            hex: "#d7cdc5",
            argb_u32: 0xFFD7_CDC5,
            srgb_u8: SrgbU8::new(215, 205, 197, 255),
            rgba: Rgba::new(0.8446, 0.8050, 0.7725, 1.0000),
            display_p3: DisplayP3::new(0.8377, 0.8063, 0.7762, 1.0000),
            hsla: Hsla::new(0.0751, 0.1882, 0.8086, 1.0000),
            oklch: Oklch::new(0.8550, 0.0160, 62.00, 1.0000),
        },
        line_control: ColorToken {
            name: "line-control",
            hex: "#7f707a",
            argb_u32: 0xFF7F_707A,
            srgb_u8: SrgbU8::new(127, 112, 122, 255),
            rgba: Rgba::new(0.4979, 0.4387, 0.4783, 1.0000),
            display_p3: DisplayP3::new(0.4880, 0.4408, 0.4759, 1.0000),
            hsla: Hsla::new(0.8885, 0.0632, 0.4683, 1.0000),
            oklch: Oklch::new(0.5620, 0.0240, 338.00, 1.0000),
        },
        glacier: ColorToken {
            name: "glacier",
            hex: "#4a1d3e",
            argb_u32: 0xFF4A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 255),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 1.0000),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 1.0000),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 1.0000),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 1.0000),
        },
        glacier_field: ColorToken {
            name: "glacier-field",
            hex: "#211120",
            argb_u32: 0xFF21_1120,
            srgb_u8: SrgbU8::new(33, 17, 32, 255),
            rgba: Rgba::new(0.1307, 0.0673, 0.1268, 1.0000),
            display_p3: DisplayP3::new(0.1217, 0.0702, 0.1235, 1.0000),
            hsla: Hsla::new(0.8435, 0.3203, 0.0990, 1.0000),
            oklch: Oklch::new(0.2080, 0.0380, 329.00, 1.0000),
        },
        on_glacier: ColorToken {
            name: "on-glacier",
            hex: "#fcf8f2",
            argb_u32: 0xFFFC_F8F2,
            srgb_u8: SrgbU8::new(252, 248, 242, 255),
            rgba: Rgba::new(0.9883, 0.9715, 0.9486, 1.0000),
            display_p3: DisplayP3::new(0.9853, 0.9720, 0.9509, 1.0000),
            hsla: Hsla::new(0.0962, 0.6284, 0.9684, 1.0000),
            oklch: Oklch::new(0.9800, 0.0090, 76.00, 1.0000),
        },
        signal_core: ColorToken {
            name: "signal-core",
            hex: "#78cbe7",
            argb_u32: 0xFF78_CBE7,
            srgb_u8: SrgbU8::new(120, 203, 231, 255),
            rgba: Rgba::new(0.4717, 0.7966, 0.9072, 1.0000),
            display_p3: DisplayP3::new(0.5482, 0.7885, 0.8945, 1.0000),
            hsla: Hsla::new(0.5423, 0.7012, 0.6894, 1.0000),
            oklch: Oklch::new(0.8000, 0.0900, 222.00, 1.0000),
        },
        signal_ink: ColorToken {
            name: "signal-ink",
            hex: "#0b5e92",
            argb_u32: 0xFF0B_5E92,
            srgb_u8: SrgbU8::new(11, 94, 146, 255),
            rgba: Rgba::new(0.0446, 0.3695, 0.5721, 1.0000),
            display_p3: DisplayP3::new(0.1634, 0.3638, 0.5559, 1.0000),
            hsla: Hsla::new(0.5640, 0.8554, 0.3083, 1.0000),
            oklch: Oklch::new(0.4650, 0.1100, 244.00, 1.0000),
        },
        signal_wash: ColorToken {
            name: "signal-wash",
            hex: "#d5eefc",
            argb_u32: 0xFFD5_EEFC,
            srgb_u8: SrgbU8::new(213, 238, 252, 255),
            rgba: Rgba::new(0.8363, 0.9330, 0.9868, 1.0000),
            display_p3: DisplayP3::new(0.8545, 0.9300, 0.9807, 1.0000),
            hsla: Hsla::new(0.5595, 0.8505, 0.9115, 1.0000),
            oklch: Oklch::new(0.9350, 0.0320, 232.00, 1.0000),
        },
        lagoon_ink: ColorToken {
            name: "lagoon-ink",
            hex: "#0c6357",
            argb_u32: 0xFF0C_6357,
            srgb_u8: SrgbU8::new(12, 99, 87, 255),
            rgba: Rgba::new(0.0490, 0.3888, 0.3406, 1.0000),
            display_p3: DisplayP3::new(0.1733, 0.3828, 0.3417, 1.0000),
            hsla: Hsla::new(0.4763, 0.7762, 0.2189, 1.0000),
            oklch: Oklch::new(0.4500, 0.0780, 180.00, 1.0000),
        },
        lagoon_mark: ColorToken {
            name: "lagoon-mark",
            hex: "#15907d",
            argb_u32: 0xFF15_907D,
            srgb_u8: SrgbU8::new(21, 144, 125, 255),
            rgba: Rgba::new(0.0822, 0.5665, 0.4887, 1.0000),
            display_p3: DisplayP3::new(0.2625, 0.5581, 0.4912, 1.0000),
            hsla: Hsla::new(0.4732, 0.7465, 0.3244, 1.0000),
            oklch: Oklch::new(0.5880, 0.1040, 178.00, 1.0000),
        },
        lagoon_wash: ColorToken {
            name: "lagoon-wash",
            hex: "#d9f2ec",
            argb_u32: 0xFFD9_F2EC,
            srgb_u8: SrgbU8::new(217, 242, 236, 255),
            rgba: Rgba::new(0.8513, 0.9506, 0.9242, 1.0000),
            display_p3: DisplayP3::new(0.8700, 0.9475, 0.9250, 1.0000),
            hsla: Hsla::new(0.4558, 0.5012, 0.9009, 1.0000),
            oklch: Oklch::new(0.9420, 0.0280, 178.00, 1.0000),
        },
        ember_ink: ColorToken {
            name: "ember-ink",
            hex: "#9f3211",
            argb_u32: 0xFF9F_3211,
            srgb_u8: SrgbU8::new(159, 50, 17, 255),
            rgba: Rgba::new(0.6219, 0.1951, 0.0682, 1.0000),
            display_p3: DisplayP3::new(0.5741, 0.2266, 0.1201, 1.0000),
            hsla: Hsla::new(0.0382, 0.8024, 0.3450, 1.0000),
            oklch: Oklch::new(0.4750, 0.1500, 36.00, 1.0000),
        },
        ember_mark: ColorToken {
            name: "ember-mark",
            hex: "#d2502c",
            argb_u32: 0xFFD2_502C,
            srgb_u8: SrgbU8::new(210, 80, 44, 255),
            rgba: Rgba::new(0.8240, 0.3135, 0.1727, 1.0000),
            display_p3: DisplayP3::new(0.7642, 0.3472, 0.2203, 1.0000),
            hsla: Hsla::new(0.0360, 0.6535, 0.4983, 1.0000),
            oklch: Oklch::new(0.6000, 0.1720, 36.00, 1.0000),
        },
        ember_wash: ColorToken {
            name: "ember-wash",
            hex: "#fee6de",
            argb_u32: 0xFFFE_E6DE,
            srgb_u8: SrgbU8::new(254, 230, 222, 255),
            rgba: Rgba::new(0.9943, 0.9024, 0.8707, 1.0000),
            display_p3: DisplayP3::new(0.9788, 0.9056, 0.8754, 1.0000),
            hsla: Hsla::new(0.0427, 0.9148, 0.9325, 1.0000),
            oklch: Oklch::new(0.9420, 0.0280, 40.00, 1.0000),
        },
        saffron_ink: ColorToken {
            name: "saffron-ink",
            hex: "#764e05",
            argb_u32: 0xFF76_4E05,
            srgb_u8: SrgbU8::new(118, 78, 5, 255),
            rgba: Rgba::new(0.4646, 0.3060, 0.0186, 1.0000),
            display_p3: DisplayP3::new(0.4415, 0.3129, 0.0995, 1.0000),
            hsla: Hsla::new(0.1074, 0.9229, 0.2416, 1.0000),
            oklch: Oklch::new(0.4580, 0.0950, 74.00, 1.0000),
        },
        saffron_mark: ColorToken {
            name: "saffron-mark",
            hex: "#e6af3b",
            argb_u32: 0xFFE6_AF3B,
            srgb_u8: SrgbU8::new(230, 175, 59, 255),
            rgba: Rgba::new(0.9018, 0.6857, 0.2305, 1.0000),
            display_p3: DisplayP3::new(0.8685, 0.6943, 0.3209, 1.0000),
            hsla: Hsla::new(0.1130, 0.7736, 0.5662, 1.0000),
            oklch: Oklch::new(0.7850, 0.1420, 82.00, 1.0000),
        },
        saffron_wash: ColorToken {
            name: "saffron-wash",
            hex: "#fbedcf",
            argb_u32: 0xFFFB_EDCF,
            srgb_u8: SrgbU8::new(251, 237, 207, 255),
            rgba: Rgba::new(0.9848, 0.9301, 0.8127, 1.0000),
            display_p3: DisplayP3::new(0.9754, 0.9320, 0.8253, 1.0000),
            hsla: Hsla::new(0.1137, 0.8498, 0.8988, 1.0000),
            oklch: Oklch::new(0.9500, 0.0420, 86.00, 1.0000),
        },
        garnet_ink: ColorToken {
            name: "garnet-ink",
            hex: "#97073b",
            argb_u32: 0xFF97_073B,
            srgb_u8: SrgbU8::new(151, 7, 59, 255),
            rgba: Rgba::new(0.5920, 0.0271, 0.2324, 1.0000),
            display_p3: DisplayP3::new(0.5417, 0.1138, 0.2364, 1.0000),
            hsla: Hsla::new(0.9394, 0.9125, 0.3095, 1.0000),
            oklch: Oklch::new(0.4350, 0.1700, 10.00, 1.0000),
        },
        garnet_mark: ColorToken {
            name: "garnet-mark",
            hex: "#ad0445",
            argb_u32: 0xFFAD_0445,
            srgb_u8: SrgbU8::new(173, 4, 69, 255),
            rgba: Rgba::new(0.6800, 0.0163, 0.2688, 1.0000),
            display_p3: DisplayP3::new(0.6227, 0.1292, 0.2733, 1.0000),
            hsla: Hsla::new(0.9366, 0.9531, 0.3481, 1.0000),
            oklch: Oklch::new(0.4800, 0.1900, 10.00, 1.0000),
        },
        garnet_wash: ColorToken {
            name: "garnet-wash",
            hex: "#fce3e5",
            argb_u32: 0xFFFC_E3E5,
            srgb_u8: SrgbU8::new(252, 227, 229, 255),
            rgba: Rgba::new(0.9884, 0.8889, 0.8971, 1.0000),
            display_p3: DisplayP3::new(0.9717, 0.8925, 0.8982, 1.0000),
            hsla: Hsla::new(0.9863, 0.8105, 0.9386, 1.0000),
            oklch: Oklch::new(0.9360, 0.0280, 12.00, 1.0000),
        },
        lilac_ink: ColorToken {
            name: "lilac-ink",
            hex: "#723d82",
            argb_u32: 0xFF72_3D82,
            srgb_u8: SrgbU8::new(114, 61, 130, 255),
            rgba: Rgba::new(0.4473, 0.2396, 0.5094, 1.0000),
            display_p3: DisplayP3::new(0.4194, 0.2500, 0.4948, 1.0000),
            hsla: Hsla::new(0.7950, 0.3602, 0.3745, 1.0000),
            oklch: Oklch::new(0.4550, 0.1220, 318.00, 1.0000),
        },
        lilac_mark: ColorToken {
            name: "lilac-mark",
            hex: "#9f64ac",
            argb_u32: 0xFF9F_64AC,
            srgb_u8: SrgbU8::new(159, 100, 172, 255),
            rgba: Rgba::new(0.6234, 0.3939, 0.6757, 1.0000),
            display_p3: DisplayP3::new(0.5907, 0.4042, 0.6594, 1.0000),
            hsla: Hsla::new(0.8024, 0.3028, 0.5348, 1.0000),
            oklch: Oklch::new(0.5950, 0.1240, 320.00, 1.0000),
        },
        lilac_wash: ColorToken {
            name: "lilac-wash",
            hex: "#f4e7f7",
            argb_u32: 0xFFF4_E7F7,
            srgb_u8: SrgbU8::new(244, 231, 247, 255),
            rgba: Rgba::new(0.9566, 0.9042, 0.9684, 1.0000),
            display_p3: DisplayP3::new(0.9476, 0.9060, 0.9638, 1.0000),
            hsla: Hsla::new(0.8027, 0.5043, 0.9363, 1.0000),
            oklch: Oklch::new(0.9420, 0.0260, 320.00, 1.0000),
        },
        slate_mark: ColorToken {
            name: "slate-mark",
            hex: "#75626f",
            argb_u32: 0xFF75_626F,
            srgb_u8: SrgbU8::new(117, 98, 111, 255),
            rgba: Rgba::new(0.4577, 0.3828, 0.4370, 1.0000),
            display_p3: DisplayP3::new(0.4456, 0.3856, 0.4337, 1.0000),
            hsla: Hsla::new(0.8795, 0.0891, 0.4203, 1.0000),
            oklch: Oklch::new(0.5180, 0.0320, 336.00, 1.0000),
        },
        cvd_gain_mark: ColorToken {
            name: "cvd-gain-mark",
            hex: "#094b58",
            argb_u32: 0xFF09_4B58,
            srgb_u8: SrgbU8::new(9, 75, 88, 255),
            rgba: Rgba::new(0.0342, 0.2950, 0.3455, 1.0000),
            display_p3: DisplayP3::new(0.1271, 0.2903, 0.3393, 1.0000),
            hsla: Hsla::new(0.5270, 0.8198, 0.1899, 1.0000),
            oklch: Oklch::new(0.3820, 0.0640, 215.00, 1.0000),
        },
        cvd_loss_mark: ColorToken {
            name: "cvd-loss-mark",
            hex: "#c06a0e",
            argb_u32: 0xFFC0_6A0E,
            srgb_u8: SrgbU8::new(192, 106, 14, 255),
            rgba: Rgba::new(0.7545, 0.4141, 0.0543, 1.0000),
            display_p3: DisplayP3::new(0.7090, 0.4312, 0.1655, 1.0000),
            hsla: Hsla::new(0.0856, 0.8656, 0.4044, 1.0000),
            oklch: Oklch::new(0.6100, 0.1420, 58.00, 1.0000),
        },
        signal_core_p3_boost: ColorToken {
            name: "signal-core-p3-boost",
            hex: "#78cbe7",
            argb_u32: 0xFF78_CBE7,
            srgb_u8: SrgbU8::new(120, 203, 231, 255),
            rgba: Rgba::new(0.4717, 0.7966, 0.9072, 1.0000),
            display_p3: DisplayP3::new(0.4805, 0.7986, 0.9357, 1.0000),
            hsla: Hsla::new(0.5423, 0.7012, 0.6894, 1.0000),
            oklch: Oklch::new(0.8000, 0.1150, 222.00, 1.0000),
        },
        action: ColorToken {
            name: "action",
            hex: "#4a1d3e",
            argb_u32: 0xFF4A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 255),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 1.0000),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 1.0000),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 1.0000),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 1.0000),
        },
        on_action: ColorToken {
            name: "on-action",
            hex: "#fcf8f2",
            argb_u32: 0xFFFC_F8F2,
            srgb_u8: SrgbU8::new(252, 248, 242, 255),
            rgba: Rgba::new(0.9883, 0.9715, 0.9486, 1.0000),
            display_p3: DisplayP3::new(0.9853, 0.9720, 0.9509, 1.0000),
            hsla: Hsla::new(0.0962, 0.6284, 0.9684, 1.0000),
            oklch: Oklch::new(0.9800, 0.0090, 76.00, 1.0000),
        },
        on_glacier_field: ColorToken {
            name: "on-glacier-field",
            hex: "#fcf8f2",
            argb_u32: 0xFFFC_F8F2,
            srgb_u8: SrgbU8::new(252, 248, 242, 255),
            rgba: Rgba::new(0.9883, 0.9715, 0.9486, 1.0000),
            display_p3: DisplayP3::new(0.9853, 0.9720, 0.9509, 1.0000),
            hsla: Hsla::new(0.0962, 0.6284, 0.9684, 1.0000),
            oklch: Oklch::new(0.9800, 0.0090, 76.00, 1.0000),
        },
        hcl_keyword: ColorToken {
            name: "hcl-keyword",
            hex: "#4a1d3e",
            argb_u32: 0xFF4A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 255),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 1.0000),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 1.0000),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 1.0000),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 1.0000),
        },
        accent_system: ColorToken {
            name: "accent-system",
            hex: "#4a1d3e",
            argb_u32: 0xFF4A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 255),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 1.0000),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 1.0000),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 1.0000),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 1.0000),
        },
        focus_line_wash: ColorToken {
            name: "focus-line-wash",
            hex: "#d5eefc",
            argb_u32: 0xFFD5_EEFC,
            srgb_u8: SrgbU8::new(213, 238, 252, 255),
            rgba: Rgba::new(0.8363, 0.9330, 0.9868, 1.0000),
            display_p3: DisplayP3::new(0.8545, 0.9300, 0.9807, 1.0000),
            hsla: Hsla::new(0.5595, 0.8505, 0.9115, 1.0000),
            oklch: Oklch::new(0.9350, 0.0320, 232.00, 1.0000),
        },
        cta_fg: ColorToken {
            name: "cta-fg",
            hex: "#fcf8f2",
            argb_u32: 0xFFFC_F8F2,
            srgb_u8: SrgbU8::new(252, 248, 242, 255),
            rgba: Rgba::new(0.9883, 0.9715, 0.9486, 1.0000),
            display_p3: DisplayP3::new(0.9853, 0.9720, 0.9509, 1.0000),
            hsla: Hsla::new(0.0962, 0.6284, 0.9684, 1.0000),
            oklch: Oklch::new(0.9800, 0.0090, 76.00, 1.0000),
        },
        on_signal: ColorToken {
            name: "on-signal",
            hex: "#190f17",
            argb_u32: 0xFF19_0F17,
            srgb_u8: SrgbU8::new(25, 15, 23, 255),
            rgba: Rgba::new(0.0982, 0.0576, 0.0919, 1.0000),
            display_p3: DisplayP3::new(0.0921, 0.0593, 0.0899, 1.0000),
            hsla: Hsla::new(0.8591, 0.2608, 0.0779, 1.0000),
            oklch: Oklch::new(0.1850, 0.0240, 332.00, 1.0000),
        },
        ring_hair: ColorToken {
            name: "ring-hair",
            hex: "#190f17",
            argb_u32: 0x1A19_0F17,
            srgb_u8: SrgbU8::new(25, 15, 23, 26),
            rgba: Rgba::new(0.0982, 0.0576, 0.0919, 0.1000),
            display_p3: DisplayP3::new(0.0921, 0.0593, 0.0899, 0.1000),
            hsla: Hsla::new(0.8591, 0.2608, 0.0779, 0.1000),
            oklch: Oklch::new(0.1850, 0.0240, 332.00, 0.1000),
        },
        dot_grid_ink: ColorToken {
            name: "dot-grid-ink",
            hex: "#4a1d3e",
            argb_u32: 0x164A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 22),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 0.0850),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 0.0850),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 0.0850),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 0.0850),
        },
        lane_tint_a: ColorToken {
            name: "lane-tint-a",
            hex: "#4a1d3e",
            argb_u32: 0x0A4A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 10),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 0.0380),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 0.0380),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 0.0380),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 0.0380),
        },
        lane_tint_b: ColorToken {
            name: "lane-tint-b",
            hex: "#15907d",
            argb_u32: 0x0915_907D,
            srgb_u8: SrgbU8::new(21, 144, 125, 9),
            rgba: Rgba::new(0.0822, 0.5665, 0.4887, 0.0360),
            display_p3: DisplayP3::new(0.2625, 0.5581, 0.4912, 0.0360),
            hsla: Hsla::new(0.4732, 0.7465, 0.3244, 0.0360),
            oklch: Oklch::new(0.5880, 0.1040, 178.00, 0.0360),
        },
        ttl_fill_rest: ColorToken {
            name: "ttl-fill-rest",
            hex: "#4a1d3e",
            argb_u32: 0xFF4A_1D3E,
            srgb_u8: SrgbU8::new(74, 29, 62, 255),
            rgba: Rgba::new(0.2885, 0.1147, 0.2451, 1.0000),
            display_p3: DisplayP3::new(0.2668, 0.1247, 0.2391, 1.0000),
            hsla: Hsla::new(0.8750, 0.4309, 0.2016, 1.0000),
            oklch: Oklch::new(0.3100, 0.0820, 338.00, 1.0000),
        },
        ttl_fill_warn: ColorToken {
            name: "ttl-fill-warn",
            hex: "#e6af3b",
            argb_u32: 0xFFE6_AF3B,
            srgb_u8: SrgbU8::new(230, 175, 59, 255),
            rgba: Rgba::new(0.9018, 0.6857, 0.2305, 1.0000),
            display_p3: DisplayP3::new(0.8685, 0.6943, 0.3209, 1.0000),
            hsla: Hsla::new(0.1130, 0.7736, 0.5662, 1.0000),
            oklch: Oklch::new(0.7850, 0.1420, 82.00, 1.0000),
        },
        ttl_fill_expired: ColorToken {
            name: "ttl-fill-expired",
            hex: "#ad0445",
            argb_u32: 0xFFAD_0445,
            srgb_u8: SrgbU8::new(173, 4, 69, 255),
            rgba: Rgba::new(0.6800, 0.0163, 0.2688, 1.0000),
            display_p3: DisplayP3::new(0.6227, 0.1292, 0.2733, 1.0000),
            hsla: Hsla::new(0.9366, 0.9531, 0.3481, 1.0000),
            oklch: Oklch::new(0.4800, 0.1900, 10.00, 1.0000),
        },
        caution_border: ColorToken {
            name: "caution-border",
            hex: "#e6af3b",
            argb_u32: 0xFFE6_AF3B,
            srgb_u8: SrgbU8::new(230, 175, 59, 255),
            rgba: Rgba::new(0.9018, 0.6857, 0.2305, 1.0000),
            display_p3: DisplayP3::new(0.8685, 0.6943, 0.3209, 1.0000),
            hsla: Hsla::new(0.1130, 0.7736, 0.5662, 1.0000),
            oklch: Oklch::new(0.7850, 0.1420, 82.00, 1.0000),
        },
        config: ThemeConfig::LIGHT,
    };

    /// Baseline `dark` palette (`33` verified `sRGB` in-gamut tokens).
    pub const DARK: Self = Self {
        canvas: ColorToken {
            name: "canvas",
            hex: "#150c13",
            argb_u32: 0xFF15_0C13,
            srgb_u8: SrgbU8::new(21, 12, 19, 255),
            rgba: Rgba::new(0.0836, 0.0461, 0.0759, 1.0000),
            display_p3: DisplayP3::new(0.0780, 0.0476, 0.0742, 1.0000),
            hsla: Hsla::new(0.8674, 0.2894, 0.0648, 1.0000),
            oklch: Oklch::new(0.1700, 0.0220, 334.00, 1.0000),
        },
        surface: ColorToken {
            name: "surface",
            hex: "#21151e",
            argb_u32: 0xFF21_151E,
            srgb_u8: SrgbU8::new(33, 21, 30, 255),
            rgba: Rgba::new(0.1281, 0.0811, 0.1183, 1.0000),
            display_p3: DisplayP3::new(0.1210, 0.0830, 0.1162, 1.0000),
            hsla: Hsla::new(0.8679, 0.2247, 0.1046, 1.0000),
            oklch: Oklch::new(0.2140, 0.0260, 334.00, 1.0000),
        },
        raised: ColorToken {
            name: "raised",
            hex: "#2c1e29",
            argb_u32: 0xFF2C_1E29,
            srgb_u8: SrgbU8::new(44, 30, 41, 255),
            rgba: Rgba::new(0.1706, 0.1176, 0.1594, 1.0000),
            display_p3: DisplayP3::new(0.1625, 0.1198, 0.1570, 1.0000),
            hsla: Hsla::new(0.8685, 0.1838, 0.1441, 1.0000),
            oklch: Oklch::new(0.2560, 0.0280, 334.00, 1.0000),
        },
        well: ColorToken {
            name: "well",
            hex: "#0e060c",
            argb_u32: 0xFF0E_060C,
            srgb_u8: SrgbU8::new(14, 6, 12, 255),
            rgba: Rgba::new(0.0537, 0.0237, 0.0473, 1.0000),
            display_p3: DisplayP3::new(0.0490, 0.0247, 0.0458, 1.0000),
            hsla: Hsla::new(0.8692, 0.3881, 0.0387, 1.0000),
            oklch: Oklch::new(0.1380, 0.0200, 334.00, 1.0000),
        },
        ink: ColorToken {
            name: "ink",
            hex: "#f7f2eb",
            argb_u32: 0xFFF7_F2EB,
            srgb_u8: SrgbU8::new(247, 242, 235, 255),
            rgba: Rgba::new(0.9670, 0.9473, 0.9225, 1.0000),
            display_p3: DisplayP3::new(0.9635, 0.9480, 0.9252, 1.0000),
            hsla: Hsla::new(0.0930, 0.4022, 0.9448, 1.0000),
            oklch: Oklch::new(0.9620, 0.0100, 74.00, 1.0000),
        },
        ink_2: ColorToken {
            name: "ink-2",
            hex: "#c6b7bc",
            argb_u32: 0xFFC6_B7BC,
            srgb_u8: SrgbU8::new(198, 183, 188, 255),
            rgba: Rgba::new(0.7764, 0.7187, 0.7382, 1.0000),
            display_p3: DisplayP3::new(0.7666, 0.7207, 0.7374, 1.0000),
            hsla: Hsla::new(0.9438, 0.1142, 0.7475, 1.0000),
            oklch: Oklch::new(0.7940, 0.0180, 355.00, 1.0000),
        },
        ink_3: ColorToken {
            name: "ink-3",
            hex: "#9e9096",
            argb_u32: 0xFF9E_9096,
            srgb_u8: SrgbU8::new(158, 144, 150, 255),
            rgba: Rgba::new(0.6198, 0.5659, 0.5869, 1.0000),
            display_p3: DisplayP3::new(0.6107, 0.5678, 0.5859, 1.0000),
            hsla: Hsla::new(0.9351, 0.0662, 0.5928, 1.0000),
            oklch: Oklch::new(0.6680, 0.0180, 352.00, 1.0000),
        },
        line_hair: ColorToken {
            name: "line-hair",
            hex: "#3a2d37",
            argb_u32: 0xFF3A_2D37,
            srgb_u8: SrgbU8::new(58, 45, 55, 255),
            rgba: Rgba::new(0.2286, 0.1751, 0.2142, 1.0000),
            display_p3: DisplayP3::new(0.2201, 0.1772, 0.2119, 1.0000),
            hsla: Hsla::new(0.8781, 0.1325, 0.2019, 1.0000),
            oklch: Oklch::new(0.3150, 0.0260, 336.00, 1.0000),
        },
        line_control: ColorToken {
            name: "line-control",
            hex: "#82717b",
            argb_u32: 0xFF82_717B,
            srgb_u8: SrgbU8::new(130, 113, 123, 255),
            rgba: Rgba::new(0.5107, 0.4432, 0.4826, 1.0000),
            display_p3: DisplayP3::new(0.4995, 0.4457, 0.4804, 1.0000),
            hsla: Hsla::new(0.9026, 0.0707, 0.4770, 1.0000),
            oklch: Oklch::new(0.5680, 0.0260, 342.00, 1.0000),
        },
        glacier: ColorToken {
            name: "glacier",
            hex: "#fa9073",
            argb_u32: 0xFFFA_9073,
            srgb_u8: SrgbU8::new(250, 144, 115, 255),
            rgba: Rgba::new(0.9800, 0.5648, 0.4526, 1.0000),
            display_p3: DisplayP3::new(0.9236, 0.5851, 0.4775, 1.0000),
            hsla: Hsla::new(0.0355, 0.9293, 0.7163, 1.0000),
            oklch: Oklch::new(0.7600, 0.1350, 36.00, 1.0000),
        },
        glacier_field: ColorToken {
            name: "glacier-field",
            hex: "#381e31",
            argb_u32: 0xFF38_1E31,
            srgb_u8: SrgbU8::new(56, 30, 49, 255),
            rgba: Rgba::new(0.2200, 0.1185, 0.1917, 1.0000),
            display_p3: DisplayP3::new(0.2059, 0.1233, 0.1880, 1.0000),
            hsla: Hsla::new(0.8798, 0.2999, 0.1693, 1.0000),
            oklch: Oklch::new(0.2780, 0.0500, 338.00, 1.0000),
        },
        on_glacier: ColorToken {
            name: "on-glacier",
            hex: "#fbf7f2",
            argb_u32: 0xFFFB_F7F2,
            srgb_u8: SrgbU8::new(251, 247, 242, 255),
            rgba: Rgba::new(0.9840, 0.9691, 0.9488, 1.0000),
            display_p3: DisplayP3::new(0.9814, 0.9696, 0.9509, 1.0000),
            hsla: Hsla::new(0.0962, 0.5245, 0.9664, 1.0000),
            oklch: Oklch::new(0.9780, 0.0080, 76.00, 1.0000),
        },
        signal_core: ColorToken {
            name: "signal-core",
            hex: "#66ddfc",
            argb_u32: 0xFF66_DDFC,
            srgb_u8: SrgbU8::new(102, 221, 252, 255),
            rgba: Rgba::new(0.3983, 0.8652, 0.9894, 1.0000),
            display_p3: DisplayP3::new(0.5232, 0.8547, 0.9745, 1.0000),
            hsla: Hsla::new(0.5350, 0.9652, 0.6938, 1.0000),
            oklch: Oklch::new(0.8400, 0.1150, 218.00, 1.0000),
        },
        signal_ink: ColorToken {
            name: "signal-ink",
            hex: "#71b4e2",
            argb_u32: 0xFF71_B4E2,
            srgb_u8: SrgbU8::new(113, 180, 226, 255),
            rgba: Rgba::new(0.4442, 0.7044, 0.8845, 1.0000),
            display_p3: DisplayP3::new(0.5034, 0.6977, 0.8677, 1.0000),
            hsla: Hsla::new(0.5682, 0.6558, 0.6644, 1.0000),
            oklch: Oklch::new(0.7420, 0.0950, 240.00, 1.0000),
        },
        signal_wash: ColorToken {
            name: "signal-wash",
            hex: "#0c2f3b",
            argb_u32: 0xFF0C_2F3B,
            srgb_u8: SrgbU8::new(12, 47, 59, 255),
            rgba: Rgba::new(0.0454, 0.1829, 0.2307, 1.0000),
            display_p3: DisplayP3::new(0.0852, 0.1800, 0.2257, 1.0000),
            hsla: Hsla::new(0.5430, 0.6708, 0.1381, 1.0000),
            oklch: Oklch::new(0.2850, 0.0450, 225.00, 1.0000),
        },
        lagoon_ink: ColorToken {
            name: "lagoon-ink",
            hex: "#5fcdb0",
            argb_u32: 0xFF5F_CDB0,
            srgb_u8: SrgbU8::new(95, 205, 176, 255),
            rgba: Rgba::new(0.3708, 0.8029, 0.6918, 1.0000),
            display_p3: DisplayP3::new(0.4860, 0.7932, 0.6967, 1.0000),
            hsla: Hsla::new(0.4572, 0.5229, 0.5868, 1.0000),
            oklch: Oklch::new(0.7750, 0.1100, 174.00, 1.0000),
        },
        lagoon_mark: ColorToken {
            name: "lagoon-mark",
            hex: "#47bda6",
            argb_u32: 0xFF47_BDA6,
            srgb_u8: SrgbU8::new(71, 189, 166, 255),
            rgba: Rgba::new(0.2802, 0.7396, 0.6513, 1.0000),
            display_p3: DisplayP3::new(0.4133, 0.7299, 0.6541, 1.0000),
            hsla: Hsla::new(0.4680, 0.4687, 0.5099, 1.0000),
            oklch: Oklch::new(0.7250, 0.1100, 178.00, 1.0000),
        },
        lagoon_wash: ColorToken {
            name: "lagoon-wash",
            hex: "#0a2d29",
            argb_u32: 0xFF0A_2D29,
            srgb_u8: SrgbU8::new(10, 45, 41, 255),
            rgba: Rgba::new(0.0409, 0.1774, 0.1624, 1.0000),
            display_p3: DisplayP3::new(0.0809, 0.1745, 0.1622, 1.0000),
            hsla: Hsla::new(0.4818, 0.6252, 0.1091, 1.0000),
            oklch: Oklch::new(0.2720, 0.0400, 185.00, 1.0000),
        },
        ember_ink: ColorToken {
            name: "ember-ink",
            hex: "#fea684",
            argb_u32: 0xFFFE_A684,
            srgb_u8: SrgbU8::new(254, 166, 132, 255),
            rgba: Rgba::new(0.9971, 0.6513, 0.5167, 1.0000),
            display_p3: DisplayP3::new(0.9476, 0.6667, 0.5409, 1.0000),
            hsla: Hsla::new(0.0467, 0.9881, 0.7569, 1.0000),
            oklch: Oklch::new(0.8050, 0.1150, 42.00, 1.0000),
        },
        ember_mark: ColorToken {
            name: "ember-mark",
            hex: "#f28360",
            argb_u32: 0xFFF2_8360,
            srgb_u8: SrgbU8::new(242, 131, 96, 255),
            rgba: Rgba::new(0.9482, 0.5120, 0.3765, 1.0000),
            display_p3: DisplayP3::new(0.8906, 0.5344, 0.4072, 1.0000),
            hsla: Hsla::new(0.0395, 0.8466, 0.6624, 1.0000),
            oklch: Oklch::new(0.7250, 0.1450, 38.00, 1.0000),
        },
        ember_wash: ColorToken {
            name: "ember-wash",
            hex: "#3b1e16",
            argb_u32: 0xFF3B_1E16,
            srgb_u8: SrgbU8::new(59, 30, 22, 255),
            rgba: Rgba::new(0.2310, 0.1169, 0.0860, 1.0000),
            display_p3: DisplayP3::new(0.2155, 0.1224, 0.0928, 1.0000),
            hsla: Hsla::new(0.0355, 0.4574, 0.1585, 1.0000),
            oklch: Oklch::new(0.2720, 0.0480, 36.00, 1.0000),
        },
        saffron_ink: ColorToken {
            name: "saffron-ink",
            hex: "#f6cc70",
            argb_u32: 0xFFF6_CC70,
            srgb_u8: SrgbU8::new(246, 204, 112, 255),
            rgba: Rgba::new(0.9638, 0.7982, 0.4400, 1.0000),
            display_p3: DisplayP3::new(0.9371, 0.8044, 0.4927, 1.0000),
            hsla: Hsla::new(0.1140, 0.8784, 0.7019, 1.0000),
            oklch: Oklch::new(0.8620, 0.1200, 85.00, 1.0000),
        },
        saffron_mark: ColorToken {
            name: "saffron-mark",
            hex: "#f2bb4c",
            argb_u32: 0xFFF2_BB4C,
            srgb_u8: SrgbU8::new(242, 187, 76, 255),
            rgba: Rgba::new(0.9480, 0.7332, 0.2978, 1.0000),
            display_p3: DisplayP3::new(0.9146, 0.7417, 0.3762, 1.0000),
            hsla: Hsla::new(0.1116, 0.8620, 0.6229, 1.0000),
            oklch: Oklch::new(0.8220, 0.1400, 82.00, 1.0000),
        },
        saffron_wash: ColorToken {
            name: "saffron-wash",
            hex: "#31250e",
            argb_u32: 0xFF31_250E,
            srgb_u8: SrgbU8::new(49, 37, 14, 255),
            rgba: Rgba::new(0.1928, 0.1436, 0.0566, 1.0000),
            display_p3: DisplayP3::new(0.1851, 0.1455, 0.0701, 1.0000),
            hsla: Hsla::new(0.1064, 0.5460, 0.1247, 1.0000),
            oklch: Oklch::new(0.2720, 0.0400, 80.00, 1.0000),
        },
        garnet_ink: ColorToken {
            name: "garnet-ink",
            hex: "#fc8f9e",
            argb_u32: 0xFFFC_8F9E,
            srgb_u8: SrgbU8::new(252, 143, 158, 255),
            rgba: Rgba::new(0.9878, 0.5609, 0.6186, 1.0000),
            display_p3: DisplayP3::new(0.9303, 0.5820, 0.6236, 1.0000),
            hsla: Hsla::new(0.9775, 0.9461, 0.7744, 1.0000),
            oklch: Oklch::new(0.7700, 0.1320, 12.00, 1.0000),
        },
        garnet_mark: ColorToken {
            name: "garnet-mark",
            hex: "#e7436d",
            argb_u32: 0xFFE7_436D,
            srgb_u8: SrgbU8::new(231, 67, 109, 255),
            rgba: Rgba::new(0.9044, 0.2637, 0.4279, 1.0000),
            display_p3: DisplayP3::new(0.8350, 0.3153, 0.4331, 1.0000),
            hsla: Hsla::new(0.9573, 0.7702, 0.5840, 1.0000),
            oklch: Oklch::new(0.6300, 0.2000, 10.00, 1.0000),
        },
        garnet_wash: ColorToken {
            name: "garnet-wash",
            hex: "#43151d",
            argb_u32: 0xFF43_151D,
            srgb_u8: SrgbU8::new(67, 21, 29, 255),
            rgba: Rgba::new(0.2635, 0.0813, 0.1151, 1.0000),
            display_p3: DisplayP3::new(0.2420, 0.0932, 0.1172, 1.0000),
            hsla: Hsla::new(0.9691, 0.5282, 0.1724, 1.0000),
            oklch: Oklch::new(0.2720, 0.0720, 12.00, 1.0000),
        },
        lilac_ink: ColorToken {
            name: "lilac-ink",
            hex: "#daabe9",
            argb_u32: 0xFFDA_ABE9,
            srgb_u8: SrgbU8::new(218, 171, 233, 255),
            rgba: Rgba::new(0.8558, 0.6696, 0.9141, 1.0000),
            display_p3: DisplayP3::new(0.8267, 0.6769, 0.8983, 1.0000),
            hsla: Hsla::new(0.7936, 0.5875, 0.7919, 1.0000),
            oklch: Oklch::new(0.8040, 0.1000, 318.00, 1.0000),
        },
        lilac_mark: ColorToken {
            name: "lilac-mark",
            hex: "#c68dd7",
            argb_u32: 0xFFC6_8DD7,
            srgb_u8: SrgbU8::new(198, 141, 215, 255),
            rgba: Rgba::new(0.7746, 0.5545, 0.8428, 1.0000),
            display_p3: DisplayP3::new(0.7416, 0.5636, 0.8251, 1.0000),
            hsla: Hsla::new(0.7939, 0.4784, 0.6987, 1.0000),
            oklch: Oklch::new(0.7250, 0.1200, 318.00, 1.0000),
        },
        lilac_wash: ColorToken {
            name: "lilac-wash",
            hex: "#311e37",
            argb_u32: 0xFF31_1E37,
            srgb_u8: SrgbU8::new(49, 30, 55, 255),
            rgba: Rgba::new(0.1938, 0.1186, 0.2170, 1.0000),
            display_p3: DisplayP3::new(0.1828, 0.1218, 0.2111, 1.0000),
            hsla: Hsla::new(0.7941, 0.2933, 0.1678, 1.0000),
            oklch: Oklch::new(0.2720, 0.0520, 318.00, 1.0000),
        },
        slate_mark: ColorToken {
            name: "slate-mark",
            hex: "#968390",
            argb_u32: 0xFF96_8390,
            srgb_u8: SrgbU8::new(150, 131, 144, 255),
            rgba: Rgba::new(0.5902, 0.5140, 0.5651, 1.0000),
            display_p3: DisplayP3::new(0.5776, 0.5168, 0.5621, 1.0000),
            hsla: Hsla::new(0.8882, 0.0850, 0.5521, 1.0000),
            oklch: Oklch::new(0.6320, 0.0300, 338.00, 1.0000),
        },
        cvd_gain_mark: ColorToken {
            name: "cvd-gain-mark",
            hex: "#229398",
            argb_u32: 0xFF22_9398,
            srgb_u8: SrgbU8::new(34, 147, 152, 255),
            rgba: Rgba::new(0.1326, 0.5746, 0.5962, 1.0000),
            display_p3: DisplayP3::new(0.2816, 0.5663, 0.5903, 1.0000),
            hsla: Hsla::new(0.5078, 0.6362, 0.3644, 1.0000),
            oklch: Oklch::new(0.6050, 0.0950, 200.00, 1.0000),
        },
        cvd_loss_mark: ColorToken {
            name: "cvd-loss-mark",
            hex: "#fec778",
            argb_u32: 0xFFFE_C778,
            srgb_u8: SrgbU8::new(254, 199, 120, 255),
            rgba: Rgba::new(0.9959, 0.7795, 0.4717, 1.0000),
            display_p3: DisplayP3::new(0.9621, 0.7880, 0.5169, 1.0000),
            hsla: Hsla::new(0.0979, 0.9844, 0.7338, 1.0000),
            oklch: Oklch::new(0.8620, 0.1150, 75.00, 1.0000),
        },
        signal_core_p3_boost: ColorToken {
            name: "signal-core-p3-boost",
            hex: "#66ddfc",
            argb_u32: 0xFF66_DDFC,
            srgb_u8: SrgbU8::new(102, 221, 252, 255),
            rgba: Rgba::new(0.3983, 0.8652, 0.9894, 1.0000),
            display_p3: DisplayP3::new(0.4926, 0.8591, 0.9900, 1.0000),
            hsla: Hsla::new(0.5350, 0.9652, 0.6938, 1.0000),
            oklch: Oklch::new(0.8400, 0.1250, 218.00, 1.0000),
        },
        action: ColorToken {
            name: "action",
            hex: "#f7f2eb",
            argb_u32: 0xFFF7_F2EB,
            srgb_u8: SrgbU8::new(247, 242, 235, 255),
            rgba: Rgba::new(0.9670, 0.9473, 0.9225, 1.0000),
            display_p3: DisplayP3::new(0.9635, 0.9480, 0.9252, 1.0000),
            hsla: Hsla::new(0.0930, 0.4022, 0.9448, 1.0000),
            oklch: Oklch::new(0.9620, 0.0100, 74.00, 1.0000),
        },
        on_action: ColorToken {
            name: "on-action",
            hex: "#150c13",
            argb_u32: 0xFF15_0C13,
            srgb_u8: SrgbU8::new(21, 12, 19, 255),
            rgba: Rgba::new(0.0836, 0.0461, 0.0759, 1.0000),
            display_p3: DisplayP3::new(0.0780, 0.0476, 0.0742, 1.0000),
            hsla: Hsla::new(0.8674, 0.2894, 0.0648, 1.0000),
            oklch: Oklch::new(0.1700, 0.0220, 334.00, 1.0000),
        },
        on_glacier_field: ColorToken {
            name: "on-glacier-field",
            hex: "#fbf7f2",
            argb_u32: 0xFFFB_F7F2,
            srgb_u8: SrgbU8::new(251, 247, 242, 255),
            rgba: Rgba::new(0.9840, 0.9691, 0.9488, 1.0000),
            display_p3: DisplayP3::new(0.9814, 0.9696, 0.9509, 1.0000),
            hsla: Hsla::new(0.0962, 0.5245, 0.9664, 1.0000),
            oklch: Oklch::new(0.9780, 0.0080, 76.00, 1.0000),
        },
        hcl_keyword: ColorToken {
            name: "hcl-keyword",
            hex: "#eccde2",
            argb_u32: 0xFFEC_CDE2,
            srgb_u8: SrgbU8::new(236, 205, 226, 255),
            rgba: Rgba::new(0.9265, 0.8026, 0.8859, 1.0000),
            display_p3: DisplayP3::new(0.9061, 0.8071, 0.8809, 1.0000),
            hsla: Hsla::new(0.8879, 0.4572, 0.8645, 1.0000),
            oklch: Oklch::new(0.8800, 0.0450, 338.00, 1.0000),
        },
        accent_system: ColorToken {
            name: "accent-system",
            hex: "#71b4e2",
            argb_u32: 0xFF71_B4E2,
            srgb_u8: SrgbU8::new(113, 180, 226, 255),
            rgba: Rgba::new(0.4442, 0.7044, 0.8845, 1.0000),
            display_p3: DisplayP3::new(0.5034, 0.6977, 0.8677, 1.0000),
            hsla: Hsla::new(0.5682, 0.6558, 0.6644, 1.0000),
            oklch: Oklch::new(0.7420, 0.0950, 240.00, 1.0000),
        },
        focus_line_wash: ColorToken {
            name: "focus-line-wash",
            hex: "#0c2f3b",
            argb_u32: 0xFF0C_2F3B,
            srgb_u8: SrgbU8::new(12, 47, 59, 255),
            rgba: Rgba::new(0.0454, 0.1829, 0.2307, 1.0000),
            display_p3: DisplayP3::new(0.0852, 0.1800, 0.2257, 1.0000),
            hsla: Hsla::new(0.5430, 0.6708, 0.1381, 1.0000),
            oklch: Oklch::new(0.2850, 0.0450, 225.00, 1.0000),
        },
        cta_fg: ColorToken {
            name: "cta-fg",
            hex: "#150c13",
            argb_u32: 0xFF15_0C13,
            srgb_u8: SrgbU8::new(21, 12, 19, 255),
            rgba: Rgba::new(0.0836, 0.0461, 0.0759, 1.0000),
            display_p3: DisplayP3::new(0.0780, 0.0476, 0.0742, 1.0000),
            hsla: Hsla::new(0.8674, 0.2894, 0.0648, 1.0000),
            oklch: Oklch::new(0.1700, 0.0220, 334.00, 1.0000),
        },
        on_signal: ColorToken {
            name: "on-signal",
            hex: "#0e060c",
            argb_u32: 0xFF0E_060C,
            srgb_u8: SrgbU8::new(14, 6, 12, 255),
            rgba: Rgba::new(0.0537, 0.0237, 0.0473, 1.0000),
            display_p3: DisplayP3::new(0.0490, 0.0247, 0.0458, 1.0000),
            hsla: Hsla::new(0.8692, 0.3881, 0.0387, 1.0000),
            oklch: Oklch::new(0.1380, 0.0200, 334.00, 1.0000),
        },
        ring_hair: ColorToken {
            name: "ring-hair",
            hex: "#f7f2eb",
            argb_u32: 0x1FF7_F2EB,
            srgb_u8: SrgbU8::new(247, 242, 235, 31),
            rgba: Rgba::new(0.9670, 0.9473, 0.9225, 0.1200),
            display_p3: DisplayP3::new(0.9635, 0.9480, 0.9252, 0.1200),
            hsla: Hsla::new(0.0930, 0.4022, 0.9448, 0.1200),
            oklch: Oklch::new(0.9620, 0.0100, 74.00, 0.1200),
        },
        dot_grid_ink: ColorToken {
            name: "dot-grid-ink",
            hex: "#f7f2eb",
            argb_u32: 0x13F7_F2EB,
            srgb_u8: SrgbU8::new(247, 242, 235, 19),
            rgba: Rgba::new(0.9670, 0.9473, 0.9225, 0.0750),
            display_p3: DisplayP3::new(0.9635, 0.9480, 0.9252, 0.0750),
            hsla: Hsla::new(0.0930, 0.4022, 0.9448, 0.0750),
            oklch: Oklch::new(0.9620, 0.0100, 74.00, 0.0750),
        },
        lane_tint_a: ColorToken {
            name: "lane-tint-a",
            hex: "#fa9073",
            argb_u32: 0x0EFA_9073,
            srgb_u8: SrgbU8::new(250, 144, 115, 14),
            rgba: Rgba::new(0.9800, 0.5648, 0.4526, 0.0550),
            display_p3: DisplayP3::new(0.9236, 0.5851, 0.4775, 0.0550),
            hsla: Hsla::new(0.0355, 0.9293, 0.7163, 0.0550),
            oklch: Oklch::new(0.7600, 0.1350, 36.00, 0.0550),
        },
        lane_tint_b: ColorToken {
            name: "lane-tint-b",
            hex: "#47bda6",
            argb_u32: 0x0C47_BDA6,
            srgb_u8: SrgbU8::new(71, 189, 166, 12),
            rgba: Rgba::new(0.2802, 0.7396, 0.6513, 0.0480),
            display_p3: DisplayP3::new(0.4133, 0.7299, 0.6541, 0.0480),
            hsla: Hsla::new(0.4680, 0.4687, 0.5099, 0.0480),
            oklch: Oklch::new(0.7250, 0.1100, 178.00, 0.0480),
        },
        ttl_fill_rest: ColorToken {
            name: "ttl-fill-rest",
            hex: "#fa9073",
            argb_u32: 0xFFFA_9073,
            srgb_u8: SrgbU8::new(250, 144, 115, 255),
            rgba: Rgba::new(0.9800, 0.5648, 0.4526, 1.0000),
            display_p3: DisplayP3::new(0.9236, 0.5851, 0.4775, 1.0000),
            hsla: Hsla::new(0.0355, 0.9293, 0.7163, 1.0000),
            oklch: Oklch::new(0.7600, 0.1350, 36.00, 1.0000),
        },
        ttl_fill_warn: ColorToken {
            name: "ttl-fill-warn",
            hex: "#f2bb4c",
            argb_u32: 0xFFF2_BB4C,
            srgb_u8: SrgbU8::new(242, 187, 76, 255),
            rgba: Rgba::new(0.9480, 0.7332, 0.2978, 1.0000),
            display_p3: DisplayP3::new(0.9146, 0.7417, 0.3762, 1.0000),
            hsla: Hsla::new(0.1116, 0.8620, 0.6229, 1.0000),
            oklch: Oklch::new(0.8220, 0.1400, 82.00, 1.0000),
        },
        ttl_fill_expired: ColorToken {
            name: "ttl-fill-expired",
            hex: "#e7436d",
            argb_u32: 0xFFE7_436D,
            srgb_u8: SrgbU8::new(231, 67, 109, 255),
            rgba: Rgba::new(0.9044, 0.2637, 0.4279, 1.0000),
            display_p3: DisplayP3::new(0.8350, 0.3153, 0.4331, 1.0000),
            hsla: Hsla::new(0.9573, 0.7702, 0.5840, 1.0000),
            oklch: Oklch::new(0.6300, 0.2000, 10.00, 1.0000),
        },
        caution_border: ColorToken {
            name: "caution-border",
            hex: "#f2bb4c",
            argb_u32: 0xFFF2_BB4C,
            srgb_u8: SrgbU8::new(242, 187, 76, 255),
            rgba: Rgba::new(0.9480, 0.7332, 0.2978, 1.0000),
            display_p3: DisplayP3::new(0.9146, 0.7417, 0.3762, 1.0000),
            hsla: Hsla::new(0.1116, 0.8620, 0.6229, 1.0000),
            oklch: Oklch::new(0.8220, 0.1400, 82.00, 1.0000),
        },
        config: ThemeConfig::DARK,
    };

    /// Resolves a [`GlacierPalette`] for the requested accessibility and appearance configuration.
    pub const fn resolve(config: ThemeConfig) -> Self {
        let mut p = match config.appearance {
            GlacierAppearance::Light => Self::LIGHT,
            GlacierAppearance::Dark => Self::DARK,
        };
        if matches!(config.contrast, ContrastPreference::More) {
            p.ink_3 = p.ink_2;
            p.line_hair = p.line_control;
            p.ring_hair = p.line_control;
        }
        if matches!(config.cvd, CvdPreference::Plus) {
            p.lagoon_mark = p.cvd_gain_mark;
            p.ember_mark = p.cvd_loss_mark;
            p.ink_3 = p.ink_2;
            p.line_hair = p.line_control;
            p.ttl_fill_rest = p.ink;
            p.ttl_fill_warn = p.ink;
            p.caution_border = p.saffron_ink;
        }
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

    /// Returns all 33 canonical semantic color tokens in specification order.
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
            ContrastPreference::More => 1.5,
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
    /// Interactive primary action fill (`glacier` Light, `ink` Dark).
    pub action: Hsla,
    /// Foreground over `action` (`on-glacier` Light, `canvas` Dark).
    pub on_action: Hsla,
    /// Explicit foreground over `glacier-field` (aliases `on-glacier`).
    pub on_glacier_field: Hsla,
    /// HCL syntax block/control keyword ink (`glacier` Light, `#eccde2` mauve Dark).
    pub hcl_keyword: Hsla,
    /// Native system accent color (`glacier` Light, `signal-ink` Dark).
    pub accent_system: Hsla,
    /// HCL editor deep-linked `focusLine` wash (`signal-wash`).
    pub focus_line_wash: Hsla,
    /// Primary CTA foreground (`on-glacier` Light, `canvas` Dark).
    pub cta_fg: Hsla,
    /// Foreground over `signal-core` (`ink` Light, `well` Dark).
    pub on_signal: Hsla,
    /// Perimeter hairline ring (`line-control` under high contrast).
    pub ring_hair: Hsla,
    /// TTL meter resting fill (`ink` under `CVD+`).
    pub ttl_fill_rest: Hsla,
    /// TTL meter warning fill (`<= 20s`; `ink` under `CVD+`).
    pub ttl_fill_warn: Hsla,
    /// TTL meter expired fill (Garnet).
    pub ttl_fill_expired: Hsla,
    /// Caution band border (`saffron-ink` under `CVD+`).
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
            action: p.action.hsla,
            on_action: p.on_action.hsla,
            on_glacier_field: p.on_glacier_field.hsla,
            hcl_keyword: p.hcl_keyword.hsla,
            accent_system: p.accent_system.hsla,
            focus_line_wash: p.focus_line_wash.hsla,
            cta_fg: p.cta_fg.hsla,
            on_signal: p.on_signal.hsla,
            ring_hair: p.ring_hair.hsla,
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
