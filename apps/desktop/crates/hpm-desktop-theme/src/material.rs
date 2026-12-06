//! Two-Layer Material Boundary and accessibility opacity collapse (`SPEC-16 §3`).
//!
//! Enforces the strict split between:
//! - **Layer A — Functional Chrome** (sidebar, unified toolbar, inspector shell, command palette,
//!   system tray popover): Linux Wayland compositor blur (`sigma = 14px`, `canvas @ 88%`) or
//!   Windows 11 DWM Mica Alt / Acrylic.
//! - **Layer B — Editorial Financial Data** (Review Desk, Sign Rail, Hazard Slab, Firn & Ice
//!   Comparator, Rail Map canvas, Strata, Fleet, History, HCL Score editor): **100% opaque**.
//!
//! Whenever `reduce_transparency || high_contrast || cvd_plus || !compositor_supports_blur`,
//! Layer A deterministically collapses to 100% opaque `surface` / `well`.

use crate::glacier_theme::{GlacierPalette, MaterialTokens};

/// Desktop OS backdrop hint for Layer A functional chrome surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DesktopBackdrop {
    /// Linux Wayland `ext-background-effect-v1` / KDE blur (`sigma = 14px`) over `canvas @ 88%`.
    LinuxCompositorBlur {
        /// Blur kernel sigma in logical pixels (`14` sidebar, `16` overlay).
        sigma_px: u8,
        /// Chrome fill opacity in integer percent (`88` sidebar, `92` overlay).
        alpha_pct: u8,
    },
    /// Windows 11 DWM `DWMSBT_TABBEDWINDOW` (`Mica Alt`) for main window & sidebar.
    WindowsMicaAlt,
    /// Windows 11 DWM `DWMSBT_TRANSIENTWINDOW` (`Acrylic`) for escaping overlays (`Ctrl+K`, popovers).
    WindowsAcrylic,
    /// 100% opaque solid surface fallback (forced by High Contrast, `CVD+`, Reduce Transparency,
    /// headless snapshot mode, or compositors without blur support).
    OpaqueSolid,
}

/// Elevation tier from `SPEC-16 §3.3` (`e0`–`e3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ElevationTier {
    /// `e0`: Flat open editorial section bounded strictly by a `1px` top hairline (`radius = 0`).
    E0Editorial,
    /// `e1`: Seated focal surface — **max ONE per view** (Sign Rail / Inspector card, `12px` radius).
    E1FocalCard,
    /// `e2`: Floating interactive control (selected Rail Map node, sticky bar).
    E2Floating,
    /// `e3`: Escaping overlay (`Ctrl+K` Command Palette, Tray popover, Provenance popover).
    E3Overlay,
}

/// Target desktop platform flavor used to derive OS-native backdrop attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DesktopPlatform {
    /// Linux Wayland / X11 workstation.
    Linux,
    /// Windows 10 / 11 workstation.
    Windows,
    /// Other Unix-like / headless target.
    Other,
}

impl DesktopPlatform {
    /// Detect the compile-time target desktop platform.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Self::Other
        }
    }
}

/// Resolved desktop material specification derived from generated [`MaterialTokens`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DesktopMaterialSpec {
    /// Canonical generated material constants from `tokens.native.json`.
    pub tokens: MaterialTokens,
    /// True whenever Layer A translucency has collapsed to 100% opaque fills.
    pub opaque_chrome: bool,
    /// Primary window / sidebar backdrop hint.
    pub sidebar_backdrop: DesktopBackdrop,
    /// Floating overlay / Command Palette backdrop hint.
    pub overlay_backdrop: DesktopBackdrop,
    /// Effective alpha (`0.0..=1.0`) applied strictly to Layer A sidebar chrome.
    pub sidebar_alpha: f32,
    /// Effective alpha (`0.0..=1.0`) applied strictly to Layer A overlay chrome.
    pub overlay_alpha: f32,
    /// Editorial Layer B alpha — always strictly `1.0`.
    pub data_layer_alpha: f32,
    /// Whether decorative contour artwork MUST be omitted.
    pub omit_decorative_artwork: bool,
}

impl DesktopMaterialSpec {
    /// Resolve desktop material behavior from a [`GlacierPalette`] and host capability flag.
    #[must_use]
    pub const fn resolve(
        palette: &GlacierPalette,
        platform: DesktopPlatform,
        compositor_supports_blur: bool,
    ) -> Self {
        let tokens = palette.materials();
        let opaque_chrome = tokens.opaque_chrome || !compositor_supports_blur;
        let (sidebar_backdrop, overlay_backdrop, sidebar_alpha, overlay_alpha) = if opaque_chrome {
            (
                DesktopBackdrop::OpaqueSolid,
                DesktopBackdrop::OpaqueSolid,
                1.0,
                1.0,
            )
        } else {
            match platform {
                DesktopPlatform::Linux => (
                    DesktopBackdrop::LinuxCompositorBlur {
                        sigma_px: 14,
                        alpha_pct: 88,
                    },
                    DesktopBackdrop::LinuxCompositorBlur {
                        sigma_px: 16,
                        alpha_pct: 92,
                    },
                    tokens.linux_canvas_alpha,
                    0.92,
                ),
                DesktopPlatform::Windows => (
                    DesktopBackdrop::WindowsMicaAlt,
                    DesktopBackdrop::WindowsAcrylic,
                    0.90,
                    0.92,
                ),
                DesktopPlatform::Other => (
                    DesktopBackdrop::OpaqueSolid,
                    DesktopBackdrop::OpaqueSolid,
                    1.0,
                    1.0,
                ),
            }
        };

        Self {
            tokens,
            opaque_chrome,
            sidebar_backdrop,
            overlay_backdrop,
            sidebar_alpha,
            overlay_alpha,
            data_layer_alpha: 1.0,
            omit_decorative_artwork: palette.is_high_contrast() || palette.is_cvd_plus(),
        }
    }

    /// Corner radius in logical pixels for a given [`ElevationTier`] (`SPEC-16 §3.3`).
    #[must_use]
    pub const fn radius_px(tier: ElevationTier) -> f32 {
        match tier {
            ElevationTier::E0Editorial => crate::glacier_theme::radius::SHEET,
            ElevationTier::E1FocalCard | ElevationTier::E2Floating => {
                crate::glacier_theme::radius::CARD
            }
            ElevationTier::E3Overlay => crate::glacier_theme::radius::PANEL,
        }
    }
}
