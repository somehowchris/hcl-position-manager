//! Embedded offline Glacier Ledger `ui-v3` panoramic horizon artwork (`ADR-001`, zero CDN fetch).
//!
//! Derived from `apps/web/public/art/review-contour-field.webp` (Light) and
//! `apps/web/public/art/review-contour-field-dark.webp` (Dark), cropped to the concentric
//! monolith horizon vista with smooth top/bottom vertical alpha masks so the artwork melts
//! seamlessly from `glacier-field` above into `canvas` below.
//!
//! Callers MUST omit these decorative assets when `theme.materials.omit_decorative_artwork`
//! is true (`ContrastPreference::More` or `CvdPreference::Plus`, `SPEC-16 §3`).

/// Embedded Light-scheme stippled concentric monolith horizon PNG (`1376x480`, RGBA pre-masked).
pub const REVIEW_CONTOUR_FIELD_LIGHT_PNG: &[u8] = include_bytes!("assets/review-contour-field.png");

/// Embedded Dark-scheme stippled concentric monolith horizon PNG (`1376x510`, RGBA pre-masked).
pub const REVIEW_CONTOUR_FIELD_DARK_PNG: &[u8] =
    include_bytes!("assets/review-contour-field-dark.png");

/// Natural width of both embedded panoramic horizon assets in pixels.
pub const REVIEW_CONTOUR_WIDTH_PX: u32 = 1_376;

/// Natural height of the Light embedded panoramic horizon asset in pixels.
pub const REVIEW_CONTOUR_LIGHT_HEIGHT_PX: u32 = 480;

/// Natural height of the Dark embedded panoramic horizon asset in pixels.
pub const REVIEW_CONTOUR_DARK_HEIGHT_PX: u32 = 510;
