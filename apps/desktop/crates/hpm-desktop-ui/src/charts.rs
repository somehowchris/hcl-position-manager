//! `120 Hz` Glacier Ledger financial visualizations rendered natively on `iced::widget::canvas`
//! (`SPEC-16 §5.3`, Fable 5.2 upgrades F2 & F6):
//! - **3-Segment Fixed-Zero Strata Return Microbar** (costs `▓` | earned `█` | hollow
//!   incentives `░`, omitting sub-`2px` slivers!)
//! - **History Equity Curve + aligned `bps` Exit-Gap Strip** (NEVER dual y-axis! Honest
//!   **No-Interpolation Gap Rule** breaks both curves cleanly at `Unpriced` checkpoints)
//! - **Open Unboxed Fleet Exit Friction Scatter** (`ui-v3/fleet-1440.png` parity: dashed
//!   `250 bps default cap` line, shape-coded `●` Nominal / `△` Caution / `◆` Critical markers,
//!   direct outlier labels, zero outer card box!)
//! - **Cross-Chain Saga `PearlChain`** (`Wave 0 -> Transit -> Finality -> Wave 1 -> Settled`).
//!
//! All coordinates arrive as integer basis points / scaled integers (zero monetary floats!).

use std::cell::Cell;
use std::collections::HashSet;
use std::sync::Arc;

use hpm_desktop_theme::{
    ContrastPreference, CvdPreference, DesktopTheme, GlacierAppearance, GlacierPalette,
    ThemeConfig, TransparencyPreference,
};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, LineDash, Path, Stroke, Text};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::color::{font_mono, font_sans, font_sans_medium, to_iced};

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
const fn mix_u64(state: u64, word: u64) -> u64 {
    (state.rotate_left(5) ^ word).wrapping_mul(FX_K)
}

#[inline]
fn mix_u32_pair(state: u64, lo: u32, hi: u32) -> u64 {
    mix_u64(state, u64::from(lo) | (u64::from(hi) << 32))
}

#[inline]
fn mix_bytes(mut state: u64, bytes: &[u8]) -> u64 {
    let (chunks, tail) = bytes.as_chunks::<8>();
    for chunk in chunks {
        state = mix_u64(state, u64::from_le_bytes(*chunk));
    }
    if !tail.is_empty() {
        let mut rem = 0u64;
        for (idx, &byte) in tail.iter().enumerate() {
            let shift = u32::try_from(idx.saturating_mul(8)).unwrap_or(0);
            rem |= u64::from(byte) << shift;
        }
        state = mix_u64(state, rem);
    }
    mix_u64(state, u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

#[inline]
const fn theme_config_bits(cfg: ThemeConfig) -> u64 {
    let b0: u64 = match cfg.appearance {
        GlacierAppearance::Dark => 1,
        _ => 0,
    };
    let b1: u64 = match cfg.contrast {
        ContrastPreference::More => 2,
        _ => 0,
    };
    let b2: u64 = match cfg.cvd {
        CvdPreference::Plus => 4,
        _ => 0,
    };
    let b3: u64 = match cfg.transparency {
        TransparencyPreference::Reduce => 8,
        _ => 0,
    };
    b0 | b1 | b2 | b3
}

#[inline]
fn push_u32_dec(out: &mut String, mut val: u32) {
    let mut buf = [0u8; 10];
    let mut pos = buf.len();
    loop {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(u8::try_from(val % 10).unwrap_or(0));
        }
        val /= 10;
        if val == 0 {
            break;
        }
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(s) = core::str::from_utf8(slice)
    {
        out.push_str(s);
    }
}

#[inline]
fn format_u32_string(val: u32) -> String {
    let mut out = String::with_capacity(10);
    push_u32_dec(&mut out, val);
    out
}

#[inline]
fn format_u32_bps(val: u32) -> String {
    let mut out = String::with_capacity(14);
    push_u32_dec(&mut out, val);
    out.push_str(" bps");
    out
}

#[inline]
fn format_outlier_caption(label: &str, gap_bps: u32) -> String {
    let mut out = String::with_capacity(label.len().saturating_add(18));
    out.push_str(label);
    out.push_str(" · ");
    push_u32_dec(&mut out, gap_bps);
    out.push_str(" bps");
    out
}

#[derive(Default)]
struct CachedCanvasState {
    cache: canvas::Cache,
    last_key: Cell<Option<u64>>,
}

impl CachedCanvasState {
    fn draw_cached(
        &self,
        key: u64,
        renderer: &Renderer,
        size: Size,
        draw_fn: impl FnOnce(&mut Frame),
    ) -> Geometry {
        if self.last_key.get() != Some(key) {
            self.cache.clear();
            self.last_key.set(Some(key));
        }
        self.cache.draw(renderer, size, draw_fn)
    }
}

#[derive(Clone, Copy)]
struct StrataMicrobarColors {
    palette_key: u64,
    line_hair: Color,
    ember_wash: Color,
    ember_mark: Color,
    ember_ink: Color,
    lagoon_mark: Color,
    canvas: Color,
    lilac_ink: Color,
    ink: Color,
}

impl StrataMicrobarColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = mix_u64(0x9e37_79b9_7f4a_7c15, theme_config_bits(p.config));
        h = mix_u32_pair(h, p.line_hair.argb_u32, p.ember_wash.argb_u32);
        h = mix_u32_pair(h, p.ember_mark.argb_u32, p.ember_ink.argb_u32);
        h = mix_u32_pair(h, p.lagoon_mark.argb_u32, p.canvas.argb_u32);
        h = mix_u32_pair(h, p.lilac_ink.argb_u32, p.ink.argb_u32);
        Self {
            palette_key: h,
            line_hair: to_iced(p.line_hair),
            ember_wash: to_iced(p.ember_wash),
            ember_mark: to_iced(p.ember_mark),
            ember_ink: to_iced(p.ember_ink),
            lagoon_mark: to_iced(p.lagoon_mark),
            canvas: to_iced(p.canvas),
            lilac_ink: to_iced(p.lilac_ink),
            ink: to_iced(p.ink),
        }
    }
}

#[derive(Clone, Copy)]
struct EquityCurveColors {
    palette_key: u64,
    canvas: Color,
    well: Color,
    line_hair: Color,
    ink_2: Color,
    ink_3: Color,
    lagoon_mark: Color,
    signal_core: Color,
    signal_ink: Color,
}

impl EquityCurveColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = mix_u64(0x517c_c1b7_2722_0a95, theme_config_bits(p.config));
        h = mix_u32_pair(h, p.canvas.argb_u32, p.well.argb_u32);
        h = mix_u32_pair(h, p.line_hair.argb_u32, p.ink_2.argb_u32);
        h = mix_u32_pair(h, p.ink_3.argb_u32, p.lagoon_mark.argb_u32);
        h = mix_u32_pair(h, p.signal_core.argb_u32, p.signal_ink.argb_u32);
        Self {
            palette_key: h,
            canvas: to_iced(p.canvas),
            well: to_iced(p.well),
            line_hair: to_iced(p.line_hair),
            ink_2: to_iced(p.ink_2),
            ink_3: to_iced(p.ink_3),
            lagoon_mark: to_iced(p.lagoon_mark),
            signal_core: to_iced(p.signal_core),
            signal_ink: to_iced(p.signal_ink),
        }
    }
}

#[derive(Clone, Copy)]
struct ExitGapStripColors {
    palette_key: u64,
    well: Color,
    line_hair: Color,
    ink_3: Color,
    ember_mark: Color,
    slate_mark: Color,
}

impl ExitGapStripColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = mix_u64(0x2545_f491_4f6c_dd1d, theme_config_bits(p.config));
        h = mix_u32_pair(h, p.well.argb_u32, p.line_hair.argb_u32);
        h = mix_u32_pair(h, p.ink_3.argb_u32, p.ember_mark.argb_u32);
        h = mix_u64(h, u64::from(p.slate_mark.argb_u32));
        Self {
            palette_key: h,
            well: to_iced(p.well),
            line_hair: to_iced(p.line_hair),
            ink_3: to_iced(p.ink_3),
            ember_mark: to_iced(p.ember_mark),
            slate_mark: to_iced(p.slate_mark),
        }
    }
}

#[derive(Clone, Copy)]
struct PearlChainColors {
    palette_key: u64,
    surface: Color,
    ink: Color,
    ink_2: Color,
    line_hair: Color,
    line_control: Color,
    lagoon_mark: Color,
    lagoon_ink: Color,
    signal_core: Color,
    signal_ink: Color,
    saffron_mark: Color,
    saffron_ink: Color,
}

impl PearlChainColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = mix_u64(0x94d0_49bb_1331_11eb, theme_config_bits(p.config));
        h = mix_u32_pair(h, p.surface.argb_u32, p.ink.argb_u32);
        h = mix_u32_pair(h, p.ink_2.argb_u32, p.line_hair.argb_u32);
        h = mix_u32_pair(h, p.line_control.argb_u32, p.lagoon_mark.argb_u32);
        h = mix_u32_pair(h, p.lagoon_ink.argb_u32, p.signal_core.argb_u32);
        h = mix_u32_pair(h, p.signal_ink.argb_u32, p.saffron_mark.argb_u32);
        h = mix_u64(h, u64::from(p.saffron_ink.argb_u32));
        Self {
            palette_key: h,
            surface: to_iced(p.surface),
            ink: to_iced(p.ink),
            ink_2: to_iced(p.ink_2),
            line_hair: to_iced(p.line_hair),
            line_control: to_iced(p.line_control),
            lagoon_mark: to_iced(p.lagoon_mark),
            lagoon_ink: to_iced(p.lagoon_ink),
            signal_core: to_iced(p.signal_core),
            signal_ink: to_iced(p.signal_ink),
            saffron_mark: to_iced(p.saffron_mark),
            saffron_ink: to_iced(p.saffron_ink),
        }
    }
}

#[derive(Clone, Copy)]
struct GapMapColors {
    palette_key: u64,
    canvas: Color,
    line_hair: Color,
    ink: Color,
    ink_3: Color,
    lagoon_mark: Color,
    saffron_ink: Color,
    garnet_mark: Color,
    signal_ink: Color,
}

impl GapMapColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = mix_u64(0xbf58_476d_1ce4_e5b9, theme_config_bits(p.config));
        h = mix_u32_pair(h, p.canvas.argb_u32, p.line_hair.argb_u32);
        h = mix_u32_pair(h, p.ink.argb_u32, p.ink_3.argb_u32);
        h = mix_u32_pair(h, p.lagoon_mark.argb_u32, p.saffron_ink.argb_u32);
        h = mix_u32_pair(h, p.garnet_mark.argb_u32, p.signal_ink.argb_u32);
        Self {
            palette_key: h,
            canvas: to_iced(p.canvas),
            line_hair: to_iced(p.line_hair),
            ink: to_iced(p.ink),
            ink_3: to_iced(p.ink_3),
            lagoon_mark: to_iced(p.lagoon_mark),
            saffron_ink: to_iced(p.saffron_ink),
            garnet_mark: to_iced(p.garnet_mark),
            signal_ink: to_iced(p.signal_ink),
        }
    }
}

fn f32_to_usize_floor(val: f32) -> usize {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let bits = val.to_bits();
    let exp_raw = (bits >> 23) & 0xFF;
    let Some(unbiased) = exp_raw.checked_sub(127) else {
        return 0;
    };
    let mantissa = (bits & 0x007F_FFFF) | 0x0080_0000;
    let raw_u32 = if unbiased <= 23 {
        mantissa >> (23 - unbiased)
    } else if unbiased < 31 {
        mantissa << (unbiased - 23)
    } else {
        u32::MAX
    };
    usize::try_from(raw_u32).unwrap_or(usize::MAX)
}

/// Minimum visible width in logical pixels for a microbar segment (`< 2px` slivers omitted, F6).
pub const MICROBAR_MIN_SLIVER_PX: f32 = 2.0;

/// 3-segment fixed-zero Strata return microbar input (integer `0..=10_000` bps, F6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrataMicrobarData {
    /// Costs / debt / exit friction rendered left of fixed zero (`▓` hatched `ember-mark`).
    pub cost_bps: u32,
    /// Native earned yield & realized fees right of fixed zero (`█` solid `lagoon-mark`).
    pub earned_bps: u32,
    /// Protocol incentive emissions right of earned (`░` hollow outlined `lilac-mark`).
    pub incentive_bps: u32,
}

/// Backward-compatible alias helper input mapping into [`StrataMicrobarData`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompositionBarData {
    /// Principal share (retained for compatibility; 3-segment microbar focuses on return quality).
    pub principal_bps: u32,
    /// Native yield + swap fees share right of zero (`lagoon-mark` / `cvd-gain-mark`).
    pub yield_bps: u32,
    /// Incentive emissions right of zero (`lilac-mark` hollow `░`).
    pub incentives_bps: u32,
    /// Debt / fees / exit cost left of zero (`ember-mark` / `cvd-loss-mark` hatch `▓`).
    pub debt_bps: u32,
}

impl From<CompositionBarData> for StrataMicrobarData {
    fn from(c: CompositionBarData) -> Self {
        Self {
            cost_bps: c.debt_bps,
            earned_bps: c.yield_bps,
            incentive_bps: c.incentives_bps,
        }
    }
}

/// Compute fixed-zero Strata microbar pixel widths against an explicit `shared_scale_bps`.
///
/// Returns `(zero_x, cost_px, earned_px, incentive_px)`, omitting slivers `< 2.0px`.
#[must_use]
pub fn compute_strata_microbar_px_scaled(
    data: StrataMicrobarData,
    width_px: f32,
    shared_scale_bps: u32,
) -> (f32, f32, f32, f32) {
    let w = width_px.max(48.0);
    let zero_x = w * 0.30;
    let left_max = (zero_x - 2.0).max(1.0);
    let right_max = (w - zero_x - 2.0).max(1.0);
    let denom = u64::from(shared_scale_bps.max(1));

    let scale_side = |bps: u32, avail: f32, cap: f32| -> f32 {
        if bps == 0 || cap < MICROBAR_MIN_SLIVER_PX {
            return 0.0;
        }
        let ratio_bps = u64::from(bps).saturating_mul(10_000) / denom;
        let raw =
            avail * (f32::from(u16::try_from(ratio_bps.min(10_000)).unwrap_or(10_000)) / 10_000.0);
        let clamped = raw.min(cap);
        if clamped < MICROBAR_MIN_SLIVER_PX {
            0.0
        } else {
            clamped
        }
    };

    let cost_px = scale_side(data.cost_bps, left_max, left_max);
    // Use ONE unified pixels-per-bps coefficient (`left_max / shared_scale_bps`) across both cost
    // and return sides so 100 bps left of zero has identical pixel width to 100 bps right of zero (`P2-07`).
    let earned_px = scale_side(data.earned_bps, left_max, right_max);
    let rem_right = (right_max - earned_px).max(0.0);
    let incentive_px = scale_side(data.incentive_bps, left_max, rem_right);
    (zero_x, cost_px, earned_px, incentive_px)
}

/// Compute fixed-zero Strata microbar pixel widths using a per-bar scale floor of `2_500` bps.
///
/// Returns `(zero_x, cost_px, earned_px, incentive_px)`, omitting slivers `< 2.0px`.
#[must_use]
pub fn compute_strata_microbar_px(data: StrataMicrobarData, width_px: f32) -> (f32, f32, f32, f32) {
    let max_scale = data
        .cost_bps
        .max(data.earned_bps.saturating_add(data.incentive_bps))
        .max(2_500);
    compute_strata_microbar_px_scaled(data, width_px, max_scale)
}

/// Render a crisp **3-segment fixed-zero Strata return microbar** (`costs | earned | incentives`)
/// against a per-bar default scale, omitting slivers `< 2px` (Fable 5.2 F6).
#[must_use]
pub fn strata_microbar<'a, Message: 'a>(
    data: StrataMicrobarData,
    theme: &DesktopTheme,
    width_px: f32,
) -> Element<'a, Message> {
    Canvas::new(StrataMicrobarProgram {
        data,
        shared_scale_bps: None,
        colors: StrataMicrobarColors::from_palette(&theme.palette),
    })
    .width(Length::Fixed(width_px))
    .height(Length::Fixed(18.0))
    .into()
}

/// Render a 3-segment fixed-zero Strata return microbar on a shared basis.
///
/// Scales costs, earned yield, and protocol incentives against `shared_scale_bps` across sibling layers.
#[must_use]
pub fn strata_microbar_scaled<'a, Message: 'a>(
    data: StrataMicrobarData,
    shared_scale_bps: u32,
    theme: &DesktopTheme,
    width_px: f32,
) -> Element<'a, Message> {
    Canvas::new(StrataMicrobarProgram {
        data,
        shared_scale_bps: Some(shared_scale_bps.max(1)),
        colors: StrataMicrobarColors::from_palette(&theme.palette),
    })
    .width(Length::Fixed(width_px))
    .height(Length::Fixed(18.0))
    .into()
}

/// Render a zero-centered 3-segment Strata return microbar from [`CompositionBarData`].
#[must_use]
pub fn composition_bar<'a, Message: 'a>(
    data: CompositionBarData,
    theme: &DesktopTheme,
    width_px: f32,
) -> Element<'a, Message> {
    strata_microbar(StrataMicrobarData::from(data), theme, width_px)
}

#[derive(Clone, Copy)]
struct StrataMicrobarProgram {
    data: StrataMicrobarData,
    shared_scale_bps: Option<u32>,
    colors: StrataMicrobarColors,
}

impl StrataMicrobarProgram {
    #[inline]
    fn cache_key(&self) -> u64 {
        let mut h = mix_u32_pair(
            self.colors.palette_key,
            self.data.cost_bps,
            self.data.earned_bps,
        );
        let scale_word = self
            .shared_scale_bps
            .map_or(0u64, |s| (1u64 << 32) | u64::from(s));
        h = mix_u64(h, u64::from(self.data.incentive_bps));
        mix_u64(h, scale_word)
    }
}

impl<Message> canvas::Program<Message> for StrataMicrobarProgram {
    type State = CachedCanvasState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key();

        vec![state.draw_cached(key, renderer, bounds.size(), |frame| {
            let c = self.colors;
            let w = bounds.width.max(48.0);
            let h = bounds.height.max(12.0);
            let bar_y = 4.0;
            let bar_h = (h - 8.0).max(6.0);
            let (zero_x, cost_px, earned_px, incentive_px) = self.shared_scale_bps.map_or_else(
                || compute_strata_microbar_px(self.data, w),
                |scale| compute_strata_microbar_px_scaled(self.data, w, scale),
            );

            // Quiet recessed baseline rule (open editorial, zero heavy box)
            frame.fill_rectangle(
                Point::new(0.0, bar_y + bar_h * 0.5 - 0.5),
                Size::new(w, 1.0),
                c.line_hair,
            );

            // Segment 1: Costs left of zero (`▓` cross-hatched ember-mark, omitted if < 2px)
            if cost_px >= MICROBAR_MIN_SLIVER_PX {
                let x0 = zero_x - cost_px;
                frame.fill_rectangle(
                    Point::new(x0, bar_y),
                    Size::new(cost_px, bar_h),
                    c.ember_wash,
                );
                let hatch_path = Path::new(|b| {
                    let mut hx = x0 - bar_h;
                    while hx < zero_x + bar_h {
                        let lx0 = hx.max(x0);
                        let ly0 = bar_y + (lx0 - hx);
                        let lx1 = (hx + bar_h).min(zero_x);
                        let ly1 = bar_y + (lx1 - hx);
                        if lx1 > lx0 {
                            b.move_to(Point::new(lx0, ly0));
                            b.line_to(Point::new(lx1, ly1));
                        }
                        hx += 3.5;
                    }
                });
                frame.stroke(
                    &hatch_path,
                    Stroke::default().with_color(c.ember_mark).with_width(1.3),
                );
                frame.stroke(
                    &Path::rectangle(Point::new(x0, bar_y), Size::new(cost_px, bar_h)),
                    Stroke::default().with_color(c.ember_ink).with_width(0.9),
                );
            }

            // Segment 2: Earned native yield right of zero (`█` solid lagoon-mark, omitted if < 2px)
            let mut cx = zero_x;
            if earned_px >= MICROBAR_MIN_SLIVER_PX {
                frame.fill_rectangle(
                    Point::new(cx, bar_y),
                    Size::new(earned_px, bar_h),
                    c.lagoon_mark,
                );
                cx += earned_px;
            }

            // Segment 3: Hollow incentives right of earned (`░` hollow lilac outline + batched stipple)
            if incentive_px >= MICROBAR_MIN_SLIVER_PX {
                frame.fill_rectangle(
                    Point::new(cx, bar_y),
                    Size::new(incentive_px, bar_h),
                    c.canvas,
                );
                let dot_c = c.lilac_ink.scale_alpha(0.75);
                let dots_path = Path::new(|b| {
                    let mut dx = cx + 2.5;
                    while dx < cx + incentive_px - 1.5 {
                        b.circle(Point::new(dx, bar_y + bar_h * 0.5), 0.9);
                        dx += 4.0;
                    }
                });
                frame.fill(&dots_path, dot_c);
                frame.stroke(
                    &Path::rectangle(
                        Point::new(cx + 0.5, bar_y + 0.5),
                        Size::new((incentive_px - 1.0).max(0.5), bar_h - 1.0),
                    ),
                    Stroke::default().with_color(c.lilac_ink).with_width(1.1),
                );
            }

            // Fixed zero-origin hairline tick
            frame.stroke(
                &Path::line(Point::new(zero_x, 1.0), Point::new(zero_x, h - 1.0)),
                Stroke::default().with_color(c.ink).with_width(1.4),
            );
        })]
    }
}

/// Single checkpoint on the History Equity Curve (`None` = honest `Unpriced` gap break!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryChartPoint {
    /// Short axis date/block label (`"Nov 21"`).
    pub label: String,
    /// Optional scaled accounting mark (`0..=10_000` normalized index; `None` breaks line!).
    pub mark_scaled: Option<u32>,
    /// Optional scaled realizable exit (`0..=10_000`; `None` breaks line!).
    pub realizable_scaled: Option<u32>,
    /// Optional integer exit gap in `bps` (`None` leaves blank column in aligned strip!).
    pub gap_bps: Option<u32>,
    /// True if operator pinned this checkpoint.
    pub pinned: bool,
}

/// Shared left gutter width aligning the History Equity Curve Y-axis with the Exit-Gap Strip below.
const HISTORY_PAD_L: f32 = 76.0;

/// Formatted Y-axis domain labels for the History Equity Curve (real base-currency units such as
/// `USDC`, keeping the top, middle, and bottom gridlines grounded in actual portfolio values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquityYAxisLabels {
    /// Top gridline label (e.g., `"432k USDC"`).
    pub max_label: String,
    /// Middle gridline label (e.g., `"424k"`).
    pub mid_label: String,
    /// Bottom gridline label (e.g., `"415k"`).
    pub min_label: String,
}

/// Pre-hashed, `Arc`-shareable History chart series for aligned canvases.
///
/// Shared across both the top Equity Curve and the aligned Exit-Gap Strip canvases so `120 Hz`
/// scrolling and hovering perform `O(1)` cloning and `O(1)` `canvas::Cache` key checks instead
/// of re-allocating and re-hashing `N` checkpoints per frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedHistorySeries {
    points: Vec<HistoryChartPoint>,
    equity_data_hash: u64,
    gaps_data_hash: u64,
    max_gap_bps: u32,
    has_any_gap: bool,
    has_any_gap_bps: bool,
    pinned_inline: [usize; 4],
    pinned_inline_len: u8,
    pinned_overflow: Vec<usize>,
}

impl SharedHistorySeries {
    /// Construct a pre-hashed [`SharedHistorySeries`] from normalized [`HistoryChartPoint`]s.
    #[must_use]
    pub fn from_points(points: Vec<HistoryChartPoint>) -> Self {
        let len_u64 = u64::try_from(points.len()).unwrap_or(u64::MAX);
        let mut eq_h = mix_u64(0x9e37_79b9_7f4a_7c15, len_u64);
        let mut gap_h = mix_u64(0xbf58_476d_1ce4_e5b9, len_u64);
        let mut max_gap = 0u32;
        let mut has_any_gap = false;
        let mut has_any_gap_bps = false;
        let mut pinned_inline = [0usize; 4];
        let mut pinned_inline_len = 0u8;
        let mut pinned_overflow = Vec::new();
        for (idx, pt) in points.iter().enumerate() {
            let mark_word = pt.mark_scaled.map_or(0u64, |v| (1u64 << 32) | u64::from(v));
            let real_word = pt
                .realizable_scaled
                .map_or(0u64, |v| (1u64 << 32) | u64::from(v));
            eq_h = mix_u64(eq_h, mark_word | (u64::from(pt.pinned) << 33));
            eq_h = mix_u64(eq_h, real_word);
            if pt.realizable_scaled.is_none() || pt.mark_scaled.is_none() {
                has_any_gap = true;
            }
            if pt.pinned {
                let slot = usize::from(pinned_inline_len);
                if let Some(dst) = pinned_inline.get_mut(slot) {
                    *dst = idx;
                    pinned_inline_len = pinned_inline_len.saturating_add(1);
                } else {
                    pinned_overflow.push(idx);
                }
            }
            let gap_word = pt.gap_bps.map_or(0u64, |g| {
                has_any_gap_bps = true;
                max_gap = max_gap.max(g);
                (1u64 << 32) | u64::from(g)
            });
            gap_h = mix_u64(gap_h, gap_word);
        }
        if let Some(first) = points.first() {
            eq_h = mix_bytes(eq_h, first.label.as_bytes());
        }
        if let Some(last) = points.last() {
            eq_h = mix_bytes(eq_h, last.label.as_bytes());
        }
        Self {
            points,
            equity_data_hash: eq_h,
            gaps_data_hash: gap_h,
            max_gap_bps: max_gap.max(50),
            has_any_gap,
            has_any_gap_bps,
            pinned_inline,
            pinned_inline_len,
            pinned_overflow,
        }
    }

    #[inline]
    fn pinned_indices(&self) -> impl Iterator<Item = usize> + '_ {
        let inline_len = usize::from(self.pinned_inline_len).min(self.pinned_inline.len());
        self.pinned_inline
            .get(..inline_len)
            .unwrap_or(&[])
            .iter()
            .copied()
            .chain(self.pinned_overflow.iter().copied())
    }

    /// Borrow the underlying normalized [`HistoryChartPoint`] slice.
    #[must_use]
    pub fn points(&self) -> &[HistoryChartPoint] {
        &self.points
    }
}

/// Render the top History Equity Curve canvas (`dashed mark` vs `solid realizable`, with honest
/// `Unpriced` gap breaks — `SPEC-16 §5.3 #6`).
#[must_use]
pub fn equity_curve_canvas<'a, Message: 'a>(
    points: &[HistoryChartPoint],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(EquityCurveProgram {
        series: Arc::new(SharedHistorySeries::from_points(points.to_vec())),
        y_axis: None,
        colors: EquityCurveColors::from_palette(&theme.palette),
    })
    .width(Length::Fill)
    .height(Length::Fixed(190.0))
    .into()
}

/// Render the top History Equity Curve canvas with real formatted base-currency `min`/`mid`/`max`
/// Y-axis labels (e.g. `418k`, `424k`, `430k USDC`).
#[must_use]
pub fn equity_curve_canvas_labeled<'a, Message: 'a>(
    points: &[HistoryChartPoint],
    y_axis: EquityYAxisLabels,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    equity_curve_canvas_shared(
        Arc::new(SharedHistorySeries::from_points(points.to_vec())),
        y_axis,
        theme,
    )
}

/// Zero-copy `O(1)` History Equity Curve canvas backed by a cached [`SharedHistorySeries`].
#[must_use]
pub fn equity_curve_canvas_shared<'a, Message: 'a>(
    series: Arc<SharedHistorySeries>,
    y_axis: EquityYAxisLabels,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(EquityCurveProgram {
        series,
        y_axis: Some(y_axis),
        colors: EquityCurveColors::from_palette(&theme.palette),
    })
    .width(Length::Fill)
    .height(Length::Fixed(190.0))
    .into()
}

/// Render the directly aligned bottom `bps` Exit-Gap Strip (NEVER a dual y-axis!).
#[must_use]
pub fn exit_gap_strip_canvas<'a, Message: 'a>(
    points: &[HistoryChartPoint],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    exit_gap_strip_canvas_shared(
        Arc::new(SharedHistorySeries::from_points(points.to_vec())),
        theme,
    )
}

/// Zero-copy `O(1)` aligned bottom `bps` Exit-Gap Strip backed by a cached [`SharedHistorySeries`].
#[must_use]
pub fn exit_gap_strip_canvas_shared<'a, Message: 'a>(
    series: Arc<SharedHistorySeries>,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(ExitGapStripProgram {
        series,
        colors: ExitGapStripColors::from_palette(&theme.palette),
    })
    .width(Length::Fill)
    .height(Length::Fixed(74.0))
    .into()
}

struct EquityCurveProgram {
    series: Arc<SharedHistorySeries>,
    y_axis: Option<EquityYAxisLabels>,
    colors: EquityCurveColors,
}

impl EquityCurveProgram {
    #[inline]
    fn cache_key(&self) -> u64 {
        let mut h = mix_u64(self.colors.palette_key, self.series.equity_data_hash);
        if let Some(y) = &self.y_axis {
            h = mix_bytes(h, y.max_label.as_bytes());
            h = mix_bytes(h, y.mid_label.as_bytes());
            h = mix_bytes(h, y.min_label.as_bytes());
        }
        h
    }
}

impl<Message> canvas::Program<Message> for EquityCurveProgram {
    type State = CachedCanvasState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key();

        vec![state.draw_cached(key, renderer, bounds.size(), |frame| {
            let c = self.colors;
            let points = &self.series.points;
            let w = bounds.width.max(40.0);
            let h = bounds.height.max(40.0);
            let pad_l = HISTORY_PAD_L;
            let pad_r = 16.0;
            let pad_t = 16.0;
            let pad_b = 26.0;
            let plot_w = (w - pad_l - pad_r).max(10.0);
            let plot_h = (h - pad_t - pad_b).max(10.0);

            // Open unboxed canvas directly on `canvas` ground
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), c.canvas);

            // Combine all 5 horizontal gridlines into a single Path
            let grid_path = Path::new(|b| {
                for i in 0..=4_u8 {
                    let fy = f32::from(i) / 4.0;
                    let y = pad_t + plot_h * fy;
                    b.move_to(Point::new(pad_l, y));
                    b.line_to(Point::new(pad_l + plot_w, y));
                }
            });
            frame.stroke(
                &grid_path,
                Stroke::default().with_color(c.line_hair).with_width(1.0),
            );

            let draw_y_tick = |frame: &mut Frame, label: &str, y: f32| {
                let char_count = u16::try_from(label.chars().count().min(14)).unwrap_or(14);
                let approx_w = f32::from(char_count) * 6.3;
                let x = (pad_l - 8.0 - approx_w).max(2.0);
                frame.fill_text(Text {
                    content: label.to_owned(),
                    position: Point::new(x, y),
                    color: c.ink_3,
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            };

            let (max_lbl, mid_lbl, min_lbl) =
                self.y_axis.as_ref().map_or(("100", "50", "0"), |labels| {
                    (
                        labels.max_label.as_str(),
                        labels.mid_label.as_str(),
                        labels.min_label.as_str(),
                    )
                });
            draw_y_tick(frame, max_lbl, pad_t - 6.0);
            draw_y_tick(frame, mid_lbl, pad_t + plot_h * 0.5 - 6.0);
            draw_y_tick(frame, min_lbl, pad_t + plot_h - 7.0);

            let n = points.len();
            if n < 2 {
                return;
            }
            let x_for = |idx: usize| -> f32 { history_x_for(idx, n, pad_l, plot_w) };
            let y_for = |scaled: u32| -> f32 { pad_t + plot_h * (1.0 - bps_to_unit(scaled)) };

            // Dashed Mark series (`ink-2`, broken cleanly at `None`!) combined into 1 Path with native LineDash.
            // For dense series (`n > plot_w`), decimate to <= 2px horizontal buckets (preserving
            // min/max extremes and every `None` unpriced gap cleanly!) so stroking stays < 1 ms.
            let stride = if n > f32_to_usize_floor(plot_w).max(1) {
                let buckets = f32_to_usize_floor(plot_w * 0.5).max(120);
                (n / buckets).max(1)
            } else {
                1
            };
            let mark_path = build_series_path(points, stride, |pt| pt.mark_scaled, x_for, y_for);
            frame.stroke(
                &mark_path,
                Stroke {
                    width: 1.5,
                    line_dash: LineDash {
                        segments: &[5.0, 4.0],
                        offset: 0,
                    },
                    ..Stroke::default()
                }
                .with_color(c.ink_2),
            );

            // Solid Ice Realizable series (`lagoon-mark` / `cvd-gain-mark`, broken cleanly at `None`!) in 1 Path
            let ice_path =
                build_series_path(points, stride, |pt| pt.realizable_scaled, x_for, y_for);
            frame.stroke(
                &ice_path,
                Stroke::default().with_color(c.lagoon_mark).with_width(2.4),
            );

            // Cap X-axis labels to <= 8–10 evenly spaced non-overlapping ticks for large series
            // while preserving exact small-series (`n <= 10`) ticks for deterministic fixtures!
            let label_step = if n <= 10 {
                2
            } else {
                let max_labels = f32_to_usize_floor(plot_w / 96.0).clamp(2, 10);
                (n - 1).div_ceil(max_labels.saturating_sub(1).max(1)).max(1)
            };
            let last_x = x_for(n - 1);
            // Batch gap highlight bands into 1 Path (skipped in O(1) when series is gap-free)
            if self.series.has_any_gap {
                let mut last_gap_label_x = f32::NEG_INFINITY;
                let mut gap_label_xs: Vec<f32> = Vec::new();
                let gap_bands = Path::new(|b| {
                    for (i, pt) in points.iter().enumerate() {
                        if pt.realizable_scaled.is_none() || pt.mark_scaled.is_none() {
                            let x = x_for(i);
                            b.rectangle(Point::new(x - 6.0, pad_t), Size::new(12.0, plot_h));
                            if x - last_gap_label_x >= 32.0 {
                                gap_label_xs.push(x);
                                last_gap_label_x = x;
                            }
                        }
                    }
                });
                if !gap_label_xs.is_empty() {
                    frame.fill(&gap_bands, c.well.scale_alpha(0.85));
                    for x in gap_label_xs {
                        frame.fill_text(Text {
                            content: "gap".to_owned(),
                            position: Point::new(x - 10.0, pad_t + 4.0),
                            color: c.ink_3,
                            size: 11.0.into(),
                            font: font_mono(),
                            ..Text::default()
                        });
                    }
                }
            }

            // Draw pinned checkpoint vertical rules/dots directly from precomputed indices (O(pinned)).
            for i in self.series.pinned_indices() {
                if let Some(pt) = points.get(i) {
                    let x = x_for(i);
                    frame.stroke(
                        &Path::line(Point::new(x, pad_t), Point::new(x, pad_t + plot_h)),
                        Stroke::default().with_color(c.signal_ink).with_width(1.5),
                    );
                    if let Some(val) = pt.realizable_scaled {
                        let dot = Path::circle(Point::new(x, y_for(val)), 4.5);
                        frame.fill(&dot, c.signal_core);
                        frame.stroke(
                            &dot,
                            Stroke::default().with_color(c.signal_ink).with_width(1.5),
                        );
                    }
                }
            }

            // Draw only the <= 10 visible X-axis ticks directly (O(1) instead of O(N)).
            let mut idx = 0usize;
            while idx < n {
                if let Some(pt) = points.get(idx) {
                    let x = x_for(idx);
                    let emit = if n <= 10 {
                        true
                    } else {
                        idx == 0 || idx == n - 1 || (last_x - x) >= 56.0
                    };
                    if emit {
                        frame.fill_text(Text {
                            content: pt.label.clone(),
                            position: Point::new((x - 18.0).max(4.0), h - 18.0),
                            color: c.ink_3,
                            size: 11.0.into(),
                            font: font_mono(),
                            ..Text::default()
                        });
                    }
                }
                if idx == n - 1 {
                    break;
                }
                let next = idx.saturating_add(label_step);
                idx = if next >= n { n - 1 } else { next };
            }
        })]
    }
}

struct ExitGapStripProgram {
    series: Arc<SharedHistorySeries>,
    colors: ExitGapStripColors,
}

impl ExitGapStripProgram {
    #[inline]
    fn cache_key(&self) -> u64 {
        mix_u64(self.colors.palette_key, self.series.gaps_data_hash)
    }
}

impl<Message> canvas::Program<Message> for ExitGapStripProgram {
    type State = CachedCanvasState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key();

        vec![state.draw_cached(key, renderer, bounds.size(), |frame| {
            let c = self.colors;
            let points = &self.series.points;
            let w = bounds.width.max(40.0);
            let h = bounds.height.max(24.0);
            let pad_l = HISTORY_PAD_L;
            let pad_r = 16.0;
            let plot_w = (w - pad_l - pad_r).max(10.0);
            let plot_h = (h - 22.0).max(10.0);

            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), c.well);
            let max_bps = if self.series.has_any_gap_bps {
                self.series.max_gap_bps
            } else {
                100
            };
            let n = points.len().max(1);
            let ember_c = c.ember_mark;
            let slate_c = c.slate_mark;
            let max_bps_u64 = u64::from(max_bps);

            if self.series.has_any_gap_bps {
                let bin_w = 3.0_f32;
                let bin_count = f32_to_usize_floor(plot_w / bin_w).max(1);
                if n > bin_count {
                    // Aggregate dense series into 3px bins (max gap per bin) with compact sentinel storage.
                    const EMPTY_BIN: u32 = u32::MAX;
                    let mut bin_max_bps: Vec<u32> = vec![EMPTY_BIN; bin_count];
                    let inv_bin_w = 1.0_f32 / bin_w;
                    let max_bin = bin_count.saturating_sub(1);
                    for (i, pt) in points.iter().enumerate() {
                        if let Some(bps) = pt.gap_bps {
                            let cx = history_x_for(i, n, pad_l, plot_w);
                            let bin = f32_to_usize_floor((cx - pad_l) * inv_bin_w).min(max_bin);
                            if let Some(slot) = bin_max_bps.get_mut(bin) {
                                let clamped = bps.min(EMPTY_BIN.saturating_sub(1));
                                *slot = if *slot == EMPTY_BIN {
                                    clamped
                                } else {
                                    (*slot).max(clamped)
                                };
                            }
                        }
                    }
                    for (bin, bps) in bin_max_bps.into_iter().enumerate() {
                        if bps != EMPTY_BIN {
                            let permille = u64::from(bps).saturating_mul(1_000) / max_bps_u64;
                            let frac =
                                f32::from(u16::try_from(permille.min(1_000)).unwrap_or(1_000))
                                    / 1_000.0;
                            let bh = (plot_h * frac).max(2.0);
                            let x =
                                pad_l + f32::from(u16::try_from(bin).unwrap_or(u16::MAX)) * bin_w;
                            let y = 10.0 + (plot_h - bh);
                            frame.fill_rectangle(
                                Point::new(x, y),
                                Size::new(2.2, bh),
                                if bps >= 100 { ember_c } else { slate_c },
                            );
                        }
                    }
                } else {
                    let step_w = if n > 1 {
                        plot_w / f32::from(u16::try_from(n - 1).unwrap_or(1))
                    } else {
                        plot_w
                    };
                    let bar_w = (step_w * 0.28).clamp(6.0, 22.0);
                    let max_x = (pad_l + plot_w - bar_w).max(pad_l);
                    for (i, pt) in points.iter().enumerate() {
                        if let Some(bps) = pt.gap_bps {
                            let permille = u64::from(bps).saturating_mul(1_000) / max_bps_u64;
                            let frac =
                                f32::from(u16::try_from(permille.min(1_000)).unwrap_or(1_000))
                                    / 1_000.0;
                            let bh = (plot_h * frac).max(2.0);
                            let cx = history_x_for(i, n, pad_l, plot_w);
                            let x = (cx - bar_w * 0.5).clamp(pad_l, max_x);
                            let y = 10.0 + (plot_h - bh);
                            frame.fill_rectangle(
                                Point::new(x, y),
                                Size::new(bar_w, bh),
                                if bps >= 100 { ember_c } else { slate_c },
                            );
                        }
                    }
                }
            }

            let max_bps_txt = format_u32_bps(max_bps);
            let max_bps_w = f32::from(u16::try_from(max_bps_txt.len().min(12)).unwrap_or(8)) * 6.3;
            frame.fill_text(Text {
                content: "gap".to_owned(),
                position: Point::new((pad_l - 8.0 - 18.9).max(2.0), 8.0),
                color: c.ink_3,
                size: 11.0.into(),
                font: font_mono(),
                ..Text::default()
            });
            frame.fill_text(Text {
                content: max_bps_txt,
                position: Point::new((pad_l - 8.0 - max_bps_w).max(2.0), 24.0),
                color: c.ink_3,
                size: 11.0.into(),
                font: font_mono(),
                ..Text::default()
            });
            frame.stroke(
                &Path::line(Point::new(0.0, 0.5), Point::new(w, 0.5)),
                Stroke::default().with_color(c.line_hair).with_width(1.0),
            );
        })]
    }
}

fn build_series_path<F, X, Y>(
    points: &[HistoryChartPoint],
    stride: usize,
    extract: F,
    x_for: X,
    y_for: Y,
) -> Path
where
    F: Fn(&HistoryChartPoint) -> Option<u32>,
    X: Fn(usize) -> f32,
    Y: Fn(u32) -> f32,
{
    Path::new(|b| {
        if stride <= 1 {
            let mut in_run = false;
            for (i, pt) in points.iter().enumerate() {
                if let Some(val) = extract(pt) {
                    let p_xy = Point::new(x_for(i), y_for(val));
                    if in_run {
                        b.line_to(p_xy);
                    } else {
                        b.move_to(p_xy);
                        in_run = true;
                    }
                } else {
                    in_run = false;
                }
            }
            return;
        }

        // Dense series min/max decimation preserving every `None` gap break and chronological extremes.
        let mut in_run = false;
        let mut idx = 0_usize;
        while idx < points.len() {
            let chunk_end = (idx + stride).min(points.len());
            let mut has_none = false;
            let mut min_pair: Option<(usize, u32)> = None;
            let mut max_pair: Option<(usize, u32)> = None;
            for (offset, pt) in points.get(idx..chunk_end).unwrap_or(&[]).iter().enumerate() {
                let i = idx + offset;
                if let Some(val) = extract(pt) {
                    min_pair = Some(match min_pair {
                        Some((mi, mv)) if mv <= val => (mi, mv),
                        _ => (i, val),
                    });
                    max_pair = Some(match max_pair {
                        Some((mi, mv)) if mv >= val => (mi, mv),
                        _ => (i, val),
                    });
                } else {
                    has_none = true;
                }
            }

            if has_none {
                for (offset, pt) in points.get(idx..chunk_end).unwrap_or(&[]).iter().enumerate() {
                    let i = idx + offset;
                    if let Some(val) = extract(pt) {
                        let p_xy = Point::new(x_for(i), y_for(val));
                        if in_run {
                            b.line_to(p_xy);
                        } else {
                            b.move_to(p_xy);
                            in_run = true;
                        }
                    } else {
                        in_run = false;
                    }
                }
            } else if let (Some((i_min, v_min)), Some((i_max, v_max))) = (min_pair, max_pair) {
                let ordered = if i_min <= i_max {
                    [(i_min, v_min), (i_max, v_max)]
                } else {
                    [(i_max, v_max), (i_min, v_min)]
                };
                for (k, (pi, pv)) in ordered.into_iter().enumerate() {
                    if k == 1 && i_min == i_max {
                        continue;
                    }
                    let p_xy = Point::new(x_for(pi), y_for(pv));
                    if in_run {
                        b.line_to(p_xy);
                    } else {
                        b.move_to(p_xy);
                        in_run = true;
                    }
                }
            }
            idx = chunk_end;
        }
    })
}

/// Cross-chain Saga `PearlChain` phase descriptor (`SPEC-17 §1.3 & §3.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PearlStage {
    /// Short phase label (`"Wave 0"`, `"Transit"`, `"Finality"`, `"Wave 1"`, `"Settled"`).
    pub label: String,
    /// `0` = pending, `1` = active, `2` = completed, `3` = caution/reorg.
    pub state: u8,
    /// True to draw a 45° diamond (`AsyncBoundary` bridge phase).
    pub is_diamond: bool,
}

/// Render a horizontal `PearlChain` timeline for a cross-chain Bridge Saga.
#[must_use]
pub fn pearl_chain_canvas<'a, Message: 'a>(
    stages: &[PearlStage],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(PearlChainProgram {
        stages: stages.to_vec(),
        colors: PearlChainColors::from_palette(&theme.palette),
    })
    .width(Length::Fill)
    .height(Length::Fixed(58.0))
    .into()
}

struct PearlChainProgram {
    stages: Vec<PearlStage>,
    colors: PearlChainColors,
}

impl PearlChainProgram {
    fn cache_key(&self) -> u64 {
        let mut h = mix_u64(
            self.colors.palette_key,
            u64::try_from(self.stages.len()).unwrap_or(u64::MAX),
        );
        for st in &self.stages {
            h = mix_bytes(h, st.label.as_bytes());
            let flags = u64::from(st.state) | (u64::from(st.is_diamond) << 8);
            h = mix_u64(h, flags);
        }
        h
    }
}

impl<Message> canvas::Program<Message> for PearlChainProgram {
    type State = CachedCanvasState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key();

        vec![state.draw_cached(key, renderer, bounds.size(), |frame| {
            let c = self.colors;
            let w = bounds.width.max(120.0);
            let cy = 22.0;
            let pad_x = 46.0;
            let n = self.stages.len().max(1);
            let span = (w - pad_x * 2.0).max(20.0);
            let denom = if n > 1 {
                f32::from(u16::try_from(n - 1).unwrap_or(1))
            } else {
                1.0
            };
            let x_of = |i: usize| pad_x + (f32::from(u16::try_from(i).unwrap_or(0)) / denom) * span;

            for i in 0..n.saturating_sub(1) {
                let st_curr = self.stages.get(i).map_or(0, |s| s.state);
                let seg_color = match st_curr {
                    2 => c.lagoon_mark,
                    1 => c.signal_ink,
                    3 => c.saffron_mark,
                    _ => c.line_hair,
                };
                frame.stroke(
                    &Path::line(Point::new(x_of(i), cy), Point::new(x_of(i + 1), cy)),
                    Stroke::default().with_color(seg_color).with_width(2.2),
                );
            }

            for (i, stage) in self.stages.iter().enumerate() {
                let cx = x_of(i);
                let (fill, stroke_c) = match stage.state {
                    2 => (c.lagoon_mark, c.lagoon_ink),
                    1 => (c.signal_core, c.signal_ink),
                    3 => (c.saffron_mark, c.saffron_ink),
                    _ => (c.surface, c.line_control),
                };
                if stage.is_diamond {
                    let d = Path::new(|b| {
                        b.move_to(Point::new(cx, cy - 8.5));
                        b.line_to(Point::new(cx + 8.5, cy));
                        b.line_to(Point::new(cx, cy + 8.5));
                        b.line_to(Point::new(cx - 8.5, cy));
                        b.close();
                    });
                    frame.fill(&d, fill);
                    frame.stroke(&d, Stroke::default().with_color(stroke_c).with_width(1.6));
                } else {
                    let circle = Path::circle(Point::new(cx, cy), 7.5);
                    frame.fill(&circle, fill);
                    frame.stroke(
                        &circle,
                        Stroke::default().with_color(stroke_c).with_width(1.6),
                    );
                }

                let approx_half =
                    f32::from(u16::try_from(stage.label.len().min(20)).unwrap_or(6)) * 3.1;
                frame.fill_text(Text {
                    content: stage.label.clone(),
                    position: Point::new((cx - approx_half).max(2.0), cy + 14.0),
                    color: if stage.state == 1 { c.ink } else { c.ink_2 },
                    size: 11.0.into(),
                    font: font_sans_medium(),
                    ..Text::default()
                });
            }
        })]
    }
}

/// Fleet Exit-Friction Gap Map scatter dot (whole USD size & `bps` exit gap on true `log10` axes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapMapDot {
    /// Callout text. May be empty outside the first [`GAP_MAP_CALLOUT_LIMIT`] critical dots.
    pub label: String,
    /// Whole realizable size in base currency units (e.g. `124_450` for `124,450.00 USDC`).
    pub size_usd_whole: u64,
    /// Exit friction gap in basis points.
    pub gap_bps: u32,
    /// True if position requires operator attention (`"Needs You"`).
    pub needs_attention: bool,
    /// True if critical outlier (`>= 250 bps` cap or critical health).
    pub is_critical: bool,
    /// True if currently selected row.
    pub is_selected: bool,
}

/// Number of critical dots labeled in input order on the Fleet scatter plot.
pub const GAP_MAP_CALLOUT_LIMIT: usize = 2;

/// Minimum domain anchor for the Fleet scatter `log10` X axis (`2,000 USDC`).
pub const SCATTER_X_MIN_USD: u64 = 2_000;
/// Maximum default domain anchor for the Fleet scatter `log10` X axis (`250,000 USDC`).
pub const SCATTER_X_MAX_USD: u64 = 250_000;
/// Minimum domain anchor for the Fleet scatter `log10` Y axis (`10 bps`).
pub const SCATTER_Y_MIN_BPS: u32 = 10;

/// Compute the shared `log10` horizontal fraction (`0.0..=1.0`) for both Fleet scatter ticks and dots.
#[must_use]
pub fn scatter_log_x_frac(usd_whole: u64, min_usd: u64, max_usd: u64) -> f32 {
    let lo = min_usd.max(1);
    let hi = max_usd.max(lo.saturating_add(1));
    let log_lo = log10_u64_fixed(lo);
    let span = log10_u64_fixed(hi).saturating_sub(log_lo).max(1);
    let log_v = log10_u64_fixed(usd_whole.clamp(lo, hi));
    let num = log_v.saturating_sub(log_lo).saturating_mul(10_000) / span;
    f32::from(u16::try_from(num.min(10_000)).unwrap_or(10_000)) / 10_000.0
}

// Reuse the fixed-point endpoints and exact 64-bit reciprocal for every marker, tick, and callout.
fn scatter_log_scale(min: u64, max: u64) -> impl Fn(u64) -> f32 {
    const RECIP_SHIFT: u32 = 49;
    let lo = min.max(1);
    let hi = max.max(lo.saturating_add(1));
    let log_lo = log10_u64_fixed(lo);
    let span = log10_u64_fixed(hi).saturating_sub(log_lo).max(1);
    // `span <= 200_000` and `num_raw <= 2_000_000_000 < 2^31`, so `num_raw * (span - 1) < 2^49`:
    // `((num_raw * magic) >> 49)` equals `num_raw / span` bit-for-bit with zero runtime division.
    let magic = (1u64 << RECIP_SHIFT).div_ceil(span);
    move |value| {
        let log_v = log10_u64_fixed(value.clamp(lo, hi));
        let num_raw = log_v.saturating_sub(log_lo).saturating_mul(10_000);
        let prod = u128::from(num_raw).saturating_mul(u128::from(magic)) >> RECIP_SHIFT;
        let num = u16::try_from(prod.min(10_000)).unwrap_or(10_000);
        f32::from(num) / 10_000.0
    }
}

/// Compute the shared `log10` vertical fraction (`0.0..=1.0`) for both Fleet scatter Y ticks and dots.
#[must_use]
pub fn scatter_log_y_frac(gap_bps: u32, min_bps: u32, max_bps: u32) -> f32 {
    scatter_log_x_frac(
        u64::from(gap_bps.max(min_bps)),
        u64::from(min_bps.max(1)),
        u64::from(max_bps.max(min_bps.saturating_add(1))),
    )
}

/// Shared horizontal coordinate (`x`) aligning History equity-curve checkpoints and exit-gap bars.
#[must_use]
pub fn history_x_for(idx: usize, count: usize, pad_l: f32, plot_w: f32) -> f32 {
    if count <= 1 {
        return pad_l + plot_w * 0.5;
    }
    let denom = f32::from(u16::try_from(count - 1).unwrap_or(1));
    pad_l + (f32::from(u16::try_from(idx.min(count - 1)).unwrap_or(0)) / denom) * plot_w
}

/// Keep one Fleet chart warm when navigation removes its canvas from the widget tree.
/// Each window owns its own cache. Drop it when the portfolio source changes.
#[derive(Default)]
pub struct GapMapCache {
    saved: Cell<Option<Box<SavedGapMap>>>,
}

impl std::fmt::Debug for GapMapCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GapMapCache").finish_non_exhaustive()
    }
}

struct SavedGapMap {
    renderer: std::mem::Discriminant<Renderer>,
    state: <GapMapProgram as canvas::Program<()>>::State,
}

impl GapMapCache {
    /// Draw the current projection with the same data, palette and privacy checks as
    /// [`gap_map_canvas_with_privacy`]. Only the lifetime of the canvas state differs.
    pub fn view<'a, Message: 'a>(
        &'a self,
        dots: &[GapMapDot],
        privacy_redacted: bool,
        theme: &DesktopTheme,
    ) -> Element<'a, Message> {
        Canvas::new(RetainedGapMap {
            cache: self,
            program: build_gap_map_program(dots, privacy_redacted, &theme.palette),
        })
        .width(Length::Fill)
        .height(Length::Fixed(184.0))
        .into()
    }
}

struct RetainedGapMap<'a> {
    cache: &'a GapMapCache,
    program: GapMapProgram,
}

impl<Message> canvas::Program<Message> for RetainedGapMap<'_> {
    type State = ();

    fn draw(
        &self,
        (): &(),
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let backend = std::mem::discriminant(renderer);
        let saved = self
            .cache
            .saved
            .take()
            .filter(|entry| entry.renderer == backend)
            .unwrap_or_else(|| {
                Box::new(SavedGapMap {
                    renderer: backend,
                    state: <GapMapProgram as canvas::Program<()>>::State::default(),
                })
            });
        let geometry = <GapMapProgram as canvas::Program<Message>>::draw(
            &self.program,
            &saved.state,
            renderer,
            theme,
            bounds,
            cursor,
        );
        self.cache.saved.set(Some(saved));
        geometry
    }
}

/// Render the open, unboxed Fleet Exit Friction scatter plot (`ui-v3/fleet-1440.png` parity,
/// `hpm.fleet.gap-map`): directly on `canvas`, dashed `250 bps default cap`, shape-coded marks.
#[must_use]
pub fn gap_map_canvas<'a, Message: 'a>(
    dots: &[GapMapDot],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    gap_map_canvas_with_privacy(dots, false, theme)
}

#[derive(Clone, Copy)]
struct CompactGapDot {
    size_usd_whole: u64,
    /// Low 32 bits store `gap_bps`; bits 32..35 store `(needs_attention, is_critical, is_selected)`.
    gap_and_flags: u64,
}

impl CompactGapDot {
    #[inline]
    fn gap_bps(self) -> u32 {
        u32::try_from(self.gap_and_flags & 0xFFFF_FFFF).unwrap_or(u32::MAX)
    }

    #[inline]
    const fn needs_attention(self) -> bool {
        (self.gap_and_flags & (1u64 << 32)) != 0
    }

    #[inline]
    const fn is_critical(self) -> bool {
        (self.gap_and_flags & (1u64 << 33)) != 0
    }

    #[inline]
    const fn is_selected(self) -> bool {
        (self.gap_and_flags & (1u64 << 34)) != 0
    }
}

fn build_gap_map_program(
    dots: &[GapMapDot],
    privacy_redacted: bool,
    palette: &GlacierPalette,
) -> GapMapProgram {
    let colors = GapMapColors::from_palette(palette);
    let mut compact = Vec::with_capacity(dots.len());
    let mut outliers: Vec<(u64, u32, String)> = Vec::new();
    let mut data_max_usd = 0u64;
    let mut data_max_bps = 0u32;
    let mut h = mix_u64(
        colors.palette_key,
        (u64::try_from(dots.len()).unwrap_or(u64::MAX) << 1) | u64::from(privacy_redacted),
    );
    for d in dots {
        let is_crit = d.is_critical || d.gap_bps >= crate::DEFAULT_MANDATE_CAP_BPS;
        if is_crit && outliers.len() < GAP_MAP_CALLOUT_LIMIT {
            if outliers.is_empty() {
                outliers.reserve_exact(GAP_MAP_CALLOUT_LIMIT);
            }
            h = mix_bytes(h, d.label.as_bytes());
            outliers.push((
                d.size_usd_whole,
                d.gap_bps,
                format_outlier_caption(&d.label, d.gap_bps),
            ));
        }
        data_max_usd = data_max_usd.max(d.size_usd_whole);
        data_max_bps = data_max_bps.max(d.gap_bps);
        // Feed two aligned 64-bit words per point. Each flag sits above the full 32-bit gap.
        let gap_and_flags = u64::from(d.gap_bps)
            | (u64::from(d.needs_attention) << 32)
            | (u64::from(d.is_critical) << 33)
            | (u64::from(d.is_selected) << 34);
        h = mix_u64(h, d.size_usd_whole);
        h = mix_u64(h, gap_and_flags);
        compact.push(CompactGapDot {
            size_usd_whole: d.size_usd_whole,
            gap_and_flags,
        });
    }

    GapMapProgram {
        dots: compact,
        outliers,
        cache_key: h,
        data_max_usd,
        data_max_bps,
        privacy_redacted,
        colors,
    }
}

/// Render the Fleet Exit Friction scatter plot with optional [`hpm_app_core::PrivacyMode`]
/// redaction hiding all dollar X-axis scale labels (`P1-12`).
#[must_use]
pub fn gap_map_canvas_with_privacy<'a, Message: 'a>(
    dots: &[GapMapDot],
    privacy_redacted: bool,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(build_gap_map_program(
        dots,
        privacy_redacted,
        &theme.palette,
    ))
    .width(Length::Fill)
    .height(Length::Fixed(184.0))
    .into()
}

struct GapMapProgram {
    dots: Vec<CompactGapDot>,
    outliers: Vec<(u64, u32, String)>,
    cache_key: u64,
    data_max_usd: u64,
    data_max_bps: u32,
    privacy_redacted: bool,
    colors: GapMapColors,
}

impl<Message> canvas::Program<Message> for GapMapProgram {
    type State = CachedCanvasState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key;

        vec![state.draw_cached(key, renderer, bounds.size(), |frame| {
            let c = self.colors;
            let w = bounds.width.max(120.0);
            let h = bounds.height.max(100.0);
            let pad_l = 36.0;
            let pad_r = 18.0;
            let pad_t = 26.0;
            let pad_b = 36.0;
            let pw = (w - pad_l - pad_r).max(20.0);
            let ph = (h - pad_t - pad_b).max(20.0);

            // Open editorial — renders straight onto opaque `canvas` with ZERO outer border box!
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), c.canvas);

            let max_bps = self.data_max_bps.max(500);
            let max_usd = self.data_max_usd.max(SCATTER_X_MAX_USD);
            let x_scale = scatter_log_scale(SCATTER_X_MIN_USD, max_usd);
            let y_scale = scatter_log_scale(u64::from(SCATTER_Y_MIN_BPS), u64::from(max_bps));
            let x_for_usd = |usd: u64| pad_l + pw * x_scale(usd);
            let y_for_bps = |bps: u32| pad_t + ph * (1.0 - y_scale(u64::from(bps)));

            let grid_path = Path::new(|b| {
                for tick_bps in [10_u32, 25, 50, 100, max_bps] {
                    let y = y_for_bps(tick_bps);
                    b.move_to(Point::new(pad_l, y));
                    b.line_to(Point::new(pad_l + pw, y));
                }
            });
            frame.stroke(
                &grid_path,
                Stroke::default().with_color(c.line_hair).with_width(1.0),
            );

            for tick_bps in [10_u32, 25, 50, 100, 250, max_bps] {
                let y = y_for_bps(tick_bps);
                if tick_bps == 250 {
                    frame.stroke(
                        &Path::line(Point::new(pad_l, y), Point::new(pad_l + pw, y)),
                        Stroke {
                            width: 1.15,
                            line_dash: LineDash {
                                segments: &[4.0, 3.5],
                                offset: 0,
                            },
                            ..Stroke::default()
                        }
                        .with_color(c.saffron_ink.scale_alpha(0.75)),
                    );
                    frame.fill_text(Text {
                        content: "250 bps default cap".to_owned(),
                        position: Point::new(pad_l + 4.0, y - 15.0),
                        color: c.saffron_ink,
                        size: 11.0.into(),
                        font: font_sans(),
                        ..Text::default()
                    });
                }
                let tick_txt = match tick_bps {
                    10 => String::from("10"),
                    25 => String::from("25"),
                    50 => String::from("50"),
                    100 => String::from("100"),
                    250 => String::from("250"),
                    500 => String::from("500"),
                    other => format_u32_string(other),
                };
                frame.fill_text(Text {
                    content: tick_txt,
                    position: Point::new(if tick_bps < 100 { 14.0 } else { 8.0 }, y - 6.0),
                    color: c.ink_3,
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }

            // Use the dots' scale for X-axis ticks. Hide dollar magnitudes in Privacy Mode.
            if self.privacy_redacted {
                frame.fill_text(Text {
                    content: "•••• · Relative realizable size (redacted)".to_owned(),
                    position: Point::new(pad_l + 4.0, pad_t + ph + 4.0),
                    color: c.ink_3,
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            } else {
                let x_ticks: [(&str, u64); 7] = [
                    ("2.5k", 2_500),
                    ("5k", 5_000),
                    ("10k", 10_000),
                    ("25k", 25_000),
                    ("50k", 50_000),
                    ("100k", 100_000),
                    ("200k", 200_000),
                ];
                for (lbl, usd_val) in x_ticks {
                    if usd_val > max_usd {
                        continue;
                    }
                    let x = x_for_usd(usd_val);
                    frame.fill_text(Text {
                        content: lbl.to_owned(),
                        position: Point::new(x - 12.0, pad_t + ph + 4.0),
                        color: c.ink_3,
                        size: 11.0.into(),
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }
            frame.fill_text(Text {
                content: "Realizable size (USDC, log₁₀) · exit gap (bps, log₁₀)".to_owned(),
                position: Point::new(pad_l + (pw * 0.25).max(0.0), h - 12.0),
                color: c.ink_3,
                size: 11.0.into(),
                font: font_sans(),
                ..Text::default()
            });

            // Batched shape-coded scatter markers: ● Nominal, △ Caution, ◆ Critical.
            // For dense plots (> 256 dots), deduplicate exact overlapping 4px cells per category
            // and use lightweight 8-vertex octagons (zero cubic Bézier flattening!).
            let dedup = self.dots.len() > 256;
            let mut first_in_cell = dedup.then(|| scatter_cell_filter(w, h, self.dots.len()));
            let mut nominal_pts: Vec<Point> = Vec::with_capacity(self.dots.len().min(512));
            let mut caution_pts: Vec<Point> = Vec::new();
            let mut critical_pts: Vec<Point> = Vec::new();
            let mut selected_pts: Vec<Point> = Vec::new();

            for dot in &self.dots {
                let gap_bps = dot.gap_bps();
                let x = x_for_usd(dot.size_usd_whole);
                let y = y_for_bps(gap_bps);
                let is_crit = dot.is_critical() || gap_bps >= crate::DEFAULT_MANDATE_CAP_BPS;
                if dot.is_selected() {
                    selected_pts.push(Point::new(x, y));
                }
                let cat: u8 = if is_crit {
                    2
                } else {
                    u8::from(dot.needs_attention())
                };
                if let Some(first) = &mut first_in_cell
                    && !first(cat, x, y)
                {
                    continue;
                }
                match cat {
                    2 => critical_pts.push(Point::new(x, y)),
                    1 => caution_pts.push(Point::new(x, y)),
                    _ => nominal_pts.push(Point::new(x, y)),
                }
            }

            if !nominal_pts.is_empty() {
                let path = Path::new(|b| {
                    if dedup {
                        let r = 3.6_f32;
                        let d = 2.55_f32;
                        for &pt in &nominal_pts {
                            b.move_to(Point::new(pt.x + r, pt.y));
                            b.line_to(Point::new(pt.x + d, pt.y + d));
                            b.line_to(Point::new(pt.x, pt.y + r));
                            b.line_to(Point::new(pt.x - d, pt.y + d));
                            b.line_to(Point::new(pt.x - r, pt.y));
                            b.line_to(Point::new(pt.x - d, pt.y - d));
                            b.line_to(Point::new(pt.x, pt.y - r));
                            b.line_to(Point::new(pt.x + d, pt.y - d));
                            b.close();
                        }
                    } else {
                        for &pt in &nominal_pts {
                            b.circle(pt, 3.6);
                        }
                    }
                });
                frame.fill(&path, c.lagoon_mark.scale_alpha(0.78));
            }
            if !caution_pts.is_empty() {
                let path = Path::new(|b| {
                    for &pt in &caution_pts {
                        b.move_to(Point::new(pt.x, pt.y - 4.8));
                        b.line_to(Point::new(pt.x + 4.6, pt.y + 4.0));
                        b.line_to(Point::new(pt.x - 4.6, pt.y + 4.0));
                        b.close();
                    }
                });
                frame.stroke(
                    &path,
                    Stroke::default().with_color(c.saffron_ink).with_width(1.3),
                );
            }
            if !critical_pts.is_empty() {
                let path = Path::new(|b| {
                    for &pt in &critical_pts {
                        b.move_to(Point::new(pt.x, pt.y - 5.2));
                        b.line_to(Point::new(pt.x + 5.2, pt.y));
                        b.line_to(Point::new(pt.x, pt.y + 5.2));
                        b.line_to(Point::new(pt.x - 5.2, pt.y));
                        b.close();
                    }
                });
                frame.fill(&path, c.garnet_mark);
            }
            if !selected_pts.is_empty() {
                let path = Path::new(|b| {
                    for &pt in &selected_pts {
                        b.circle(pt, 8.0);
                    }
                });
                frame.stroke(
                    &path,
                    Stroke::default().with_color(c.signal_ink).with_width(1.8),
                );
            }

            // Direct callouts for the first critical dots in Fleet order.
            for (idx, (usd_whole, gap_bps, caption)) in self.outliers.iter().enumerate() {
                let ox = x_for_usd(*usd_whole);
                let oy = y_for_bps(*gap_bps);
                let label_y = if idx == 0 { 2.0 } else { 15.0 };
                let approx_w = f32::from(u16::try_from(caption.len().min(38)).unwrap_or(18)) * 5.8;
                let lx =
                    (ox - approx_w - 6.0).clamp(pad_l + 4.0, (pad_l + pw - approx_w).max(pad_l));
                frame.stroke(
                    &Path::line(Point::new(ox, oy - 6.0), Point::new(ox, label_y + 11.0)),
                    Stroke::default()
                        .with_color(c.ink_3.scale_alpha(0.65))
                        .with_width(0.9),
                );
                frame.fill_text(Text {
                    content: caption.clone(),
                    position: Point::new(lx, label_y),
                    color: c.ink,
                    size: 11.0.into(),
                    font: font_sans_medium(),
                    ..Text::default()
                });
            }
        })]
    }
}

// Keep the first point of each category in each 4px cell for this draw only.
// Spend one byte per cell if the grid fits within the set's initial key budget.
// Wide or sparse plots still use the set so memory stays bounded by the dot count.
fn scatter_cell_filter(width: f32, height: f32, count: usize) -> impl FnMut(u8, f32, f32) -> bool {
    let columns = f32_to_usize_floor(width * 0.25).saturating_add(1);
    let rows = f32_to_usize_floor(height * 0.25).saturating_add(1);
    let cells = columns.saturating_mul(rows);
    let capacity = count.min(512);
    let use_grid = cells <= capacity * size_of::<(u8, usize, usize)>();
    let mut masks = if use_grid {
        vec![0_u8; cells]
    } else {
        Vec::new()
    };
    let mut sparse = HashSet::with_capacity(if use_grid { 0 } else { capacity });

    move |category, x, y| {
        let qx = f32_to_usize_floor(x * 0.25);
        let qy = f32_to_usize_floor(y * 0.25);
        let cell = qy.saturating_mul(columns).saturating_add(qx);
        if qx < columns
            && let Some(mask) = masks.get_mut(cell)
        {
            let bit = 1 << category;
            let first = *mask & bit == 0;
            *mask |= bit;
            first
        } else {
            sparse.insert((category, qx, qy))
        }
    }
}

fn bps_to_unit(bps: u32) -> f32 {
    f32::from(u16::try_from(bps.min(10_000)).unwrap_or(10_000)) / 10_000.0
}

/// Compile-time exact `(magic, shift)` reciprocal for dividing `v = value >> k` (`v < 1000 * 5^k`)
/// by `d5 = 5^k` (`k = 1..=17`, corresponding to `decade = k + 2` in `3..=19`).
const fn div5_entry(d5: u128) -> (u64, u32) {
    let bits = 128u32.saturating_sub(d5.leading_zeros());
    let shift = 10u32.saturating_add(bits.saturating_mul(2));
    let magic = (1u128 << shift).div_ceil(d5);
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = magic.to_le_bytes();
    (u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]), shift)
}

const DIV5_MAGIC: [(u64, u32); 18] = [
    (0, 0),
    div5_entry(5),
    div5_entry(25),
    div5_entry(125),
    div5_entry(625),
    div5_entry(3_125),
    div5_entry(15_625),
    div5_entry(78_125),
    div5_entry(390_625),
    div5_entry(1_953_125),
    div5_entry(9_765_625),
    div5_entry(48_828_125),
    div5_entry(244_140_625),
    div5_entry(1_220_703_125),
    div5_entry(6_103_515_625),
    div5_entry(30_517_578_125),
    div5_entry(152_587_890_625),
    div5_entry(762_939_453_125),
];

/// Compile-time 901-entry mantissa table matching the 19-point linear interpolation of `log10`
/// over `mant_x100 in 100..=1_000` bit-for-bit (zero runtime divisions or interpolation).
const fn build_mant_frac_lut() -> [u16; 901] {
    const MANT_Y: [u16; 19] = [
        0, 1_761, 3_010, 3_979, 4_771, 5_441, 6_021, 6_532, 6_990, 7_404, 7_782, 8_129, 8_451,
        8_751, 9_031, 9_294, 9_542, 9_777, 10_000,
    ];
    let mut lut = [10_000u16; 901];
    let mut seg: usize = 0;
    while seg < 18 {
        let (_, tail_y) = MANT_Y.split_at(seg);
        let (y0, y1) = match tail_y {
            [a, b, ..] => (*a, *b),
            _ => (10_000, 10_000),
        };
        let [y0_lo, y0_hi] = y0.to_le_bytes();
        let y0_u32 = u32::from_le_bytes([y0_lo, y0_hi, 0, 0]);
        let [dy_lo, dy_hi] = y1.saturating_sub(y0).to_le_bytes();
        let dy_u32 = u32::from_le_bytes([dy_lo, dy_hi, 0, 0]);
        let mut r: usize = 0;
        let mut r_u32: u32 = 0;
        while r <= 50 {
            let idx = seg.saturating_mul(50).saturating_add(r);
            if idx <= 900 {
                let frac = y0_u32.saturating_add(dy_u32.saturating_mul(r_u32) / 50);
                let [b0, b1, ..] = frac.to_le_bytes();
                let (_, rest) = lut.split_at_mut(idx);
                if let Some(slot) = rest.first_mut() {
                    *slot = u16::from_le_bytes([b0, b1]);
                }
            }
            r += 1;
            r_u32 += 1;
        }
        seg += 1;
    }
    lut
}

const MANT_FRAC_LUT: [u16; 901] = build_mant_frac_lut();

/// Deterministic pure-integer fixed-point `log10(v) * 10_000` (zero floats, zero runtime divisions).
/// Uses compile-time base-10 scaling for `< 1_000_000`, `u64::ilog10` + 128-bit reciprocal above,
/// and a compile-time 901-entry mantissa LUT.
#[inline]
fn log10_u64_fixed(value: u64) -> u64 {
    if value <= 1 {
        return 0;
    }
    let (decade, mant_x100) = if value < 1_000_000 {
        if value < 1_000 {
            if value < 10 {
                (0u32, value.saturating_mul(100))
            } else if value < 100 {
                (1u32, value.saturating_mul(10))
            } else {
                (2u32, value)
            }
        } else if value < 10_000 {
            (3u32, value / 10)
        } else if value < 100_000 {
            (4u32, value / 100)
        } else {
            (5u32, value / 1_000)
        }
    } else {
        let d = value.ilog10();
        let k = d.saturating_sub(2);
        let shifted = value >> k;
        let k_idx = usize::try_from(k).unwrap_or(17);
        let (magic, shift) = DIV5_MAGIC.get(k_idx).copied().unwrap_or((0, 0));
        let m = u64::try_from(u128::from(shifted).saturating_mul(u128::from(magic)) >> shift)
            .unwrap_or(1_000);
        (d, m)
    };
    let lut_idx = usize::try_from(mant_x100.clamp(100, 1_000).saturating_sub(100)).unwrap_or(900);
    let frac = u64::from(MANT_FRAC_LUT.get(lut_idx).copied().unwrap_or(10_000));
    u64::from(decade)
        .saturating_mul(10_000)
        .saturating_add(frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_map_survives_remount_and_rechecks_the_current_projection() -> Result<(), &'static str> {
        use iced::advanced::Renderer as _;
        use iced::advanced::graphics::geometry::Renderer as _;
        use iced::advanced::renderer::Headless as _;
        use iced::futures::FutureExt as _;

        let mut renderer = Renderer::new(font_sans(), iced::Pixels(14.0), Some("tiny-skia"))
            .now_or_never()
            .flatten()
            .ok_or("missing software renderer")?;
        let cache = GapMapCache::default();
        let dots = [GapMapDot {
            label: "Loan".to_owned(),
            size_usd_whole: 10_000,
            gap_bps: 90,
            needs_attention: false,
            is_critical: false,
            is_selected: true,
        }];
        let palette = DesktopTheme::light().palette;
        let size = Size::new(600.0, 184.0);
        let mut visible = None;
        for redacted in [false, false, true, false] {
            renderer.reset(Rectangle::with_size(size));
            let program = build_gap_map_program(&dots, redacted, &palette);
            let layers = <RetainedGapMap as canvas::Program<()>>::draw(
                &RetainedGapMap {
                    cache: &cache,
                    program,
                },
                &(),
                &renderer,
                &Theme::Light,
                Rectangle::with_size(size),
                mouse::Cursor::Unavailable,
            );
            let saved = cache.saved.take().ok_or("chart discarded on unmount")?;
            cache.saved.set(Some(saved));
            for layer in layers {
                renderer.draw_geometry(layer);
            }
            let pixels = renderer.screenshot(Size::new(600, 184), 1.0, Color::WHITE);
            if let Some(first) = &visible {
                if (first == &pixels) == redacted {
                    return Err("unexpected chart pixels after remount");
                }
            } else {
                visible = Some(pixels);
            }
        }
        Ok(())
    }

    #[test]
    fn scatter_cells_keep_the_first_marker_per_category() {
        // Exercise both the grid and the sparse fallback, including a point past the edge.
        for width in [320.0, 4096.0] {
            let mut first = scatter_cell_filter(width, 184.0, 500);
            for category in 0..3 {
                assert!(first(category, 40.0, 24.0));
                assert!(!first(category, 43.9, 27.9));
                assert!(first(category, 44.0, 24.0));
                assert!(first(category, 40.0, 28.0));
                assert!(first(category, width + 4.0, 0.0));
                assert!(first(category, 0.0, 4.0));
                assert!(!first(category, width + 4.0, 0.0));
            }
        }
    }

    #[test]
    fn gap_map_key_keeps_the_full_gap_and_each_flag_independent() {
        let palette = DesktopTheme::light().palette;
        let mut keys = HashSet::new();
        for gap_bps in [u32::MAX, u32::MAX >> 1] {
            for flags in 0..8 {
                let dots = [GapMapDot {
                    label: String::new(),
                    size_usd_whole: 10_000,
                    gap_bps,
                    needs_attention: flags & 1 != 0,
                    is_critical: flags & 2 != 0,
                    is_selected: flags & 4 != 0,
                }];
                assert!(keys.insert(build_gap_map_program(&dots, false, &palette).cache_key));
            }
        }
    }

    #[test]
    fn scatter_log_x_places_100k_on_100k_tick() {
        let dot_100k = scatter_log_x_frac(100_000, SCATTER_X_MIN_USD, SCATTER_X_MAX_USD);
        let tick_100k = scatter_log_x_frac(100_000, SCATTER_X_MIN_USD, SCATTER_X_MAX_USD);
        assert!((dot_100k - tick_100k).abs() < f32::EPSILON);

        // 124,450 USDC MUST plot strictly to the right of the 100k tick (never between 25k and 50k!)
        let dot_124k = scatter_log_x_frac(124_450, SCATTER_X_MIN_USD, SCATTER_X_MAX_USD);
        let tick_50k = scatter_log_x_frac(50_000, SCATTER_X_MIN_USD, SCATTER_X_MAX_USD);
        let tick_200k = scatter_log_x_frac(200_000, SCATTER_X_MIN_USD, SCATTER_X_MAX_USD);
        assert!(tick_50k < tick_100k);
        assert!(dot_124k > tick_100k && dot_124k < tick_200k);
    }

    #[test]
    fn scatter_log_y_separates_low_bps_and_is_monotonic() {
        let y36 = scatter_log_y_frac(36, SCATTER_Y_MIN_BPS, 500);
        let y52 = scatter_log_y_frac(52, SCATTER_Y_MIN_BPS, 500);
        let y250 = scatter_log_y_frac(250, SCATTER_Y_MIN_BPS, 500);
        assert!(y36 < y52 && y52 < y250);
        // Log spacing gives at least 8% vertical separation between 36 bps and 52 bps
        assert!(y52 - y36 > 0.08);
    }

    #[test]
    fn gap_map_ignores_labels_outside_the_first_two_critical_dots() {
        let dot = |label: &str, gap_bps, is_critical, is_selected| GapMapDot {
            label: label.to_owned(),
            size_usd_whole: 10_000,
            gap_bps,
            needs_attention: true,
            is_critical,
            is_selected,
        };
        let mut dots = [
            dot("Caution", 249, false, false),
            dot("Health", 40, true, false),
            dot("Cap", 250, false, false),
            dot("Selected", 900, true, true),
        ];
        let palette = DesktopTheme::light().palette;
        let full = build_gap_map_program(&dots, false, &palette);
        let [caution, _, _, selected] = &mut dots;
        caution.label.clear();
        selected.label.clear();
        let sparse = build_gap_map_program(&dots, false, &palette);
        assert_eq!(sparse.cache_key, full.cache_key);
        assert_eq!(sparse.outliers, full.outliers);
        assert_eq!(
            sparse.outliers,
            [
                (10_000, 40, "Health · 40 bps".to_owned()),
                (10_000, 250, "Cap · 250 bps".to_owned())
            ]
        );
    }

    #[test]
    fn history_x_for_matches_endpoints_and_midpoint() {
        assert!((history_x_for(0, 7, 44.0, 600.0) - 44.0).abs() < 1e-4);
        assert!((history_x_for(3, 7, 44.0, 600.0) - 344.0).abs() < 1e-4);
        assert!((history_x_for(6, 7, 44.0, 600.0) - 644.0).abs() < 1e-4);
    }

    #[test]
    fn strata_microbar_shared_scale_differentiates_layers_and_omits_slivers() {
        let top_layer = StrataMicrobarData {
            cost_bps: 41,
            earned_bps: 740,
            incentive_bps: 260,
        };
        let lower_layer = StrataMicrobarData {
            cost_bps: 29,
            earned_bps: 370,
            incentive_bps: 0,
        };
        let shared_max = 1_000_u32;

        let (z1, c1, e1, i1) = compute_strata_microbar_px_scaled(top_layer, 172.0, shared_max);
        let (z2, c2, e2, i2) = compute_strata_microbar_px_scaled(lower_layer, 172.0, shared_max);

        // Identical fixed-zero origin across rows
        assert!((z1 - z2).abs() < f32::EPSILON);
        // Earned yield reflects exact 2:1 relative ratio on the shared basis
        assert!(e1 > e2 * 1.9 && e1 < e2 * 2.1);
        assert!(i1 >= MICROBAR_MIN_SLIVER_PX);
        assert!((i2 - 0.0).abs() < f32::EPSILON);
        // Sub-2px cost sliver (29/1000 * 49.6px ≈ 1.44px) is omitted cleanly; 41 bps (≈ 2.03px) shows
        assert!(c1 >= MICROBAR_MIN_SLIVER_PX);
        assert!((c2 - 0.0).abs() < f32::EPSILON);

        // Equal earned and incentive bps share the exact same horizontal pixels-per-bps scale
        let balanced = StrataMicrobarData {
            cost_bps: 0,
            earned_bps: 500,
            incentive_bps: 500,
        };
        let (_zb, _cb, eb, ib) = compute_strata_microbar_px_scaled(balanced, 172.0, shared_max);
        assert!((eb - ib).abs() < 0.05);
    }

    #[test]
    fn all_chart_canvas_cache_keys_invalidate_on_cvd_and_contrast_toggles() {
        use hpm_desktop_theme::{
            ContrastPreference, CvdPreference, GlacierAppearance, ThemeConfig,
        };

        let sample_points = vec![
            HistoryChartPoint {
                label: "11-20".to_owned(),
                mark_scaled: Some(4_000),
                realizable_scaled: Some(3_900),
                gap_bps: Some(80),
                pinned: false,
            },
            HistoryChartPoint {
                label: "11-21".to_owned(),
                mark_scaled: Some(6_500),
                realizable_scaled: Some(6_300),
                gap_bps: Some(120),
                pinned: true,
            },
        ];
        let sample_stages = vec![
            PearlStage {
                label: "Wave 0".to_owned(),
                state: 2,
                is_diamond: false,
            },
            PearlStage {
                label: "Transit".to_owned(),
                state: 1,
                is_diamond: true,
            },
        ];
        let sample_dots = vec![GapMapDot {
            label: "ETH/USDC".to_owned(),
            size_usd_whole: 120_000,
            gap_bps: 280,
            needs_attention: true,
            is_critical: true,
            is_selected: false,
        }];
        let sample_micro = StrataMicrobarData {
            cost_bps: 45,
            earned_bps: 420,
            incentive_bps: 180,
        };

        for appearance in [GlacierAppearance::Light, GlacierAppearance::Dark] {
            let base_cfg = ThemeConfig {
                appearance,
                contrast: ContrastPreference::Standard,
                cvd: CvdPreference::Off,
                ..ThemeConfig::LIGHT
            };
            let cvd_cfg = ThemeConfig {
                cvd: CvdPreference::Plus,
                ..base_cfg
            };
            let hc_cfg = ThemeConfig {
                contrast: ContrastPreference::More,
                ..base_cfg
            };

            let base_p = GlacierPalette::resolve(base_cfg);
            let cvd_p = GlacierPalette::resolve(cvd_cfg);
            let hc_p = GlacierPalette::resolve(hc_cfg);

            assert!(std::mem::size_of::<StrataMicrobarProgram>() <= 200);
            assert!(std::mem::size_of::<EquityCurveProgram>() <= 256);
            assert!(std::mem::size_of::<ExitGapStripProgram>() <= 160);
            assert!(std::mem::size_of::<PearlChainProgram>() <= 256);
            assert!(std::mem::size_of::<GapMapProgram>() <= 256);

            let micro_base = StrataMicrobarProgram {
                data: sample_micro,
                shared_scale_bps: Some(1_000),
                colors: StrataMicrobarColors::from_palette(&base_p),
            }
            .cache_key();
            let micro_cvd = StrataMicrobarProgram {
                data: sample_micro,
                shared_scale_bps: Some(1_000),
                colors: StrataMicrobarColors::from_palette(&cvd_p),
            }
            .cache_key();
            let micro_hc = StrataMicrobarProgram {
                data: sample_micro,
                shared_scale_bps: Some(1_000),
                colors: StrataMicrobarColors::from_palette(&hc_p),
            }
            .cache_key();
            assert_ne!(micro_base, micro_cvd);
            assert_ne!(micro_base, micro_hc);

            let shared_series = Arc::new(SharedHistorySeries::from_points(sample_points.clone()));
            let eq_base = EquityCurveProgram {
                series: Arc::clone(&shared_series),
                y_axis: None,
                colors: EquityCurveColors::from_palette(&base_p),
            }
            .cache_key();
            let eq_cvd = EquityCurveProgram {
                series: Arc::clone(&shared_series),
                y_axis: None,
                colors: EquityCurveColors::from_palette(&cvd_p),
            }
            .cache_key();
            let eq_hc = EquityCurveProgram {
                series: Arc::clone(&shared_series),
                y_axis: None,
                colors: EquityCurveColors::from_palette(&hc_p),
            }
            .cache_key();
            assert_ne!(eq_base, eq_cvd);
            assert_ne!(eq_base, eq_hc);

            let gap_strip_base = ExitGapStripProgram {
                series: Arc::clone(&shared_series),
                colors: ExitGapStripColors::from_palette(&base_p),
            }
            .cache_key();
            let gap_strip_cvd = ExitGapStripProgram {
                series: Arc::clone(&shared_series),
                colors: ExitGapStripColors::from_palette(&cvd_p),
            }
            .cache_key();
            let gap_strip_hc = ExitGapStripProgram {
                series: Arc::clone(&shared_series),
                colors: ExitGapStripColors::from_palette(&hc_p),
            }
            .cache_key();
            assert_ne!(gap_strip_base, gap_strip_cvd);
            assert_ne!(gap_strip_base, gap_strip_hc);

            let pearl_base = PearlChainProgram {
                stages: sample_stages.clone(),
                colors: PearlChainColors::from_palette(&base_p),
            }
            .cache_key();
            let pearl_cvd = PearlChainProgram {
                stages: sample_stages.clone(),
                colors: PearlChainColors::from_palette(&cvd_p),
            }
            .cache_key();
            let pearl_hc = PearlChainProgram {
                stages: sample_stages.clone(),
                colors: PearlChainColors::from_palette(&hc_p),
            }
            .cache_key();
            assert_ne!(pearl_base, pearl_cvd);
            assert_ne!(pearl_base, pearl_hc);

            let map_base = build_gap_map_program(&sample_dots, false, &base_p).cache_key;
            let map_cvd = build_gap_map_program(&sample_dots, false, &cvd_p).cache_key;
            let map_hc = build_gap_map_program(&sample_dots, false, &hc_p).cache_key;
            assert_ne!(map_base, map_cvd);
            assert_ne!(map_base, map_hc);
        }
    }

    fn reference_log10_u64_fixed(value: u64) -> u64 {
        const MANT_LUT: [(u64, u64); 19] = [
            (100, 0),
            (150, 1_761),
            (200, 3_010),
            (250, 3_979),
            (300, 4_771),
            (350, 5_441),
            (400, 6_021),
            (450, 6_532),
            (500, 6_990),
            (550, 7_404),
            (600, 7_782),
            (650, 8_129),
            (700, 8_451),
            (750, 8_751),
            (800, 9_031),
            (850, 9_294),
            (900, 9_542),
            (950, 9_777),
            (1_000, 10_000),
        ];
        if value <= 1 {
            return 0;
        }
        let mut decade: u64 = 0;
        let mut pow10: u64 = 1;
        while pow10 <= value / 10 {
            pow10 = pow10.saturating_mul(10);
            decade = decade.saturating_add(1);
        }
        let mant_x100 = if pow10 >= 100 {
            value / (pow10 / 100)
        } else {
            value.saturating_mul(100) / pow10
        }
        .clamp(100, 1_000);
        let mut frac = 10_000_u64;
        for pair in MANT_LUT.windows(2) {
            if let [(x0, y0), (x1, y1)] = *pair
                && mant_x100 >= x0
                && mant_x100 <= x1
            {
                let span_x = x1.saturating_sub(x0).max(1);
                frac = y0.saturating_add(
                    y1.saturating_sub(y0)
                        .saturating_mul(mant_x100.saturating_sub(x0))
                        / span_x,
                );
                break;
            }
        }
        decade.saturating_mul(10_000).saturating_add(frac)
    }

    #[test]
    fn fast_log10_and_scatter_scale_match_reference_bit_for_bit() {
        for v in 0..=10_000u64 {
            assert_eq!(log10_u64_fixed(v), reference_log10_u64_fixed(v), "v={v}");
        }
        let mut pow = 1u64;
        for _ in 0..20 {
            for delta in [-2i64, -1, 0, 1, 2] {
                let v = if delta < 0 {
                    pow.saturating_sub(delta.unsigned_abs())
                } else {
                    pow.saturating_add(delta.unsigned_abs())
                };
                assert_eq!(log10_u64_fixed(v), reference_log10_u64_fixed(v), "v={v}");
            }
            pow = pow.saturating_mul(10);
        }
        for v in (u64::MAX - 16)..=u64::MAX {
            assert_eq!(log10_u64_fixed(v), reference_log10_u64_fixed(v), "v={v}");
        }
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..5_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            assert_eq!(
                log10_u64_fixed(state),
                reference_log10_u64_fixed(state),
                "rand v={state}"
            );
        }
        for (min, max) in [
            (1u64, 2u64),
            (10, 500),
            (SCATTER_X_MIN_USD, SCATTER_X_MAX_USD),
            (999_999, 1_000_000),
            (1, u64::MAX),
        ] {
            let scale = scatter_log_scale(min, max);
            let lo = min.max(1);
            let hi = max.max(lo.saturating_add(1));
            let log_lo = reference_log10_u64_fixed(lo);
            let span = reference_log10_u64_fixed(hi).saturating_sub(log_lo).max(1);
            for sample in [0u64, 1, lo, lo.saturating_add(1), hi / 2, hi, u64::MAX] {
                let log_v = reference_log10_u64_fixed(sample.clamp(lo, hi));
                let expected_num = log_v.saturating_sub(log_lo).saturating_mul(10_000) / span;
                let expected =
                    f32::from(u16::try_from(expected_num.min(10_000)).unwrap_or(10_000)) / 10_000.0;
                assert_eq!(scale(sample).to_bits(), expected.to_bits());
            }
        }
    }
}
