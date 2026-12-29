//! Panoramic `ui-v3` brand art surfaces, protocol provenance strip, radial constellation rays,
//! dark-header Alpine Peak mark, and **The Latch** seal/TTL ring (`SPEC-16 §5.4 & §6.1`).
//!
//! All raster assets are decoded offline from embedded pre-masked RGBA PNGs in
//! `hpm-desktop-theme` (zero network requests, zero `unsafe`). Decorative horizon artwork is
//! automatically omitted under `ContrastPreference::More` and `CvdPreference::Plus`.

use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::f32::consts::PI;
use std::hash::{Hash, Hasher};
use std::sync::OnceLock;

use hpm_desktop_theme::{
    DesktopTheme, GlacierPalette, REVIEW_CONTOUR_FIELD_DARK_PNG, REVIEW_CONTOUR_FIELD_LIGHT_PNG,
    evaluate_latch_ring,
};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Geometry, LineCap, LineJoin, Path, Stroke, Text};
use iced::widget::{container, image, row, stack, text};
use iced::{
    Alignment, Background, Color, ContentFit, Element, Length, Point, Rectangle, Renderer, Size,
    Theme,
};

use crate::color::{font_sans, font_sans_medium, to_iced};

static LIGHT_HORIZON_HANDLE: OnceLock<image::Handle> = OnceLock::new();
static DARK_HORIZON_HANDLE: OnceLock<image::Handle> = OnceLock::new();

#[derive(Default)]
struct CachedHorizonState {
    cache: canvas::Cache,
    last_key: Cell<Option<u64>>,
}

fn hash_color(c: Color, h: &mut DefaultHasher) {
    c.r.to_bits().hash(h);
    c.g.to_bits().hash(h);
    c.b.to_bits().hash(h);
    c.a.to_bits().hash(h);
}

fn decode_png_handle_once(png_bytes: &'static [u8]) -> image::Handle {
    match ::image::load_from_memory_with_format(png_bytes, ::image::ImageFormat::Png) {
        Ok(decoded) => {
            let rgba = decoded.into_rgba8();
            image::Handle::from_rgba(rgba.width(), rgba.height(), rgba.into_raw())
        }
        Err(_) => image::Handle::from_bytes(png_bytes),
    }
}

/// Return the cached offline pre-decoded RGBA [`image::Handle`] for the `ui-v3` concentric
/// monolith artwork (decoded once per process lifetime — zero PNG re-decode per renderer/frame!).
#[must_use]
pub fn contour_horizon_handle(is_dark: bool) -> &'static image::Handle {
    if is_dark {
        DARK_HORIZON_HANDLE.get_or_init(|| decode_png_handle_once(REVIEW_CONTOUR_FIELD_DARK_PNG))
    } else {
        LIGHT_HORIZON_HANDLE.get_or_init(|| decode_png_handle_once(REVIEW_CONTOUR_FIELD_LIGHT_PNG))
    }
}

/// Render the full-bleed stippled concentric monolith horizon seamlessly transitioning from
/// `glacier-field` above into `canvas` below (`ui-v3/review-1440.png` parity).
///
/// Automatically collapses to a crisp editorial hairline when `omit_decorative_artwork` is set
/// (`ContrastPreference::More` or `CvdPreference::Plus`).
#[must_use]
pub fn contour_horizon_band<'a, Message: 'a>(
    theme: &DesktopTheme,
    height_px: f32,
) -> Element<'a, Message> {
    let p = &theme.palette;
    if theme.materials.omit_decorative_artwork {
        let accent = if theme.is_dark() {
            to_iced(p.glacier)
        } else {
            to_iced(p.line_control)
        };
        return container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(1.5))
            .style(move |_t| container::Style {
                background: Some(Background::Color(accent)),
                ..container::Style::default()
            })
            .into();
    }

    let handle = contour_horizon_handle(theme.is_dark()).clone();
    let backdrop = Canvas::new(HorizonBackdropProgram {
        field_color: to_iced(p.glacier_field),
        canvas_color: to_iced(p.canvas),
        split_ratio: if theme.is_dark() { 0.48 } else { 0.44 },
    })
    .width(Length::Fill)
    .height(Length::Fixed(height_px));

    let art = image(handle)
        .width(Length::Fill)
        .height(Length::Fixed(height_px))
        .content_fit(ContentFit::Fill)
        .filter_method(image::FilterMethod::Linear);

    // Strictly `.clip(true)` so raster artwork never overflows above or below its horizon slot.
    container(
        stack![backdrop, art]
            .width(Length::Fill)
            .height(Length::Fixed(height_px)),
    )
    .width(Length::Fill)
    .height(Length::Fixed(height_px))
    .clip(true)
    .into()
}

#[derive(Clone, Copy)]
struct HorizonBackdropProgram {
    field_color: Color,
    canvas_color: Color,
    split_ratio: f32,
}

impl<Message> canvas::Program<Message> for HorizonBackdropProgram {
    type State = CachedHorizonState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut h = DefaultHasher::new();
        hash_color(self.field_color, &mut h);
        hash_color(self.canvas_color, &mut h);
        self.split_ratio.to_bits().hash(&mut h);
        let key = h.finish();
        if state.last_key.get() != Some(key) {
            state.cache.clear();
            state.last_key.set(Some(key));
        }

        vec![state.cache.draw(renderer, bounds.size(), |frame| {
            let w = bounds.width;
            let h = bounds.height;
            let split_y = h * self.split_ratio;
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, split_y), self.field_color);
            frame.fill_rectangle(
                Point::new(0.0, split_y),
                Size::new(w, (h - split_y).max(0.0)),
                self.canvas_color,
            );
        })]
    }
}

/// Render the dark-header luminous `Glacier` alpine peak brand mark (`ui-v3` header bar).
///
/// Uses canonical alpenglow poppy (`GlacierPalette::DARK.glacier`) + `on_glacier` strata so
/// the mark glows crisply on both Light (`#211120`) and Dark (`#381e31`) `glacier-field` chrome.
#[must_use]
pub fn alpine_peak_on_field<'a, Message: 'a>(
    theme: &DesktopTheme,
    size_px: f32,
) -> Element<'a, Message> {
    let poppy = to_iced(GlacierPalette::DARK.glacier);
    let cream = to_iced(theme.palette.on_glacier);
    Canvas::new(AlpineFieldMarkProgram { poppy, cream })
        .width(Length::Fixed(size_px))
        .height(Length::Fixed(size_px))
        .into()
}

#[derive(Clone, Copy)]
struct AlpineFieldMarkProgram {
    poppy: Color,
    cream: Color,
}

impl<Message> canvas::Program<Message> for AlpineFieldMarkProgram {
    type State = CachedHorizonState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut h = DefaultHasher::new();
        hash_color(self.poppy, &mut h);
        hash_color(self.cream, &mut h);
        let key = h.finish();
        if state.last_key.get() != Some(key) {
            state.cache.clear();
            state.last_key.set(Some(key));
        }

        vec![state.cache.draw(renderer, bounds.size(), |frame| {
            let side = bounds.width.min(bounds.height);
            let s = side / 20.0;
            let ox = (bounds.width - side) * 0.5;
            let oy = (bounds.height - side) * 0.5;
            let pt = |x: f32, y: f32| Point::new(ox + x * s, oy + y * s);

            let peak = Path::new(|b| {
                b.move_to(pt(10.0, 2.2));
                b.line_to(pt(17.2, 10.6));
                b.line_to(pt(2.8, 10.6));
                b.close();
            });
            frame.fill(&peak, self.poppy);
            let facet = Path::new(|b| {
                b.move_to(pt(10.0, 2.2));
                b.line_to(pt(12.2, 10.6));
                b.line_to(pt(17.2, 10.6));
                b.close();
            });
            frame.fill(&facet, self.cream.scale_alpha(0.28));

            frame.fill_rectangle(
                pt(2.6, 12.4),
                Size::new(14.8 * s, 1.35 * s),
                self.cream.scale_alpha(0.92),
            );
            frame.fill_rectangle(pt(4.2, 14.9), Size::new(11.6 * s, 1.3 * s), self.poppy);
            frame.fill_rectangle(
                pt(6.2, 17.3),
                Size::new(7.6 * s, 1.15 * s),
                self.cream.scale_alpha(0.60),
            );
        })]
    }
}

/// Monochrome geometric icon kind for the protocol provenance strip beneath the monolith.
#[derive(Clone, Copy, Debug)]
enum ProtoGlyph {
    HexCube,
    ArchA,
    PendleDisc,
    AcrossArc,
    UniDelta,
    SafeBox,
}

/// Render the quiet centered monochrome protocol verification strip (`ui-v3/review-1440.png`).
#[must_use]
pub fn protocol_provenance_strip<'a, Message: 'a>(theme: &DesktopTheme) -> Element<'a, Message> {
    let p = &theme.palette;
    let tint = if theme.is_dark() {
        to_iced(p.ink_2)
    } else {
        to_iced(p.glacier)
    };
    let items: [(ProtoGlyph, &'static str); 6] = [
        (ProtoGlyph::HexCube, "REVM 43"),
        (ProtoGlyph::ArchA, "Aave v3"),
        (ProtoGlyph::PendleDisc, "Pendle v4"),
        (ProtoGlyph::AcrossArc, "Across v3"),
        (ProtoGlyph::UniDelta, "Uniswap v4"),
        (ProtoGlyph::SafeBox, "Safe 1.4.1"),
    ];

    let mut strip = row![].spacing(34).align_y(Alignment::Center);
    for (kind, label) in items {
        let icon = Canvas::new(ProtoGlyphProgram { kind, color: tint })
            .width(Length::Fixed(14.0))
            .height(Length::Fixed(14.0));
        strip = strip.push(
            row![
                icon,
                text(label).size(13.5).font(font_sans_medium()).color(tint),
            ]
            .spacing(7)
            .align_y(Alignment::Center),
        );
    }

    container(strip)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .padding([10, 24])
        .into()
}

#[derive(Clone, Copy)]
struct ProtoGlyphProgram {
    kind: ProtoGlyph,
    color: Color,
}

impl<Message> canvas::Program<Message> for ProtoGlyphProgram {
    type State = CachedHorizonState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut h = DefaultHasher::new();
        std::mem::discriminant(&self.kind).hash(&mut h);
        hash_color(self.color, &mut h);
        let key = h.finish();
        if state.last_key.get() != Some(key) {
            state.cache.clear();
            state.last_key.set(Some(key));
        }

        vec![state.cache.draw(renderer, bounds.size(), |frame| {
            let s = bounds.width.min(bounds.height) / 14.0;
            let pt = |x: f32, y: f32| Point::new(x * s, y * s);
            let st = Stroke {
                width: 1.25 * s,
                line_cap: LineCap::Round,
                line_join: LineJoin::Round,
                ..Stroke::default()
            }
            .with_color(self.color.scale_alpha(0.86));

            match self.kind {
                ProtoGlyph::HexCube => {
                    let hex = Path::new(|b| {
                        for i in 0..6_u8 {
                            let a = -PI * 0.5 + f32::from(i) * (PI / 3.0);
                            let p = pt(7.0 + 5.2 * a.cos(), 7.0 + 5.2 * a.sin());
                            if i == 0 {
                                b.move_to(p);
                            } else {
                                b.line_to(p);
                            }
                        }
                        b.close();
                    });
                    frame.stroke(&hex, st);
                    frame.stroke(&Path::line(pt(7.0, 7.0), pt(7.0, 12.0)), st);
                    frame.stroke(&Path::line(pt(7.0, 7.0), pt(2.6, 4.5)), st);
                    frame.stroke(&Path::line(pt(7.0, 7.0), pt(11.4, 4.5)), st);
                }
                ProtoGlyph::ArchA => {
                    let arch = Path::new(|b| {
                        b.move_to(pt(3.0, 11.8));
                        b.line_to(pt(7.0, 2.4));
                        b.line_to(pt(11.0, 11.8));
                    });
                    frame.stroke(&arch, st);
                    frame.stroke(&Path::line(pt(4.5, 8.6), pt(9.5, 8.6)), st);
                }
                ProtoGlyph::PendleDisc => {
                    frame.stroke(&Path::circle(pt(7.0, 7.0), 5.0 * s), st);
                    frame.stroke(&Path::line(pt(7.0, 2.2), pt(7.0, 7.2)), st);
                    frame.stroke(&Path::line(pt(7.0, 7.2), pt(10.6, 7.2)), st);
                }
                ProtoGlyph::AcrossArc => {
                    let arc = Path::new(|b| {
                        b.move_to(pt(2.0, 10.2));
                        b.line_to(pt(7.0, 6.2));
                        b.line_to(pt(12.0, 10.2));
                    });
                    frame.stroke(&arc, st);
                    frame.fill(&Path::circle(pt(7.0, 3.6), 1.2 * s), self.color);
                    frame.stroke(&Path::line(pt(3.6, 11.2), pt(10.4, 11.2)), st);
                }
                ProtoGlyph::UniDelta => {
                    let tri = Path::new(|b| {
                        b.move_to(pt(7.0, 2.3));
                        b.line_to(pt(11.8, 11.4));
                        b.line_to(pt(2.2, 11.4));
                        b.close();
                    });
                    frame.stroke(&tri, st);
                }
                ProtoGlyph::SafeBox => {
                    let sq = Path::rounded_rectangle(
                        pt(2.3, 2.3),
                        Size::new(9.4 * s, 9.4 * s),
                        (1.8 * s).into(),
                    );
                    frame.stroke(&sq, st);
                    frame.fill(&Path::circle(pt(7.0, 7.0), 1.5 * s), self.color);
                }
            }
        })]
    }
}

/// Delicate architectural diagonal hairline connector rays flanking the centered seated
/// `Unsigned export` focal card (`ui-v3/review-1440.png` & `review-1440-dark-cvd.png`).
#[must_use]
pub fn constellation_rays_canvas<'a, Message: 'a>(
    left_label: String,
    right_label: String,
    card_width_px: f32,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    Canvas::new(ConstellationRaysProgram {
        left_label,
        right_label,
        card_width_px,
        line_color: to_iced(p.line_control).scale_alpha(if theme.is_dark() { 0.45 } else { 0.55 }),
        dot_color: to_iced(p.glacier),
        text_color: to_iced(p.ink_2),
        omit_decorative: theme.materials.omit_decorative_artwork,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

struct ConstellationRaysProgram {
    left_label: String,
    right_label: String,
    card_width_px: f32,
    line_color: Color,
    dot_color: Color,
    text_color: Color,
    omit_decorative: bool,
}

impl<Message> canvas::Program<Message> for ConstellationRaysProgram {
    type State = CachedHorizonState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut h = DefaultHasher::new();
        self.left_label.hash(&mut h);
        self.right_label.hash(&mut h);
        self.card_width_px.to_bits().hash(&mut h);
        hash_color(self.line_color, &mut h);
        hash_color(self.dot_color, &mut h);
        hash_color(self.text_color, &mut h);
        self.omit_decorative.hash(&mut h);
        let key = h.finish();
        if state.last_key.get() != Some(key) {
            state.cache.clear();
            state.last_key.set(Some(key));
        }

        vec![state.cache.draw(renderer, bounds.size(), |frame| {
            if self.omit_decorative || bounds.width < self.card_width_px + 280.0 {
                return;
            }
            let w = bounds.width;
            let h = bounds.height;
            let cx = w * 0.5;
            let half_card = self.card_width_px * 0.5;
            let left_card_x = cx - half_card;
            let right_card_x = cx + half_card;
            let ray_stroke = Stroke::default()
                .with_color(self.line_color)
                .with_width(1.0);

            // Left upper diagonal ray (drawn strictly outside card shoulders so nothing overlaps focal card)
            let l_start = Point::new(0.0, 14.0);
            let l_end = Point::new((left_card_x - 16.0).max(0.0), h * 0.44);
            if left_card_x > 40.0 {
                frame.stroke(&Path::line(l_start, l_end), ray_stroke);
                let l_dot_t = 0.56;
                let l_dot = Point::new(
                    l_start.x + (l_end.x - l_start.x) * l_dot_t,
                    l_start.y + (l_end.y - l_start.y) * l_dot_t,
                );
                frame.fill(&Path::circle(l_dot, 2.8), self.dot_color);
            }

            // Right upper diagonal ray
            let r_start = Point::new(w, 14.0);
            let r_end = Point::new((right_card_x + 16.0).min(w), h * 0.44);
            if w - right_card_x > 40.0 {
                frame.stroke(&Path::line(r_start, r_end), ray_stroke);
                let r_dot_t = 0.56;
                let r_dot = Point::new(
                    r_start.x + (r_end.x - r_start.x) * r_dot_t,
                    r_start.y + (r_end.y - r_start.y) * r_dot_t,
                );
                frame.fill(&Path::circle(r_dot, 2.8), self.dot_color);
            }

            // Crisp left/right callout labels positioned clearly below diagonal rays (zero overlap!)
            let lx = (w * 0.030).max(24.0);
            let ly = 72.0;
            frame.stroke(
                &Path::circle(Point::new(lx + 4.0, ly + 7.5), 3.4),
                Stroke::default()
                    .with_color(self.text_color)
                    .with_width(1.1),
            );
            frame.fill_text(Text {
                content: self.left_label.clone(),
                position: Point::new(lx + 14.0, ly),
                color: self.text_color,
                size: 11.8.into(),
                font: font_sans(),
                ..Text::default()
            });

            let approx_rw =
                f32::from(u16::try_from(self.right_label.len().min(42)).unwrap_or(18)) * 6.1;
            let rx = (w - (w * 0.032).max(24.0) - approx_rw).max(right_card_x + 28.0);
            let check = Path::new(|b| {
                b.move_to(Point::new(rx - 13.0, ly + 7.6));
                b.line_to(Point::new(rx - 10.6, ly + 10.0));
                b.line_to(Point::new(rx - 6.8, ly + 5.2));
            });
            frame.stroke(
                &check,
                Stroke {
                    width: 1.2,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Stroke::default()
                }
                .with_color(self.text_color),
            );
            frame.fill_text(Text {
                content: self.right_label.clone(),
                position: Point::new(rx, ly),
                color: self.text_color,
                size: 11.8.into(),
                font: font_sans(),
                ..Text::default()
            });
        })]
    }
}

/// Render **The Latch** ring (`SPEC-16 §6.1`): clockwise `340ms` seal drawing seamlessly
/// converting into the counterclockwise remaining `SimulationCertificate` TTL countdown ring.
#[must_use]
pub fn latch_ring<'a, Message: 'a>(
    seal_progress: f32,
    ttl_fraction: f32,
    is_caution: bool,
    is_expired: bool,
    on_field: bool,
    theme: &DesktopTheme,
    size_px: f32,
) -> Element<'a, Message> {
    let phase = theme.motion.seal_phase(seal_progress);
    let (is_sealing_cw, arc_frac) = evaluate_latch_ring(phase, ttl_fraction);
    Canvas::new(LatchRingProgram {
        colors: LatchRingColors::from_palette(&theme.palette),
        is_sealing_cw,
        arc_frac,
        is_caution,
        is_expired,
        on_field,
    })
    .width(Length::Fixed(size_px))
    .height(Length::Fixed(size_px))
    .into()
}

#[derive(Clone, Copy)]
struct LatchRingColors {
    palette_key: u64,
    on_glacier: Color,
    lagoon_ink: Color,
    saffron_ink: Color,
    garnet_mark: Color,
    line_hair: Color,
}

impl LatchRingColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = DefaultHasher::new();
        p.config.hash(&mut h);
        [
            p.on_glacier.argb_u32,
            p.lagoon_ink.argb_u32,
            p.saffron_ink.argb_u32,
            p.garnet_mark.argb_u32,
            p.line_hair.argb_u32,
        ]
        .hash(&mut h);
        Self {
            palette_key: h.finish(),
            on_glacier: to_iced(p.on_glacier),
            lagoon_ink: to_iced(p.lagoon_ink),
            saffron_ink: to_iced(p.saffron_ink),
            garnet_mark: to_iced(p.garnet_mark),
            line_hair: to_iced(p.line_hair),
        }
    }
}

#[derive(Clone, Copy)]
struct LatchRingProgram {
    colors: LatchRingColors,
    is_sealing_cw: bool,
    arc_frac: f32,
    is_caution: bool,
    is_expired: bool,
    on_field: bool,
}

impl LatchRingProgram {
    fn cache_key(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.is_sealing_cw.hash(&mut h);
        self.arc_frac.to_bits().hash(&mut h);
        self.is_caution.hash(&mut h);
        self.is_expired.hash(&mut h);
        self.on_field.hash(&mut h);
        self.colors.palette_key.hash(&mut h);
        h.finish()
    }
}

impl<Message> canvas::Program<Message> for LatchRingProgram {
    type State = CachedHorizonState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key();
        if state.last_key.get() != Some(key) {
            state.cache.clear();
            state.last_key.set(Some(key));
        }

        vec![state.cache.draw(renderer, bounds.size(), |frame| {
            let c = self.colors;
            let side = bounds.width.min(bounds.height);
            let center = Point::new(bounds.width * 0.5, bounds.height * 0.5);
            let r = (side * 0.5) - 2.2;

            let track_color = if self.on_field {
                c.on_glacier.scale_alpha(0.22)
            } else {
                c.line_hair
            };
            frame.stroke(
                &Path::circle(center, r),
                Stroke::default().with_color(track_color).with_width(1.5),
            );

            let ring_color = if self.is_expired {
                c.garnet_mark
            } else if self.is_caution {
                c.saffron_ink
            } else {
                c.lagoon_ink
            };

            let sweep_frac = if self.is_expired {
                1.0
            } else {
                self.arc_frac.clamp(0.0, 1.0)
            };
            if sweep_frac > 0.01 {
                let steps = 32_u16;
                let dir = if self.is_sealing_cw { 1.0 } else { -1.0 };
                let sweep = sweep_frac * 2.0 * PI * dir;
                let arc = Path::new(|b| {
                    for i in 0..=steps {
                        let frac = f32::from(i) / f32::from(steps);
                        let angle = -PI * 0.5 + sweep * frac;
                        let pt = Point::new(center.x + r * angle.cos(), center.y + r * angle.sin());
                        if i == 0 {
                            b.move_to(pt);
                        } else {
                            b.line_to(pt);
                        }
                    }
                });
                frame.stroke(
                    &arc,
                    Stroke {
                        width: (side * 0.105).clamp(1.6, 2.4),
                        line_cap: LineCap::Round,
                        ..Stroke::default()
                    }
                    .with_color(ring_color),
                );
            }

            // Inner sealed center dot or checkmark
            let s = side / 20.0;
            if self.is_expired {
                frame.stroke(
                    &Path::line(
                        Point::new(center.x, center.y - 3.6 * s),
                        Point::new(center.x, center.y + 1.0 * s),
                    ),
                    Stroke {
                        width: 1.7 * s,
                        line_cap: LineCap::Round,
                        ..Stroke::default()
                    }
                    .with_color(ring_color),
                );
                frame.fill(
                    &Path::circle(Point::new(center.x, center.y + 3.4 * s), 0.9 * s),
                    ring_color,
                );
            } else if !self.is_sealing_cw || self.arc_frac >= 0.75 {
                frame.fill(&Path::circle(center, 3.0 * s), ring_color);
            }
        })]
    }
}

#[cfg(test)]
mod tests {
    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, GlacierAppearance, GlacierPalette, ThemeConfig,
    };

    use super::{LatchRingColors, LatchRingProgram};

    #[test]
    fn latch_ring_cache_key_invalidates_on_cvd_and_contrast_toggles() {
        assert!(
            std::mem::size_of::<LatchRingProgram>() <= 128,
            "LatchRingProgram must stay compact and never embed GlacierPalette (got {} B)",
            std::mem::size_of::<LatchRingProgram>()
        );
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

            let make_key = |cfg: ThemeConfig| {
                let p = GlacierPalette::resolve(cfg);
                LatchRingProgram {
                    colors: LatchRingColors::from_palette(&p),
                    is_sealing_cw: false,
                    arc_frac: 0.72,
                    is_caution: false,
                    is_expired: false,
                    on_field: false,
                }
                .cache_key()
            };

            assert_ne!(make_key(base_cfg), make_key(cvd_cfg));
            assert_ne!(make_key(base_cfg), make_key(hc_cfg));
        }
    }
}
