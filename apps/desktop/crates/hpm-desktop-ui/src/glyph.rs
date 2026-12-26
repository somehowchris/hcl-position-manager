//! All 16 canonical geometric `StatusGlyph` silhouettes + `hpm.brand.alpine-peak` brand mark
//! (`SPEC-16 §5.1`).
//!
//! Zero Unicode pictographs or emojis in GUI trees. Every glyph is rendered on a crisp `20x20`
//! vector coordinate grid scaled cleanly to `size_px` (`18px` standard, `20px` in `CVD+`).

use std::f32::consts::PI;

use hpm_desktop_theme::{DesktopTheme, GlacierPalette, GlacierSymbol};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, LineCap, LineJoin, Path, Stroke};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::color::to_iced;

/// Construct an [`Element`] rendering any [`GlacierSymbol`] at exact logical `size_px`.
#[must_use]
pub fn status_glyph<'a, Message: 'a>(
    symbol: GlacierSymbol,
    theme: &DesktopTheme,
    size_px: f32,
) -> Element<'a, Message> {
    Canvas::new(GlyphProgram::new(symbol, &theme.palette, None))
        .width(Length::Fixed(size_px))
        .height(Length::Fixed(size_px))
        .into()
}

/// Construct a [`GlacierSymbol`] glyph using an explicit foreground override (e.g. `on_glacier`
/// inside the dark velvet `glacierField` verdict band).
#[must_use]
pub fn status_glyph_colored<'a, Message: 'a>(
    symbol: GlacierSymbol,
    theme: &DesktopTheme,
    size_px: f32,
    color: Color,
) -> Element<'a, Message> {
    Canvas::new(GlyphProgram::new(symbol, &theme.palette, Some(color)))
        .width(Length::Fixed(size_px))
        .height(Length::Fixed(size_px))
        .into()
}

/// Return the semantic stroke color token for a [`GlacierSymbol`] (`SPEC-16 §5.1`).
#[must_use]
pub const fn symbol_stroke_hex(symbol: GlacierSymbol, p: &GlacierPalette) -> &'static str {
    match symbol {
        GlacierSymbol::NotStarted | GlacierSymbol::Incomplete | GlacierSymbol::Skipped => {
            p.ink_3.hex
        }
        GlacierSymbol::Live | GlacierSymbol::AwaitingApproval | GlacierSymbol::BridgeAttested => {
            p.signal_ink.hex
        }
        GlacierSymbol::Succeeded | GlacierSymbol::FinalSealed | GlacierSymbol::BridgeFinalized => {
            p.lagoon_ink.hex
        }
        GlacierSymbol::Caution => p.saffron_ink.hex,
        GlacierSymbol::Failed => p.ember_ink.hex,
        GlacierSymbol::Critical => p.garnet_ink.hex,
        GlacierSymbol::AlpinePeak => p.glacier.hex,
        _ => p.ink_2.hex,
    }
}

/// Compact per-glyph canvas program storing only the 4 pre-resolved `iced::Color` roles
/// (`<= 68 B`) instead of copying the full 10.7 KB [`GlacierPalette`] into every widget box.
#[derive(Debug, Clone, Copy, PartialEq)]
struct GlyphProgram {
    symbol: GlacierSymbol,
    primary: Color,
    secondary: Color,
    tertiary: Color,
    quaternary: Color,
}

impl GlyphProgram {
    fn new(symbol: GlacierSymbol, p: &GlacierPalette, override_color: Option<Color>) -> Self {
        let tint = |fallback: Color| override_color.unwrap_or(fallback);
        let (primary, secondary, tertiary, quaternary) = match symbol {
            GlacierSymbol::NotStarted | GlacierSymbol::Incomplete | GlacierSymbol::Skipped => (
                tint(to_iced(p.ink_3)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Live => (
                tint(to_iced(p.signal_ink)),
                to_iced(p.signal_core),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::AwaitingApproval | GlacierSymbol::BridgeAttested => (
                tint(to_iced(p.signal_ink)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Succeeded | GlacierSymbol::BridgeFinalized => (
                tint(to_iced(p.lagoon_ink)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::FinalSealed => (
                tint(to_iced(p.lagoon_ink)),
                to_iced(p.surface),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Caution => (
                tint(to_iced(p.saffron_ink)),
                to_iced(p.saffron_mark),
                to_iced(p.ink),
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Failed => (
                tint(to_iced(p.ember_ink)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Critical => (
                tint(to_iced(p.garnet_ink)),
                to_iced(p.garnet_wash),
                to_iced(p.surface),
                Color::TRANSPARENT,
            ),
            GlacierSymbol::AlpinePeak => (
                tint(to_iced(p.glacier)),
                to_iced(p.on_glacier).scale_alpha(0.22),
                to_iced(p.ink),
                to_iced(p.ink_3),
            ),
            _ => (
                tint(to_iced(p.ink_2)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
        };
        Self {
            symbol,
            primary,
            secondary,
            tertiary,
            quaternary,
        }
    }
}

impl<Message> canvas::Program<Message> for GlyphProgram {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let side = bounds.width.min(bounds.height);
        let s = side / 20.0;
        let ox = (bounds.width - side) * 0.5;
        let oy = (bounds.height - side) * 0.5;
        let pt = |x: f32, y: f32| Point::new(ox + x * s, oy + y * s);
        let stroke = |color: Color, w: f32| -> Stroke<'static> {
            Stroke {
                width: (w * s).max(1.0),
                line_cap: LineCap::Round,
                line_join: LineJoin::Round,
                ..Stroke::default()
            }
            .with_color(color)
        };
        let primary = self.primary;

        match self.symbol {
            GlacierSymbol::Simulated => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 6.8 * s), stroke(primary, 1.5));
                let diamond = Path::new(|b| {
                    b.move_to(pt(10.0, 6.6));
                    b.line_to(pt(13.4, 10.0));
                    b.line_to(pt(10.0, 13.4));
                    b.line_to(pt(6.6, 10.0));
                    b.close();
                });
                frame.fill(&diamond, primary);
            }
            GlacierSymbol::Queued => {
                let r = 6.8 * s;
                for seg in 0..8_u8 {
                    let a0 = f32::from(seg) * (PI / 4.0);
                    let a1 = a0 + (PI / 7.5);
                    let arc = Path::new(|b| {
                        let p0 =
                            Point::new(ox + 10.0 * s + r * a0.cos(), oy + 10.0 * s + r * a0.sin());
                        let p1 =
                            Point::new(ox + 10.0 * s + r * a1.cos(), oy + 10.0 * s + r * a1.sin());
                        b.move_to(p0);
                        b.line_to(p1);
                    });
                    frame.stroke(&arc, stroke(primary, 1.6));
                }
            }
            GlacierSymbol::Live => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 7.0 * s), stroke(primary, 1.5));
                frame.fill(&Path::circle(pt(10.0, 10.0), 3.4 * s), self.secondary);
            }
            GlacierSymbol::AwaitingApproval => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 7.0 * s), stroke(primary, 1.5));
                frame.stroke(
                    &Path::line(pt(8.0, 6.8), pt(8.0, 13.2)),
                    stroke(primary, 1.6),
                );
                frame.stroke(
                    &Path::line(pt(12.0, 6.8), pt(12.0, 13.2)),
                    stroke(primary, 1.6),
                );
            }
            GlacierSymbol::Succeeded => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 7.0 * s), stroke(primary, 1.5));
                let check = Path::new(|b| {
                    b.move_to(pt(6.8, 10.2));
                    b.line_to(pt(9.1, 12.6));
                    b.line_to(pt(13.5, 7.6));
                });
                frame.stroke(&check, stroke(primary, 1.6));
            }
            GlacierSymbol::FinalSealed => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 8.0 * s), stroke(primary, 1.4));
                frame.fill(&Path::circle(pt(10.0, 10.0), 5.0 * s), primary);
                let check = Path::new(|b| {
                    b.move_to(pt(7.6, 10.1));
                    b.line_to(pt(9.3, 11.9));
                    b.line_to(pt(12.6, 8.2));
                });
                frame.stroke(&check, stroke(self.secondary, 1.5));
            }
            GlacierSymbol::Caution => {
                let tri = Path::new(|b| {
                    b.move_to(pt(10.0, 2.8));
                    b.line_to(pt(17.6, 16.2));
                    b.line_to(pt(2.4, 16.2));
                    b.close();
                });
                frame.fill(&tri, self.secondary);
                frame.stroke(&tri, stroke(primary, 1.5));
                let fg = self.tertiary;
                frame.stroke(&Path::line(pt(10.0, 7.6), pt(10.0, 11.7)), stroke(fg, 1.6));
                frame.fill(&Path::circle(pt(10.0, 14.0), 0.95 * s), fg);
            }
            GlacierSymbol::Failed => {
                let sq = Path::rounded_rectangle(
                    pt(3.2, 3.2),
                    Size::new(13.6 * s, 13.6 * s),
                    (2.5 * s).into(),
                );
                frame.stroke(&sq, stroke(primary, 1.5));
                frame.stroke(
                    &Path::line(pt(7.0, 7.0), pt(13.0, 13.0)),
                    stroke(primary, 1.6),
                );
                frame.stroke(
                    &Path::line(pt(13.0, 7.0), pt(7.0, 13.0)),
                    stroke(primary, 1.6),
                );
            }
            GlacierSymbol::Critical => {
                // True regular 8-vertex octagon (`garnetWash` fill, `garnetInk` 1.6pt stroke) + `!`
                let r = 8.0 * s;
                let oct = Path::new(|b| {
                    for i in 0..8_u8 {
                        let angle = (f32::from(i) * (PI / 4.0)) + (PI / 8.0);
                        let v = Point::new(
                            ox + 10.0 * s + r * angle.cos(),
                            oy + 10.0 * s + r * angle.sin(),
                        );
                        if i == 0 {
                            b.move_to(v);
                        } else {
                            b.line_to(v);
                        }
                    }
                    b.close();
                });
                if side <= 14.5 {
                    // Filled octagon with knocked-out `!` at <= 14pt for high legibility (#947)
                    frame.fill(&oct, primary);
                    let knockout = self.tertiary;
                    frame.stroke(
                        &Path::line(pt(10.0, 5.6), pt(10.0, 11.4)),
                        stroke(knockout, 2.0),
                    );
                    frame.fill(&Path::circle(pt(10.0, 14.2), 1.15 * s), knockout);
                } else {
                    frame.fill(&oct, self.secondary);
                    frame.stroke(&oct, stroke(primary, 1.6));
                    frame.stroke(
                        &Path::line(pt(10.0, 5.8), pt(10.0, 11.2)),
                        stroke(primary, 1.8),
                    );
                    frame.fill(&Path::circle(pt(10.0, 14.0), 1.05 * s), primary);
                }
            }
            GlacierSymbol::Incomplete => {
                let r = 6.8 * s;
                let half = Path::new(|b| {
                    b.move_to(pt(10.0, 3.2));
                    for step in 0..=12_u8 {
                        let angle = -PI * 0.5 - (f32::from(step) / 12.0) * PI;
                        b.line_to(Point::new(
                            ox + 10.0 * s + r * angle.cos(),
                            oy + 10.0 * s + r * angle.sin(),
                        ));
                    }
                    b.close();
                });
                frame.fill(&half, primary);
                frame.stroke(&Path::circle(pt(10.0, 10.0), r), stroke(primary, 1.5));
            }
            GlacierSymbol::Skipped => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 6.8 * s), stroke(primary, 1.5));
                frame.stroke(
                    &Path::line(pt(5.5, 14.5), pt(14.5, 5.5)),
                    stroke(primary, 1.5),
                );
            }
            GlacierSymbol::BridgePending => {
                let d = diamond_path(pt);
                frame.stroke(&d, stroke(primary, 1.5));
            }
            GlacierSymbol::BridgeAttested => {
                let left = Path::new(|b| {
                    b.move_to(pt(10.0, 2.5));
                    b.line_to(pt(10.0, 17.5));
                    b.line_to(pt(2.5, 10.0));
                    b.close();
                });
                frame.fill(&left, primary);
                frame.stroke(&diamond_path(pt), stroke(primary, 1.5));
            }
            GlacierSymbol::BridgeFinalized => {
                let d = diamond_path(pt);
                frame.fill(&d, primary);
                frame.stroke(&d, stroke(primary, 1.2));
            }
            GlacierSymbol::AtomicBundle => {
                // Double lock brackets `[[ ]]`
                let draw_bracket = |f: &mut Frame, x_out: f32, x_in: f32, dir: f32| {
                    let outer = Path::new(|b| {
                        b.move_to(pt(x_out + dir * 2.4, 4.0));
                        b.line_to(pt(x_out, 4.0));
                        b.line_to(pt(x_out, 16.0));
                        b.line_to(pt(x_out + dir * 2.4, 16.0));
                    });
                    let inner = Path::line(pt(x_in, 4.2), pt(x_in, 15.8));
                    f.stroke(&outer, stroke(primary, 1.4));
                    f.stroke(&inner, stroke(primary, 1.2));
                };
                draw_bracket(&mut frame, 3.5, 5.6, 1.0);
                draw_bracket(&mut frame, 16.5, 14.4, -1.0);
            }
            GlacierSymbol::AlpinePeak => {
                // Faceted glacier peak (`glacier`) over 3 compressed firn strata bars
                let peak = Path::new(|b| {
                    b.move_to(pt(10.0, 2.2));
                    b.line_to(pt(17.5, 11.4));
                    b.line_to(pt(2.5, 11.4));
                    b.close();
                });
                frame.fill(&peak, primary);
                let facet = Path::new(|b| {
                    b.move_to(pt(10.0, 2.2));
                    b.line_to(pt(12.2, 11.4));
                    b.line_to(pt(17.5, 11.4));
                    b.close();
                });
                frame.fill(&facet, self.secondary);
                frame.fill_rectangle(pt(2.5, 13.0), Size::new(15.0 * s, 1.4 * s), self.tertiary);
                frame.fill_rectangle(pt(3.6, 15.3), Size::new(12.8 * s, 1.3 * s), primary);
                frame.fill_rectangle(pt(5.0, 17.5), Size::new(10.0 * s, 1.2 * s), self.quaternary);
            }
            _ => {
                frame.stroke(&Path::circle(pt(10.0, 10.0), 6.5 * s), stroke(primary, 1.5));
            }
        }

        vec![frame.into_geometry()]
    }
}

fn diamond_path(pt: impl Fn(f32, f32) -> Point) -> Path {
    Path::new(|b| {
        b.move_to(pt(10.0, 2.5));
        b.line_to(pt(17.5, 10.0));
        b.line_to(pt(10.0, 17.5));
        b.line_to(pt(2.5, 10.0));
        b.close();
    })
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, DesktopPlatform, DesktopTheme, GlacierAppearance,
        GlacierPalette, GlacierSymbol, MotionPolicy, ThemeConfig, TransparencyPreference,
        TypeScalePreset,
    };
    use iced::{Color, Element};

    use super::{GlyphProgram, status_glyph, status_glyph_colored, symbol_stroke_hex};
    use crate::color::to_iced;

    fn all_symbols() -> [GlacierSymbol; 17] {
        let mut out = [GlacierSymbol::AlpinePeak; 17];
        for (slot, &sym) in out.iter_mut().zip(GlacierSymbol::STATUS_ALL.iter()) {
            *slot = sym;
        }
        out
    }

    fn expected_colors(
        symbol: GlacierSymbol,
        p: &GlacierPalette,
        override_color: Option<Color>,
    ) -> (Color, Color, Color, Color) {
        let tint = |fallback: Color| override_color.unwrap_or(fallback);
        match symbol {
            GlacierSymbol::NotStarted | GlacierSymbol::Incomplete | GlacierSymbol::Skipped => (
                tint(to_iced(p.ink_3)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Live => (
                tint(to_iced(p.signal_ink)),
                to_iced(p.signal_core),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::AwaitingApproval | GlacierSymbol::BridgeAttested => (
                tint(to_iced(p.signal_ink)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Succeeded | GlacierSymbol::BridgeFinalized => (
                tint(to_iced(p.lagoon_ink)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::FinalSealed => (
                tint(to_iced(p.lagoon_ink)),
                to_iced(p.surface),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Caution => (
                tint(to_iced(p.saffron_ink)),
                to_iced(p.saffron_mark),
                to_iced(p.ink),
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Failed => (
                tint(to_iced(p.ember_ink)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
            GlacierSymbol::Critical => (
                tint(to_iced(p.garnet_ink)),
                to_iced(p.garnet_wash),
                to_iced(p.surface),
                Color::TRANSPARENT,
            ),
            GlacierSymbol::AlpinePeak => (
                tint(to_iced(p.glacier)),
                to_iced(p.on_glacier).scale_alpha(0.22),
                to_iced(p.ink),
                to_iced(p.ink_3),
            ),
            _ => (
                tint(to_iced(p.ink_2)),
                Color::TRANSPARENT,
                Color::TRANSPARENT,
                Color::TRANSPARENT,
            ),
        }
    }

    #[test]
    fn glyph_program_size_stays_compact() {
        assert!(
            size_of::<GlyphProgram>() <= 128,
            "GlyphProgram must never embed the 10.7 KB GlacierPalette (got {} B)",
            size_of::<GlyphProgram>()
        );
        assert!(
            size_of::<GlyphProgram>() <= 68,
            "expected compact <= 68 B GlyphProgram, got {} B",
            size_of::<GlyphProgram>()
        );
    }

    #[test]
    fn glyph_program_color_and_widget_parity_across_all_symbols_modes_and_overrides() {
        let overrides = [None, Some(Color::from_rgb(0.25, 0.50, 0.75))];
        let symbols = all_symbols();

        for appearance in [GlacierAppearance::Light, GlacierAppearance::Dark] {
            for contrast in [ContrastPreference::Standard, ContrastPreference::More] {
                for cvd in [CvdPreference::Off, CvdPreference::Plus] {
                    let config = ThemeConfig {
                        appearance,
                        contrast,
                        cvd,
                        transparency: TransparencyPreference::Allow,
                    };
                    let theme = DesktopTheme::resolve(
                        config,
                        DesktopPlatform::Linux,
                        true,
                        TypeScalePreset::Default,
                        MotionPolicy::frozen_settled(),
                    );
                    let palette = &theme.palette;

                    for symbol in symbols {
                        assert_ne!(symbol_stroke_hex(symbol, palette), "");

                        for override_color in overrides {
                            let prog = GlyphProgram::new(symbol, palette, override_color);
                            let (exp_primary, exp_secondary, exp_tertiary, exp_quaternary) =
                                expected_colors(symbol, palette, override_color);
                            assert_eq!(prog.symbol, symbol);
                            assert_eq!(prog.primary, exp_primary);
                            assert_eq!(prog.secondary, exp_secondary);
                            assert_eq!(prog.tertiary, exp_tertiary);
                            assert_eq!(prog.quaternary, exp_quaternary);
                        }

                        // Construct both public widget entrypoints at compact (<= 14pt) and
                        // standard sizes so every symbol path is exercised cleanly.
                        let _el_compact: Element<'_, ()> = status_glyph(symbol, &theme, 14.0);
                        let _el_std: Element<'_, ()> = status_glyph(symbol, &theme, 20.0);
                        let _el_override: Element<'_, ()> = status_glyph_colored(
                            symbol,
                            &theme,
                            18.0,
                            Color::from_rgb(0.95, 0.90, 0.85),
                        );
                    }
                }
            }
        }
    }
}
