//! Editorial full-bleed Glacier Ledger desktop shell (`ui-v3` parity + Fable 5.2 F4/F5).
//!
//! Structure:
//! - **Full-bleed dark velvet top bar** (`glacier-field`: `#211120` Light / `#381e31` Dark,
//!   seamless with panoramic heroes!) containing `Glacier` peak mark + `Instrument Serif` wordmark,
//!   **4 unified top-level underline destinations** (`Review`, `Positions`, `Score`, `Protection`),
//!   and strictly **4 calm chrome items** (ZERO chunky pill spam!):
//!   1. Non-overflowable **Snapshot Pin** (`● 4s ago · Base #54,218,400`)
//!   2. **`Ctrl+K`** ghost search trigger
//!   3. **`View ▾`** menu (`Light / Dark / CVD+ / HC / Privacy / Locale / Demo Scenario / Sidebar / Tray / Onboarding` inside an escaping `e3` popover!)
//!   4. **Inspector toggle** (`◨` crisp vector panel icon)
//! - **Optional slim collapsible Sidebar** (`>= 1440px` Apple-native mode alongside inline inspector;
//!   auto-hides on `1180–1439px` when inspector opens; `< 1180px` inspector floats as `e3` overlay
//!   dismissed with `Esc` — Fable 5.2 F4!).
//! - **Main Editorial Canvas** (100% opaque Layer B `canvas`, edge-to-edge zero outer gutters).
//! - **Floating `e3` Overlays**: `View ▾` popover, `CommandPalette`, `HpmLinkHandoffSheet`,
//!   `340px` System Tray popover, and narrow-width overlay Inspector.

use hpm_app_core::{
    ConnectivityState, ContrastMode, CvdMode, DemoScenario, HistoryQueryStatus, Locale,
    OperatingMode, PanelVisibility, PrivacyMode, Route, SignGateState, TtlBand, abbreviate_hex_id,
};
use hpm_desktop_theme::{DesktopBackdrop, DesktopTheme, GlacierPalette, GlacierSymbol, radius};
use hpm_desktop_ui::handoff_sheet::{HandoffSheetActions, format_visual_sas};
use hpm_desktop_ui::{
    BadgeTone, PaletteEntry, TrayAction, TrayIconSeverity, TrayStatusModel, alpine_peak_on_field,
    command_palette, font_brand_serif, font_mono, font_sans, font_sans_medium, handoff_sheet,
    redact_monetary_tokens, status_badge, status_glyph, to_iced, to_iced_alpha,
};
use iced::keyboard::{self, Key, Modifiers};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, Path, Stroke};
use iced::widget::{button, column, container, mouse_area, row, scrollable, stack, text};
use iced::{
    Alignment, Background, Border, Color, Element, Length, Padding, Point, Rectangle, Renderer,
    Shadow, Size, Theme, Vector,
};

use crate::store::{
    DEFAULT_A11Y_WINDOW_ROWS, DEFAULT_FLEET_WINDOW_ROWS, DesktopMessage, HpmDesktopApp, WidthClass,
};
use crate::views::{self, hairline_kv_row, section_rule};

/// The 4 unified top-level desktop navigation destinations (`SPEC-16` / Fable 5.2 F5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopDestination {
    Review,
    Positions,
    Score,
    Protection,
}

impl TopDestination {
    const fn from_route(route: Route) -> Self {
        match route {
            Route::Review => Self::Review,
            Route::Fleet | Route::Strata | Route::History => Self::Positions,
            Route::Score | Route::RailMap => Self::Score,
            Route::Sentinel | Route::Sagas => Self::Protection,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Review => "Review",
            Self::Positions => "Positions",
            Self::Score => "Score",
            Self::Protection => "Protection",
        }
    }

    const fn default_route(self) -> Route {
        match self {
            Self::Review => Route::Review,
            Self::Positions => Route::Fleet,
            Self::Score => Route::Score,
            Self::Protection => Route::Sentinel,
        }
    }
}

/// Render the complete desktop window tree plus any active `e3` overlay.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp) -> Element<'a, DesktopMessage> {
    let theme = app.desktop_theme();
    let p = &theme.palette;
    let sh = &app.snapshot.shell;
    let width_class = app.width_class();

    let header = build_header_bar(app, &theme);

    let route_body: Element<'a, DesktopMessage> = if app.show_onboarding {
        views::onboarding::view(app, &theme)
    } else {
        match sh.route {
            Route::Review => views::review::view(app, &theme),
            Route::RailMap => views::rail_map::view(app, &theme),
            Route::Strata => views::strata::view(app, &theme),
            Route::Fleet => views::fleet::view(app, &theme),
            Route::History => views::history::view(app, &theme),
            Route::Score => views::score::view(app, &theme),
            Route::Sentinel => views::sentinel::view(app, &theme),
            Route::Sagas => views::sagas::view(app, &theme),
        }
    };

    let mut main_inner = column![].width(Length::Fill);

    // P0-01: Persistent explicit Demo Mode provenance banner (never masquerades as live RPC data!)
    if sh.operating_mode == OperatingMode::DemoLocked && !app.show_onboarding {
        let demo_wash = to_iced(p.saffron_wash);
        let demo_ink = to_iced(p.saffron_ink);
        main_inner = main_inner.push(
            container(
                row![
                    status_badge(
                        GlacierSymbol::Incomplete,
                        "Demo mode",
                        BadgeTone::Saffron,
                        &theme,
                    ),
                    text("Offline simulated portfolio — signing and unsigned export are permanently locked.")
                        .size(theme.type_scale.label_px)
                        .font(font_sans_medium())
                        .color(demo_ink)
                        .width(Length::Fill),
                    views::ghost_chip_button(
                        "Connect live node",
                        false,
                        DesktopMessage::ExitDemoMode,
                        &theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([6, 40])
            .style(move |_t| container::Style {
                background: Some(Background::Color(demo_wash)),
                border: Border {
                    color: demo_ink,
                    width: 1.0,
                    radius: 0.0.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    if let Some(banner) = &sh.status_banner {
        let wash = to_iced(p.signal_wash);
        let border_c = to_iced(p.signal_ink);
        let ink = to_iced(p.ink);
        let sig_ink = to_iced(p.signal_ink);
        main_inner = main_inner.push(
            container(
                row![
                    status_glyph(GlacierSymbol::Live, &theme, 14.0),
                    text(banner.clone())
                        .size(theme.type_scale.label_px)
                        .font(font_sans())
                        .color(ink)
                        .width(Length::Fill),
                    button(
                        text("Dismiss")
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_sans_medium())
                            .color(sig_ink),
                    )
                    .on_press(DesktopMessage::ClearBanner)
                    .padding([3, 8])
                    .style(move |_t, _s| button::Style {
                        background: None,
                        text_color: sig_ink,
                        border: Border::default(),
                        ..button::Style::default()
                    }),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 40])
            .style(move |_t| container::Style {
                background: Some(Background::Color(wash)),
                border: Border {
                    color: border_c,
                    width: 1.0,
                    radius: 0.0.into(),
                },
                ..container::Style::default()
            }),
        );
    } else {
        // Iced matches column children by index. Keep the route in the same slot
        // so a status change preserves input focus and cached chart geometry.
        main_inner = main_inner.push(iced::widget::Space::new());
    }
    main_inner = main_inner.push(route_body);

    // Layer B Editorial Canvas — strictly 100% opaque `canvas`, ZERO outer gutter so panoramic
    // headers bleed edge-to-edge seamlessly (`ui-v3/review-1440.png` & `fleet-1440.png`!).
    let canvas_bg = to_iced(p.canvas);
    let scroller_c = to_iced(p.ink_3).scale_alpha(if theme.is_dark() { 0.34 } else { 0.28 });
    let scroller_hover = to_iced(p.ink_2).scale_alpha(0.55);
    let main_scroll = scrollable(main_inner)
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::new()
                .width(6)
                .scroller_width(6)
                .margin(1),
        ))
        .style(move |t, status| {
            let mut st = scrollable::default(t, status);
            let active = matches!(
                status,
                scrollable::Status::Hovered {
                    is_vertical_scrollbar_hovered: true,
                    ..
                } | scrollable::Status::Dragged {
                    is_vertical_scrollbar_dragged: true,
                    ..
                }
            );
            st.container = container::Style::default();
            st.vertical_rail.background = None;
            st.vertical_rail.border = Border::default();
            st.vertical_rail.scroller.background =
                Background::Color(if active { scroller_hover } else { scroller_c });
            st.vertical_rail.scroller.border = Border {
                radius: 3.0.into(),
                width: 0.0,
                color: iced::Color::TRANSPARENT,
            };
            st
        });
    // Iced scrolls and redraws on its own. Publishing a message also rebuilds the shell,
    // which only the windowed Strata and Rail Map accessibility trees need here.
    let watch_scroll = !app.show_onboarding
        && match sh.route {
            Route::Strata => {
                app.snapshot.strata.nodes.len() > crate::store::A11Y_FULL_EMISSION_LIMIT
            }
            Route::RailMap => {
                app.snapshot.rail_map.nodes.len() > crate::store::A11Y_FULL_EMISSION_LIMIT
            }
            _ => false,
        };
    let main_scroll = if watch_scroll {
        main_scroll.on_scroll(|viewport| DesktopMessage::MainCanvasScrolled {
            offset_y_px: viewport.absolute_offset().y,
            content_height_px: viewport.content_bounds().height,
            viewport_height_px: viewport.bounds().height,
        })
    } else {
        main_scroll
    };
    let main_canvas = container(main_scroll)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_t| container::Style {
            background: Some(Background::Color(canvas_bg)),
            ..container::Style::default()
        });

    let rule_c = to_iced(p.line_hair);
    let bw = theme.materials.tokens.control_border_px;
    let v_divider = || {
        container(text(""))
            .width(Length::Fixed(bw))
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(rule_c)),
                ..container::Style::default()
            })
    };

    let inspector_open = sh.inspector == PanelVisibility::Open;
    let show_inline_inspector = inspector_open && width_class != WidthClass::Narrow;
    let show_overlay_inspector = inspector_open && width_class == WidthClass::Narrow;
    // F4: >=1440px sidebar + inline inspector; 1180–1439px auto-hide sidebar when inspector opens
    let show_sidebar = app.sidebar_open
        && !(width_class == WidthClass::Compact13 && inspector_open)
        && width_class != WidthClass::Narrow;

    let mut content_row = row![main_canvas].height(Length::Fill).width(Length::Fill);
    if show_inline_inspector {
        content_row = content_row
            .push(v_divider())
            .push(build_inspector(app, &theme));
    }

    // Subtle 1px poppy top accent line in Dark mode lifting `#381e31` header cleanly
    let mut base_col = column![].width(Length::Fill).height(Length::Fill);
    if theme.is_dark() {
        let poppy_accent = to_iced(p.glacier).scale_alpha(0.55);
        base_col = base_col.push(
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(1.0))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(poppy_accent)),
                    ..container::Style::default()
                }),
        );
    }
    base_col = base_col.push(header).push(content_row);

    let base_shell: Element<'a, DesktopMessage> = if show_sidebar {
        row![build_sidebar(app, &theme), v_divider(), base_col]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    } else {
        base_col.into()
    };

    let mut layers: Vec<Element<'a, DesktopMessage>> = vec![base_shell];

    if show_overlay_inspector {
        layers.push(build_overlay_inspector(app, &theme));
    }

    if app.view_menu_open {
        layers.push(build_view_menu_popover(app, &theme));
    }

    if app.tray_popover_open {
        layers.push(build_tray_popover(app, &theme));
    }

    if sh.command_palette == PanelVisibility::Open {
        layers.push(with_cached_palette_entries(app, |entries| {
            command_palette(
                &sh.command_palette_query,
                entries,
                app.palette_selected_index,
                &theme,
                DesktopMessage::UpdatePaletteQuery,
                DesktopMessage::PaletteActivateIndex,
                DesktopMessage::PaletteConfirmSelection,
                DesktopMessage::SetCommandPalette(false),
                DesktopMessage::Noop,
            )
        }));
    }

    if app.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open {
        let props = app.handoff_sheet_props();
        layers.push(handoff_sheet(
            &props,
            app.link_qr_data.as_ref(),
            &theme,
            HandoffSheetActions {
                on_close: DesktopMessage::CloseHandoffSheet,
                on_confirm_handoff: DesktopMessage::ConfirmSigningExport,
                on_reconcile: DesktopMessage::ReconcileHandoffNonce,
                on_copy_unsigned_json: DesktopMessage::CopyUnsignedJson,
                on_cancel: DesktopMessage::CancelHandoff,
                on_toggle_raw_payload: DesktopMessage::ToggleHandoffRawPayload,
                on_absorb: DesktopMessage::Noop,
            },
        ));
    }

    stack(layers)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Full-bleed dark `glacier-field` editorial top bar (`ui-v3/review-1440.png` parity, ZERO pill spam!).
///
/// Strictly 4 calm chrome items alongside brand + underline nav:
/// 1. Snapshot Pin (`● 4s ago · Base #54,218,400`)
/// 2. `Ctrl+K` ghost search trigger
/// 3. `View ▾` popover button
/// 4. `◨` Inspector toggle
fn build_header_bar<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let sh = &app.snapshot.shell;
    let field_bg = to_iced(p.glacier_field);
    let fg = to_iced(p.on_glacier_field);
    let fg_muted = fg.scale_alpha(0.66);
    let fg_pin = fg.scale_alpha(0.80);
    let poppy = to_iced(GlacierPalette::DARK.glacier);

    let brand_btn = button(
        row![
            alpine_peak_on_field(theme, 20.0),
            text("Glacier")
                .size(25.0)
                .font(font_brand_serif())
                .color(fg),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .on_press(DesktopMessage::Navigate(Route::Review))
    .padding([2, 0])
    .style(move |_t, _s| button::Style {
        background: None,
        text_color: fg,
        border: Border::default(),
        ..button::Style::default()
    });

    // Hide live-looking snapshot pin during First-Run Onboarding so new operators are not
    // shown live telemetry before connecting a wallet or entering demo mode.
    let mut brand_and_pin = row![brand_btn].spacing(18).align_y(Alignment::Center);
    if !app.show_onboarding {
        let pin = &sh.block_pin;
        let pin_dot_color = if sh.connectivity == ConnectivityState::Offline503 {
            to_iced(p.garnet_mark)
        } else if matches!(pin.tone, hpm_app_core::StatusTone::Saffron) {
            to_iced(p.saffron_mark)
        } else {
            poppy
        };
        let pin_label = if sh.connectivity == ConnectivityState::Offline503 {
            format!("Offline · {} {}", pin.chain_label, pin.block_display)
        } else {
            format!(
                "{}s ago · {} {}",
                pin.age_secs, pin.chain_label, pin.block_display
            )
        };
        let pin_dot = Canvas::new(LiveDotProgram {
            color: pin_dot_color,
        })
        .width(Length::Fixed(10.0))
        .height(Length::Fixed(10.0));
        brand_and_pin = brand_and_pin.push(
            row![
                pin_dot,
                text(pin_label).size(11.8).font(font_sans()).color(fg_pin),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
    }

    // Center: 4 unified top-level borderless underline destinations.
    // Top padding (11.5px) exactly balances bottom padding (6.0px) + spacing (4.0px) +
    // underline height (1.5px) so label baselines align dead-center with Glacier, pin, Ctrl+K,
    // View, and inspector icon (zero upward drift!).
    let active_dest = TopDestination::from_route(sh.route);
    let dests = [
        TopDestination::Review,
        TopDestination::Positions,
        TopDestination::Score,
        TopDestination::Protection,
    ];
    let mut nav_row = row![].spacing(26).align_y(Alignment::Center);
    for dest in dests {
        let is_active = !app.show_onboarding && active_dest == dest;
        let lbl = dest.label();
        let text_c = if is_active { fg } else { fg_muted };
        let line_c = if is_active { poppy } else { Color::TRANSPARENT };
        let approx_w = f32::from(u16::try_from(lbl.len()).unwrap_or(6)) * 7.4;

        let mut lbl_row = row![
            text(lbl)
                .size(13.0)
                .font(if is_active {
                    font_sans_medium()
                } else {
                    font_sans()
                })
                .color(text_c),
        ]
        .spacing(5)
        .align_y(Alignment::Center);

        let protection_badge_count = app
            .snapshot
            .sentinel
            .unresolved_count
            .max(app.snapshot.sentinel.unacknowledged_count);
        if !app.show_onboarding && dest == TopDestination::Protection && protection_badge_count > 0
        {
            lbl_row = lbl_row.push(
                text(format!("{protection_badge_count}"))
                    .size(10.5)
                    .font(font_mono())
                    .color(poppy),
            );
        }

        nav_row = nav_row.push(
            button(
                column![
                    lbl_row,
                    container(text(""))
                        .width(Length::Fixed(approx_w.max(36.0)))
                        .height(Length::Fixed(1.5))
                        .style(move |_t| container::Style {
                            background: Some(Background::Color(line_c)),
                            ..container::Style::default()
                        }),
                ]
                .spacing(4)
                .align_x(Alignment::Center),
            )
            .on_press(DesktopMessage::Navigate(dest.default_route()))
            .padding(Padding {
                top: 11.5,
                right: 2.0,
                bottom: 6.0,
                left: 2.0,
            })
            .style(move |_t, status| {
                let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: None,
                    text_color: if hov { fg } else { text_c },
                    border: Border::default(),
                    ..button::Style::default()
                }
            }),
        );
    }

    // Items 2, 3, 4 on the right — strictly borderless ghost controls (ZERO pills!)
    let cmd_open = sh.command_palette == PanelVisibility::Open;
    let search_btn = button(
        text("Ctrl+K")
            .size(12.0)
            .font(font_mono())
            .color(if cmd_open { fg } else { fg_muted }),
    )
    .on_press(DesktopMessage::SetCommandPalette(true))
    .padding([6, 8])
    .style(move |_t, status| {
        let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: None,
            text_color: if hov || cmd_open { fg } else { fg_muted },
            border: Border::default(),
            ..button::Style::default()
        }
    });

    let view_open = app.view_menu_open;
    let view_line = if view_open { poppy } else { Color::TRANSPARENT };
    let view_btn = button(
        column![
            text("View ▾")
                .size(12.6)
                .font(if view_open {
                    font_sans_medium()
                } else {
                    font_sans()
                })
                .color(if view_open { fg } else { fg_muted }),
            container(text(""))
                .width(Length::Fixed(34.0))
                .height(Length::Fixed(1.5))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(view_line)),
                    ..container::Style::default()
                }),
        ]
        .spacing(4)
        .align_x(Alignment::Center),
    )
    .on_press(DesktopMessage::ToggleViewMenu)
    .padding(Padding {
        top: 11.5,
        right: 6.0,
        bottom: 6.0,
        left: 6.0,
    })
    .style(move |_t, status| {
        let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: None,
            text_color: if hov || view_open { fg } else { fg_muted },
            border: Border::default(),
            ..button::Style::default()
        }
    });

    let insp_open = sh.inspector == PanelVisibility::Open;
    let insp_color = if insp_open { fg } else { fg_muted };
    let insp_icon = Canvas::new(InspectorIconProgram {
        color: insp_color,
        filled: insp_open,
    })
    .width(Length::Fixed(16.0))
    .height(Length::Fixed(16.0));
    let inspector_btn = button(insp_icon)
        .on_press(DesktopMessage::ToggleInspector)
        .padding([6, 6])
        .style(move |_t, _s| button::Style {
            background: None,
            text_color: insp_color,
            border: Border::default(),
            ..button::Style::default()
        });

    let divider_v = || {
        container(text(""))
            .width(Length::Fixed(1.0))
            .height(Length::Fixed(14.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(fg.scale_alpha(0.18))),
                ..container::Style::default()
            })
    };

    let right_controls = row![
        search_btn,
        divider_v(),
        view_btn,
        divider_v(),
        inspector_btn,
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    container(
        row![
            container(brand_and_pin).width(Length::FillPortion(4)),
            container(nav_row)
                .width(Length::FillPortion(4))
                .align_x(Alignment::Center),
            container(right_controls)
                .width(Length::FillPortion(4))
                .align_x(Alignment::End),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .height(Length::Fixed(58.0))
    .padding([0, 40])
    .align_y(Alignment::Center)
    .style(move |_t| container::Style {
        background: Some(Background::Color(field_bg)),
        ..container::Style::default()
    })
    .into()
}

/// Escaping `e3` `View ▾` popover consolidating Theme, CVD+, High Contrast, Privacy, Locale,
/// Demo Scenarios (all 6!), Sidebar toggle, Tray status, and First-Run Onboarding — keeping the
/// top bar serene with zero pill spam!
fn build_view_menu_popover<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let sh = &app.snapshot.shell;
    let rev = &app.snapshot.review;
    let bg = to_iced_alpha(p.raised, theme.materials.overlay_alpha);
    let border_c = to_iced(p.line_control);
    let ink_c = to_iced(p.ink);
    let ink3_c = to_iced(p.ink_3);
    let bw = theme.materials.tokens.control_border_px;

    let heading = |lbl: &'static str| text(lbl).size(11.0).font(font_sans_medium()).color(ink3_c);

    let mut card_col = column![
        row![
            text("View & Preferences")
                .size(13.5)
                .font(font_sans_medium())
                .color(ink_c)
                .width(Length::Fill),
            views::ghost_chip_button("Done", false, DesktopMessage::ToggleViewMenu, theme),
        ]
        .align_y(Alignment::Center),
        section_rule(theme),
        heading("Appearance"),
        row![
            views::ghost_chip_button(
                "Light",
                !theme.is_dark(),
                DesktopMessage::SetThemeMode(hpm_app_core::ThemeMode::Light),
                theme
            ),
            views::ghost_chip_button(
                "Dark",
                theme.is_dark(),
                DesktopMessage::SetThemeMode(hpm_app_core::ThemeMode::Dark),
                theme
            ),
            views::ghost_chip_button(
                "CVD+",
                sh.cvd == CvdMode::Plus,
                DesktopMessage::ToggleCvd,
                theme
            ),
            views::ghost_chip_button(
                "High Contrast",
                sh.contrast == ContrastMode::More,
                DesktopMessage::ToggleContrast,
                theme
            ),
        ]
        .spacing(6),
        heading("Privacy & Locale"),
        row![
            views::ghost_chip_button(
                if sh.privacy == PrivacyMode::Redacted {
                    "Amounts: ••••"
                } else {
                    "Amounts: Visible"
                },
                sh.privacy == PrivacyMode::Redacted,
                DesktopMessage::TogglePrivacy,
                theme,
            ),
            views::ghost_chip_button(
                match sh.locale {
                    Locale::EnUs => "en-US",
                    Locale::DeCh => "de-CH",
                    Locale::Pseudo => "pseudo",
                },
                sh.locale == Locale::DeCh,
                DesktopMessage::ToggleLocale,
                theme,
            ),
        ]
        .spacing(6),
    ]
    .spacing(8);

    if sh.operating_mode == OperatingMode::DemoLocked {
        card_col = card_col
            .push(section_rule(theme))
            .push(heading("Demo Scenario"))
            .push(
                row![
                    views::ghost_chip_button(
                        "Clean",
                        rev.active_scenario == DemoScenario::CleanReview,
                        DesktopMessage::LoadDemoScenario(DemoScenario::CleanReview),
                        theme
                    ),
                    views::ghost_chip_button(
                        "Garnet Hazard",
                        rev.active_scenario == DemoScenario::GarnetHazard,
                        DesktopMessage::LoadDemoScenario(DemoScenario::GarnetHazard),
                        theme
                    ),
                    views::ghost_chip_button(
                        "Saffron 18s",
                        rev.active_scenario == DemoScenario::SaffronTtlWarning,
                        DesktopMessage::LoadDemoScenario(DemoScenario::SaffronTtlWarning),
                        theme
                    ),
                ]
                .spacing(6),
            )
            .push(
                row![
                    views::ghost_chip_button(
                        "Expired 0s",
                        rev.active_scenario == DemoScenario::ExpiredCertificate,
                        DesktopMessage::LoadDemoScenario(DemoScenario::ExpiredCertificate),
                        theme
                    ),
                    views::ghost_chip_button(
                        "Stale Pin",
                        rev.active_scenario == DemoScenario::StaleBlockPin,
                        DesktopMessage::LoadDemoScenario(DemoScenario::StaleBlockPin),
                        theme
                    ),
                    views::ghost_chip_button(
                        "Offline 503",
                        rev.active_scenario == DemoScenario::OfflineReadOnly,
                        DesktopMessage::LoadDemoScenario(DemoScenario::OfflineReadOnly),
                        theme
                    ),
                ]
                .spacing(6),
            );
    }

    let mut mode_row = row![].spacing(6);
    if sh.operating_mode == OperatingMode::DemoLocked {
        mode_row = mode_row.push(views::ghost_chip_button(
            "Exit Demo",
            false,
            DesktopMessage::ExitDemoMode,
            theme,
        ));
    } else {
        if sh.operating_mode == OperatingMode::Live {
            mode_row = mode_row.push(views::ghost_chip_button(
                "Refresh Live",
                false,
                DesktopMessage::RefreshLiveSnapshot,
                theme,
            ));
        }
        mode_row = mode_row.push(views::ghost_chip_button(
            "Explore Demo",
            false,
            DesktopMessage::EnterDemoMode,
            theme,
        ));
    }

    card_col = card_col
        .push(section_rule(theme))
        .push(heading("Workspace"))
        .push(
            row![
                views::ghost_chip_button(
                    if app.sidebar_open {
                        "Hide Sidebar"
                    } else {
                        "Show Sidebar"
                    },
                    app.sidebar_open,
                    DesktopMessage::ToggleSidebar,
                    theme,
                ),
                views::ghost_chip_button(
                    "Tray Status",
                    app.tray_popover_open,
                    DesktopMessage::ToggleTrayPopover,
                    theme,
                ),
                views::ghost_chip_button(
                    "Onboarding",
                    app.show_onboarding,
                    DesktopMessage::SetOnboardingVisible(!app.show_onboarding),
                    theme,
                ),
            ]
            .spacing(6),
        )
        .push(mode_row);

    let card = container(card_col)
        .width(Length::Fixed(336.0))
        .padding(16)
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_c,
                width: bw,
                radius: radius::CARD.into(),
            },
            shadow: Shadow {
                color: ink_c.scale_alpha(0.24),
                offset: Vector::new(0.0, 12.0),
                blur_radius: 28.0,
            },
            ..container::Style::default()
        });

    let backdrop = mouse_area(container(text("")).width(Length::Fill).height(Length::Fill))
        .on_press(DesktopMessage::DismissOverlays);

    let positioned = container(mouse_area(card).on_press(DesktopMessage::Noop))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::End)
        .padding(Padding {
            top: 62.0,
            right: 40.0,
            bottom: 0.0,
            left: 0.0,
        });

    stack![backdrop, positioned]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Optional slim collapsible sidebar (`>= 1440px` Apple-native mode; auto-hides on `1180–1439px`
/// when inspector opens per Fable 5.2 F4).
fn build_sidebar<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let sh = &app.snapshot.shell;
    let bg = to_iced_alpha(p.well, theme.materials.sidebar_alpha);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface_c = to_iced(p.surface);
    let sig_ink = to_iced(p.signal_ink);

    let nav_group = |title: &'static str| -> Element<'a, DesktopMessage> {
        container(
            text(title)
                .size(11.0)
                .font(font_sans_medium())
                .color(ink3_c),
        )
        .padding(Padding {
            top: 14.0,
            right: 14.0,
            bottom: 4.0,
            left: 14.0,
        })
        .into()
    };

    let nav_item = |route: Route, sym: GlacierSymbol, badge: u32| -> Element<'a, DesktopMessage> {
        let active = !app.show_onboarding && sh.route == route;
        let label_fg = if active { ink_c } else { ink2_c };
        let mut r = row![
            status_glyph(sym, theme, 15.0),
            text(route.title())
                .size(13.0)
                .font(if active {
                    font_sans_medium()
                } else {
                    font_sans()
                })
                .color(label_fg)
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        if badge > 0 {
            r = r.push(text(format!("{badge}")).size(11.0).font(font_mono()).color(
                if route == Route::Sentinel {
                    to_iced(p.garnet_ink)
                } else {
                    sig_ink
                },
            ));
        }
        button(r)
            .on_press(DesktopMessage::Navigate(route))
            .width(Length::Fill)
            .padding([7, 14])
            .style(move |_t, status| {
                let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: if active {
                        Some(Background::Color(surface_c))
                    } else if hov {
                        Some(Background::Color(surface_c.scale_alpha(0.5)))
                    } else {
                        None
                    },
                    text_color: label_fg,
                    border: Border {
                        radius: 6.0.into(),
                        ..Border::default()
                    },
                    ..button::Style::default()
                }
            })
            .into()
    };

    let backdrop_tag = match theme.materials.sidebar_backdrop {
        DesktopBackdrop::LinuxCompositorBlur { .. } => "Wayland blur",
        DesktopBackdrop::WindowsMicaAlt => "Mica Alt",
        DesktopBackdrop::WindowsAcrylic => "Acrylic",
        DesktopBackdrop::OpaqueSolid => "Opaque solid",
    };

    let list = column![
        container(
            row![
                text("Navigation")
                    .size(12.5)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::Fill),
                views::ghost_chip_button("Hide", false, DesktopMessage::ToggleSidebar, theme),
            ]
            .align_y(Alignment::Center),
        )
        .padding([14, 14]),
        section_rule(theme),
        nav_group("Review"),
        nav_item(Route::Review, GlacierSymbol::FinalSealed, 0),
        nav_group("Positions"),
        nav_item(Route::Fleet, GlacierSymbol::Succeeded, 0),
        nav_item(Route::Strata, GlacierSymbol::Incomplete, 0),
        nav_item(Route::History, GlacierSymbol::Queued, 0),
        nav_group("Score"),
        nav_item(Route::Score, GlacierSymbol::Simulated, 0),
        nav_item(Route::RailMap, GlacierSymbol::AtomicBundle, 0),
        nav_group("Protection"),
        nav_item(
            Route::Sentinel,
            if !app.show_onboarding
                && app
                    .snapshot
                    .sentinel
                    .unresolved_count
                    .max(app.snapshot.sentinel.unacknowledged_count)
                    > 0
            {
                GlacierSymbol::Critical
            } else {
                GlacierSymbol::Live
            },
            if app.show_onboarding {
                0
            } else {
                app.snapshot
                    .sentinel
                    .unresolved_count
                    .max(app.snapshot.sentinel.unacknowledged_count)
            },
        ),
        nav_item(
            Route::Sagas,
            GlacierSymbol::BridgeAttested,
            app.snapshot.saga.active_count,
        ),
        container(text("")).height(Length::Fill),
        section_rule(theme),
        container(
            column![
                text("Zero Custody · INV-CLI-06")
                    .size(11.0)
                    .font(font_sans_medium())
                    .color(ink2_c),
                text(format!("RPC-only · {backdrop_tag}"))
                    .size(11.0)
                    .font(font_mono())
                    .color(ink3_c),
            ]
            .spacing(2),
        )
        .padding([12, 14]),
    ]
    .spacing(2)
    .height(Length::Fill);

    container(list)
        .width(Length::Fixed(214.0))
        .height(Length::Fill)
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            ..container::Style::default()
        })
        .into()
}

/// Overlay inspector used strictly below `1180px` width (`Esc` dismisses, Fable 5.2 F4).
fn build_overlay_inspector<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let ink_c = to_iced(theme.palette.ink);
    let backdrop = mouse_area(
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(ink_c.scale_alpha(0.28))),
                ..container::Style::default()
            }),
    )
    .on_press(DesktopMessage::DismissOverlays);

    let panel = container(mouse_area(build_inspector(app, theme)).on_press(DesktopMessage::Noop))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::End)
        .padding(Padding {
            top: 58.0,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        });

    stack![backdrop, panel]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

thread_local! {
    static INSPECTOR_SELECTION_HINTS: std::cell::Cell<[usize; 4]> = const { std::cell::Cell::new([0; 4]) };
}

/// Validated `O(1)` inspector selection resolver backed by a zero-allocation `Cell<[usize; 4]>`
/// index hint per selectable route (`0 = RailMap`, `1 = Fleet`, `2 = Sagas`, `3 = Strata`).
///
/// Always validates `items.get(hint)` and `id_of(candidate) == id` before returning, guaranteeing
/// zero stale reads across snapshot updates, filtering, reordering, or multiple app instances.
fn resolve_selected_cached<'a, T>(
    slot: usize,
    items: &'a [T],
    selected_id: Option<&str>,
    id_of: fn(&T) -> &str,
) -> Option<&'a T> {
    let Some(id) = selected_id else {
        return items.first();
    };
    let hint = INSPECTOR_SELECTION_HINTS.with(|cell| cell.get().get(slot).copied().unwrap_or(0));
    if let Some(candidate) = items.get(hint)
        && id_of(candidate) == id
    {
        return Some(candidate);
    }
    if let Some((idx, found)) = items.iter().enumerate().find(|(_, item)| id_of(item) == id) {
        INSPECTOR_SELECTION_HINTS.with(|cell| {
            let mut arr = cell.get();
            if let Some(entry) = arr.get_mut(slot) {
                *entry = idx;
                cell.set(arr);
            }
        });
        return Some(found);
    }
    items.first()
}

/// Flattened opaque `surface` Inspector pane (`296px`, 13"-friendly).
fn build_inspector<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let bg = to_iced(p.surface);
    let ink_c = to_iced(p.ink);
    let ink3_c = to_iced(p.ink_3);
    let revs = &app.snapshot.slice_revs;

    let mut body = column![
        row![
            text("Inspector")
                .size(15.5)
                .font(font_sans_medium())
                .color(ink_c)
                .width(Length::Fill),
            views::ghost_chip_button("Hide", false, DesktopMessage::ToggleInspector, theme),
        ]
        .align_y(Alignment::Center),
        section_rule(theme),
    ]
    .spacing(8);

    let redacted = app.snapshot.shell.privacy == PrivacyMode::Redacted;
    match app.snapshot.shell.route {
        Route::RailMap => {
            let selected = resolve_selected_cached(
                0,
                &app.snapshot.rail_map.nodes,
                app.snapshot.rail_map.selected_node_id.as_deref(),
                |n| n.id.as_str(),
            );
            if let Some(n) = selected {
                let abi_txt = if redacted {
                    redact_monetary_tokens(&n.abi_summary)
                } else {
                    n.abi_summary.clone()
                };
                body = body
                    .push(
                        text(format!("Step · {}", n.label))
                            .size(13.0)
                            .font(font_sans_medium())
                            .color(ink_c),
                    )
                    .push(hairline_kv_row("Node ID", n.id.clone(), true, theme))
                    .push(hairline_kv_row(
                        "Chain / Wave",
                        format!("{} · W{}", n.chain, n.wave),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row("Protocol", n.protocol.clone(), true, theme))
                    .push(hairline_kv_row("Status", n.status.clone(), true, theme))
                    .push(
                        text("Lowered ABI Call")
                            .size(11.5)
                            .font(font_sans_medium())
                            .color(ink3_c),
                    )
                    .push(text(abi_txt).size(11.0).font(font_mono()).color(ink_c));
            }
        }
        Route::Fleet => {
            let visible = app.visible_fleet_rows();
            let selected =
                resolve_selected_cached(1, visible, app.fleet_selected_row_id.as_deref(), |r| {
                    r.id.as_str()
                });
            if let Some(r) = selected {
                body = body
                    .push(
                        text(r.label.clone())
                            .size(13.0)
                            .font(font_sans_medium())
                            .color(ink_c),
                    )
                    .push(hairline_kv_row("Chain", r.chain.clone(), true, theme))
                    .push(hairline_kv_row("Protocol", r.protocol.clone(), true, theme))
                    .push(hairline_kv_row(
                        "Firn mark",
                        r.firn_mark.display.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Ice realizable",
                        r.ice_realizable.display.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Exit gap",
                        format!("{} bps", r.exit_gap_bps),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Health factor",
                        r.health_factor_display.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Attention",
                        r.attention_reason
                            .clone()
                            .unwrap_or_else(|| "Within mandate".to_owned()),
                        false,
                        theme,
                    ));
            }
        }
        Route::History => {
            let hi = &app.snapshot.history;
            let status_txt = match &hi.query_status {
                HistoryQueryStatus::Idle => "Idle".to_owned(),
                HistoryQueryStatus::Loading => "Loading via RPC…".to_owned(),
                HistoryQueryStatus::Loaded => "Loaded".to_owned(),
                HistoryQueryStatus::Error { detail } => format!("Error: {detail}"),
            };
            let wallet_txt = if redacted {
                "••••".to_owned()
            } else {
                hi.completed_address
                    .as_deref()
                    .map_or_else(|| "None".to_owned(), abbreviate_hex_id)
            };
            body = body
                .push(hairline_kv_row("Query status", status_txt, false, theme))
                .push(hairline_kv_row("Completed wallet", wallet_txt, true, theme))
                .push(hairline_kv_row(
                    "Data provenance",
                    if hi.is_fixture_data {
                        "Offline demo"
                    } else {
                        "Local RPC"
                    }
                    .to_owned(),
                    false,
                    theme,
                ))
                .push(hairline_kv_row("TWR", hi.twr_display.clone(), true, theme))
                .push(hairline_kv_row("MWR", hi.mwr_display.clone(), true, theme))
                .push(hairline_kv_row(
                    "Export unlocked",
                    format!(
                        "{}",
                        hi.query_status == HistoryQueryStatus::Loaded && hi.export_ready
                    ),
                    true,
                    theme,
                ));
            if let Some(idx) = hi.selected_point_index
                && let Some(pt) = hi.points.get(idx)
            {
                body = body
                    .push(hairline_kv_row(
                        "Checkpoint",
                        pt.date_label.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Mark",
                        pt.mark_display.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Realizable",
                        pt.realizable_display.clone(),
                        true,
                        theme,
                    ));
            }
        }
        Route::Sentinel => {
            let se = &app.snapshot.sentinel;
            body = body
                .push(hairline_kv_row(
                    "Unresolved alerts",
                    format!("{}", se.unresolved_count),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Unacknowledged",
                    format!("{}", se.unacknowledged_count),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "24h budget",
                    format!(
                        "{} / {} bps",
                        se.griefing_budget_used_bps, se.griefing_budget_cap_bps
                    ),
                    true,
                    theme,
                ));
            if let Some(lead) = se.alerts.first() {
                body = body
                    .push(hairline_kv_row(
                        "Lead incident",
                        lead.event_id.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Policy",
                        lead.policy_id.clone(),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Guard selector",
                        lead.guard_selector.clone(),
                        true,
                        theme,
                    ));
            }
        }
        Route::Sagas => {
            let sg = &app.snapshot.saga;
            let now_ms = app.snapshot.shell.now_unix_ms;
            let selected =
                resolve_selected_cached(2, &sg.sagas, sg.selected_saga_id.as_deref(), |s| {
                    s.saga_id.as_str()
                });
            if let Some(saga) = selected {
                let elig = saga.wave1_approval_eligibility(now_ms);
                body = body
                    .push(
                        text(format!(
                            "{} ({} → {})",
                            saga.bridge_protocol, saga.src_chain_label, saga.dst_chain_label
                        ))
                        .size(13.0)
                        .font(font_sans_medium())
                        .color(ink_c),
                    )
                    .push(hairline_kv_row(
                        "Saga state",
                        saga.state.label().to_owned(),
                        false,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Confirmations",
                        format!(
                            "{} / {}",
                            saga.current_confirmations, saga.target_confirmations
                        ),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Reorg rollbacks",
                        format!("{}", saga.reorg_rollback_count),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Wave-1 eligible",
                        if elig.eligible { "Yes" } else { "Locked" }.to_owned(),
                        false,
                        theme,
                    ));
                if let Some(op) = saga.op_stack_phase {
                    body = body.push(hairline_kv_row(
                        "OP Stack phase",
                        op.label().to_owned(),
                        false,
                        theme,
                    ));
                }
            }
        }
        Route::Strata => {
            let selected = resolve_selected_cached(
                3,
                &app.snapshot.strata.nodes,
                app.snapshot.strata.selected_node_id.as_deref(),
                |n| n.id.as_str(),
            );
            if let Some(n) = selected {
                body = body
                    .push(
                        text(n.label.clone())
                            .size(13.0)
                            .font(font_sans_medium())
                            .color(ink_c),
                    )
                    .push(hairline_kv_row(
                        "Layer",
                        format!("L{} {}", n.depth, n.layer_kind),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row("Protocol", n.protocol.clone(), true, theme))
                    .push(hairline_kv_row(
                        "Share bps",
                        format!("{} bps", n.share_bps),
                        true,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Owned ∑ inclusion",
                        if n.is_look_through_only {
                            "Excluded (≈ exposure)".to_owned()
                        } else {
                            "Included in owned ∑".to_owned()
                        },
                        false,
                        theme,
                    ))
                    .push(hairline_kv_row(
                        "Exit gap",
                        format!("{} bps", n.exit_gap_bps),
                        true,
                        theme,
                    ));
            }
        }
        Route::Score => {
            let an = &app.snapshot.score.analysis;
            body = body
                .push(hairline_kv_row(
                    "Compile ok",
                    format!("{}", an.ok),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Errors",
                    format!("{}", an.error_count),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Warnings",
                    format!("{}", an.warning_count),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Symbols",
                    format!("{}", an.symbols.len()),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Graph nodes",
                    format!("{}", an.flow_summary.node_count),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Intel latency",
                    format!("{} µs", app.last_intel_micros),
                    true,
                    theme,
                ));
        }
        Route::Review => {
            let rev = &app.snapshot.review;
            let (gate_label, digest_short) = match &rev.sign_gate {
                SignGateState::Ready {
                    approval_digest_short,
                    ttl_band,
                    ..
                } => {
                    let band_str = match ttl_band {
                        TtlBand::Nominal => "Nominal",
                        TtlBand::Caution => "Expiring soon",
                        TtlBand::Expired => "Expired",
                    };
                    (
                        format!("Ready · {band_str}"),
                        format!("\u{2026}{approval_digest_short}"),
                    )
                }
                SignGateState::BlockedByHazard { .. } => {
                    ("Blocked by hazard".to_owned(), "locked".to_owned())
                }
                SignGateState::Expired { .. } => ("Expired".to_owned(), "expired".to_owned()),
                SignGateState::StaleBlockPin { .. } => {
                    if app.snapshot.shell.connectivity == ConnectivityState::Offline503 {
                        ("Offline (read-only)".to_owned(), "cached".to_owned())
                    } else {
                        ("Stale block pin".to_owned(), "stale".to_owned())
                    }
                }
                SignGateState::MissingCertificate { .. } => {
                    ("Missing certificate".to_owned(), "none".to_owned())
                }
                SignGateState::SimulationPending { .. } => {
                    ("Simulation pending".to_owned(), "pending".to_owned())
                }
            };
            body = body
                .push(hairline_kv_row("SignGate", gate_label, true, theme))
                .push(hairline_kv_row("Plan tail", digest_short, true, theme))
                .push(hairline_kv_row(
                    "Gap",
                    rev.gap_bps_display.clone(),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "TTL",
                    rev.ttl_clock_display.clone(),
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "HPM-LINK SAS",
                    if app.link_sas_code.trim().is_empty() {
                        "Not paired".to_owned()
                    } else {
                        format_visual_sas(&app.link_sas_code)
                    },
                    true,
                    theme,
                ))
                .push(hairline_kv_row(
                    "Local RPC API",
                    app.api_base_url.clone(),
                    true,
                    theme,
                ));
        }
    }

    body = body
        .push(
            container(
                text(format!(
                    "Width class: {:?} ({:.0}px)",
                    app.width_class(),
                    app.viewport_width_px
                ))
                .size(11.0)
                .font(font_mono())
                .color(ink3_c),
            )
            .padding([10, 0]),
        )
        .push(
            text(format!(
                "rev {} · r={} f={} s={} se={}",
                app.snapshot.revision,
                revs.review_rev,
                revs.fleet_rev,
                revs.score_rev,
                revs.sentinel_rev,
            ))
            .size(11.0)
            .font(font_mono())
            .color(ink3_c),
        );

    container(scrollable(container(body).padding([14, 16])))
        .width(Length::Fixed(296.0))
        .height(Length::Fill)
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            ..container::Style::default()
        })
        .into()
}

fn build_tray_popover<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let tm = app.tray_model();
    let bg = to_iced_alpha(p.raised, theme.materials.overlay_alpha);
    let border_c = to_iced(p.line_control);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let bw = theme.materials.tokens.control_border_px;

    let sym = match tm.icon_severity {
        TrayIconSeverity::Nominal => GlacierSymbol::Succeeded,
        TrayIconSeverity::Caution => GlacierSymbol::Caution,
        TrayIconSeverity::Critical => GlacierSymbol::Critical,
        TrayIconSeverity::Offline => GlacierSymbol::Incomplete,
    };
    let tone = match tm.icon_severity {
        TrayIconSeverity::Nominal => BadgeTone::Lagoon,
        TrayIconSeverity::Caution => BadgeTone::Saffron,
        TrayIconSeverity::Critical => BadgeTone::Critical,
        TrayIconSeverity::Offline => BadgeTone::Neutral,
    };

    let mut tray_col = column![
        row![
            status_glyph(GlacierSymbol::AlpinePeak, theme, 18.0),
            text("Glacier Tray")
                .size(13.5)
                .font(font_sans_medium())
                .color(ink_c)
                .width(Length::Fill),
            status_badge(sym, tm.icon_severity.label(), tone, theme),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        section_rule(theme),
        hairline_kv_row("Net realizable", tm.net_realizable_display, true, theme),
        hairline_kv_row("Sentinel", tm.sentinel_summary, false, theme),
        hairline_kv_row("Active saga", tm.active_saga_summary, false, theme),
    ]
    .spacing(8);

    if let Some(signing_summary) = tm.active_signing_summary {
        tray_col = tray_col.push(hairline_kv_row("Signing", signing_summary, false, theme));
    }

    tray_col = tray_col
        .push(
            text(tm.snapshot_pin_line)
                .size(11.0)
                .font(font_mono())
                .color(ink3_c),
        )
        .push(
            row![
                views::ghost_chip_button(
                    "Review Desk",
                    true,
                    DesktopMessage::RunTrayAction(TrayAction::OpenReviewDesk),
                    theme,
                ),
                views::ghost_chip_button(
                    "Preflight",
                    false,
                    DesktopMessage::RunTrayAction(TrayAction::OpenPhoneHandoff),
                    theme,
                ),
                views::ghost_chip_button(
                    if tm.privacy_redacted {
                        "Show"
                    } else {
                        "Redact"
                    },
                    false,
                    DesktopMessage::RunTrayAction(TrayAction::TogglePrivacyRedaction),
                    theme,
                ),
            ]
            .spacing(6),
        )
        .push(
            text("StatusNotifierItem (Linux) / Shell_NotifyIcon (Windows) · Zero custody")
                .size(11.0)
                .font(font_sans())
                .color(ink2_c),
        );

    let card = container(tray_col)
        .width(Length::Fixed(TrayStatusModel::POPOVER_WIDTH_PX))
        .padding(14)
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_c,
                width: bw,
                radius: radius::CARD.into(),
            },
            shadow: Shadow {
                color: ink_c.scale_alpha(0.22),
                offset: Vector::new(0.0, 10.0),
                blur_radius: 24.0,
            },
            ..container::Style::default()
        });

    let backdrop = mouse_area(container(text("")).width(Length::Fill).height(Length::Fill))
        .on_press(DesktopMessage::DismissOverlays);

    let positioned = container(mouse_area(card).on_press(DesktopMessage::Noop))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::End)
        .padding(Padding {
            top: 62.0,
            right: 40.0,
            bottom: 0.0,
            left: 0.0,
        });

    stack![backdrop, positioned]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

struct CachedPaletteRowKey {
    id: String,
    label: String,
    protocol: String,
    chain: String,
    exit_gap_bps: u32,
    tone: hpm_app_core::StatusTone,
}

struct CachedPalette {
    redacted: bool,
    operating_mode: OperatingMode,
    can_export: bool,
    live_api_url: Option<String>,
    top_rows: Vec<CachedPaletteRowKey>,
    entries: Vec<PaletteEntry<DesktopMessage>>,
}

impl CachedPalette {
    fn matches_app(&self, app: &HpmDesktopApp) -> bool {
        let sh = &app.snapshot.shell;
        let redacted = sh.privacy == PrivacyMode::Redacted;
        let can_export = app
            .snapshot
            .review
            .export_authorization
            .can_export_unsigned_json;
        if self.redacted != redacted
            || self.operating_mode != sh.operating_mode
            || self.can_export != can_export
        {
            return false;
        }
        let expected_url =
            (sh.operating_mode == OperatingMode::Live).then_some(app.api_base_url.as_str());
        if self.live_api_url.as_deref() != expected_url {
            return false;
        }
        let rows = app.live_fleet_rows();
        let top_len = rows.len().min(6);
        if self.top_rows.len() != top_len {
            return false;
        }
        self.top_rows.iter().zip(rows.iter().take(6)).all(|(k, r)| {
            k.exit_gap_bps == r.exit_gap_bps
                && k.tone == r.tone
                && k.id == r.id
                && k.label == r.label
                && k.protocol == r.protocol
                && k.chain == r.chain
        })
    }

    fn from_app(app: &HpmDesktopApp) -> Self {
        let sh = &app.snapshot.shell;
        let top_rows = app
            .live_fleet_rows()
            .iter()
            .take(6)
            .map(|r| CachedPaletteRowKey {
                id: String::from(r.id.as_str()),
                label: String::from(r.label.as_str()),
                protocol: String::from(r.protocol.as_str()),
                chain: String::from(r.chain.as_str()),
                exit_gap_bps: r.exit_gap_bps,
                tone: r.tone,
            })
            .collect();
        Self {
            redacted: sh.privacy == PrivacyMode::Redacted,
            operating_mode: sh.operating_mode,
            can_export: app
                .snapshot
                .review
                .export_authorization
                .can_export_unsigned_json,
            live_api_url: (sh.operating_mode == OperatingMode::Live)
                .then(|| String::from(app.api_base_url.as_str())),
            top_rows,
            entries: build_palette_entries(app),
        }
    }
}

thread_local! {
    static PALETTE_ENTRIES_CACHE: std::cell::RefCell<Option<CachedPalette>> = const { std::cell::RefCell::new(None) };
}

/// Borrow the cached Command Palette catalog without per-frame heap allocations on steady-state
/// renders (keystrokes, arrow navigation, hover, and 1 Hz ticks).
fn with_cached_palette_entries<R>(
    app: &HpmDesktopApp,
    f: impl FnOnce(&[PaletteEntry<DesktopMessage>]) -> R,
) -> R {
    PALETTE_ENTRIES_CACHE.with(|cell| {
        let needs_rebuild = cell
            .borrow()
            .as_ref()
            .is_none_or(|cached| !cached.matches_app(app));
        if needs_rebuild {
            *cell.borrow_mut() = Some(CachedPalette::from_app(app));
        }
        let guard = cell.borrow();
        if let Some(cached) = guard.as_ref() {
            f(&cached.entries)
        } else {
            drop(guard);
            let fallback = build_palette_entries(app);
            f(&fallback)
        }
    })
}

/// Build the deterministic searchable entry catalog for the `Ctrl/Cmd+K` Command Palette
/// aligned strictly to `SPEC-17` keyboard shortcut order (`Ctrl+1..8`).
#[must_use]
pub fn build_palette_entries(app: &HpmDesktopApp) -> Vec<PaletteEntry<DesktopMessage>> {
    let sh = &app.snapshot.shell;
    let redacted = sh.privacy == PrivacyMode::Redacted;
    let mut entries = vec![
        PaletteEntry {
            id: "review".to_owned(),
            category: "Route".to_owned(),
            title: "Review Desk".to_owned(),
            subtitle: "Pre-execution safety gate & Unsigned export".to_owned(),
            shortcut: Some("Ctrl+1".to_owned()),
            symbol: GlacierSymbol::FinalSealed,
            action: DesktopMessage::Navigate(Route::Review),
        },
        PaletteEntry {
            id: "railmap".to_owned(),
            category: "Score".to_owned(),
            title: "Rail Map".to_owned(),
            subtitle: "Multi-wave execution DAG & ABI inspector".to_owned(),
            shortcut: Some("Ctrl+2".to_owned()),
            symbol: GlacierSymbol::AtomicBundle,
            action: DesktopMessage::Navigate(Route::RailMap),
        },
        PaletteEntry {
            id: "score".to_owned(),
            category: "Score".to_owned(),
            title: "Strategy Score (HCL)".to_owned(),
            subtitle: "Live offline HCL IDE (<5ms intel)".to_owned(),
            shortcut: Some("Ctrl+3".to_owned()),
            symbol: GlacierSymbol::Simulated,
            action: DesktopMessage::Navigate(Route::Score),
        },
        PaletteEntry {
            id: "fleet".to_owned(),
            category: "Positions".to_owned(),
            title: "Portfolio Fleet".to_owned(),
            subtitle: "Still Water table & Exit friction scatter".to_owned(),
            shortcut: Some("Ctrl+4".to_owned()),
            symbol: GlacierSymbol::Succeeded,
            action: DesktopMessage::Navigate(Route::Fleet),
        },
        PaletteEntry {
            id: "strata".to_owned(),
            category: "Positions".to_owned(),
            title: "Strata Explorer".to_owned(),
            subtitle: "4-layer claim graph & 3-segment microbar".to_owned(),
            shortcut: Some("Ctrl+5".to_owned()),
            symbol: GlacierSymbol::Incomplete,
            action: DesktopMessage::Navigate(Route::Strata),
        },
        PaletteEntry {
            id: "history".to_owned(),
            category: "Positions".to_owned(),
            title: "History".to_owned(),
            subtitle: "Arbitrary-wallet RPC analytics (ADR-010)".to_owned(),
            shortcut: Some("Ctrl+6".to_owned()),
            symbol: GlacierSymbol::Queued,
            action: DesktopMessage::Navigate(Route::History),
        },
        PaletteEntry {
            id: "sentinel".to_owned(),
            category: "Protection".to_owned(),
            title: "Sentinel Shield".to_owned(),
            subtitle: "3:14 AM triage & ExEx live feeds".to_owned(),
            shortcut: Some("Ctrl+7".to_owned()),
            symbol: GlacierSymbol::Live,
            action: DesktopMessage::Navigate(Route::Sentinel),
        },
        PaletteEntry {
            id: "sagas".to_owned(),
            category: "Protection".to_owned(),
            title: "Cross-Chain Sagas".to_owned(),
            subtitle: "Bridge PearlChain & Wave-1 gate".to_owned(),
            shortcut: Some("Ctrl+8".to_owned()),
            symbol: GlacierSymbol::BridgeAttested,
            action: DesktopMessage::Navigate(Route::Sagas),
        },
        PaletteEntry {
            id: "onboarding".to_owned(),
            category: "Setup".to_owned(),
            title: "First-Run Onboarding".to_owned(),
            subtitle: "Demo, watch-only, local hpm-api, or HPM-LINK/1 QR".to_owned(),
            shortcut: None,
            symbol: GlacierSymbol::AlpinePeak,
            action: DesktopMessage::SetOnboardingVisible(true),
        },
        PaletteEntry {
            id: "toggle-theme".to_owned(),
            category: "View".to_owned(),
            title: "Toggle Light / Dark Appearance".to_owned(),
            subtitle: "Switch Firn Parchment and Obsidian-Plum Night".to_owned(),
            shortcut: None,
            symbol: GlacierSymbol::Simulated,
            action: DesktopMessage::ToggleTheme,
        },
        PaletteEntry {
            id: "toggle-cvd".to_owned(),
            category: "Accessibility".to_owned(),
            title: "Toggle CVD+ Palette Mode".to_owned(),
            subtitle: "High-lightness-separation marks & 20px glyphs".to_owned(),
            shortcut: None,
            symbol: GlacierSymbol::Caution,
            action: DesktopMessage::ToggleCvd,
        },
        PaletteEntry {
            id: "toggle-contrast".to_owned(),
            category: "Accessibility".to_owned(),
            title: "Toggle High Contrast".to_owned(),
            subtitle: "Opaque chrome & omits decorative contour artwork".to_owned(),
            shortcut: None,
            symbol: GlacierSymbol::AtomicBundle,
            action: DesktopMessage::ToggleContrast,
        },
        PaletteEntry {
            id: "toggle-privacy".to_owned(),
            category: "Privacy".to_owned(),
            title: "Toggle Privacy Redaction (••••)".to_owned(),
            subtitle: "Mask monetary amounts in place".to_owned(),
            shortcut: Some("Ctrl+Shift+P".to_owned()),
            symbol: GlacierSymbol::AtomicBundle,
            action: DesktopMessage::TogglePrivacy,
        },
        PaletteEntry {
            id: "open-handoff".to_owned(),
            category: "Continuity".to_owned(),
            title: "Inspect Signing Certificate & Preflight".to_owned(),
            subtitle: "Read-only preflight inspection (zero custody)".to_owned(),
            shortcut: Some("Ctrl+Shift+H".to_owned()),
            symbol: GlacierSymbol::AwaitingApproval,
            action: DesktopMessage::OpenCertificateInspect,
        },
    ];

    if app
        .snapshot
        .review
        .export_authorization
        .can_export_unsigned_json
    {
        entries.push(PaletteEntry {
            id: "copy-unsigned-json".to_owned(),
            category: "Export".to_owned(),
            title: "Copy Verified Unsigned JSON".to_owned(),
            subtitle: "Copy certified unsigned payload to clipboard".to_owned(),
            shortcut: Some("Ctrl+Shift+C".to_owned()),
            symbol: GlacierSymbol::FinalSealed,
            action: DesktopMessage::CopyUnsignedJson,
        });
    }

    if sh.operating_mode == OperatingMode::DemoLocked {
        let clean_sub = if redacted {
            redact_monetary_tokens("Ready to export · 42,630.50 USDC · 41 bps")
        } else {
            "Ready to export · 42,630.50 USDC · 41 bps".to_owned()
        };
        entries.extend([
            PaletteEntry {
                id: "scen-clean".to_owned(),
                category: "Scenario".to_owned(),
                title: "Scenario: Clean certified review".to_owned(),
                subtitle: clean_sub,
                shortcut: None,
                symbol: GlacierSymbol::FinalSealed,
                action: DesktopMessage::LoadDemoScenario(DemoScenario::CleanReview),
            },
            PaletteEntry {
                id: "scen-hazard".to_owned(),
                category: "Scenario".to_owned(),
                title: "Scenario: Garnet Hazard Slab".to_owned(),
                subtitle: "Blocked by hazard — Do not sign".to_owned(),
                shortcut: None,
                symbol: GlacierSymbol::Critical,
                action: DesktopMessage::LoadDemoScenario(DemoScenario::GarnetHazard),
            },
            PaletteEntry {
                id: "scen-saffron".to_owned(),
                category: "Scenario".to_owned(),
                title: "Scenario: Saffron 18s TTL Caution".to_owned(),
                subtitle: "Inline Hold-to-Arm confirmation".to_owned(),
                shortcut: None,
                symbol: GlacierSymbol::Caution,
                action: DesktopMessage::LoadDemoScenario(DemoScenario::SaffronTtlWarning),
            },
            PaletteEntry {
                id: "scen-expired".to_owned(),
                category: "Scenario".to_owned(),
                title: "Scenario: Expired 0s Certificate".to_owned(),
                subtitle: "TTL reached 00:00 — re-simulate required".to_owned(),
                shortcut: None,
                symbol: GlacierSymbol::Critical,
                action: DesktopMessage::LoadDemoScenario(DemoScenario::ExpiredCertificate),
            },
            PaletteEntry {
                id: "scen-stale".to_owned(),
                category: "Scenario".to_owned(),
                title: "Scenario: Stale Block Pin".to_owned(),
                subtitle: "Pinned block age exceeds gate freshness ceiling".to_owned(),
                shortcut: None,
                symbol: GlacierSymbol::Caution,
                action: DesktopMessage::LoadDemoScenario(DemoScenario::StaleBlockPin),
            },
            PaletteEntry {
                id: "scen-offline".to_owned(),
                category: "Scenario".to_owned(),
                title: "Scenario: Offline 503 Read-Only".to_owned(),
                subtitle: "Local hpm-api unreachable — fail-closed".to_owned(),
                shortcut: None,
                symbol: GlacierSymbol::Incomplete,
                action: DesktopMessage::LoadDemoScenario(DemoScenario::OfflineReadOnly),
            },
            PaletteEntry {
                id: "exit-demo".to_owned(),
                category: "Setup".to_owned(),
                title: "Exit Offline Demo Mode".to_owned(),
                subtitle: "Return to clean onboarding & connect local hpm serve".to_owned(),
                shortcut: None,
                symbol: GlacierSymbol::Live,
                action: DesktopMessage::ExitDemoMode,
            },
        ]);
    } else if sh.operating_mode == OperatingMode::Live {
        entries.push(PaletteEntry {
            id: "refresh-live".to_owned(),
            category: "Sync".to_owned(),
            title: "Refresh Live RPC Snapshot".to_owned(),
            subtitle: format!("Fetch fresh portfolio & sagas from {}", app.api_base_url),
            shortcut: None,
            symbol: GlacierSymbol::Live,
            action: DesktopMessage::RefreshLiveSnapshot,
        });
    }

    for pos in app.live_fleet_rows().iter().take(6) {
        entries.push(PaletteEntry {
            id: format!("pos-{}", pos.id),
            category: "Position".to_owned(),
            title: pos.label.clone(),
            subtitle: format!(
                "{} · {} · gap {} bps",
                pos.protocol, pos.chain, pos.exit_gap_bps
            ),
            shortcut: None,
            symbol: HpmDesktopApp::symbol_for_tone(pos.tone),
            action: DesktopMessage::SelectFleetRow(pos.id.clone()),
        });
    }

    entries
}

/// Map `ArrowUp` / `ArrowDown` / `Enter` keyboard events while the Command Palette is open.
#[must_use]
pub fn map_palette_key_event(event: &keyboard::Event) -> Option<DesktopMessage> {
    let keyboard::Event::KeyPressed { key, modifiers, .. } = event else {
        return None;
    };
    if modifiers.command() {
        return None;
    }
    match key {
        Key::Named(keyboard::key::Named::ArrowUp) => Some(DesktopMessage::PaletteMoveSelection(-1)),
        Key::Named(keyboard::key::Named::ArrowDown) => {
            Some(DesktopMessage::PaletteMoveSelection(1))
        }
        Key::Named(keyboard::key::Named::Enter) => Some(DesktopMessage::PaletteConfirmSelection),
        _ => None,
    }
}

/// Map `Space` / `Enter` press-and-release keyboard events as the accessible Hold-to-Arm fallback
/// on Review Desk (`repeat: true` key repeats are ignored so reduced-motion step 2 cannot auto-fire).
#[must_use]
pub const fn map_hold_key_event(event: &keyboard::Event) -> Option<DesktopMessage> {
    match event {
        keyboard::Event::KeyPressed {
            key: Key::Named(keyboard::key::Named::Space | keyboard::key::Named::Enter),
            modifiers,
            repeat: false,
            ..
        } if modifiers.is_empty() => Some(DesktopMessage::HoldToArmPress),
        keyboard::Event::KeyReleased {
            key: Key::Named(keyboard::key::Named::Space | keyboard::key::Named::Enter),
            ..
        } => Some(DesktopMessage::HoldToArmRelease),
        _ => None,
    }
}

/// Map native desktop keyboard shortcuts (`SPEC-17`: `Ctrl/Cmd+K`, `Ctrl/Cmd+1..8`, `Ctrl/Cmd+I`,
/// `Ctrl+\`, `Ctrl/Cmd+Shift+C`, `Ctrl/Cmd+Enter`, `Tab`/`Shift+Tab`, `Esc`) honoring modal isolation!
#[must_use]
pub fn map_key_event(
    key: &Key,
    modifiers: Modifiers,
    modal_open: bool,
    show_onboarding: bool,
    route: Route,
    can_export_unsigned_json: bool,
) -> Option<DesktopMessage> {
    if matches!(key, Key::Named(keyboard::key::Named::Escape)) {
        return Some(DesktopMessage::DismissOverlays);
    }
    if matches!(key, Key::Named(keyboard::key::Named::Tab)) && (modal_open || route != Route::Score)
    {
        return if modifiers.shift() {
            Some(DesktopMessage::FocusPreviousWidget)
        } else {
            Some(DesktopMessage::FocusNextWidget)
        };
    }
    // P1-15: Modal isolation — never leak global navigation/export shortcuts behind an open modal!
    if modal_open {
        return None;
    }
    if modifiers.command() {
        if let Key::Character(c) = key {
            return match c.as_str() {
                "k" | "K" => Some(DesktopMessage::SetCommandPalette(true)),
                "i" | "I" => Some(DesktopMessage::ToggleInspector),
                "\\" => Some(DesktopMessage::ToggleSidebar),
                "p" | "P" if modifiers.shift() => Some(DesktopMessage::TogglePrivacy),
                "h" | "H" if modifiers.shift() => Some(DesktopMessage::OpenCertificateInspect),
                "c" | "C" if modifiers.shift() && can_export_unsigned_json => {
                    Some(DesktopMessage::CopyUnsignedJson)
                }
                // SPEC-17 canonical order: 1 Review, 2 Rail Map, 3 Score, 4 Fleet, 5 Strata, 6 History, 7 Sentinel, 8 Sagas
                "1" => Some(DesktopMessage::Navigate(Route::Review)),
                "2" => Some(DesktopMessage::Navigate(Route::RailMap)),
                "3" => Some(DesktopMessage::Navigate(Route::Score)),
                "4" => Some(DesktopMessage::Navigate(Route::Fleet)),
                "5" => Some(DesktopMessage::Navigate(Route::Strata)),
                "6" => Some(DesktopMessage::Navigate(Route::History)),
                "7" => Some(DesktopMessage::Navigate(Route::Sentinel)),
                "8" => Some(DesktopMessage::Navigate(Route::Sagas)),
                _ => None,
            };
        }
        if matches!(key, Key::Named(keyboard::key::Named::Enter)) {
            return Some(DesktopMessage::RequestSimulation);
        }
    }
    // Directional keyboard list/tree/DAG selection on non-text routes
    if !show_onboarding
        && modifiers.is_empty()
        && matches!(
            route,
            Route::RailMap | Route::Strata | Route::Fleet | Route::Sagas
        )
    {
        let page_step = if route == Route::Fleet {
            isize::try_from(DEFAULT_FLEET_WINDOW_ROWS).unwrap_or(20)
        } else {
            isize::try_from(DEFAULT_A11Y_WINDOW_ROWS).unwrap_or(40)
        };
        return match key {
            Key::Named(keyboard::key::Named::ArrowUp | keyboard::key::Named::ArrowLeft) => {
                Some(DesktopMessage::RouteStepSelection(-1))
            }
            Key::Named(keyboard::key::Named::ArrowDown | keyboard::key::Named::ArrowRight) => {
                Some(DesktopMessage::RouteStepSelection(1))
            }
            Key::Named(keyboard::key::Named::PageUp)
                if matches!(route, Route::Strata | Route::RailMap | Route::Fleet) =>
            {
                Some(DesktopMessage::A11yWindowStep(-page_step))
            }
            Key::Named(keyboard::key::Named::PageDown)
                if matches!(route, Route::Strata | Route::RailMap | Route::Fleet) =>
            {
                Some(DesktopMessage::A11yWindowStep(page_step))
            }
            Key::Named(keyboard::key::Named::Home)
                if matches!(route, Route::Strata | Route::RailMap | Route::Fleet) =>
            {
                Some(DesktopMessage::A11yWindowStep(isize::MIN))
            }
            Key::Named(keyboard::key::Named::End)
                if matches!(route, Route::Strata | Route::RailMap | Route::Fleet) =>
            {
                Some(DesktopMessage::A11yWindowStep(isize::MAX))
            }
            Key::Named(keyboard::key::Named::Enter) => Some(DesktopMessage::RouteActivateSelection),
            _ => None,
        };
    }
    None
}

#[derive(Clone, Copy)]
struct LiveDotProgram {
    color: Color,
}

impl<Message> canvas::Program<Message> for LiveDotProgram {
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
        let c = Point::new(bounds.width * 0.5, bounds.height * 0.5);
        frame.stroke(
            &Path::circle(c, 4.2),
            Stroke::default().with_color(self.color).with_width(1.2),
        );
        frame.fill(&Path::circle(c, 2.0), self.color);
        vec![frame.into_geometry()]
    }
}

#[derive(Clone, Copy)]
struct InspectorIconProgram {
    color: Color,
    filled: bool,
}

impl<Message> canvas::Program<Message> for InspectorIconProgram {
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
        let outer = Path::rounded_rectangle(
            Point::new(1.5, 2.5),
            Size::new(bounds.width - 3.0, bounds.height - 5.0),
            2.2.into(),
        );
        let split_x = bounds.width * 0.60;
        if self.filled {
            frame.fill_rectangle(
                Point::new(split_x, 2.5),
                Size::new(bounds.width - split_x - 1.5, bounds.height - 5.0),
                self.color.scale_alpha(0.38),
            );
        }
        frame.stroke(
            &outer,
            Stroke::default().with_color(self.color).with_width(1.25),
        );
        frame.stroke(
            &Path::line(
                Point::new(split_x, 2.5),
                Point::new(split_x, bounds.height - 2.5),
            ),
            Stroke::default().with_color(self.color).with_width(1.2),
        );
        vec![frame.into_geometry()]
    }
}

#[cfg(test)]
mod shell_cache_parity_tests {
    use super::*;
    use hpm_app_core::{StatusTone, TestHarnessConfig};

    #[test]
    fn fleet_search_keeps_focus_when_a_status_banner_appears_and_clears() {
        use iced::advanced::widget::operation::{self, Operation, Outcome, focusable};
        use iced_runtime::user_interface::{self, UserInterface};

        crate::headless::ensure_bundled_fonts_loaded();
        let mut renderer = Renderer::Secondary(iced_tiny_skia::Renderer::new(
            font_sans(),
            iced::Pixels(14.0),
        ));
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        app.snapshot.shell.route = Route::Fleet;
        let mut cache = user_interface::Cache::default();
        for (idx, banner) in [None, Some("Refresh failed"), None].into_iter().enumerate() {
            app.snapshot.shell.status_banner = banner.map(str::to_owned);
            let mut ui =
                UserInterface::build(view(&app), Size::new(1440.0, 900.0), cache, &mut renderer);
            if idx == 0 {
                let mut focus = focusable::focus_next();
                ui.operate(&renderer, &mut focus);
                if let Outcome::Chain(mut next) = focus.finish() {
                    ui.operate(&renderer, &mut next);
                }
            }
            let mut check = operation::map(focusable::count(), |count| {
                assert_eq!(count.focused, Some(0));
            });
            ui.operate(&renderer, &mut check);
            assert!(matches!(check.finish(), Outcome::Some(())));
            cache = ui.into_cache();
        }
    }

    #[test]
    fn main_scroll_publishes_only_for_windowed_accessibility_trees() {
        use crate::store::A11Y_FULL_EMISSION_LIMIT;
        use iced_runtime::user_interface::{self, UserInterface};

        crate::headless::ensure_bundled_fonts_loaded();
        let mut renderer = Renderer::Secondary(iced_tiny_skia::Renderer::new(
            font_sans(),
            iced::Pixels(14.0),
        ));
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        app.viewport_width_px = 1280.0;
        app.viewport_height_px = 480.0;
        let mut cache = user_interface::Cache::default();
        for (route, count, publish) in [
            (Route::Fleet, 0, false),
            (Route::Strata, A11Y_FULL_EMISSION_LIMIT, false),
            (Route::Strata, A11Y_FULL_EMISSION_LIMIT + 1, true),
            (Route::RailMap, A11Y_FULL_EMISSION_LIMIT + 1, true),
            (Route::RailMap, A11Y_FULL_EMISSION_LIMIT, false),
        ] {
            app.snapshot.shell.route = route;
            if route == Route::Strata {
                let nodes = &mut app.snapshot.strata.nodes;
                let first = nodes.first().expect("fixture Strata node").clone();
                nodes.resize(count, first);
            } else if route == Route::RailMap {
                let nodes = &mut app.snapshot.rail_map.nodes;
                let first = nodes.first().expect("fixture Rail Map node").clone();
                nodes.resize(count, first);
            }
            let mut ui = UserInterface::build(
                view(&app),
                Size::new(app.viewport_width_px, app.viewport_height_px),
                cache,
                &mut renderer,
            );
            let event = iced::Event::Mouse(mouse::Event::WheelScrolled {
                delta: mouse::ScrollDelta::Pixels { x: 0.0, y: -9.0 },
            });
            let mut messages = Vec::new();
            let (state, statuses) = ui.update(
                &[event],
                mouse::Cursor::Available(Point::new(160.0, 134.0)),
                &mut renderer,
                &mut iced_runtime::core::clipboard::Null,
                &mut messages,
            );
            assert_eq!(statuses, [iced::event::Status::Captured]);
            assert!(matches!(
                state,
                user_interface::State::Updated {
                    redraw_request: iced::window::RedrawRequest::NextFrame,
                    ..
                }
            ));
            assert_eq!(
                messages
                    .iter()
                    .any(|message| matches!(message, DesktopMessage::MainCanvasScrolled { .. })),
                publish,
                "{route:?} with {count} nodes"
            );
            cache = ui.into_cache();
        }
    }

    fn assert_palette_matches_cold(app: &HpmDesktopApp, label: &str) {
        let cold = build_palette_entries(app);
        with_cached_palette_entries(app, |cached| {
            assert_eq!(cached.len(), cold.len(), "{label}: entry count mismatch");
            for (idx, (a, b)) in cached.iter().zip(&cold).enumerate() {
                assert_eq!(a.id, b.id, "{label}[{idx}]: id mismatch");
                assert_eq!(a.category, b.category, "{label}[{idx}]: category mismatch");
                assert_eq!(a.title, b.title, "{label}[{idx}]: title mismatch");
                assert_eq!(a.subtitle, b.subtitle, "{label}[{idx}]: subtitle mismatch");
                assert_eq!(a.shortcut, b.shortcut, "{label}[{idx}]: shortcut mismatch");
                assert_eq!(a.symbol, b.symbol, "{label}[{idx}]: symbol mismatch");
            }
        });
    }

    #[test]
    fn cached_palette_entries_match_cold_across_modes_redaction_export_and_row_mutations() {
        let mut demo =
            HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        // Prime cache and verify steady-state hit parity.
        assert_palette_matches_cold(&demo, "demo_initial");
        assert_palette_matches_cold(&demo, "demo_cache_hit");

        // Privacy redaction toggle must invalidate cached demo subtitle.
        demo.snapshot.shell.privacy = PrivacyMode::Redacted;
        assert_palette_matches_cold(&demo, "demo_redacted");
        demo.snapshot.shell.privacy = PrivacyMode::Visible;
        assert_palette_matches_cold(&demo, "demo_visible_again");

        // Unsigned export authorization toggle must invalidate cache.
        demo.snapshot
            .review
            .export_authorization
            .can_export_unsigned_json = true;
        assert_palette_matches_cold(&demo, "demo_can_export_true");
        demo.snapshot
            .review
            .export_authorization
            .can_export_unsigned_json = false;
        assert_palette_matches_cold(&demo, "demo_can_export_false");

        // Direct in-place mutation of top-6 fleet rows (even without bumping fleet_rev) must invalidate!
        if let Some(first) = demo.snapshot.fleet.rows.first_mut() {
            first.label = String::from("Mutated Vault Label");
        }
        assert_palette_matches_cold(&demo, "mutated_row_label");
        if let Some(first) = demo.snapshot.fleet.rows.first_mut() {
            first.protocol = String::from("Morpho Blue");
        }
        assert_palette_matches_cold(&demo, "mutated_row_protocol");
        if let Some(first) = demo.snapshot.fleet.rows.first_mut() {
            first.chain = String::from("arbitrum");
        }
        assert_palette_matches_cold(&demo, "mutated_row_chain");
        if let Some(first) = demo.snapshot.fleet.rows.first_mut() {
            first.exit_gap_bps = first.exit_gap_bps.saturating_add(77);
        }
        assert_palette_matches_cold(&demo, "mutated_row_gap");
        if let Some(first) = demo.snapshot.fleet.rows.first_mut() {
            first.tone = StatusTone::Garnet;
        }
        assert_palette_matches_cold(&demo, "mutated_row_tone");
        if let Some(first) = demo.snapshot.fleet.rows.first_mut() {
            first.id = String::from("pos-renamed-001");
        }
        assert_palette_matches_cold(&demo, "mutated_row_id");
        demo.snapshot.fleet.rows.truncate(2);
        assert_palette_matches_cold(&demo, "truncated_rows_2");
        demo.snapshot.fleet.rows.clear();
        assert_palette_matches_cold(&demo, "cleared_rows");

        // Switching across Live, WatchOnly, OfflineUnconfigured, and live API URL edits.
        let mut live = HpmDesktopApp::with_live_backend(
            TestHarnessConfig::default(),
            String::from("http://127.0.0.1:8787"),
            false,
        );
        assert_palette_matches_cold(&live, "live_initial");
        live.api_base_url = String::from("http://127.0.0.1:9999");
        assert_palette_matches_cold(&live, "live_url_changed");
        live.snapshot.shell.operating_mode = OperatingMode::WatchOnly;
        assert_palette_matches_cold(&live, "watch_only");
        live.snapshot.shell.operating_mode = OperatingMode::OfflineUnconfigured;
        assert_palette_matches_cold(&live, "offline_unconfigured");
        // Interleave back to Demo instance to prove cross-instance cache safety.
        assert_palette_matches_cold(&demo, "interleaved_back_to_demo");
    }

    #[test]
    fn resolve_selected_cached_matches_linear_scan_under_reordering_shrinking_and_missing_ids() {
        #[derive(Debug, PartialEq, Eq)]
        struct Item {
            id: String,
            seq: usize,
        }

        fn reference<'a>(items: &'a [Item], sel: Option<&str>) -> Option<&'a Item> {
            sel.and_then(|id| items.iter().find(|it| it.id == id))
                .or_else(|| items.first())
        }

        let make = |n: usize, offset: usize| -> Vec<Item> {
            (0..n)
                .map(|i| Item {
                    id: format!("item-{:04}", i.saturating_add(offset)),
                    seq: i,
                })
                .collect()
        };

        for slot in 0..4usize {
            let empty: Vec<Item> = Vec::new();
            assert_eq!(
                resolve_selected_cached(slot, &empty, Some("item-0001"), |x| x.id.as_str()),
                None
            );
            assert_eq!(
                resolve_selected_cached(slot, &empty, None, |x| x.id.as_str()),
                None
            );

            let mut list = make(128, 0);
            for sel in [
                None,
                Some("item-0000"),
                Some("item-0115"),
                Some("item-0115"),
                Some("item-0064"),
                Some("missing-id"),
            ] {
                assert_eq!(
                    resolve_selected_cached(slot, &list, sel, |x| x.id.as_str()),
                    reference(&list, sel)
                );
            }

            // Reorder in place while hint still points at index 115 / 64.
            list.reverse();
            for sel in [Some("item-0064"), Some("item-0115"), Some("item-0000")] {
                assert_eq!(
                    resolve_selected_cached(slot, &list, sel, |x| x.id.as_str()),
                    reference(&list, sel)
                );
            }

            // Shrink below cached hint index (tests bounds safety with stale hint >= len).
            let small = make(5, 100);
            for sel in [
                Some("item-0104"),
                Some("item-0100"),
                Some("item-0000"),
                None,
            ] {
                assert_eq!(
                    resolve_selected_cached(slot, &small, sel, |x| x.id.as_str()),
                    reference(&small, sel)
                );
            }
        }
    }
}
