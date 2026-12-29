//! Thin Glacier Ledger Desktop Component Facade (`ADR-031 §1`, `SPEC-16`).
//!
//! Isolates all GUI toolkit widgets (`iced 0.14` + `accesskit 0.25`) behind clean, typed
//! Glacier Ledger components consuming [`hpm_desktop_theme::DesktopTheme`] and
//! [`hpm_app_core`] view-model types. Domain logic never imports `iced::*`.

#![forbid(unsafe_code)]

pub mod a11y;
pub mod charts;
pub mod color;
pub mod command_palette;
pub mod firn_ice_bar;
pub mod glyph;
pub mod handoff_sheet;
pub mod hazard_slab;
pub mod horizon;
pub mod rail_map_canvas;
pub mod sign_gate_button;
pub mod status_badge;
pub mod syntax;
pub mod tray;
pub mod ttl_meter;
pub mod verdict_band;

pub use a11y::{
    A11yNode, A11yNodeSpec, A11yRect, A11yState, A11yTree, A11yTreeBuilder, AccessKitBridge,
    CANONICAL_SURFACES, ContrastSample, DESKTOP_MIN_HIT_TARGET_PX, LiveRegion, ResolvedA11yAction,
    current_platform_label, is_valid_canonical_id,
};
pub use charts::{
    CompositionBarData, GapMapDot, HistoryChartPoint, MICROBAR_MIN_SLIVER_PX, PearlStage,
    SharedHistorySeries, StrataMicrobarData, composition_bar, compute_strata_microbar_px,
    equity_curve_canvas, equity_curve_canvas_shared, exit_gap_strip_canvas,
    exit_gap_strip_canvas_shared, gap_map_canvas, gap_map_canvas_with_privacy, pearl_chain_canvas,
    strata_microbar,
};
pub use color::{
    build_bundled_font_db, build_bundled_font_system, font_brand_serif, font_display, font_mono,
    font_sans, font_sans_medium, glacier_input_style, register_bundled_fonts_zero_copy, to_iced,
    to_iced_alpha, to_iced_theme,
};
pub use command_palette::{
    PALETTE_SCROLL_ID, PALETTE_SEARCH_INPUT_ID, PaletteEntry, command_palette,
    filter_palette_entries,
};
pub use firn_ice_bar::{
    DEFAULT_MANDATE_CAP_BPS, FirnIceProps, GAP_LENS_THRESHOLD_BPS, firn_ice_bar,
    log_exit_gap_ruler, log_exit_gap_ruler_inline, log_ruler_unit_x,
};
pub use glyph::{status_glyph, status_glyph_colored, symbol_stroke_hex};
pub use handoff_sheet::{HandoffSheetActions, HandoffSheetProps, handoff_sheet};
pub use hazard_slab::{HazardAuthority, HazardSlabProps, hazard_slab};
pub use horizon::{
    alpine_peak_on_field, constellation_rays_canvas, contour_horizon_band, contour_horizon_handle,
    latch_ring, protocol_provenance_strip,
};
pub use rail_map_canvas::{
    RailEdgeItem, RailMapProps, RailNodeItem, SharedRailMapGraph, rail_map_canvas,
    rail_map_canvas_shared,
};
pub use sign_gate_button::{
    SignGatePresentation, present_sign_gate, present_sign_gate_with_auth, sign_gate_button,
    sign_gate_hold_button, sign_gate_hold_button_with_auth,
};
pub use status_badge::{BadgeTone, status_badge};
pub use syntax::{HCL_KEYWORDS, HclTokenKind, HclTokenSpan, tokenize_hcl_line};
pub use tray::{TrayAction, TrayIconSeverity, TrayStatusModel, redact_monetary_tokens};
pub use ttl_meter::{
    TtlMeterProps, TtlVisualBand, classify_ttl_band, format_ttl_clock, ttl_fill_token, ttl_meter,
};
pub use verdict_band::{VerdictBandKind, VerdictBandProps, panoramic_clean_hero, verdict_band};

/// Re-export `StatusTone` mapping helper converting `hpm-app-core` tones into [`BadgeTone`].
#[must_use]
pub const fn map_status_tone(tone: hpm_app_core::StatusTone) -> BadgeTone {
    match tone {
        hpm_app_core::StatusTone::Neutral => BadgeTone::Neutral,
        hpm_app_core::StatusTone::Active => BadgeTone::Signal,
        hpm_app_core::StatusTone::Lagoon => BadgeTone::Lagoon,
        hpm_app_core::StatusTone::Saffron => BadgeTone::Saffron,
        hpm_app_core::StatusTone::Garnet => BadgeTone::Critical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_app_core::{EXPIRED_SIGN_LABEL, SignGateState, TtlBand};
    use hpm_desktop_theme::{
        DesktopPlatform, DesktopTheme, GlacierSymbol, GlowArbitrator, GlowClaimant, MotionPolicy,
        ThemeConfig, TypeScalePreset,
    };

    #[test]
    fn ttl_meter_saffron_strictly_at_or_below_20s_and_garnet_at_0s() {
        assert_eq!(classify_ttl_band(0), TtlVisualBand::Expired);
        assert_eq!(classify_ttl_band(1), TtlVisualBand::SaffronWarn);
        assert_eq!(classify_ttl_band(20), TtlVisualBand::SaffronWarn);
        assert_eq!(classify_ttl_band(21), TtlVisualBand::Rest);
        assert_eq!(classify_ttl_band(120), TtlVisualBand::Rest);

        let light = DesktopTheme::light();
        assert_eq!(ttl_fill_token(21, &light).hex, light.palette.glacier.hex);
        assert_eq!(
            ttl_fill_token(20, &light).hex,
            light.palette.saffron_mark.hex
        );
        assert_eq!(ttl_fill_token(0, &light).hex, light.palette.garnet_mark.hex);

        // Under CVD+, Rest and Warn remap to ink; Expired remains garnet_mark.
        let cvd = DesktopTheme::resolve(
            ThemeConfig::CVD_PLUS_LIGHT,
            DesktopPlatform::Linux,
            false,
            TypeScalePreset::Default,
            MotionPolicy::frozen_settled(),
        );
        assert_eq!(ttl_fill_token(45, &cvd).hex, cvd.palette.ink.hex);
        assert_eq!(ttl_fill_token(12, &cvd).hex, cvd.palette.ink.hex);
        assert_eq!(ttl_fill_token(0, &cvd).hex, cvd.palette.garnet_mark.hex);
    }

    #[test]
    fn sign_gate_button_is_single_fail_closed_predicate() {
        let mut glow = GlowArbitrator::new();
        glow.register(GlowClaimant::ArmedSign);

        let ready = SignGateState::Ready {
            execution_id: "0x1111".to_owned(),
            approval_digest: "0xabcdef39b4f2".to_owned(),
            approval_digest_short: "39b4f2".to_owned(),
            expires_at_unix_ms: 2_000_000,
            remaining_secs: 90,
            ttl_band: TtlBand::Nominal,
        };
        let p_live = present_sign_gate(&ready, "Hand off to sign", false, glow);
        assert!(p_live.enabled);
        assert!(p_live.glowing);
        assert_eq!(p_live.tone_tag, "ready");

        // Fixture mode permanently locks CTA while preserving zero custody.
        let p_demo = present_sign_gate(&ready, "Hand off to sign", true, glow);
        assert!(!p_demo.enabled);
        assert!(!p_demo.glowing);

        let blocked = SignGateState::BlockedByHazard {
            reasons: vec!["Unlimited approve".to_owned()],
            diag_codes: vec!["E5010".to_owned()],
            recovery_hint: "Fix hazard and re-simulate.".to_owned(),
        };
        let p_block = present_sign_gate(&blocked, "Hand off to sign", false, glow);
        assert!(!p_block.enabled);
        assert_eq!(p_block.tone_tag, "garnet");

        let expired = SignGateState::Expired {
            expired_at_unix_ms: 1_000_000,
            label: EXPIRED_SIGN_LABEL.to_owned(),
            recovery_hint: "Re-simulate.".to_owned(),
        };
        let p_exp = present_sign_gate(&expired, "Hand off to sign", false, glow);
        assert!(!p_exp.enabled);
        assert_eq!(p_exp.tone_tag, "garnet");
    }

    #[test]
    fn shared_log_exit_gap_ruler_and_strata_microbar_sliver_rules() {
        assert!((log_ruler_unit_x(1) - 0.0).abs() < 1e-4);
        assert!((log_ruler_unit_x(10) - 0.25).abs() < 1e-4);
        assert!((log_ruler_unit_x(100) - 0.50).abs() < 1e-4);
        assert!((log_ruler_unit_x(1_000) - 0.75).abs() < 1e-4);
        assert!((log_ruler_unit_x(10_000) - 1.0).abs() < 1e-4);

        let base = FirnIceProps {
            title: "Solo".to_owned(),
            firn_mark_display: "100,000.00 USDC".to_owned(),
            ice_realizable_display: "99,590.00 USDC".to_owned(),
            gap_delta_display: "\u{2212}410.00 USDC".to_owned(),
            gap_bps: 41,
            mandate_cap_bps: DEFAULT_MANDATE_CAP_BPS,
            exit_available: true,
            unavailable_reason: None,
        };
        assert!(base.shows_log_ruler());

        let unavail = FirnIceProps {
            exit_available: false,
            ..base
        };
        assert!(!unavail.shows_log_ruler());

        // 3-segment fixed-zero Strata return microbar omits sub-2px slivers
        let (_zero, cost, earned, inc) = compute_strata_microbar_px(
            StrataMicrobarData {
                cost_bps: 5, // < 2px on 120px bar -> omitted!
                earned_bps: 1_800,
                incentive_bps: 600,
            },
            120.0,
        );
        assert!((cost - 0.0).abs() < f32::EPSILON);
        assert!(earned >= MICROBAR_MIN_SLIVER_PX);
        assert!(inc >= MICROBAR_MIN_SLIVER_PX);
    }

    #[test]
    fn canonical_a11y_ids_and_accesskit_tree_roundtrip() {
        assert!(is_valid_canonical_id("hpm.review.verdict-band"));
        assert!(is_valid_canonical_id("hpm.railmap.node.step_01"));
        assert!(is_valid_canonical_id("hpm.signing.handoff-sheet"));
        assert!(!is_valid_canonical_id("hpm.unknown.foo"));
        assert!(!is_valid_canonical_id("review.verdict-band"));
        assert!(!is_valid_canonical_id("hpm.review.BadCase"));

        let mut b = A11yTreeBuilder::new(
            "s00000001",
            "linux-desktop",
            "Glacier Ledger",
            1440.0,
            900.0,
        );
        let root = b.root();
        b.push(
            root,
            A11yNodeSpec {
                identifier: "hpm.review.export-cta".to_owned(),
                role: "button",
                label: "Hand off signing".to_owned(),
                value: None,
                description: Some("Exports unsigned EIP-1559 payload only.".to_owned()),
                bounds: A11yRect::new(920.0, 260.0, 280.0, 40.0),
                enabled: false,
                focused: false,
                interactive: true,
                contrast: Some(ContrastSample {
                    foreground_hex: "#190f17".to_owned(),
                    background_hex: "#efe5da".to_owned(),
                    is_large_or_non_text: false,
                }),
                live: LiveRegion::Off,
            },
        );
        let (tree, ak) = b.finish();
        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(ak.nodes.len(), 2);
        let json = serde_json::to_string(&tree).expect("serialize A11yTree");
        assert!(json.contains("hpm.review.export-cta"));
    }

    #[test]
    fn hcl_tokenizer_covers_full_line_without_gaps() {
        let line = r#"strategy "rebalance" { max_slippage_bps = 50 } # calm comment"#;
        let spans = tokenize_hcl_line(line);
        let reconstructed: String = spans
            .iter()
            .filter_map(|s| line.get(s.start..s.end))
            .collect();
        assert_eq!(reconstructed, line);
        assert_eq!(spans.first().map(|s| s.kind), Some(HclTokenKind::Keyword));
        assert_eq!(spans.last().map(|s| s.kind), Some(HclTokenKind::Comment));
    }

    #[test]
    fn tray_status_redacts_net_realizable_under_privacy_mode() {
        let redacted = TrayStatusModel::build(
            TrayIconSeverity::Nominal,
            "4 feeds nominal",
            "Across v3 · 4/6 Base",
            "428,910.40 USDC",
            true,
            None,
            false,
            "#24,891,104 · Base",
        );
        assert_eq!(redacted.net_realizable_display, "••••");
        assert!(!redacted.tooltip.contains("428,910"));
    }

    #[test]
    fn command_palette_filter_matches_case_insensitively() {
        let items = vec![
            PaletteEntry {
                id: "review".to_owned(),
                category: "Route".to_owned(),
                title: "Review Desk".to_owned(),
                subtitle: "Pre-execution gate".to_owned(),
                shortcut: Some("Ctrl+1".to_owned()),
                symbol: GlacierSymbol::FinalSealed,
                action: 1_u8,
            },
            PaletteEntry {
                id: "sentinel".to_owned(),
                category: "Route".to_owned(),
                title: "Sentinel Shield".to_owned(),
                subtitle: "Base 200ms ExEx".to_owned(),
                shortcut: Some("Ctrl+7".to_owned()),
                symbol: GlacierSymbol::Live,
                action: 7_u8,
            },
        ];
        let hits = filter_palette_entries(&items, "base exex");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits.first().map(|e| e.action), Some(7));
    }
}
