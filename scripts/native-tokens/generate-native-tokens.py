#!/usr/bin/env python3
"""Canonical Glacier Ledger ("Firn & Ice") native design-token generator and verifier.

Zero external dependencies (Python 3 stdlib only).

Reads `design-tokens/tokens.native.json` (schema v1.0.0), cross-verifies every one of the
66 OKLCH color tokens (33 Light + 33 Dark), Display P3 boosts, alpha hairlines, and
accessibility overrides fail-closed against `apps/web/src/styles/tokens.css`, validates
all sRGB gamut / WCAG 2.2 / WCAG 1.4.11 / signal-exclusivity / Machado-2009 CVD gates,
and deterministically emits native platform code for:
  - Apple (SwiftUI 6 / AppKit / UIKit / watchOS): `GlacierTokens.generated.swift` + `Colors.xcassets/`
  - Desktop (Linux & Windows Rust / GPUI / Iced): `glacier_theme.rs`
  - Android (Jetpack Compose + Material 3 + Glance): `GlacierTokens.generated.kt`

Usage:
  python3 scripts/native-tokens/generate-native-tokens.py --all
  python3 scripts/native-tokens/generate-native-tokens.py --check
  python3 scripts/native-tokens/generate-native-tokens.py --out-apple <DIR>
  python3 scripts/native-tokens/generate-native-tokens.py --out-desktop <DIR>
  python3 scripts/native-tokens/generate-native-tokens.py --out-android <DIR>
  python3 scripts/native-tokens/generate-native-tokens.py --write-json --all
"""

from __future__ import annotations

import argparse
import colorsys
import hashlib
import json
import math
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_PALETTE = "apps/web/src/styles/tokens.css"
DEFAULT_TOKENS_REL = "design-tokens/tokens.native.json"
DEFAULT_GENERATED_REL = "design-tokens/generated"
DEFAULT_ANDROID_PACKAGE = "dev.hpm.glacier.tokens"

TOKEN_ORDER: tuple[str, ...] = (
    "canvas",
    "surface",
    "raised",
    "well",
    "ink",
    "ink-2",
    "ink-3",
    "line-hair",
    "line-control",
    "glacier",
    "glacier-field",
    "on-glacier",
    "signal-core",
    "signal-ink",
    "signal-wash",
    "lagoon-ink",
    "lagoon-mark",
    "lagoon-wash",
    "ember-ink",
    "ember-mark",
    "ember-wash",
    "saffron-ink",
    "saffron-mark",
    "saffron-wash",
    "garnet-ink",
    "garnet-mark",
    "garnet-wash",
    "lilac-ink",
    "lilac-mark",
    "lilac-wash",
    "slate-mark",
    "cvd-gain-mark",
    "cvd-loss-mark",
)

SURFACES: tuple[str, ...] = ("canvas", "surface", "well", "raised")
TEXT_TOKENS: tuple[str, ...] = (
    "ink",
    "ink-2",
    "ink-3",
    "signal-ink",
    "lagoon-ink",
    "ember-ink",
    "saffron-ink",
    "garnet-ink",
    "lilac-ink",
)
NON_TEXT_TOKENS: tuple[str, ...] = (
    "line-control",
    "signal-core",
    "lagoon-mark",
    "ember-mark",
    "saffron-mark",
    "garnet-mark",
    "lilac-mark",
    "slate-mark",
    "cvd-gain-mark",
    "cvd-loss-mark",
)
KEY_CVD_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("lagoon-mark", "ember-mark", 0.090),
    ("saffron-mark", "ember-mark", 0.090),
    ("garnet-mark", "ember-mark", 0.090),
    ("signal-core", "lagoon-mark", 0.090),
    ("lilac-mark", "signal-core", 0.090),
    ("cvd-gain-mark", "cvd-loss-mark", 0.200),
)
LIGHT_OUTLINE_REQUIRED: dict[str, str] = {
    "signal-core": "signal-ink",
    "saffron-mark": "saffron-ink",
}
GARNET_RESTRICTED_TOKENS: frozenset[str] = frozenset(
    ("garnet-ink", "garnet-mark", "garnet-wash")
)

TOKEN_ROLES: dict[str, dict[str, str]] = {
    "light": {
        "canvas": "Editorial paper ground (Sunlit Cream Parchment)",
        "surface": "Alabaster sheet / single elevated focal card",
        "raised": "Warm ivory popovers and command palette ground",
        "well": "Recessed code well, chips, and TTL track",
        "ink": "Primary editorial ink and ALL financial <Amount> figures (AAA)",
        "ink-2": "Secondary prose, sentence-case table headers, and unverified SHA-256 pin strings (AAA)",
        "ink-3": "Metadata and HCL comments; promotes to ink-2 under Increase Contrast or CVD+",
        "line-hair": "1px editorial section hairlines; promotes to line-control under Increase Contrast or CVD+",
        "line-control": "Interactive input borders and axis ticks (>= 3:1 non-text)",
        "glacier": "Velvet Dusk Plum brand ink and Light action/CTA fill (AAA)",
        "glacier-field": "Clean Verdict Band header field (AAA with on-glacier)",
        "on-glacier": "Primary ink over glacier-field and Light action CTA (AAA)",
        "signal-core": "Glacial Ice rationed live wire (<= 1 glowing element per viewport; requires 1.5pt signal-ink outline in Light)",
        "signal-ink": "Glacial Cerulean focus rings, text caret, and mandatory 1.5pt outline for Light signal-core",
        "signal-wash": "Glacial Ice text selection, active HCL editor line, and focusLine wash",
        "lagoon-ink": "Ice stroke, sealed badge text, and HCL string literals / verified pins",
        "lagoon-mark": "Solid Ice realizable exit bar (remapped to cvd-gain-mark under CVD+)",
        "lagoon-wash": "Verified and sealed badge wash",
        "ember-ink": "Fees, failed status, and generic destructive error role (never Garnet)",
        "ember-mark": "Waterfall cost hatch bar (remapped to cvd-loss-mark under CVD+)",
        "ember-wash": "Cost wash and HCL error diagnostic underline span",
        "saffron-ink": "Caution text, TTL <= 20s label, and mandatory 1.5pt outline for Light saffron-mark",
        "saffron-mark": "Caution rule and TTL bar <= 20s (mandatory 1.5pt saffron-ink outline in Light)",
        "saffron-wash": "Caution notice wash and HCL warning diagnostic span",
        "garnet-ink": "Hazard Slab border and text ONLY (blocks_approval == true / expired)",
        "garnet-mark": "6px 45-deg Hazard Slab band and expired TTL ONLY",
        "garnet-wash": "Hazard Slab field tint ONLY",
        "lilac-ink": "Incentive attribution stroke and label",
        "lilac-mark": "Incentive 45-deg stripe fill",
        "lilac-wash": "Incentive stripe ground tint",
        "slate-mark": "Principal / Net Contributions composition bar",
        "cvd-gain-mark": "CVD+ high-lightness-separation gain mark (replaces lagoon-mark)",
        "cvd-loss-mark": "CVD+ high-lightness-separation loss mark (replaces ember-mark)",
    },
    "dark": {
        "canvas": "Velvet Obsidian-Plum Night editorial ground (watchOS uses #000000 outer bezel)",
        "surface": "Dark editorial sheet and single elevated focal card",
        "raised": "Elevated popover and command palette ground",
        "well": "Recessed code well and TTL track",
        "ink": "Primary warm ivory ink and ALL financial <Amount> figures (AAA)",
        "ink-2": "Secondary prose and sentence-case table headers (AAA)",
        "ink-3": "Metadata and HCL comments; promotes to ink-2 under Increase Contrast or CVD+",
        "line-hair": "1px dark editorial hairline; promotes to line-control under Increase Contrast or CVD+",
        "line-control": "Interactive input borders and axis ticks (>= 3:1 non-text)",
        "glacier": "Radiant Poppy-Vermilion NON-INTERACTIVE brand ink (wordmark, alpine-peak, panoramic horizon rule; interactive CTAs use action = ink)",
        "glacier-field": "Lifted Velvet Plum Clean Verdict Band dark header field (#381e31, AAA with on-glacier)",
        "on-glacier": "Primary ink over glacier-field (AAA)",
        "signal-core": "Cherenkov Cerulean rationed live wire (<= 1 glowing element per viewport)",
        "signal-ink": "Cerulean focus rings, strokes, text caret, and Apple Dark accent-system (AAA)",
        "signal-wash": "Deep glacial ice text selection, active HCL editor line, and focusLine wash",
        "lagoon-ink": "Ice stroke, sealed badge text, and HCL string literals / verified pins (AAA)",
        "lagoon-mark": "Solid Ice realizable exit bar (remapped to cvd-gain-mark under CVD+)",
        "lagoon-wash": "Verified and sealed badge wash",
        "ember-ink": "Fees, failed status, and generic destructive error role (never Garnet)",
        "ember-mark": "Waterfall cost hatch bar (remapped to cvd-loss-mark under CVD+)",
        "ember-wash": "Cost wash and HCL error diagnostic underline span",
        "saffron-ink": "Caution text and TTL <= 20s label (AAA)",
        "saffron-mark": "Caution rule and TTL bar <= 20s",
        "saffron-wash": "Caution notice wash and HCL warning diagnostic span",
        "garnet-ink": "Hazard Slab border and text ONLY (blocks_approval == true / expired)",
        "garnet-mark": "6px 45-deg Hazard Slab band and expired TTL ONLY",
        "garnet-wash": "Hazard Slab field tint ONLY",
        "lilac-ink": "Incentive attribution stroke and label (AAA)",
        "lilac-mark": "Incentive 45-deg stripe fill",
        "lilac-wash": "Incentive stripe ground tint",
        "slate-mark": "Principal / Net Contributions composition bar",
        "cvd-gain-mark": "CVD+ high-lightness-separation gain mark (replaces lagoon-mark)",
        "cvd-loss-mark": "CVD+ high-lightness-separation loss mark (replaces ember-mark)",
    },
}

# CSS Color 4 linear sRGB -> linear Display P3 (D65) matrix.
M_SRGB_TO_P3: tuple[tuple[float, float, float], ...] = (
    (0.822461969, 0.177538031, 0.0),
    (0.033194199, 0.966805801, 0.0),
    (0.017082631, 0.072397441, 0.910519928),
)

# Machado 2009 full-severity CVD simulation matrices (linear sRGB).
MACHADO: dict[str, tuple[tuple[float, float, float], ...]] = {
    "protan": (
        (0.152286, 1.052583, -0.204868),
        (0.114503, 0.786281, 0.099216),
        (-0.003882, -0.048116, 1.051998),
    ),
    "deutan": (
        (0.367322, 0.860646, -0.227968),
        (0.280085, 0.672501, 0.047413),
        (-0.011820, 0.042940, 0.968881),
    ),
    "tritan": (
        (1.255528, -0.076749, -0.178779),
        (-0.078411, 0.930809, 0.147602),
        (0.004733, 0.691367, 0.303900),
    ),
}

EXPECTED_SPRINGS: dict[str, dict[str, Any]] = {
    "snappy": {
        "duration_s": 0.24,
        "bounce": 0.05,
        "response": 0.24,
        "damping_fraction": 0.95,
        "zeta": 0.95,
        "mass": 1.0,
        "stiffness": 685.4,
        "damping": 49.7,
        "rationed": False,
        "swiftui": "Spring(duration: 0.24, bounce: 0.05)",
        "android_m3_role": "fastSpatialSpec",
        "usage": "Button press feedback, tab/toggle selection, chip expansion, numericText live digit tick",
    },
    "smooth": {
        "duration_s": 0.36,
        "bounce": 0.0,
        "response": 0.36,
        "damping_fraction": 1.0,
        "zeta": 1.0,
        "mass": 1.0,
        "stiffness": 304.6,
        "damping": 34.9,
        "rationed": False,
        "swiftui": "Spring(duration: 0.36, bounce: 0.0)",
        "android_m3_role": "defaultSpatialSpec",
        "usage": "Sidebar/Inspector reveal, Detent Sheet presentation, matchedGeometryEffect hero handoffs, Rail Map path dim",
    },
    "bouncy": {
        "duration_s": 0.42,
        "bounce": 0.22,
        "response": 0.42,
        "damping_fraction": 0.78,
        "zeta": 0.78,
        "mass": 1.0,
        "stiffness": 223.8,
        "damping": 23.3,
        "rationed": True,
        "swiftui": "Spring(duration: 0.42, bounce: 0.22)",
        "android_m3_role": "slowSpatialSpec",
        "usage": "Strictly rationed to Dynamic Island Compact-to-Expanded morph and settled Saga badge arrival; never on monetary tables or Hazard Slabs",
    },
}

EXPECTED_HAPTICS: tuple[str, ...] = (
    "tick",
    "confirm",
    "approval_sealed",
    "sentinel_warning",
    "urgent_threat",
    "settlement_complete",
)

EXPECTED_STATUS_SYMBOLS: tuple[dict[str, Any], ...] = (
    {
        "state": "not-started",
        "symbol_name": "hpm.status.not-started",
        "silhouette": "Hollow circle (r = 6.5)",
        "color_token": "ink-3",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "simulated",
        "symbol_name": "hpm.status.simulated",
        "silhouette": "Hollow circle (r = 6.8) + crisp inner diamond",
        "color_token": "ink-2",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "queued",
        "symbol_name": "hpm.status.queued",
        "silhouette": "Dashed circle (dash 2.8 / 2.4)",
        "color_token": "ink-2",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "live",
        "symbol_name": "hpm.status.live",
        "silhouette": "Outer ring (r = 7) + solid signal-core core (r = 3.4)",
        "color_token": "signal-ink",
        "secondary_color_token": "signal-core",
        "fill_token": "signal-core",
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "awaiting-approval",
        "symbol_name": "hpm.status.awaiting-approval",
        "silhouette": "Circle (r = 7) + two vertical pause bars",
        "color_token": "signal-ink",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "succeeded",
        "symbol_name": "hpm.status.succeeded",
        "silhouette": "Circle (r = 7) + crisp checkmark",
        "color_token": "lagoon-ink",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "final-sealed",
        "symbol_name": "hpm.status.final-sealed",
        "silhouette": "Outer seal ring (r = 8) + solid core (r = 4.8) + surface checkmark",
        "color_token": "lagoon-ink",
        "secondary_color_token": "surface",
        "fill_token": "lagoon-ink",
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "caution",
        "symbol_name": "hpm.status.caution",
        "silhouette": "Equilateral triangle (saffron-mark fill, saffron-ink stroke) + exclamation (ink)",
        "color_token": "saffron-ink",
        "secondary_color_token": "ink",
        "fill_token": "saffron-mark",
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "failed",
        "symbol_name": "hpm.status.failed",
        "silhouette": "Rounded square (r = 2.5) + diagonal cross",
        "color_token": "ember-ink",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "critical",
        "symbol_name": "hpm.status.critical",
        "silhouette": "True regular 8-vertex octagon (garnet-wash fill, garnet-ink 1.6pt stroke; solid garnet-ink fill with knocked-out ! at <= 14pt)",
        "color_token": "garnet-ink",
        "secondary_color_token": None,
        "fill_token": "garnet-wash",
        "stroke_pt": 1.6,
        "small_size_filled_threshold_pt": 14,
        "authority_restricted": True,
    },
    {
        "state": "incomplete",
        "symbol_name": "hpm.status.incomplete",
        "silhouette": "Half-filled circle (left semicircle solid)",
        "color_token": "ink-3",
        "secondary_color_token": None,
        "fill_token": "ink-3",
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "skipped",
        "symbol_name": "hpm.status.skipped",
        "silhouette": "Circle + 45-degree slash",
        "color_token": "ink-3",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "bridge-pending",
        "symbol_name": "hpm.status.bridge-pending",
        "silhouette": "Hollow 45-degree diamond",
        "color_token": "ink-2",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "bridge-attested",
        "symbol_name": "hpm.status.bridge-attested",
        "silhouette": "Left-half-filled 45-degree diamond",
        "color_token": "signal-ink",
        "secondary_color_token": None,
        "fill_token": "signal-ink",
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "bridge-finalized",
        "symbol_name": "hpm.status.bridge-finalized",
        "silhouette": "Solid 45-degree diamond",
        "color_token": "lagoon-ink",
        "secondary_color_token": None,
        "fill_token": "lagoon-ink",
        "stroke_pt": 1.5,
        "authority_restricted": False,
    },
    {
        "state": "atomic-bundle",
        "symbol_name": "hpm.status.atomic-bundle",
        "silhouette": "Double lock brackets (1.4pt stroke)",
        "color_token": "ink-2",
        "secondary_color_token": None,
        "fill_token": None,
        "stroke_pt": 1.4,
        "authority_restricted": False,
    },
)

EXPECTED_BRAND_SYMBOL: dict[str, Any] = {
    "state": "alpine-peak",
    "symbol_name": "hpm.brand.alpine-peak",
    "silhouette": "Faceted glacier peak (glacier) over 3 compressed firn strata bars (ink / glacier / ink-3)",
    "color_token": "glacier",
    "secondary_color_token": "ink",
    "tertiary_color_token": "ink-3",
    "stroke_pt": 1.5,
    "authority_restricted": False,
}

DYNAMIC_TYPE_LADDER: tuple[dict[str, Any], ...] = (
    {"category": "xSmall", "ios_body_pt": 14, "scale": 0.8235, "android_font_scale": 0.85, "use_new_york_display": False, "stack_rows": False},
    {"category": "small", "ios_body_pt": 15, "scale": 0.8824, "android_font_scale": 0.90, "use_new_york_display": False, "stack_rows": False},
    {"category": "medium", "ios_body_pt": 16, "scale": 0.9412, "android_font_scale": 0.95, "use_new_york_display": False, "stack_rows": False},
    {"category": "large", "ios_body_pt": 17, "scale": 1.0000, "android_font_scale": 1.00, "use_new_york_display": False, "stack_rows": False},
    {"category": "xLarge", "ios_body_pt": 19, "scale": 1.1176, "android_font_scale": 1.10, "use_new_york_display": False, "stack_rows": False},
    {"category": "xxLarge", "ios_body_pt": 21, "scale": 1.2353, "android_font_scale": 1.15, "use_new_york_display": False, "stack_rows": False},
    {"category": "xxxLarge", "ios_body_pt": 23, "scale": 1.3529, "android_font_scale": 1.25, "use_new_york_display": False, "stack_rows": False},
    {"category": "AX1", "ios_body_pt": 28, "scale": 1.6471, "android_font_scale": 1.30, "use_new_york_display": False, "stack_rows": True},
    {"category": "AX2", "ios_body_pt": 33, "scale": 1.9412, "android_font_scale": 1.50, "use_new_york_display": False, "stack_rows": True},
    {"category": "AX3", "ios_body_pt": 40, "scale": 2.3529, "android_font_scale": 1.65, "use_new_york_display": True, "stack_rows": True},
    {"category": "AX4", "ios_body_pt": 47, "scale": 2.7647, "android_font_scale": 1.80, "use_new_york_display": True, "stack_rows": True},
    {"category": "AX5", "ios_body_pt": 53, "scale": 3.1176, "android_font_scale": 2.00, "use_new_york_display": True, "stack_rows": True},
)

TYPOGRAPHY_ROLES: tuple[dict[str, Any], ...] = (
    {
        "id": "glacier.brand",
        "key": "brand",
        "voice": "display",
        "macos_pt": [24.0, 24.0],
        "ios_default_pt": [24.0, 24.0],
        "ios_ax3_pt": [30.0, 32.0],
        "ios_ax5_pt": [34.0, 36.0],
        "watchos_pt": [18.0, 20.0],
        "desktop_px": [24.0, 24.0],
        "android_sp": [24.0, 24.0],
        "android_m3_role": "headlineSmall",
        "weight": 400,
        "tracking_em": -0.02,
        "tabular_nums": False,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": True,
        "omit_serif_on_watch": True,
    },
    {
        "id": "glacier.verdict",
        "key": "verdict",
        "voice": "display",
        "macos_pt": [48.0, 50.0],
        "ios_default_pt": [38.0, 40.0],
        "ios_ax3_pt": [52.0, 56.0],
        "ios_ax5_pt": [60.0, 64.0],
        "watchos_pt": [22.0, 24.0],
        "desktop_px": [48.0, 50.0],
        "android_sp": [40.0, 44.0],
        "android_m3_role": "displayLarge",
        "weight": 400,
        "tracking_em": -0.03,
        "tabular_nums": False,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": True,
        "omit_serif_on_watch": True,
    },
    {
        "id": "glacier.pageTitle",
        "key": "page_title",
        "voice": "display",
        "macos_pt": [34.0, 38.0],
        "ios_default_pt": [34.0, 38.0],
        "ios_ax3_pt": [44.0, 48.0],
        "ios_ax5_pt": [52.0, 56.0],
        "watchos_pt": [20.0, 22.0],
        "desktop_px": [34.0, 38.0],
        "android_sp": [32.0, 36.0],
        "android_m3_role": "displayMedium",
        "weight": 400,
        "tracking_em": -0.025,
        "tabular_nums": False,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": True,
        "omit_serif_on_watch": True,
    },
    {
        "id": "glacier.figure",
        "key": "figure",
        "voice": "sans",
        "macos_pt": [28.0, 34.0],
        "ios_default_pt": [28.0, 34.0],
        "ios_ax3_pt": [36.0, 42.0],
        "ios_ax5_pt": [44.0, 50.0],
        "watchos_pt": [24.0, 28.0],
        "desktop_px": [28.0, 36.0],
        "android_sp": [28.0, 34.0],
        "android_m3_role": "headlineLarge",
        "weight": 500,
        "tracking_em": -0.02,
        "tabular_nums": True,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.title",
        "key": "title",
        "voice": "sans",
        "macos_pt": [17.0, 24.0],
        "ios_default_pt": [17.0, 22.0],
        "ios_ax3_pt": [23.0, 28.0],
        "ios_ax5_pt": [28.0, 34.0],
        "watchos_pt": [16.0, 19.0],
        "desktop_px": [17.0, 24.0],
        "android_sp": [18.0, 24.0],
        "android_m3_role": "titleLarge",
        "weight": 500,
        "tracking_em": -0.01,
        "tabular_nums": False,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.bodyLg",
        "key": "body_lg",
        "voice": "sans",
        "macos_pt": [15.0, 22.0],
        "ios_default_pt": [17.0, 24.0],
        "ios_ax3_pt": [24.0, 31.0],
        "ios_ax5_pt": [32.0, 40.0],
        "watchos_pt": [15.0, 19.0],
        "desktop_px": [16.0, 24.0],
        "android_sp": [16.0, 24.0],
        "android_m3_role": "bodyLarge",
        "weight": 400,
        "tracking_em": 0.0,
        "tabular_nums": False,
        "max_measure_ch": 68,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.body",
        "key": "body",
        "voice": "sans",
        "macos_pt": [13.0, 19.0],
        "ios_default_pt": [15.0, 20.0],
        "ios_ax3_pt": [21.0, 27.0],
        "ios_ax5_pt": [28.0, 35.0],
        "watchos_pt": [14.0, 17.0],
        "desktop_px": [14.0, 20.0],
        "android_sp": [14.0, 20.0],
        "android_m3_role": "bodyMedium",
        "weight": 400,
        "tracking_em": 0.0,
        "tabular_nums": False,
        "max_measure_ch": 68,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.label",
        "key": "label",
        "voice": "sans",
        "macos_pt": [12.0, 16.0],
        "ios_default_pt": [13.0, 18.0],
        "ios_ax3_pt": [19.0, 24.0],
        "ios_ax5_pt": [24.0, 30.0],
        "watchos_pt": [12.0, 15.0],
        "desktop_px": [12.0, 16.0],
        "android_sp": [12.0, 16.0],
        "android_m3_role": "labelLarge",
        "weight": 500,
        "tracking_em": 0.0,
        "tabular_nums": False,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.code",
        "key": "code",
        "voice": "mono",
        "macos_pt": [13.0, 20.0],
        "ios_default_pt": [13.0, 19.0],
        "ios_ax3_pt": [17.0, 24.0],
        "ios_ax5_pt": [21.0, 28.0],
        "watchos_pt": [11.0, 14.0],
        "desktop_px": [13.0, 20.0],
        "android_sp": [13.0, 20.0],
        "android_m3_role": "bodySmall",
        "weight": 400,
        "tracking_em": 0.0,
        "tabular_nums": True,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.hash",
        "key": "hash",
        "voice": "mono",
        "macos_pt": [11.5, 16.0],
        "ios_default_pt": [12.0, 16.0],
        "ios_ax3_pt": [16.0, 21.0],
        "ios_ax5_pt": [19.0, 25.0],
        "watchos_pt": [11.0, 13.0],
        "desktop_px": [12.0, 16.0],
        "android_sp": [12.0, 16.0],
        "android_m3_role": "labelSmall",
        "weight": 400,
        "tracking_em": 0.0,
        "tabular_nums": True,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
    {
        "id": "glacier.axisTick",
        "key": "axis_tick",
        "voice": "mono",
        "macos_pt": [11.0, 14.0],
        "ios_default_pt": [11.0, 14.0],
        "ios_ax3_pt": [13.0, 16.0],
        "ios_ax5_pt": [15.0, 18.0],
        "watchos_pt": [10.0, 12.0],
        "desktop_px": [11.0, 15.0],
        "android_sp": [11.0, 14.0],
        "android_m3_role": "labelSmall",
        "weight": 400,
        "tracking_em": 0.0,
        "tabular_nums": True,
        "max_measure_ch": None,
        "escalate_to_new_york_at_ax3": False,
        "omit_serif_on_watch": False,
    },
)


def repo_root_from_script() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent.parent


# ---------------------------------------------------------------------------
# Exact OKLCH / Oklab / sRGB / Display P3 / HSLA / WCAG / Machado-2009 math
# ---------------------------------------------------------------------------


def oklch_to_oklab(lightness: float, chroma: float, hue_deg: float) -> tuple[float, float, float]:
    hr = math.radians(hue_deg)
    return lightness, chroma * math.cos(hr), chroma * math.sin(hr)


def oklab_to_lin_srgb(lightness: float, a: float, b: float) -> tuple[float, float, float]:
    l_ = lightness + 0.3963377774 * a + 0.2158037573 * b
    m_ = lightness - 0.1055613458 * a - 0.0638541728 * b
    s_ = lightness - 0.0894841775 * a - 1.2914855480 * b
    l_cubed, m_cubed, s_cubed = l_**3, m_**3, s_**3
    return (
        4.0767416621 * l_cubed - 3.3077115913 * m_cubed + 0.2309699292 * s_cubed,
        -1.2684380046 * l_cubed + 2.6097574011 * m_cubed - 0.3413193965 * s_cubed,
        -0.0041960863 * l_cubed - 0.7034186147 * m_cubed + 1.7076147010 * s_cubed,
    )


def lin_srgb_to_oklab(r: float, g: float, b: float) -> tuple[float, float, float]:
    l_val = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m_val = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s_val = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_c = math.copysign(abs(l_val) ** (1.0 / 3.0), l_val)
    m_c = math.copysign(abs(m_val) ** (1.0 / 3.0), m_val)
    s_c = math.copysign(abs(s_val) ** (1.0 / 3.0), s_val)
    return (
        0.2104542553 * l_c + 0.7936177850 * m_c - 0.0040720468 * s_c,
        1.9779984951 * l_c - 2.4285922050 * m_c + 0.4505937099 * s_c,
        0.0259040371 * l_c + 0.7827717662 * m_c - 0.8086757660 * s_c,
    )


def oklch_to_lin_srgb(lightness: float, chroma: float, hue_deg: float) -> tuple[float, float, float]:
    return oklab_to_lin_srgb(*oklch_to_oklab(lightness, chroma, hue_deg))


def encode_companded(c: float) -> float:
    clamped = min(max(c, 0.0), 1.0)
    if clamped <= 0.0031308:
        return 12.92 * clamped
    return 1.055 * (clamped ** (1.0 / 2.4)) - 0.055


def in_srgb_gamut(lin: tuple[float, float, float]) -> bool:
    return all(-0.0005 <= c <= 1.0005 for c in lin)


def lin_srgb_to_srgb_u8(lin: tuple[float, float, float]) -> tuple[int, int, int]:
    return (
        round(encode_companded(lin[0]) * 255),
        round(encode_companded(lin[1]) * 255),
        round(encode_companded(lin[2]) * 255),
    )


def srgb_u8_to_hex(rgb: tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


def srgb_u8_to_argb_hex(rgb: tuple[int, int, int], alpha: float = 1.0) -> str:
    a_u8 = round(min(max(alpha, 0.0), 1.0) * 255)
    return f"0x{a_u8:02X}{rgb[0]:02X}{rgb[1]:02X}{rgb[2]:02X}"


def lin_srgb_to_display_p3(lin: tuple[float, float, float]) -> tuple[float, float, float]:
    r, g, b = lin
    pr = M_SRGB_TO_P3[0][0] * r + M_SRGB_TO_P3[0][1] * g + M_SRGB_TO_P3[0][2] * b
    pg = M_SRGB_TO_P3[1][0] * r + M_SRGB_TO_P3[1][1] * g + M_SRGB_TO_P3[1][2] * b
    pb = M_SRGB_TO_P3[2][0] * r + M_SRGB_TO_P3[2][1] * g + M_SRGB_TO_P3[2][2] * b
    return (encode_companded(pr), encode_companded(pg), encode_companded(pb))


def lin_srgb_to_hsla(lin: tuple[float, float, float], alpha: float = 1.0) -> tuple[float, float, float, float]:
    r, g, b = (encode_companded(c) for c in lin)
    h, lum_v, sat = colorsys.rgb_to_hls(r, g, b)
    return (h, sat, lum_v, alpha)


def mix_oklch_shorter(
    c1: tuple[float, float, float],
    weight1: float,
    c2: tuple[float, float, float],
) -> tuple[float, float, float]:
    w2 = 1.0 - weight1
    l_mix = c1[0] * weight1 + c2[0] * w2
    c_mix = c1[1] * weight1 + c2[1] * w2
    h1, h2 = c1[2] % 360.0, c2[2] % 360.0
    if c1[1] < 1e-6:
        h_mix = h2
    elif c2[1] < 1e-6:
        h_mix = h1
    else:
        diff = h2 - h1
        if diff > 180.0:
            h1 += 360.0
        elif diff < -180.0:
            h2 += 360.0
        h_mix = (h1 * weight1 + h2 * w2) % 360.0
    return (round(l_mix, 4), round(c_mix, 4), round(h_mix, 2))


def relative_luminance(lin: tuple[float, float, float]) -> float:
    r, g, b = (min(max(c, 0.0), 1.0) for c in lin)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    la, lb = relative_luminance(a), relative_luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def simulate_cvd(lin: tuple[float, float, float], kind: str) -> tuple[float, float, float]:
    if kind == "normal":
        return lin
    mat = MACHADO[kind]
    return (
        min(max(mat[0][0] * lin[0] + mat[0][1] * lin[1] + mat[0][2] * lin[2], 0.0), 1.0),
        min(max(mat[1][0] * lin[0] + mat[1][1] * lin[1] + mat[1][2] * lin[2], 0.0), 1.0),
        min(max(mat[2][0] * lin[0] + mat[2][1] * lin[1] + mat[2][2] * lin[2], 0.0), 1.0),
    )


def delta_e_ok(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.dist(lin_srgb_to_oklab(*a), lin_srgb_to_oklab(*b))


def compute_color_record(
    oklch: tuple[float, float, float],
    alpha: float = 1.0,
    p3_boost_oklch: tuple[float, float, float] | None = None,
) -> dict[str, Any]:
    lin = oklch_to_lin_srgb(*oklch)
    u8 = lin_srgb_to_srgb_u8(lin)
    p3 = lin_srgb_to_display_p3(lin)
    hsla = lin_srgb_to_hsla(lin, alpha)
    record: dict[str, Any] = {
        "oklch": [round(oklch[0], 4), round(oklch[1], 4), round(oklch[2], 2)],
        "alpha": round(alpha, 4),
        "srgb_hex": srgb_u8_to_hex(u8),
        "argb_u32": srgb_u8_to_argb_hex(u8, alpha),
        "srgb_u8": [u8[0], u8[1], u8[2]],
        "srgb_float": [
            round(encode_companded(lin[0]), 4),
            round(encode_companded(lin[1]), 4),
            round(encode_companded(lin[2]), 4),
        ],
        "display_p3": [round(p3[0], 4), round(p3[1], 4), round(p3[2], 4)],
        "gpui_hsla": [
            round(hsla[0], 4),
            round(hsla[1], 4),
            round(hsla[2], 4),
            round(alpha, 4),
        ],
        "in_gamut": in_srgb_gamut(lin),
    }
    if p3_boost_oklch is not None:
        boost_lin = oklch_to_lin_srgb(*p3_boost_oklch)
        boost_p3 = lin_srgb_to_display_p3(boost_lin)
        record["oklch_p3_boost"] = [
            round(p3_boost_oklch[0], 4),
            round(p3_boost_oklch[1], 4),
            round(p3_boost_oklch[2], 2),
        ]
        record["display_p3_boost"] = [
            round(boost_p3[0], 4),
            round(boost_p3[1], 4),
            round(boost_p3[2], 4),
        ]
    return record


# ---------------------------------------------------------------------------
# Strict parser for apps/web/src/styles/tokens.css
# ---------------------------------------------------------------------------


def strip_css_comments(css_text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)


def extract_block_body(cleaned: str, selector_pattern: str) -> str:
    m = re.search(selector_pattern + r"\s*\{([^{}]*)\}", cleaned, flags=re.DOTALL)
    if not m:
        raise ValueError(f"Could not locate CSS block matching pattern: {selector_pattern}")
    return m.group(1)


def parse_var_assignments(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r"--([a-z0-9-]+)\s*:\s*var\(--([a-z0-9-]+)\)\s*;", body):
        out[m.group(1)] = m.group(2)
    return out


def parse_alpha_oklch(body: str, names: tuple[str, ...]) -> dict[str, tuple[float, float, float, float]]:
    out: dict[str, tuple[float, float, float, float]] = {}
    pat = re.compile(
        r"--([a-z0-9-]+)\s*:\s*oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*/\s*([0-9.]+)\s*\)\s*;",
        re.IGNORECASE,
    )
    for m in pat.finditer(body):
        if m.group(1) in names:
            out[m.group(1)] = (
                float(m.group(2)),
                float(m.group(3)),
                float(m.group(4)),
                float(m.group(5)),
            )
    return out


def parse_tokens_css(css_bytes: bytes) -> dict[str, Any]:
    sha256 = hashlib.sha256(css_bytes).hexdigest()
    css_text = css_bytes.decode("utf-8")
    cleaned = strip_css_comments(css_text)

    # Extract @media (color-gamut: p3) block before stripping it for baseline sRGB tokens.
    p3_block_re = re.compile(
        r"@media\s*\(\s*color-gamut\s*:\s*p3\s*\)\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}",
        flags=re.DOTALL | re.IGNORECASE,
    )
    p3_boosts: dict[str, dict[str, tuple[float, float, float]]] = {"light": {}, "dark": {}}
    ld_re = re.compile(
        r"--([a-z0-9-]+)\s*:\s*light-dark\(\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*,\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*\)\s*;",
        re.IGNORECASE,
    )
    for pm in p3_block_re.finditer(cleaned):
        for tm in ld_re.finditer(pm.group(1)):
            name = tm.group(1)
            p3_boosts["light"][name] = (float(tm.group(2)), float(tm.group(3)), float(tm.group(4)))
            p3_boosts["dark"][name] = (float(tm.group(5)), float(tm.group(6)), float(tm.group(7)))

    baseline = p3_block_re.sub("", cleaned)

    # Also remove @media (forced-colors: active) so system keywords never interfere.
    forced_re = re.compile(
        r"@media\s*\(\s*forced-colors\s*:\s*active\s*\)\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}",
        flags=re.DOTALL | re.IGNORECASE,
    )
    baseline = forced_re.sub("", baseline)

    themes: dict[str, dict[str, tuple[float, float, float]]] = {"light": {}, "dark": {}}
    for m in ld_re.finditer(baseline):
        name = m.group(1)
        if name in TOKEN_ORDER:
            themes["light"][name] = (float(m.group(2)), float(m.group(3)), float(m.group(4)))
            themes["dark"][name] = (float(m.group(5)), float(m.group(6)), float(m.group(7)))

    for scheme in ("light", "dark"):
        missing = [t for t in TOKEN_ORDER if t not in themes[scheme]]
        if missing:
            raise ValueError(f"tokens.css missing [{scheme}] tokens: {', '.join(missing)}")

    # Parse --ring-hair alpha pair.
    ring_re = re.compile(
        r"--ring-hair\s*:\s*light-dark\(\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*/\s*([0-9.]+)\s*\)\s*,\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*/\s*([0-9.]+)\s*\)\s*\)\s*;",
        re.IGNORECASE,
    )
    ring_m = ring_re.search(baseline)
    if not ring_m:
        raise ValueError("tokens.css missing --ring-hair light-dark() alpha declaration")
    ring_hair = {
        "light": (float(ring_m.group(1)), float(ring_m.group(2)), float(ring_m.group(3)), float(ring_m.group(4))),
        "dark": (float(ring_m.group(5)), float(ring_m.group(6)), float(ring_m.group(7)), float(ring_m.group(8))),
    }

    # Parse --on-signal, --action, --on-action, --accent-system light-dark(var(--x), var(--y)).
    def parse_ld_var_pair(prop: str) -> dict[str, str]:
        mm = re.search(
            rf"--{prop}\s*:\s*light-dark\(\s*var\(--([a-z0-9-]+)\)\s*,\s*var\(--([a-z0-9-]+)\)\s*\)\s*;",
            baseline,
        )
        if not mm:
            raise ValueError(f"tokens.css missing --{prop} light-dark(var(--...), var(--...)) declaration")
        return {"light": mm.group(1), "dark": mm.group(2)}

    on_signal = parse_ld_var_pair("on-signal")
    action = parse_ld_var_pair("action")
    on_action = parse_ld_var_pair("on-action")
    accent_system = parse_ld_var_pair("accent-system")

    # Parse --hcl-keyword: light-dark(var(--glacier), oklch(L C H)).
    hcl_kw_m = re.search(
        r"--hcl-keyword\s*:\s*light-dark\(\s*var\(--([a-z0-9-]+)\)\s*,\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*\)\s*;",
        baseline,
        flags=re.IGNORECASE,
    )
    if not hcl_kw_m:
        raise ValueError("tokens.css missing --hcl-keyword light-dark(var(--...), oklch(...)) declaration")
    hcl_keyword = {
        "light_ref": hcl_kw_m.group(1),
        "dark_oklch": (float(hcl_kw_m.group(2)), float(hcl_kw_m.group(3)), float(hcl_kw_m.group(4))),
    }

    # Locate the main :root token block (containing --canvas:).
    root_body = ""
    for rm in re.finditer(r":root\s*\{([^{}]*)\}", baseline, flags=re.DOTALL):
        if "--canvas:" in rm.group(1):
            root_body = rm.group(1)
            break
    if not root_body:
        raise ValueError("tokens.css missing primary :root block containing --canvas")
    root_vars = parse_var_assignments(root_body)

    # Locate the dark override block containing --cta-fg.
    dark_body = ""
    for dm in re.finditer(r'\[data-scheme="dark"\]\s*\{([^{}]*)\}', baseline, flags=re.DOTALL):
        if "--cta-fg:" in dm.group(1):
            dark_body = dm.group(1)
            break
    if not dark_body:
        raise ValueError('tokens.css missing [data-scheme="dark"] override block containing --cta-fg')
    dark_vars = parse_var_assignments(dark_body)

    on_glacier_field = root_vars.get("on-glacier-field", "")
    focus_line_wash = root_vars.get("focus-line-wash", "")
    if not on_glacier_field:
        raise ValueError("tokens.css missing --on-glacier-field alias")
    if not focus_line_wash:
        raise ValueError("tokens.css missing --focus-line-wash alias")

    def resolve_alias_target(raw: str, scheme: str) -> str:
        if raw == "action":
            return action[scheme]
        if raw == "on-action":
            return on_action[scheme]
        return raw

    cta_bg = {
        "light": resolve_alias_target(root_vars.get("cta-bg", ""), "light"),
        "dark": resolve_alias_target(dark_vars.get("cta-bg", root_vars.get("cta-bg", "")), "dark"),
    }
    cta_fg = {
        "light": resolve_alias_target(root_vars.get("cta-fg", ""), "light"),
        "dark": resolve_alias_target(dark_vars.get("cta-fg", ""), "dark"),
    }

    contrast_more = parse_var_assignments(extract_block_body(baseline, r'\[data-contrast="more"\]'))
    cvd_plus = parse_var_assignments(extract_block_body(baseline, r'\[data-cvd="plus"\]'))

    tint_names = ("dot-grid-ink", "lane-tint-a", "lane-tint-b")
    ambient_tints = {
        "light": parse_alpha_oklch(root_body, tint_names),
        "dark": parse_alpha_oklch(dark_body, tint_names),
    }
    for scheme in ("light", "dark"):
        missing_tints = [t for t in tint_names if t not in ambient_tints[scheme]]
        if missing_tints:
            raise ValueError(f"tokens.css missing [{scheme}] ambient tints: {', '.join(missing_tints)}")

    return {
        "sha256": sha256,
        "themes": themes,
        "p3_boosts": p3_boosts,
        "ring_hair": ring_hair,
        "on_signal": on_signal,
        "action": action,
        "on_action": on_action,
        "on_glacier_field": on_glacier_field,
        "hcl_keyword": hcl_keyword,
        "accent_system": accent_system,
        "focus_line_wash": focus_line_wash,
        "cta_bg": cta_bg,
        "cta_fg": cta_fg,
        "contrast_more": contrast_more,
        "cvd_plus": cvd_plus,
        "ambient_tints": ambient_tints,
    }


def evaluate_palette_gates(
    themes: dict[str, dict[str, tuple[float, float, float]]],
    action_map: dict[str, str] | None = None,
    on_action_map: dict[str, str] | None = None,
    hcl_keyword_dark_oklch: tuple[float, float, float] = (0.880, 0.045, 338.0),
) -> tuple[list[str], dict[str, Any]]:
    """Run all normative gamut, WCAG 2.2, WCAG 1.4.11, ramp, signal, Fable 5.2 collision, and Machado-2009 CVD checks."""
    violations: list[str] = []
    metrics: dict[str, Any] = {}

    for scheme in ("light", "dark"):
        t = themes[scheme]
        lin_map = {k: oklch_to_lin_srgb(*t[k]) for k in TOKEN_ORDER}

        for k in TOKEN_ORDER:
            if not in_srgb_gamut(lin_map[k]):
                violations.append(f"[{scheme}] OUT-OF-GAMUT token --{k}: {t[k]}")

        cr_ink = contrast_ratio(lin_map["ink"], lin_map["canvas"])
        cr_ink2 = contrast_ratio(lin_map["ink-2"], lin_map["canvas"])
        cr_ink3 = contrast_ratio(lin_map["ink-3"], lin_map["canvas"])
        r12 = cr_ink / cr_ink2
        r23 = cr_ink2 / cr_ink3
        min_step = 1.45 if scheme == "light" else 1.50
        if r12 < min_step:
            violations.append(f"[{scheme}] Ramp step ratio ink/ink-2 = {r12:.3f} < {min_step:.2f}")
        if r23 < min_step:
            violations.append(f"[{scheme}] Ramp step ratio ink-2/ink-3 = {r23:.3f} < {min_step:.2f}")

        for fg in TEXT_TOKENS:
            bgs = list(SURFACES)
            wash = fg.replace("-ink", "-wash")
            if wash in lin_map and wash != fg:
                bgs.append(wash)
            min_cr = 7.00 if fg == "ink" else 4.50
            for bg in bgs:
                cr = contrast_ratio(lin_map[fg], lin_map[bg])
                if cr < min_cr:
                    violations.append(f"[{scheme}] Text contrast FAIL: {fg} on {bg} = {cr:.2f}:1 (< {min_cr:.2f}:1)")

        on_sig_tok = "ink" if scheme == "light" else "well"
        on_sig_cr = contrast_ratio(lin_map[on_sig_tok], lin_map["signal-core"])
        if on_sig_cr < 7.00:
            violations.append(f"[{scheme}] on-signal ({on_sig_tok}) on signal-core = {on_sig_cr:.2f}:1 (< 7.00:1)")

        action_tok = (action_map or {"light": "glacier", "dark": "ink"})[scheme]
        on_action_tok = (on_action_map or {"light": "on-glacier", "dark": "canvas"})[scheme]
        glacier_canvas_cr = contrast_ratio(lin_map["glacier"], lin_map["canvas"])
        glacier_surface_cr = contrast_ratio(lin_map["glacier"], lin_map["surface"])
        on_glacier_field_cr = contrast_ratio(lin_map["on-glacier"], lin_map["glacier-field"])
        cta_cr = contrast_ratio(lin_map[on_action_tok], lin_map[action_tok])
        for label, cr in (
            ("glacier on canvas", glacier_canvas_cr),
            ("glacier on surface", glacier_surface_cr),
            ("on-glacier on glacier-field", on_glacier_field_cr),
            (f"{on_action_tok} on {action_tok} (action)", cta_cr),
        ):
            if cr < 7.00:
                violations.append(f"[{scheme}] Brand contrast FAIL: {label} = {cr:.2f}:1 (< 7.00:1)")

        for m_tok in NON_TEXT_TOKENS:
            outline_tok = LIGHT_OUTLINE_REQUIRED.get(m_tok) if scheme == "light" else None
            for bg in SURFACES:
                if outline_tok:
                    ocr = contrast_ratio(lin_map[outline_tok], lin_map[bg])
                    if ocr < 3.00:
                        violations.append(
                            f"[{scheme}] Outline contrast FAIL: {m_tok} ({outline_tok}) on {bg} = {ocr:.2f}:1"
                        )
                else:
                    cr = contrast_ratio(lin_map[m_tok], lin_map[bg])
                    if cr < 3.00:
                        violations.append(f"[{scheme}] Non-text contrast FAIL: {m_tok} on {bg} = {cr:.2f}:1")

        sig_ink_de = delta_e_ok(lin_map["signal-ink"], lin_map["signal-core"])
        if sig_ink_de < 0.10:
            violations.append(f"[{scheme}] signal-ink vs signal-core dE_OK = {sig_ink_de:.4f} (< 0.10)")
        for k in TOKEN_ORDER:
            if k.startswith("signal-"):
                continue
            d = delta_e_ok(lin_map[k], lin_map["signal-core"])
            if d < 0.10:
                violations.append(f"[{scheme}] Signal exclusivity FAIL: {k} vs signal-core dE_OK = {d:.4f}")

        cvd_dl = abs(t["cvd-loss-mark"][0] - t["cvd-gain-mark"][0])
        cvd_lum_cr = contrast_ratio(lin_map["cvd-gain-mark"], lin_map["cvd-loss-mark"])
        if cvd_dl < 0.20:
            violations.append(f"[{scheme}] CVD+ delta_L = {cvd_dl:.3f} (< 0.200)")
        if cvd_lum_cr < 2.00:
            violations.append(f"[{scheme}] CVD+ mutual luminance CR = {cvd_lum_cr:.2f}:1 (< 2.00:1)")

        pair_metrics: dict[str, dict[str, float]] = {}
        for a, b, min_de in KEY_CVD_PAIRS:
            vals: dict[str, float] = {}
            for kind in ("normal", "protan", "deutan", "tritan"):
                d = delta_e_ok(simulate_cvd(lin_map[a], kind), simulate_cvd(lin_map[b], kind))
                vals[kind] = round(d, 4)
                if d < min_de:
                    violations.append(f"[{scheme}] CVD separation FAIL: {a} vs {b} ({kind}) = {d:.4f} (< {min_de:.3f})")
            pair_metrics[f"{a} vs {b}"] = vals

        lagoon_ember_normal = pair_metrics["lagoon-mark vs ember-mark"]["normal"]
        if lagoon_ember_normal < 0.23:
            violations.append(
                f"[{scheme}] lagoon-mark vs ember-mark normal dE_OK = {lagoon_ember_normal:.4f} (< 0.230)"
            )

        sig_ink_ember_de = delta_e_ok(lin_map["signal-ink"], lin_map["ember-ink"])
        sig_ink_lagoon_de = delta_e_ok(lin_map["signal-ink"], lin_map["lagoon-ink"])
        sig_ink_cvd_de = delta_e_ok(lin_map["signal-ink"], lin_map["cvd-gain-mark"])
        action_ember_de = delta_e_ok(lin_map[action_tok], lin_map["ember-mark"])
        sig_wash_ember_de = delta_e_ok(lin_map["signal-wash"], lin_map["ember-wash"])
        sig_wash_raised_de = delta_e_ok(lin_map["signal-wash"], lin_map["raised"])
        hcl_kw_lin = lin_map["glacier"] if scheme == "light" else oklch_to_lin_srgb(*hcl_keyword_dark_oklch)
        hcl_kw_surface_cr = contrast_ratio(hcl_kw_lin, lin_map["surface"])
        hcl_kw_ember_de = delta_e_ok(hcl_kw_lin, lin_map["ember-ink"])
        if sig_ink_ember_de < 0.10:
            violations.append(f"[{scheme}] signal-ink vs ember-ink dE_OK = {sig_ink_ember_de:.4f} (< 0.100)")
        if sig_ink_lagoon_de < 0.10:
            violations.append(f"[{scheme}] signal-ink vs lagoon-ink dE_OK = {sig_ink_lagoon_de:.4f} (< 0.100)")
        if sig_ink_cvd_de < 0.10:
            violations.append(f"[{scheme}] signal-ink vs cvd-gain-mark dE_OK = {sig_ink_cvd_de:.4f} (< 0.100)")
        if action_ember_de < 0.10:
            violations.append(f"[{scheme}] action ({action_tok}) vs ember-mark dE_OK = {action_ember_de:.4f} (< 0.100)")
        if scheme == "light" and sig_wash_ember_de < 0.05:
            violations.append(f"[{scheme}] signal-wash vs ember-wash dE_OK = {sig_wash_ember_de:.4f} (< 0.050)")
        if scheme == "dark" and sig_wash_raised_de < 0.04:
            violations.append(f"[{scheme}] signal-wash vs raised dE_OK = {sig_wash_raised_de:.4f} (< 0.040)")
        if not in_srgb_gamut(hcl_kw_lin):
            violations.append(f"[{scheme}] OUT-OF-GAMUT semantic role --hcl-keyword")
        if hcl_kw_surface_cr < 7.00:
            violations.append(f"[{scheme}] hcl-keyword on surface = {hcl_kw_surface_cr:.2f}:1 (< 7.00:1)")
        if hcl_kw_ember_de < 0.10:
            violations.append(f"[{scheme}] hcl-keyword vs ember-ink dE_OK = {hcl_kw_ember_de:.4f} (< 0.100)")

        metrics[scheme] = {
            "ink_on_canvas_wcag": round(cr_ink, 2),
            "ink_2_on_canvas_wcag": round(cr_ink2, 2),
            "ink_3_on_canvas_wcag": round(cr_ink3, 2),
            "ramp_ratios": {
                "ink_to_ink2": round(r12, 3),
                "ink2_to_ink3": round(r23, 3),
                "min_required": min_step,
            },
            "glacier_on_canvas_wcag": round(glacier_canvas_cr, 2),
            "on_glacier_on_field_wcag": round(on_glacier_field_cr, 2),
            "primary_cta_wcag": round(cta_cr, 2),
            "signal_ink_vs_core_de_ok": round(sig_ink_de, 4),
            "signal_ink_vs_ember_ink_de_ok": round(sig_ink_ember_de, 4),
            "signal_ink_vs_lagoon_ink_de_ok": round(sig_ink_lagoon_de, 4),
            "signal_ink_vs_cvd_gain_mark_de_ok": round(sig_ink_cvd_de, 4),
            "action_vs_ember_mark_de_ok": round(action_ember_de, 4),
            "signal_wash_vs_ember_wash_de_ok": round(sig_wash_ember_de, 4),
            "signal_wash_vs_raised_de_ok": round(sig_wash_raised_de, 4),
            "hcl_keyword_on_surface_wcag": round(hcl_kw_surface_cr, 2),
            "hcl_keyword_vs_ember_ink_de_ok": round(hcl_kw_ember_de, 4),
            "cvd_plus_delta_l": round(cvd_dl, 3),
            "cvd_plus_mutual_lum_wcag": round(cvd_lum_cr, 2),
            "key_cvd_pairs": pair_metrics,
        }

    return violations, metrics


def build_resolved_mode(
    base_scheme: dict[str, dict[str, Any]],
    scheme: str,
    ring_hair_entry: dict[str, Any],
    on_signal_target: str,
    action_target: str,
    on_action_target: str,
    on_glacier_field_target: str,
    hcl_keyword_entry: dict[str, Any],
    accent_system_target: str,
    focus_line_wash_target: str,
    cta_bg_target: str,
    cta_fg_target: str,
    high_contrast: bool,
    cvd_plus: bool,
) -> dict[str, dict[str, Any]]:
    resolved: dict[str, dict[str, Any]] = {}
    remap: dict[str, str] = {}
    if high_contrast:
        remap["ink-3"] = "ink-2"
        remap["line-hair"] = "line-control"
    if cvd_plus:
        remap["lagoon-mark"] = "cvd-gain-mark"
        remap["ember-mark"] = "cvd-loss-mark"
        remap["ink-3"] = "ink-2"
        remap["line-hair"] = "line-control"

    for name in TOKEN_ORDER:
        target = remap.get(name, name)
        src = base_scheme[target]
        entry: dict[str, Any] = {
            "oklch": list(src["oklch"]),
            "alpha": src["alpha"],
            "srgb_hex": src["srgb_hex"],
            "argb_u32": src["argb_u32"],
            "display_p3": list(src["display_p3"]),
            "gpui_hsla": list(src["gpui_hsla"]),
        }
        if "display_p3_boost" in src:
            entry["display_p3_boost"] = list(src["display_p3_boost"])
        if target != name:
            entry["resolved_from"] = target
        resolved[name] = entry

    def _alias_entry(src: dict[str, Any], resolved_from: str) -> dict[str, Any]:
        return {
            "oklch": list(src["oklch"]),
            "alpha": src["alpha"],
            "srgb_hex": src["srgb_hex"],
            "argb_u32": src["argb_u32"],
            "display_p3": list(src["display_p3"]),
            "gpui_hsla": list(src["gpui_hsla"]),
            "resolved_from": resolved_from,
        }

    resolved["action"] = _alias_entry(base_scheme[action_target], action_target)
    resolved["on-action"] = _alias_entry(base_scheme[on_action_target], on_action_target)
    resolved["on-glacier-field"] = _alias_entry(base_scheme[on_glacier_field_target], on_glacier_field_target)
    resolved["hcl-keyword"] = _alias_entry(
        hcl_keyword_entry,
        hcl_keyword_entry.get("resolved_from", f"{scheme}.hcl-keyword"),
    )
    resolved["accent-system"] = _alias_entry(base_scheme[accent_system_target], accent_system_target)
    resolved["focus-line-wash"] = _alias_entry(base_scheme[focus_line_wash_target], focus_line_wash_target)
    resolved["cta-bg"] = _alias_entry(base_scheme[cta_bg_target], cta_bg_target)
    resolved["cta-fg"] = _alias_entry(base_scheme[cta_fg_target], cta_fg_target)
    resolved["on-signal"] = _alias_entry(base_scheme[on_signal_target], on_signal_target)
    if high_contrast:
        lc_src = base_scheme["line-control"]
        resolved["ring-hair"] = {
            "oklch": list(lc_src["oklch"]),
            "alpha": lc_src["alpha"],
            "srgb_hex": lc_src["srgb_hex"],
            "argb_u32": lc_src["argb_u32"],
            "display_p3": list(lc_src["display_p3"]),
            "gpui_hsla": list(lc_src["gpui_hsla"]),
            "resolved_from": "line-control",
        }
    else:
        resolved["ring-hair"] = {
            "oklch": list(ring_hair_entry["oklch"]),
            "alpha": ring_hair_entry["alpha"],
            "srgb_hex": ring_hair_entry["srgb_hex"],
            "argb_u32": ring_hair_entry["argb_u32"],
            "display_p3": list(ring_hair_entry["display_p3"]),
            "gpui_hsla": list(ring_hair_entry["gpui_hsla"]),
            "resolved_from": f"{scheme}.ring-hair",
        }
    return resolved


def build_tokens_document(css_path: pathlib.Path, source_palette_rel: str = DEFAULT_SOURCE_PALETTE) -> dict[str, Any]:
    parsed = parse_tokens_css(css_path.read_bytes())
    violations, metrics = evaluate_palette_gates(
        parsed["themes"],
        action_map=parsed["action"],
        on_action_map=parsed["on_action"],
        hcl_keyword_dark_oklch=parsed["hcl_keyword"]["dark_oklch"],
    )
    if violations:
        joined = "\n  - ".join(violations)
        raise ValueError(f"Palette validation failed for {css_path}:\n  - {joined}")

    color_schemes: dict[str, dict[str, dict[str, Any]]] = {"light": {}, "dark": {}}
    for scheme in ("light", "dark"):
        for name in TOKEN_ORDER:
            boost = parsed["p3_boosts"][scheme].get(name)
            rec = compute_color_record(parsed["themes"][scheme][name], alpha=1.0, p3_boost_oklch=boost)
            if scheme == "light" and name in LIGHT_OUTLINE_REQUIRED:
                rec["mandatory_outline_light"] = LIGHT_OUTLINE_REQUIRED[name]
                rec["mandatory_outline_light_pt"] = 1.5
            if name in GARNET_RESTRICTED_TOKENS:
                rec["authority_restricted"] = True
            rec["role"] = TOKEN_ROLES[scheme][name]
            color_schemes[scheme][name] = rec

    hcl_kw_light_ref = parsed["hcl_keyword"]["light_ref"]
    hcl_kw_light_rec = compute_color_record(parsed["themes"]["light"][hcl_kw_light_ref], alpha=1.0)
    hcl_kw_light_rec["resolved_from"] = hcl_kw_light_ref
    hcl_kw_light_rec["role"] = "HCL block & control keywords (Light aliases glacier #4a1d3e, weight 500)"
    hcl_kw_dark_rec = compute_color_record(parsed["hcl_keyword"]["dark_oklch"], alpha=1.0)
    hcl_kw_dark_rec["role"] = "HCL block & control keywords (Dark luminous mauve #eccde2, weight 500; zero coral/ember collision)"
    hcl_keyword_records = {"light": hcl_kw_light_rec, "dark": hcl_kw_dark_rec}

    ring_hair_records = {
        scheme: compute_color_record(
            (parsed["ring_hair"][scheme][0], parsed["ring_hair"][scheme][1], parsed["ring_hair"][scheme][2]),
            alpha=parsed["ring_hair"][scheme][3],
        )
        for scheme in ("light", "dark")
    }

    ambient_records: dict[str, dict[str, Any]] = {"light": {}, "dark": {}}
    for scheme in ("light", "dark"):
        for tname in ("dot-grid-ink", "lane-tint-a", "lane-tint-b"):
            l_v, c_v, h_v, a_v = parsed["ambient_tints"][scheme][tname]
            ambient_records[scheme][tname] = compute_color_record((l_v, c_v, h_v), alpha=a_v)

    field_ramp: dict[str, dict[str, Any]] = {"light": {}, "dark": {}}
    field_mixes = (
        ("field-ink-2", "on-glacier", 0.82, "glacier-field"),
        ("field-ink-3", "on-glacier", 0.72, "glacier-field"),
        ("field-rule", "on-glacier", 0.22, "glacier-field"),
        ("field-wash", "on-glacier", 0.12, "glacier-field"),
        ("field-warn", "saffron-mark", 0.82, "on-glacier"),
    )
    for scheme in ("light", "dark"):
        t = parsed["themes"][scheme]
        for fname, a_tok, w_a, b_tok in field_mixes:
            mixed = mix_oklch_shorter(t[a_tok], w_a, t[b_tok])
            rec = compute_color_record(mixed, alpha=1.0)
            rec["formula"] = f"color-mix(in oklch, var(--{a_tok}) {round(w_a * 100)}%, var(--{b_tok}))"
            field_ramp[scheme][fname] = rec

    mode_specs = (
        ("light", "light", False, False),
        ("dark", "dark", False, False),
        ("high_contrast_light", "light", True, False),
        ("high_contrast_dark", "dark", True, False),
        ("cvd_plus_light", "light", False, True),
        ("cvd_plus_dark", "dark", False, True),
        ("high_contrast_cvd_plus_light", "light", True, True),
        ("high_contrast_cvd_plus_dark", "dark", True, True),
    )
    modes = {
        mode_key: build_resolved_mode(
            color_schemes[scheme],
            scheme,
            ring_hair_records[scheme],
            parsed["on_signal"][scheme],
            parsed["action"][scheme],
            parsed["on_action"][scheme],
            parsed["on_glacier_field"],
            hcl_keyword_records[scheme],
            parsed["accent_system"][scheme],
            parsed["focus_line_wash"],
            parsed["cta_bg"][scheme],
            parsed["cta_fg"][scheme],
            high_contrast=hc,
            cvd_plus=cvd,
        )
        for mode_key, scheme, hc, cvd in mode_specs
    }

    minus_char = chr(0x2212)
    swiss_group_char = chr(0x2019)
    em_dash = chr(0x2014)
    ge_char = chr(0x2265)

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "schema_version": SCHEMA_VERSION,
        "brand": "Glacier Ledger - Firn & Ice",
        "spec_ref": "docs/specs/16-native-apple-glacier-design-system.md",
        "source_palette": source_palette_rel,
        "source_sha256": parsed["sha256"],
        "invariants": {
            "srgb_in_gamut_count": 66,
            "tokens_per_scheme": 33,
            "allow_list_count": 0,
            "garnet_authority_restricted_to": ["hazard_slab", "certificate_expired"],
            "mandatory_light_outlines": {
                "signal-core": {"stroke_token": "signal-ink", "stroke_pt": 1.5},
                "saffron-mark": {"stroke_token": "saffron-ink", "stroke_pt": 1.5},
            },
            "max_glow_claimants_per_viewport": 1,
            "glow_priority_order": ["armed_sign", "live_node", "now_marker", "active_selection"],
            "saffron_ttl_warning_threshold_s": 20,
            "garnet_ttl_expired_s": 0,
            "lagoon_ember_min_de_ok": 0.23,
            "signal_ember_min_de_ok": 0.10,
            "action_ember_min_de_ok": 0.10,
            "zero_raw_custody_in_ui": True,
        },
        "color": {
            "light": color_schemes["light"],
            "dark": color_schemes["dark"],
            "modes": modes,
            "derived_aliases": {
                "paper": "canvas",
                "sheet": "surface",
                "rule": "line-hair",
                "action": parsed["action"],
                "on-action": parsed["on_action"],
                "on-glacier-field": parsed["on_glacier_field"],
                "hcl-keyword": hcl_keyword_records,
                "accent-system": parsed["accent_system"],
                "focus-line-wash": parsed["focus_line_wash"],
                "cta-bg": parsed["cta_bg"],
                "cta-fg": parsed["cta_fg"],
                "on-signal": parsed["on_signal"],
                "selection-bg": "signal-wash",
                "field-ink": "on-glacier",
                "ring-hair": ring_hair_records,
                "field_ramp": field_ramp,
                "ambient_tints": ambient_records,
            },
            "overrides": {
                "increased_contrast": {
                    "ink-3": parsed["contrast_more"].get("ink-3", "ink-2"),
                    "line-hair": parsed["contrast_more"].get("line-hair", "line-control"),
                    "ring-hair": parsed["contrast_more"].get("ring-hair", "line-control"),
                    "chrome_translucency": "opaque_surface",
                    "control_border_pt": 1.5,
                },
                "cvd_plus": {
                    "lagoon-mark": parsed["cvd_plus"].get("lagoon-mark", "cvd-gain-mark"),
                    "ember-mark": parsed["cvd_plus"].get("ember-mark", "cvd-loss-mark"),
                    "ink-3": parsed["cvd_plus"].get("ink-3", "ink-2"),
                    "line-hair": parsed["cvd_plus"].get("line-hair", "line-control"),
                    "ttl_fill_rest_and_warn": "ink",
                    "caution_border": "saffron-ink",
                    "status_glyph_size_pt": 20,
                    "force_categorical_patterns": True,
                },
            },
            "hcl_syntax_palette": {
                "editor_surface": "surface",
                "gutter_surface": "canvas",
                "gutter_divider": "line-hair",
                "line_number": "ink-3",
                "active_line_number": "ink",
                "active_line_bg": "signal-wash",
                "selection_bg": "signal-wash",
                "editor_caret": "signal-ink",
                "input_caret": "signal-ink",
                "keyword": {"token": "hcl-keyword", "weight": 500, "italic": False},
                "string": {"token": "lagoon-ink", "weight": 400, "italic": False},
                "sha256_pin_unverified": {"token": "ink-2", "weight": 400, "italic": False},
                "sha256_pin_verified": {"token": "lagoon-ink", "weight": 400, "italic": False},
                "number": {"token": "ink", "weight": 400, "tabular_nums": True},
                "identifier": {"token": "ink", "weight": 400},
                "punctuation": {"token": "ink-2", "weight": 400},
                "comment": {"token": "ink-3", "weight": 400, "italic": False},
                "diagnostic_error_underline": "ember-ink",
                "diagnostic_error_bg": "ember-wash",
                "diagnostic_warning_underline": "saffron-ink",
                "diagnostic_warning_bg": "saffron-wash",
                "focus_line_bg": "focus-line-wash",
                "focus_line_tick": "signal-ink",
            },
            "verification_metrics": metrics,
        },
        "typography": {
            "voices": {
                "display": {
                    "family": "Instrument Serif",
                    "weight": 400,
                    "italic_permitted": False,
                    "apple": "Instrument Serif",
                    "apple_ax3_fallback": "New York",
                    "watchos": "SF Compact",
                    "linux": "Instrument Serif",
                    "windows": "Instrument Serif",
                    "android": "Instrument Serif",
                    "fallback": ["Georgia", "Times New Roman", "serif"],
                    "usage": "Brand wordmark, Review Verdict lead, and top-level editorial h1 ONLY",
                },
                "sans": {
                    "family": "Geist Sans",
                    "weights": [400, 500],
                    "os_nav_weight": 600,
                    "apple": "SF Pro",
                    "watchos": "SF Compact",
                    "linux": "Geist Sans",
                    "windows": "Segoe UI Variable",
                    "windows_ci_snapshot": "Geist Sans",
                    "android": "Geist Sans",
                    "android_fallback": "Roboto",
                    "features": ["tnum", "lnum", "cv02", "cv03", "cv04", "cv11"],
                    "usage": "ALL financial <Amount> figures, buttons, tabs, sentence-case table headers, prose (<= 68ch)",
                },
                "mono": {
                    "family": "Geist Mono",
                    "weights": [400],
                    "apple": "SF Mono",
                    "watchos": "SF Mono",
                    "linux": "Geist Mono",
                    "windows": "Cascadia Mono",
                    "windows_ci_snapshot": "Geist Mono",
                    "android": "Geist Mono",
                    "android_fallback": "Roboto Mono",
                    "features": ["tnum", "lnum"],
                    "uppercase_eyebrows_permitted": False,
                    "usage": "HCL source, EIP-55 addresses, 0x hashes, approval_digest tails, block pins, chart axis ticks",
                },
            },
            "numeric_craft": {
                "font_feature_settings": "tnum, lnum",
                "editorial_feature_settings": "cv02, cv03, cv04, cv11",
                "amount_color_token": "ink",
                "minus_sign": minus_char,
                "minus_sign_codepoint": "U+2212",
                "swiss_grouping_separator": swiss_group_char,
                "swiss_grouping_codepoint": "U+2019",
                "unpriced_placeholder": em_dash,
                "partial_total_prefix": ge_char,
                "frame_zero_truth": True,
                "max_live_layout_shift_px": 1.0,
            },
            "roles": list(TYPOGRAPHY_ROLES),
            "dynamic_type_scale": list(DYNAMIC_TYPE_LADDER),
        },
        "motion": {
            "springs": EXPECTED_SPRINGS,
            "seal": {
                "draw_ms": 480,
                "settle_delay_ms": 1400,
                "settle_fade_ms": 640,
                "bezier_enter": [0.22, 1.0, 0.36, 1.0],
                "bezier_exit": [0.55, 0.0, 1.0, 0.45],
            },
            "reduced": {
                "duration_ms": 120,
                "duration_s": 0.12,
                "opacity_only": True,
                "translation_pt": 0.0,
            },
            "reduced_motion_fade_ms": 120,
            "easings": {
                "enter": [0.22, 1.0, 0.36, 1.0],
                "move": [0.65, 0.0, 0.35, 1.0],
                "exit": [0.55, 0.0, 1.0, 0.45],
            },
            "timings_ms": {
                "quick": 120,
                "base": 200,
                "shimmer_delay": 250,
                "shimmer_fade_in": 180,
                "latch_seal_draw": 340,
                "latch_pulse": 120,
                "hold_to_arm": 720,
                "still_water_settle": 800,
                "still_water_idle_fade": 20000,
                "numeric_roll_min_interval": 1000,
                "haptic_tick_min_interval": 45,
                "live_cell_flash": 600,
                "live_cell_flash_cooldown": 10000,
                "march_cycle": 1200,
                "snapshot_pin_reduced_step": 5000,
            },
            "frame_budgets_ms": {
                "promotion_120hz": 8.33,
                "standard_60hz": 16.67,
            },
        },
        "haptics": {
            "vocabulary": list(EXPECTED_HAPTICS),
            "events": {
                "tick": {
                    "trigger": "Digital Crown scrub, chart crosshair checkpoint snap, segmented filter change",
                    "ios_sensory_feedback": "selection",
                    "ios_core_haptics": [{"time_ms": 0, "intensity": 0.35, "sharpness": 0.85, "kind": "transient"}],
                    "watchos": "click",
                    "macos": "alignment",
                    "android": "PRIMITIVE_TICK (scale 0.4) / TextHandleMove",
                },
                "confirm": {
                    "trigger": "Tier-2 6-hex approval_digest verified, unsigned payload copied, pin locked",
                    "ios_sensory_feedback": "impact(weight: .medium, intensity: 0.7)",
                    "ios_core_haptics": [{"time_ms": 0, "intensity": 0.70, "sharpness": 0.65, "kind": "transient"}],
                    "watchos": "directionUp",
                    "macos": "generic",
                    "android": "PRIMITIVE_CLICK (scale 0.7) / Confirm",
                },
                "approval_sealed": {
                    "trigger": "Local REVM issues verified SimulationCertificate (synchronized with 480ms Seal ring)",
                    "ios_sensory_feedback": "success",
                    "ios_core_haptics": [
                        {"time_ms": 0, "intensity": 0.55, "sharpness": 0.60, "kind": "transient"},
                        {"time_ms": 420, "intensity": 0.85, "sharpness": 0.90, "kind": "transient"},
                    ],
                    "watchos": "success",
                    "macos": "levelChange",
                    "android": "PRIMITIVE_LOW_TICK (0ms) -> PRIMITIVE_CLICK (420ms, scale 0.9)",
                },
                "sentinel_warning": {
                    "trigger": "Caution verdict surfaced, TTL crosses T-20s, Sentinel Tier-A elevated risk alert",
                    "ios_sensory_feedback": "warning",
                    "ios_core_haptics": [
                        {"time_ms": 0, "intensity": 0.65, "sharpness": 0.50, "kind": "transient"},
                        {"time_ms": 140, "intensity": 0.65, "sharpness": 0.50, "kind": "transient"},
                    ],
                    "watchos": "notification",
                    "macos": "generic",
                    "android": "PRIMITIVE_THUD (0ms) + PRIMITIVE_TICK (140ms)",
                },
                "urgent_threat": {
                    "trigger": "Critical Hazard Slab (blocks_approval == true) or Sentinel active exploit threat",
                    "ios_sensory_feedback": "error",
                    "ios_core_haptics": [
                        {"time_ms": 0, "intensity": 1.00, "sharpness": 0.95, "kind": "transient"},
                        {"time_ms": 110, "intensity": 1.00, "sharpness": 0.95, "kind": "transient"},
                        {"time_ms": 220, "intensity": 1.00, "sharpness": 0.95, "kind": "transient"},
                    ],
                    "watchos": "failure",
                    "macos": "generic_double",
                    "android": "EFFECT_DOUBLE_CLICK + PRIMITIVE_THUD (scale 1.0)",
                },
                "settlement_complete": {
                    "trigger": "Cross-chain Saga Wave 1 / final onchain inclusion confirmed (final-sealed)",
                    "ios_sensory_feedback": "success",
                    "ios_core_haptics": [
                        {"time_ms": 0, "duration_ms": 180, "intensity": 0.60, "sharpness": 0.50, "kind": "continuous"},
                        {"time_ms": 200, "intensity": 0.80, "sharpness": 0.75, "kind": "transient"},
                    ],
                    "watchos": "success",
                    "macos": "levelChange",
                    "android": "PRIMITIVE_QUICK_RISE -> PRIMITIVE_CLICK (scale 0.85)",
                },
            },
        },
        "materials": {
            "two_layer_rule": {
                "layer_a_functional_chrome": {
                    "label": "Functional Chrome",
                    "blur_permitted": True,
                    "permitted_surfaces": [
                        "navigation_sidebar",
                        "unified_toolbar",
                        "floating_tab_bar",
                        "inspector_container",
                        "popover",
                        "command_palette",
                        "detent_sheet_header",
                        "menubar_extra",
                        "dynamic_island",
                    ],
                    "macos": {
                        "effect": "glassEffect(.regular) / NSVisualEffectView",
                        "sidebar_material": "sidebar_behindWindow",
                        "popover_material": "popover_withinWindow",
                        "canvas_warmth_tint_alpha": 0.0,
                    },
                    "ios_ipados": {
                        "effect": "glassEffect(.regular) inside GlassEffectContainer",
                        "sheet_grabber_material": "ultraThinMaterial",
                        "dynamic_island_ground": "#000000",
                    },
                    "watchos": {
                        "outer_bezel_ground": "#000000",
                        "smart_stack_material": "regularMaterial",
                    },
                    "windows": {
                        "main_window_backdrop": "DWMSBT_TABBEDWINDOW",
                        "main_window_label": "Mica Alt",
                        "overlay_backdrop": "DWMSBT_TRANSIENTWINDOW",
                        "overlay_label": "Acrylic",
                    },
                    "linux": {
                        "wayland_protocol": "ext-background-effect-v1",
                        "blur_sigma_px": 14.0,
                        "canvas_alpha": 0.88,
                        "no_compositor_blur_fallback": "well",
                    },
                    "android": {
                        "effect": "M3 Tonal Elevation",
                        "bar_surface": "surface",
                        "overlay_surface": "raised",
                    },
                    "web_popover_alpha": 0.88,
                    "web_popover_blur_px": 16.0,
                },
                "layer_b_editorial_data": {
                    "label": "Editorial Financial Data",
                    "blur_permitted": False,
                    "opacity": 1.0,
                    "permitted_surfaces": [
                        "review_desk_workspace",
                        "sign_rail_certificate_body",
                        "firn_ice_comparator",
                        "proceeds_bridge",
                        "rail_map_canvas",
                        "strata_treegrid",
                        "fleet_virtualized_table",
                        "history_charts",
                        "hcl_score_editor",
                        "hazard_slab",
                    ],
                    "ground_token": "canvas",
                    "sheet_token": "surface",
                    "divider_token": "line-hair",
                    "watchos_ground": "#000000",
                    "watchos_row_token": "surface",
                },
            },
            "opaque_collapse": {
                "triggers": [
                    "reduce_transparency",
                    "increased_contrast",
                    "cvd_plus",
                    "windows_high_contrast",
                    "linux_prefers_contrast_more",
                    "android_high_contrast_text",
                ],
                "chrome_fallback_surface": "surface",
                "sidebar_fallback_surface": "well",
                "divider_token": "line-control",
                "control_border_pt": 1.5,
                "focus_ring_pt": 2.0,
                "focus_ring_offset_pt": 3.0,
                "focus_ring_token": "signal-ink",
                "omit_decorative_contours": True,
            },
        },
        "spacing_pt": {
            "unit": 4,
            "xs": 8,
            "sm": 12,
            "md": 16,
            "lg": 24,
            "xl": 32,
            "section": 40,
            "section_lg": 48,
            "hairline_px": 1.0,
            "hairline_retina_pt": 0.5,
            "hazard_band_pt": 6,
            "ttl_track_height_pt": 6,
            "mobile_export_bar_min_pt": 56,
            "sidebar_min_pt": 220,
            "sidebar_max_pt": 260,
            "inspector_min_pt": 320,
            "inspector_max_pt": 440,
            "menubar_width_pt": 340,
        },
        "radius_pt": {
            "sheet": 0,
            "chip": 4,
            "badge": 6,
            "input": 8,
            "web_card": 10,
            "card": 12,
            "watch_card": 14,
            "panel": 16,
            "pill": 9999,
        },
        "elevation": {
            "e0": {
                "role": "Flat editorial section on canvas (default)",
                "radius_pt": 0,
                "border_top_token": "line-hair",
                "border_width_px": 1.0,
                "max_per_view": None,
                "shadow": False,
            },
            "e1": {
                "role": "Seated focal surface (Sign Rail / Inspector) - max ONE per view",
                "radius_pt": 12,
                "border_token": "line-hair",
                "border_width_px": 1.0,
                "max_per_view": 1,
                "light_shadows": [
                    {"inset": True, "x": 0, "y": 1, "blur": 0, "spread": 0, "oklch": [1.0, 0.0, 0.0], "alpha": 0.72},
                    {"inset": False, "x": 0, "y": 1, "blur": 2, "spread": 0, "oklch": [0.208, 0.038, 329.0], "alpha": 0.05},
                    {"inset": False, "x": 0, "y": 10, "blur": 26, "spread": -14, "oklch": [0.208, 0.038, 329.0], "alpha": 0.14},
                ],
                "dark_shadows": [
                    {"inset": True, "x": 0, "y": 1, "blur": 0, "spread": 0, "oklch": [0.962, 0.01, 74.0], "alpha": 0.07},
                    {"inset": False, "x": 0, "y": 12, "blur": 30, "spread": -12, "oklch": [0.08, 0.02, 334.0], "alpha": 0.55},
                ],
            },
            "e2": {
                "role": "Floating interactive controls (iOS Liquid Glass TabView, sticky mobile Export bar, selected Rail Map node)",
                "radius_pt": 16,
                "border_token": "line-hair",
                "border_width_px": 1.0,
                "max_per_view": None,
                "shadow": True,
            },
            "e3": {
                "role": "Escaping overlays (ProvenancePopover, Cmd+K Command Palette, MenuBarExtra)",
                "radius_pt": 16,
                "border_token": "line-control",
                "border_width_px": 1.0,
                "max_per_view": None,
                "light_shadows": [
                    {"inset": True, "x": 0, "y": 1, "blur": 0, "spread": 0, "oklch": [1.0, 0.0, 0.0], "alpha": 0.65},
                    {"inset": False, "x": 0, "y": 14, "blur": 36, "spread": -10, "oklch": [0.208, 0.038, 329.0], "alpha": 0.18},
                ],
                "dark_shadows": [
                    {"inset": True, "x": 0, "y": 1, "blur": 0, "spread": 0, "oklch": [0.962, 0.01, 74.0], "alpha": 0.09},
                    {"inset": False, "x": 0, "y": 18, "blur": 40, "spread": -10, "oklch": [0.08, 0.02, 334.0], "alpha": 0.65},
                ],
            },
            "glow": {
                "max_claimants_per_viewport": 1,
                "priority_order": ["armed_sign", "live_node", "now_marker", "active_selection"],
                "stroke_pt": 1.5,
                "stroke_token": "signal-ink",
                "light_stroke_token": "signal-ink",
                "dark_stroke_token": "signal-core",
                "fallback_static_stroke_token": "signal-ink",
                "light_halo": {
                    "kind": "flat_ring",
                    "x": 0,
                    "y": 0,
                    "blur": 0,
                    "spread": 3,
                    "token": "signal-wash",
                    "oklch": [0.935, 0.032, 232.0],
                    "alpha": 1.0,
                },
                "dark_halo": {
                    "kind": "blur_halo",
                    "x": 0,
                    "y": 4,
                    "blur": 20,
                    "spread": -4,
                    "oklch": [0.840, 0.115, 218.0],
                    "alpha": 0.42,
                },
            },
        },
        "touch_targets": {
            "ios_pt": 44,
            "ipados_pt": 44,
            "watchos_pt": 44,
            "android_dp": 48,
            "desktop_px": 24,
            "desktop_recommended_pt": 28,
            "desktop_dense_row_px": 28,
            "desktop_row_px": 36,
            "desktop_primary_cta_px": 36,
            "mobile_primary_cta_pt": 44,
            "android_primary_cta_dp": 48,
            "web_primary_cta_px": 44,
        },
        "symbols": {
            "grid_pt": 20,
            "default_stroke_pt": 1.5,
            "critical_stroke_pt": 1.6,
            "atomic_bundle_stroke_pt": 1.4,
            "cvd_plus_size_pt": 20,
            "zero_unicode_pictographs": True,
            "status_count": len(EXPECTED_STATUS_SYMBOLS),
            "status": list(EXPECTED_STATUS_SYMBOLS),
            "brand": EXPECTED_BRAND_SYMBOL,
        },
    }


# ---------------------------------------------------------------------------
# Fail-closed validation of tokens.native.json against apps/web/src/styles/tokens.css
# ---------------------------------------------------------------------------


def floats_close(a: list[float], b: list[float], tol: float = 1e-9) -> bool:
    return len(a) == len(b) and all(abs(float(x) - float(y)) <= tol for x, y in zip(a, b))


def validate_tokens_document(doc: dict[str, Any], css_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if doc.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version mismatch: got {doc.get('schema_version')!r}, expected {SCHEMA_VERSION!r}")
    if doc.get("source_palette") != DEFAULT_SOURCE_PALETTE:
        errors.append(f"source_palette mismatch: got {doc.get('source_palette')!r}, expected {DEFAULT_SOURCE_PALETTE!r}")

    parsed = parse_tokens_css(css_path.read_bytes())
    if doc.get("source_sha256") != parsed["sha256"]:
        errors.append(
            f"source_sha256 drift vs {css_path}: json={doc.get('source_sha256')} css={parsed['sha256']}"
        )

    inv = doc.get("invariants", {})
    if inv.get("srgb_in_gamut_count") != 66:
        errors.append(f"invariants.srgb_in_gamut_count != 66 (got {inv.get('srgb_in_gamut_count')!r})")
    if inv.get("tokens_per_scheme") != 33:
        errors.append(f"invariants.tokens_per_scheme != 33 (got {inv.get('tokens_per_scheme')!r})")
    if inv.get("allow_list_count") != 0:
        errors.append(f"invariants.allow_list_count != 0 (got {inv.get('allow_list_count')!r})")
    if inv.get("max_glow_claimants_per_viewport") != 1:
        errors.append("invariants.max_glow_claimants_per_viewport != 1")
    if inv.get("garnet_authority_restricted_to") != ["hazard_slab", "certificate_expired"]:
        errors.append("invariants.garnet_authority_restricted_to mismatch")

    color = doc.get("color")
    if not isinstance(color, dict):
        return errors + ["missing top-level 'color' object"]

    # Validate baseline 66 color tokens (33 light + 33 dark) + Display P3 boost.
    for scheme in ("light", "dark"):
        scheme_obj = color.get(scheme)
        if not isinstance(scheme_obj, dict):
            errors.append(f"color.{scheme} missing or not an object")
            continue
        got_keys = list(scheme_obj.keys())
        if set(got_keys) != set(TOKEN_ORDER):
            missing = [k for k in TOKEN_ORDER if k not in scheme_obj]
            extra = [k for k in got_keys if k not in TOKEN_ORDER]
            errors.append(f"color.{scheme} key mismatch: missing={missing}, extra={extra}")
            continue

        for name in TOKEN_ORDER:
            entry = scheme_obj[name]
            css_oklch = parsed["themes"][scheme][name]
            boost = parsed["p3_boosts"][scheme].get(name)
            expected = compute_color_record(css_oklch, alpha=1.0, p3_boost_oklch=boost)

            if not floats_close(entry.get("oklch", []), expected["oklch"]):
                errors.append(f"[{scheme}] {name}: oklch drift json={entry.get('oklch')} css={expected['oklch']}")
            if abs(float(entry.get("alpha", -1.0)) - 1.0) > 1e-9:
                errors.append(f"[{scheme}] {name}: alpha must be 1.0")
            if entry.get("srgb_hex") != expected["srgb_hex"]:
                errors.append(f"[{scheme}] {name}: srgb_hex drift json={entry.get('srgb_hex')} expected={expected['srgb_hex']}")
            if entry.get("argb_u32") != expected["argb_u32"]:
                errors.append(f"[{scheme}] {name}: argb_u32 drift json={entry.get('argb_u32')} expected={expected['argb_u32']}")
            if entry.get("srgb_u8") != expected["srgb_u8"]:
                errors.append(f"[{scheme}] {name}: srgb_u8 drift json={entry.get('srgb_u8')} expected={expected['srgb_u8']}")
            if not floats_close(entry.get("srgb_float", []), expected["srgb_float"]):
                errors.append(f"[{scheme}] {name}: srgb_float drift json={entry.get('srgb_float')} expected={expected['srgb_float']}")
            if not floats_close(entry.get("display_p3", []), expected["display_p3"]):
                errors.append(f"[{scheme}] {name}: display_p3 drift json={entry.get('display_p3')} expected={expected['display_p3']}")
            if not floats_close(entry.get("gpui_hsla", []), expected["gpui_hsla"]):
                errors.append(f"[{scheme}] {name}: gpui_hsla drift json={entry.get('gpui_hsla')} expected={expected['gpui_hsla']}")
            if entry.get("in_gamut") is not True:
                errors.append(f"[{scheme}] {name}: in_gamut is not true")

            if boost is not None:
                if not floats_close(entry.get("oklch_p3_boost", []), expected["oklch_p3_boost"]):
                    errors.append(
                        f"[{scheme}] {name}: oklch_p3_boost drift json={entry.get('oklch_p3_boost')} css={expected['oklch_p3_boost']}"
                    )
                if not floats_close(entry.get("display_p3_boost", []), expected["display_p3_boost"]):
                    errors.append(
                        f"[{scheme}] {name}: display_p3_boost drift json={entry.get('display_p3_boost')} expected={expected['display_p3_boost']}"
                    )
            elif "oklch_p3_boost" in entry or "display_p3_boost" in entry:
                errors.append(f"[{scheme}] {name}: unexpected P3 boost absent from tokens.css")

    # Run gamut / WCAG / signal exclusivity / Fable 5.2 collision / Machado-2009 checks directly on parsed CSS themes.
    gate_violations, _ = evaluate_palette_gates(
        parsed["themes"],
        action_map=parsed["action"],
        on_action_map=parsed["on_action"],
        hcl_keyword_dark_oklch=parsed["hcl_keyword"]["dark_oklch"],
    )
    errors.extend(gate_violations)

    # Validate CSS overrides & derived aliases.
    aliases = color.get("derived_aliases", {})
    if aliases.get("action") != parsed["action"]:
        errors.append(f"derived_aliases.action drift: {aliases.get('action')} != {parsed['action']}")
    if aliases.get("on-action") != parsed["on_action"]:
        errors.append(f"derived_aliases.on-action drift: {aliases.get('on-action')} != {parsed['on_action']}")
    if aliases.get("on-glacier-field") != parsed["on_glacier_field"]:
        errors.append(
            f"derived_aliases.on-glacier-field drift: {aliases.get('on-glacier-field')} != {parsed['on_glacier_field']}"
        )
    if aliases.get("accent-system") != parsed["accent_system"]:
        errors.append(
            f"derived_aliases.accent-system drift: {aliases.get('accent-system')} != {parsed['accent_system']}"
        )
    if aliases.get("focus-line-wash") != parsed["focus_line_wash"]:
        errors.append(
            f"derived_aliases.focus-line-wash drift: {aliases.get('focus-line-wash')} != {parsed['focus_line_wash']}"
        )
    hcl_kw_alias = aliases.get("hcl-keyword", {})
    exp_kw_light = compute_color_record(parsed["themes"]["light"][parsed["hcl_keyword"]["light_ref"]], alpha=1.0)
    exp_kw_dark = compute_color_record(parsed["hcl_keyword"]["dark_oklch"], alpha=1.0)
    for scheme_k, exp_kw in (("light", exp_kw_light), ("dark", exp_kw_dark)):
        got_kw = hcl_kw_alias.get(scheme_k, {})
        for field in ("oklch", "srgb_hex", "argb_u32", "display_p3", "gpui_hsla"):
            if got_kw.get(field) != exp_kw[field]:
                errors.append(
                    f"derived_aliases.hcl-keyword.{scheme_k}.{field} drift: {got_kw.get(field)} != {exp_kw[field]}"
                )
    if aliases.get("cta-bg") != parsed["cta_bg"]:
        errors.append(f"derived_aliases.cta-bg drift: {aliases.get('cta-bg')} != {parsed['cta_bg']}")
    if aliases.get("cta-fg") != parsed["cta_fg"]:
        errors.append(f"derived_aliases.cta-fg drift: {aliases.get('cta-fg')} != {parsed['cta_fg']}")
    if aliases.get("on-signal") != parsed["on_signal"]:
        errors.append(f"derived_aliases.on-signal drift: {aliases.get('on-signal')} != {parsed['on_signal']}")

    for scheme in ("light", "dark"):
        rh_css = parsed["ring_hair"][scheme]
        rh_exp = compute_color_record((rh_css[0], rh_css[1], rh_css[2]), alpha=rh_css[3])
        rh_got = aliases.get("ring-hair", {}).get(scheme, {})
        for field in ("oklch", "srgb_hex", "argb_u32", "display_p3", "gpui_hsla", "alpha"):
            if rh_got.get(field) != rh_exp[field]:
                errors.append(f"derived_aliases.ring-hair.{scheme}.{field} drift: {rh_got.get(field)} != {rh_exp[field]}")

    ov = color.get("overrides", {})
    hc_ov = ov.get("increased_contrast", {})
    for k, v in parsed["contrast_more"].items():
        if hc_ov.get(k) != v:
            errors.append(f"overrides.increased_contrast.{k} drift vs tokens.css: {hc_ov.get(k)} != {v}")
    cvd_ov = ov.get("cvd_plus", {})
    for k, v in parsed["cvd_plus"].items():
        if cvd_ov.get(k) != v:
            errors.append(f"overrides.cvd_plus.{k} drift vs tokens.css: {cvd_ov.get(k)} != {v}")

    # Validate all 8 resolved color.modes maps.
    expected_doc = build_tokens_document(css_path)
    if color.get("modes") != expected_doc["color"]["modes"]:
        errors.append("color.modes resolved map drift relative to baseline tokens + overrides")

    # Validate spring physics, haptics, symbols, touch targets, and Dynamic Type ladder.
    motion = doc.get("motion", {})
    springs = motion.get("springs", {})
    for sname, sexp in EXPECTED_SPRINGS.items():
        sgot = springs.get(sname, {})
        for field in ("duration_s", "bounce", "response", "damping_fraction", "zeta", "mass", "stiffness", "damping"):
            if abs(float(sgot.get(field, -999.0)) - float(sexp[field])) > 1e-9:
                errors.append(f"motion.springs.{sname}.{field} drift: {sgot.get(field)} != {sexp[field]}")
    if motion.get("seal", {}).get("draw_ms") != 480:
        errors.append("motion.seal.draw_ms must be 480")
    if motion.get("reduced_motion_fade_ms") != 120:
        errors.append("motion.reduced_motion_fade_ms must be 120")

    if doc.get("haptics", {}).get("vocabulary") != list(EXPECTED_HAPTICS):
        errors.append("haptics.vocabulary mismatch vs SPEC-16")

    sym = doc.get("symbols", {})
    got_status_names = [s.get("symbol_name") for s in sym.get("status", [])]
    exp_status_names = [s["symbol_name"] for s in EXPECTED_STATUS_SYMBOLS]
    if got_status_names != exp_status_names or len(got_status_names) != 16:
        errors.append("symbols.status must contain the exact 16 canonical hpm.status.* symbols")
    if sym.get("brand", {}).get("symbol_name") != "hpm.brand.alpine-peak":
        errors.append("symbols.brand.symbol_name must be 'hpm.brand.alpine-peak'")

    tt = doc.get("touch_targets", {})
    for key, exp_val in (("ios_pt", 44), ("watchos_pt", 44), ("android_dp", 48), ("desktop_px", 24)):
        if tt.get(key) != exp_val:
            errors.append(f"touch_targets.{key} drift: {tt.get(key)} != {exp_val}")

    dt_cats = [d.get("category") for d in doc.get("typography", {}).get("dynamic_type_scale", [])]
    exp_dt_cats = [d["category"] for d in DYNAMIC_TYPE_LADDER]
    if dt_cats != exp_dt_cats:
        errors.append("typography.dynamic_type_scale must cover xSmall through AX5 in order")

    return errors


# ---------------------------------------------------------------------------
# Identifier casing helpers
# ---------------------------------------------------------------------------


def to_snake(name: str) -> str:
    return name.replace("-", "_").replace(".", "_")


def to_camel(name: str) -> str:
    parts = re.split(r"[-_.]", name)
    return parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:])


def to_pascal(name: str) -> str:
    parts = re.split(r"[-_.]", name)
    return "".join(p[:1].upper() + p[1:] for p in parts)


def fmt_rust_u32_hex(argb_str: str) -> str:
    # argb_str is "0xAARRGGBB" -> "0xAARR_GGBB" for clippy::unreadable_literal.
    digits = argb_str[2:].upper()
    return f"0x{digits[:4]}_{digits[4:]}"


def fmt_f(val: float) -> str:
    s = f"{val:.4f}"
    return s


def fmt_swift_float(val: float) -> str:
    return f"{val:.4f}"


def fmt_kotlin_float(val: float) -> str:
    return f"{val:.4f}f"


def fmt_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Apple codegen: GlacierTokens.generated.swift + Colors.xcassets/
# ---------------------------------------------------------------------------


def _xcassets_color_entry(
    color_space: str,
    display_gamut: str,
    rgb: list[float],
    appearances: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {}
    if appearances:
        entry["appearances"] = appearances
    entry["color"] = {
        "color-space": color_space,
        "components": {
            "alpha": "1.000",
            "blue": f"{rgb[2]:.4f}",
            "green": f"{rgb[1]:.4f}",
            "red": f"{rgb[0]:.4f}",
        },
    }
    entry["display-gamut"] = display_gamut
    entry["idiom"] = "universal"
    return entry


def render_apple_xcassets(doc: dict[str, Any]) -> dict[str, str]:
    files: dict[str, str] = {}
    info = {"author": "glacier-token-forge", "version": 1}
    files["Colors.xcassets/Contents.json"] = fmt_json({"info": info})

    light_base = doc["color"]["light"]
    dark_base = doc["color"]["dark"]
    hc_map = doc["color"]["overrides"]["increased_contrast"]

    for name in TOKEN_ORDER:
        l_std = light_base[name]
        d_std = dark_base[name]
        hc_target = hc_map.get(name, name)
        l_hc = light_base[hc_target]
        d_hc = dark_base[hc_target]

        l_p3 = l_std.get("display_p3_boost", l_std["display_p3"])
        d_p3 = d_std.get("display_p3_boost", d_std["display_p3"])
        l_hc_p3 = l_hc.get("display_p3_boost", l_hc["display_p3"])
        d_hc_p3 = d_hc.get("display_p3_boost", d_hc["display_p3"])

        l_srgb = [c / 255.0 for c in l_std["srgb_u8"]]
        d_srgb = [c / 255.0 for c in d_std["srgb_u8"]]
        l_hc_srgb = [c / 255.0 for c in l_hc["srgb_u8"]]
        d_hc_srgb = [c / 255.0 for c in d_hc["srgb_u8"]]

        dark_app = [{"appearance": "luminosity", "value": "dark"}]
        high_app = [{"appearance": "contrast", "value": "high"}]
        dark_high_app = [
            {"appearance": "luminosity", "value": "dark"},
            {"appearance": "contrast", "value": "high"},
        ]

        colorset = {
            "colors": [
                _xcassets_color_entry("display-p3", "display-P3", l_p3),
                _xcassets_color_entry("srgb", "sRGB", l_srgb),
                _xcassets_color_entry("display-p3", "display-P3", d_p3, dark_app),
                _xcassets_color_entry("srgb", "sRGB", d_srgb, dark_app),
                _xcassets_color_entry("display-p3", "display-P3", l_hc_p3, high_app),
                _xcassets_color_entry("srgb", "sRGB", l_hc_srgb, high_app),
                _xcassets_color_entry("display-p3", "display-P3", d_hc_p3, dark_high_app),
                _xcassets_color_entry("srgb", "sRGB", d_hc_srgb, dark_high_app),
            ],
            "info": info,
            "properties": {
                "localizable": False,
            },
        }
        files[f"Colors.xcassets/{name}.colorset/Contents.json"] = fmt_json(colorset)

    return files


def render_apple_swift(doc: dict[str, Any]) -> str:
    sha = doc["source_sha256"]
    light = doc["color"]["light"]
    dark = doc["color"]["dark"]
    ring = doc["color"]["derived_aliases"]["ring-hair"]
    ambient = doc["color"]["derived_aliases"]["ambient_tints"]
    aliases = doc["color"]["derived_aliases"]
    hcl_kw = aliases["hcl-keyword"]
    springs = doc["motion"]["springs"]
    seal = doc["motion"]["seal"]
    spacing = doc["spacing_pt"]
    radius = doc["radius_pt"]
    tt = doc["touch_targets"]
    status_syms = doc["symbols"]["status"]
    brand_sym = doc["symbols"]["brand"]

    lines: list[str] = [
        "// GENERATED FILE - DO NOT EDIT BY HAND.",
        "// Source: design-tokens/tokens.native.json (schema v1.0.0) <- apps/web/src/styles/tokens.css",
        f"// Source SHA-256: {sha}",
        "// Generator: scripts/native-tokens/generate-native-tokens.py",
        "// Spec: docs/specs/16-native-apple-glacier-design-system.md (SPEC-16)",
        "",
        "import SwiftUI",
        "",
        "/// Provenance and invariant metadata for the compiled Glacier Ledger token set.",
        "public enum GlacierTokenMetadata: Sendable {",
        f'    public static let schemaVersion: String = "{doc["schema_version"]}"',
        f'    public static let sourcePalette: String = "{doc["source_palette"]}"',
        f'    public static let sourceSha256: String = "{sha}"',
        "    public static let inGamutTokenCount: Int = 66",
        "    public static let semanticTokenCountPerScheme: Int = 33",
        "    public static let allowListCount: Int = 0",
        "    public static let maxGlowClaimantsPerViewport: Int = 1",
        "    public static let saffronTtlWarningThresholdSeconds: Int = 20",
        "    public static let garnetTtlExpiredSeconds: Int = 0",
        "}",
        "",
        "/// Appearance family supported by Glacier Ledger.",
        "public enum GlacierAppearance: String, Sendable, Equatable, Hashable, CaseIterable {",
        '    case light = "light"',
        '    case dark = "dark"',
        "}",
        "",
        "/// Asset catalog names matching `Colors.xcassets/<name>.colorset`.",
        "public enum GlacierAssetName: String, Sendable, Equatable, Hashable, CaseIterable {",
    ]
    for name in TOKEN_ORDER:
        lines.append(f'    case {to_camel(name)} = "{name}"')
    lines.extend(
        [
            "",
            "    /// Resolves this color set from the provided resource bundle.",
            "    public func color(in bundle: Bundle) -> Color {",
            "        Color(rawValue, bundle: bundle)",
            "    }",
            "}",
            "",
            "/// Exact color coordinates for one Glacier Ledger token.",
            "public struct GlacierColorValue: Sendable, Equatable, Hashable {",
            "    public let name: String",
            "    public let srgbHex: String",
            "    public let argbU32: UInt32",
            "    public let srgbRed: Double",
            "    public let srgbGreen: Double",
            "    public let srgbBlue: Double",
            "    public let p3Red: Double",
            "    public let p3Green: Double",
            "    public let p3Blue: Double",
            "    public let oklchL: Double",
            "    public let oklchC: Double",
            "    public let oklchH: Double",
            "    public let alpha: Double",
            "",
            "    public init(",
            "        name: String,",
            "        srgbHex: String,",
            "        argbU32: UInt32,",
            "        srgbRed: Double,",
            "        srgbGreen: Double,",
            "        srgbBlue: Double,",
            "        p3Red: Double,",
            "        p3Green: Double,",
            "        p3Blue: Double,",
            "        oklchL: Double,",
            "        oklchC: Double,",
            "        oklchH: Double,",
            "        alpha: Double = 1.0",
            "    ) {",
            "        self.name = name",
            "        self.srgbHex = srgbHex",
            "        self.argbU32 = argbU32",
            "        self.srgbRed = srgbRed",
            "        self.srgbGreen = srgbGreen",
            "        self.srgbBlue = srgbBlue",
            "        self.p3Red = p3Red",
            "        self.p3Green = p3Green",
            "        self.p3Blue = p3Blue",
            "        self.oklchL = oklchL",
            "        self.oklchC = oklchC",
            "        self.oklchH = oklchH",
            "        self.alpha = alpha",
            "    }",
            "",
            "    /// Wide-gamut Display P3 SwiftUI `Color`.",
            "    public var displayP3Color: Color {",
            "        Color(.displayP3, red: p3Red, green: p3Green, blue: p3Blue, opacity: alpha)",
            "    }",
            "",
            "    /// In-gamut sRGB SwiftUI `Color`.",
            "    public var srgbColor: Color {",
            "        Color(.sRGB, red: srgbRed, green: srgbGreen, blue: srgbBlue, opacity: alpha)",
            "    }",
            "}",
            "",
            "/// Raw verified 66-token tables (33 Light + 33 Dark + Display P3 boosted `signal-core`).",
            "public enum GlacierRawTokens: Sendable {",
        ]
    )

    for scheme, table in (("light", light), ("dark", dark)):
        lines.append(f"    public enum {scheme.capitalize()}: Sendable {{")
        for name in TOKEN_ORDER:
            e = table[name]
            lines.append(
                f'        public static let {to_camel(name)} = GlacierColorValue('
                f'name: "{name}", srgbHex: "{e["srgb_hex"]}", argbU32: {e["argb_u32"]}, '
                f'srgbRed: {fmt_swift_float(e["srgb_float"][0])}, '
                f'srgbGreen: {fmt_swift_float(e["srgb_float"][1])}, '
                f'srgbBlue: {fmt_swift_float(e["srgb_float"][2])}, '
                f'p3Red: {fmt_swift_float(e["display_p3"][0])}, '
                f'p3Green: {fmt_swift_float(e["display_p3"][1])}, '
                f'p3Blue: {fmt_swift_float(e["display_p3"][2])}, '
                f'oklchL: {fmt_swift_float(e["oklch"][0])}, '
                f'oklchC: {fmt_swift_float(e["oklch"][1])}, '
                f'oklchH: {e["oklch"][2]:.2f})'
            )
        sc = table["signal-core"]
        lines.append(
            f'        public static let signalCoreP3Boost = GlacierColorValue('
            f'name: "signal-core-p3-boost", srgbHex: "{sc["srgb_hex"]}", argbU32: {sc["argb_u32"]}, '
            f'srgbRed: {fmt_swift_float(sc["srgb_float"][0])}, '
            f'srgbGreen: {fmt_swift_float(sc["srgb_float"][1])}, '
            f'srgbBlue: {fmt_swift_float(sc["srgb_float"][2])}, '
            f'p3Red: {fmt_swift_float(sc["display_p3_boost"][0])}, '
            f'p3Green: {fmt_swift_float(sc["display_p3_boost"][1])}, '
            f'p3Blue: {fmt_swift_float(sc["display_p3_boost"][2])}, '
            f'oklchL: {fmt_swift_float(sc["oklch_p3_boost"][0])}, '
            f'oklchC: {fmt_swift_float(sc["oklch_p3_boost"][1])}, '
            f'oklchH: {sc["oklch_p3_boost"][2]:.2f})'
        )
        rh = ring[scheme]
        lines.append(
            f'        public static let ringHair = GlacierColorValue('
            f'name: "ring-hair", srgbHex: "{rh["srgb_hex"]}", argbU32: {rh["argb_u32"]}, '
            f'srgbRed: {fmt_swift_float(rh["srgb_float"][0])}, '
            f'srgbGreen: {fmt_swift_float(rh["srgb_float"][1])}, '
            f'srgbBlue: {fmt_swift_float(rh["srgb_float"][2])}, '
            f'p3Red: {fmt_swift_float(rh["display_p3"][0])}, '
            f'p3Green: {fmt_swift_float(rh["display_p3"][1])}, '
            f'p3Blue: {fmt_swift_float(rh["display_p3"][2])}, '
            f'oklchL: {fmt_swift_float(rh["oklch"][0])}, '
            f'oklchC: {fmt_swift_float(rh["oklch"][1])}, '
            f'oklchH: {rh["oklch"][2]:.2f}, alpha: {fmt_swift_float(rh["alpha"])})'
        )
        for tname in ("dot-grid-ink", "lane-tint-a", "lane-tint-b"):
            te = ambient[scheme][tname]
            lines.append(
                f'        public static let {to_camel(tname)} = GlacierColorValue('
                f'name: "{tname}", srgbHex: "{te["srgb_hex"]}", argbU32: {te["argb_u32"]}, '
                f'srgbRed: {fmt_swift_float(te["srgb_float"][0])}, '
                f'srgbGreen: {fmt_swift_float(te["srgb_float"][1])}, '
                f'srgbBlue: {fmt_swift_float(te["srgb_float"][2])}, '
                f'p3Red: {fmt_swift_float(te["display_p3"][0])}, '
                f'p3Green: {fmt_swift_float(te["display_p3"][1])}, '
                f'p3Blue: {fmt_swift_float(te["display_p3"][2])}, '
                f'oklchL: {fmt_swift_float(te["oklch"][0])}, '
                f'oklchC: {fmt_swift_float(te["oklch"][1])}, '
                f'oklchH: {te["oklch"][2]:.2f}, alpha: {fmt_swift_float(te["alpha"])})'
            )
        role_entries = (
            ("action", table[aliases["action"][scheme]]),
            ("on-action", table[aliases["on-action"][scheme]]),
            ("on-glacier-field", table[aliases["on-glacier-field"]]),
            ("hcl-keyword", hcl_kw[scheme]),
            ("accent-system", table[aliases["accent-system"][scheme]]),
            ("focus-line-wash", table[aliases["focus-line-wash"]]),
        )
        for rname, re_val in role_entries:
            lines.append(
                f'        public static let {to_camel(rname)} = GlacierColorValue('
                f'name: "{rname}", srgbHex: "{re_val["srgb_hex"]}", argbU32: {re_val["argb_u32"]}, '
                f'srgbRed: {fmt_swift_float(re_val["srgb_float"][0])}, '
                f'srgbGreen: {fmt_swift_float(re_val["srgb_float"][1])}, '
                f'srgbBlue: {fmt_swift_float(re_val["srgb_float"][2])}, '
                f'p3Red: {fmt_swift_float(re_val["display_p3"][0])}, '
                f'p3Green: {fmt_swift_float(re_val["display_p3"][1])}, '
                f'p3Blue: {fmt_swift_float(re_val["display_p3"][2])}, '
                f'oklchL: {fmt_swift_float(re_val["oklch"][0])}, '
                f'oklchC: {fmt_swift_float(re_val["oklch"][1])}, '
                f'oklchH: {re_val["oklch"][2]:.2f})'
            )
        lines.append("    }")

    lines.extend(
        [
            "}",
            "",
            "/// Resolved Glacier Ledger palette honoring Appearance, Increase Contrast, CVD+, and Reduce Transparency.",
            "/// Garnet tokens (`garnetInk`, `garnetMark`, `garnetWash`) are restricted strictly to",
            "/// HazardSlab (`blocks_approval == true`) and expired certificates.",
            "public struct GlacierPalette: Sendable, Equatable {",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"    public let {to_camel(name)}: Color")
    lines.extend(
        [
            "    public let signalCoreP3Boost: Color",
            "    public let action: Color",
            "    public let onAction: Color",
            "    public let onGlacierField: Color",
            "    public let hclKeyword: Color",
            "    public let accentSystem: Color",
            "    public let focusLineWash: Color",
            "    public let ctaForeground: Color",
            "    public let onSignal: Color",
            "    public let ringHair: Color",
            "    public let dotGridInk: Color",
            "    public let laneTintA: Color",
            "    public let laneTintB: Color",
            "    public let ttlFillRest: Color",
            "    public let ttlFillWarn: Color",
            "    public let ttlFillExpired: Color",
            "    public let cautionBorder: Color",
            "    public let watchBezelGround: Color",
            "    public let appearance: GlacierAppearance",
            "    public let statusGlyphSizePt: CGFloat",
            "    public let controlBorderPt: CGFloat",
            "    public let forceCategoricalPatterns: Bool",
            "    public let isCvdPlus: Bool",
            "    public let isIncreasedContrast: Bool",
            "    public let prefersOpaqueChrome: Bool",
            "",
            "    /// Deterministic factory resolving Light/Dark + Increase Contrast + CVD+ + Reduce Transparency.",
            "    public static func resolve(",
            "        appearance: GlacierAppearance,",
            "        isIncreasedContrast: Bool = false,",
            "        isCvdPlus: Bool = false,",
            "        reduceTransparency: Bool = false",
            "    ) -> GlacierPalette {",
            "        let isDark = (appearance == .dark)",
            "        let canvas = isDark ? GlacierRawTokens.Dark.canvas.displayP3Color : GlacierRawTokens.Light.canvas.displayP3Color",
            "        let surface = isDark ? GlacierRawTokens.Dark.surface.displayP3Color : GlacierRawTokens.Light.surface.displayP3Color",
            "        let raised = isDark ? GlacierRawTokens.Dark.raised.displayP3Color : GlacierRawTokens.Light.raised.displayP3Color",
            "        let well = isDark ? GlacierRawTokens.Dark.well.displayP3Color : GlacierRawTokens.Light.well.displayP3Color",
            "        let ink = isDark ? GlacierRawTokens.Dark.ink.displayP3Color : GlacierRawTokens.Light.ink.displayP3Color",
            "        let ink2 = isDark ? GlacierRawTokens.Dark.ink2.displayP3Color : GlacierRawTokens.Light.ink2.displayP3Color",
            "        let ink3Base = isDark ? GlacierRawTokens.Dark.ink3.displayP3Color : GlacierRawTokens.Light.ink3.displayP3Color",
            "        let lineHairBase = isDark ? GlacierRawTokens.Dark.lineHair.displayP3Color : GlacierRawTokens.Light.lineHair.displayP3Color",
            "        let lineControl = isDark ? GlacierRawTokens.Dark.lineControl.displayP3Color : GlacierRawTokens.Light.lineControl.displayP3Color",
            "        let glacier = isDark ? GlacierRawTokens.Dark.glacier.displayP3Color : GlacierRawTokens.Light.glacier.displayP3Color",
            "        let glacierField = isDark ? GlacierRawTokens.Dark.glacierField.displayP3Color : GlacierRawTokens.Light.glacierField.displayP3Color",
            "        let onGlacier = isDark ? GlacierRawTokens.Dark.onGlacier.displayP3Color : GlacierRawTokens.Light.onGlacier.displayP3Color",
            "        let signalCore = isDark ? GlacierRawTokens.Dark.signalCore.displayP3Color : GlacierRawTokens.Light.signalCore.displayP3Color",
            "        let signalCoreP3Boost = isDark ? GlacierRawTokens.Dark.signalCoreP3Boost.displayP3Color : GlacierRawTokens.Light.signalCoreP3Boost.displayP3Color",
            "        let signalInk = isDark ? GlacierRawTokens.Dark.signalInk.displayP3Color : GlacierRawTokens.Light.signalInk.displayP3Color",
            "        let signalWash = isDark ? GlacierRawTokens.Dark.signalWash.displayP3Color : GlacierRawTokens.Light.signalWash.displayP3Color",
            "        let lagoonInk = isDark ? GlacierRawTokens.Dark.lagoonInk.displayP3Color : GlacierRawTokens.Light.lagoonInk.displayP3Color",
            "        let lagoonMarkBase = isDark ? GlacierRawTokens.Dark.lagoonMark.displayP3Color : GlacierRawTokens.Light.lagoonMark.displayP3Color",
            "        let lagoonWash = isDark ? GlacierRawTokens.Dark.lagoonWash.displayP3Color : GlacierRawTokens.Light.lagoonWash.displayP3Color",
            "        let emberInk = isDark ? GlacierRawTokens.Dark.emberInk.displayP3Color : GlacierRawTokens.Light.emberInk.displayP3Color",
            "        let emberMarkBase = isDark ? GlacierRawTokens.Dark.emberMark.displayP3Color : GlacierRawTokens.Light.emberMark.displayP3Color",
            "        let emberWash = isDark ? GlacierRawTokens.Dark.emberWash.displayP3Color : GlacierRawTokens.Light.emberWash.displayP3Color",
            "        let saffronInk = isDark ? GlacierRawTokens.Dark.saffronInk.displayP3Color : GlacierRawTokens.Light.saffronInk.displayP3Color",
            "        let saffronMark = isDark ? GlacierRawTokens.Dark.saffronMark.displayP3Color : GlacierRawTokens.Light.saffronMark.displayP3Color",
            "        let saffronWash = isDark ? GlacierRawTokens.Dark.saffronWash.displayP3Color : GlacierRawTokens.Light.saffronWash.displayP3Color",
            "        let garnetInk = isDark ? GlacierRawTokens.Dark.garnetInk.displayP3Color : GlacierRawTokens.Light.garnetInk.displayP3Color",
            "        let garnetMark = isDark ? GlacierRawTokens.Dark.garnetMark.displayP3Color : GlacierRawTokens.Light.garnetMark.displayP3Color",
            "        let garnetWash = isDark ? GlacierRawTokens.Dark.garnetWash.displayP3Color : GlacierRawTokens.Light.garnetWash.displayP3Color",
            "        let lilacInk = isDark ? GlacierRawTokens.Dark.lilacInk.displayP3Color : GlacierRawTokens.Light.lilacInk.displayP3Color",
            "        let lilacMark = isDark ? GlacierRawTokens.Dark.lilacMark.displayP3Color : GlacierRawTokens.Light.lilacMark.displayP3Color",
            "        let lilacWash = isDark ? GlacierRawTokens.Dark.lilacWash.displayP3Color : GlacierRawTokens.Light.lilacWash.displayP3Color",
            "        let slateMark = isDark ? GlacierRawTokens.Dark.slateMark.displayP3Color : GlacierRawTokens.Light.slateMark.displayP3Color",
            "        let cvdGainMark = isDark ? GlacierRawTokens.Dark.cvdGainMark.displayP3Color : GlacierRawTokens.Light.cvdGainMark.displayP3Color",
            "        let cvdLossMark = isDark ? GlacierRawTokens.Dark.cvdLossMark.displayP3Color : GlacierRawTokens.Light.cvdLossMark.displayP3Color",
            "        let ringHairBase = isDark ? GlacierRawTokens.Dark.ringHair.displayP3Color : GlacierRawTokens.Light.ringHair.displayP3Color",
            "        let dotGridInk = isDark ? GlacierRawTokens.Dark.dotGridInk.displayP3Color : GlacierRawTokens.Light.dotGridInk.displayP3Color",
            "        let laneTintA = isDark ? GlacierRawTokens.Dark.laneTintA.displayP3Color : GlacierRawTokens.Light.laneTintA.displayP3Color",
            "        let laneTintB = isDark ? GlacierRawTokens.Dark.laneTintB.displayP3Color : GlacierRawTokens.Light.laneTintB.displayP3Color",
            "        let hclKeyword = isDark ? GlacierRawTokens.Dark.hclKeyword.displayP3Color : GlacierRawTokens.Light.hclKeyword.displayP3Color",
            "        let boostHair = isIncreasedContrast || isCvdPlus",
            "        return GlacierPalette(",
            "            canvas: canvas,",
            "            surface: surface,",
            "            raised: raised,",
            "            well: well,",
            "            ink: ink,",
            "            ink2: ink2,",
            "            ink3: boostHair ? ink2 : ink3Base,",
            "            lineHair: boostHair ? lineControl : lineHairBase,",
            "            lineControl: lineControl,",
            "            glacier: glacier,",
            "            glacierField: glacierField,",
            "            onGlacier: onGlacier,",
            "            signalCore: signalCore,",
            "            signalInk: signalInk,",
            "            signalWash: signalWash,",
            "            lagoonInk: lagoonInk,",
            "            lagoonMark: isCvdPlus ? cvdGainMark : lagoonMarkBase,",
            "            lagoonWash: lagoonWash,",
            "            emberInk: emberInk,",
            "            emberMark: isCvdPlus ? cvdLossMark : emberMarkBase,",
            "            emberWash: emberWash,",
            "            saffronInk: saffronInk,",
            "            saffronMark: saffronMark,",
            "            saffronWash: saffronWash,",
            "            garnetInk: garnetInk,",
            "            garnetMark: garnetMark,",
            "            garnetWash: garnetWash,",
            "            lilacInk: lilacInk,",
            "            lilacMark: lilacMark,",
            "            lilacWash: lilacWash,",
            "            slateMark: slateMark,",
            "            cvdGainMark: cvdGainMark,",
            "            cvdLossMark: cvdLossMark,",
            "            signalCoreP3Boost: signalCoreP3Boost,",
            "            action: isDark ? ink : glacier,",
            "            onAction: isDark ? canvas : onGlacier,",
            "            onGlacierField: onGlacier,",
            "            hclKeyword: hclKeyword,",
            "            accentSystem: isDark ? signalInk : glacier,",
            "            focusLineWash: signalWash,",
            "            ctaForeground: isDark ? canvas : onGlacier,",
            "            onSignal: isDark ? well : ink,",
            "            ringHair: isIncreasedContrast ? lineControl : ringHairBase,",
            "            dotGridInk: dotGridInk,",
            "            laneTintA: laneTintA,",
            "            laneTintB: laneTintB,",
            "            ttlFillRest: isCvdPlus ? ink : glacier,",
            "            ttlFillWarn: isCvdPlus ? ink : saffronMark,",
            "            ttlFillExpired: garnetMark,",
            "            cautionBorder: isCvdPlus ? saffronInk : saffronMark,",
            "            watchBezelGround: Color(.sRGB, red: 0.0, green: 0.0, blue: 0.0, opacity: 1.0),",
            "            appearance: appearance,",
            "            statusGlyphSizePt: isCvdPlus ? 20.0 : 16.0,",
            "            controlBorderPt: isIncreasedContrast ? 1.5 : 1.0,",
            "            forceCategoricalPatterns: isCvdPlus,",
            "            isCvdPlus: isCvdPlus,",
            "            isIncreasedContrast: isIncreasedContrast,",
            "            prefersOpaqueChrome: reduceTransparency || isIncreasedContrast || isCvdPlus",
            "        )",
            "    }",
            "",
            "    /// Convenience resolver bound directly to SwiftUI environment values.",
            "    public static func resolve(",
            "        colorScheme: ColorScheme,",
            "        contrast: ColorSchemeContrast = .standard,",
            "        differentiateWithoutColor: Bool = false,",
            "        reduceTransparency: Bool = false",
            "    ) -> GlacierPalette {",
            "        resolve(",
            "            appearance: colorScheme == .dark ? .dark : .light,",
            "            isIncreasedContrast: contrast == .increased,",
            "            isCvdPlus: differentiateWithoutColor,",
            "            reduceTransparency: reduceTransparency",
            "        )",
            "    }",
            "",
            "    public static let light = resolve(appearance: .light)",
            "    public static let dark = resolve(appearance: .dark)",
            "    public static let lightHighContrast = resolve(appearance: .light, isIncreasedContrast: true)",
            "    public static let darkHighContrast = resolve(appearance: .dark, isIncreasedContrast: true)",
            "    public static let lightCvdPlus = resolve(appearance: .light, isCvdPlus: true)",
            "    public static let darkCvdPlus = resolve(appearance: .dark, isCvdPlus: true)",
            "    public static let lightHighContrastCvdPlus = resolve(appearance: .light, isIncreasedContrast: true, isCvdPlus: true)",
            "    public static let darkHighContrastCvdPlus = resolve(appearance: .dark, isIncreasedContrast: true, isCvdPlus: true)",
            "}",
            "",
            "private struct GlacierPaletteEnvironmentKey: EnvironmentKey {",
            "    static let defaultValue: GlacierPalette = .light",
            "}",
            "",
            "public extension EnvironmentValues {",
            "    var glacierPalette: GlacierPalette {",
            "        get { self[GlacierPaletteEnvironmentKey.self] }",
            "        set { self[GlacierPaletteEnvironmentKey.self] = newValue }",
            "    }",
            "}",
            "",
            "/// Single-Glow Arbitration claimants ordered from highest to lowest priority.",
            "public enum GlacierGlowClaimant: Int, Sendable, Equatable, Hashable, Comparable, CaseIterable {",
            "    case armedSign = 0",
            "    case liveNode = 1",
            "    case nowMarker = 2",
            "    case activeSelection = 3",
            "",
            "    public static func < (lhs: GlacierGlowClaimant, rhs: GlacierGlowClaimant) -> Bool {",
            "        lhs.rawValue < rhs.rawValue",
            "    }",
            "}",
            "",
            "/// Grants at most one glowing element per viewport (`SPEC-16` section 3.3).",
            "public enum GlacierGlowArbitrator: Sendable {",
            "    public static func winner(among claimants: Set<GlacierGlowClaimant>) -> GlacierGlowClaimant? {",
            "        claimants.min()",
            "    }",
            "}",
            "",
            "/// Physics spring parameters from `SPEC-16` section 6.1.",
            "public struct GlacierSpringSpec: Sendable, Equatable, Hashable {",
            "    public let duration: Double",
            "    public let bounce: Double",
            "    public let response: Double",
            "    public let dampingFraction: Double",
            "    public let mass: Double",
            "    public let stiffness: Double",
            "    public let damping: Double",
            "    public let isRationed: Bool",
            "",
            "    @available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, *)",
            "    public var swiftUISpring: Spring {",
            "        Spring(duration: duration, bounce: bounce)",
            "    }",
            "",
            "    @available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, *)",
            "    public var animation: Animation {",
            "        .spring(swiftUISpring)",
            "    }",
            "}",
            "",
            "/// The Seal authored certificate ring timing (`SPEC-16` section 6.1).",
            "public struct GlacierSealSpec: Sendable, Equatable, Hashable {",
            "    public let drawDurationMs: Int",
            "    public let settleDelayMs: Int",
            "    public let settleFadeMs: Int",
            "    public let enterC1X: Double",
            "    public let enterC1Y: Double",
            "    public let enterC2X: Double",
            "    public let enterC2Y: Double",
            "    public let exitC1X: Double",
            "    public let exitC1Y: Double",
            "    public let exitC2X: Double",
            "    public let exitC2Y: Double",
            "",
            "    public var drawDurationSeconds: Double { Double(drawDurationMs) / 1000.0 }",
            "    public var settleDelaySeconds: Double { Double(settleDelayMs) / 1000.0 }",
            "    public var settleFadeSeconds: Double { Double(settleFadeMs) / 1000.0 }",
            "}",
            "",
            "/// Canonical motion token values.",
            "public enum GlacierMotionSpec: Sendable {",
        ]
    )
    for sname in ("snappy", "smooth", "bouncy"):
        sp = springs[sname]
        rationed = "true" if sp["rationed"] else "false"
        lines.append(
            f"    public static let {sname} = GlacierSpringSpec("
            f"duration: {sp['duration_s']:.2f}, bounce: {sp['bounce']:.2f}, "
            f"response: {sp['response']:.2f}, dampingFraction: {sp['damping_fraction']:.2f}, "
            f"mass: {sp['mass']:.1f}, stiffness: {sp['stiffness']:.1f}, "
            f"damping: {sp['damping']:.1f}, isRationed: {rationed})"
        )
    be = seal["bezier_enter"]
    bx = seal["bezier_exit"]
    lines.extend(
        [
            "    public static let seal = GlacierSealSpec(",
            f"        drawDurationMs: {seal['draw_ms']}, settleDelayMs: {seal['settle_delay_ms']}, settleFadeMs: {seal['settle_fade_ms']},",
            f"        enterC1X: {be[0]:.2f}, enterC1Y: {be[1]:.2f}, enterC2X: {be[2]:.2f}, enterC2Y: {be[3]:.2f},",
            f"        exitC1X: {bx[0]:.2f}, exitC1Y: {bx[1]:.2f}, exitC2X: {bx[2]:.2f}, exitC2Y: {bx[3]:.2f}",
            "    )",
            f"    public static let reducedMotionFadeMs: Int = {doc['motion']['reduced_motion_fade_ms']}",
            "    public static let reducedMotionFadeSeconds: Double = 0.12",
            f"    public static let quickDurationMs: Int = {doc['motion']['timings_ms']['quick']}",
            f"    public static let baseDurationMs: Int = {doc['motion']['timings_ms']['base']}",
            f"    public static let shimmerDelayMs: Int = {doc['motion']['timings_ms']['shimmer_delay']}",
            f"    public static let latchSealDrawMs: Int = {doc['motion']['timings_ms']['latch_seal_draw']}",
            f"    public static let holdToArmMs: Int = {doc['motion']['timings_ms']['hold_to_arm']}",
            f"    public static let stillWaterSettleMs: Int = {doc['motion']['timings_ms']['still_water_settle']}",
            f"    public static let stillWaterIdleFadeMs: Int = {doc['motion']['timings_ms']['still_water_idle_fade']}",
            f"    public static let numericRollMinIntervalMs: Int = {doc['motion']['timings_ms']['numeric_roll_min_interval']}",
            f"    public static let hapticTickMinIntervalMs: Int = {doc['motion']['timings_ms']['haptic_tick_min_interval']}",
            f"    public static let liveCellFlashMs: Int = {doc['motion']['timings_ms']['live_cell_flash']}",
            f"    public static let liveCellFlashCooldownMs: Int = {doc['motion']['timings_ms']['live_cell_flash_cooldown']}",
            f"    public static let marchCycleMs: Int = {doc['motion']['timings_ms']['march_cycle']}",
            f"    public static let frameBudget120HzMs: Double = {doc['motion']['frame_budgets_ms']['promotion_120hz']:.2f}",
            f"    public static let frameBudget60HzMs: Double = {doc['motion']['frame_budgets_ms']['standard_60hz']:.2f}",
            "}",
            "",
            "/// Semantic haptic vocabulary (`SPEC-16` section 6.3).",
            "public enum GlacierHapticToken: String, Sendable, Equatable, Hashable, CaseIterable {",
        ]
    )
    for h_name in EXPECTED_HAPTICS:
        lines.append(f'    case {to_camel(h_name)} = "{h_name}"')
    lines.extend(
        [
            "}",
            "",
            "/// Two-Layer material boundary constants (`SPEC-16` section 3).",
            "public enum GlacierMaterialLayer: String, Sendable, Equatable, Hashable, CaseIterable {",
            '    case functionalChrome = "layer_a_functional_chrome"',
            '    case editorialData = "layer_b_editorial_data"',
            "}",
            "",
            "public enum GlacierMaterialSpec: Sendable {",
            "    /// Fixed 8% warm cream tint removed per Fable 5.2 / SPEC-16 (let canvas refract naturally).",
            "    public static let macosCanvasWarmthTintAlpha: Double = 0.0",
            "    public static let linuxBlurSigmaPx: Double = 14.0",
            "    public static let linuxCanvasAlpha: Double = 0.88",
            "    public static let editorialDataOpacity: Double = 1.0",
            "    public static let opaqueCollapseControlBorderPt: CGFloat = 1.5",
            "    public static let focusRingWidthPt: CGFloat = 2.0",
            "    public static let focusRingOffsetPt: CGFloat = 3.0",
            "}",
            "",
            "/// Spacing ladder (pt).",
            "public enum GlacierSpacing: Sendable {",
        ]
    )
    for key in (
        "unit",
        "xs",
        "sm",
        "md",
        "lg",
        "xl",
        "section",
        "section_lg",
        "hairline_px",
        "hairline_retina_pt",
        "hazard_band_pt",
        "ttl_track_height_pt",
        "mobile_export_bar_min_pt",
        "sidebar_min_pt",
        "sidebar_max_pt",
        "inspector_min_pt",
        "inspector_max_pt",
        "menubar_width_pt",
    ):
        val = float(spacing[key])
        lines.append(f"    public static let {to_camel(key)}: CGFloat = {val:g}")
    lines.extend(
        [
            "}",
            "",
            "/// Corner radius ladder (pt).",
            "public enum GlacierRadius: Sendable {",
        ]
    )
    for key in ("sheet", "chip", "badge", "input", "web_card", "card", "watch_card", "panel", "pill"):
        val = float(radius[key])
        lines.append(f"    public static let {to_camel(key)}: CGFloat = {val:g}")
    lines.extend(
        [
            "}",
            "",
            "/// Platform minimum touch target floors (`SPEC-16` section 7.2).",
            "public enum GlacierTouchTargets: Sendable {",
            f"    public static let iosPt: CGFloat = {float(tt['ios_pt']):g}",
            f"    public static let ipadosPt: CGFloat = {float(tt['ipados_pt']):g}",
            f"    public static let watchosPt: CGFloat = {float(tt['watchos_pt']):g}",
            f"    public static let androidDp: CGFloat = {float(tt['android_dp']):g}",
            f"    public static let desktopPx: CGFloat = {float(tt['desktop_px']):g}",
            f"    public static let desktopRecommendedPt: CGFloat = {float(tt['desktop_recommended_pt']):g}",
            f"    public static let primaryCtaMobilePt: CGFloat = {float(tt['mobile_primary_cta_pt']):g}",
            f"    public static let primaryCtaDesktopPx: CGFloat = {float(tt['desktop_primary_cta_px']):g}",
            "}",
            "",
            "/// Typography voice identifiers and role metrics (`SPEC-16` section 4).",
            "public struct GlacierTypeRoleSpec: Sendable, Equatable, Hashable {",
            "    public let id: String",
            "    public let voice: String",
            "    public let macosSizePt: CGFloat",
            "    public let macosLineHeightPt: CGFloat",
            "    public let iosSizePt: CGFloat",
            "    public let iosLineHeightPt: CGFloat",
            "    public let iosAx3SizePt: CGFloat",
            "    public let iosAx3LineHeightPt: CGFloat",
            "    public let iosAx5SizePt: CGFloat",
            "    public let iosAx5LineHeightPt: CGFloat",
            "    public let watchosSizePt: CGFloat",
            "    public let watchosLineHeightPt: CGFloat",
            "    public let weight: Int",
            "    public let trackingEm: CGFloat",
            "    public let tabularNums: Bool",
            "    public let escalateToNewYorkAtAx3: Bool",
            "}",
            "",
            "public enum GlacierTypographySpec: Sendable {",
            '    public static let displayFontFamily: String = "Instrument Serif"',
            '    public static let displayAx3FallbackFamily: String = "New York"',
            '    public static let sansFontFamily: String = "SF Pro"',
            '    public static let watchSansFontFamily: String = "SF Compact"',
            '    public static let monoFontFamily: String = "SF Mono"',
            '    public static let numericFeatures: String = "tnum, lnum"',
            "    public static let maxProseMeasureCh: Int = 68",
        ]
    )
    for role in doc["typography"]["roles"]:
        tnum = "true" if role["tabular_nums"] else "false"
        esc = "true" if role["escalate_to_new_york_at_ax3"] else "false"
        lines.append(
            f'    public static let {to_camel(role["key"])} = GlacierTypeRoleSpec('
            f'id: "{role["id"]}", voice: "{role["voice"]}", '
            f'macosSizePt: {role["macos_pt"][0]:g}, macosLineHeightPt: {role["macos_pt"][1]:g}, '
            f'iosSizePt: {role["ios_default_pt"][0]:g}, iosLineHeightPt: {role["ios_default_pt"][1]:g}, '
            f'iosAx3SizePt: {role["ios_ax3_pt"][0]:g}, iosAx3LineHeightPt: {role["ios_ax3_pt"][1]:g}, '
            f'iosAx5SizePt: {role["ios_ax5_pt"][0]:g}, iosAx5LineHeightPt: {role["ios_ax5_pt"][1]:g}, '
            f'watchosSizePt: {role["watchos_pt"][0]:g}, watchosLineHeightPt: {role["watchos_pt"][1]:g}, '
            f'weight: {role["weight"]}, trackingEm: {role["tracking_em"]:g}, '
            f'tabularNums: {tnum}, escalateToNewYorkAtAx3: {esc})'
        )
    lines.extend(
        [
            "}",
            "",
            "/// Dynamic Type scaling steps (`xSmall` through `AX5`).",
            "public enum GlacierDynamicTypeCategory: String, Sendable, Equatable, Hashable, CaseIterable {",
        ]
    )
    for dt in doc["typography"]["dynamic_type_scale"]:
        cname = dt["category"]
        case_id = cname.lower() if cname.startswith("AX") else cname[0].lower() + cname[1:]
        lines.append(f'    case {case_id} = "{cname}"')
    lines.extend(
        [
            "",
            "    public var scaleFactor: CGFloat {",
            "        switch self {",
        ]
    )
    for dt in doc["typography"]["dynamic_type_scale"]:
        cname = dt["category"]
        case_id = cname.lower() if cname.startswith("AX") else cname[0].lower() + cname[1:]
        lines.append(f"        case .{case_id}: return {dt['scale']:.4f}")
    lines.extend(
        [
            "        }",
            "    }",
            "",
            "    public var usesNewYorkDisplayFallback: Bool {",
            "        switch self {",
            "        case .ax3, .ax4, .ax5: return true",
            "        default: return false",
            "        }",
            "    }",
            "",
            "    public var stacksLabelValueRows: Bool {",
            "        switch self {",
            "        case .ax1, .ax2, .ax3, .ax4, .ax5: return true",
            "        default: return false",
            "        }",
            "    }",
            "}",
            "",
            "/// All 16 canonical custom SF Symbol status templates plus the brand mark (`SPEC-16` section 5.1).",
            "public enum GlacierSymbolName: String, Sendable, Equatable, Hashable, CaseIterable {",
        ]
    )
    for sym in status_syms:
        lines.append(f'    case {to_camel(sym["state"])} = "{sym["symbol_name"]}"')
    lines.append(f'    case {to_camel(brand_sym["state"])} = "{brand_sym["symbol_name"]}"')
    lines.extend(
        [
            "",
            "    public static let statusSymbols: [GlacierSymbolName] = [",
        ]
    )
    for sym in status_syms:
        lines.append(f"        .{to_camel(sym['state'])},")
    lines.extend(
        [
            "    ]",
            "",
            "    public var isAuthorityRestrictedGarnet: Bool {",
            "        self == .critical",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def render_apple(doc: dict[str, Any]) -> dict[str, str]:
    files = render_apple_xcassets(doc)
    files["GlacierTokens.generated.swift"] = render_apple_swift(doc)
    return files


# ---------------------------------------------------------------------------
# Desktop Rust codegen: glacier_theme.rs (zero unsafe, zero dyn, zero as, rustfmt-clean)
# ---------------------------------------------------------------------------


def render_desktop_rust(doc: dict[str, Any]) -> str:
    sha = doc["source_sha256"]
    light = doc["color"]["light"]
    dark = doc["color"]["dark"]
    ring = doc["color"]["derived_aliases"]["ring-hair"]
    ambient = doc["color"]["derived_aliases"]["ambient_tints"]
    aliases = doc["color"]["derived_aliases"]
    hcl_kw = aliases["hcl-keyword"]
    springs = doc["motion"]["springs"]
    seal = doc["motion"]["seal"]
    spacing = doc["spacing_pt"]
    radius = doc["radius_pt"]
    tt = doc["touch_targets"]
    status_syms = doc["symbols"]["status"]
    brand_sym = doc["symbols"]["brand"]

    def token_expr(name: str, entry: dict[str, Any], use_p3_boost: bool = False) -> str:
        u8 = entry["srgb_u8"]
        sf = entry["srgb_float"]
        p3 = entry["display_p3_boost"] if (use_p3_boost and "display_p3_boost" in entry) else entry["display_p3"]
        hsla = entry["gpui_hsla"]
        ok = entry["oklch_p3_boost"] if (use_p3_boost and "oklch_p3_boost" in entry) else entry["oklch"]
        alpha = entry["alpha"]
        a_u8 = round(alpha * 255)
        return (
            "ColorToken {\n"
            f'            name: "{name}",\n'
            f'            hex: "{entry["srgb_hex"]}",\n'
            f'            argb_u32: {fmt_rust_u32_hex(entry["argb_u32"])},\n'
            f"            srgb_u8: SrgbU8::new({u8[0]}, {u8[1]}, {u8[2]}, {a_u8}),\n"
            f"            rgba: Rgba::new({fmt_f(sf[0])}, {fmt_f(sf[1])}, {fmt_f(sf[2])}, {fmt_f(alpha)}),\n"
            f"            display_p3: DisplayP3::new({fmt_f(p3[0])}, {fmt_f(p3[1])}, {fmt_f(p3[2])}, {fmt_f(alpha)}),\n"
            f"            hsla: Hsla::new({fmt_f(hsla[0])}, {fmt_f(hsla[1])}, {fmt_f(hsla[2])}, {fmt_f(hsla[3])}),\n"
            f"            oklch: Oklch::new({fmt_f(ok[0])}, {fmt_f(ok[1])}, {ok[2]:.2f}, {fmt_f(alpha)}),\n"
            "        }"
        )

    lines: list[str] = [
        "//! GENERATED FILE - DO NOT EDIT BY HAND.",
        "//!",
        "//! Source: `design-tokens/tokens.native.json` (schema `1.0.0`) <- `apps/web/src/styles/tokens.css`.",
        f"//! Source SHA-256: `{sha}`.",
        "//! Generator: `scripts/native-tokens/generate-native-tokens.py`.",
        "//! Spec: `docs/specs/16-native-apple-glacier-design-system.md` (`SPEC-16`).",
        "//!",
        "//! Zero `unsafe`, zero `dyn`, zero runtime float conversions, and zero `as` casts.",
        "//! Works directly with GPUI (`gpui::hsla(c.h, c.s, c.l, c.a)`) or Iced (`rgba` / `srgb_u8`).",
        "",
        "#![forbid(unsafe_code)]",
        "",
        "/// Canonical token schema version.",
        f'pub const SCHEMA_VERSION: &str = "{doc["schema_version"]}";',
        "/// Canonical CSS palette source path relative to workspace root.",
        f'pub const SOURCE_PALETTE: &str = "{doc["source_palette"]}";',
        "/// Exact SHA-256 digest of `apps/web/src/styles/tokens.css` verified at generation time.",
        f'pub const SOURCE_SHA256: &str = "{sha}";',
        "/// Total verified `sRGB` in-gamut tokens (`33` Light + `33` Dark).",
        "pub const IN_GAMUT_TOKEN_COUNT: usize = 66;",
        "/// Verified semantic tokens per color scheme.",
        "pub const TOKENS_PER_SCHEME: usize = 33;",
        "/// Maximum simultaneous glowing elements permitted per viewport.",
        "pub const MAX_GLOW_CLAIMANTS_PER_VIEWPORT: usize = 1;",
        "/// Certificate TTL threshold (seconds) where the meter transitions to Saffron warning.",
        "pub const SAFFRON_TTL_WARNING_THRESHOLD_S: u64 = 20;",
        "/// Certificate TTL threshold (seconds) where the meter transitions to Garnet expired.",
        "pub const GARNET_TTL_EXPIRED_S: u64 = 0;",
        "",
        "/// Normalized HSLA color compatible with `gpui::Hsla` (`h`, `s`, `l`, `a` in `0.0..=1.0`).",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub struct Hsla {",
        "    /// Normalized hue in `0.0..=1.0`.",
        "    pub h: f32,",
        "    /// Normalized saturation in `0.0..=1.0`.",
        "    pub s: f32,",
        "    /// Normalized lightness in `0.0..=1.0`.",
        "    pub l: f32,",
        "    /// Opacity in `0.0..=1.0`.",
        "    pub a: f32,",
        "}",
        "",
        "impl Hsla {",
        "    /// Constructs a normalized `Hsla` color.",
        "    pub const fn new(h: f32, s: f32, l: f32, a: f32) -> Self {",
        "        Self { h, s, l, a }",
        "    }",
        "",
        "    /// Returns `(h, s, l, a)` components.",
        "    pub const fn to_tuple(self) -> (f32, f32, f32, f32) {",
        "        (self.h, self.s, self.l, self.a)",
        "    }",
        "}",
        "",
        "/// Normalized companded `sRGB` RGBA color (`0.0..=1.0`).",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub struct Rgba {",
        "    /// Red channel in `0.0..=1.0`.",
        "    pub r: f32,",
        "    /// Green channel in `0.0..=1.0`.",
        "    pub g: f32,",
        "    /// Blue channel in `0.0..=1.0`.",
        "    pub b: f32,",
        "    /// Opacity in `0.0..=1.0`.",
        "    pub a: f32,",
        "}",
        "",
        "impl Rgba {",
        "    /// Constructs a normalized `Rgba` color.",
        "    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {",
        "        Self { r, g, b, a }",
        "    }",
        "",
        "    /// Returns `[r, g, b, a]` components.",
        "    pub const fn to_array(self) -> [f32; 4] {",
        "        [self.r, self.g, self.b, self.a]",
        "    }",
        "}",
        "",
        "/// 8-bit `sRGB` RGBA color bytes.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "pub struct SrgbU8 {",
        "    /// Red channel (`0..=255`).",
        "    pub r: u8,",
        "    /// Green channel (`0..=255`).",
        "    pub g: u8,",
        "    /// Blue channel (`0..=255`).",
        "    pub b: u8,",
        "    /// Alpha channel (`0..=255`).",
        "    pub a: u8,",
        "}",
        "",
        "impl SrgbU8 {",
        "    /// Constructs an 8-bit `SrgbU8` value.",
        "    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {",
        "        Self { r, g, b, a }",
        "    }",
        "",
        "    /// Returns `[r, g, b, a]` bytes suitable for PNG rasterizers.",
        "    pub const fn to_rgba_bytes(self) -> [u8; 4] {",
        "        [self.r, self.g, self.b, self.a]",
        "    }",
        "}",
        "",
        "/// Wide-gamut Display P3 color (`0.0..=1.0`).",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub struct DisplayP3 {",
        "    /// Red channel in Display P3.",
        "    pub r: f32,",
        "    /// Green channel in Display P3.",
        "    pub g: f32,",
        "    /// Blue channel in Display P3.",
        "    pub b: f32,",
        "    /// Opacity in `0.0..=1.0`.",
        "    pub a: f32,",
        "}",
        "",
        "impl DisplayP3 {",
        "    /// Constructs a `DisplayP3` color.",
        "    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {",
        "        Self { r, g, b, a }",
        "    }",
        "}",
        "",
        "/// OKLCH perceptual color coordinate.",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub struct Oklch {",
        "    /// Perceptual lightness `L` (`0.0..=1.0`).",
        "    pub l: f32,",
        "    /// Chroma `C`.",
        "    pub c: f32,",
        "    /// Hue angle in degrees (`0.0..360.0`).",
        "    pub h: f32,",
        "    /// Opacity in `0.0..=1.0`.",
        "    pub a: f32,",
        "}",
        "",
        "impl Oklch {",
        "    /// Constructs an `Oklch` coordinate.",
        "    pub const fn new(l: f32, c: f32, h: f32, a: f32) -> Self {",
        "        Self { l, c, h, a }",
        "    }",
        "}",
        "",
        "/// Complete pre-verified color token across all color spaces.",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub struct ColorToken {",
        "    /// Canonical kebab-case token name (matches `tokens.css` without `--`).",
        "    pub name: &'static str,",
        "    /// Lowercase `#rrggbb` `sRGB` hex string.",
        "    pub hex: &'static str,",
        "    /// Packed `0xAARRGGBB` integer.",
        "    pub argb_u32: u32,",
        "    /// Exact 8-bit `sRGB` RGBA tuple.",
        "    pub srgb_u8: SrgbU8,",
        "    /// Normalized `sRGB` RGBA floats.",
        "    pub rgba: Rgba,",
        "    /// Companded Display P3 floats.",
        "    pub display_p3: DisplayP3,",
        "    /// Normalized HSLA for `gpui::Hsla`.",
        "    pub hsla: Hsla,",
        "    /// Source OKLCH perceptual coordinate.",
        "    pub oklch: Oklch,",
        "}",
        "",
        "/// Appearance family (`Light` or `Dark`).",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "#[non_exhaustive]",
        "pub enum GlacierAppearance {",
        "    /// Sunlit Cream Parchment & Velvet Dusk Plum.",
        "    Light,",
        "    /// Velvet Obsidian-Plum Night & Cherenkov Signal.",
        "    Dark,",
        "}",
        "",
        "/// Contrast accessibility mode.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "#[non_exhaustive]",
        "pub enum ContrastPreference {",
        "    /// Default contrast.",
        "    Standard,",
        "    /// Increased contrast (`ink-3 -> ink-2`, `line-hair -> line-control`, opaque chrome).",
        "    More,",
        "}",
        "",
        "/// Color-vision deficiency mode.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "#[non_exhaustive]",
        "pub enum CvdPreference {",
        "    /// Standard Machado-2009 verified palette.",
        "    Off,",
        "    /// `CVD+` high-lightness-separation marks + mandatory categorical patterns.",
        "    Plus,",
        "}",
        "",
        "/// Translucency accessibility setting.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "#[non_exhaustive]",
        "pub enum TransparencyPreference {",
        "    /// Allow Layer A functional chrome translucency when compositor supports it.",
        "    Allow,",
        "    /// Collapse all Layer A chrome to opaque `surface` / `well`.",
        "    Reduce,",
        "}",
        "",
        "/// Configuration struct used to resolve a [`GlacierTheme`] or [`GlacierPalette`].",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
        "pub struct ThemeConfig {",
        "    /// Base appearance (`Light` or `Dark`).",
        "    pub appearance: GlacierAppearance,",
        "    /// Contrast preference.",
        "    pub contrast: ContrastPreference,",
        "    /// `CVD+` preference.",
        "    pub cvd: CvdPreference,",
        "    /// Reduce-transparency preference.",
        "    pub transparency: TransparencyPreference,",
        "}",
        "",
        "impl ThemeConfig {",
        "    /// Standard Light configuration.",
        "    pub const LIGHT: Self = Self {",
        "        appearance: GlacierAppearance::Light,",
        "        contrast: ContrastPreference::Standard,",
        "        cvd: CvdPreference::Off,",
        "        transparency: TransparencyPreference::Allow,",
        "    };",
        "",
        "    /// Standard Dark configuration.",
        "    pub const DARK: Self = Self {",
        "        appearance: GlacierAppearance::Dark,",
        "        contrast: ContrastPreference::Standard,",
        "        cvd: CvdPreference::Off,",
        "        transparency: TransparencyPreference::Allow,",
        "    };",
        "",
        "    /// High-contrast Light configuration.",
        "    pub const HIGH_CONTRAST_LIGHT: Self = Self {",
        "        appearance: GlacierAppearance::Light,",
        "        contrast: ContrastPreference::More,",
        "        cvd: CvdPreference::Off,",
        "        transparency: TransparencyPreference::Reduce,",
        "    };",
        "",
        "    /// High-contrast Dark configuration.",
        "    pub const HIGH_CONTRAST_DARK: Self = Self {",
        "        appearance: GlacierAppearance::Dark,",
        "        contrast: ContrastPreference::More,",
        "        cvd: CvdPreference::Off,",
        "        transparency: TransparencyPreference::Reduce,",
        "    };",
        "",
        "    /// `CVD+` Light configuration.",
        "    pub const CVD_PLUS_LIGHT: Self = Self {",
        "        appearance: GlacierAppearance::Light,",
        "        contrast: ContrastPreference::Standard,",
        "        cvd: CvdPreference::Plus,",
        "        transparency: TransparencyPreference::Reduce,",
        "    };",
        "",
        "    /// `CVD+` Dark configuration.",
        "    pub const CVD_PLUS_DARK: Self = Self {",
        "        appearance: GlacierAppearance::Dark,",
        "        contrast: ContrastPreference::Standard,",
        "        cvd: CvdPreference::Plus,",
        "        transparency: TransparencyPreference::Reduce,",
        "    };",
        "}",
        "",
        "/// Closed priority enum for Single-Glow Arbitration (`SPEC-16` section 3.3).",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]",
        "#[non_exhaustive]",
        "pub enum GlowClaimant {",
        "    /// Highest priority: armed primary sign/export CTA.",
        "    ArmedSign = 0,",
        "    /// Active live execution node.",
        "    LiveNode = 1,",
        "    /// History timeline now marker.",
        "    NowMarker = 2,",
        "    /// Lowest priority: active row/node selection.",
        "    ActiveSelection = 3,",
        "}",
        "",
        "impl GlowClaimant {",
        "    /// Returns numeric priority rank (`0` is highest).",
        "    pub const fn priority_rank(self) -> u8 {",
        "        match self {",
        "            Self::ArmedSign => 0,",
        "            Self::LiveNode => 1,",
        "            Self::NowMarker => 2,",
        "            Self::ActiveSelection => 3,",
        "        }",
        "    }",
        "}",
        "",
        "/// Deterministic zero-allocation Single-Glow Arbitrator.",
        "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]",
        "pub struct GlowArbitrator {",
        "    winner: Option<GlowClaimant>,",
        "}",
        "",
        "impl GlowArbitrator {",
        "    /// Creates an empty arbitrator for one viewport frame.",
        "    pub const fn new() -> Self {",
        "        Self { winner: None }",
        "    }",
        "",
        "    /// Registers a claimant; keeps the highest-priority claimant only.",
        "    pub const fn register(&mut self, claimant: GlowClaimant) {",
        "        match self.winner {",
        "            None => self.winner = Some(claimant),",
        "            Some(current) => {",
        "                if claimant.priority_rank() < current.priority_rank() {",
        "                    self.winner = Some(claimant);",
        "                }",
        "            }",
        "        }",
        "    }",
        "",
        "    /// Returns the single claimant permitted to draw a glow halo.",
        "    pub const fn winner(self) -> Option<GlowClaimant> {",
        "        self.winner",
        "    }",
        "}",
        "",
        "/// Analytic spring specification (`SPEC-16` section 6.1).",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub struct SpringSpec {",
        "    /// Perceptual duration in seconds.",
        "    pub duration_s: f32,",
        "    /// `SwiftUI` bounce factor.",
        "    pub bounce: f32,",
        "    /// Spring response in seconds.",
        "    pub response: f32,",
        "    /// Damping ratio (`zeta`).",
        "    pub damping_fraction: f32,",
        "    /// Mass (`m`).",
        "    pub mass: f32,",
        "    /// Stiffness (`k`).",
        "    pub stiffness: f32,",
        "    /// Damping coefficient (`c`).",
        "    pub damping: f32,",
        "    /// Whether this spring is rationed off monetary tables and Hazard Slabs.",
        "    pub rationed: bool,",
        "}",
        "",
        "impl SpringSpec {",
    ]

    for sname in ("snappy", "smooth", "bouncy"):
        sp = springs[sname]
        rat = "true" if sp["rationed"] else "false"
        lines.extend(
            [
                f"    /// Canonical `motion.{sname}` spring (`SPEC-16` section 6.1).",
                f"    pub const fn {sname}() -> Self {{",
                "        Self {",
                f"            duration_s: {sp['duration_s']:.2f},",
                f"            bounce: {sp['bounce']:.2f},",
                f"            response: {sp['response']:.2f},",
                f"            damping_fraction: {sp['damping_fraction']:.2f},",
                f"            mass: {sp['mass']:.1f},",
                f"            stiffness: {sp['stiffness']:.1f},",
                f"            damping: {sp['damping']:.1f},",
                f"            rationed: {rat},",
                "        }",
                "    }",
                "",
            ]
        )
    # Trim trailing blank line before closing brace.
    lines.pop()
    be = seal["bezier_enter"]
    bx = seal["bezier_exit"]
    lines.extend(
        [
            "}",
            "",
            "/// The Seal authored certificate ring timing (`SPEC-16` section 6.1).",
            "#[derive(Clone, Copy, Debug, PartialEq)]",
            "pub struct SealCurve {",
            "    /// Clockwise draw duration in milliseconds (`480`).",
            "    pub draw_ms: u32,",
            "    /// Hold delay before settle fade in milliseconds (`1400`).",
            "    pub settle_delay_ms: u32,",
            "    /// Settle fade duration in milliseconds (`640`).",
            "    pub settle_fade_ms: u32,",
            "    /// Enter cubic-bezier control points `[x1, y1, x2, y2]`.",
            "    pub bezier_enter: [f32; 4],",
            "    /// Exit cubic-bezier control points `[x1, y1, x2, y2]`.",
            "    pub bezier_exit: [f32; 4],",
            "}",
            "",
            "impl SealCurve {",
            "    /// Canonical `480ms` Seal ring draw specification.",
            "    pub const fn draw_480ms() -> Self {",
            "        Self {",
            f"            draw_ms: {seal['draw_ms']},",
            f"            settle_delay_ms: {seal['settle_delay_ms']},",
            f"            settle_fade_ms: {seal['settle_fade_ms']},",
            f"            bezier_enter: [{be[0]:.2f}, {be[1]:.2f}, {be[2]:.2f}, {be[3]:.2f}],",
            f"            bezier_exit: [{bx[0]:.2f}, {bx[1]:.2f}, {bx[2]:.2f}, {bx[3]:.2f}],",
            "        }",
            "    }",
            "}",
            "",
            "/// Reduced-motion crossfade duration in milliseconds (`SPEC-16` section 6.1).",
            f"pub const REDUCED_MOTION_FADE_MS: u32 = {doc['motion']['reduced_motion_fade_ms']};",
            "/// Live marching-edge animation cycle in milliseconds.",
            f"pub const MARCH_CYCLE_MS: u32 = {doc['motion']['timings_ms']['march_cycle']};",
            "/// Shimmer anti-flash reveal delay in milliseconds (`SPEC-16` section 6).",
            f"pub const SHIMMER_DELAY_MS: u32 = {doc['motion']['timings_ms']['shimmer_delay']};",
            "/// The Latch clockwise Seal ring draw duration in milliseconds (`SPEC-16` section 6.4).",
            f"pub const LATCH_SEAL_DRAW_MS: u32 = {doc['motion']['timings_ms']['latch_seal_draw']};",
            "/// Hold-to-Arm confirmation hold duration in milliseconds (`SPEC-16` section 6.4).",
            f"pub const HOLD_TO_ARM_MS: u32 = {doc['motion']['timings_ms']['hold_to_arm']};",
            "/// Still Water post-release settle delay in milliseconds (`SPEC-16` section 6.4).",
            f"pub const STILL_WATER_SETTLE_MS: u32 = {doc['motion']['timings_ms']['still_water_settle']};",
            "/// Still Water idle ambient motion fade threshold in milliseconds.",
            f"pub const STILL_WATER_IDLE_FADE_MS: u32 = {doc['motion']['timings_ms']['still_water_idle_fade']};",
            "/// Minimum update interval in milliseconds for numeric rolling transitions.",
            f"pub const NUMERIC_ROLL_MIN_INTERVAL_MS: u32 = {doc['motion']['timings_ms']['numeric_roll_min_interval']};",
            "/// Minimum interval in milliseconds between throttled `haptic.tick` cues.",
            f"pub const HAPTIC_TICK_MIN_INTERVAL_MS: u32 = {doc['motion']['timings_ms']['haptic_tick_min_interval']};",
            "/// OpenType features enabled on all financial UI numbers.",
            'pub const NUMERIC_FONT_FEATURES: [&str; 2] = ["tnum", "lnum"];',
            "/// OpenType stylistic alternates matching `tokens.css`.",
            'pub const EDITORIAL_FONT_FEATURES: [&str; 4] = ["cv02", "cv03", "cv04", "cv11"];',
            "",
            "/// Two-Layer material boundary constants (`SPEC-16` section 3).",
            "#[derive(Clone, Copy, Debug, PartialEq)]",
            "pub struct MaterialTokens {",
            "    /// Linux Wayland `ext-background-effect-v1` blur radius in pixels.",
            "    pub linux_blur_sigma_px: f32,",
            "    /// Linux translucent chrome `canvas` opacity when blur is active.",
            "    pub linux_canvas_alpha: f32,",
            "    /// Windows 11 main window DWM backdrop (`Mica Alt`).",
            "    pub windows_main_backdrop: &'static str,",
            "    /// Windows 11 transient overlay backdrop (`Acrylic`).",
            "    pub windows_overlay_backdrop: &'static str,",
            "    /// Whether Layer A chrome has collapsed to opaque `surface` / `well`.",
            "    pub opaque_chrome: bool,",
            "    /// Active border width in pixels (`1.5` under increased contrast).",
            "    pub control_border_px: f32,",
            "    /// Focus ring width in pixels (`2.0`).",
            "    pub focus_ring_px: f32,",
            "    /// Focus ring offset in pixels (`3.0`).",
            "    pub focus_ring_offset_px: f32,",
            "}",
            "",
            "/// Spacing constants (`pt` / logical `px`).",
            "pub mod spacing {",
        ]
    )
    for key in (
        "unit",
        "xs",
        "sm",
        "md",
        "lg",
        "xl",
        "section",
        "section_lg",
        "hazard_band_pt",
        "ttl_track_height_pt",
        "sidebar_min_pt",
        "sidebar_max_pt",
        "inspector_min_pt",
        "inspector_max_pt",
        "menubar_width_pt",
    ):
        val = float(spacing[key])
        lines.append(f"    /// Spacing token `{key}`.")
        lines.append(f"    pub const {key.upper()}: f32 = {val:.1f};")
    lines.extend(
        [
            "}",
            "",
            "/// Corner radius constants (`pt` / logical `px`).",
            "pub mod radius {",
        ]
    )
    for key in ("sheet", "chip", "badge", "input", "web_card", "card", "watch_card", "panel", "pill"):
        val = float(radius[key])
        lines.append(f"    /// Corner radius token `{key}`.")
        lines.append(f"    pub const {key.upper()}: f32 = {val:.1f};")
    lines.extend(
        [
            "}",
            "",
            "/// Platform minimum touch-target constants (`SPEC-16` section 7.2).",
            "pub mod touch_targets {",
            "    /// `iOS` / `iPadOS` minimum hit target (`pt`).",
            f"    pub const IOS_PT: f32 = {float(tt['ios_pt']):.1f};",
            "    /// `watchOS` minimum hit target (`pt`).",
            f"    pub const WATCHOS_PT: f32 = {float(tt['watchos_pt']):.1f};",
            "    /// Android minimum hit target (`dp`).",
            f"    pub const ANDROID_DP: f32 = {float(tt['android_dp']):.1f};",
            "    /// Desktop WCAG 2.5.8 floor (`px`).",
            f"    pub const DESKTOP_PX: f32 = {float(tt['desktop_px']):.1f};",
            "    /// Desktop recommended control height (`px`).",
            f"    pub const DESKTOP_RECOMMENDED_PX: f32 = {float(tt['desktop_recommended_pt']):.1f};",
            "    /// Desktop dense table row height (`px`).",
            f"    pub const DESKTOP_DENSE_ROW_PX: f32 = {float(tt['desktop_dense_row_px']):.1f};",
            "    /// Desktop primary CTA height (`px`).",
            f"    pub const DESKTOP_PRIMARY_CTA_PX: f32 = {float(tt['desktop_primary_cta_px']):.1f};",
            "}",
            "",
            "/// Semantic haptic vocabulary (`SPEC-16` section 6.3).",
            "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
            "#[non_exhaustive]",
            "pub enum GlacierHaptic {",
        ]
    )
    for h_name in EXPECTED_HAPTICS:
        lines.append(f"    /// Haptic cue `haptic.{h_name}`.")
        lines.append(f"    {to_pascal(h_name)},")
    lines.extend(
        [
            "}",
            "",
            "impl GlacierHaptic {",
            "    /// Returns the canonical string identifier.",
            "    pub const fn as_str(self) -> &'static str {",
            "        match self {",
        ]
    )
    for h_name in EXPECTED_HAPTICS:
        lines.append(f'            Self::{to_pascal(h_name)} => "{h_name}",')
    lines.extend(
        [
            "        }",
            "    }",
            "}",
            "",
            "/// All 16 canonical status glyph identifiers plus the brand mark (`SPEC-16` section 5.1).",
            "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]",
            "#[non_exhaustive]",
            "pub enum GlacierSymbol {",
        ]
    )
    for sym in status_syms:
        lines.append(f"    /// `{sym['symbol_name']}`.")
        lines.append(f"    {to_pascal(sym['state'])},")
    lines.append(f"    /// `{brand_sym['symbol_name']}`.")
    lines.append(f"    {to_pascal(brand_sym['state'])},")
    lines.extend(
        [
            "}",
            "",
            "impl GlacierSymbol {",
            "    /// All 16 `hpm.status.*` symbol variants.",
            "    pub const STATUS_ALL: [Self; 16] = [",
        ]
    )
    for sym in status_syms:
        lines.append(f"        Self::{to_pascal(sym['state'])},")
    lines.extend(
        [
            "    ];",
            "",
            "    /// Returns the canonical symbol identifier string.",
            "    pub const fn id(self) -> &'static str {",
            "        match self {",
        ]
    )
    for sym in status_syms:
        lines.append(f'            Self::{to_pascal(sym["state"])} => "{sym["symbol_name"]}",')
    lines.append(f'            Self::{to_pascal(brand_sym["state"])} => "{brand_sym["symbol_name"]}",')
    lines.extend(
        [
            "        }",
            "    }",
            "}",
            "",
            "/// Desktop typography role metric (`SPEC-16` section 4.2).",
            "#[derive(Clone, Copy, Debug, PartialEq)]",
            "pub struct TypeRoleSpec {",
            "    /// Canonical role identifier.",
            "    pub id: &'static str,",
            "    /// Voice (`display`, `sans`, or `mono`).",
            "    pub voice: &'static str,",
            "    /// Font size in logical desktop `px`.",
            "    pub size_px: f32,",
            "    /// Line height in logical desktop `px`.",
            "    pub line_height_px: f32,",
            "    /// CSS/OpenType numeric weight (`400` or `500`).",
            "    pub weight: u16,",
            "    /// Letter spacing in `em`.",
            "    pub tracking_em: f32,",
            "    /// Whether tabular lining numerals (`tnum, lnum`) are mandatory.",
            "    pub tabular_nums: bool,",
            "}",
            "",
            "/// Desktop typography voice names and role scale.",
            "pub mod typography {",
            "    use super::TypeRoleSpec;",
            "",
            "    /// Display editorial serif font family.",
            '    pub const DISPLAY_FAMILY: &str = "Instrument Serif";',
            "    /// Primary UI and financial sans font family (Linux / CI snapshots).",
            '    pub const SANS_FAMILY: &str = "Geist Sans";',
            "    /// Windows native UI sans font family.",
            '    pub const WINDOWS_SANS_FAMILY: &str = "Segoe UI Variable";',
            "    /// Primary technical monospace font family (Linux / CI snapshots).",
            '    pub const MONO_FAMILY: &str = "Geist Mono";',
            "    /// Windows native monospace font family.",
            '    pub const WINDOWS_MONO_FAMILY: &str = "Cascadia Mono";',
        ]
    )
    for role in doc["typography"]["roles"]:
        tnum = "true" if role["tabular_nums"] else "false"
        lines.extend(
            [
                f"    /// Role `{role['id']}`.",
                f"    pub const {role['key'].upper()}: TypeRoleSpec = TypeRoleSpec {{",
                f'        id: "{role["id"]}",',
                f'        voice: "{role["voice"]}",',
                f"        size_px: {role['desktop_px'][0]:.1f},",
                f"        line_height_px: {role['desktop_px'][1]:.1f},",
                f"        weight: {role['weight']},",
                f"        tracking_em: {role['tracking_em']:.3f},",
                f"        tabular_nums: {tnum},",
                "    };",
            ]
        )
    lines.extend(
        [
            "}",
            "",
            "/// Full pre-verified multi-space palette (`ColorToken` for every semantic role).",
            "#[derive(Clone, Copy, Debug, PartialEq)]",
            "pub struct GlacierPalette {",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"    /// Token `--{name}`.")
        lines.append(f"    pub {to_snake(name)}: ColorToken,")
    lines.extend(
        [
            "    /// Display P3 boosted `--signal-core` (`@media (color-gamut: p3)`).",
            "    pub signal_core_p3_boost: ColorToken,",
            "    /// Interactive primary action fill (`glacier` `#4a1d3e` Light, `ink` `#f7f2eb` Dark; zero coral/ember collision).",
            "    pub action: ColorToken,",
            "    /// Foreground over `action` (`on-glacier` `#fcf8f2` Light, `canvas` `#150c13` Dark; AAA).",
            "    pub on_action: ColorToken,",
            "    /// Explicit foreground over `glacier-field` (aliases `on-glacier`; AAA).",
            "    pub on_glacier_field: ColorToken,",
            "    /// HCL syntax block/control keyword ink (`glacier` `#4a1d3e` Light, luminous mauve `#eccde2` Dark).",
            "    pub hcl_keyword: ColorToken,",
            "    /// Native system accent color (`glacier` Light, `signal-ink` `#71b4e2` Dark).",
            "    pub accent_system: ColorToken,",
            "    /// HCL editor deep-linked `focusLine` wash (aliases `signal-wash`; replaces `saffron-wash`).",
            "    pub focus_line_wash: ColorToken,",
            "    /// Primary CTA foreground (`on-glacier` Light, `canvas` Dark).",
            "    pub cta_fg: ColorToken,",
            "    /// Foreground over `signal-core` (`ink` Light, `well` Dark).",
            "    pub on_signal: ColorToken,",
            "    /// Translucent perimeter ring hairline (promotes to `line-control` under high contrast).",
            "    pub ring_hair: ColorToken,",
            "    /// Top-margin micro-dot paper field ink.",
            "    pub dot_grid_ink: ColorToken,",
            "    /// Rail Map chain swimlane tint A.",
            "    pub lane_tint_a: ColorToken,",
            "    /// Rail Map chain swimlane tint B.",
            "    pub lane_tint_b: ColorToken,",
            "    /// Certificate TTL meter resting fill (`ink` under `CVD+`).",
            "    pub ttl_fill_rest: ColorToken,",
            "    /// Certificate TTL meter warning fill (`<= 20s`; `ink` under `CVD+`).",
            "    pub ttl_fill_warn: ColorToken,",
            "    /// Certificate TTL meter expired fill (Garnet).",
            "    pub ttl_fill_expired: ColorToken,",
            "    /// Caution band border (`saffron-ink` under `CVD+`).",
            "    pub caution_border: ColorToken,",
            "    /// Active appearance, contrast, `CVD+`, and transparency configuration.",
            "    pub config: ThemeConfig,",
            "}",
            "",
            "impl GlacierPalette {",
        ]
    )
    for scheme, const_name, table in (("light", "LIGHT", light), ("dark", "DARK", dark)):
        action_target = aliases["action"][scheme]
        on_action_target = aliases["on-action"][scheme]
        on_gf_target = aliases["on-glacier-field"]
        accent_sys_target = aliases["accent-system"][scheme]
        focus_wash_target = aliases["focus-line-wash"]
        cta_target = aliases["cta-fg"][scheme]
        onsig_target = aliases["on-signal"][scheme]
        lines.append(f"    /// Baseline `{scheme}` palette (`33` verified `sRGB` in-gamut tokens).")
        lines.append(f"    pub const {const_name}: Self = Self {{")
        for name in TOKEN_ORDER:
            lines.append(f"        {to_snake(name)}: {token_expr(name, table[name])},")
        lines.append(
            f"        signal_core_p3_boost: {token_expr('signal-core-p3-boost', table['signal-core'], use_p3_boost=True)},"
        )
        lines.append(f"        action: {token_expr('action', table[action_target])},")
        lines.append(f"        on_action: {token_expr('on-action', table[on_action_target])},")
        lines.append(f"        on_glacier_field: {token_expr('on-glacier-field', table[on_gf_target])},")
        lines.append(f"        hcl_keyword: {token_expr('hcl-keyword', hcl_kw[scheme])},")
        lines.append(f"        accent_system: {token_expr('accent-system', table[accent_sys_target])},")
        lines.append(f"        focus_line_wash: {token_expr('focus-line-wash', table[focus_wash_target])},")
        lines.append(f"        cta_fg: {token_expr('cta-fg', table[cta_target])},")
        lines.append(f"        on_signal: {token_expr('on-signal', table[onsig_target])},")
        lines.append(f"        ring_hair: {token_expr('ring-hair', ring[scheme])},")
        for tname in ("dot-grid-ink", "lane-tint-a", "lane-tint-b"):
            lines.append(f"        {to_snake(tname)}: {token_expr(tname, ambient[scheme][tname])},")
        lines.append(f"        ttl_fill_rest: {token_expr('ttl-fill-rest', table['glacier'])},")
        lines.append(f"        ttl_fill_warn: {token_expr('ttl-fill-warn', table['saffron-mark'])},")
        lines.append(f"        ttl_fill_expired: {token_expr('ttl-fill-expired', table['garnet-mark'])},")
        lines.append(f"        caution_border: {token_expr('caution-border', table['saffron-mark'])},")
        lines.append(f"        config: ThemeConfig::{const_name},")
        lines.append("    };")
        lines.append("")

    lines.extend(
        [
            "    /// Resolves a [`GlacierPalette`] for the requested accessibility and appearance configuration.",
            "    pub const fn resolve(config: ThemeConfig) -> Self {",
            "        let mut p = match config.appearance {",
            "            GlacierAppearance::Light => Self::LIGHT,",
            "            GlacierAppearance::Dark => Self::DARK,",
            "        };",
            "        if matches!(config.contrast, ContrastPreference::More) {",
            "            p.ink_3 = p.ink_2;",
            "            p.line_hair = p.line_control;",
            "            p.ring_hair = p.line_control;",
            "        }",
            "        if matches!(config.cvd, CvdPreference::Plus) {",
            "            p.lagoon_mark = p.cvd_gain_mark;",
            "            p.ember_mark = p.cvd_loss_mark;",
            "            p.ink_3 = p.ink_2;",
            "            p.line_hair = p.line_control;",
            "            p.ttl_fill_rest = p.ink;",
            "            p.ttl_fill_warn = p.ink;",
            "            p.caution_border = p.saffron_ink;",
            "        }",
            "        p.config = config;",
            "        p",
            "    }",
            "",
            "    /// High-contrast Light palette.",
            "    pub const HIGH_CONTRAST_LIGHT: Self = Self::resolve(ThemeConfig::HIGH_CONTRAST_LIGHT);",
            "    /// High-contrast Dark palette.",
            "    pub const HIGH_CONTRAST_DARK: Self = Self::resolve(ThemeConfig::HIGH_CONTRAST_DARK);",
            "    /// `CVD+` Light palette.",
            "    pub const CVD_PLUS_LIGHT: Self = Self::resolve(ThemeConfig::CVD_PLUS_LIGHT);",
            "    /// `CVD+` Dark palette.",
            "    pub const CVD_PLUS_DARK: Self = Self::resolve(ThemeConfig::CVD_PLUS_DARK);",
            "",
            "    /// Returns all 33 canonical semantic color tokens in specification order.",
            "    pub const fn semantic_tokens(&self) -> [ColorToken; TOKENS_PER_SCHEME] {",
            "        [",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"            self.{to_snake(name)},")
    lines.extend(
        [
            "        ]",
            "    }",
            "",
            "    /// Returns `true` when `CVD+` mode is active.",
            "    pub const fn is_cvd_plus(&self) -> bool {",
            "        matches!(self.config.cvd, CvdPreference::Plus)",
            "    }",
            "",
            "    /// Returns `true` when increased contrast mode is active.",
            "    pub const fn is_high_contrast(&self) -> bool {",
            "        matches!(self.config.contrast, ContrastPreference::More)",
            "    }",
            "",
            "    /// Returns `true` when Layer A chrome collapses to opaque `surface` / `well`.",
            "    pub const fn prefers_opaque_chrome(&self) -> bool {",
            "        matches!(self.config.transparency, TransparencyPreference::Reduce)",
            "            || self.is_high_contrast()",
            "            || self.is_cvd_plus()",
            "    }",
            "",
            "    /// Returns whether categorical hatch/stipple patterns are mandatory (`true` in `CVD+`).",
            "    pub const fn force_categorical_patterns(&self) -> bool {",
            "        self.is_cvd_plus()",
            "    }",
            "",
            "    /// Returns the recommended status glyph size in logical pixels (`20.0` in `CVD+`).",
            "    pub const fn status_glyph_size_px(&self) -> f32 {",
            "        match self.config.cvd {",
            "            CvdPreference::Plus => 20.0,",
            "            CvdPreference::Off => 16.0,",
            "        }",
            "    }",
            "",
            "    /// Returns Two-Layer material tokens reflecting opaque-collapse state.",
            "    pub const fn materials(&self) -> MaterialTokens {",
            "        let opaque = self.prefers_opaque_chrome();",
            "        let border = match self.config.contrast {",
            "            ContrastPreference::More => 1.5,",
            "            ContrastPreference::Standard => 1.0,",
            "        };",
            "        MaterialTokens {",
            "            linux_blur_sigma_px: 14.0,",
            "            linux_canvas_alpha: if opaque { 1.0 } else { 0.88 },",
            '            windows_main_backdrop: "DWMSBT_TABBEDWINDOW",',
            '            windows_overlay_backdrop: "DWMSBT_TRANSIENTWINDOW",',
            "            opaque_chrome: opaque,",
            "            control_border_px: border,",
            "            focus_ring_px: 2.0,",
            "            focus_ring_offset_px: 3.0,",
            "        }",
            "    }",
            "}",
            "",
            "/// Flat `Hsla` theme structure mirroring `SPEC-16` section 2.4.2.",
            "#[derive(Clone, Copy, Debug, PartialEq)]",
            "pub struct GlacierTheme {",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"    /// `Hsla` for `--{name}`.")
        lines.append(f"    pub {to_snake(name)}: Hsla,")
    lines.extend(
        [
            "    /// Interactive primary action fill (`glacier` Light, `ink` Dark).",
            "    pub action: Hsla,",
            "    /// Foreground over `action` (`on-glacier` Light, `canvas` Dark).",
            "    pub on_action: Hsla,",
            "    /// Explicit foreground over `glacier-field` (aliases `on-glacier`).",
            "    pub on_glacier_field: Hsla,",
            "    /// HCL syntax block/control keyword ink (`glacier` Light, `#eccde2` mauve Dark).",
            "    pub hcl_keyword: Hsla,",
            "    /// Native system accent color (`glacier` Light, `signal-ink` Dark).",
            "    pub accent_system: Hsla,",
            "    /// HCL editor deep-linked `focusLine` wash (`signal-wash`).",
            "    pub focus_line_wash: Hsla,",
            "    /// Primary CTA foreground (`on-glacier` Light, `canvas` Dark).",
            "    pub cta_fg: Hsla,",
            "    /// Foreground over `signal-core` (`ink` Light, `well` Dark).",
            "    pub on_signal: Hsla,",
            "    /// Perimeter hairline ring (`line-control` under high contrast).",
            "    pub ring_hair: Hsla,",
            "    /// TTL meter resting fill (`ink` under `CVD+`).",
            "    pub ttl_fill_rest: Hsla,",
            "    /// TTL meter warning fill (`<= 20s`; `ink` under `CVD+`).",
            "    pub ttl_fill_warn: Hsla,",
            "    /// TTL meter expired fill (Garnet).",
            "    pub ttl_fill_expired: Hsla,",
            "    /// Caution band border (`saffron-ink` under `CVD+`).",
            "    pub caution_border: Hsla,",
            "    /// Active appearance, contrast, `CVD+`, and transparency configuration.",
            "    pub config: ThemeConfig,",
            "}",
            "",
            "impl GlacierTheme {",
            "    /// Standard Light theme.",
            "    pub const LIGHT: Self = Self::from_config(ThemeConfig::LIGHT);",
            "    /// Standard Dark theme.",
            "    pub const DARK: Self = Self::from_config(ThemeConfig::DARK);",
            "    /// High-contrast Light theme.",
            "    pub const HIGH_CONTRAST_LIGHT: Self = Self::from_config(ThemeConfig::HIGH_CONTRAST_LIGHT);",
            "    /// High-contrast Dark theme.",
            "    pub const HIGH_CONTRAST_DARK: Self = Self::from_config(ThemeConfig::HIGH_CONTRAST_DARK);",
            "    /// `CVD+` Light theme.",
            "    pub const CVD_PLUS_LIGHT: Self = Self::from_config(ThemeConfig::CVD_PLUS_LIGHT);",
            "    /// `CVD+` Dark theme.",
            "    pub const CVD_PLUS_DARK: Self = Self::from_config(ThemeConfig::CVD_PLUS_DARK);",
            "",
            "    /// Builds a [`GlacierTheme`] from a [`ThemeConfig`].",
            "    pub const fn from_config(config: ThemeConfig) -> Self {",
            "        let p = GlacierPalette::resolve(config);",
            "        Self {",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"            {to_snake(name)}: p.{to_snake(name)}.hsla,")
    lines.extend(
        [
            "            action: p.action.hsla,",
            "            on_action: p.on_action.hsla,",
            "            on_glacier_field: p.on_glacier_field.hsla,",
            "            hcl_keyword: p.hcl_keyword.hsla,",
            "            accent_system: p.accent_system.hsla,",
            "            focus_line_wash: p.focus_line_wash.hsla,",
            "            cta_fg: p.cta_fg.hsla,",
            "            on_signal: p.on_signal.hsla,",
            "            ring_hair: p.ring_hair.hsla,",
            "            ttl_fill_rest: p.ttl_fill_rest.hsla,",
            "            ttl_fill_warn: p.ttl_fill_warn.hsla,",
            "            ttl_fill_expired: p.ttl_fill_expired.hsla,",
            "            caution_border: p.caution_border.hsla,",
            "            config,",
            "        }",
            "    }",
            "",
            "    /// Returns the paired multi-space [`GlacierPalette`] for this theme.",
            "    pub const fn palette(&self) -> GlacierPalette {",
            "        GlacierPalette::resolve(self.config)",
            "    }",
            "",
            "    /// Returns `true` when `CVD+` mode is active.",
            "    pub const fn is_cvd_plus(&self) -> bool {",
            "        matches!(self.config.cvd, CvdPreference::Plus)",
            "    }",
            "",
            "    /// Returns `true` when increased contrast mode is active.",
            "    pub const fn is_high_contrast(&self) -> bool {",
            "        matches!(self.config.contrast, ContrastPreference::More)",
            "    }",
            "",
            "    /// Returns `true` when Layer A chrome collapses to opaque `surface` / `well`.",
            "    pub const fn prefers_opaque_chrome(&self) -> bool {",
            "        self.palette().prefers_opaque_chrome()",
            "    }",
            "",
            "    /// Returns Two-Layer material tokens reflecting opaque-collapse state.",
            "    pub const fn materials(&self) -> MaterialTokens {",
            "        self.palette().materials()",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def render_desktop(doc: dict[str, Any]) -> dict[str, str]:
    return {"glacier_theme.rs": render_desktop_rust(doc)}


# ---------------------------------------------------------------------------
# Android Kotlin codegen: GlacierTokens.generated.kt
# ---------------------------------------------------------------------------


def render_android_kotlin(doc: dict[str, Any], package: str) -> str:
    sha = doc["source_sha256"]
    light = doc["color"]["light"]
    dark = doc["color"]["dark"]
    ring = doc["color"]["derived_aliases"]["ring-hair"]
    ambient = doc["color"]["derived_aliases"]["ambient_tints"]
    aliases = doc["color"]["derived_aliases"]
    hcl_kw = aliases["hcl-keyword"]
    springs = doc["motion"]["springs"]
    seal = doc["motion"]["seal"]
    easings = doc["motion"]["easings"]
    spacing = doc["spacing_pt"]
    radius = doc["radius_pt"]
    tt = doc["touch_targets"]
    status_syms = doc["symbols"]["status"]
    brand_sym = doc["symbols"]["brand"]

    def kt_argb(argb: str) -> str:
        return f"{argb}L"

    lines: list[str] = [
        "// GENERATED FILE - DO NOT EDIT BY HAND.",
        "// Source: design-tokens/tokens.native.json (schema v1.0.0) <- apps/web/src/styles/tokens.css",
        f"// Source SHA-256: {sha}",
        "// Generator: scripts/native-tokens/generate-native-tokens.py",
        "// Spec: docs/specs/16-native-apple-glacier-design-system.md (SPEC-16)",
        "",
        f"package {package}",
        "",
        "import androidx.compose.animation.core.CubicBezierEasing",
        "import androidx.compose.animation.core.SpringSpec",
        "import androidx.compose.animation.core.TweenSpec",
        "import androidx.compose.animation.core.tween",
        "import androidx.compose.runtime.Immutable",
        "import androidx.compose.runtime.staticCompositionLocalOf",
        "import androidx.compose.ui.graphics.Color",
        "import androidx.compose.ui.text.TextStyle",
        "import androidx.compose.ui.text.font.FontFamily",
        "import androidx.compose.ui.text.font.FontWeight",
        "import androidx.compose.ui.unit.Dp",
        "import androidx.compose.ui.unit.dp",
        "import androidx.compose.ui.unit.em",
        "import androidx.compose.ui.unit.sp",
        "",
        "/** Provenance and invariant metadata for compiled Glacier Ledger native tokens. */",
        "object GlacierTokenMetadata {",
        f'    const val SCHEMA_VERSION: String = "{doc["schema_version"]}"',
        f'    const val SOURCE_PALETTE: String = "{doc["source_palette"]}"',
        f'    const val SOURCE_SHA256: String = "{sha}"',
        "    const val IN_GAMUT_TOKEN_COUNT: Int = 66",
        "    const val SEMANTIC_TOKEN_COUNT_PER_SCHEME: Int = 33",
        "    const val ALLOW_LIST_COUNT: Int = 0",
        "    const val MAX_GLOW_CLAIMANTS_PER_VIEWPORT: Int = 1",
        "    const val SAFFRON_TTL_WARNING_THRESHOLD_S: Int = 20",
        "    const val GARNET_TTL_EXPIRED_S: Int = 0",
        "}",
        "",
    ]

    for scheme, obj_name, table in (
        ("light", "GlacierLightColors", light),
        ("dark", "GlacierDarkColors", dark),
    ):
        action_target = aliases["action"][scheme]
        on_action_target = aliases["on-action"][scheme]
        on_gf_target = aliases["on-glacier-field"]
        accent_sys_target = aliases["accent-system"][scheme]
        focus_wash_target = aliases["focus-line-wash"]
        cta_target = aliases["cta-fg"][scheme]
        onsig_target = aliases["on-signal"][scheme]
        kw_entry = hcl_kw[scheme]
        lines.append(f"/** Verified {scheme.capitalize()} scheme ARGB colors (33 canonical in-gamut tokens). */")
        lines.append(f"object {obj_name} {{")
        for name in TOKEN_ORDER:
            e = table[name]
            lines.append(
                f"    val {to_pascal(name)}: Color = Color({kt_argb(e['argb_u32'])}) // {e['srgb_hex']}"
            )
        lines.append(f"    val Action: Color = {to_pascal(action_target)}")
        lines.append(f"    val OnAction: Color = {to_pascal(on_action_target)}")
        lines.append(f"    val OnGlacierField: Color = {to_pascal(on_gf_target)}")
        lines.append(
            f"    val HclKeyword: Color = Color({kt_argb(kw_entry['argb_u32'])}) // {kw_entry['srgb_hex']}"
        )
        lines.append(f"    val AccentSystem: Color = {to_pascal(accent_sys_target)}")
        lines.append(f"    val FocusLineWash: Color = {to_pascal(focus_wash_target)}")
        lines.append(f"    val CtaFg: Color = {to_pascal(cta_target)}")
        lines.append(f"    val OnSignal: Color = {to_pascal(onsig_target)}")
        rh = ring[scheme]
        lines.append(f"    val RingHair: Color = Color({kt_argb(rh['argb_u32'])}) // alpha {rh['alpha']:.2f}")
        for tname in ("dot-grid-ink", "lane-tint-a", "lane-tint-b"):
            te = ambient[scheme][tname]
            lines.append(
                f"    val {to_pascal(tname)}: Color = Color({kt_argb(te['argb_u32'])}) // alpha {te['alpha']:.3f}"
            )
        lines.append("}")
        lines.append("")

    lines.extend(
        [
            "/**",
            " * Resolved Glacier Ledger semantic color scheme for Jetpack Compose.",
            " * Garnet tokens (`garnetInk`, `garnetMark`, `garnetWash`) are restricted strictly to",
            " * HazardSlab (`blocks_approval == true`) and expired certificates - never generic M3 `error`.",
            " */",
            "@Immutable",
            "data class GlacierColorScheme(",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"    val {to_camel(name)}: Color,")
    lines.extend(
        [
            "    val action: Color,",
            "    val onAction: Color,",
            "    val onGlacierField: Color,",
            "    val hclKeyword: Color,",
            "    val accentSystem: Color,",
            "    val focusLineWash: Color,",
            "    val ctaFg: Color,",
            "    val onSignal: Color,",
            "    val ringHair: Color,",
            "    val dotGridInk: Color,",
            "    val laneTintA: Color,",
            "    val laneTintB: Color,",
            "    val ttlFillRest: Color,",
            "    val ttlFillWarn: Color,",
            "    val ttlFillExpired: Color,",
            "    val cautionBorder: Color,",
            "    val statusGlyphSize: Dp,",
            "    val controlBorder: Dp,",
            "    val forceCategoricalPatterns: Boolean,",
            "    val isDark: Boolean,",
            "    val isHighContrast: Boolean,",
            "    val isCvdPlus: Boolean,",
            "    val prefersOpaqueChrome: Boolean,",
            ")",
            "",
            "/** Resolves a [GlacierColorScheme] for Light/Dark, High Contrast, CVD+, and Reduce Transparency. */",
            "fun resolveGlacierColorScheme(",
            "    isDark: Boolean,",
            "    isHighContrast: Boolean = false,",
            "    isCvdPlus: Boolean = false,",
            "    reduceTransparency: Boolean = false,",
            "): GlacierColorScheme {",
            "    val boostHair = isHighContrast || isCvdPlus",
            "    val canvas = if (isDark) GlacierDarkColors.Canvas else GlacierLightColors.Canvas",
            "    val surface = if (isDark) GlacierDarkColors.Surface else GlacierLightColors.Surface",
            "    val raised = if (isDark) GlacierDarkColors.Raised else GlacierLightColors.Raised",
            "    val well = if (isDark) GlacierDarkColors.Well else GlacierLightColors.Well",
            "    val ink = if (isDark) GlacierDarkColors.Ink else GlacierLightColors.Ink",
            "    val ink2 = if (isDark) GlacierDarkColors.Ink2 else GlacierLightColors.Ink2",
            "    val ink3Base = if (isDark) GlacierDarkColors.Ink3 else GlacierLightColors.Ink3",
            "    val lineHairBase = if (isDark) GlacierDarkColors.LineHair else GlacierLightColors.LineHair",
            "    val lineControl = if (isDark) GlacierDarkColors.LineControl else GlacierLightColors.LineControl",
            "    val glacier = if (isDark) GlacierDarkColors.Glacier else GlacierLightColors.Glacier",
            "    val glacierField = if (isDark) GlacierDarkColors.GlacierField else GlacierLightColors.GlacierField",
            "    val onGlacier = if (isDark) GlacierDarkColors.OnGlacier else GlacierLightColors.OnGlacier",
            "    val signalCore = if (isDark) GlacierDarkColors.SignalCore else GlacierLightColors.SignalCore",
            "    val signalInk = if (isDark) GlacierDarkColors.SignalInk else GlacierLightColors.SignalInk",
            "    val signalWash = if (isDark) GlacierDarkColors.SignalWash else GlacierLightColors.SignalWash",
            "    val lagoonInk = if (isDark) GlacierDarkColors.LagoonInk else GlacierLightColors.LagoonInk",
            "    val lagoonMarkBase = if (isDark) GlacierDarkColors.LagoonMark else GlacierLightColors.LagoonMark",
            "    val lagoonWash = if (isDark) GlacierDarkColors.LagoonWash else GlacierLightColors.LagoonWash",
            "    val emberInk = if (isDark) GlacierDarkColors.EmberInk else GlacierLightColors.EmberInk",
            "    val emberMarkBase = if (isDark) GlacierDarkColors.EmberMark else GlacierLightColors.EmberMark",
            "    val emberWash = if (isDark) GlacierDarkColors.EmberWash else GlacierLightColors.EmberWash",
            "    val saffronInk = if (isDark) GlacierDarkColors.SaffronInk else GlacierLightColors.SaffronInk",
            "    val saffronMark = if (isDark) GlacierDarkColors.SaffronMark else GlacierLightColors.SaffronMark",
            "    val saffronWash = if (isDark) GlacierDarkColors.SaffronWash else GlacierLightColors.SaffronWash",
            "    val garnetInk = if (isDark) GlacierDarkColors.GarnetInk else GlacierLightColors.GarnetInk",
            "    val garnetMark = if (isDark) GlacierDarkColors.GarnetMark else GlacierLightColors.GarnetMark",
            "    val garnetWash = if (isDark) GlacierDarkColors.GarnetWash else GlacierLightColors.GarnetWash",
            "    val lilacInk = if (isDark) GlacierDarkColors.LilacInk else GlacierLightColors.LilacInk",
            "    val lilacMark = if (isDark) GlacierDarkColors.LilacMark else GlacierLightColors.LilacMark",
            "    val lilacWash = if (isDark) GlacierDarkColors.LilacWash else GlacierLightColors.LilacWash",
            "    val slateMark = if (isDark) GlacierDarkColors.SlateMark else GlacierLightColors.SlateMark",
            "    val cvdGainMark = if (isDark) GlacierDarkColors.CvdGainMark else GlacierLightColors.CvdGainMark",
            "    val cvdLossMark = if (isDark) GlacierDarkColors.CvdLossMark else GlacierLightColors.CvdLossMark",
            "    val ringHairBase = if (isDark) GlacierDarkColors.RingHair else GlacierLightColors.RingHair",
            "    return GlacierColorScheme(",
            "        canvas = canvas,",
            "        surface = surface,",
            "        raised = raised,",
            "        well = well,",
            "        ink = ink,",
            "        ink2 = ink2,",
            "        ink3 = if (boostHair) ink2 else ink3Base,",
            "        lineHair = if (boostHair) lineControl else lineHairBase,",
            "        lineControl = lineControl,",
            "        glacier = glacier,",
            "        glacierField = glacierField,",
            "        onGlacier = onGlacier,",
            "        signalCore = signalCore,",
            "        signalInk = signalInk,",
            "        signalWash = signalWash,",
            "        lagoonInk = lagoonInk,",
            "        lagoonMark = if (isCvdPlus) cvdGainMark else lagoonMarkBase,",
            "        lagoonWash = lagoonWash,",
            "        emberInk = emberInk,",
            "        emberMark = if (isCvdPlus) cvdLossMark else emberMarkBase,",
            "        emberWash = emberWash,",
            "        saffronInk = saffronInk,",
            "        saffronMark = saffronMark,",
            "        saffronWash = saffronWash,",
            "        garnetInk = garnetInk,",
            "        garnetMark = garnetMark,",
            "        garnetWash = garnetWash,",
            "        lilacInk = lilacInk,",
            "        lilacMark = lilacMark,",
            "        lilacWash = lilacWash,",
            "        slateMark = slateMark,",
            "        cvdGainMark = cvdGainMark,",
            "        cvdLossMark = cvdLossMark,",
            "        action = if (isDark) ink else glacier,",
            "        onAction = if (isDark) canvas else onGlacier,",
            "        onGlacierField = onGlacier,",
            "        hclKeyword = if (isDark) GlacierDarkColors.HclKeyword else GlacierLightColors.HclKeyword,",
            "        accentSystem = if (isDark) signalInk else glacier,",
            "        focusLineWash = signalWash,",
            "        ctaFg = if (isDark) canvas else onGlacier,",
            "        onSignal = if (isDark) well else ink,",
            "        ringHair = if (isHighContrast) lineControl else ringHairBase,",
            "        dotGridInk = if (isDark) GlacierDarkColors.DotGridInk else GlacierLightColors.DotGridInk,",
            "        laneTintA = if (isDark) GlacierDarkColors.LaneTintA else GlacierLightColors.LaneTintA,",
            "        laneTintB = if (isDark) GlacierDarkColors.LaneTintB else GlacierLightColors.LaneTintB,",
            "        ttlFillRest = if (isCvdPlus) ink else glacier,",
            "        ttlFillWarn = if (isCvdPlus) ink else saffronMark,",
            "        ttlFillExpired = garnetMark,",
            "        cautionBorder = if (isCvdPlus) saffronInk else saffronMark,",
            "        statusGlyphSize = if (isCvdPlus) 20.dp else 16.dp,",
            "        controlBorder = if (isHighContrast) 1.5.dp else 1.dp,",
            "        forceCategoricalPatterns = isCvdPlus,",
            "        isDark = isDark,",
            "        isHighContrast = isHighContrast,",
            "        isCvdPlus = isCvdPlus,",
            "        prefersOpaqueChrome = reduceTransparency || isHighContrast || isCvdPlus,",
            "    )",
            "}",
            "",
            "val LightGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false)",
            "val DarkGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true)",
            "val LightHighContrastGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false, isHighContrast = true)",
            "val DarkHighContrastGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true, isHighContrast = true)",
            "val LightCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false, isCvdPlus = true)",
            "val DarkCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true, isCvdPlus = true)",
            "val LightHighContrastCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false, isHighContrast = true, isCvdPlus = true)",
            "val DarkHighContrastCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true, isHighContrast = true, isCvdPlus = true)",
            "",
            "/** CompositionLocal providing the active [GlacierColorScheme]. */",
            "val LocalGlacierColors = staticCompositionLocalOf { LightGlacierColorScheme }",
            "",
            "/** Day/night color pair ready for Jetpack Glance `ColorProvider(day = light, night = dark)`. */",
            "@Immutable",
            "data class GlacierGlanceColorPair(",
            "    val light: Color,",
            "    val dark: Color,",
            "    val argbLight: Long,",
            "    val argbDark: Long,",
            ")",
            "",
            "/** Complete Jetpack Glance Home Screen widget palette (zero `androidx.glance` compile coupling). */",
            "@Immutable",
            "data class GlacierGlancePalette(",
        ]
    )
    for name in TOKEN_ORDER:
        lines.append(f"    val {to_camel(name)}: GlacierGlanceColorPair,")
    lines.extend(
        [
            "    val action: GlacierGlanceColorPair,",
            "    val onAction: GlacierGlanceColorPair,",
            "    val onGlacierField: GlacierGlanceColorPair,",
            "    val hclKeyword: GlacierGlanceColorPair,",
            "    val accentSystem: GlacierGlanceColorPair,",
            "    val focusLineWash: GlacierGlanceColorPair,",
            "    val ctaFg: GlacierGlanceColorPair,",
            "    val onSignal: GlacierGlanceColorPair,",
            "    val ttlFillRest: GlacierGlanceColorPair,",
            "    val ttlFillWarn: GlacierGlanceColorPair,",
            "    val ttlFillExpired: GlacierGlanceColorPair,",
            "    val cautionBorder: GlacierGlanceColorPair,",
            ") {",
            "    companion object {",
            "        val Default: GlacierGlancePalette = forMode(isHighContrast = false, isCvdPlus = false)",
            "        val HighContrast: GlacierGlancePalette = forMode(isHighContrast = true, isCvdPlus = false)",
            "        val CvdPlus: GlacierGlancePalette = forMode(isHighContrast = false, isCvdPlus = true)",
            "",
            "        fun forMode(",
            "            isHighContrast: Boolean = false,",
            "            isCvdPlus: Boolean = false,",
            "        ): GlacierGlancePalette {",
            "            val boostHair = isHighContrast || isCvdPlus",
        ]
    )
    for name in TOKEN_ORDER:
        la = kt_argb(light[name]["argb_u32"])
        da = kt_argb(dark[name]["argb_u32"])
        lines.append(
            f"            val p{to_pascal(name)} = GlacierGlanceColorPair("
            f"GlacierLightColors.{to_pascal(name)}, GlacierDarkColors.{to_pascal(name)}, {la}, {da})"
        )
    lines.extend(
        [
            "            return GlacierGlancePalette(",
        ]
    )
    for name in TOKEN_ORDER:
        if name == "ink-3":
            lines.append("                ink3 = if (boostHair) pInk2 else pInk3,")
        elif name == "line-hair":
            lines.append("                lineHair = if (boostHair) pLineControl else pLineHair,")
        elif name == "lagoon-mark":
            lines.append("                lagoonMark = if (isCvdPlus) pCvdGainMark else pLagoonMark,")
        elif name == "ember-mark":
            lines.append("                emberMark = if (isCvdPlus) pCvdLossMark else pEmberMark,")
        else:
            lines.append(f"                {to_camel(name)} = p{to_pascal(name)},")
    lines.extend(
        [
            f"                action = GlacierGlanceColorPair(GlacierLightColors.Glacier, GlacierDarkColors.Ink, {kt_argb(light['glacier']['argb_u32'])}, {kt_argb(dark['ink']['argb_u32'])}),",
            f"                onAction = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.Canvas, {kt_argb(light['on-glacier']['argb_u32'])}, {kt_argb(dark['canvas']['argb_u32'])}),",
            f"                onGlacierField = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.OnGlacier, {kt_argb(light['on-glacier']['argb_u32'])}, {kt_argb(dark['on-glacier']['argb_u32'])}),",
            f"                hclKeyword = GlacierGlanceColorPair(GlacierLightColors.HclKeyword, GlacierDarkColors.HclKeyword, {kt_argb(hcl_kw['light']['argb_u32'])}, {kt_argb(hcl_kw['dark']['argb_u32'])}),",
            f"                accentSystem = GlacierGlanceColorPair(GlacierLightColors.Glacier, GlacierDarkColors.SignalInk, {kt_argb(light['glacier']['argb_u32'])}, {kt_argb(dark['signal-ink']['argb_u32'])}),",
            f"                focusLineWash = GlacierGlanceColorPair(GlacierLightColors.SignalWash, GlacierDarkColors.SignalWash, {kt_argb(light['signal-wash']['argb_u32'])}, {kt_argb(dark['signal-wash']['argb_u32'])}),",
            f"                ctaFg = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.Canvas, {kt_argb(light['on-glacier']['argb_u32'])}, {kt_argb(dark['canvas']['argb_u32'])}),",
            f"                onSignal = GlacierGlanceColorPair(GlacierLightColors.Ink, GlacierDarkColors.Well, {kt_argb(light['ink']['argb_u32'])}, {kt_argb(dark['well']['argb_u32'])}),",
            "                ttlFillRest = if (isCvdPlus) pInk else pGlacier,",
            "                ttlFillWarn = if (isCvdPlus) pInk else pSaffronMark,",
            "                ttlFillExpired = pGarnetMark,",
            "                cautionBorder = if (isCvdPlus) pSaffronInk else pSaffronMark,",
            "            )",
            "        }",
            "    }",
            "}",
            "",
            "/** Physics spring specification (`SPEC-16` section 6.1). */",
            "@Immutable",
            "data class GlacierSpringConfig(",
            "    val durationSeconds: Float,",
            "    val bounce: Float,",
            "    val response: Float,",
            "    val dampingRatio: Float,",
            "    val mass: Float,",
            "    val stiffness: Float,",
            "    val damping: Float,",
            "    val isRationed: Boolean,",
            ") {",
            "    fun <T> toSpringSpec(visibilityThreshold: T? = null): SpringSpec<T> =",
            "        SpringSpec(dampingRatio = dampingRatio, stiffness = stiffness, visibilityThreshold = visibilityThreshold)",
            "}",
            "",
            "/** Canonical Glacier Ledger motion vocabulary (`SPEC-16` section 6.1). */",
            "object GlacierMotion {",
        ]
    )
    for sname in ("snappy", "smooth", "bouncy"):
        sp = springs[sname]
        rat = "true" if sp["rationed"] else "false"
        lines.append(
            f"    val {to_pascal(sname)}: GlacierSpringConfig = GlacierSpringConfig("
            f"durationSeconds = {sp['duration_s']:.2f}f, bounce = {sp['bounce']:.2f}f, "
            f"response = {sp['response']:.2f}f, dampingRatio = {sp['damping_fraction']:.2f}f, "
            f"mass = {sp['mass']:.1f}f, stiffness = {sp['stiffness']:.1f}f, "
            f"damping = {sp['damping']:.1f}f, isRationed = {rat})"
        )
    be = seal["bezier_enter"]
    bx = seal["bezier_exit"]
    bm = easings["move"]
    lines.extend(
        [
            f"    const val SEAL_DRAW_MS: Int = {seal['draw_ms']}",
            f"    const val SEAL_SETTLE_DELAY_MS: Int = {seal['settle_delay_ms']}",
            f"    const val SEAL_SETTLE_FADE_MS: Int = {seal['settle_fade_ms']}",
            f"    const val REDUCED_MOTION_FADE_MS: Int = {doc['motion']['reduced_motion_fade_ms']}",
            f"    const val QUICK_MS: Int = {doc['motion']['timings_ms']['quick']}",
            f"    const val BASE_MS: Int = {doc['motion']['timings_ms']['base']}",
            f"    const val SHIMMER_DELAY_MS: Int = {doc['motion']['timings_ms']['shimmer_delay']}",
            f"    const val LATCH_SEAL_DRAW_MS: Int = {doc['motion']['timings_ms']['latch_seal_draw']}",
            f"    const val HOLD_TO_ARM_MS: Int = {doc['motion']['timings_ms']['hold_to_arm']}",
            f"    const val STILL_WATER_SETTLE_MS: Int = {doc['motion']['timings_ms']['still_water_settle']}",
            f"    const val STILL_WATER_IDLE_FADE_MS: Int = {doc['motion']['timings_ms']['still_water_idle_fade']}",
            f"    const val NUMERIC_ROLL_MIN_INTERVAL_MS: Int = {doc['motion']['timings_ms']['numeric_roll_min_interval']}",
            f"    const val HAPTIC_TICK_MIN_INTERVAL_MS: Int = {doc['motion']['timings_ms']['haptic_tick_min_interval']}",
            f"    const val LIVE_CELL_FLASH_MS: Int = {doc['motion']['timings_ms']['live_cell_flash']}",
            f"    const val LIVE_CELL_FLASH_COOLDOWN_MS: Int = {doc['motion']['timings_ms']['live_cell_flash_cooldown']}",
            f"    const val MARCH_CYCLE_MS: Int = {doc['motion']['timings_ms']['march_cycle']}",
            f"    const val FRAME_BUDGET_120HZ_MS: Float = {doc['motion']['frame_budgets_ms']['promotion_120hz']:.2f}f",
            f"    const val FRAME_BUDGET_60HZ_MS: Float = {doc['motion']['frame_budgets_ms']['standard_60hz']:.2f}f",
            f"    val SealEnterEasing: CubicBezierEasing = CubicBezierEasing({be[0]:.2f}f, {be[1]:.2f}f, {be[2]:.2f}f, {be[3]:.2f}f)",
            f"    val SealExitEasing: CubicBezierEasing = CubicBezierEasing({bx[0]:.2f}f, {bx[1]:.2f}f, {bx[2]:.2f}f, {bx[3]:.2f}f)",
            f"    val MoveEasing: CubicBezierEasing = CubicBezierEasing({bm[0]:.2f}f, {bm[1]:.2f}f, {bm[2]:.2f}f, {bm[3]:.2f}f)",
            "",
            "    fun <T> reducedFadeSpec(): TweenSpec<T> = tween(durationMillis = REDUCED_MOTION_FADE_MS)",
            "}",
            "",
            "/** Semantic haptic vocabulary (`SPEC-16` section 6.3). */",
            "enum class GlacierHaptic(val tokenId: String) {",
        ]
    )
    for h_name in EXPECTED_HAPTICS:
        lines.append(f'    {to_pascal(h_name)}("{h_name}"),')
    lines.extend(
        [
            "}",
            "",
            "/** Three-voice Glacier Ledger typography scale for Android Compose (`SPEC-16` section 4.2). */",
            "@Immutable",
            "data class GlacierTextStyles(",
        ]
    )
    for role in doc["typography"]["roles"]:
        lines.append(f"    val {to_camel(role['key'])}: TextStyle,")
    lines.extend(
        [
            ")",
            "",
            "object GlacierTypography {",
            '    const val DISPLAY_FAMILY_NAME: String = "Instrument Serif"',
            '    const val SANS_FAMILY_NAME: String = "Geist Sans"',
            '    const val MONO_FAMILY_NAME: String = "Geist Mono"',
            '    const val NUMERIC_FONT_FEATURES: String = "tnum, lnum"',
            '    const val EDITORIAL_FONT_FEATURES: String = "cv02, cv03, cv04, cv11"',
            "    const val MAX_PROSE_MEASURE_CH: Int = 68",
            "",
            "    fun buildTextStyles(",
            "        displayFamily: FontFamily = FontFamily.Serif,",
            "        sansFamily: FontFamily = FontFamily.SansSerif,",
            "        monoFamily: FontFamily = FontFamily.Monospace,",
            "    ): GlacierTextStyles = GlacierTextStyles(",
        ]
    )
    for role in doc["typography"]["roles"]:
        fam = {"display": "displayFamily", "sans": "sansFamily", "mono": "monoFamily"}[role["voice"]]
        wt = "FontWeight.Medium" if role["weight"] == 500 else "FontWeight.Normal"
        feat = '"tnum, lnum"' if role["tabular_nums"] else "null"
        sz, lh = role["android_sp"]
        tr = role["tracking_em"]
        lines.append(
            f"        {to_camel(role['key'])} = TextStyle("
            f"fontFamily = {fam}, fontWeight = {wt}, "
            f"fontSize = {sz:g}.sp, lineHeight = {lh:g}.sp, "
            f"letterSpacing = {tr:g}.em, fontFeatureSettings = {feat}),"
        )
    lines.extend(
        [
            "    )",
            "",
            "    val Default: GlacierTextStyles = buildTextStyles()",
            "}",
            "",
            "/** Two-Layer material boundary constants (`SPEC-16` section 3). */",
            "object GlacierMaterials {",
            "    const val EDITORIAL_DATA_OPACITY: Float = 1.0f",
            "    const val BLUR_PERMITTED_ON_DATA: Boolean = false",
            "    val OpaqueCollapseBorder: Dp = 1.5.dp",
            "    val FocusRingWidth: Dp = 2.dp",
            "    val FocusRingOffset: Dp = 3.dp",
            "}",
            "",
            "/** Spacing ladder (`dp`). */",
            "object GlacierSpacing {",
        ]
    )
    for key in (
        "unit",
        "xs",
        "sm",
        "md",
        "lg",
        "xl",
        "section",
        "section_lg",
        "hazard_band_pt",
        "ttl_track_height_pt",
        "mobile_export_bar_min_pt",
    ):
        val = float(spacing[key])
        lines.append(f"    val {to_pascal(key.replace('_pt', ''))}: Dp = {val:g}.dp")
    lines.extend(
        [
            "}",
            "",
            "/** Corner radius ladder (`dp`). */",
            "object GlacierRadius {",
        ]
    )
    for key in ("sheet", "chip", "badge", "input", "web_card", "card", "watch_card", "panel", "pill"):
        val = float(radius[key])
        lines.append(f"    val {to_pascal(key)}: Dp = {val:g}.dp")
    lines.extend(
        [
            "}",
            "",
            "/** Platform touch-target floors (`SPEC-16` section 7.2). */",
            "object GlacierTouchTargets {",
            f"    const val IOS_MIN_PT: Float = {float(tt['ios_pt']):g}f",
            f"    const val WATCHOS_MIN_PT: Float = {float(tt['watchos_pt']):g}f",
            f"    val AndroidMin: Dp = {float(tt['android_dp']):g}.dp",
            f"    val PrimaryCta: Dp = {float(tt['android_primary_cta_dp']):g}.dp",
            f"    const val DESKTOP_MIN_PX: Float = {float(tt['desktop_px']):g}f",
            "}",
            "",
            "/** Single-Glow Arbitration priority (`SPEC-16` section 3.3). */",
            "enum class GlacierGlowClaimant(val priorityRank: Int) {",
            "    ArmedSign(0),",
            "    LiveNode(1),",
            "    NowMarker(2),",
            "    ActiveSelection(3),",
            "}",
            "",
            "/** All 16 canonical `hpm.status.*` icons plus `hpm.brand.alpine-peak` (`SPEC-16` section 5.1). */",
            "enum class GlacierSymbol(",
            "    val symbolId: String,",
            "    val stateKey: String,",
            "    val semanticColorToken: String,",
            "    val strokeWidthDp: Float,",
            "    val isAuthorityRestrictedGarnet: Boolean,",
            ") {",
        ]
    )
    for sym in status_syms:
        restr = "true" if sym["authority_restricted"] else "false"
        lines.append(
            f'    {to_pascal(sym["state"])}('
            f'"{sym["symbol_name"]}", "{sym["state"]}", "{sym["color_token"]}", '
            f'{sym["stroke_pt"]:.1f}f, {restr}),'
        )
    lines.append(
        f'    {to_pascal(brand_sym["state"])}('
        f'"{brand_sym["symbol_name"]}", "{brand_sym["state"]}", "{brand_sym["color_token"]}", '
        f'{brand_sym["stroke_pt"]:.1f}f, false),'
    )
    lines.extend(
        [
            "    ;",
            "",
            "    companion object {",
            "        val statusEntries: List<GlacierSymbol> = entries.filter { it != AlpinePeak }",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def render_android(doc: dict[str, Any], package: str = DEFAULT_ANDROID_PACKAGE) -> dict[str, str]:
    return {"GlacierTokens.generated.kt": render_android_kotlin(doc, package)}


# ---------------------------------------------------------------------------
# File emission & byte-for-byte drift checking
# ---------------------------------------------------------------------------


def write_tree(out_dir: pathlib.Path, files: dict[str, str]) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in sorted(files.items()):
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content.encode("utf-8"))
    return len(files)


def check_tree(out_dir: pathlib.Path, files: dict[str, str], check_xcassets_extras: bool = False) -> list[str]:
    diffs: list[str] = []
    if not out_dir.is_dir():
        return [f"missing generated output directory: {out_dir}"]
    for rel, expected_text in sorted(files.items()):
        dest = out_dir / rel
        if not dest.is_file():
            diffs.append(f"missing generated file: {dest}")
            continue
        actual_bytes = dest.read_bytes()
        expected_bytes = expected_text.encode("utf-8")
        if actual_bytes != expected_bytes:
            a_sha = hashlib.sha256(actual_bytes).hexdigest()[:12]
            e_sha = hashlib.sha256(expected_bytes).hexdigest()[:12]
            diffs.append(f"byte drift in {dest}: actual={a_sha} expected={e_sha}")
    if check_xcassets_extras:
        xc_dir = out_dir / "Colors.xcassets"
        if xc_dir.is_dir():
            expected_xc = {rel for rel in files if rel.startswith("Colors.xcassets/")}
            for existing in sorted(xc_dir.rglob("*")):
                if existing.is_file():
                    rel_str = existing.relative_to(out_dir).as_posix()
                    if rel_str not in expected_xc:
                        diffs.append(f"unexpected stale asset file: {existing}")
    return diffs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    root = repo_root_from_script()
    parser = argparse.ArgumentParser(
        description="Validate and compile Glacier Ledger (Firn & Ice) native design tokens.",
    )
    parser.add_argument(
        "--tokens",
        type=pathlib.Path,
        default=root / DEFAULT_TOKENS_REL,
        help=f"Path to canonical tokens.native.json (default: {DEFAULT_TOKENS_REL}).",
    )
    parser.add_argument(
        "--css",
        type=pathlib.Path,
        default=root / DEFAULT_SOURCE_PALETTE,
        help=f"Path to ground-truth tokens.css (default: {DEFAULT_SOURCE_PALETTE}).",
    )
    parser.add_argument(
        "--write-json",
        action="store_true",
        help="Regenerate design-tokens/tokens.native.json from apps/web/src/styles/tokens.css before emitting.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Write generated outputs into design-tokens/generated/{apple,desktop,android}/.",
    )
    parser.add_argument(
        "--out-apple",
        type=pathlib.Path,
        metavar="DIR",
        help="Emit (or verify under --check) Apple Swift + Colors.xcassets into DIR.",
    )
    parser.add_argument(
        "--out-desktop",
        type=pathlib.Path,
        metavar="DIR",
        help="Emit (or verify under --check) Desktop Rust glacier_theme.rs into DIR.",
    )
    parser.add_argument(
        "--out-android",
        type=pathlib.Path,
        metavar="DIR",
        help="Emit (or verify under --check) Android Compose GlacierTokens.generated.kt into DIR.",
    )
    parser.add_argument(
        "--android-package",
        default=DEFAULT_ANDROID_PACKAGE,
        help=f"Kotlin package name for GlacierTokens.generated.kt (default: {DEFAULT_ANDROID_PACKAGE}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail-closed: validate tokens.native.json vs tokens.css AND verify generated files match byte-for-byte.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not (args.check or args.all or args.write_json or args.out_apple or args.out_desktop or args.out_android):
        print(
            "ERROR: Specify at least one of --all, --check, --write-json, --out-apple, --out-desktop, or --out-android.",
            file=sys.stderr,
        )
        return 2
    if args.check and (args.write_json or args.all):
        print("ERROR: --check cannot be combined with --write-json or --all.", file=sys.stderr)
        return 2

    css_path: pathlib.Path = args.css
    tokens_path: pathlib.Path = args.tokens
    if not css_path.is_file():
        print(f"ERROR: Missing source palette CSS at {css_path}", file=sys.stderr)
        return 1

    if args.write_json:
        try:
            doc = build_tokens_document(css_path)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        tokens_path.parent.mkdir(parents=True, exist_ok=True)
        tokens_path.write_bytes(fmt_json(doc).encode("utf-8"))
        print(f"WROTE {tokens_path} (schema v{SCHEMA_VERSION}, sha256={doc['source_sha256'][:12]}...)")

    if not tokens_path.is_file():
        print(f"ERROR: Missing canonical token file at {tokens_path}", file=sys.stderr)
        return 1

    try:
        doc = json.loads(tokens_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"ERROR: Invalid JSON in {tokens_path}: {exc}", file=sys.stderr)
        return 1

    errors = validate_tokens_document(doc, css_path)
    if errors:
        print("NATIVE TOKEN VALIDATION FAILED (0 drift required):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    root = repo_root_from_script()
    staging = root / DEFAULT_GENERATED_REL
    apple_files = render_apple(doc)
    desktop_files = render_desktop(doc)
    android_files = render_android(doc, package=args.android_package)

    if args.check:
        diffs: list[str] = []
        has_explicit = bool(args.out_apple or args.out_desktop or args.out_android)
        if not has_explicit:
            diffs.extend(check_tree(staging / "apple", apple_files, check_xcassets_extras=True))
            diffs.extend(check_tree(staging / "desktop", desktop_files))
            diffs.extend(check_tree(staging / "android", android_files))
        else:
            if args.out_apple:
                diffs.extend(check_tree(args.out_apple, apple_files, check_xcassets_extras=True))
            if args.out_desktop:
                diffs.extend(check_tree(args.out_desktop, desktop_files))
            if args.out_android:
                diffs.extend(check_tree(args.out_android, android_files))
        if diffs:
            print("GENERATED TOKEN DRIFT DETECTED:", file=sys.stderr)
            for d in diffs:
                print(f"  - {d}", file=sys.stderr)
            return 1
        total_files = (
            (len(apple_files) + len(desktop_files) + len(android_files))
            if not has_explicit
            else (
                (len(apple_files) if args.out_apple else 0)
                + (len(desktop_files) if args.out_desktop else 0)
                + (len(android_files) if args.out_android else 0)
            )
        )
        print(
            f"OK: tokens.native.json v{SCHEMA_VERSION} verified against {DEFAULT_SOURCE_PALETTE} "
            f"(66/66 sRGB in-gamut tokens, 0.0000 drift, P3 boost + HC + CVD+ + springs/haptics/16+1 symbols, "
            f"{total_files} generated files matched byte-for-byte)."
        )
        return 0

    if args.all:
        n_a = write_tree(staging / "apple", apple_files)
        n_d = write_tree(staging / "desktop", desktop_files)
        n_k = write_tree(staging / "android", android_files)
        print(
            f"WROTE staging outputs under {staging}: "
            f"apple={n_a} files, desktop={n_d} files, android={n_k} files."
        )

    if args.out_apple:
        n = write_tree(args.out_apple, apple_files)
        print(f"WROTE {n} Apple token files to {args.out_apple}")
    if args.out_desktop:
        n = write_tree(args.out_desktop, desktop_files)
        print(f"WROTE {n} Desktop token files to {args.out_desktop}")
    if args.out_android:
        n = write_tree(args.out_android, android_files)
        print(f"WROTE {n} Android token files to {args.out_android}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
