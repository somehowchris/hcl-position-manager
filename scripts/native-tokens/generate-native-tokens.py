#!/usr/bin/env python3
"""Canonical Glacier Ledger ("Firn & Ice") native design-token generator and verifier.

Zero external dependencies (Python 3 stdlib only).

Reads the shared tonal families, field roles, scale and preference overrides
from `apps/web/src/styles/tokens.css`, validates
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
import os
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = "1.0.0"
DEFAULT_SOURCE_PALETTE = "apps/web/src/styles/tokens.css"
DEFAULT_TOKENS_REL = "design-tokens/tokens.native.json"
DEFAULT_GENERATED_REL = "design-tokens/generated"
DEFAULT_ANDROID_PACKAGE = "dev.hpm.glacier.tokens"

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from palette import (
    CVD_PLUS, HIGH_CONTRAST, REQUIRED_TOKENS as TOKEN_ORDER,
    col as oklch_to_lin_srgb, declarations, enc as encode_companded,
    in_gamut as in_srgb_gamut, parse_tokens_css, validate_themes,
)

LIGHT_OUTLINE_REQUIRED = {
    "signal-core": "tone-signal-border", "tone-signal-solid": "tone-signal-border",
    "saffron-mark": "tone-saffron-border", "tone-saffron-solid": "tone-saffron-border",
    "ttl-warning": "tone-saffron-border",
}
AMBIENT = ("dot-grid-ink", "lane-tint-a", "lane-tint-b")
APP_TARGETS = {
    "apple": "apps/apple/Packages/HpmGlacierKit/Sources/HpmGlacierKit/Tokens",
    "desktop": "apps/desktop/crates/hpm-desktop-theme/src",
    "android": "apps/android/core/glacier-design/src/main/kotlin/dev/hpm/glacier/tokens",
}

# CSS Color 4 linear sRGB -> linear Display P3 (D65) matrix.
M_SRGB_TO_P3: tuple[tuple[float, float, float], ...] = (
    (0.822461969, 0.177538031, 0.0),
    (0.033194199, 0.966805801, 0.0),
    (0.017082631, 0.072397441, 0.910519928),
)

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
        "ios_ax3_pt": [30.0, 32.0],
        "ios_ax5_pt": [34.0, 36.0],
        "watchos_pt": [18.0, 20.0],
        "android_m3_role": "headlineSmall",
        "tabular_nums": False,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.verdict",
        "key": "verdict",
        "ios_ax3_pt": [52.0, 56.0],
        "ios_ax5_pt": [60.0, 64.0],
        "watchos_pt": [22.0, 24.0],
        "android_m3_role": "displayLarge",
        "tabular_nums": False,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.pageTitle",
        "key": "page_title",
        "ios_ax3_pt": [44.0, 48.0],
        "ios_ax5_pt": [52.0, 56.0],
        "watchos_pt": [20.0, 22.0],
        "android_m3_role": "displayMedium",
        "tabular_nums": False,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.figure",
        "key": "figure",
        "ios_ax3_pt": [36.0, 42.0],
        "ios_ax5_pt": [44.0, 50.0],
        "watchos_pt": [24.0, 28.0],
        "android_m3_role": "headlineLarge",
        "tabular_nums": True,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.title",
        "key": "title",
        "ios_ax3_pt": [23.0, 28.0],
        "ios_ax5_pt": [28.0, 34.0],
        "watchos_pt": [16.0, 19.0],
        "android_m3_role": "titleLarge",
        "tabular_nums": False,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.bodyLg",
        "key": "body_lg",
        "ios_ax3_pt": [24.0, 31.0],
        "ios_ax5_pt": [32.0, 40.0],
        "watchos_pt": [15.0, 19.0],
        "android_m3_role": "bodyLarge",
        "tabular_nums": False,
        "max_measure_ch": 68,
    },
    {
        "id": "glacier.body",
        "key": "body",
        "ios_ax3_pt": [21.0, 27.0],
        "ios_ax5_pt": [28.0, 35.0],
        "watchos_pt": [14.0, 17.0],
        "android_m3_role": "bodyMedium",
        "tabular_nums": False,
        "max_measure_ch": 68,
    },
    {
        "id": "glacier.label",
        "key": "label",
        "ios_ax3_pt": [19.0, 24.0],
        "ios_ax5_pt": [24.0, 30.0],
        "watchos_pt": [12.0, 15.0],
        "android_m3_role": "labelLarge",
        "tabular_nums": False,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.code",
        "key": "code",
        "ios_ax3_pt": [17.0, 24.0],
        "ios_ax5_pt": [21.0, 28.0],
        "watchos_pt": [11.0, 14.0],
        "android_m3_role": "bodySmall",
        "tabular_nums": True,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.hash",
        "key": "hash",
        "ios_ax3_pt": [16.0, 21.0],
        "ios_ax5_pt": [19.0, 25.0],
        "watchos_pt": [11.0, 13.0],
        "android_m3_role": "labelSmall",
        "tabular_nums": True,
        "max_measure_ch": None,
    },
    {
        "id": "glacier.axisTick",
        "mobile_tracking_em": 0.0,
        "italic": False,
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


_REPO_ROOT: pathlib.Path = pathlib.Path(__file__).resolve().parent.parent.parent


def repo_root_from_script() -> pathlib.Path:
    return _REPO_ROOT


# ---------------------------------------------------------------------------
# Exact OKLCH / Oklab / sRGB / Display P3 / HSLA / WCAG / Machado-2009 math
# ---------------------------------------------------------------------------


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


_M_P3_00, _M_P3_01, _M_P3_02 = M_SRGB_TO_P3[0]
_M_P3_10, _M_P3_11, _M_P3_12 = M_SRGB_TO_P3[1]
_M_P3_20, _M_P3_21, _M_P3_22 = M_SRGB_TO_P3[2]
_DEG_TO_RAD, _COS, _SIN, _GAMMA_INV = math.pi / 180.0, math.cos, math.sin, 1.0 / 2.4
_HEX2_LO: tuple[str, ...] = tuple(f"{i:02x}" for i in range(256))
_HEX2_HI: tuple[str, ...] = tuple(f"{i:02X}" for i in range(256))
_AMBIENT_RE = re.compile(r"oklch\(([\d.]+) ([\d.]+) ([\d.]+) / ([\d.]+)\)")
_TOKEN_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(TOKEN_ORDER)}
_MODE_SPECS: tuple[tuple[str, tuple[tuple[int, str, str], ...]], ...] = tuple(
    (prefix, tuple((_TOKEN_INDEX[n], n, s) for n in TOKEN_ORDER if (s := t.get(n)) is not None and s != n))
    for prefix, t in (("", {}), ("high_contrast_", HIGH_CONTRAST), ("cvd_plus_", CVD_PLUS), ("high_contrast_cvd_plus_", CVD_PLUS | HIGH_CONTRAST))
)


def compute_color_record(
    oklch: tuple[float, float, float],
    alpha: float = 1.0,
) -> dict[str, Any]:
    l_val, c_val, h_val = oklch
    hr = h_val * _DEG_TO_RAD
    a_ok = c_val * _COS(hr)
    b_ok = c_val * _SIN(hr)
    l_ = l_val + 0.3963377774 * a_ok + 0.2158037573 * b_ok
    m_ = l_val - 0.1055613458 * a_ok - 0.0638541728 * b_ok
    s_ = l_val - 0.0894841775 * a_ok - 1.2914855480 * b_ok
    l3, m3, s3 = l_**3, m_**3, s_**3
    r = 4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3
    g = -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3
    b = -0.0041960863 * l3 - 0.7034186147 * m3 + 1.7076147010 * s3

    sr = 0.0 if r <= 0.0 else (1.0 if r >= 1.0 else (12.92 * r if r <= 0.0031308 else 1.055 * (r**_GAMMA_INV) - 0.055))
    sg = 0.0 if g <= 0.0 else (1.0 if g >= 1.0 else (12.92 * g if g <= 0.0031308 else 1.055 * (g**_GAMMA_INV) - 0.055))
    sb = 0.0 if b <= 0.0 else (1.0 if b >= 1.0 else (12.92 * b if b <= 0.0031308 else 1.055 * (b**_GAMMA_INV) - 0.055))
    u0 = round(sr * 255)
    u1 = round(sg * 255)
    u2 = round(sb * 255)
    a_clamped = 0.0 if alpha < 0.0 else (1.0 if alpha > 1.0 else alpha)
    a_u8 = round(a_clamped * 255)

    p0 = _M_P3_00 * r + _M_P3_01 * g + _M_P3_02 * b
    p1 = _M_P3_10 * r + _M_P3_11 * g + _M_P3_12 * b
    p2 = _M_P3_20 * r + _M_P3_21 * g + _M_P3_22 * b
    pr = 0.0 if p0 <= 0.0 else (1.0 if p0 >= 1.0 else (12.92 * p0 if p0 <= 0.0031308 else 1.055 * (p0**_GAMMA_INV) - 0.055))
    pg = 0.0 if p1 <= 0.0 else (1.0 if p1 >= 1.0 else (12.92 * p1 if p1 <= 0.0031308 else 1.055 * (p1**_GAMMA_INV) - 0.055))
    pb = 0.0 if p2 <= 0.0 else (1.0 if p2 >= 1.0 else (12.92 * p2 if p2 <= 0.0031308 else 1.055 * (p2**_GAMMA_INV) - 0.055))

    maxc = sr if sr >= sg else sg
    if sb > maxc:
        maxc = sb
    minc = sr if sr <= sg else sg
    if sb < minc:
        minc = sb
    sumc = maxc + minc
    lum_v = sumc * 0.5
    if minc == maxc:
        h = 0.0
        sat = 0.0
    else:
        rangec = maxc - minc
        sat = rangec / sumc if lum_v <= 0.5 else rangec / (2.0 - maxc - minc)
        if sr == maxc:
            h = (sg - sb) / rangec
        elif sg == maxc:
            h = 2.0 + (sb - sr) / rangec
        else:
            h = 4.0 + (sr - sg) / rangec
        h = (h / 6.0) % 1.0
    r_fn = round
    a4 = r_fn(alpha, 4)
    return {
        "oklch": [r_fn(l_val, 4), r_fn(c_val, 4), r_fn(h_val, 2)],
        "alpha": a4,
        "srgb_hex": "#" + _HEX2_LO[u0] + _HEX2_LO[u1] + _HEX2_LO[u2],
        "argb_u32": "0x" + _HEX2_HI[a_u8] + _HEX2_HI[u0] + _HEX2_HI[u1] + _HEX2_HI[u2],
        "srgb_u8": [u0, u1, u2],
        "srgb_float": [r_fn(sr, 4), r_fn(sg, 4), r_fn(sb, 4)],
        "display_p3": [r_fn(pr, 4), r_fn(pg, 4), r_fn(pb, 4)],
        "gpui_hsla": [r_fn(h, 4), r_fn(sat, 4), r_fn(lum_v, 4), a4],
        "in_gamut": -1e-12 <= r <= 1.0 + 1e-12 and -1e-12 <= g <= 1.0 + 1e-12 and -1e-12 <= b <= 1.0 + 1e-12,
    }


def typography_roles(css: str, theme: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Keep native Dynamic Type, watch and M3 metadata alongside the shared scale."""
    if theme is None:
        theme = declarations(css, "@theme static")

    def pair(token: str) -> list[float]:
        return [float(theme[token + suffix].removesuffix("rem")) * 16 for suffix in ("", "--line-height")]

    roles = {role["key"]: role.copy() for role in TYPOGRAPHY_ROLES}
    for key, template in {
        "figure-xl": "figure", "section": "title", "control": "body", "table": "body",
        "editorial": "verdict", "prose": "body_lg", "page": "page_title",
        "verdict-mobile": "verdict", "page-mobile": "page_title",
    }.items():
        name = to_snake(key)
        roles[name] = dict(roles[template], id=f"glacier.{to_camel(key)}", key=name)
    for name, role in roles.items():
        if name == "axis_tick":
            continue
        key = {"brand": "section", "body_lg": "prose", "page_title": "page"}.get(name, name.replace("_", "-"))
        desktop = f"text-{key}"
        mobile = f"{desktop}-mobile" if f"{desktop}-mobile" in theme else desktop

        role["desktop_px"] = role["macos_pt"] = pair(desktop)
        role["android_sp"] = role["ios_default_pt"] = pair(mobile)
        role["weight"] = int(theme[desktop + "--font-weight"])
        role["tracking_em"] = float(theme[desktop + "--letter-spacing"].removesuffix("em"))
        role["mobile_tracking_em"] = float(theme[mobile + "--letter-spacing"].removesuffix("em"))
        role["voice"] = "display" if key == "editorial" else "mono" if key in ("code", "hash") else "sans"
        role["italic"] = key == "editorial"
        role["escalate_to_new_york_at_ax3"] = role["omit_serif_on_watch"] = role["italic"]
        role["tabular_nums"] = role["tabular_nums"] or key == "table"
    return list(roles.values())


def build_tokens_document(css_path: pathlib.Path, source_palette_rel: str = DEFAULT_SOURCE_PALETTE) -> dict[str, Any]:
    raw = css_path.read_bytes()
    css = raw.decode("utf-8")
    themes = parse_tokens_css(css)
    report = validate_themes(themes, str(css_path))
    if report["violations"]:
        raise ValueError("Palette validation failed: " + ", ".join(report["violations"]))

    color_schemes = {}
    modes = {}
    metrics = {}
    ambient_records = {}
    layer = css.split("@layer tokens {", 1)[1].split("@media (forced-colors:", 1)[0]
    rec_cache: dict[tuple[float, float, float], dict[str, Any]] = {}
    mode_base_cache: dict[tuple[float, float, float], dict[str, Any]] = {}
    for scheme, colors in themes.items():
        table: dict[str, dict[str, Any]] = {}
        base_mode_entries: dict[str, dict[str, Any]] = {}
        is_light = scheme == "light"
        for name in TOKEN_ORDER:
            oklch = colors[name]
            base_rec = rec_cache.get(oklch)
            if base_rec is None:
                base_rec = compute_color_record(oklch)
                rec_cache[oklch] = base_rec
                mode_base_cache[oklch] = {
                    "oklch": base_rec["oklch"],
                    "alpha": base_rec["alpha"],
                    "srgb_hex": base_rec["srgb_hex"],
                    "argb_u32": base_rec["argb_u32"],
                    "display_p3": base_rec["display_p3"],
                    "gpui_hsla": base_rec["gpui_hsla"],
                }
            has_outline = is_light and name in LIGHT_OUTLINE_REQUIRED
            has_garnet = "garnet" in name
            if has_outline or has_garnet:
                record = base_rec.copy()
                if has_outline:
                    record["mandatory_outline_light"] = LIGHT_OUTLINE_REQUIRED[name]
                    record["mandatory_outline_light_pt"] = 1.5
                if has_garnet:
                    record["authority_restricted"] = True
                table[name] = record
            else:
                table[name] = base_rec
            base_mode_entries[name] = mode_base_cache[oklch]
        color_schemes[scheme] = table
        data = report["themes"][scheme]
        metrics[scheme] = {k: v for k, v in data.items() if k != "tokens"}
        for prefix, overrides in _MODE_SPECS:
            if not overrides:
                modes[scheme] = base_mode_entries
                continue
            resolved = base_mode_entries.copy()
            for _, name, source in overrides:
                entry = base_mode_entries[source].copy()
                entry["resolved_from"] = source
                resolved[name] = entry
            modes[prefix + scheme] = resolved

        props = declarations(layer, ":root" if is_light else '[data-scheme="dark"]')
        ambient_records[scheme] = {}
        for name in AMBIENT:
            match = _AMBIENT_RE.fullmatch(props.get(name, ""))
            if not match:
                raise ValueError(f"missing {scheme} tint --{name}")
            l, c, h, a = map(float, match.groups())
            record = compute_color_record((l, c, h), a)
            if not record["in_gamut"] or not 0 <= a <= 1:
                raise ValueError(f"invalid {scheme} tint --{name}")
            ambient_records[scheme][name] = record

    theme = declarations(css, "@theme static")
    radii = {k[7:]: float(v[:-3]) * 16 for k, v in theme.items() if k.startswith("radius-") and v.endswith("rem")}

    minus_char = chr(0x2212)
    swiss_group_char = chr(0x2019)
    em_dash = chr(0x2014)
    ge_char = chr(0x2265)

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "schema_version": SCHEMA_VERSION,
        "brand": "Glacier Ledger - Swiss × Panelo × Lonser",
        "spec_ref": "docs/specs/10-ui-ux-design-system.md",
        "source_palette": source_palette_rel,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "invariants": {
            "srgb_in_gamut_count": 2 * len(TOKEN_ORDER),
            "tokens_per_scheme": len(TOKEN_ORDER),
            "allow_list_count": 0,
            "garnet_authority_restricted_to": ["hazard_slab", "certificate_expired"],
            "mandatory_light_outlines": {
                k: {"stroke_token": v, "stroke_pt": 1.5} for k, v in LIGHT_OUTLINE_REQUIRED.items()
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
                "ambient_tints": ambient_records,
            },
            "overrides": {
                "increased_contrast": {
                    **HIGH_CONTRAST,
                    "chrome_translucency": "opaque_surface",
                    "control_border_pt": 2.0,
                },
                "cvd_plus": {
                    **CVD_PLUS,
                    "ttl_fill_rest_and_warn": "ink",
                    "caution_border": "tone-saffron-border",
                    "status_glyph_size_pt": 20,
                    "force_categorical_patterns": True,
                },
            },
            "hcl_syntax_palette": {
                "editor_surface": "surface",
                "gutter_surface": "well",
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
                    "italic_permitted": True,
                    "apple": "Instrument Serif",
                    "apple_ax3_fallback": "New York",
                    "watchos": "SF Compact",
                    "linux": "Instrument Serif",
                    "windows": "Instrument Serif",
                    "android": "Instrument Serif",
                    "fallback": ["Georgia", "Times New Roman", "serif"],
                    "usage": "One editorial phrase in an introduction or clean verdict",
                },
                "sans": {
                    "family": "Geist Sans",
                    "weights": [400, 450, 500, 550],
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
            "roles": typography_roles(css, theme),
            "dynamic_type_scale": list(DYNAMIC_TYPE_LADDER),
        },
        "motion": {
            "springs": EXPECTED_SPRINGS,
            "seal": {
                "draw_ms": 340,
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
                    "trigger": "Local REVM issues verified SimulationCertificate (synchronized with 340ms Seal ring)",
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
                    "web_popover_alpha": 1.0,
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
                "control_border_pt": 2.0,
                "focus_ring_pt": 2.0,
                "focus_ring_offset_pt": 3.0,
                "focus_ring_token": "action",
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
            **radii,
            "chip": radii["control"],
            "badge": radii["control"],
            "input": radii["control"],
            "web_card": radii["panel"],
            "card": radii["panel"],
            "watch_card": radii["panel"],
            "pill": 9999,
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
                "shadow": {"token": "ink", "x": 0, "y": 4, "blur": 16, "spread": -8, "alpha": 0.12},
            },
            "e2": {
                "role": "Temporary opaque overlay",
                "radius_pt": radii["sheet"],
                "border_token": "line-control",
                "border_width_px": 1.0,
                "shadow": {"token": "ink", "x": 0, "y": 12, "blur": 32, "spread": -12, "alpha": 0.18},
            },
            "glow": {
                "max_claimants_per_viewport": 1,
                "priority_order": ["armed_sign", "live_node", "now_marker", "active_selection"],
                "stroke_pt": 2,
                "stroke_token": "tone-signal-border",
                "halo": {"kind": "flat_ring", "spread": 4, "token": "tone-signal-bg"},
            },
        },
        "touch_targets": {
            "ios_pt": 44,
            "ipados_pt": 44,
            "watchos_pt": 44,
            "android_dp": 48,
            "desktop_px": 24,
            "desktop_recommended_pt": 28,
            "desktop_dense_row_px": 32,
            "desktop_row_px": 40,
            "desktop_primary_cta_px": 44,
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


def validate_tokens_document(doc: dict[str, Any], css_path: pathlib.Path) -> list[str]:
    """Verify every field, including generated sRGB, P3, eight modes and platform metadata."""
    expected = build_tokens_document(css_path)
    return [f"{key} drift vs {css_path}" for key in sorted(set(doc) | set(expected))
            if key not in doc or key not in expected or doc[key] != expected[key]]



# ---------------------------------------------------------------------------
# Identifier casing helpers
# ---------------------------------------------------------------------------


def to_snake(name: str) -> str:
    return name.replace("-", "_").replace(".", "_")


def _to_camel_uncached(name: str) -> str:
    norm = name.replace("-", "_").replace(".", "_")
    if "_" not in norm:
        return norm
    parts = norm.split("_")
    return parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:])


def _to_pascal_uncached(name: str) -> str:
    norm = name.replace("-", "_").replace(".", "_")
    if "_" not in norm:
        return norm[:1].upper() + norm[1:]
    return "".join(p[:1].upper() + p[1:] for p in norm.split("_"))


_KNOWN_IDENT_KEYS: tuple[str, ...] = (
    *TOKEN_ORDER, *AMBIENT, *EXPECTED_HAPTICS, "snappy", "smooth", "bouncy",
    *(sym["state"] for sym in EXPECTED_STATUS_SYMBOLS), EXPECTED_BRAND_SYMBOL["state"],
    *(role["key"] for role in TYPOGRAPHY_ROLES),
    "unit", "xs", "sm", "md", "lg", "xl", "section", "section_lg",
    "hairline_px", "hairline_retina_pt", "hazard_band_pt", "ttl_track_height_pt",
    "mobile_export_bar_min_pt", "sidebar_min_pt", "sidebar_max_pt",
    "inspector_min_pt", "inspector_max_pt", "menubar_width_pt",
    "hazard_band", "ttl_track_height", "mobile_export_bar_min",
)
_SNAKE_KNOWN: dict[str, str] = {k: to_snake(k) for k in _KNOWN_IDENT_KEYS}
_CAMEL_KNOWN: dict[str, str] = {k: _to_camel_uncached(k) for k in _KNOWN_IDENT_KEYS}
_PASCAL_KNOWN: dict[str, str] = {k: _to_pascal_uncached(k) for k in _KNOWN_IDENT_KEYS}


def _swift_mode_expr(name: str) -> str:
    value = _CAMEL_KNOWN[name]
    if name in CVD_PLUS:
        value = f"isCvdPlus ? {_CAMEL_KNOWN[CVD_PLUS[name]]} : {value}"
    if name in HIGH_CONTRAST:
        value = f"isIncreasedContrast ? {_CAMEL_KNOWN[HIGH_CONTRAST[name]]} : {value}"
    return value


_SWIFT_ASSET_CASES: str = "\n".join(f'    case {_CAMEL_KNOWN[n]} = "{n}"' for n in TOKEN_ORDER)
_SWIFT_PALETTE_FIELDS: str = "\n".join(f"    public let {_CAMEL_KNOWN[n]}: Color" for n in TOKEN_ORDER)
_SWIFT_PALETTE_RESOLVE_BODY: str = "\n".join((
    *(
        f"        let {_CAMEL_KNOWN[n]} = isDark ? GlacierRawTokens.Dark.{_CAMEL_KNOWN[n]}.displayP3Color : GlacierRawTokens.Light.{_CAMEL_KNOWN[n]}.displayP3Color"
        for n in (*TOKEN_ORDER, *AMBIENT)
    ),
    "        return GlacierPalette(",
    *(f"            {_CAMEL_KNOWN[n]}: {_swift_mode_expr(n)}," for n in TOKEN_ORDER),
))
_RUST_PALETTE_FIELDS: str = "\n".join(
    f"    /// Token `--{n}`.\n    pub {_SNAKE_KNOWN[n]}: ColorToken," for n in TOKEN_ORDER
)
_RUST_RESOLVE_OVERRIDES: str = "\n".join((
    "        if matches!(config.cvd, CvdPreference::Plus) {",
    *(f"            p.{_SNAKE_KNOWN[n]} = p.{_SNAKE_KNOWN[t]};" for n, t in CVD_PLUS.items()),
    "        }",
    "        if matches!(config.contrast, ContrastPreference::More) {",
    *(f"            p.{_SNAKE_KNOWN[n]} = p.{_SNAKE_KNOWN[t]};" for n, t in HIGH_CONTRAST.items()),
    "        }",
))
_RUST_SEMANTIC_ARRAY: str = "\n".join(f"            self.{_SNAKE_KNOWN[n]}," for n in TOKEN_ORDER)
_RUST_THEME_FIELDS: str = "\n".join(
    f"    /// `Hsla` for `--{n}`.\n    pub {_SNAKE_KNOWN[n]}: Hsla," for n in TOKEN_ORDER
)
_RUST_THEME_FROM_CONFIG: str = "\n".join(
    f"            {_SNAKE_KNOWN[n]}: p.{_SNAKE_KNOWN[n]}.hsla," for n in TOKEN_ORDER
)
_KT_SCHEME_FIELDS: str = "\n".join(f"    val {_CAMEL_KNOWN[n]}: Color," for n in TOKEN_ORDER)
_KT_GLANCE_FIELDS: str = "\n".join(f"    val {_CAMEL_KNOWN[n]}: GlacierGlanceColorPair," for n in TOKEN_ORDER)


def to_camel(name: str) -> str:
    hit = _CAMEL_KNOWN.get(name)
    return hit if hit is not None else _to_camel_uncached(name)


def to_pascal(name: str) -> str:
    hit = _PASCAL_KNOWN.get(name)
    return hit if hit is not None else _to_pascal_uncached(name)


def fmt_rust_u32_hex(argb_str: str) -> str:
    # argb_str is "0xAARRGGBB" -> "0xAARR_GGBB" for clippy::unreadable_literal.
    digits = argb_str[2:].upper()
    return f"0x{digits[:4]}_{digits[4:]}"


def fmt_f(val: float) -> str:
    return f"{val:.4f}"


def fmt_swift_float(val: float) -> str:
    return f"{val:.4f}"


def fmt_kotlin_float(val: float) -> str:
    return f"{val:.4f}f"


def fmt_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


_JSON_ENCODER = json.JSONEncoder(indent=2, ensure_ascii=False)
_S_BODY_TMPL = (
    '        "oklch": [\n          %s,\n          %s,\n          %s\n        ],\n'
    '        "alpha": %s,\n        "srgb_hex": "%s",\n        "argb_u32": "%s",\n'
    '        "srgb_u8": [\n          %d,\n          %d,\n          %d\n        ],\n'
    '        "srgb_float": [\n          %s,\n          %s,\n          %s\n        ],\n'
    '        "display_p3": [\n          %s,\n          %s,\n          %s\n        ],\n'
    '        "gpui_hsla": [\n          %s,\n          %s,\n          %s,\n          %s\n        ],\n'
    '        "in_gamut": %s'
)
_M_BODY_TMPL = (
    '          "oklch": [\n            %s,\n            %s,\n            %s\n          ],\n'
    '          "alpha": %s,\n          "srgb_hex": "%s",\n          "argb_u32": "%s",\n'
    '          "display_p3": [\n            %s,\n            %s,\n            %s\n          ],\n'
    '          "gpui_hsla": [\n            %s,\n            %s,\n            %s,\n            %s\n          ]'
)


def _fmt_scheme_and_modes_chunks(color: dict[str, Any]) -> tuple[bytes, bytes, tuple[bytes, ...]]:
    """Serialize color.light, color.dark, and color.modes as pure ASCII byte chunks matching fmt_json."""
    body_cache: dict[tuple[Any, ...], tuple[str, str]] = {}
    scheme_bytes: list[bytes] = []
    mode_base_lists: dict[str, list[str]] = {}
    mode_bodies_by_scheme: dict[str, dict[str, str]] = {}
    s_tmpl, m_tmpl = _S_BODY_TMPL, _M_BODY_TMPL

    for scheme in ("light", "dark"):
        table = color[scheme]
        items: list[str] = []
        base_m_items: list[str] = []
        m_bodies: dict[str, str] = {}
        for name in TOKEN_ORDER:
            rec = table[name]
            ok, argb_s, alpha = rec["oklch"], rec["argb_u32"], rec["alpha"]
            key = (argb_s, ok[0], ok[1], ok[2], alpha)
            cached = body_cache.get(key)
            if cached is None:
                u, sf, dp, hs = rec["srgb_u8"], rec["srgb_float"], rec["display_p3"], rec["gpui_hsla"]
                ig, hex_s = ("true" if rec["in_gamut"] else "false"), rec["srgb_hex"]
                ok0, ok1, ok2, a_s = str(ok[0]), str(ok[1]), str(ok[2]), str(alpha)
                dp0, dp1, dp2 = str(dp[0]), str(dp[1]), str(dp[2])
                hs0, hs1, hs2, hs3 = str(hs[0]), str(hs[1]), str(hs[2]), str(hs[3])
                cached = (
                    s_tmpl % (ok0, ok1, ok2, a_s, hex_s, argb_s, u[0], u[1], u[2], sf[0], sf[1], sf[2], dp0, dp1, dp2, hs0, hs1, hs2, hs3, ig),
                    m_tmpl % (ok0, ok1, ok2, a_s, hex_s, argb_s, dp0, dp1, dp2, hs0, hs1, hs2, hs3),
                )
                body_cache[key] = cached
            s_body, m_body = cached
            m_bodies[name] = m_body
            base_m_items.append(f'        "{name}": {{\n{m_body}\n        }}')
            extra = ""
            if "mandatory_outline_light" in rec:
                extra += f',\n        "mandatory_outline_light": "{rec["mandatory_outline_light"]}",\n        "mandatory_outline_light_pt": {rec["mandatory_outline_light_pt"]}'
            if "authority_restricted" in rec:
                extra += f',\n        "authority_restricted": {"true" if rec["authority_restricted"] else "false"}'
            items.append(f'      "{name}": {{\n{s_body}{extra}\n      }}')
        scheme_bytes.append(("{\n" + ",\n".join(items) + "\n    }").encode("ascii"))
        mode_base_lists[scheme] = base_m_items
        mode_bodies_by_scheme[scheme] = m_bodies

    mode_chunks: list[bytes] = [b"{\n"]
    first_mode = True
    for scheme in ("light", "dark"):
        base_items, m_bodies = mode_base_lists[scheme], mode_bodies_by_scheme[scheme]
        for prefix, overrides in _MODE_SPECS:
            if not overrides:
                items_s = base_items
            else:
                items_s = base_items.copy()
                for idx, name, source in overrides:
                    items_s[idx] = f'        "{name}": {{\n{m_bodies[source]},\n          "resolved_from": "{source}"\n        }}'
            block = (f'      "{prefix}{scheme}": {{\n' + ",\n".join(items_s) + "\n      }").encode("ascii")
            if first_mode:
                first_mode = False
            else:
                mode_chunks.append(b",\n")
            mode_chunks.append(block)
    mode_chunks.append(b"\n    }")
    return scheme_bytes[0], scheme_bytes[1], tuple(mode_chunks)


def _canonical_tokens_json_chunks(doc: dict[str, Any]) -> tuple[bytes, ...]:
    """Encode canonical tokens.native.json into UTF-8/ASCII chunks without PEP-393 UCS-2 widening."""
    color = doc["color"]
    light_b, dark_b, mode_chunks = _fmt_scheme_and_modes_chunks(color)
    shallow_doc = dict(doc)
    shallow_doc["color"] = {
        "light": "__HPM_LIGHT__", "dark": "__HPM_DARK__", "modes": "__HPM_MODES__",
        "derived_aliases": color["derived_aliases"], "overrides": color["overrides"],
        "hcl_syntax_palette": color["hcl_syntax_palette"], "verification_metrics": color["verification_metrics"],
    }
    skel = _JSON_ENCODER.encode(shallow_doc) + "\n"
    p0, rest = skel.split('"__HPM_LIGHT__"', 1)
    p1, rest = rest.split('"__HPM_DARK__"', 1)
    p2, p3 = rest.split('"__HPM_MODES__"', 1)
    return (p0.encode("utf-8"), light_b, p1.encode("utf-8"), dark_b, p2.encode("utf-8"), *mode_chunks, p3.encode("utf-8"))


def fmt_canonical_tokens_json_bytes(doc: dict[str, Any]) -> bytes:
    """Emit UTF-8 bytes bit-identical to fmt_json(doc).encode('utf-8') for build_tokens_document()."""
    return b"".join(_canonical_tokens_json_chunks(doc))


def _raw_matches_canonical_doc(raw_bytes: bytes, doc: dict[str, Any]) -> bool:
    """Verify raw_bytes == fmt_json(doc).encode('utf-8') chunk-by-chunk with zero 520 KB join buffer."""
    chunks = _canonical_tokens_json_chunks(doc)
    total = 0
    for chunk in chunks:
        total += len(chunk)
    if total != len(raw_bytes):
        return False
    startswith = raw_bytes.startswith
    offset = 0
    for chunk in chunks:
        if not startswith(chunk, offset):
            return False
        offset += len(chunk)
    return True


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


_XCASSETS_ROOT_JSON = '{\n  "info": {\n    "author": "glacier-token-forge",\n    "version": 1\n  }\n}\n'
_U8_NORM4: tuple[str, ...] = tuple(f"{c / 255.0:.4f}" for c in range(256))
_XC_P3_DARK = (
    '    {\n      "appearances": [\n        {\n          "appearance": "luminosity",\n          "value": "dark"\n        }\n      ],\n'
    '      "color": {\n        "color-space": "display-p3",\n        "components": {\n'
)
_XC_SRGB_DARK = (
    '    {\n      "appearances": [\n        {\n          "appearance": "luminosity",\n          "value": "dark"\n        }\n      ],\n'
    '      "color": {\n        "color-space": "srgb",\n        "components": {\n'
)
_XC_P3_HIGH = (
    '    {\n      "appearances": [\n        {\n          "appearance": "contrast",\n          "value": "high"\n        }\n      ],\n'
    '      "color": {\n        "color-space": "display-p3",\n        "components": {\n'
)
_XC_SRGB_HIGH = (
    '    {\n      "appearances": [\n        {\n          "appearance": "contrast",\n          "value": "high"\n        }\n      ],\n'
    '      "color": {\n        "color-space": "srgb",\n        "components": {\n'
)
_XC_P3_DH = (
    '    {\n      "appearances": [\n        {\n          "appearance": "luminosity",\n          "value": "dark"\n        },\n'
    '        {\n          "appearance": "contrast",\n          "value": "high"\n        }\n      ],\n'
    '      "color": {\n        "color-space": "display-p3",\n        "components": {\n'
)
_XC_SRGB_DH = (
    '    {\n      "appearances": [\n        {\n          "appearance": "luminosity",\n          "value": "dark"\n        },\n'
    '        {\n          "appearance": "contrast",\n          "value": "high"\n        }\n      ],\n'
    '      "color": {\n        "color-space": "srgb",\n        "components": {\n'
)
_XC_TAIL_P3 = '        }\n      },\n      "display-gamut": "display-P3",\n      "idiom": "universal"\n    },\n'
_XC_TAIL_SRGB = '        }\n      },\n      "display-gamut": "sRGB",\n      "idiom": "universal"\n    },\n'
_XC_TAIL_LAST = (
    '        }\n      },\n      "display-gamut": "sRGB",\n      "idiom": "universal"\n    }\n'
    '  ],\n  "info": {\n    "author": "glacier-token-forge",\n    "version": 1\n  },\n  "properties": {\n    "localizable": false\n  }\n}\n'
)


def render_apple_xcassets(doc: dict[str, Any]) -> dict[str, str]:
    files: dict[str, str] = {"Colors.xcassets/Contents.json": _XCASSETS_ROOT_JSON}
    light_base = doc["color"]["light"]
    dark_base = doc["color"]["dark"]
    hc_map = doc["color"]["overrides"]["increased_contrast"]
    u8_norm = _U8_NORM4
    body_cache: dict[tuple[Any, ...], str] = {}

    for name in TOKEN_ORDER:
        l_std = light_base[name]
        d_std = dark_base[name]
        hc_target = hc_map.get(name, name)
        l_hc = light_base[hc_target]
        d_hc = dark_base[hc_target]

        lp = l_std["display_p3"]
        dp = d_std["display_p3"]
        lhp = l_hc["display_p3"]
        dhp = d_hc["display_p3"]
        key = (
            l_std["argb_u32"], d_std["argb_u32"], l_hc["argb_u32"], d_hc["argb_u32"],
            lp[0], lp[1], lp[2], dp[0], dp[1], dp[2],
            lhp[0], lhp[1], lhp[2], dhp[0], dhp[1], dhp[2],
        )
        rendered = body_cache.get(key)
        if rendered is None:
            lu = l_std["srgb_u8"]
            du = d_std["srgb_u8"]
            lhu = l_hc["srgb_u8"]
            dhu = d_hc["srgb_u8"]
            rendered = (
                '{\n  "colors": [\n'
                '    {\n      "color": {\n        "color-space": "display-p3",\n        "components": {\n'
                f'          "alpha": "1.000",\n          "blue": "{lp[2]:.4f}",\n          "green": "{lp[1]:.4f}",\n          "red": "{lp[0]:.4f}"\n'
                f'{_XC_TAIL_P3}'
                '    {\n      "color": {\n        "color-space": "srgb",\n        "components": {\n'
                f'          "alpha": "1.000",\n          "blue": "{u8_norm[lu[2]]}",\n          "green": "{u8_norm[lu[1]]}",\n          "red": "{u8_norm[lu[0]]}"\n'
                f'{_XC_TAIL_SRGB}'
                f'{_XC_P3_DARK}'
                f'          "alpha": "1.000",\n          "blue": "{dp[2]:.4f}",\n          "green": "{dp[1]:.4f}",\n          "red": "{dp[0]:.4f}"\n'
                f'{_XC_TAIL_P3}'
                f'{_XC_SRGB_DARK}'
                f'          "alpha": "1.000",\n          "blue": "{u8_norm[du[2]]}",\n          "green": "{u8_norm[du[1]]}",\n          "red": "{u8_norm[du[0]]}"\n'
                f'{_XC_TAIL_SRGB}'
                f'{_XC_P3_HIGH}'
                f'          "alpha": "1.000",\n          "blue": "{lhp[2]:.4f}",\n          "green": "{lhp[1]:.4f}",\n          "red": "{lhp[0]:.4f}"\n'
                f'{_XC_TAIL_P3}'
                f'{_XC_SRGB_HIGH}'
                f'          "alpha": "1.000",\n          "blue": "{u8_norm[lhu[2]]}",\n          "green": "{u8_norm[lhu[1]]}",\n          "red": "{u8_norm[lhu[0]]}"\n'
                f'{_XC_TAIL_SRGB}'
                f'{_XC_P3_DH}'
                f'          "alpha": "1.000",\n          "blue": "{dhp[2]:.4f}",\n          "green": "{dhp[1]:.4f}",\n          "red": "{dhp[0]:.4f}"\n'
                f'{_XC_TAIL_P3}'
                f'{_XC_SRGB_DH}'
                f'          "alpha": "1.000",\n          "blue": "{u8_norm[dhu[2]]}",\n          "green": "{u8_norm[dhu[1]]}",\n          "red": "{u8_norm[dhu[0]]}"\n'
                f'{_XC_TAIL_LAST}'
            )
            body_cache[key] = rendered
        files[f"Colors.xcassets/{name}.colorset/Contents.json"] = rendered

    return files


def render_apple_swift(doc: dict[str, Any]) -> str:
    sha = doc["source_sha256"]
    light = doc["color"]["light"]
    dark = doc["color"]["dark"]
    ambient = doc["color"]["derived_aliases"]["ambient_tints"]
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
        "// Palette and type scale: SPEC-10. Platform metadata: SPEC-16.",
        "",
        "import SwiftUI",
        "",
        "/// Provenance and invariant metadata for the compiled Glacier Ledger token set.",
        "public enum GlacierTokenMetadata: Sendable {",
        f'    public static let schemaVersion: String = "{doc["schema_version"]}"',
        f'    public static let sourcePalette: String = "{doc["source_palette"]}"',
        f'    public static let sourceSha256: String = "{sha}"',
        f"    public static let inGamutTokenCount: Int = {2 * len(TOKEN_ORDER)}",
        f"    public static let semanticTokenCountPerScheme: Int = {len(TOKEN_ORDER)}",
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
        _SWIFT_ASSET_CASES,
    ]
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
            "/// Verified Swiss colour tables in sRGB and Display P3.",
            "public enum GlacierRawTokens: Sendable {",
        ]
    )

    swift_tail_cache: dict[tuple[Any, ...], str] = {}
    swift_fp = _SWIFT_FIELD_PREFIX
    swift_ap = _SWIFT_AMB_PREFIX
    s_tmpl = _SWIFT_COLOR_TAIL_TMPL
    sa_tmpl = _SWIFT_AMB_TAIL_TMPL
    for scheme, cap_scheme, table in (("light", "Light", light), ("dark", "Dark", dark)):
        lines.append(f"    public enum {cap_scheme}: Sendable {{")
        for name in TOKEN_ORDER:
            e = table[name]
            ok = e["oklch"]
            argb = e["argb_u32"]
            key = (argb, ok[0], ok[1], ok[2])
            tail = swift_tail_cache.get(key)
            if tail is None:
                sf = e["srgb_float"]
                p3 = e["display_p3"]
                tail = s_tmpl % (
                    e["srgb_hex"], argb,
                    sf[0], sf[1], sf[2],
                    p3[0], p3[1], p3[2],
                    ok[0], ok[1], ok[2],
                )
                swift_tail_cache[key] = tail
            lines.append(swift_fp[name] + tail)
        # Retain the old accessor without adding a separate wide-gamut colour.
        lines.append("        public static let signalCoreP3Boost = signalCore")
        amb_scheme = ambient[scheme]
        for tname in AMBIENT:
            te = amb_scheme[tname]
            sf = te["srgb_float"]
            p3 = te["display_p3"]
            ok = te["oklch"]
            lines.append(
                swift_ap[tname]
                + sa_tmpl % (
                    te["srgb_hex"], te["argb_u32"],
                    sf[0], sf[1], sf[2],
                    p3[0], p3[1], p3[2],
                    ok[0], ok[1], ok[2], te["alpha"],
                )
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
    lines.append(_SWIFT_PALETTE_FIELDS)
    lines.extend(
        [
            "    public let signalCoreP3Boost: Color",
            "    public let ctaForeground: Color",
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
        ]
    )
    lines.append(_SWIFT_PALETTE_RESOLVE_BODY)
    lines.extend(
        [
            "            signalCoreP3Boost: signalCore,",
            "            ctaForeground: ctaFg,",
            "            dotGridInk: dotGridInk,",
            "            laneTintA: laneTintA,",
            "            laneTintB: laneTintB,",
            "            ttlFillRest: isCvdPlus ? ink : ttlNominal,",
            "            ttlFillWarn: isCvdPlus ? ink : ttlWarning,",
            "            ttlFillExpired: garnetMark,",
            "            cautionBorder: toneSaffronBorder,",
            "            watchBezelGround: Color(.sRGB, red: 0.0, green: 0.0, blue: 0.0, opacity: 1.0),",
            "            appearance: appearance,",
            "            statusGlyphSizePt: isCvdPlus ? 20.0 : 16.0,",
            "            controlBorderPt: isIncreasedContrast ? 2.0 : 1.0,",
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
    for key in radius:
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
            "    public let italic: Bool",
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
            f'italic: {str(role.get("italic", False)).lower()}, tabularNums: {tnum}, escalateToNewYorkAtAx3: {esc})'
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


_SWIFT_FIELD_PREFIX: dict[str, str] = {n: f'        public static let {_CAMEL_KNOWN[n]} = GlacierColorValue(name: "{n}' for n in TOKEN_ORDER}
_SWIFT_AMB_PREFIX: dict[str, str] = {n: f'        public static let {_CAMEL_KNOWN[n]} = GlacierColorValue(name: "{n}' for n in AMBIENT}
_SWIFT_COLOR_TAIL_TMPL = '", srgbHex: "%s", argbU32: %s, srgbRed: %.4f, srgbGreen: %.4f, srgbBlue: %.4f, p3Red: %.4f, p3Green: %.4f, p3Blue: %.4f, oklchL: %.4f, oklchC: %.4f, oklchH: %.2f)'
_SWIFT_AMB_TAIL_TMPL = '", srgbHex: "%s", argbU32: %s, srgbRed: %.4f, srgbGreen: %.4f, srgbBlue: %.4f, p3Red: %.4f, p3Green: %.4f, p3Blue: %.4f, oklchL: %.4f, oklchC: %.4f, oklchH: %.2f, alpha: %.4f)'
_RUST_FIELD_PREFIX: dict[str, str] = {n: f'        {_SNAKE_KNOWN[n]}: ColorToken {{\n            name: "{n}' for n in TOKEN_ORDER}
_RUST_AMB_PREFIX: dict[str, str] = {n: f'        {_SNAKE_KNOWN[n]}: ColorToken {{\n            name: "{n}' for n in AMBIENT}
_RUST_COLOR_TAIL_TMPL = (
    '",\n            hex: "%s",\n            argb_u32: 0x%s_%s,\n'
    "            srgb_u8: SrgbU8::new(%d, %d, %d, %d),\n            rgba: Rgba::new(%.4f, %.4f, %.4f, %.4f),\n"
    "            display_p3: DisplayP3::new(%.4f, %.4f, %.4f, %.4f),\n            hsla: Hsla::new(%.4f, %.4f, %.4f, %.4f),\n"
    "            oklch: Oklch::new(%.4f, %.4f, %.2f, %.4f),\n        },"
)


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
    ambient = doc["color"]["derived_aliases"]["ambient_tints"]
    springs = doc["motion"]["springs"]
    seal = doc["motion"]["seal"]
    spacing = doc["spacing_pt"]
    radius = doc["radius_pt"]
    tt = doc["touch_targets"]
    status_syms = doc["symbols"]["status"]
    brand_sym = doc["symbols"]["brand"]

    rust_tail_cache: dict[tuple[Any, ...], str] = {}
    rust_field_prefix = _RUST_FIELD_PREFIX
    rust_amb_prefix = _RUST_AMB_PREFIX
    r_tmpl = _RUST_COLOR_TAIL_TMPL

    lines: list[str] = [
        "//! GENERATED FILE - DO NOT EDIT BY HAND.",
        "//!",
        "//! Source: `design-tokens/tokens.native.json` (schema `1.0.0`) <- `apps/web/src/styles/tokens.css`.",
        f"//! Source SHA-256: `{sha}`.",
        "//! Generator: `scripts/native-tokens/generate-native-tokens.py`.",
        "//! Palette and type scale: `SPEC-10`. Platform metadata: `SPEC-16`.",
        "//!",
        "//! Zero `unsafe`, zero `dyn`, zero runtime float conversions, and zero `as` casts.",
        "//! Works directly with GPUI (`gpui::hsla(c.h, c.s, c.l, c.a)`) or Iced (`rgba` / `srgb_u8`).",
        "",
        "#![forbid(unsafe_code)]",
        "#![allow(clippy::approx_constant)]",
        "",
        "/// Canonical token schema version.",
        f'pub const SCHEMA_VERSION: &str = "{doc["schema_version"]}";',
        "/// Canonical CSS palette source path relative to workspace root.",
        f'pub const SOURCE_PALETTE: &str = "{doc["source_palette"]}";',
        "/// Exact SHA-256 digest of `apps/web/src/styles/tokens.css` verified at generation time.",
        f'pub const SOURCE_SHA256: &str = "{sha}";',
        "/// Total verified `sRGB` in-gamut tokens in both schemes.",
        f"pub const IN_GAMUT_TOKEN_COUNT: usize = {2 * len(TOKEN_ORDER)};",
        "/// Verified semantic tokens per color scheme.",
        f"pub const TOKENS_PER_SCHEME: usize = {len(TOKEN_ORDER)};",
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
        "    /// Archival parchment and Swiss ultramarine.",
        "    Light,",
        "    /// Blue-black slate and luminous cobalt.",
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
            "    /// Clockwise draw duration in milliseconds (`340`).",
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
            "    /// Canonical `340ms` Seal ring draw specification.",
            "    pub const fn draw_340ms() -> Self {",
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
    for key in radius:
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
            "    /// Opt-in editorial italic.",
            "    pub italic: bool,",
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
                f"        italic: {str(role.get('italic', False)).lower()},",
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
    lines.append(_RUST_PALETTE_FIELDS)
    lines.extend(
        [
            "    /// Compatibility alias of the verified signal core in Display P3.",
            "    pub signal_core_p3_boost: ColorToken,",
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
            "    /// Caution band border (stable in all modes).",
            "    pub caution_border: ColorToken,",
            "    /// Active appearance, contrast, `CVD+`, and transparency configuration.",
            "    pub config: ThemeConfig,",
            "}",
            "",
            "impl GlacierPalette {",
        ]
    )
    for scheme, const_name, table in (("light", "LIGHT", light), ("dark", "DARK", dark)):
        lines.append(f"    /// Baseline `{scheme}` palette ({len(TOKEN_ORDER)} verified `sRGB` in-gamut tokens).")
        lines.append(f"    pub const {const_name}: Self = Self {{")
        tok_tail: dict[str, str] = {}
        for seq, src_tbl, pref_map, record_tok in ((TOKEN_ORDER, table, rust_field_prefix, True), (AMBIENT, ambient[scheme], rust_amb_prefix, False)):
            if not record_tok:
                lines.append('        signal_core_p3_boost: ColorToken {\n            name: "signal-core-p3-boost' + tok_tail["signal-core"])
            for name in seq:
                entry = src_tbl[name]
                ok, alpha, argb_raw = entry["oklch"], entry["alpha"], entry["argb_u32"]
                key = (argb_raw, ok[0], ok[1], ok[2], alpha)
                tail = rust_tail_cache.get(key)
                if tail is None:
                    u8, sf, p3, hsla = entry["srgb_u8"], entry["srgb_float"], entry["display_p3"], entry["gpui_hsla"]
                    digits = argb_raw[2:].upper()
                    tail = r_tmpl % (
                        entry["srgb_hex"], digits[:4], digits[4:], u8[0], u8[1], u8[2], round(alpha * 255),
                        sf[0], sf[1], sf[2], alpha, p3[0], p3[1], p3[2], alpha,
                        hsla[0], hsla[1], hsla[2], hsla[3], ok[0], ok[1], ok[2], alpha,
                    )
                    rust_tail_cache[key] = tail
                if record_tok:
                    tok_tail[name] = tail
                lines.append(pref_map[name] + tail)
        lines.append('        ttl_fill_rest: ColorToken {\n            name: "ttl-fill-rest' + tok_tail["ttl-nominal"])
        lines.append('        ttl_fill_warn: ColorToken {\n            name: "ttl-fill-warn' + tok_tail["ttl-warning"])
        lines.append('        ttl_fill_expired: ColorToken {\n            name: "ttl-fill-expired' + tok_tail["garnet-mark"])
        lines.append('        caution_border: ColorToken {\n            name: "caution-border' + tok_tail["tone-saffron-border"])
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
        ]
    )
    lines.append(_RUST_RESOLVE_OVERRIDES)
    lines.extend(
        [
            "        p.ttl_fill_rest = p.ttl_nominal;",
            "        p.ttl_fill_warn = p.ttl_warning;",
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
            "    /// Returns all canonical semantic color tokens in specification order.",
            "    pub const fn semantic_tokens(&self) -> [ColorToken; TOKENS_PER_SCHEME] {",
            "        [",
        ]
    )
    lines.append(_RUST_SEMANTIC_ARRAY)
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
            "            ContrastPreference::More => 2.0,",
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
    lines.append(_RUST_THEME_FIELDS)
    lines.extend(
        [
            "    /// TTL meter resting fill (`ink` under `CVD+`).",
            "    pub ttl_fill_rest: Hsla,",
            "    /// TTL meter warning fill (`<= 20s`; `ink` under `CVD+`).",
            "    pub ttl_fill_warn: Hsla,",
            "    /// TTL meter expired fill (Garnet).",
            "    pub ttl_fill_expired: Hsla,",
            "    /// Caution band border (stable in all modes).",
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
    lines.append(_RUST_THEME_FROM_CONFIG)
    lines.extend(
        [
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


def kotlin_mode_value(name: str, glance: bool = False) -> str:
    def ref(token: str) -> str:
        return "p" + to_pascal(token) if glance else to_camel(token)

    value = ref(name)
    if name in CVD_PLUS:
        value = f"if (isCvdPlus) {ref(CVD_PLUS[name])} else {value}"
    if name in HIGH_CONTRAST:
        value = f"if (isHighContrast) {ref(HIGH_CONTRAST[name])} else {value}"
    return value


_KT_MODE_STD: dict[str, str] = {n: kotlin_mode_value(n, glance=False) for n in TOKEN_ORDER}
_KT_MODE_GLANCE: dict[str, str] = {n: kotlin_mode_value(n, glance=True) for n in TOKEN_ORDER}
_KT_RESOLVE_BODY: str = "\n".join((
    *(
        f"    val {_CAMEL_KNOWN[n]} = if (isDark) GlacierDarkColors.{_PASCAL_KNOWN[n]} else GlacierLightColors.{_PASCAL_KNOWN[n]}"
        for n in TOKEN_ORDER
    ),
    "    return GlacierColorScheme(",
    *(f"        {_CAMEL_KNOWN[n]} = {_KT_MODE_STD[n]}," for n in TOKEN_ORDER),
))
_KT_GLANCE_RETURN_BODY: str = "\n".join(
    f"                {_CAMEL_KNOWN[n]} = {_KT_MODE_GLANCE[n]}," for n in TOKEN_ORDER
)


def render_android_kotlin(doc: dict[str, Any], package: str) -> str:
    sha = doc["source_sha256"]
    light = doc["color"]["light"]
    dark = doc["color"]["dark"]
    ambient = doc["color"]["derived_aliases"]["ambient_tints"]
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
        "// Palette and type scale: SPEC-10. Platform metadata: SPEC-16.",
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
        f"    const val IN_GAMUT_TOKEN_COUNT: Int = {2 * len(TOKEN_ORDER)}",
        f"    const val SEMANTIC_TOKEN_COUNT_PER_SCHEME: Int = {len(TOKEN_ORDER)}",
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
        lines.append(f"/** Verified {scheme.capitalize()} scheme ARGB colors ({len(TOKEN_ORDER)} canonical in-gamut tokens). */")
        lines.append(f"object {obj_name} {{")
        pascal_map = _PASCAL_KNOWN
        for name in TOKEN_ORDER:
            e = table[name]
            lines.append(f"    val {pascal_map[name]}: Color = Color({e['argb_u32']}L) // {e['srgb_hex']}")
        amb_scheme = ambient[scheme]
        for tname in AMBIENT:
            te = amb_scheme[tname]
            lines.append(f"    val {pascal_map[tname]}: Color = Color({te['argb_u32']}L) // alpha {te['alpha']:.3f}")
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
    lines.append(_KT_SCHEME_FIELDS)
    lines.extend(
        [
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
        ]
    )
    lines.append(_KT_RESOLVE_BODY)
    lines.extend(
        [
            "        dotGridInk = if (isDark) GlacierDarkColors.DotGridInk else GlacierLightColors.DotGridInk,",
            "        laneTintA = if (isDark) GlacierDarkColors.LaneTintA else GlacierLightColors.LaneTintA,",
            "        laneTintB = if (isDark) GlacierDarkColors.LaneTintB else GlacierLightColors.LaneTintB,",
            "        ttlFillRest = if (isCvdPlus) ink else ttlNominal,",
            "        ttlFillWarn = if (isCvdPlus) ink else ttlWarning,",
            "        ttlFillExpired = garnetMark,",
            "        cautionBorder = toneSaffronBorder,",
            "        statusGlyphSize = if (isCvdPlus) 20.dp else 16.dp,",
            "        controlBorder = if (isHighContrast) 2.dp else 1.dp,",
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
    lines.append(_KT_GLANCE_FIELDS)
    lines.extend(
        [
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
        ]
    )
    pascal_map = _PASCAL_KNOWN
    for name in TOKEN_ORDER:
        p_name = pascal_map[name]
        lines.append(
            f"            val p{p_name} = GlacierGlanceColorPair("
            f"GlacierLightColors.{p_name}, GlacierDarkColors.{p_name}, {light[name]['argb_u32']}L, {dark[name]['argb_u32']}L)"
        )
    lines.extend(
        [
            "            return GlacierGlancePalette(",
        ]
    )
    lines.append(_KT_GLANCE_RETURN_BODY)
    lines.extend(
        [
            "                ttlFillRest = if (isCvdPlus) pInk else pTtlNominal,",
            "                ttlFillWarn = if (isCvdPlus) pInk else pTtlWarning,",
            "                ttlFillExpired = pGarnetMark,",
            "                cautionBorder = pToneSaffronBorder,",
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
        wt = f"FontWeight({role['weight']})"
        style = "fontStyle = androidx.compose.ui.text.font.FontStyle.Italic, " if role.get("italic") else ""
        feat = '"tnum, lnum"' if role["tabular_nums"] else "null"
        sz, lh = role["android_sp"]
        tr = role["mobile_tracking_em"]
        lines.append(
            f"        {to_camel(role['key'])} = TextStyle("
            f"fontFamily = {fam}, fontWeight = {wt}, {style}"
            f"fontSize = {sz:g}.sp, lineHeight = {lh:g}.sp, "
            f"letterSpacing = ({tr:g}).em, fontFeatureSettings = {feat}),"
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
    for key in radius:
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
# Small runtime mirrors for targets without the full native palette.
# ---------------------------------------------------------------------------


def render_ambient_swift(doc: dict[str, Any]) -> str:
    """WidgetKit and watchOS share Swift models without linking the app package."""
    names = (
        "canvas", "surface", "raised", "well", "ink", "ink-2", "ink-3", "line-hair", "line-control",
        "glacier", "glacier-field", "action", "on-action", "hcl-keyword", "signal-core", "signal-ink",
        "signal-wash", "lagoon-ink", "lagoon-mark", "saffron-ink", "saffron-mark", "garnet-ink",
        "garnet-mark", "garnet-wash",
    )
    lines = ["// Generated by generate-native-tokens.py. Do not edit.", "import SwiftUI", "",
             "extension HpmAmbientColors {"]
    for scheme in ("light", "dark"):
        for name in names:
            red, green, blue = doc["color"][scheme][name]["srgb_float"]
            lines.append(f"    public static let {scheme}{to_pascal(name)} = "
                         f"Color(red: {red:.4f}, green: {green:.4f}, blue: {blue:.4f})")
    return "\n".join([*lines, "}", ""])


def render_web_typescript(doc: dict[str, Any]) -> str:
    """Maintain the existing numeric token export for non-CSS consumers."""
    lines = [
        "// Generated by generate-native-tokens.py from tokens.css. Do not edit.",
        'import type { ColorScheme, OklchTuple } from "./tokens";', "",
        "export const GLACIER_OKLCH_TOKENS = {",
    ]
    ok_cache: dict[tuple[float, float, float], str] = {}
    color = doc["color"]
    for scheme in ("light", "dark"):
        lines.append(f"  {scheme}: {{")
        table = color[scheme]
        for name in TOKEN_ORDER:
            ok = table[name]["oklch"]
            key = (ok[0], ok[1], ok[2])
            tail = ok_cache.get(key)
            if tail is None:
                tail = f'": {{ l: {ok[0]:g}, c: {ok[1]:g}, h: {ok[2]:g} }},'
                ok_cache[key] = tail
            lines.append(f'    "{name}{tail}')
        lines.append("  },")
    lines.extend([
        "} as const satisfies Record<ColorScheme, Record<string, OklchTuple>>;", "",
        "export type GlacierTokenName = keyof typeof GLACIER_OKLCH_TOKENS.light;", "",
    ])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# File emission & byte-for-byte drift checking
# ---------------------------------------------------------------------------


def write_tree(out_dir: pathlib.Path, files: dict[str, str]) -> int:
    out_str = os.fspath(out_dir)
    os.makedirs(out_str, exist_ok=True)
    created_dirs: set[str] = {out_str}
    join = os.path.join
    dirname = os.path.dirname
    for rel, content in files.items():
        dest = join(out_str, rel)
        parent = dirname(dest)
        if parent not in created_dirs:
            os.makedirs(parent, exist_ok=True)
            created_dirs.add(parent)
        with open(dest, "wb") as fh:
            fh.write(content.encode("utf-8"))
    return len(files)


_ONLY_CONTENTS_JSON: list[str] = ["Contents.json"]


def _read_fd_bytes(fd: int, need: int) -> bytes:
    actual = os.read(fd, need + 1)
    if len(actual) <= need:
        return actual
    chunks = [actual]
    while chunk := os.read(fd, 65536):
        chunks.append(chunk)
    return b"".join(chunks)


def _check_file_bytes(dest: str, expected_bytes: bytes, diffs: list[str]) -> None:
    try:
        fd = os.open(dest, os.O_RDONLY)
    except OSError:
        diffs.append(f"missing generated file: {dest}")
        return
    try:
        actual_bytes = _read_fd_bytes(fd, len(expected_bytes))
    except IsADirectoryError:
        diffs.append(f"missing generated file: {dest}")
        return
    finally:
        os.close(fd)
    if actual_bytes != expected_bytes:
        diffs.append(f"byte drift in {dest}: actual={hashlib.sha256(actual_bytes).hexdigest()[:12]} expected={hashlib.sha256(expected_bytes).hexdigest()[:12]}")


def _diff_sort_key(msg: str) -> str:
    return msg[24:] if msg.startswith("missing generated file: ") else msg[14:].split(":", 1)[0]


def check_tree(
    out_dir: pathlib.Path,
    files: dict[str, str],
    check_xcassets_extras: bool = False,
    _encoded: dict[str, bytes] | None = None,
) -> list[str]:
    out_str = os.fspath(out_dir)
    if not os.path.isdir(out_str):
        return [f"missing generated output directory: {out_dir}"]
    diffs: list[str] = []
    join = os.path.join
    encoded = _encoded if _encoded is not None else {k: v.encode("utf-8") for k, v in files.items()}
    if not check_xcassets_extras:
        for rel, expected_bytes in encoded.items():
            _check_file_bytes(join(out_str, rel), expected_bytes, diffs)
        if diffs:
            diffs.sort(key=_diff_sort_key)
        return diffs

    xc_str = join(out_str, "Colors.xcassets")
    colorset_bytes: dict[str, bytes] = {}
    root_contents_bytes: bytes | None = None
    expected_xc_count = 0
    for rel, expected_bytes in encoded.items():
        if rel.startswith("Colors.xcassets/"):
            expected_xc_count += 1
            sub = rel[16:]
            if sub == "Contents.json":
                root_contents_bytes = expected_bytes
            elif sub.endswith("/Contents.json") and sub.count("/") == 1:
                colorset_bytes[sub[:-14]] = expected_bytes
        else:
            _check_file_bytes(join(out_str, rel), expected_bytes, diffs)

    seen_xc = 0
    stale: list[str] = []
    if os.path.isdir(xc_str):
        o_open, o_read, o_close, rdonly, listdir = os.open, os.read, os.close, os.O_RDONLY, os.listdir
        cs_get, enc_get = colorset_bytes.get, encoded.get
        fallback_stack: list[tuple[str, str]] = []
        with os.scandir(xc_str) as it:
            for entry in it:
                ename = entry.name
                if ename == "Contents.json" and root_contents_bytes is not None and not entry.is_dir(follow_symlinks=False):
                    if entry.is_file():
                        seen_xc += 1
                        _check_file_bytes(entry.path, root_contents_bytes, diffs)
                    continue
                exp = cs_get(ename)
                if exp is not None and entry.is_dir(follow_symlinks=False):
                    epath = entry.path
                    try:
                        children = listdir(epath)
                    except OSError:
                        children = []
                    if children == _ONLY_CONTENTS_JSON:
                        dest = epath + "/Contents.json"
                        try:
                            fd = o_open(dest, rdonly)
                        except OSError:
                            fallback_stack.append((epath, "Colors.xcassets/" + ename))
                            continue
                        try:
                            actual = o_read(fd, len(exp) + 1)
                            if len(actual) > len(exp):
                                chunks = [actual]
                                while chunk := o_read(fd, 65536):
                                    chunks.append(chunk)
                                actual = b"".join(chunks)
                        except IsADirectoryError:
                            o_close(fd)
                            fallback_stack.append((epath, "Colors.xcassets/" + ename))
                            continue
                        o_close(fd)
                        seen_xc += 1
                        if actual != exp:
                            diffs.append(f"byte drift in {dest}: actual={hashlib.sha256(actual).hexdigest()[:12]} expected={hashlib.sha256(exp).hexdigest()[:12]}")
                        continue
                    fallback_stack.append((epath, "Colors.xcassets/" + ename))
                    continue
                if entry.is_dir(follow_symlinks=False):
                    fallback_stack.append((entry.path, "Colors.xcassets/" + ename))
                elif entry.is_file():
                    e_b = enc_get("Colors.xcassets/" + ename)
                    if e_b is None:
                        stale.append(f"unexpected stale asset file: {entry.path}")
                    else:
                        seen_xc += 1
                        _check_file_bytes(entry.path, e_b, diffs)
        while fallback_stack:
            cur_dir, cur_rel = fallback_stack.pop()
            with os.scandir(cur_dir) as it2:
                for entry in it2:
                    erel = f"{cur_rel}/{entry.name}"
                    if entry.is_dir(follow_symlinks=False):
                        fallback_stack.append((entry.path, erel))
                    elif entry.is_file():
                        e_b = enc_get(erel)
                        if e_b is None:
                            stale.append(f"unexpected stale asset file: {entry.path}")
                        else:
                            seen_xc += 1
                            _check_file_bytes(entry.path, e_b, diffs)

    if seen_xc != expected_xc_count:
        for rel in sorted(encoded):
            if rel.startswith("Colors.xcassets/"):
                dest = join(out_str, rel)
                if not os.path.isfile(dest):
                    diffs.append(f"missing generated file: {dest}")
    if diffs:
        diffs.sort(key=_diff_sort_key)
    if stale:
        stale.sort()
        diffs.extend(stale)
    return diffs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    root = repo_root_from_script()
    raw_argv = sys.argv[1:] if argv is None else argv
    if raw_argv == ["--check"]:
        return argparse.Namespace(
            tokens=root / DEFAULT_TOKENS_REL, css=root / DEFAULT_SOURCE_PALETTE,
            write_json=False, all=False, out_apple=None, out_desktop=None, out_android=None,
            android_package=DEFAULT_ANDROID_PACKAGE, check=True,
        )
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
        help="Update staging outputs and all three native app token directories.",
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

    expected_doc: dict[str, Any] | None = None
    expected_json_bytes: bytes | None = None
    if args.write_json:
        try:
            expected_doc = build_tokens_document(css_path)
        except (KeyError, ValueError, IndexError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        expected_json_bytes = fmt_canonical_tokens_json_bytes(expected_doc)
        tokens_path.parent.mkdir(parents=True, exist_ok=True)
        tokens_path.write_bytes(expected_json_bytes)
        print(f"WROTE {tokens_path} (schema v{SCHEMA_VERSION}, sha256={expected_doc['source_sha256'][:12]}...)")

    try:
        with open(tokens_path, "rb") as fh:
            raw_tokens_bytes = fh.read()
    except OSError:
        print(f"ERROR: Missing canonical token file at {tokens_path}", file=sys.stderr)
        return 1

    if expected_doc is None:
        try:
            expected_doc = build_tokens_document(css_path)
        except (KeyError, ValueError, IndexError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    matches_canonical = (
        raw_tokens_bytes == expected_json_bytes
        if expected_json_bytes is not None
        else _raw_matches_canonical_doc(raw_tokens_bytes, expected_doc)
    )
    if matches_canonical:
        doc = expected_doc
        del raw_tokens_bytes, expected_json_bytes
    else:
        del expected_json_bytes
        try:
            doc = json.loads(raw_tokens_bytes.decode("utf-8"))
        except json.JSONDecodeError as exc:
            print(f"ERROR: Invalid JSON in {tokens_path}: {exc}", file=sys.stderr)
            return 1
        del raw_tokens_bytes
        errors = [
            f"{key} drift vs {css_path}"
            for key in sorted(set(doc) | set(expected_doc))
            if key not in doc or key not in expected_doc or doc[key] != expected_doc[key]
        ]
        if errors:
            print("NATIVE TOKEN VALIDATION FAILED (0 drift required):", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
    del expected_doc

    root = repo_root_from_script()
    staging = root / DEFAULT_GENERATED_REL

    if args.check:
        explicit_dirs = [
            (key, out)
            for key, out in (
                ("apple", args.out_apple),
                ("desktop", args.out_desktop),
                ("android", args.out_android),
            )
            if out
        ]
        diffs: list[str] = []
        total_files = 0
        if explicit_dirs:
            for key, directory in explicit_dirs:
                files = (
                    render_apple(doc)
                    if key == "apple"
                    else render_desktop(doc)
                    if key == "desktop"
                    else render_android(doc, package=args.android_package)
                )
                total_files += len(files)
                diffs.extend(check_tree(directory, files, check_xcassets_extras=key == "apple"))
        else:
            for key, files in (
                ("apple", render_apple(doc)),
                ("desktop", render_desktop(doc)),
                ("android", render_android(doc, package=args.android_package)),
            ):
                enc = {k: v.encode("utf-8") for k, v in files.items()}
                is_apple = key == "apple"
                total_files += 2 * len(files)
                diffs.extend(check_tree(staging / key, files, check_xcassets_extras=is_apple, _encoded=enc))
                diffs.extend(check_tree(root / APP_TARGETS[key], files, check_xcassets_extras=is_apple, _encoded=enc))
            ambient_files = {"HpmAmbientColors.generated.swift": render_ambient_swift(doc)}
            web_files = {"palette.generated.ts": render_web_typescript(doc)}
            total_files += len(ambient_files) + len(web_files)
            diffs.extend(check_tree(root / "apps/apple/Shared", ambient_files))
            diffs.extend(check_tree(root / "apps/web/src/styles", web_files))
        if diffs:
            print("GENERATED TOKEN DRIFT DETECTED:", file=sys.stderr)
            for d in diffs:
                print(f"  - {d}", file=sys.stderr)
            return 1
        print(
            f"OK: tokens.native.json v{SCHEMA_VERSION} verified against {DEFAULT_SOURCE_PALETTE} "
            f"({2 * len(TOKEN_ORDER)} sRGB in-gamut tokens, 0.0000 drift, P3 + HC + CVD+ + springs/haptics/16+1 symbols, "
            f"{total_files} generated files matched byte-for-byte)."
        )
        return 0

    apple_files = render_apple(doc)
    desktop_files = render_desktop(doc)
    android_files = render_android(doc, package=args.android_package)

    platforms = {"apple": apple_files, "desktop": desktop_files, "android": android_files}
    outputs = {staging / platform: files for platform, files in platforms.items()}
    outputs.update({root / APP_TARGETS[platform]: files for platform, files in platforms.items()})
    outputs[root / "apps/apple/Shared"] = {"HpmAmbientColors.generated.swift": render_ambient_swift(doc)}
    outputs[root / "apps/web/src/styles"] = {"palette.generated.ts": render_web_typescript(doc)}

    if args.all:
        count = sum(write_tree(directory, files) for directory, files in outputs.items())
        print(f"WROTE {count} generated files including staging, app targets and runtime mirrors.")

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
