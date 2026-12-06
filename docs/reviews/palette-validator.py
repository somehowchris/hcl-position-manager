#!/usr/bin/env python3
"""Validate the Glacier Ledger ("Firn & Ice") OKLCH color system (ADR-026, SPEC-10 §3 & SPEC-11 B7).

Checks enforced (fail-closed with --check, zero out-of-gamut allow-lists):
  1. 100% sRGB gamut compliance for every Light and Dark token (66 tokens = 33 per scheme).
  2. Normative WCAG 2.2 text contrast (>= 4.50:1 AA on canvas, surface, well,
     raised, and own *-wash; >= 7.00:1 AAA for --ink and --on-signal).
  3. Firn & Ice brand token checks (--glacier, --glacier-field, --on-glacier):
     --glacier on canvas & surface >= 7.00:1 AAA, --on-glacier on --glacier-field
     >= 7.00:1 AAA, primary CTA contrast (--on-glacier on --glacier Light /
     --canvas on --glacier Dark >= 7.00:1 AAA), and dE_OK >= 0.10 from --signal-core.
  4. Advisory APCA-W3 (0.0.98G-4g) Lc + font-lookup guidance (never flattens ramp).
  5. Ink hierarchy ramp step ratios (Light >= 1.45; Dark >= 1.50 on canvas).
  6. Dark/Light --signal-ink != --signal-core (dE_OK >= 0.10) AND signal
     exclusivity: every non-signal token sits >= 0.10 dE_OK from --signal-core.
  7. Normative WCAG 1.4.11 non-text contrast (>= 3.00:1) for line-control,
     semantic marks, and per-scheme CVD+ marks on canvas, surface, well, and
     raised (light signal-core & saffron-mark verified via mandatory ink outline).
  8. Per-scheme CVD+ pair validation (in-gamut, >= 3.00:1 on all 4 surfaces,
     |dL| >= 0.20, mutual luminance contrast >= 2.00:1 for achromatopsia,
     Machado-2009 dE_OK >= 0.20 across normal/protan/deutan/tritan).
  9. Machado 2009 full-severity CVD pairwise separation (>= 0.090 key pairs).
  10. Fable 5.2 anti-collision role gates: signal-ink vs ember-ink dE_OK >= 0.10,
      signal-ink vs lagoon-ink & cvd-gain-mark dE_OK >= 0.10, action vs ember-mark
      dE_OK >= 0.10, on-action on action >= 7.00:1 AAA, on-glacier on glacier-field
      >= 7.00:1 AAA, Light signal-wash vs ember-wash dE_OK >= 0.05, Dark signal-wash
      vs raised dE_OK >= 0.04, and Dark hcl-keyword gamut / AAA / ember separation.

Usage:
  python3 docs/reviews/palette-validator.py [--check] [--json] [path/to/tokens.css]
  python3 docs/reviews/palette-validator.py --check --from-spec docs/specs/10-ui-ux-design-system.md
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import pathlib
import re
import sys
from typing import Any

# Canonical SPEC-10 §3 / ADR-026 ("Firn & Ice") 66-token OKLCH palette (33 Light + 33 Dark).
CANONICAL_THEMES: dict[str, dict[str, tuple[float, float, float]]] = {
    "light": {
        "canvas": (0.952, 0.016, 76.0),
        "surface": (0.990, 0.005, 76.0),
        "raised": (0.997, 0.002, 76.0),
        "well": (0.926, 0.018, 70.0),
        "ink": (0.185, 0.024, 332.0),
        "ink-2": (0.410, 0.024, 336.0),
        "ink-3": (0.498, 0.020, 340.0),
        "line-hair": (0.855, 0.016, 62.0),
        "line-control": (0.562, 0.024, 338.0),
        "glacier": (0.310, 0.082, 338.0),
        "glacier-field": (0.208, 0.038, 329.0),
        "on-glacier": (0.980, 0.009, 76.0),
        "signal-core": (0.800, 0.090, 222.0),
        "signal-ink": (0.465, 0.110, 244.0),
        "signal-wash": (0.935, 0.032, 232.0),
        "lagoon-ink": (0.450, 0.078, 180.0),
        "lagoon-mark": (0.588, 0.104, 178.0),
        "lagoon-wash": (0.942, 0.028, 178.0),
        "ember-ink": (0.475, 0.150, 36.0),
        "ember-mark": (0.600, 0.172, 36.0),
        "ember-wash": (0.942, 0.028, 40.0),
        "saffron-ink": (0.458, 0.095, 74.0),
        "saffron-mark": (0.785, 0.142, 82.0),
        "saffron-wash": (0.950, 0.042, 86.0),
        "garnet-ink": (0.435, 0.170, 10.0),
        "garnet-mark": (0.480, 0.190, 10.0),
        "garnet-wash": (0.936, 0.028, 12.0),
        "lilac-ink": (0.455, 0.122, 318.0),
        "lilac-mark": (0.595, 0.124, 320.0),
        "lilac-wash": (0.942, 0.026, 320.0),
        "slate-mark": (0.518, 0.032, 336.0),
        "cvd-gain-mark": (0.382, 0.064, 215.0),
        "cvd-loss-mark": (0.610, 0.142, 58.0),
    },
    "dark": {
        "canvas": (0.170, 0.022, 334.0),
        "surface": (0.214, 0.026, 334.0),
        "raised": (0.256, 0.028, 334.0),
        "well": (0.138, 0.020, 334.0),
        "ink": (0.962, 0.010, 74.0),
        "ink-2": (0.794, 0.018, 355.0),
        "ink-3": (0.668, 0.018, 352.0),
        "line-hair": (0.315, 0.026, 336.0),
        "line-control": (0.568, 0.026, 342.0),
        "glacier": (0.760, 0.135, 36.0),
        "glacier-field": (0.278, 0.050, 338.0),
        "on-glacier": (0.978, 0.008, 76.0),
        "signal-core": (0.840, 0.115, 218.0),
        "signal-ink": (0.742, 0.095, 240.0),
        "signal-wash": (0.285, 0.045, 225.0),
        "lagoon-ink": (0.775, 0.110, 174.0),
        "lagoon-mark": (0.725, 0.110, 178.0),
        "lagoon-wash": (0.272, 0.040, 185.0),
        "ember-ink": (0.805, 0.115, 42.0),
        "ember-mark": (0.725, 0.145, 38.0),
        "ember-wash": (0.272, 0.048, 36.0),
        "saffron-ink": (0.862, 0.120, 85.0),
        "saffron-mark": (0.822, 0.140, 82.0),
        "saffron-wash": (0.272, 0.040, 80.0),
        "garnet-ink": (0.770, 0.132, 12.0),
        "garnet-mark": (0.630, 0.200, 10.0),
        "garnet-wash": (0.272, 0.072, 12.0),
        "lilac-ink": (0.804, 0.100, 318.0),
        "lilac-mark": (0.725, 0.120, 318.0),
        "lilac-wash": (0.272, 0.052, 318.0),
        "slate-mark": (0.632, 0.030, 338.0),
        "cvd-gain-mark": (0.605, 0.095, 200.0),
        "cvd-loss-mark": (0.862, 0.115, 75.0),
    },
}

# Canonical Dark semantic HCL keyword color (non-coral luminous mauve; Light aliases --glacier).
CANONICAL_DARK_HCL_KEYWORD: tuple[float, float, float] = (0.880, 0.045, 338.0)

REQUIRED_TOKENS: tuple[str, ...] = tuple(CANONICAL_THEMES["light"].keys())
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

MACHADO: dict[str, list[list[float]]] = {
    "protan": [
        [0.152286, 1.052583, -0.204868],
        [0.114503, 0.786281, 0.099216],
        [-0.003882, -0.048116, 1.051998],
    ],
    "deutan": [
        [0.367322, 0.860646, -0.227968],
        [0.280085, 0.672501, 0.047413],
        [-0.011820, 0.042940, 0.968881],
    ],
    "tritan": [
        [1.255528, -0.076749, -0.178779],
        [-0.078411, 0.930809, 0.147602],
        [0.004733, 0.691367, 0.303900],
    ],
}


def oklch_to_oklab(L: float, C: float, h: float) -> tuple[float, float, float]:
    hr = math.radians(h)
    return L, C * math.cos(hr), C * math.sin(hr)


def oklab_to_lin(L: float, a: float, b: float) -> tuple[float, float, float]:
    l_ = L + 0.3963377774 * a + 0.2158037573 * b
    m_ = L - 0.1055613458 * a - 0.0638541728 * b
    s_ = L - 0.0894841775 * a - 1.2914855480 * b
    l, m, s = l_**3, m_**3, s_**3
    return (
        4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
        -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
        -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s,
    )


def lin_to_oklab(r: float, g: float, b: float) -> tuple[float, float, float]:
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_, m_, s_ = (math.copysign(abs(x) ** (1 / 3), x) for x in (l, m, s))
    return (
        0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
    )


def enc(c: float) -> float:
    c = min(max(c, 0.0), 1.0)
    return 12.92 * c if c <= 0.0031308 else 1.055 * (c ** (1 / 2.4)) - 0.055


def hexof(lin: tuple[float, float, float]) -> str:
    return "#" + "".join(f"{round(enc(c) * 255):02x}" for c in lin)


def in_gamut(lin: tuple[float, float, float]) -> bool:
    return all(-0.0005 <= c <= 1.0005 for c in lin)


def lum(lin: tuple[float, float, float]) -> float:
    r, g, b = (min(max(c, 0.0), 1.0) for c in lin)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    la, lb = lum(a), lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def srgb_to_y_apca(lin: tuple[float, float, float]) -> float:
    r, g, b = (enc(c) for c in lin)
    return 0.2126729 * (r**2.4) + 0.7151522 * (g**2.4) + 0.0721750 * (b**2.4)


def apca_lc(txt_lin: tuple[float, float, float], bg_lin: tuple[float, float, float]) -> float:
    """APCA-W3 0.0.98G-4g lightness contrast (advisory; BoW positive, WoB negative)."""
    yt = srgb_to_y_apca(txt_lin)
    yb = srgb_to_y_apca(bg_lin)
    blk_thrs, blk_clmp = 0.022, 1.414
    if yt < blk_thrs:
        yt += (blk_thrs - yt) ** blk_clmp
    if yb < blk_thrs:
        yb += (blk_thrs - yb) ** blk_clmp
    if abs(yb - yt) < 0.0005:
        return 0.0
    if yb > yt:
        sapc = (yb**0.56 - yt**0.57) * 1.14
        return 0.0 if sapc < 0.1 else (sapc - 0.027) * 100.0
    sapc = (yb**0.65 - yt**0.62) * 1.14
    return 0.0 if sapc > -0.1 else (sapc + 0.027) * 100.0


def apca_font_lookup(lc: float) -> str:
    """Advisory minimum Geist Sans size/weight per APCA fontLookupAPCA tiers."""
    a = abs(lc)
    if a >= 90.0:
        return "12px/400+"
    if a >= 75.0:
        return "14px/400 or 12px/500"
    if a >= 60.0:
        return "16px/400 or 14px/500"
    if a >= 45.0:
        return "24px/400 or 18px/500"
    if a >= 40.0:
        return "metadata/large >=20px/500"
    return "non-text/decorative"


def sim(lin: tuple[float, float, float], kind: str) -> tuple[float, float, float]:
    if kind == "normal":
        return lin
    m = MACHADO[kind]
    return tuple(min(max(sum(m[i][j] * lin[j] for j in range(3)), 0.0), 1.0) for i in range(3))  # type: ignore[return-value]


def de_ok(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.dist(lin_to_oklab(*a), lin_to_oklab(*b))


def col(L: float, C: float, h: float) -> tuple[float, float, float]:
    return oklab_to_lin(*oklch_to_oklab(L, C, h))


def strip_css_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


def extract_spec_tokens_css(spec_md: str) -> str:
    """Extract the CSS fence tagged with @glacier-ledger-tokens from SPEC-10."""
    pattern = re.compile(r"```css\s*\n(.*?@glacier-ledger-tokens.*?)```", re.DOTALL)
    match = pattern.search(spec_md)
    if not match:
        raise ValueError("Could not find a ```css block containing '@glacier-ledger-tokens' in spec file.")
    return match.group(1)


def parse_tokens_css(css_text: str) -> dict[str, dict[str, tuple[float, float, float]]]:
    """Parse light/dark OKLCH tokens from tokens.css (supports light-dark() and [data-scheme] blocks).

    Skips @media (color-gamut: p3) blocks so validation checks the baseline sRGB palette.
    """
    cleaned = strip_css_comments(css_text)
    # Remove @media (color-gamut: p3) { ... } nested block safely.
    cleaned = re.sub(
        r"@media\s*\(\s*color-gamut\s*:\s*p3\s*\)\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}",
        "",
        cleaned,
        flags=re.DOTALL | re.IGNORECASE,
    )

    themes: dict[str, dict[str, tuple[float, float, float]]] = {"light": {}, "dark": {}}

    # 1. light-dark(oklch(...), oklch(...)) declarations (ignoring alpha variants like / 0.07)
    ld_re = re.compile(
        r"--([a-z0-9-]+)\s*:\s*light-dark\(\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*,\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*\)\s*;",
        re.IGNORECASE,
    )
    for m in ld_re.finditer(cleaned):
        name = m.group(1)
        if name in REQUIRED_TOKENS:
            themes["light"][name] = (float(m.group(2)), float(m.group(3)), float(m.group(4)))
            themes["dark"][name] = (float(m.group(5)), float(m.group(6)), float(m.group(7)))

    # 2. Explicit [data-scheme="light"] / [data-scheme="dark"] blocks (optional override support)
    scheme_block_re = re.compile(
        r"\[data-scheme\s*=\s*['\"]?(light|dark)['\"]?\]\s*\{([^{}]*)\}",
        re.DOTALL | re.IGNORECASE,
    )
    single_oklch_re = re.compile(
        r"--([a-z0-9-]+)\s*:\s*oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*;",
        re.IGNORECASE,
    )
    for bm in scheme_block_re.finditer(cleaned):
        scheme = bm.group(1).lower()
        body = bm.group(2)
        for tm in single_oklch_re.finditer(body):
            name = tm.group(1)
            if name in REQUIRED_TOKENS:
                themes[scheme][name] = (float(tm.group(2)), float(tm.group(3)), float(tm.group(4)))

    return themes


def parse_role_aliases(css_text: str) -> dict[str, Any]:
    """Parse Fable 5.2 semantic role aliases (--action, --on-action, --hcl-keyword) from CSS."""
    cleaned = strip_css_comments(css_text)
    cleaned = re.sub(
        r"@media\s*\(\s*forced-colors\s*:\s*active\s*\)\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}",
        "",
        cleaned,
        flags=re.DOTALL | re.IGNORECASE,
    )
    out: dict[str, Any] = {}
    for name in ("action", "on-action", "accent-system"):
        m = re.search(
            rf"--{name}\s*:\s*light-dark\(\s*var\(--([a-z0-9-]+)\)\s*,\s*var\(--([a-z0-9-]+)\)\s*\)\s*;",
            cleaned,
            flags=re.IGNORECASE,
        )
        if m:
            out[name] = {"light": m.group(1), "dark": m.group(2)}
    kw_m = re.search(
        r"--hcl-keyword\s*:\s*light-dark\(\s*var\(--([a-z0-9-]+)\)\s*,\s*"
        r"oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)\s*\)\s*;",
        cleaned,
        flags=re.IGNORECASE,
    )
    if kw_m:
        out["hcl-keyword"] = {
            "light": kw_m.group(1),
            "dark": (float(kw_m.group(2)), float(kw_m.group(3)), float(kw_m.group(4))),
        }
    return out


def validate_themes(
    themes: dict[str, dict[str, tuple[float, float, float]]],
    source_label: str,
    check_canonical_parity: bool = False,
    role_aliases: dict[str, Any] | None = None,
) -> dict[str, Any]:
    violations: list[str] = []
    report: dict[str, Any] = {
        "source": source_label,
        "status": "pass",
        "themes": {},
        "violations": violations,
    }

    for scheme in ("light", "dark"):
        if scheme not in themes:
            violations.append(f"[{scheme}] Missing scheme definition.")
            continue
        t = themes[scheme]
        missing = [tok for tok in REQUIRED_TOKENS if tok not in t]
        if missing:
            violations.append(f"[{scheme}] Missing required tokens: {', '.join(missing)}")
            continue

        if check_canonical_parity:
            for tok in REQUIRED_TOKENS:
                got = t[tok]
                exp = CANONICAL_THEMES[scheme][tok]
                if any(abs(a - b) > 1e-6 for a, b in zip(got, exp)):
                    violations.append(
                        f"[{scheme}] Token parity drift for --{tok}: parsed {got} != canonical {exp}"
                    )

        C = {k: col(*v) for k, v in t.items()}
        scheme_data: dict[str, Any] = {
            "tokens": {},
            "ramp_ratios": {},
            "brand_contrast": {},
            "text_contrast": {},
            "non_text_contrast": {},
            "signal_exclusivity": {},
            "cvd_plus": {},
            "key_cvd_pairs": {},
            "collision_gates": {},
            "advisory_pairs": {},
        }

        # 1. Gamut check (ZERO allow-lists!)
        for k in REQUIRED_TOKENS:
            v = t[k]
            ok = in_gamut(C[k])
            scheme_data["tokens"][k] = {
                "oklch": [round(v[0], 4), round(v[1], 4), round(v[2], 2)],
                "hex": hexof(C[k]),
                "in_gamut": ok,
            }
            if not ok:
                violations.append(
                    f"[{scheme}] OUT-OF-GAMUT token --{k}: oklch({v[0]:.3f} {v[1]:.3f} {v[2]:.1f})"
                )

        # 2. Ink ramp hierarchy step ratios (M7 / D12)
        cr_ink_c = contrast(C["ink"], C["canvas"])
        cr_ink2_c = contrast(C["ink-2"], C["canvas"])
        cr_ink3_c = contrast(C["ink-3"], C["canvas"])
        r12 = cr_ink_c / cr_ink2_c
        r23 = cr_ink2_c / cr_ink3_c
        min_step = 1.45 if scheme == "light" else 1.50
        scheme_data["ramp_ratios"] = {
            "ink_to_ink2": round(r12, 3),
            "ink2_to_ink3": round(r23, 3),
            "min_required": min_step,
        }
        if r12 < min_step:
            violations.append(f"[{scheme}] Ramp step ratio ink/ink-2 = {r12:.2f} (< {min_step:.2f})")
        if r23 < min_step:
            violations.append(f"[{scheme}] Ramp step ratio ink-2/ink-3 = {r23:.2f} (< {min_step:.2f})")

        # 3. Text contrast (WCAG 2.2 normative + APCA advisory)
        for fg in TEXT_TOKENS:
            bgs = list(SURFACES)
            wash = fg.replace("-ink", "-wash")
            if wash in C and wash != fg:
                bgs.append(wash)
            entries: dict[str, Any] = {}
            for bg in bgs:
                cr = contrast(C[fg], C[bg])
                lc = apca_lc(C[fg], C[bg])
                entries[bg] = {
                    "wcag": round(cr, 2),
                    "apca_lc": round(lc, 1),
                    "apca_min_font": apca_font_lookup(lc),
                }
                min_cr = 7.00 if fg == "ink" else 4.50
                if cr < min_cr:
                    violations.append(
                        f"[{scheme}] Text contrast FAIL: {fg} on {bg} = {cr:.2f}:1 (< {min_cr:.2f}:1)"
                    )
            scheme_data["text_contrast"][fg] = entries

        on_sig_tok = "ink" if scheme == "light" else "well"
        on_sig_cr = contrast(C[on_sig_tok], C["signal-core"])
        on_sig_lc = apca_lc(C[on_sig_tok], C["signal-core"])
        scheme_data["text_contrast"]["on-signal"] = {
            "signal-core": {
                "wcag": round(on_sig_cr, 2),
                "apca_lc": round(on_sig_lc, 1),
                "apca_min_font": apca_font_lookup(on_sig_lc),
            }
        }
        if on_sig_cr < 7.00:
            violations.append(
                f"[{scheme}] on-signal ({on_sig_tok}) on signal-core = {on_sig_cr:.2f}:1 (< 7.00:1 AAA)"
            )

        # 3b. Firn & Ice brand token contrast checks (ADR-026 / Fable 5.2: >= 7.00:1 AAA)
        glacier_on_canvas_cr = contrast(C["glacier"], C["canvas"])
        glacier_on_surface_cr = contrast(C["glacier"], C["surface"])
        on_glacier_on_field_cr = contrast(C["on-glacier"], C["glacier-field"])
        action_bg_tok = (
            role_aliases["action"][scheme]
            if role_aliases and "action" in role_aliases
            else ("glacier" if scheme == "light" else "ink")
        )
        action_fg_tok = (
            role_aliases["on-action"][scheme]
            if role_aliases and "on-action" in role_aliases
            else ("on-glacier" if scheme == "light" else "canvas")
        )
        if action_bg_tok not in C:
            violations.append(f"[{scheme}] Unknown --action target token: --{action_bg_tok}")
            action_bg_tok = "glacier" if scheme == "light" else "ink"
        if action_fg_tok not in C:
            violations.append(f"[{scheme}] Unknown --on-action target token: --{action_fg_tok}")
            action_fg_tok = "on-glacier" if scheme == "light" else "canvas"
        cta_cr = contrast(C[action_fg_tok], C[action_bg_tok])
        glacier_de_sig = de_ok(C["glacier"], C["signal-core"])
        glacier_field_de_sig = de_ok(C["glacier-field"], C["signal-core"])
        on_glacier_de_sig = de_ok(C["on-glacier"], C["signal-core"])
        scheme_data["brand_contrast"] = {
            "glacier_on_canvas": {
                "wcag": round(glacier_on_canvas_cr, 2),
                "apca_lc": round(apca_lc(C["glacier"], C["canvas"]), 1),
            },
            "glacier_on_surface": {
                "wcag": round(glacier_on_surface_cr, 2),
                "apca_lc": round(apca_lc(C["glacier"], C["surface"]), 1),
            },
            "on_glacier_on_glacier_field": {
                "wcag": round(on_glacier_on_field_cr, 2),
                "apca_lc": round(apca_lc(C["on-glacier"], C["glacier-field"]), 1),
            },
            "primary_cta": {
                "fg": action_fg_tok,
                "bg": action_bg_tok,
                "wcag": round(cta_cr, 2),
                "apca_lc": round(apca_lc(C[action_fg_tok], C[action_bg_tok]), 1),
            },
            "de_ok_from_signal_core": {
                "glacier": round(glacier_de_sig, 4),
                "glacier-field": round(glacier_field_de_sig, 4),
                "on-glacier": round(on_glacier_de_sig, 4),
            },
        }
        if glacier_on_canvas_cr < 7.00:
            violations.append(
                f"[{scheme}] Brand contrast FAIL: glacier on canvas = {glacier_on_canvas_cr:.2f}:1 (< 7.00:1 AAA)"
            )
        if glacier_on_surface_cr < 7.00:
            violations.append(
                f"[{scheme}] Brand contrast FAIL: glacier on surface = {glacier_on_surface_cr:.2f}:1 (< 7.00:1 AAA)"
            )
        if on_glacier_on_field_cr < 7.00:
            violations.append(
                f"[{scheme}] Brand contrast FAIL: on-glacier on glacier-field = {on_glacier_on_field_cr:.2f}:1 (< 7.00:1 AAA)"
            )
        if cta_cr < 7.00:
            violations.append(
                f"[{scheme}] Primary CTA contrast FAIL: {action_fg_tok} on {action_bg_tok} = {cta_cr:.2f}:1 (< 7.00:1 AAA)"
            )
        for btok, bde in (
            ("glacier", glacier_de_sig),
            ("glacier-field", glacier_field_de_sig),
            ("on-glacier", on_glacier_de_sig),
        ):
            if bde < 0.10:
                violations.append(
                    f"[{scheme}] Brand separation FAIL: --{btok} within dE_OK {bde:.3f} (< 0.100) of --signal-core"
                )

        # 4. Non-text marks & controls vs canvas, surface, well, raised (WCAG 1.4.11 >= 3.00:1)
        for m in NON_TEXT_TOKENS:
            outline_tok = LIGHT_OUTLINE_REQUIRED.get(m) if scheme == "light" else None
            entries = {}
            for bg in SURFACES:
                cr = contrast(C[m], C[bg])
                entry: dict[str, Any] = {"wcag": round(cr, 2)}
                if outline_tok:
                    outline_cr = contrast(C[outline_tok], C[bg])
                    entry["mandatory_outline"] = outline_tok
                    entry["outline_wcag"] = round(outline_cr, 2)
                    if outline_cr < 3.00:
                        violations.append(
                            f"[{scheme}] Outline contrast FAIL for {m} ({outline_tok}) on {bg} = {outline_cr:.2f}:1"
                        )
                else:
                    if cr < 3.00:
                        violations.append(
                            f"[{scheme}] Non-text contrast FAIL: {m} on {bg} = {cr:.2f}:1 (< 3.00:1)"
                        )
                entries[bg] = entry
            scheme_data["non_text_contrast"][m] = entries

        # 5. Signal separation & exclusivity (D4 / M7)
        sig_ink_de = de_ok(C["signal-ink"], C["signal-core"])
        if sig_ink_de < 0.10:
            violations.append(
                f"[{scheme}] --signal-ink too close to --signal-core: dE_OK = {sig_ink_de:.3f} (< 0.100)"
            )
        closest_non_sig: list[tuple[float, str]] = []
        for k in REQUIRED_TOKENS:
            if k.startswith("signal-"):
                continue
            d = de_ok(C[k], C["signal-core"])
            closest_non_sig.append((d, k))
            if d < 0.10:
                violations.append(
                    f"[{scheme}] Signal exclusivity FAIL: --{k} within dE_OK {d:.3f} (< 0.100) of --signal-core"
                )
        closest_non_sig.sort()
        scheme_data["signal_exclusivity"] = {
            "signal_ink_vs_core_de_ok": round(sig_ink_de, 4),
            "closest_non_signal": [
                {"token": k, "de_ok": round(d, 4)} for d, k in closest_non_sig[:5]
            ],
        }

        # 6. Per-scheme CVD+ checks (D3)
        cvd_dL = abs(t["cvd-loss-mark"][0] - t["cvd-gain-mark"][0])
        cvd_lum_cr = contrast(C["cvd-gain-mark"], C["cvd-loss-mark"])
        scheme_data["cvd_plus"] = {
            "delta_L": round(cvd_dL, 3),
            "mutual_luminance_contrast": round(cvd_lum_cr, 2),
        }
        if cvd_dL < 0.20:
            violations.append(f"[{scheme}] CVD+ gain/loss delta L = {cvd_dL:.3f} (< 0.200)")
        if cvd_lum_cr < 2.00:
            violations.append(
                f"[{scheme}] CVD+ gain/loss mutual luminance contrast = {cvd_lum_cr:.2f}:1 (< 2.00:1)"
            )

        # 7. Machado 2009 full-severity CVD key pairs
        for a, b, min_de in KEY_CVD_PAIRS:
            pair_key = f"{a} vs {b}"
            vals: dict[str, float] = {}
            for kind in ("normal", "protan", "deutan", "tritan"):
                d = de_ok(sim(C[a], kind), sim(C[b], kind))
                vals[kind] = round(d, 4)
                if d < min_de:
                    violations.append(
                        f"[{scheme}] Key CVD separation FAIL: {pair_key} ({kind}) = {d:.3f} (< {min_de:.3f})"
                    )
            scheme_data["key_cvd_pairs"][pair_key] = vals

        # 8. Fable 5.2 anti-collision semantic role gates
        sig_ink_vs_ember_ink = de_ok(C["signal-ink"], C["ember-ink"])
        sig_ink_vs_lagoon_ink = de_ok(C["signal-ink"], C["lagoon-ink"])
        sig_ink_vs_cvd_gain = de_ok(C["signal-ink"], C["cvd-gain-mark"])
        action_vs_ember_mark = de_ok(C[action_bg_tok], C["ember-mark"])
        sig_wash_vs_ember_wash = de_ok(C["signal-wash"], C["ember-wash"])
        sig_wash_vs_raised = de_ok(C["signal-wash"], C["raised"])
        if role_aliases and "hcl-keyword" in role_aliases:
            kw_spec = role_aliases["hcl-keyword"][scheme]
            hcl_kw_oklch = kw_spec if isinstance(kw_spec, tuple) else t.get(kw_spec, t["glacier"])
            hcl_kw_lin = col(*hcl_kw_oklch)
        else:
            hcl_kw_oklch = t["glacier"] if scheme == "light" else CANONICAL_DARK_HCL_KEYWORD
            hcl_kw_lin = col(*hcl_kw_oklch)
        if check_canonical_parity and role_aliases is not None:
            exp_action = "glacier" if scheme == "light" else "ink"
            exp_on_action = "on-glacier" if scheme == "light" else "canvas"
            if action_bg_tok != exp_action:
                violations.append(
                    f"[{scheme}] Role alias parity drift for --action: got --{action_bg_tok} != --{exp_action}"
                )
            if action_fg_tok != exp_on_action:
                violations.append(
                    f"[{scheme}] Role alias parity drift for --on-action: got --{action_fg_tok} != --{exp_on_action}"
                )
            if "action" not in role_aliases:
                violations.append(f"[{scheme}] Missing required role alias --action in CSS")
            if "on-action" not in role_aliases:
                violations.append(f"[{scheme}] Missing required role alias --on-action in CSS")
            if "hcl-keyword" not in role_aliases:
                violations.append(f"[{scheme}] Missing required role alias --hcl-keyword in CSS")
            elif scheme == "dark" and any(
                abs(a - b) > 1e-6 for a, b in zip(hcl_kw_oklch, CANONICAL_DARK_HCL_KEYWORD)
            ):
                violations.append(
                    f"[dark] Role alias parity drift for --hcl-keyword: parsed {hcl_kw_oklch} != canonical {CANONICAL_DARK_HCL_KEYWORD}"
                )
        hcl_kw_in_gamut = in_gamut(hcl_kw_lin)
        hcl_kw_on_surface = contrast(hcl_kw_lin, C["surface"])
        hcl_kw_vs_ember_ink = de_ok(hcl_kw_lin, C["ember-ink"])
        action_on_canvas_cr = contrast(C[action_bg_tok], C["canvas"])
        action_on_surface_cr = contrast(C[action_bg_tok], C["surface"])
        dark_field_cta_on_field_cr = contrast(C["on-glacier"], C["glacier-field"])
        scheme_data["collision_gates"] = {
            "signal_ink_vs_ember_ink_de_ok": round(sig_ink_vs_ember_ink, 4),
            "signal_ink_vs_lagoon_ink_de_ok": round(sig_ink_vs_lagoon_ink, 4),
            "signal_ink_vs_cvd_gain_mark_de_ok": round(sig_ink_vs_cvd_gain, 4),
            "action_token": action_bg_tok,
            "on_action_token": action_fg_tok,
            "action_vs_ember_mark_de_ok": round(action_vs_ember_mark, 4),
            "action_on_canvas_wcag": round(action_on_canvas_cr, 2),
            "action_on_surface_wcag": round(action_on_surface_cr, 2),
            "dark_field_cta_on_field_wcag": round(dark_field_cta_on_field_cr, 2),
            "on_action_on_action_wcag": round(cta_cr, 2),
            "on_glacier_on_glacier_field_wcag": round(on_glacier_on_field_cr, 2),
            "signal_wash_vs_ember_wash_de_ok": round(sig_wash_vs_ember_wash, 4),
            "signal_wash_vs_raised_de_ok": round(sig_wash_vs_raised, 4),
            "hcl_keyword_hex": hexof(hcl_kw_lin),
            "hcl_keyword_in_gamut": hcl_kw_in_gamut,
            "hcl_keyword_on_surface_wcag": round(hcl_kw_on_surface, 2),
            "hcl_keyword_vs_ember_ink_de_ok": round(hcl_kw_vs_ember_ink, 4),
        }
        if sig_ink_vs_ember_ink < 0.10:
            violations.append(
                f"[{scheme}] Collision gate FAIL: signal-ink vs ember-ink dE_OK = {sig_ink_vs_ember_ink:.4f} (< 0.100)"
            )
        if sig_ink_vs_lagoon_ink < 0.10:
            violations.append(
                f"[{scheme}] Collision gate FAIL: signal-ink vs lagoon-ink dE_OK = {sig_ink_vs_lagoon_ink:.4f} (< 0.100)"
            )
        if sig_ink_vs_cvd_gain < 0.10:
            violations.append(
                f"[{scheme}] Collision gate FAIL: signal-ink vs cvd-gain-mark dE_OK = {sig_ink_vs_cvd_gain:.4f} (< 0.100)"
            )
        if action_vs_ember_mark < 0.10:
            violations.append(
                f"[{scheme}] Collision gate FAIL: action ({action_bg_tok}) vs ember-mark dE_OK = {action_vs_ember_mark:.4f} (< 0.100)"
            )
        if scheme == "light" and sig_wash_vs_ember_wash < 0.05:
            violations.append(
                f"[{scheme}] Collision gate FAIL: signal-wash vs ember-wash dE_OK = {sig_wash_vs_ember_wash:.4f} (< 0.050)"
            )
        if scheme == "dark" and sig_wash_vs_raised < 0.04:
            violations.append(
                f"[{scheme}] Collision gate FAIL: signal-wash vs raised dE_OK = {sig_wash_vs_raised:.4f} (< 0.040)"
            )
        if not hcl_kw_in_gamut:
            violations.append(f"[{scheme}] Collision gate FAIL: hcl-keyword out of sRGB gamut")
        if hcl_kw_on_surface < 7.00:
            violations.append(
                f"[{scheme}] Collision gate FAIL: hcl-keyword on surface = {hcl_kw_on_surface:.2f}:1 (< 7.00:1 AAA)"
            )
        if hcl_kw_vs_ember_ink < 0.10:
            violations.append(
                f"[{scheme}] Collision gate FAIL: hcl-keyword vs ember-ink dE_OK = {hcl_kw_vs_ember_ink:.4f} (< 0.100)"
            )
        # Round 2 Fable 5.2 host-surface contrast gates (WCAG 1.4.11 >= 3.00:1)
        if action_on_canvas_cr < 3.00:
            violations.append(
                f"[{scheme}] Host-surface CTA gate FAIL: action ({action_bg_tok}) on canvas = {action_on_canvas_cr:.2f}:1 (< 3.00:1)"
            )
        if action_on_surface_cr < 3.00:
            violations.append(
                f"[{scheme}] Host-surface CTA gate FAIL: action ({action_bg_tok}) on surface = {action_on_surface_cr:.2f}:1 (< 3.00:1)"
            )
        if dark_field_cta_on_field_cr < 3.00:
            violations.append(
                f"[{scheme}] Host-surface CTA gate FAIL: dark-field primary CTA (on-glacier) on glacier-field = {dark_field_cta_on_field_cr:.2f}:1 (< 3.00:1)"
            )

        # Advisory pair: signal-ink vs lagoon-ink (documents why shape+label are mandatory under tritanopia)
        scheme_data["advisory_pairs"]["signal-ink vs lagoon-ink"] = {
            kind: round(de_ok(sim(C["signal-ink"], kind), sim(C["lagoon-ink"], kind)), 4)
            for kind in ("normal", "protan", "deutan", "tritan")
        }

        report["themes"][scheme] = scheme_data

    if violations:
        report["status"] = "fail"
    return report


def print_human_report(report: dict[str, Any]) -> None:
    print(f"Glacier Ledger Palette Validator — source: {report['source']}")
    for scheme in ("light", "dark"):
        data = report["themes"].get(scheme)
        if not data:
            continue
        print(f"\n=== {scheme} ===")
        for tok, meta in data["tokens"].items():
            L, C, h = meta["oklch"]
            g = "" if meta["in_gamut"] else "  OUT-OF-GAMUT"
            print(f"  {tok:15s} oklch({L:.3f} {C:.3f} {h:>5.1f})  {meta['hex']}{g}")

        rr = data["ramp_ratios"]
        print(
            f"-- ink ramp step ratios on canvas (need >= {rr['min_required']:.2f}): "
            f"ink/ink-2={rr['ink_to_ink2']:.2f}  ink-2/ink-3={rr['ink2_to_ink3']:.2f}"
        )

        bc = data["brand_contrast"]
        cta = bc["primary_cta"]
        bse = bc["de_ok_from_signal_core"]
        print(
            "-- Firn & Ice brand contrast (need >= 7.00:1 AAA; dE_OK >= 0.100 vs signal-core)\n"
            f"  glacier on canvas:{bc['glacier_on_canvas']['wcag']:5.2f}(Lc{bc['glacier_on_canvas']['apca_lc']:+5.1f})  "
            f"surface:{bc['glacier_on_surface']['wcag']:5.2f}(Lc{bc['glacier_on_surface']['apca_lc']:+5.1f})  "
            f"on-glacier/field:{bc['on_glacier_on_glacier_field']['wcag']:5.2f}(Lc{bc['on_glacier_on_glacier_field']['apca_lc']:+5.1f})  "
            f"CTA({cta['fg']}/{cta['bg']}):{cta['wcag']:5.2f}(Lc{cta['apca_lc']:+5.1f})\n"
            f"  dE_OK vs signal-core: glacier={bse['glacier']:.3f}  glacier-field={bse['glacier-field']:.3f}  on-glacier={bse['on-glacier']:.3f}"
        )

        print("-- text contrast (normative WCAG >= 4.50, ink/on-signal >= 7.00; advisory APCA Lc)")
        for fg, bgs in data["text_contrast"].items():
            parts = [
                f"{bg}:{v['wcag']:5.2f}(Lc{v['apca_lc']:+5.1f})"
                for bg, v in bgs.items()
            ]
            print(f"  {fg:12s} " + "  ".join(parts))

        print("-- non-text marks & controls vs canvas/surface/well/raised (WCAG 1.4.11 >= 3.00)")
        for m, bgs in data["non_text_contrast"].items():
            parts = []
            note = ""
            for bg, v in bgs.items():
                parts.append(f"{bg}:{v['wcag']:5.2f}")
                if "mandatory_outline" in v:
                    note = f" [outline:{v['mandatory_outline']}>={min(x['outline_wcag'] for x in bgs.values()):.2f}]"
            print(f"  {m:14s} " + "  ".join(parts) + note)

        se = data["signal_exclusivity"]
        closest = ", ".join(f"{x['token']}={x['de_ok']:.3f}" for x in se["closest_non_signal"][:4])
        print(
            f"-- signal exclusivity (need >= 0.100): signal-ink vs signal-core={se['signal_ink_vs_core_de_ok']:.3f}; "
            f"closest non-signal: {closest}"
        )

        cvd = data["cvd_plus"]
        print(
            f"-- CVD+ per-scheme pair: delta_L={cvd['delta_L']:.3f} (>=0.200)  "
            f"mutual_lum_CR={cvd['mutual_luminance_contrast']:.2f}:1 (>=2.00)"
        )

        print("-- key pairs under Machado-2009 CVD (dE_OK)")
        for pair, vals in data["key_cvd_pairs"].items():
            row = "  ".join(f"{k}:{vals[k]:.3f}" for k in ("normal", "protan", "deutan", "tritan"))
            print(f"  {pair:30s} {row}")

        cg = data["collision_gates"]
        print(
            "-- Fable 5.2 collision gates (signal-ink/action/hcl-keyword vs ember >= 0.100; "
            "on-action & on-glacier-field >= 7.00:1 AAA)\n"
            f"  signal-ink vs ember-ink={cg['signal_ink_vs_ember_ink_de_ok']:.4f}  "
            f"lagoon-ink={cg['signal_ink_vs_lagoon_ink_de_ok']:.4f}  "
            f"cvd-gain-mark={cg['signal_ink_vs_cvd_gain_mark_de_ok']:.4f}\n"
            f"  action({cg['action_token']}) vs ember-mark={cg['action_vs_ember_mark_de_ok']:.4f}  "
            f"on-action/action={cg['on_action_on_action_wcag']:.2f}:1  "
            f"on-glacier/field={cg['on_glacier_on_glacier_field_wcag']:.2f}:1\n"
            f"  signal-wash vs ember-wash={cg['signal_wash_vs_ember_wash_de_ok']:.4f}  "
            f"vs raised={cg['signal_wash_vs_raised_de_ok']:.4f}  "
            f"hcl-keyword({cg['hcl_keyword_hex']})={cg['hcl_keyword_on_surface_wcag']:.2f}:1 "
            f"(vs ember-ink={cg['hcl_keyword_vs_ember_ink_de_ok']:.4f})"
        )

        adv = data["advisory_pairs"]["signal-ink vs lagoon-ink"]
        row = "  ".join(f"{k}:{adv[k]:.3f}" for k in ("normal", "protan", "deutan", "tritan"))
        print(f"  [advisory] {'signal-ink vs lagoon-ink':19s} {row}")

    if report["violations"]:
        print("\nVIOLATIONS:", file=sys.stderr)
        for v in report["violations"]:
            print(f"  - {v}", file=sys.stderr)
    else:
        print(
            "\nOK: 0 violations — 100% sRGB in-gamut (66/66 tokens), Firn & Ice brand AAA, WCAG 2.2 AA/AAA text + "
            "1.4.11 marks (incl. --well & --raised), ramp hierarchy, signal exclusivity, per-scheme CVD+, advisory APCA, "
            "and Machado-2009 checks passed."
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Glacier Ledger OKLCH tokens.")
    parser.add_argument(
        "css_path",
        nargs="?",
        help="Optional path to tokens.css (if omitted, validates canonical SPEC-10 palette).",
    )
    parser.add_argument(
        "--from-spec",
        metavar="SPEC_MD",
        help="Extract and validate the @glacier-ledger-tokens CSS fence from SPEC-10 markdown.",
    )
    parser.add_argument(
        "--check-parity",
        action="store_true",
        help="Fail if parsed CSS tokens differ from CANONICAL_THEMES in palette-validator.py.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if any violation is detected.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report to stdout.",
    )
    args = parser.parse_args(argv)

    if args.from_spec and args.css_path:
        parser.error("Specify either css_path or --from-spec, not both.")

    role_aliases: dict[str, Any] | None = None
    if args.from_spec:
        spec_path = pathlib.Path(args.from_spec)
        css_text = extract_spec_tokens_css(spec_path.read_text(encoding="utf-8"))
        themes = parse_tokens_css(css_text)
        role_aliases = parse_role_aliases(css_text)
        source_label = f"{spec_path} (@glacier-ledger-tokens)"
        parity = True if args.check_parity else True
    elif args.css_path:
        css_path = pathlib.Path(args.css_path)
        css_text = css_path.read_text(encoding="utf-8")
        themes = parse_tokens_css(css_text)
        role_aliases = parse_role_aliases(css_text)
        source_label = str(css_path)
        parity = args.check_parity
    else:
        themes = CANONICAL_THEMES
        source_label = "canonical SPEC-10 §3 palette"
        parity = False

    report = validate_themes(
        themes,
        source_label=source_label,
        check_canonical_parity=parity,
        role_aliases=role_aliases,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    if args.check and report["status"] != "pass":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
