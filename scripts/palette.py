"""Resolve the SPEC-10 tokens for the web validator and native code generation."""
from __future__ import annotations

import itertools
import math
import re
from typing import Any

FAMILIES = ("cobalt", "signal", "lagoon", "saffron", "ember", "garnet", "slate", "lilac")
TONES = tuple(f"tone-{family}-{part}" for family in FAMILIES for part in ("bg", "border", "fg", "solid"))
REQUIRED_TOKENS = (
    "canvas", "surface", "raised", "well", "ink", "ink-2", "ink-3", "line-hair", "line-control",
    "glacier", "glacier-field", "on-glacier", "signal-core", "signal-ink", "signal-wash",
    "lagoon-ink", "lagoon-mark", "lagoon-wash", "ember-ink", "ember-mark", "ember-wash",
    "saffron-ink", "saffron-mark", "saffron-wash", "garnet-ink", "garnet-mark", "garnet-wash",
    "lilac-ink", "lilac-mark", "lilac-wash", "slate-mark", "cvd-gain-mark", "cvd-loss-mark",
    "hairline", "brand", "field", "field-ink", "field-dim", "field-stroke", "art-sand",
    "action", "on-action", "on-glacier-field", "hcl-keyword", "accent-system", "focus-line-wash",
    "cta-bg", "cta-fg", "on-signal", "ring-hair", "gain-mark", "loss-mark", "ttl-nominal", "ttl-warning",
    "paper", "sheet", "rule", "selection-bg", "field-ink-2", "field-ink-3", "field-rule", "field-wash",
    "field-warn", *TONES,
)
# The native resolvers use the same substitutions. Check the entire resolved CSS
# against them, including aliases that inherit their target through a chain.
HIGH_CONTRAST = {
    "ink-3": "ink-2", "line-control": "ink-2", "line-hair": "ink-2",
    "hairline": "ink-2", "ring-hair": "ink-2", "rule": "ink-2",
    **{f"tone-{family}-fg": "ink" for family in FAMILIES},
    **{f"{family}-ink": "ink" for family in FAMILIES if f"{family}-ink" in REQUIRED_TOKENS},
}
CVD_PLUS = {
    "ink-3": "ink-2", "line-hair": "line-control", "hairline": "line-control",
    "ring-hair": "line-control", "rule": "line-control",
    "lagoon-mark": "cvd-gain-mark", "gain-mark": "cvd-gain-mark",
    "ember-mark": "cvd-loss-mark", "loss-mark": "cvd-loss-mark",
    "ttl-nominal": "ink", "ttl-warning": "ink",
}
Color = tuple[float, float, float]
Theme = dict[str, Color]

_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_DECL_RE = re.compile(r"--([\w-]+)\s*:\s*([^;]+);")
_LIGHT_DARK_RE = re.compile(r"light-dark\(([^,]+),\s*([^,]+)\)")
_VAR_RE = re.compile(r"var\(--([\w-]+)\)")
_OKLCH_RE = re.compile(r"oklch\([\d.]+ [\d.]+ [\d.]+\)")
_SELECTOR_RE_CACHE: dict[str, re.Pattern[str]] = {}
_CVD_PLUS_AND_HC: dict[str, str] = CVD_PLUS | HIGH_CONTRAST
_CBRT_EXP = 1.0 / 3.0
_GAMMA_INV = 1.0 / 2.4


def declarations(css: str, selector: str) -> dict[str, str]:
    pattern = _SELECTOR_RE_CACHE.get(selector)
    if pattern is None:
        pattern = re.compile(re.escape(selector) + r"\s*\{([^{}]*)\}")
        _SELECTOR_RE_CACHE[selector] = pattern
    values: dict[str, str] = {}
    for body in pattern.findall(css):
        for name, value in _DECL_RE.findall(body):
            if name in values:
                raise ValueError(f"duplicate --{name} in {selector}")
            values[name] = value.strip()
    return values


def _resolve_cached(
    values: dict[str, str],
    scheme: str,
    name: str,
    cache: dict[str, str],
) -> str:
    hit = cache.get(name)
    if hit is not None:
        return hit
    seen: set[str] = set()
    chain: list[str] = []
    cur = name
    ld_idx = 1 if scheme == "light" else 2
    while cur not in seen:
        hit = cache.get(cur)
        if hit is not None:
            for k in chain:
                cache[k] = hit
            return hit
        seen.add(cur)
        chain.append(cur)
        value = values.get(cur, "")
        pair = _LIGHT_DARK_RE.fullmatch(value)
        if pair is not None:
            value = pair.group(ld_idx)
        alias = _VAR_RE.fullmatch(value)
        if alias is None:
            if _OKLCH_RE.fullmatch(value) is None:
                raise ValueError(f"missing or invalid --{cur} in {scheme}: {value!r}")
            for k in chain:
                cache[k] = value
            return value
        cur = alias.group(1)
    raise ValueError(f"cycle in --{cur} in {scheme}")


def resolve(values: dict[str, str], scheme: str, name: str) -> str:
    """Follow only the canonical grammar. Fail closed on fallbacks, cycles or missing colours."""
    return _resolve_cached(values, scheme, name, {})


def parse_modes(css: str) -> dict[str, dict[str, str]]:
    """Return exact OKLCH strings for the eight scheme and preference combinations."""
    css = _COMMENT_RE.sub("", css)
    layer = css.split("@layer tokens {", 1)[1].split("@media (forced-colors:", 1)[0]
    root = declarations(layer, ":root")
    more = '[data-contrast="more"]'
    plus = '[data-cvd="plus"]'
    if layer.index(more) < layer.index(plus):
        raise ValueError("increased contrast must take precedence over CVD+")
    plus_decls = declarations(layer, plus)
    more_decls = declarations(layer, more)
    modes: dict[str, dict[str, str]] = {}
    for scheme in ("light", "dark"):
        base = root | declarations(layer, f'[data-scheme="{scheme}"]')
        base_cache: dict[str, str] = {}
        base_values = {name: _resolve_cached(base, scheme, name, base_cache) for name in REQUIRED_TOKENS}
        modes[scheme] = base_values
        for hc, cvd in ((False, True), (True, False), (True, True)):
            key = ("high_contrast_" if hc else "") + ("cvd_plus_" if cvd else "") + scheme
            props = base.copy()
            if cvd:
                props.update(plus_decls)
            if hc:
                props.update(more_decls)
            targets = _CVD_PLUS_AND_HC if (hc and cvd) else (HIGH_CONTRAST if hc else CVD_PLUS)
            cache: dict[str, str] = {}
            values = {name: _resolve_cached(props, scheme, name, cache) for name in REQUIRED_TOKENS}
            modes[key] = values
            for name, value in values.items():
                if value != base_values[targets.get(name, name)]:
                    raise ValueError(f"{key}: unexpected override for --{name}")
    return modes


def parse_tokens_css(css: str) -> dict[str, Theme]:
    modes = parse_modes(css)
    return {
        scheme: {k: tuple(map(float, v[6:-1].split())) for k, v in modes[scheme].items()}
        for scheme in ("light", "dark")
    }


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
    l_ = math.copysign(abs(l) ** _CBRT_EXP, l)
    m_ = math.copysign(abs(m) ** _CBRT_EXP, m)
    s_ = math.copysign(abs(s) ** _CBRT_EXP, s)
    return (
        0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
    )


def enc(c: float) -> float:
    if c <= 0.0:
        return 0.0
    if c >= 1.0:
        return 1.0
    return 12.92 * c if c <= 0.0031308 else 1.055 * (c ** _GAMMA_INV) - 0.055


def hexof(lin: tuple[float, float, float]) -> str:
    r, g, b = lin
    return f"#{round(enc(r) * 255):02x}{round(enc(g) * 255):02x}{round(enc(b) * 255):02x}"


def in_gamut(lin: tuple[float, float, float]) -> bool:
    r, g, b = lin
    return (
        -1e-12 <= r <= 1.0 + 1e-12
        and -1e-12 <= g <= 1.0 + 1e-12
        and -1e-12 <= b <= 1.0 + 1e-12
    )


def lum(lin: tuple[float, float, float]) -> float:
    r, g, b = lin
    r = 0.0 if r < 0.0 else (1.0 if r > 1.0 else r)
    g = 0.0 if g < 0.0 else (1.0 if g > 1.0 else g)
    b = 0.0 if b < 0.0 else (1.0 if b > 1.0 else b)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_lum(la: float, lb: float) -> float:
    return (la + 0.05) / (lb + 0.05) if la >= lb else (lb + 0.05) / (la + 0.05)


def contrast(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return _contrast_lum(lum(a), lum(b))


def srgb_to_y_apca(lin: tuple[float, float, float]) -> float:
    r = enc(lin[0])
    g = enc(lin[1])
    b = enc(lin[2])
    return 0.2126729 * (r**2.4) + 0.7151522 * (g**2.4) + 0.0721750 * (b**2.4)


def _apca_lc_y(yt: float, yb: float) -> float:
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


def apca_lc(txt_lin: tuple[float, float, float], bg_lin: tuple[float, float, float]) -> float:
    """APCA-W3 0.0.98G-4g lightness contrast (advisory; BoW positive, WoB negative)."""
    return _apca_lc_y(srgb_to_y_apca(txt_lin), srgb_to_y_apca(bg_lin))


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
    m0, m1, m2 = MACHADO[kind]
    r, g, b = lin
    c0 = m0[0] * r + m0[1] * g + m0[2] * b
    c1 = m1[0] * r + m1[1] * g + m1[2] * b
    c2 = m2[0] * r + m2[1] * g + m2[2] * b
    return (
        0.0 if c0 < 0.0 else (1.0 if c0 > 1.0 else c0),
        0.0 if c1 < 0.0 else (1.0 if c1 > 1.0 else c1),
        0.0 if c2 < 0.0 else (1.0 if c2 > 1.0 else c2),
    )


def de_ok(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.dist(lin_to_oklab(*a), lin_to_oklab(*b))


def col(L: float, C: float, h: float) -> tuple[float, float, float]:
    return oklab_to_lin(*oklch_to_oklab(L, C, h))


ROLES = {
    "action": ("action", "field-ink"),
    "brand": ("brand", "field"),
    "signal": ("tone-signal-border", "tone-signal-solid"),
    "error": ("tone-ember-fg", "tone-ember-solid"),
    "hazard": ("tone-garnet-border", "tone-garnet-solid"),
}
_ROLE_TOKENS: tuple[str, ...] = tuple(dict.fromkeys(tok for toks in ROLES.values() for tok in toks))
_ROLE_PAIRS: tuple[tuple[str, str, str], ...] = tuple(
    (f"{left} vs {right}", left, right) for left, right in itertools.combinations(ROLES, 2)
)
_VISIONS: tuple[str, ...] = ("normal", *MACHADO)
_MODE_SPECS: tuple[tuple[bool, bool, str, dict[str, str]], ...] = (
    (False, False, "", {}),
    (False, True, "cvd_plus_", CVD_PLUS),
    (True, False, "high_contrast_", HIGH_CONTRAST),
    (True, True, "high_contrast_cvd_plus_", _CVD_PLUS_AND_HC),
)
_FAMILY_TONES: tuple[tuple[str, str, tuple[str, ...]], ...] = tuple(
    (f"tone-{family}-fg", f"tone-{family}-border", (*SURFACES, f"tone-{family}-bg"))
    for family in FAMILIES
)


def _rounded_channel(c: float) -> float:
    v = round(enc(c) * 255) / 255
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def rounded_srgb(lin: Color) -> Color:
    """Round-trip through the 8-bit colour used for native ARGB."""
    return (
        _rounded_channel(lin[0]),
        _rounded_channel(lin[1]),
        _rounded_channel(lin[2]),
    )


def check_modes(
    scheme: str,
    colors: Theme,
    violations: list[str],
    *,
    rounded: Theme | None = None,
    lums: dict[str, float] | None = None,
    rounded_lums: dict[str, float] | None = None,
    labs: dict[str, Color] | None = None,
) -> dict[str, Any]:
    # The roles identify strokes and marks, including the inverse field action.
    # Neutral high-contrast text is validated separately on its actual host.
    if rounded is None:
        rounded = {k: rounded_srgb(v) for k, v in colors.items()}
    if lums is None:
        lums = {k: lum(v) for k, v in colors.items()}
    if rounded_lums is None:
        rounded_lums = {k: lum(v) for k, v in rounded.items()}

    dist = math.dist
    role_labs: dict[str, tuple[dict[str, Color], dict[str, Color]]] = {}
    for vision in _VISIONS:
        if vision == "normal":
            v0 = {tok: labs[tok] for tok in _ROLE_TOKENS} if labs is not None else {tok: lin_to_oklab(*colors[tok]) for tok in _ROLE_TOKENS}
            v1 = {tok: lin_to_oklab(*rounded[tok]) for tok in _ROLE_TOKENS}
        else:
            v0 = {tok: lin_to_oklab(*sim(colors[tok], vision)) for tok in _ROLE_TOKENS}
            v1 = {tok: lin_to_oklab(*sim(rounded[tok], vision)) for tok in _ROLE_TOKENS}
        role_labs[vision] = (v0, v1)

    pairs: dict[str, dict[str, float]] = {}
    for key, left, right in _ROLE_PAIRS:
        left_toks = ROLES[left]
        right_toks = ROLES[right]
        pair_map: dict[str, float] = {}
        for vision in _VISIONS:
            v0, v1 = role_labs[vision]
            distance = float("inf")
            for a in left_toks:
                la0 = v0[a]
                la1 = v1[a]
                for b in right_toks:
                    d0 = dist(la0, v0[b])
                    if d0 < distance:
                        distance = d0
                    d1 = dist(la1, v1[b])
                    if d1 < distance:
                        distance = d1
            pair_map[vision] = round(distance, 4)
            if distance < 0.10:
                violations.append(f"[{scheme}] {key} ({vision}) dE_OK {distance:.4f} < 0.10")
        pairs[key] = pair_map

    modes: dict[str, dict[str, float]] = {}
    for hc, _cvd, prefix, targets in _MODE_SPECS:
        label = prefix + scheme
        min_text = float("inf")
        min_graphic = float("inf")

        def check(fg: str, bg: str, floor: float) -> None:
            nonlocal min_text, min_graphic
            a = targets.get(fg, fg)
            b = targets.get(bg, bg)
            r0 = _contrast_lum(lums[a], lums[b])
            r1 = _contrast_lum(rounded_lums[a], rounded_lums[b])
            ratio = r0 if r0 <= r1 else r1
            if floor == 3:
                if ratio < min_graphic:
                    min_graphic = ratio
            else:
                if ratio < min_text:
                    min_text = ratio
            if ratio < floor:
                violations.append(f"[{label}] {fg} on {bg} {ratio:.3f}:1 < {floor}:1")

        ink_floor = 7 if hc else 4.5
        for surface in SURFACES:
            check("ink", surface, 7)
            check("ink-2", surface, 7)
            check("ink-3", surface, ink_floor)
            check("brand", surface, ink_floor)
            check("hcl-keyword", surface, ink_floor)
            check("line-control", surface, 3)
            check("gain-mark", surface, 3)
            check("loss-mark", surface, 3)
            check("action", surface, 3)
            check("ttl-nominal", surface, 3)
        for fg_tok, border_tok, bgs in _FAMILY_TONES:
            for bg in bgs:
                check(fg_tok, bg, ink_floor)
                check(border_tok, bg, 3)
        check("cta-fg", "cta-bg", 7)
        check("on-action", "action", 7)
        check("on-signal", "signal-core", 7)
        check("field-ink", "field", 7)
        check("field-dim", "field", 7)
        check("field", "art-sand", 7)
        check("field-stroke", "field", 3)
        modes[label] = {"text": round(min_text, 3), "graphic": round(min_graphic, 3)}
    return {"role_pairs": pairs, "modes": modes}


def validate_themes(
    themes: dict[str, dict[str, tuple[float, float, float]]],
    source_label: str,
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

        C = {k: col(*v) for k, v in t.items()}
        rounded_C = {k: rounded_srgb(v) for k, v in C.items()}
        lums = {k: lum(v) for k, v in C.items()}
        rounded_lums = {k: lum(v) for k, v in rounded_C.items()}
        labs = {k: lin_to_oklab(*v) for k, v in C.items()}
        apca_y: dict[str, float] = {}
        dist = math.dist

        def _get_y(tok: str) -> float:
            y = apca_y.get(tok)
            if y is None:
                y = srgb_to_y_apca(C[tok])
                apca_y[tok] = y
            return y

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
        lum_canvas = lums["canvas"]
        cr_ink_c = _contrast_lum(lums["ink"], lum_canvas)
        cr_ink2_c = _contrast_lum(lums["ink-2"], lum_canvas)
        cr_ink3_c = _contrast_lum(lums["ink-3"], lum_canvas)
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
            lum_fg = lums[fg]
            yt = _get_y(fg)
            min_cr = 7.00 if fg == "ink" else 4.50
            for bg in bgs:
                cr = _contrast_lum(lum_fg, lums[bg])
                lc = _apca_lc_y(yt, _get_y(bg))
                entries[bg] = {
                    "wcag": round(cr, 2),
                    "apca_lc": round(lc, 1),
                    "apca_min_font": apca_font_lookup(lc),
                }
                if cr < min_cr:
                    violations.append(
                        f"[{scheme}] Text contrast FAIL: {fg} on {bg} = {cr:.2f}:1 (< {min_cr:.2f}:1)"
                    )
            scheme_data["text_contrast"][fg] = entries

        on_sig_tok = "ink" if scheme == "light" else "well"
        on_sig_cr = _contrast_lum(lums[on_sig_tok], lums["signal-core"])
        on_sig_lc = _apca_lc_y(_get_y(on_sig_tok), _get_y("signal-core"))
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
        glacier_on_canvas_cr = _contrast_lum(lums["glacier"], lum_canvas)
        glacier_on_surface_cr = _contrast_lum(lums["glacier"], lums["surface"])
        on_glacier_on_field_cr = _contrast_lum(lums["on-glacier"], lums["glacier-field"])
        action_bg_tok = "action"
        action_fg_tok = "on-action"
        cta_cr = _contrast_lum(lums[action_fg_tok], lums[action_bg_tok])
        sig_core_lab = labs["signal-core"]
        glacier_de_sig = dist(labs["glacier"], sig_core_lab)
        glacier_field_de_sig = dist(labs["glacier-field"], sig_core_lab)
        on_glacier_de_sig = dist(labs["on-glacier"], sig_core_lab)
        scheme_data["brand_contrast"] = {
            "glacier_on_canvas": {
                "wcag": round(glacier_on_canvas_cr, 2),
                "apca_lc": round(_apca_lc_y(_get_y("glacier"), _get_y("canvas")), 1),
            },
            "glacier_on_surface": {
                "wcag": round(glacier_on_surface_cr, 2),
                "apca_lc": round(_apca_lc_y(_get_y("glacier"), _get_y("surface")), 1),
            },
            "on_glacier_on_glacier_field": {
                "wcag": round(on_glacier_on_field_cr, 2),
                "apca_lc": round(_apca_lc_y(_get_y("on-glacier"), _get_y("glacier-field")), 1),
            },
            "primary_cta": {
                "fg": action_fg_tok,
                "bg": action_bg_tok,
                "wcag": round(cta_cr, 2),
                "apca_lc": round(_apca_lc_y(_get_y(action_fg_tok), _get_y(action_bg_tok)), 1),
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
            lum_m = lums[m]
            lum_out = lums[outline_tok] if outline_tok else 0.0
            for bg in SURFACES:
                cr = _contrast_lum(lum_m, lums[bg])
                entry: dict[str, Any] = {"wcag": round(cr, 2)}
                if outline_tok:
                    outline_cr = _contrast_lum(lum_out, lums[bg])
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
        sig_ink_de = dist(labs["signal-ink"], sig_core_lab)
        if sig_ink_de < 0.10:
            violations.append(
                f"[{scheme}] --signal-ink too close to --signal-core: dE_OK = {sig_ink_de:.3f} (< 0.100)"
            )
        closest_non_sig: list[tuple[float, str]] = []
        for k in REQUIRED_TOKENS:
            if k.startswith(("signal-", "tone-signal-")):
                continue
            d = dist(labs[k], sig_core_lab)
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
        cvd_lum_cr = _contrast_lum(lums["cvd-gain-mark"], lums["cvd-loss-mark"])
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
        sim_labs: dict[tuple[str, str], Color] = {}

        def _get_sim_lab(tok: str, kind: str) -> Color:
            if kind == "normal":
                return labs[tok]
            sk = (tok, kind)
            val = sim_labs.get(sk)
            if val is None:
                val = lin_to_oklab(*sim(C[tok], kind))
                sim_labs[sk] = val
            return val

        for a, b, min_de in KEY_CVD_PAIRS:
            pair_key = f"{a} vs {b}"
            vals: dict[str, float] = {}
            for kind in ("normal", "protan", "deutan", "tritan"):
                d = dist(_get_sim_lab(a, kind), _get_sim_lab(b, kind))
                vals[kind] = round(d, 4)
                if d < min_de:
                    violations.append(
                        f"[{scheme}] Key CVD separation FAIL: {pair_key} ({kind}) = {d:.3f} (< {min_de:.3f})"
                    )
            scheme_data["key_cvd_pairs"][pair_key] = vals

        if dist(labs["lagoon-mark"], labs["ember-mark"]) < 0.23:
            violations.append(f"[{scheme}] Lagoon vs Ember dE_OK < 0.23")
        if de_ok(rounded_C["lagoon-mark"], rounded_C["ember-mark"]) < 0.23:
            violations.append(f"[{scheme}] Lagoon vs Ember dE_OK < 0.23")

        # 8. Fable 5.2 anti-collision semantic role gates
        sig_ink_lab = labs["signal-ink"]
        ember_ink_lab = labs["ember-ink"]
        sig_ink_vs_ember_ink = dist(sig_ink_lab, ember_ink_lab)
        sig_ink_vs_lagoon_ink = dist(sig_ink_lab, labs["lagoon-ink"])
        sig_ink_vs_cvd_gain = dist(sig_ink_lab, labs["cvd-gain-mark"])
        action_vs_ember_mark = dist(labs[action_bg_tok], labs["ember-mark"])
        sig_wash_vs_ember_wash = dist(labs["signal-wash"], labs["ember-wash"])
        sig_wash_vs_raised = dist(labs["signal-wash"], labs["raised"])
        hcl_kw_lin = C["hcl-keyword"]
        hcl_kw_in_gamut = in_gamut(hcl_kw_lin)
        hcl_kw_on_surface = _contrast_lum(lums["hcl-keyword"], lums["surface"])
        hcl_kw_vs_ember_ink = dist(labs["hcl-keyword"], ember_ink_lab)
        action_on_canvas_cr = _contrast_lum(lums[action_bg_tok], lum_canvas)
        action_on_surface_cr = _contrast_lum(lums[action_bg_tok], lums["surface"])
        dark_field_cta_on_field_cr = on_glacier_on_field_cr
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
            kind: round(dist(_get_sim_lab("signal-ink", kind), _get_sim_lab("lagoon-ink", kind)), 4)
            for kind in ("normal", "protan", "deutan", "tritan")
        }

        scheme_data.update(
            check_modes(
                scheme,
                C,
                violations,
                rounded=rounded_C,
                lums=lums,
                rounded_lums=rounded_lums,
                labs=labs,
            )
        )
        report["themes"][scheme] = scheme_data

    if violations:
        report["status"] = "fail"
    return report
