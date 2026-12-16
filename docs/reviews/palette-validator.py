#!/usr/bin/env python3
"""Verify SPEC-10 and the production palette, including all eight preference modes.

The shared verifier also runs before generating native code. WCAG AA/AAA,
graphical boundaries, sRGB gamut, ink hierarchy, signal exclusivity, the ten
role pairs and Machado CVD simulations are mandatory. APCA is advisory.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from palette import REQUIRED_TOKENS, parse_modes, parse_tokens_css, validate_themes

SPEC = ROOT / "docs/specs/10-ui-ux-design-system.md"
WEB = ROOT / "apps/web/src/styles/tokens.css"


def extract_spec_tokens_css(spec_md: str) -> str:
    section = spec_md.partition("### 3.5 ")[2].split("\n## ", 1)[0]
    fences = re.findall(r"```css\n(/\* @glacier-ledger-tokens.*?\n)```", section, re.DOTALL)
    if len(fences) != 1:
        raise ValueError("expected one canonical CSS fence in SPEC-10 §3.5")
    return fences[0]


def check_parity(css: str) -> None:
    # Exact comparison also catches alias rewiring, duplicate definitions,
    # preference order, numeric formatting and Tailwind scale/mapping drift.
    reference = extract_spec_tokens_css(SPEC.read_text(encoding="utf-8"))
    for source in (css, WEB.read_text(encoding="utf-8")):
        if source.partition("@layer components {")[0].rstrip("\n") + "\n" != reference:
            raise ValueError("token source and SPEC-10 §3.5 differ byte-for-byte")
    frontmatter = (ROOT / "DESIGN.md").read_text(encoding="utf-8").split("\n---", 1)[0]
    entries = re.findall(r'^  ([\w-]+): "(oklch\(.+?\))"$', frontmatter, re.MULTILINE)
    design = dict(entries)
    if len(design) != len(entries) or len(design) != 2 * len(REQUIRED_TOKENS):
        raise ValueError("DESIGN.md contains missing, duplicate or unexpected colors")
    for scheme, values in parse_modes(reference).items():
        if scheme not in ("light", "dark"):
            continue
        for name, value in values.items():
            key = name + ("-dark" if scheme == "dark" else "")
            if design.get(key) != value:
                raise ValueError(f"DESIGN.md {key} must be {value}")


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
            print(f"  {tok:15s} oklch({L:g} {C:g} {h:g})  {meta['hex']}{g}")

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

        print("-- minimum role separation, including simulated vision and 8-bit sRGB")
        for pair, values in data["role_pairs"].items():
            print(f"  {pair}: {min(values.values()):.4f}")
        for mode, minimum in data["modes"].items():
            print(f"  {mode}: text {minimum['text']:.2f}:1, graphic {minimum['graphic']:.2f}:1")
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
            f"\nOK: 0 violations — {2 * len(REQUIRED_TOKENS)} sRGB in-gamut tokens, 10 role pairs, 8 modes, WCAG 2.2 AA/AAA text + "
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
        help="Require byte parity with SPEC-10 §3.5 and exact resolved DESIGN.md colours.",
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

    path = pathlib.Path(args.css_path or args.from_spec or SPEC)
    try:
        css = path.read_text(encoding="utf-8")
        if not args.css_path:
            css = extract_spec_tokens_css(css)
        if args.check_parity:
            check_parity(css)
        report = validate_themes(parse_tokens_css(css), str(path))
    except (ValueError, OSError, IndexError) as error:
        report = {"source": str(path), "status": "fail", "themes": {}, "violations": [str(error)]}

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    if (args.check or args.check_parity) and report["status"] != "pass":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
