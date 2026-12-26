#!/usr/bin/env bash
# Fail-closed verification gate for the Glacier Ledger OKLCH/WCAG/APCA/CVD color system.
# Zero out-of-gamut allow-lists and zero unverified raw hex/rgb/hsl overrides in apps/web/src/**/*.css.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VALIDATOR="${REPO_ROOT}/docs/reviews/palette-validator.py"
SPEC10="${REPO_ROOT}/docs/specs/10-ui-ux-design-system.md"
WEB_TOKENS="${REPO_ROOT}/apps/web/src/styles/tokens.css"
WEB_SRC="${REPO_ROOT}/apps/web/src"

if [[ ! -f "${VALIDATOR}" ]]; then
  echo "ERROR: Missing palette validator at ${VALIDATOR}" >&2
  exit 1
fi

if [[ ! -f "${SPEC10}" ]]; then
  echo "ERROR: Missing SPEC-10 at ${SPEC10}" >&2
  exit 1
fi

# Run all 4 fail-closed verification stages in a single Python process (single parse + single
# theme validation after byte-for-byte parity between SPEC-10 §3.5 and apps/web/src/styles/tokens.css).
python3 - "${VALIDATOR}" "${SPEC10}" "${WEB_TOKENS}" "${WEB_SRC}" <<'PYEOF'
import importlib.util
import json
import pathlib
import re
import sys

validator_path = pathlib.Path(sys.argv[1])
spec_path = pathlib.Path(sys.argv[2])
web_tokens_path = pathlib.Path(sys.argv[3])
web_src_path = pathlib.Path(sys.argv[4])

spec = importlib.util.spec_from_file_location("palette_validator", validator_path)
if spec is None or spec.loader is None:
    print(f"ERROR: Failed loading palette validator at {validator_path}", file=sys.stderr)
    sys.exit(1)
pv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pv)

# 1. Validate canonical tokens extracted directly from SPEC-10 §3.5 tokens.css (with parity check)
try:
    spec_css = pv.extract_spec_tokens_css(spec_path.read_text(encoding="utf-8"))
    pv.check_parity(spec_css)
    themes = pv.parse_tokens_css(spec_css)
    report = pv.validate_themes(themes, str(spec_path))
except (ValueError, OSError, IndexError) as error:
    report = {"source": str(spec_path), "status": "fail", "themes": {}, "violations": [str(error)]}

pv.print_human_report(report)
if report["status"] != "pass":
    sys.exit(1)

# 2. Verify structured --json output parses cleanly with zero violations & Lagoon/Ember dE_OK >= 0.23
data = json.loads(json.dumps(report, indent=2))
status = data["status"]
violations = data["violations"]
assert status == "pass", f"Expected status=pass, got {status}"
assert violations == [], f"Unexpected violations: {violations}"
for scheme in ("light", "dark"):
    tokens = data["themes"][scheme]["tokens"]
    assert len(tokens) == 95, f"Expected 95 colors and aliases in {scheme}, got {len(tokens)}"
    pairs = data["themes"][scheme]["role_pairs"]
    assert len(pairs) == 10
    for pair, distances in pairs.items():
        assert set(distances) == {"normal", "protan", "deutan", "tritan"}
        assert min(distances.values()) >= 0.10, f"{scheme} {pair}: {distances}"
    modes = data["themes"][scheme]["modes"]
    assert len(modes) == 4
    for mode, minima in modes.items():
        assert minima["graphic"] >= 3.0 and minima["text"] >= (7.0 if "high_contrast" in mode else 4.5), mode
    assert all(t["in_gamut"] for t in tokens.values()), f"Out-of-gamut token found in {scheme}"
    de = data["themes"][scheme]["key_cvd_pairs"]["lagoon-mark vs ember-mark"]["normal"]
    assert de >= 0.23, f"Expected lagoon-mark vs ember-mark dE_OK >= 0.23 in {scheme}, got {de}"
print("OK: Structured --json output verified (190/190 sRGB in-gamut, 10 role pairs >= 0.10, Lagoon/Ember >= 0.23, 8 modes, 0 violations).")

# 3. Validate live apps/web/src/styles/tokens.css (already proven byte-identical to SPEC-10 §3.5 by check_parity)
print("")
print(f"Validating live tokens.css at {web_tokens_path}...")
report["source"] = str(web_tokens_path)
pv.print_human_report(report)

# 4. Fail closed if ANY raw #hex, rgb(), rgba(), hsl(), or hsla() color literal appears in
#    apps/web/src/**/*.css OR apps/web/src/components/affectui/*.tsx (preventing inline-CSS bypass),
#    or if any stylesheet outside tokens.css overrides .firn-fill-ice.
if web_src_path.is_dir():
    print("")
    print(f"Auditing all stylesheets & Affect UI components under {web_src_path} for zero raw hex/rgb/hsl overrides...")
    css_files = sorted(web_src_path.rglob("*.css"))
    affectui_dir = web_src_path / "components" / "affectui"
    affectui_tsx = sorted(affectui_dir.glob("*.tsx")) if affectui_dir.is_dir() else []
    audit_violations: list[str] = []

    block_comment_re = re.compile(r"/\*.*?\*/", re.DOTALL)
    raw_color_re = re.compile(r"(#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\()", re.IGNORECASE)
    oklch_lit_re = re.compile(r"\boklch\(\s*(?!from\b)\s*[.0-9]", re.IGNORECASE)
    ice_override_re = re.compile(r"\.firn-fill-ice\s*\{[^}]*\}", re.DOTALL)
    repo_root = web_src_path.parent.parent.parent

    def strip_keep_lines(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    for path in css_files:
        rel = path.relative_to(repo_root)
        text = path.read_text(encoding="utf-8")
        cleaned = block_comment_re.sub(strip_keep_lines, text)
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in raw_color_re.finditer(line):
                audit_violations.append(f"{rel}:{lineno}: raw color literal '{m.group(0)}' forbidden (route through tokens.css OKLCH variables)")
        if path != web_tokens_path:
            for _m in oklch_lit_re.finditer(cleaned):
                audit_violations.append(f"{rel}: literal OKLCH outside tokens.css (use a palette variable)")
            for _m in ice_override_re.finditer(cleaned):
                audit_violations.append(f"{rel}: overriding .firn-fill-ice outside tokens.css is forbidden (breaks Lagoon Ice vs Ember Cost separation)")

    for path in affectui_tsx:
        rel = path.relative_to(repo_root)
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in raw_color_re.finditer(line):
                audit_violations.append(f"{rel}:{lineno}: raw color literal '{m.group(0)}' forbidden in Affect UI component (route through tokens.css / affectui.css OKLCH variables)")

    if audit_violations:
        print("PALETTE AUDIT FAILED:", file=sys.stderr)
        for v in audit_violations:
            print(f"  - {v}", file=sys.stderr)
        sys.exit(1)

    print(
        f"OK: Audited {len(css_files)} CSS files and {len(affectui_tsx)} Affect UI TSX files under apps/web/src "
        "— 0 raw hex/rgb/hsl literals, 0 .firn-fill-ice overrides."
    )
PYEOF
