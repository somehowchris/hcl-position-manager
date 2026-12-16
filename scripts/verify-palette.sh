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

# 1. Validate canonical tokens extracted directly from SPEC-10 §3.5 tokens.css (with parity check)
python3 "${VALIDATOR}" --check --check-parity --from-spec "${SPEC10}"

# 2. Verify structured --json output parses cleanly with zero violations & Lagoon/Ember dE_OK >= 0.23
python3 "${VALIDATOR}" --check --check-parity --json --from-spec "${SPEC10}" | python3 -c '
import json, sys
data = json.load(sys.stdin)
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
'

# 3. Validate live apps/web/src/styles/tokens.css with strict canonical parity
echo ""
echo "Validating live tokens.css at ${WEB_TOKENS}..."
python3 "${VALIDATOR}" --check --check-parity "${WEB_TOKENS}"

# 4. Fail closed if ANY raw #hex, rgb(), rgba(), hsl(), or hsla() color literal appears in
#    apps/web/src/**/*.css OR apps/web/src/components/affectui/*.tsx (preventing inline-CSS bypass),
#    or if any stylesheet outside tokens.css overrides .firn-fill-ice.
if [[ -d "${WEB_SRC}" ]]; then
  echo ""
  echo "Auditing all stylesheets & Affect UI components under ${WEB_SRC} for zero raw hex/rgb/hsl overrides..."
  python3 - "${WEB_SRC}" <<'PYEOF'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
css_files = sorted(root.rglob("*.css"))
affectui_dir = root / "components" / "affectui"
affectui_tsx = sorted(affectui_dir.glob("*.tsx")) if affectui_dir.is_dir() else []
violations: list[str] = []

block_comment_re = re.compile(r"/\*.*?\*/", re.DOTALL)
raw_color_re = re.compile(r"(#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\()", re.IGNORECASE)
ice_override_re = re.compile(r"\.firn-fill-ice\s*\{[^}]*\}", re.DOTALL)

def strip_keep_lines(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")

for path in css_files:
    rel = path.relative_to(root.parent.parent.parent)
    text = path.read_text(encoding="utf-8")
    cleaned = block_comment_re.sub(strip_keep_lines, text)
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m in raw_color_re.finditer(line):
            violations.append(f"{rel}:{lineno}: raw color literal '{m.group(0)}' forbidden (route through tokens.css OKLCH variables)")
    if path != root / "styles" / "tokens.css":
        for m in re.finditer(r"\boklch\(\s*(?!from\b)\s*[.0-9]", cleaned, re.IGNORECASE):
            violations.append(f"{rel}: literal OKLCH outside tokens.css (use a palette variable)")
        for m in ice_override_re.finditer(cleaned):
            violations.append(f"{rel}: overriding .firn-fill-ice outside tokens.css is forbidden (breaks Lagoon Ice vs Ember Cost separation)")

for path in affectui_tsx:
    rel = path.relative_to(root.parent.parent.parent)
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m in raw_color_re.finditer(line):
            violations.append(f"{rel}:{lineno}: raw color literal '{m.group(0)}' forbidden in Affect UI component (route through tokens.css / affectui.css OKLCH variables)")

if violations:
    print("PALETTE AUDIT FAILED:", file=sys.stderr)
    for v in violations:
        print(f"  - {v}", file=sys.stderr)
    sys.exit(1)

print(
    f"OK: Audited {len(css_files)} CSS files and {len(affectui_tsx)} Affect UI TSX files under apps/web/src "
    "— 0 raw hex/rgb/hsl literals, 0 .firn-fill-ice overrides."
)
PYEOF
fi
