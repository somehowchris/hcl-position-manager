#!/usr/bin/env bash
# Fail-closed verification gate for the Glacier Ledger OKLCH/WCAG/CVD color system.
# Invokes docs/reviews/palette-validator.py and enforces minimum contrast & CVD thresholds.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VALIDATOR="${REPO_ROOT}/docs/reviews/palette-validator.py"

if [[ ! -f "${VALIDATOR}" ]]; then
  echo "ERROR: Missing palette validator at ${VALIDATOR}" >&2
  exit 1
fi

OUTPUT="$(python3 "${VALIDATOR}")"
printf '%s\n' "${OUTPUT}"

# Fail-closed quantitative assertions over palette-validator.py output.
python3 - "${OUTPUT}" <<'PY'
import re
import sys

output = sys.argv[1]
errors: list[str] = []

sections = re.split(r"^=== (light|dark) ===$", output, flags=re.MULTILINE)
if len(sections) < 5:
    errors.append("Expected both '=== light ===' and '=== dark ===' sections in palette output")

theme_blocks: dict[str, str] = {}
for idx in range(1, len(sections) - 1, 2):
    theme_blocks[sections[idx]] = sections[idx + 1]

for theme in ("light", "dark"):
    if theme not in theme_blocks:
        errors.append(f"Missing theme section: {theme}")
        continue
    block = theme_blocks[theme]

    # 1. Gamut check: allow only the single documented research-baseline token
    #    light.signal-ink (C=0.130) that SPEC-10 §3.1 clamped to C=0.125 in tokens.css.
    for line in block.splitlines():
        if "OUT-OF-GAMUT" in line:
            tok = line.split()[0]
            if not (theme == "light" and tok == "signal-ink"):
                errors.append(f"[{theme}] Unexpected OUT-OF-GAMUT token: {line.strip()}")

    # 2. Text contrast check: every text token MUST be >= 4.50:1 on canvas, surface, well, and own wash.
    in_text = False
    in_marks = False
    in_key_cvd = False
    text_checks = 0
    mark_checks = 0
    cvd_checks = 0

    for line in block.splitlines():
        s = line.strip()
        if s.startswith("-- text contrast"):
            in_text, in_marks, in_key_cvd = True, False, False
            continue
        if s.startswith("-- non-text marks"):
            in_text, in_marks, in_key_cvd = False, True, False
            continue
        if s.startswith("-- CVD pairwise"):
            in_text, in_marks, in_key_cvd = False, False, False
            continue
        if s.startswith("-- key pairs under CVD"):
            in_text, in_marks, in_key_cvd = False, False, True
            continue

        if in_text and s:
            tok = s.split()[0]
            for bg, val_str in re.findall(r"([a-z0-9-]+):\s*([0-9]+\.[0-9]+)", s):
                val = float(val_str)
                text_checks += 1
                if val < 4.50:
                    errors.append(f"[{theme}] Text contrast FAIL: {tok} on {bg} = {val:.2f} (< 4.50)")

        elif in_marks and s:
            tok = s.split()[0]
            # Per SPEC-10 §3.1/§3.3 & SPEC-11 B3, hairline is decorative and light
            # signal-core / saffron-mark require mandatory ink-grade outlines.
            if tok == "hairline" or (theme == "light" and tok in ("signal-core", "saffron-mark")):
                continue
            for bg, val_str in re.findall(r"([a-z0-9-]+):\s*([0-9]+\.[0-9]+)", s):
                val = float(val_str)
                mark_checks += 1
                if val < 3.00:
                    errors.append(f"[{theme}] Non-text mark contrast FAIL: {tok} on {bg} = {val:.2f} (< 3.00)")

        elif in_key_cvd and s:
            pair = " ".join(s.split()[:3])
            for mode, val_str in re.findall(r"(normal|protan|deutan|tritan):\s*([0-9]+\.[0-9]+)", s):
                val = float(val_str)
                cvd_checks += 1
                if val < 0.090:
                    errors.append(f"[{theme}] Key CVD separation FAIL: {pair} ({mode}) = {val:.3f} (< 0.090)")

    if text_checks < 24:
        errors.append(f"[{theme}] Insufficient text contrast checks parsed ({text_checks})")
    if mark_checks < 10:
        errors.append(f"[{theme}] Insufficient non-text mark checks parsed ({mark_checks})")
    if cvd_checks < 20:
        errors.append(f"[{theme}] Insufficient key CVD checks parsed ({cvd_checks})")

if errors:
    print("\nPALETTE VERIFICATION FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print("\nOK: Glacier Ledger palette passed all WCAG AA (>=4.5:1), non-text (>=3.0:1), and Machado-2009 CVD (>=0.090) checks.")
PY
