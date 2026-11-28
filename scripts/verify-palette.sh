#!/usr/bin/env bash
# Fail-closed verification gate for the Glacier Ledger OKLCH/WCAG/APCA/CVD color system.
# Zero out-of-gamut allow-lists. Validates SPEC-10's embedded tokens.css (and apps/web/src/styles/tokens.css
# automatically once Phase 4 lands), plus structured --json output parity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VALIDATOR="${REPO_ROOT}/docs/reviews/palette-validator.py"
SPEC10="${REPO_ROOT}/docs/specs/10-ui-ux-design-system.md"
WEB_TOKENS="${REPO_ROOT}/apps/web/src/styles/tokens.css"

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

# 2. Verify structured --json output parses cleanly with zero violations
python3 "${VALIDATOR}" --check --check-parity --json --from-spec "${SPEC10}" | python3 -c '
import json, sys
data = json.load(sys.stdin)
status = data["status"]
violations = data["violations"]
assert status == "pass", f"Expected status=pass, got {status}"
assert violations == [], f"Unexpected violations: {violations}"
for scheme in ("light", "dark"):
    tokens = data["themes"][scheme]["tokens"]
    assert len(tokens) == 30, f"Expected 30 tokens in {scheme}, got {len(tokens)}"
    assert all(t["in_gamut"] for t in tokens.values()), f"Out-of-gamut token found in {scheme}"
print("OK: Structured --json output verified (60/60 sRGB in-gamut tokens, 0 violations).")
'

# 3. Once Phase 4 creates apps/web/src/styles/tokens.css, validate the live CSS file directly too
if [[ -f "${WEB_TOKENS}" ]]; then
  echo ""
  echo "Validating live Phase 4 tokens.css at ${WEB_TOKENS}..."
  python3 "${VALIDATOR}" --check "${WEB_TOKENS}"
fi
