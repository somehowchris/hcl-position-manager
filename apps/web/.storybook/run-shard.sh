#!/usr/bin/env bash
# Run from apps/web against the freshly built static Storybook.
set -euo pipefail
shard=${1:?expected a one-based shard number}
total=${2:?expected the shard count}
(( shard >= 1 && shard <= total )) || exit 2

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
suite=(npx playwright test --config .storybook/playwright.config.ts)

# Contiguous shards concentrate the expensive theme/viewport sweeps on one
# runner. Deal the collected tests round-robin, preserving each file's order.
FORCE_COLOR=0 "${suite[@]}" --list --reporter=list > "$tmp/all"
awk -v shard="$shard" -v total="$total" '
  /^  .* › / { if (count++ % total == shard - 1) print }
  /^Total: / { expected = $2 }
  END { if (!count || count != expected) exit 1 }
' "$tmp/all" > "$tmp/tests"

# Reject a changed list format or ambiguous selectors before running the shard.
FORCE_COLOR=0 "${suite[@]}" --test-list="$tmp/tests" --list --reporter=list > "$tmp/selected"
sed '1d;$d' "$tmp/selected" | diff -u "$tmp/tests" -
"${suite[@]}" --test-list="$tmp/tests"
