#!/usr/bin/env bash
# Check the tracked working tree, including conflicts already committed to HEAD.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# Ignore bare ======= lines, which also occur in Markdown headings.
if git grep -nE '^(<{7,}|>{7,})([[:space:]]|$)' -- '*.rs'; then
    echo "Resolve the Rust conflict markers above before building." >&2
    exit 1
else
    status=$?
    if [[ $status -ne 1 ]]; then
        exit "$status"
    fi
fi
