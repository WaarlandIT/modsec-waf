#!/usr/bin/env bash
# Local entry point for every gate. Keep this in sync with .gitlab-ci.yml so a
# green run locally means a green pipeline.
set -euo pipefail
cd "$(dirname "$0")/.."

# SDD documents live in the development repo only; the public release tree has
# no .specs/ (internal process docs, not needed to run or build the WAF). Skip
# the spec gate there instead of failing on every public checkout.
if [ -d .specs ]; then
  echo "== spec check =="
  python3 scripts/check_specs.py
else
  echo "== spec check == skipped (no .specs/ in this tree)"
fi

# The project's own suite. Runs as soon as a feature adds tests (docs/stack.md).
if find tests -name 'test_*.py' -print -quit 2>/dev/null | grep -q .; then
  echo "== tests =="
  python3 -m unittest discover -s tests -v
else
  echo "== tests == none yet (no tests/test_*.py); see docs/stack.md"
fi

echo
echo "all gates green"
