#!/usr/bin/env bash
# Use the same launcher on Linux, macOS, and Windows.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 scripts/run-demo.py "$@"
