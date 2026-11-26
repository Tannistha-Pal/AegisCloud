#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Install Python 3.12 or 3.13 (including venv support) and Node.js 22.12+." >&2
  exit 1
fi
exec python3 scripts/dev.py "$@"
