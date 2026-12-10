#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
exec python3 shield_guard_desktop.py "$@"
