#!/usr/bin/env bash
# Controlled candidate build. Never installs or contacts the dongle.
set -euo pipefail
NAT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [ -n "${PY:-}" ]; then
    exec "$PY" "$NAT/build_prod.py" "$@"
elif command -v py >/dev/null 2>&1; then
    exec py -3 "$NAT/build_prod.py" "$@"
elif command -v python3 >/dev/null 2>&1; then
    exec python3 "$NAT/build_prod.py" "$@"
else
    exec python "$NAT/build_prod.py" "$@"
fi
