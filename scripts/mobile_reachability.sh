#!/usr/bin/env bash
# What another app can deliver to this package, from the APK alone.
#
# Thin wrapper, because the reading lives with the other Android tools in
# data/scripts: one command here, one implementation there, and no copy of the
# logic to drift. Static only - no device, no account, no request.
#
#   mobile_reachability.sh <app.apk> [--json]
#
# Exit status is the tool's, so a caller can branch on a failed read.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec python3 "$here/../data/scripts/mobile_reachability.py" "$@"
