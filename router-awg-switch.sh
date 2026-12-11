#!/bin/bash
# Point the router's "Windscribe AWG" passwall2 node at another Windscribe server.
#   1. Windscribe site > config generator > WireGuard: pick location + port, download the .conf
#   2. ! ~/Desktop/windscribe-tester/router-awg-switch.sh ~/Downloads/<file>.conf [--port 80] [--preset H] [--dry-run]
# --dry-run only prints the converted config (keys hidden). On a failed test the router rolls back by itself.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"
[ $# -ge 1 ] || { sed -n '2,5p' "$0"; exit 1; }
DRY=0; ARGS=()
for a in "$@"; do if [ "$a" = "--dry-run" ]; then DRY=1; else ARGS+=("$a"); fi; done
TMP=$(mktemp -d); chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT
python3 "$D/mkconf.py" "${ARGS[@]}" > "$TMP/new.conf"
if [ "$DRY" = 1 ]; then sed -E 's/^(PrivateKey|PresharedKey) = .*/\1 = (hidden)/' "$TMP/new.conf"; exit 0; fi
ssh -o ConnectTimeout=8 google 'rm -rf /tmp/wpx-switch && mkdir -p /tmp/wpx-switch && chmod 700 /tmp/wpx-switch'
ssh -o ConnectTimeout=8 google 'umask 077; cat > /tmp/wpx-switch/new.conf' < "$TMP/new.conf"
ssh -o ConnectTimeout=8 google 'cat > /tmp/wpx-switch/switch.sh' < "$D/switch.sh"
ssh -o ConnectTimeout=8 google 'sh /tmp/wpx-switch/switch.sh; rc=$?; rm -rf /tmp/wpx-switch; exit $rc'
