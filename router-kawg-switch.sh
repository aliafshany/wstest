#!/bin/bash
# Move the router's kernel AmneziaWG tunnel (awg0, passwall2 node "Windscribe AWG kernel") to another Windscribe server.
#   1. Windscribe site > config generator > WireGuard: pick location + port, download the .conf
#   2. ! ~/Desktop/windscribe-tester/router-kawg-switch.sh ~/Downloads/<file>.conf ["node name"]
# Same Windscribe key only: PrivateKey/PresharedKey must match awg0's (checked by hash; keys never leave the Mac).
# Live peer swap: awg0 is never deleted, so nothing leaks direct and passwall2 does not restart. Rolls back on failure.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"
[ $# -ge 1 ] && [ -f "$1" ] || { sed -n '2,6p' "$0"; exit 1; }
F=$1
get() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$F" | head -1 | tr -d '\r '; }
PUB=$(get PublicKey); EP=$(get Endpoint); PRIV=$(get PrivateKey); PSK=$(get PresharedKey)
[ -n "$PUB" ] && [ -n "$EP" ] && [ -n "$PRIV" ] && [ -n "$PSK" ] || { echo "missing PublicKey/Endpoint/PrivateKey/PresharedKey in $F"; exit 1; }
HOST=${EP%:*}; PORT=${EP##*:}
case "$PORT" in 80|123|65142) ;; 53) echo "warning: udp/53 handshakes were slow (5.7 s) on this line" ;; *) echo "warning: udp/$PORT got no AmneziaWG handshake on this line earlier (only 80/123/65142 worked)" ;; esac
CITY=$(echo "$HOST" | cut -d- -f1 | tr '[:lower:]' '[:upper:]')
REMARK=${2:-"Windscribe AWG kernel ($CITY)"}
h() { printf '%s' "$1" | shasum -a 256 | cut -c1-16; }
ssh -o ConnectTimeout=8 google 'cat > /tmp/kawg-switch.sh' < "$D/kawg-switch.sh"
ssh -o ConnectTimeout=8 google "sh /tmp/kawg-switch.sh '$HOST' '$PORT' '$PUB' '$(h "$PRIV")' '$(h "$PSK")' 'Windscribe $CITY' '$REMARK'; rc=\$?; rm -f /tmp/kawg-switch.sh; exit \$rc"
