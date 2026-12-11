#!/bin/bash
# ! ~/Desktop/windscribe-tester/router-tune.sh [apply|revert|status]
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"; A="${1:-status}"
case "$A" in apply|revert|status) ;; *) echo "usage: $0 [apply|revert|status]"; exit 1 ;; esac
ssh -o ConnectTimeout=8 google 'cat > /tmp/router-tune.sh' < "$D/tune.sh"
ssh -o ConnectTimeout=8 google "sh /tmp/router-tune.sh $A; rm -f /tmp/router-tune.sh"
