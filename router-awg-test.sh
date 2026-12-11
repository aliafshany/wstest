#!/bin/bash
# Run from the Mac: ! ~/Desktop/windscribe-tester/router-awg-test.sh
# Uploads router-awg/{tpl.conf,run.sh} to the google router's /tmp/wpx and runs the temporary test.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"
ssh -o ConnectTimeout=8 google 'mkdir -p /tmp/wpx && chmod 700 /tmp/wpx'
ssh -o ConnectTimeout=8 google 'umask 077; cat > /tmp/wpx/tpl.conf' < "$D/tpl.conf"
ssh -o ConnectTimeout=8 google 'cat > /tmp/wpx/run.sh' < "$D/run.sh"
ssh -o ConnectTimeout=8 google 'sh /tmp/wpx/run.sh'
