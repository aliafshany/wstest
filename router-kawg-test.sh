#!/bin/bash
# ! ~/Desktop/windscribe-tester/router-kawg-test.sh   — temporary kernel AmneziaWG vs wireproxy speed test
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"
ssh -o ConnectTimeout=8 google 'rm -rf /tmp/kawg && mkdir -p /tmp/kawg && chmod 700 /tmp/kawg'
ssh -o ConnectTimeout=8 google 'umask 077; cat > /tmp/kawg/kawg.conf' < "$D/kawg.conf"
ssh -o ConnectTimeout=8 google 'cat > /tmp/kawg/test.sh' < "$D/kawg-test.sh"
ssh -o ConnectTimeout=8 google 'sh /tmp/kawg/test.sh'
