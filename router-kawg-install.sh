#!/bin/bash
# ! ~/Desktop/windscribe-tester/router-kawg-install.sh            install kernel AmneziaWG + passwall2 node
# ! ~/Desktop/windscribe-tester/router-kawg-install.sh verify     check awg0 + node (run after a reboot)
# ! ~/Desktop/windscribe-tester/router-kawg-install.sh uninstall  remove it, bring wireproxy back
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"; A="${1:-install}"
case "$A" in install|uninstall|verify) ;; *) echo "usage: $0 [install|verify|uninstall]"; exit 1 ;; esac
ssh -o ConnectTimeout=8 google 'rm -rf /tmp/kawg-install && mkdir -p /tmp/kawg-install && chmod 700 /tmp/kawg-install'
ssh -o ConnectTimeout=8 google 'umask 077; cat > /tmp/kawg-install/kawg-uci.sh' < "$D/kawg-uci.sh"
ssh -o ConnectTimeout=8 google "cat > /tmp/kawg-install/$A.sh" < "$D/kawg-$A.sh"
ssh -o ConnectTimeout=8 google "sh /tmp/kawg-install/$A.sh; rc=\$?; rm -rf /tmp/kawg-install; exit \$rc"
