#!/bin/bash
# From the Mac:  ! ~/Desktop/windscribe-tester/router-awg-install.sh            (install)
#                ! ~/Desktop/windscribe-tester/router-awg-install.sh uninstall  (remove everything)
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)/router-awg"; ACT="${1:-install}"
case "$ACT" in install|uninstall) ;; *) echo "usage: $0 [install|uninstall]"; exit 1 ;; esac
ssh -o ConnectTimeout=8 google 'rm -rf /tmp/wpx-install && mkdir -p /tmp/wpx-install && chmod 700 /tmp/wpx-install'
ssh -o ConnectTimeout=8 google 'umask 077; cat > /tmp/wpx-install/tpl.conf' < "$D/tpl.conf"
ssh -o ConnectTimeout=8 google "cat > /tmp/wpx-install/$ACT.sh" < "$D/$ACT.sh"
ssh -o ConnectTimeout=8 google "sh /tmp/wpx-install/$ACT.sh; rm -rf /tmp/wpx-install"
