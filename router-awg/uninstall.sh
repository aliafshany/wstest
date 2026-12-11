#!/bin/sh
# Runs ON the router. Removes everything install.sh added.
NODE=wsawg_nl
# the original server plus whatever server router-awg-switch.sh put in the config
IPS=$(printf "161.129.60.68\n%s\n" "$(sed -n "s/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*\([0-9.]*\):.*/\1/p" /etc/wireproxy/windscribe.conf 2>/dev/null)" | sort -u | grep .)
if [ "$(uci -q get passwall2.WTcfD2e4.default_node)" = "$NODE" ]; then
  uci set passwall2.WTcfD2e4.default_node='GAEhlWpO'; RESTART=1; echo "active node was Windscribe; set back to Gemini (GAEhlWpO)"
fi
/etc/init.d/wireproxy stop 2>/dev/null; /etc/init.d/wireproxy disable 2>/dev/null
rm -f /etc/init.d/wireproxy /usr/bin/wireproxy; rm -rf /etc/wireproxy
uci -q delete passwall2.$NODE
for IP in $IPS; do
  cur=$(uci -q get passwall2.IranBypass.ip_list); new=$(printf '%s\n' "$cur" | grep -vxF "$IP/32")
  [ "$cur" != "$new" ] && uci set passwall2.IranBypass.ip_list="$new"
  nft delete element inet passwall2 psw2_WTcfD2e4_IranBypass "{ $IP }" 2>/dev/null
done
uci commit passwall2
[ "${RESTART:-0}" = 1 ] && /etc/init.d/passwall2 restart
echo "uninstalled"
