#!/bin/sh
# Runs ON the router. Removes the kernel AmneziaWG setup and brings wireproxy back.
NODE=wsawg_kernel; SET=psw2_WTcfD2e4_IranBypass
list_add() {
	cur=$(uci -q get passwall2.IranBypass.ip_list)
	case "$cur" in *"$1/32"*) ;; *) uci set passwall2.IranBypass.ip_list="$cur
$1/32" ;; esac
	nft add element inet passwall2 $SET "{ $1 }" 2>/dev/null || nft add element inet passwall2 psw2_vps "{ $1 }"
}
list_del() {
	cur=$(uci -q get passwall2.IranBypass.ip_list); new=$(printf '%s\n' "$cur" | grep -vxF "$1/32")
	[ "$cur" != "$new" ] && uci set passwall2.IranBypass.ip_list="$new"
	nft delete element inet passwall2 $SET "{ $1 }" 2>/dev/null; nft delete element inet passwall2 psw2_vps "{ $1 }" 2>/dev/null
	return 0
}
# Leave the kernel node BEFORE awg0 goes away: an _iface node whose device is missing exits direct.
if [ "$(uci -q get passwall2.WTcfD2e4.default_node)" = "$NODE" ]; then
	uci set passwall2.WTcfD2e4.default_node='GAEhlWpO'; uci commit passwall2
	/etc/init.d/passwall2 restart; sleep 5; echo "active node was kernel AWG; set back to Gemini"
fi
AIP=$(uci -q get 'network.@amneziawg_awg0[0].endpoint_host')
WIP=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*\([0-9.]*\):.*/\1/p' /etc/wireproxy/windscribe.conf 2>/dev/null | head -1)
ifdown awg0 2>/dev/null; sleep 1
uci -q delete network.awg0
for s in $(uci show network | sed -n 's/^network\.\([^.=]*\)=amneziawg_awg0$/\1/p'); do uci delete network.$s; done
uci commit network
[ -n "$AIP" ] && [ "$AIP" != "$WIP" ] && { list_del "$AIP"; echo "awg0 server $AIP removed from the direct list"; }
uci -q delete passwall2.$NODE
uci -q get passwall2.wsawg_nl >/dev/null && uci set passwall2.wsawg_nl.remarks='🇳🇱 Windscribe AWG'
[ -n "$WIP" ] && { list_add "$WIP"; echo "wireproxy server $WIP kept direct"; }
uci commit passwall2
opkg remove luci-app-amneziawg amneziawg-tools kmod-amneziawg 2>/dev/null
rmmod amneziawg 2>/dev/null
[ -x /etc/init.d/wireproxy ] && { /etc/init.d/wireproxy enable; /etc/init.d/wireproxy start; echo "wireproxy re-enabled"; }
echo "kernel AmneziaWG removed"
