#!/bin/sh
# Runs ON the router (staged in /tmp/wpx-switch with new.conf). Swaps the wireproxy-awg config,
# keeps the new Windscribe IP direct in passwall2, tests, and rolls everything back if the test fails.
set -u
S=/tmp/wpx-switch; C=/etc/wireproxy/windscribe.conf; SOCKS=25344; SET=psw2_WTcfD2e4_IranBypass
ep_ip() { sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*\([0-9.]*\):.*/\1/p' "$1" | head -1; }
list_add() {
	cur=$(uci -q get passwall2.IranBypass.ip_list)
	case "$cur" in *"$1/32"*) return 1 ;; esac
	uci set passwall2.IranBypass.ip_list="$cur
$1/32"; uci commit passwall2
	nft add element inet passwall2 $SET "{ $1 }" 2>/dev/null || nft add element inet passwall2 psw2_vps "{ $1 }"
	return 0
}
list_del() {
	cur=$(uci -q get passwall2.IranBypass.ip_list); new=$(printf '%s\n' "$cur" | grep -vxF "$1/32")
	[ "$cur" != "$new" ] && { uci set passwall2.IranBypass.ip_list="$new"; uci commit passwall2; }
	nft delete element inet passwall2 $SET "{ $1 }" 2>/dev/null; nft delete element inet passwall2 psw2_vps "{ $1 }" 2>/dev/null
	return 0
}
check() {
	r=$(curl -s -m 20 -x socks5h://127.0.0.1:$SOCKS https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -E "^(ip|loc)=" | tr '\n' ' ')
	g=$(curl -s -m 20 -x socks5://127.0.0.1:$SOCKS -o /dev/null -w "%{http_code} %{time_total}s" https://www.google.com/generate_204 2>/dev/null)
	case "$r" in *loc=*) return 0 ;; *) return 1 ;; esac
}
[ -f "$C" ] || { echo "wireproxy is not installed ($C missing). Run router-awg-install.sh first."; exit 1; }
[ -d /sys/class/net/awg0 ] && { echo "kernel tunnel awg0 is installed: this script only changes the stopped wireproxy and would remove awg0's direct IP. Use router-kawg-switch.sh. Nothing changed."; exit 1; }
OLD=$(ep_ip "$C"); NEW=$(ep_ip "$S/new.conf")
[ -n "$NEW" ] || { echo "new config has no IPv4 Endpoint, nothing changed"; exit 1; }
TS=$(date +%Y%m%d-%H%M%S)
cp "$C" "$C.bak-$TS"; cp /etc/config/passwall2 "/etc/config/passwall2.bak-switch-$TS"
echo "== switching $OLD -> $NEW (backup $C.bak-$TS)"
added=0; list_add "$NEW" && added=1
cp "$S/new.conf" "$C"; chmod 600 "$C"
/etc/init.d/wireproxy restart; sleep 6
if check; then
	echo "OK: $r| google204 by IP: $g"
	[ -n "$OLD" ] && [ "$OLD" != "$NEW" ] && { list_del "$OLD"; echo "old IP $OLD removed from the direct list"; }
	curl -s -m 40 -x socks5://127.0.0.1:$SOCKS -o /dev/null -w "download: %{speed_download} B/s\n" "https://speed.cloudflare.com/__down?bytes=10000000" | awk '{printf "download: %.1f Mbit/s\n", $2*8/1e6}'
	echo "done. passwall2 node '🇳🇱 Windscribe AWG' now uses $NEW (the node name stays the same; rename it in LuCI if the country changed)."
else
	echo "FAILED: exit test '${r:-no answer}', google204 '$g'. Rolling back."
	cp "$C.bak-$TS" "$C"; /etc/init.d/wireproxy restart
	[ "$added" = 1 ] && [ "$NEW" != "$OLD" ] && list_del "$NEW"
	sleep 6
	if check; then echo "rolled back; old config works again: $r"; else echo "rolled back, but the OLD config does not answer either right now"; fi
	exit 1
fi
