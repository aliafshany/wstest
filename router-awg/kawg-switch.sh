#!/bin/sh
# Runs ON the router. Moves the kernel AmneziaWG tunnel awg0 (passwall2 node wsawg_kernel) to another
# Windscribe server WITHOUT deleting awg0: the peer is swapped live with `amneziawg set`, so passwall2's
# _iface node never loses its device (no direct leak) and 98-passwall2 hotplug never restarts passwall2.
# Then the change is saved in uci. Tries every IP the host resolves to; rolls back on failure.
# args: HOST PORT NEWPUB PRIVHASH PSKHASH DESC REMARK
set -u
HOST=$1; PORT=$2; NEWPUB=$3; PRIVH=$4; PSKH=$5; DESC=$6; REMARK=$7
SET=psw2_WTcfD2e4_IranBypass
P='network.@amneziawg_awg0[0]'
PSK=/tmp/.kawg-switch.psk
h() { printf '%s' "$1" | sha256sum | cut -c1-16; }
trap 'rm -f $PSK' EXIT

[ -d /sys/class/net/awg0 ] || { echo "awg0 does not exist; fix that first. Nothing changed."; exit 1; }
[ "$(h "$(uci get network.awg0.private_key)")" = "$PRIVH" ] || { echo "PrivateKey differs from awg0's (this only changes the server). Nothing changed."; exit 1; }
[ "$(h "$(uci get $P.preshared_key)")" = "$PSKH" ] || { echo "PresharedKey differs from awg0's. Nothing changed."; exit 1; }
OLDPUB=$(uci get $P.public_key); OLDIP=$(uci get $P.endpoint_host); OLDPORT=$(uci get $P.endpoint_port)
umask 077; uci get $P.preshared_key > $PSK

list_add() {
	cur=$(uci -q get passwall2.IranBypass.ip_list)
	case "$cur" in *"$1/32"*) ;; *) uci set passwall2.IranBypass.ip_list="$cur
$1/32"; uci commit passwall2 ;; esac
	nft add element inet passwall2 $SET "{ $1 }" 2>/dev/null || nft add element inet passwall2 psw2_vps "{ $1 }"
}
list_del() {
	cur=$(uci -q get passwall2.IranBypass.ip_list); new=$(printf '%s\n' "$cur" | grep -vxF "$1/32")
	[ "$cur" != "$new" ] && { uci set passwall2.IranBypass.ip_list="$new"; uci commit passwall2; }
	nft delete element inet passwall2 $SET "{ $1 }" 2>/dev/null; nft delete element inet passwall2 psw2_vps "{ $1 }" 2>/dev/null
	return 0
}
peer_to() { # pubkey ip port  (live; awg0 stays up)
	amneziawg set awg0 peer "$(amneziawg show awg0 peers | head -1)" remove \
		peer "$1" preshared-key $PSK endpoint "$2:$3" allowed-ips 0.0.0.0/0 persistent-keepalive 25
}
wait_hs() { i=0; while [ $i -lt "$1" ]; do t=$(amneziawg show awg0 latest-handshakes | awk '{print $2}'); [ -n "$t" ] && [ "$t" != 0 ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
check() { # router's own traffic goes through the active node (localhost_proxy=1)
	r=$(curl -s -m 10 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc)=' | tr '\n' ' ')
	case "$r" in *loc=*) [ "$r" != "${r#*loc=IR}" ] && return 1; return 0 ;; esac; return 1
}

case "$HOST" in
	*[!0-9.]*) IPS=$(nslookup "$HOST" 2>/dev/null | awk '/^Name:/{n=1} n && /^Address/ && $2 !~ /:/ {print $2}') ;;
	*) IPS=$HOST ;;
esac
[ -n "$IPS" ] || { echo "could not resolve $HOST. Nothing changed."; exit 1; }
echo "== from $OLDIP:$OLDPORT to $HOST:$PORT (candidates: $(echo $IPS))"

OK=
for ip in $IPS; do
	list_add "$ip"
	peer_to "$NEWPUB" "$ip" "$PORT"
	if wait_hs 10 && sleep 1 && check; then echo "$ip:$PORT handshake OK, exit: $r"; OK=$ip; break; fi
	echo "$ip:$PORT failed"; [ "$ip" != "$OLDIP" ] && list_del "$ip"
done

if [ -z "$OK" ]; then
	echo "== rollback to $OLDIP:$OLDPORT"
	list_add "$OLDIP"; peer_to "$OLDPUB" "$OLDIP" "$OLDPORT"
	if wait_hs 15 && sleep 1 && check; then echo "rolled back, old server works: $r"; else echo "rolled back, but the OLD server does not answer either right now"; fi
	exit 1
fi

TS=$(date +%Y%m%d-%H%M%S)
cp /etc/config/network /etc/config/network.bak-kswitch-$TS; cp /etc/config/passwall2 /etc/config/passwall2.bak-kswitch-$TS
uci set $P.public_key="$NEWPUB"; uci set $P.endpoint_host="$OK"; uci set $P.endpoint_port="$PORT"; uci set $P.description="$DESC"
uci commit network
uci set passwall2.wsawg_kernel.remarks="$REMARK"; uci commit passwall2
[ "$OLDIP" != "$OK" ] && { list_del "$OLDIP"; echo "old IP $OLDIP removed from the direct list"; }
echo "saved in uci (backups: /etc/config/*.bak-kswitch-$TS); node renamed: $REMARK"
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
echo "== tests (router traffic through the node)"
curl -s -m 15 -A "$UA" -o /dev/null -w "ipinfo.io: %{http_code}\n" https://ipinfo.io/
curl -s -m 10 -o /dev/null -w "google204: %{http_code} %{time_total}s\n" https://www.google.com/generate_204
curl -s -m 25 -o /dev/null -w "%{speed_download}\n" "https://speed.cloudflare.com/__down?bytes=20000000" | awk '{printf "download 1 stream: %.1f Mbit/s\n", $1*8/1e6}'
echo "note: netifd still holds the old awg0 config in memory; the next network reload (LuCI network Save & Apply) re-applies awg0 from uci, which briefly deletes awg0."
