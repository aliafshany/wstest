#!/bin/sh
# Runs ON the router (staged in /tmp/kawg-install). Kernel AmneziaWG interface awg0 + passwall2 "_iface" node.
# wireproxy (same key, same server) is stopped and disabled but kept for fallback. Active node is not changed.
set -eu
TAG=v24.10.2; SUF=_${TAG}_arm_cortex-a7_neon-vfpv4_ipq40xx_chromium.ipk
B=https://github.com/Slava-Shchipunov/awg-openwrt/releases/download/$TAG
SHA_K=1aa03ebb4ffd5b7ad69bc2f8a74c83d75d3e13b22ef764801287ecc08a34e74f
SHA_T=3ced959a891f0250e09d117f5f077b15e2dfce9a6623d51d1a2afb1649534a29
S=/tmp/kawg-install; NODE=wsawg_kernel; IP=161.129.60.68
cd $S
[ "$(uci -q get passwall2.WTcfD2e4.default_node)" = "wsawg_nl" ] && { echo "Windscribe (wireproxy) is the ACTIVE node; select another node in LuCI first."; exit 1; }
TS=$(date +%Y%m%d-%H%M%S)
cp /etc/config/network /etc/config/network.bak-kawg-$TS; cp /etc/config/passwall2 /etc/config/passwall2.bak-kawg-$TS
echo "== 1/5 packages ($TAG, kernel $(uname -r))"
curl -sL -m 120 -o k.ipk "$B/kmod-amneziawg$SUF"; curl -sL -m 120 -o t.ipk "$B/amneziawg-tools$SUF"
[ "$(sha256sum k.ipk | cut -d' ' -f1)" = "$SHA_K" ] && [ "$(sha256sum t.ipk | cut -d' ' -f1)" = "$SHA_T" ] || { echo "SHA256 MISMATCH, nothing installed"; exit 1; }
opkg install ./k.ipk ./t.ipk
if curl -sL -m 120 -o l.ipk "$B/luci-app-amneziawg$SUF"; then
	echo "luci-app-amneziawg sha256 $(sha256sum l.ipk | cut -d' ' -f1)"
	opkg install ./l.ipk || echo "LuCI page not installed (tunnel still works)"
fi
echo "== 2/5 stop wireproxy (same key would fight the kernel tunnel); files kept for fallback"
[ -x /etc/init.d/wireproxy ] && { /etc/init.d/wireproxy stop || true; /etc/init.d/wireproxy disable || true; }
uci -q get passwall2.wsawg_nl >/dev/null && uci set passwall2.wsawg_nl.remarks='🇳🇱 Windscribe AWG (wireproxy, stopped)'
echo "== 3/5 interface awg0"
. $S/kawg-uci.sh
uci commit network
ifup awg0; sleep 8
ubus call network get_proto_handlers | grep -q '"amneziawg"' || echo "NOTE: netifd must restart to learn proto amneziawg: reboot the router, then run router-kawg-install.sh verify"
echo "== 4/5 keep $IP direct + passwall2 node '$NODE'"
cur=$(uci -q get passwall2.IranBypass.ip_list || true)
case "$cur" in *"$IP/32"*) ;; *) uci set passwall2.IranBypass.ip_list="$cur
$IP/32"; nft add element inet passwall2 psw2_WTcfD2e4_IranBypass "{ $IP }" 2>/dev/null || true ;; esac
uci set passwall2.$NODE=nodes
uci set passwall2.$NODE.remarks='🇳🇱 Windscribe AWG kernel'
uci set passwall2.$NODE.type='Xray'
uci set passwall2.$NODE.protocol='_iface'
uci set passwall2.$NODE.iface='awg0'
uci commit passwall2
set +e
echo "== 5/5 verify"
ip -br addr show awg0
amneziawg show awg0 latest-handshakes | awk '{print "handshake:", ($2>0) ? "OK" : "NONE"}'
NO_REC_PROCESS=1 /usr/share/passwall2/app.sh run_socks flag=kawg_check node=$NODE bind=127.0.0.1 socks_port=48798 config_file=kawg_check.json >/dev/null 2>&1
for i in $(seq 1 20); do netstat -tln 2>/dev/null | grep -q ':48798 ' && break; sleep 1; done   # xray can take >3 s after boot
sleep 1
curl -s -m 15 -x socks5h://127.0.0.1:48798 https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|loc)=" | tr '\n' ' '; echo "(through passwall2's own node config)"
pids=""; for k in 1 2 3 4; do curl -s -m 20 -x socks5h://127.0.0.1:48798 -o /dev/null -w "%{size_download}\n" "https://speed.cloudflare.com/__down?bytes=20000000" > $S/s$k & pids="$pids $!"; done
t0=$(cut -d" " -f1 /proc/uptime); wait $pids; t1=$(cut -d" " -f1 /proc/uptime)
cat $S/s1 $S/s2 $S/s3 $S/s4 | awk -v t0=$t0 -v t1=$t1 '{b+=$1} END{printf "4-stream download: %.1f Mbit/s\n", b*8/1e6/(t1-t0)}'
busybox pgrep -af kawg_check | awk '!/install\.sh/{print $1}' | xargs kill -9 >/dev/null 2>&1; rm -f /tmp/etc/passwall2/*kawg_check*
echo "done. Active node unchanged ($(uci -q get passwall2.WTcfD2e4.default_node)). Select '🇳🇱 Windscribe AWG kernel' in LuCI to use it."
