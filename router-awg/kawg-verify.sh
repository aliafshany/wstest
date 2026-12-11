#!/bin/sh
# Runs ON the router. Checks the kernel AmneziaWG setup and passwall2 node; warns loudly if the node would leak direct.
NODE=wsawg_kernel; S=/tmp/kawg-install
echo "netifd knows proto amneziawg: $(ubus call network get_proto_handlers 2>/dev/null | grep -q '"amneziawg"' && echo yes || echo 'NO (reboot or /etc/init.d/network restart needed)')"
echo "awg0: $(ubus call network.interface.awg0 status 2>/dev/null | grep -E '"up"' | tr -d '\t ,')  $(ip -br addr show awg0 2>/dev/null || echo 'device missing')"
amneziawg show awg0 latest-handshakes 2>/dev/null | awk '{print "handshake:", ($2>0) ? "OK" : "NONE"}'
NO_REC_PROCESS=1 /usr/share/passwall2/app.sh run_socks flag=kawg_check node=$NODE bind=127.0.0.1 socks_port=48798 config_file=kawg_check.json >/dev/null 2>&1
for i in $(seq 1 20); do netstat -tln 2>/dev/null | grep -q ':48798 ' && break; sleep 1; done   # xray can take >3 s after boot
sleep 1
r=$(curl -s -m 15 -x socks5h://127.0.0.1:48798 https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|loc)=" | tr '\n' ' ')
case "$r" in
	*loc=IR*) echo "!! LEAK: node exits DIRECT ($r). Do NOT select '🇳🇱 Windscribe AWG kernel' until awg0 is up." ;;
	*loc=*) echo "node OK: $r"
		mkdir -p $S; pids=""; for k in 1 2 3 4; do curl -s -m 20 -x socks5h://127.0.0.1:48798 -o /dev/null -w "%{size_download}\n" "https://speed.cloudflare.com/__down?bytes=20000000" > $S/s$k & pids="$pids $!"; done
		t0=$(cut -d" " -f1 /proc/uptime); wait $pids; t1=$(cut -d" " -f1 /proc/uptime)
		cat $S/s1 $S/s2 $S/s3 $S/s4 | awk -v t0=$t0 -v t1=$t1 '{b+=$1} END{printf "4-stream download: %.1f Mbit/s\n", b*8/1e6/(t1-t0)}'; rm -rf $S ;;
	*) echo "node FAILED: no answer" ;;
esac
busybox pgrep -af kawg_check | awk '!/verify\.sh/{print $1}' | xargs kill -9 >/dev/null 2>&1; rm -f /tmp/etc/passwall2/*kawg_check*
