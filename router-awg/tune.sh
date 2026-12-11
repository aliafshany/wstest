#!/bin/sh
# Runs ON the router. apply | revert | status  — TCP BBR + larger socket buffers (lost when net-tune.sh vanished).
# Persistent via /etc/sysctl.d/90-router-tune.conf; previous values saved in /etc/router-tune.prev for revert.
F=/etc/sysctl.d/90-router-tune.conf; P=/etc/router-tune.prev
KEYS="net.ipv4.tcp_congestion_control net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_mtu_probing net.core.netdev_max_backlog"
status() { for k in $KEYS; do printf "  %s = %s\n" "$k" "$(sysctl -n $k | tr '\t' ' ')"; done; }
speed() {
	for r in 1 2; do
		d=$(curl -s -m 30 -x socks5h://127.0.0.1:1070 -o /dev/null -w "%{speed_download}" "https://speed.cloudflare.com/__down?bytes=20000000")
		u=$(head -c 5000000 /dev/zero | curl -s -m 30 -x socks5h://127.0.0.1:1070 -o /dev/null -X POST --data-binary @- -w "%{speed_upload}" https://speed.cloudflare.com/__up)
		awk -v l="$1" -v r=$r -v d="${d:-0}" -v u="${u:-0}" 'BEGIN{printf "  %s run %d (active node, 1 stream): down %.1f / up %.1f Mbit/s\n", l, r, d*8/1e6, u*8/1e6}'
	done
}
case "${1:-status}" in
apply)
	[ -f $P ] || { for k in $KEYS; do echo "$k=$(sysctl -n $k)"; done > $P; }
	echo "== before"; status; speed before
	lsmod | grep -q "^tcp_bbr " || modprobe tcp_bbr 2>/dev/null || insmod tcp_bbr
	cat > $F <<'CONF'
# Router tuning (router-tune.sh). Remove this file + reboot, or run: router-tune.sh revert
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 131072 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.ipv4.tcp_mtu_probing=1
net.core.netdev_max_backlog=2500
CONF
	sysctl -p $F >/dev/null
	[ -x /etc/init.d/wireproxy ] && /etc/init.d/wireproxy restart && echo "  wireproxy restarted (picks up larger UDP buffers)"
	sleep 4; echo "== after"; status; speed after
	echo "note: only NEW connections use BBR; existing ones keep cubic until they reconnect." ;;
revert)
	rm -f $F
	if [ -f $P ]; then while IFS='=' read -r k v; do sysctl -w "$k=$v" >/dev/null; done < $P; rm -f $P; fi
	[ -x /etc/init.d/wireproxy ] && /etc/init.d/wireproxy restart
	echo "== reverted"; status ;;
*) echo "== current"; status ;;
esac
