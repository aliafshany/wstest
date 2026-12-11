#!/bin/sh
# Runs ON the router. Temporary kernel AmneziaWG test vs wireproxy, nothing persistent:
# module via insmod (not opkg), interface awgt without routes, test traffic only through a temp xray
# bound to awgt (same as a passwall2 "_iface" node). wireproxy is paused (same key) and restarted at the end.
set -u
D=/tmp/kawg; IF=awgt; IP=161.129.60.68; SP=21500; TAG=v24.10.2
ASSET_SUFFIX="_${TAG}_arm_cortex-a7_neon-vfpv4_ipq40xx_chromium.ipk"
cd $D || exit 1
[ "$(uci -q get passwall2.WTcfD2e4.default_node)" = "wsawg_nl" ] && { echo "Windscribe AWG is the ACTIVE node; switch to another node first (test pauses wireproxy)."; exit 1; }
XP=""; WP_WAS=0
cleanup() {
	[ -n "$XP" ] && kill $XP 2>/dev/null
	ip link del $IF 2>/dev/null
	lsmod | grep -q "^amneziawg " && rmmod amneziawg
	cd /; rm -rf $D
	[ "$WP_WAS" = 1 ] && /etc/init.d/wireproxy start
	echo "== cleaned: awgt + amneziawg module removed, files deleted; wireproxy running: $(pgrep -f /usr/bin/wireproxy >/dev/null && echo yes || echo no)"
}
trap cleanup EXIT INT TERM
load() { # $1 label, $2 socks port: 4 parallel 25 MB downloads, total + per-CPU busy
	snap() { awk '/^cpu[0-9]/{t=0; for(i=2;i<=NF;i++) t+=$i; print $1, t, $5+$6}' /proc/stat; }
	snap > $D/a; t0=$(cut -d" " -f1 /proc/uptime)
	pids=""; for k in 1 2 3 4; do curl -s -m 25 -x socks5h://127.0.0.1:$2 -o /dev/null -w "%{size_download}\n" "https://speed.cloudflare.com/__down?bytes=25000000" > $D/s$k & pids="$pids $!"; done
	wait $pids   # only the curls: a bare "wait" would also wait for the background xray and hang
	t1=$(cut -d" " -f1 /proc/uptime); snap > $D/b
	cat $D/s1 $D/s2 $D/s3 $D/s4 | awk -v l="$1" -v t0=$t0 -v t1=$t1 '{b+=$1} END{printf "%s: %.1f Mbit/s (4 streams, %.0f MB)\n", l, b*8/1e6/(t1-t0), b/1e6}'
	awk 'NR==FNR{t[$1]=$2; i[$1]=$3; next} {printf "   %s %3.0f%%", $1, 100*(1-($3-i[$1])/($2-t[$1]))} END{print ""}' $D/a $D/b
	u=$(head -c 5000000 /dev/zero | curl -s -m 30 -x socks5h://127.0.0.1:$2 -o /dev/null -X POST --data-binary @- -w "%{speed_upload}" https://speed.cloudflare.com/__up)
	awk -v u="${u:-0}" 'BEGIN{printf "   upload 1 stream: %.1f Mbit/s\n", u*8/1e6}'
}
echo "== fetch $TAG packages (Slava-Shchipunov/awg-openwrt)"
REL=$(curl -s -m 30 https://api.github.com/repos/Slava-Shchipunov/awg-openwrt/releases/tags/$TAG)
echo "$REL" | grep -m1 -oE '"published_at": "[^"]+"'
for n in kmod-amneziawg amneziawg-tools; do
	u=$(echo "$REL" | grep -oE "https://[^\"]*/${n}${ASSET_SUFFIX}" | head -1)
	[ -n "$u" ] || { echo "asset ${n}${ASSET_SUFFIX} not found"; exit 1; }
	curl -sL -m 120 -o $n.ipk "$u" || { echo "download $n failed"; exit 1; }
	mkdir -p x_$n && (cd x_$n && tar xzf ../$n.ipk && tar xzf data.tar.gz) || { echo "unpack $n failed"; exit 1; }
	echo "$n sha256 $(sha256sum $n.ipk | cut -d' ' -f1)"
done
KO=$(find $D/x_kmod-amneziawg -name 'amneziawg.ko' | head -1); AWG=$(find $D/x_amneziawg-tools -type f \( -name awg -o -name amneziawg \) | head -1)
[ -n "$KO" ] && [ -n "$AWG" ] || { echo "amneziawg.ko or awg/amneziawg tool missing in packages"; exit 1; }
chmod +x "$AWG"
echo "module: $(modinfo "$KO" 2>/dev/null | grep -E '^(version|vermagic)' | tr -s ' ' | tr '\n' ' ')| kernel $(uname -r)"
nft get element inet passwall2 psw2_WTcfD2e4_IranBypass "{ $IP }" >/dev/null 2>&1 || { echo "$IP not in IranBypass set; adding 10 min exception"; nft add element inet passwall2 psw2_vps "{ $IP timeout 10m }"; }
if pgrep -f /usr/bin/wireproxy >/dev/null; then WP_WAS=1; /etc/init.d/wireproxy stop; sleep 1; echo "wireproxy paused"; fi
echo "== kernel AmneziaWG up"
insmod "$KO" || { echo "insmod failed (kernel mismatch?)"; exit 1; }
ip link add $IF type amneziawg || { echo "ip link add failed"; exit 1; }
ip addr add 100.64.0.2/32 dev $IF
if "$AWG" setconf $IF kawg.conf 2>$D/err; then
	echo "config loaded WITH I1-I5 decoy packets (full preset H)"
else
	echo "setconf with I1-I5 failed: $(head -c 160 $D/err | tr '\n' ' ')"
	grep -vE '^I[1-5] =' kawg.conf > kawg-noI.conf
	"$AWG" setconf $IF kawg-noI.conf || { echo "setconf failed even without I1-I5"; exit 1; }
	echo "config loaded WITHOUT I1-I5 (this build is too old for them; DPI disguise is weaker)"
fi
ip link set $IF mtu 1280 up
cat > x.json <<XJ
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":$SP,"protocol":"socks","settings":{"udp":true}}],
 "outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIPv4"},"streamSettings":{"sockopt":{"interface":"$IF","mark":255}}}]}
XJ
xray run -c x.json >/dev/null 2>&1 & XP=$!
sleep 4
echo "handshake: $("$AWG" show $IF latest-handshakes | awk '{print ($2>0) ? "OK" : "none yet"}')"
r=$(curl -s -m 15 -x socks5h://127.0.0.1:$SP https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|loc)=" | tr '\n' ' ')
echo "exit: ${r:-FAIL}"
case "$r" in *loc=*) load "KERNEL AmneziaWG (xray -> awgt)" $SP ;; *) echo "kernel path failed; skipping speed test"; "$AWG" show $IF | head -12 | grep -vE "private|preshared" ;; esac
echo "== wireproxy for comparison"
kill $XP 2>/dev/null; XP=""; ip link del $IF; rmmod amneziawg 2>/dev/null
if [ "$WP_WAS" = 1 ]; then /etc/init.d/wireproxy start; WP_WAS=0; sleep 6; load "WIREPROXY (userspace)" 25344; fi
