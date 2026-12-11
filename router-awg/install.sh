#!/bin/sh
# Runs ON the router (staged in /tmp/wpx-install). Installs wireproxy-awg as a SOCKS5 on 127.0.0.1:25344
# carrying Windscribe AmneziaWG (preset H) to ams 161.129.60.68:80, and adds it to passwall2 as a node.
# Does NOT change the active node, so the current internet path is untouched.
set -eu
VER=v1.0.18; SHA=57cf419428757ce791f172d39a5a211aa8e79080af98aeb2b18f23e8bf8740a4
IP=161.129.60.68; PORT=80; SOCKS=25344; NODE=wsawg_nl; S=/tmp/wpx-install
cd $S
cp /etc/config/passwall2 /etc/config/passwall2.bak-wsawg-$(date +%Y%m%d-%H%M%S)
echo "== 1/5 binary"
curl -sL -m 120 -o w.tgz https://github.com/artem-russkikh/wireproxy-awg/releases/download/$VER/wireproxy_linux_arm.tar.gz
tar xzf w.tgz; B=$(find $S -type f -name wireproxy | head -1)
[ "$(sha256sum "$B" | cut -d' ' -f1)" = "$SHA" ] || { echo "SHA256 MISMATCH, aborting"; exit 1; }
cp "$B" /usr/bin/wireproxy; chmod 755 /usr/bin/wireproxy; /usr/bin/wireproxy --version | head -1
echo "== 2/5 config /etc/wireproxy/windscribe.conf (udp/$PORT -> socks 127.0.0.1:$SOCKS)"
mkdir -p /etc/wireproxy; chmod 700 /etc/wireproxy
sed "s/@PORT@/$PORT/; s/@SOCKS@/$SOCKS/" tpl.conf > /etc/wireproxy/windscribe.conf; chmod 600 /etc/wireproxy/windscribe.conf
echo "== 3/5 service /etc/init.d/wireproxy (procd, respawns forever)"
cat > /etc/init.d/wireproxy <<'INIT'
#!/bin/sh /etc/rc.common
# wireproxy-awg: Windscribe AmneziaWG -> SOCKS5 127.0.0.1:25344 for passwall2
START=99
USE_PROCD=1
start_service() {
	procd_open_instance
	procd_set_param command /usr/bin/wireproxy -c /etc/wireproxy/windscribe.conf
	procd_set_param respawn 3600 5 0
	procd_set_param stdout 0
	procd_set_param stderr 0
	procd_close_instance
}
INIT
chmod 755 /etc/init.d/wireproxy
/etc/init.d/wireproxy enable
/etc/init.d/wireproxy restart
echo "== 4/5 keep $IP direct (passwall2 IranBypass ip_list + live set)"
cur=$(uci -q get passwall2.IranBypass.ip_list || true)
case "$cur" in *"$IP/32"*) echo "already in ip_list" ;; *) uci set passwall2.IranBypass.ip_list="$cur
$IP/32" ;; esac
nft add element inet passwall2 psw2_WTcfD2e4_IranBypass "{ $IP }" 2>/dev/null || nft add element inet passwall2 psw2_vps "{ $IP }"
echo "== 5/5 passwall2 node '$NODE' (socks 127.0.0.1:$SOCKS)"
uci set passwall2.$NODE=nodes
uci set passwall2.$NODE.remarks='🇳🇱 Windscribe AWG'
uci set passwall2.$NODE.type='Xray'
uci set passwall2.$NODE.protocol='socks'
uci set passwall2.$NODE.address='127.0.0.1'
uci set passwall2.$NODE.port="$SOCKS"
uci commit passwall2
sleep 6
set +e   # verification must not abort the script
echo "== verify"
pgrep -f "/usr/bin/wireproxy" >/dev/null && echo "wireproxy running" || echo "WIREPROXY NOT RUNNING"
curl -s -m 20 -x socks5h://127.0.0.1:$SOCKS https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|loc)=" | tr '\n' ' '; echo "(by name)"
curl -s -m 20 -x socks5://127.0.0.1:$SOCKS -o /dev/null -w "by IP (google 204): %{http_code} %{time_total}s\n" https://www.google.com/generate_204
curl -s -m 40 -x socks5://127.0.0.1:$SOCKS -o /dev/null -w "download: %{speed_download} B/s (%{time_total}s)\n" "https://speed.cloudflare.com/__down?bytes=10000000"
head -c 3000000 /dev/zero | curl -s -m 40 -x socks5://127.0.0.1:$SOCKS -o /dev/null -X POST --data-binary @- -w "upload: %{speed_upload} B/s\n" https://speed.cloudflare.com/__up
NO_REC_PROCESS=1 /usr/share/passwall2/app.sh run_socks flag=wsawg_check node=$NODE bind=127.0.0.1 socks_port=48799 config_file=wsawg_check.json >/dev/null 2>&1
sleep 3
curl -s -m 15 -x socks5h://127.0.0.1:48799 -o /dev/null -w "through passwall2's own node config: %{http_code} %{time_total}s\n" https://www.google.com/generate_204
busybox pgrep -af wsawg_check | awk '!/install\.sh/{print $1}' | xargs kill -9 >/dev/null 2>&1; rm -f /tmp/etc/passwall2/*wsawg_check*
echo "done. Active node unchanged: $(uci -q get passwall2.WTcfD2e4.default_node). Pick '🇳🇱 Windscribe AWG' in LuCI to use it."
