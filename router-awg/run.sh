#!/bin/sh
# Runs ON the router. Temporary AmneziaWG (Windscribe preset H) test via wireproxy-awg -> SOCKS5.
# passwall2 config is not touched; the Windscribe IP goes direct for at most 10 min; all removed at the end.
set -u
D=/tmp/wpx; IP=161.129.60.68; PORTS="80 53 123 65142"
cd $D || exit 1
echo "== download wireproxy-awg v1.0.18 linux_arm"
curl -sL -m 120 -o w.tgz https://github.com/artem-russkikh/wireproxy-awg/releases/download/v1.0.18/wireproxy_linux_arm.tar.gz || { echo "DOWNLOAD FAILED"; exit 1; }
tar xzf w.tgz 2>/dev/null; B=$(find $D -type f -name wireproxy | head -1)
[ -n "$B" ] && chmod +x "$B" || { echo "NO BINARY"; ls -la $D; exit 1; }
echo "sha256 $(sha256sum "$B" | cut -d' ' -f1)"; "$B" --version 2>&1 | head -1
nft add element inet passwall2 psw2_vps "{ $IP timeout 10m }"
i=0
for p in $PORTS; do
  sed "s/@PORT@/$p/; s/@SOCKS@/$((25340+i))/" tpl.conf > w$p.conf
  ( "$B" -c w$p.conf > log$p 2>&1 & echo $! > pid$p; sleep 200; kill $(cat pid$p) 2>/dev/null ) </dev/null >/dev/null 2>&1 &
  i=$((i+1))
done
sleep 8
echo "== per UDP port (preset H, ams 161.129.60.68): A = IP only (no DNS), B = name via tunnel DNS"
i=0; best=""; bp=""
for p in $PORTS; do
  s=$((25340+i))
  ra=$(curl -s -m 20 -x socks5://127.0.0.1:$s -w " t=%{time_total}s" https://1.1.1.1/cdn-cgi/trace 2>/dev/null | grep -E "^(ip|loc)=| t=" | tr '\n' ' ')
  rb=$(curl -s -m 20 -x socks5h://127.0.0.1:$s -w " t=%{time_total}s" https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -E "^(ip|loc)=| t=" | tr '\n' ' ')
  case "$ra" in *loc=*) A="OK $ra"; [ -z "$best" ] && { best=$s; bp=$p; } ;; *) A="FAIL" ;; esac
  case "$rb" in *loc=*) B="OK $rb" ;; *) B="FAIL" ;; esac
  echo "udp/$p  A: $A | B: $B"
  echo "        handshake-ok=$(grep -c 'Received handshake response' log$p) keepalive-in=$(grep -c 'Receiving keepalive' log$p) keepalive-out=$(grep -c 'Sending keepalive' log$p) retries=$(grep -c 'did not complete' log$p)"
  i=$((i+1))
done
if [ -n "$best" ]; then
  echo "== speed via udp/$bp (IP only)"
  curl -s -m 40 -x socks5://127.0.0.1:$best -o /dev/null -w "download: %{speed_download} B/s (%{time_total}s)\n" "https://speed.cloudflare.com/__down?bytes=10000000"
  head -c 3000000 /dev/zero | curl -s -m 40 -x socks5://127.0.0.1:$best -o /dev/null -X POST --data-binary @- -w "upload: %{speed_upload} B/s\n" https://speed.cloudflare.com/__up
fi
echo "== proof traffic went direct (counter > 0):"
nft list chain inet passwall2 PSW2_OUTPUT_MANGLE | grep "@psw2_vps"
echo "== cleanup"
for f in $D/pid*; do kill $(cat $f) 2>/dev/null; done
nft delete element inet passwall2 psw2_vps "{ $IP }" 2>/dev/null
cd /; rm -rf $D
echo "done: binary, configs, logs removed; $IP no longer direct"
